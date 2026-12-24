// Backup bundle creation, encryption, and restore helpers.
//
// Encryption uses only Node.js built-in, standard primitives:
//   - Key derivation: scrypt (RFC 7914) with a random 16-byte salt
//   - Cipher: AES-256-GCM (authenticated encryption) with a random 12-byte IV
// The container format is a small JSON header followed by ciphertext:
//   "SBKB1\n" + <header JSON> + "\n" + <ciphertext || 16-byte GCM tag>
// Version 2 authenticates the exact header bytes as AES-GCM additional
// authenticated data (AAD), so KDF parameters, salt, IV, and the recorded
// plaintext hash cannot be altered without failing decryption. Version 1
// files (no AAD) remain readable but every header field is strictly
// validated before use. The header also records the SHA-256 of the
// plaintext so restore can verify integrity in addition to the GCM tag.
// No passphrase or key material is ever written to the backup file.

import { createCipheriv, createDecipheriv, createHash, randomBytes, scryptSync, timingSafeEqual } from "node:crypto";
import { closeSync, constants, copyFileSync, existsSync, fsyncSync, linkSync, lstatSync, mkdirSync, mkdtempSync, openSync, readFileSync, readdirSync, renameSync, rmSync, statSync, unlinkSync, writeFileSync, writeSync } from "node:fs";
import { randomUUID } from "node:crypto";
import { dirname, join, relative, resolve, sep } from "node:path";
import { DatabaseSync } from "node:sqlite";

const MAGIC = "SBKB1\n";
const SCRYPT_PARAMS = { N: 65536, r: 8, p: 1, maxmem: 128 * 1024 * 1024 };
// scrypt parameters are pinned to a per-format-version allowlist. A header
// may only carry exactly one of these parameter sets; anything else is
// rejected before key derivation. Raising the cost requires a new format
// version (and a new allowlist entry), never a free-form header value.
const SCRYPT_ALLOWLIST = {
  1: [{ N: 65536, r: 8, p: 1 }],
  2: [{ N: 65536, r: 8, p: 1 }],
};
const MIN_PASSPHRASE_LENGTH = 16;
const HEADER_KEYS = ["format","version","cipher","kdf","kdf_params","salt","iv","plaintext_sha256","created_at"];
const MAX_HEADER_BYTES = 4096;

function requirePassphrase(passphrase) {
  if (!passphrase || passphrase.length < MIN_PASSPHRASE_LENGTH) {
    throw new Error(
      `BACKUP_PASSPHRASE must be set and at least ${MIN_PASSPHRASE_LENGTH} characters long`,
    );
  }
}

function canonicalBase64(value, expectedBytes, field) {
  if (typeof value !== "string" || value.length === 0) throw new Error(`invalid backup header: ${field}`);
  const buf = Buffer.from(value, "base64");
  if (buf.length !== expectedBytes || buf.toString("base64") !== value) {
    throw new Error(`invalid backup header: ${field} must be canonical base64 of ${expectedBytes} bytes`);
  }
  return buf;
}

function validateHeader(header) {
  if (!header || typeof header !== "object" || Array.isArray(header)) throw new Error("invalid backup header");
  const keys = Object.keys(header).sort();
  if (JSON.stringify(keys) !== JSON.stringify([...HEADER_KEYS].sort())) {
    throw new Error("invalid backup header: unexpected or missing fields");
  }
  if (header.format !== "script-box-backup" || ![1, 2].includes(header.version)) {
    throw new Error(`unsupported backup format: ${header.format} v${header.version}`);
  }
  if (header.cipher !== "aes-256-gcm" || header.kdf !== "scrypt") {
    throw new Error(`unsupported cipher/kdf: ${header.cipher}/${header.kdf}`);
  }
  const kp = header.kdf_params;
  if (!kp || typeof kp !== "object" || Array.isArray(kp) ||
      JSON.stringify(Object.keys(kp).sort()) !== JSON.stringify(["N","p","r"])) {
    throw new Error("invalid backup header: kdf_params");
  }
  const allowed = SCRYPT_ALLOWLIST[header.version] ?? [];
  if (!allowed.some((a) => a.N === kp.N && a.r === kp.r && a.p === kp.p)) {
    throw new Error(
      `invalid backup header: scrypt parameters not in the v${header.version} allowlist`,
    );
  }
  const salt = canonicalBase64(header.salt, 16, "salt");
  const iv = canonicalBase64(header.iv, 12, "iv");
  if (typeof header.plaintext_sha256 !== "string" || !/^[0-9a-f]{64}$/.test(header.plaintext_sha256)) {
    throw new Error("invalid backup header: plaintext_sha256");
  }
  if (typeof header.created_at !== "string" || Number.isNaN(Date.parse(header.created_at))) {
    throw new Error("invalid backup header: created_at");
  }
  return { salt, iv };
}

function deriveKey(passphrase, salt, params) {
  return scryptSync(passphrase, salt, 32, {
    N: params.N,
    r: params.r,
    p: params.p,
    maxmem: SCRYPT_PARAMS.maxmem,
  });
}

export function encryptBuffer(plaintext, passphrase) {
  requirePassphrase(passphrase);
  const salt = randomBytes(16);
  const iv = randomBytes(12);
  const key = deriveKey(passphrase, salt, SCRYPT_PARAMS);
  const header = {
    format: "script-box-backup",
    version: 2,
    cipher: "aes-256-gcm",
    kdf: "scrypt",
    kdf_params: { N: SCRYPT_PARAMS.N, r: SCRYPT_PARAMS.r, p: SCRYPT_PARAMS.p },
    salt: salt.toString("base64"),
    iv: iv.toString("base64"),
    plaintext_sha256: createHash("sha256").update(plaintext).digest("hex"),
    created_at: new Date().toISOString(),
  };
  const headerBytes = Buffer.from(MAGIC + JSON.stringify(header) + "\n", "utf8");
  const cipher = createCipheriv("aes-256-gcm", key, iv);
  cipher.setAAD(headerBytes);
  const ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  const tag = cipher.getAuthTag();
  return Buffer.concat([headerBytes, ciphertext, tag]);
}

export function decryptBuffer(data, passphrase) {
  requirePassphrase(passphrase);
  if (!Buffer.isBuffer(data)) throw new Error("corrupt backup file (too short)");
  const head = data.subarray(0, Math.min(data.length, MAX_HEADER_BYTES + MAGIC.length + 1));
  const text = head.toString("utf8");
  if (!text.startsWith(MAGIC)) {
    throw new Error("not a script-box backup file (bad magic)");
  }
  if (data.length < MAGIC.length + 2 + 16) throw new Error("corrupt backup file (too short)");
  const headerEnd = text.indexOf("\n", MAGIC.length);
  if (headerEnd === -1) throw new Error("corrupt backup file (missing or oversized header)");
  const headerBytes = data.subarray(0, Buffer.byteLength(text.slice(0, headerEnd + 1), "utf8"));
  let header;
  try {
    header = JSON.parse(text.slice(MAGIC.length, headerEnd));
  } catch {
    throw new Error("corrupt backup file (header is not valid JSON)");
  }
  const { salt, iv } = validateHeader(header);
  const body = data.subarray(headerBytes.length);
  if (body.length < 16) throw new Error("corrupt backup file (too short)");
  const ciphertext = body.subarray(0, body.length - 16);
  const tag = body.subarray(body.length - 16);
  const key = deriveKey(passphrase, salt, header.kdf_params);
  const decipher = createDecipheriv("aes-256-gcm", key, iv);
  if (header.version === 2) decipher.setAAD(headerBytes);
  decipher.setAuthTag(tag);
  let plaintext;
  try {
    plaintext = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
  } catch {
    throw new Error("decryption failed (wrong passphrase or corrupted backup)");
  }
  const digest = createHash("sha256").update(plaintext).digest("hex");
  const expected = Buffer.from(header.plaintext_sha256, "hex");
  const actual = Buffer.from(digest, "hex");
  if (expected.length !== actual.length || !timingSafeEqual(expected, actual)) {
    throw new Error("backup integrity check failed (SHA-256 mismatch)");
  }
  return { plaintext, header };
}

function sqlLiteral(value) {
  if (value === null || value === undefined) return "NULL";
  if (typeof value === "number" || typeof value === "bigint") return String(value);
  if (value instanceof Uint8Array) {
    return `X'${Buffer.from(value).toString("hex")}'`;
  }
  return `'${String(value).replaceAll("'", "''")}'`;
}

// Dump a local SQLite database to SQL text (schema + data), excluding
// SQLite-internal tables. For the remote D1 database, use
// `wrangler d1 export` instead (see docs/backup.md).
export function dumpSqlite(dbPath) {
  const db = new DatabaseSync(dbPath, { readOnly: true });
  try {
    const objects = db
      .prepare(
        "SELECT type, name, sql FROM sqlite_master WHERE sql IS NOT NULL AND name NOT LIKE 'sqlite_%' ORDER BY CASE type WHEN 'table' THEN 0 WHEN 'index' THEN 1 ELSE 2 END, name",
      )
      .all();
    const lines = ["-- script-box backup dump", "PRAGMA foreign_keys=OFF;"];
    for (const obj of objects) {
      lines.push(`${obj.sql};`);
    }
    for (const obj of objects) {
      if (obj.type !== "table") continue;
      const columns = db
        .prepare(`PRAGMA table_info(${JSON.stringify(obj.name)})`)
        .all()
        .map((c) => c.name);
      const rows = db.prepare(`SELECT * FROM ${JSON.stringify(obj.name)}`).all();
      for (const row of rows) {
        const values = columns.map((c) => sqlLiteral(row[c])).join(", ");
        lines.push(
          `INSERT INTO ${JSON.stringify(obj.name)} (${columns.map((c) => JSON.stringify(c)).join(", ")}) VALUES (${values});`,
        );
      }
    }
    lines.push("PRAGMA foreign_keys=ON;");
    return lines.join("\n") + "\n";
  } finally {
    db.close();
  }
}

function collectImages(imagesDir) {
  const images = [];
  const walk = (dir) => {
    for (const entry of readdirSync(dir, { withFileTypes: true })) {
      const path = join(dir, entry.name);
      if (entry.isSymbolicLink()) throw new Error(`refusing to back up symbolic link: ${path}`);
      if (entry.isDirectory()) walk(path);
      else if (entry.isFile()) {
        images.push({
          key: relative(imagesDir, path).split(sep).join("/"),
          content_base64: readFileSync(path).toString("base64"),
        });
      }
    }
  };
  walk(imagesDir);
  images.sort((a, b) => a.key.localeCompare(b.key));
  return images;
}

// Build an encrypted backup bundle.
// Exactly one of `sqlitePath` (local DB file) or `sqlText` (e.g. the output
// of `wrangler d1 export`) must be given. `imagesDir` optionally adds image
// files (the future R2 objects, exported to a local directory first).
function buildBundle({ sqlitePath, sqlText, imagesDir }) {
  if (Boolean(sqlitePath) === Boolean(sqlText)) {
    throw new Error("specify exactly one of sqlitePath or sqlText");
  }
  return {
    version: 1,
    created_at: new Date().toISOString(),
    database_sql: sqlitePath ? dumpSqlite(sqlitePath) : sqlText,
    images: imagesDir ? collectImages(imagesDir) : [],
  };
}

export function createBackup({ sqlitePath, sqlText, imagesDir, passphrase }) {
  const bundle = buildBundle({ sqlitePath, sqlText, imagesDir });
  return encryptBuffer(Buffer.from(JSON.stringify(bundle), "utf8"), passphrase);
}

// --- age public-key encryption ----------------------------------------------
// Uses the maintained `age-encryption` package (typage, by the age author;
// dependencies are the audited noble/scure libraries). Only the public
// recipient key is needed to encrypt, so the automated backup environment
// never holds a secret that can decrypt backups. The identity (secret key)
// is used only for restore, outside the automated environment.
export async function createAgeBackup({ sqlitePath, sqlText, imagesDir, recipient }) {
  if (!recipient || typeof recipient !== "string" || !recipient.startsWith("age1")) {
    throw new Error("an age recipient public key (age1...) is required");
  }
  const age = await import("age-encryption");
  const bundle = buildBundle({ sqlitePath, sqlText, imagesDir });
  const encrypter = new age.Encrypter();
  encrypter.addRecipient(recipient); // throws on a malformed recipient
  return Buffer.from(await encrypter.encrypt(JSON.stringify(bundle)));
}

export async function decryptAgeBackup(data, identity) {
  if (!identity || typeof identity !== "string" || !identity.startsWith("AGE-SECRET-KEY-")) {
    throw new Error("an age identity (AGE-SECRET-KEY-...) is required");
  }
  const age = await import("age-encryption");
  const decrypter = new age.Decrypter();
  decrypter.addIdentity(identity); // throws on a malformed identity
  let plaintext;
  try {
    plaintext = await decrypter.decrypt(data, "text");
  } catch {
    throw new Error("age decryption failed (wrong identity or corrupted backup)");
  }
  let bundle;
  try {
    bundle = JSON.parse(plaintext);
  } catch {
    throw new Error("unsupported backup bundle contents");
  }
  return bundle;
}

// Write a new backup file exclusively: fail if it already exists, and
// remove the partial file if writing fails midway.
export function writeBackupFile(path, data) {
  mkdirSync(dirname(resolve(path)), { recursive: true });
  let fd;
  try {
    fd = openSync(path, "wx", 0o600);
  } catch (err) {
    if (err.code === "EEXIST") throw new Error(`refusing to overwrite existing file: ${path}`);
    throw err;
  }
  try {
    let offset = 0;
    while (offset < data.length) offset += writeSync(fd, data, offset);
    fsyncSync(fd);
    closeSync(fd);
    fd = undefined;
  } catch (err) {
    if (fd !== undefined) { try { closeSync(fd); } catch {} }
    try { unlinkSync(path); } catch {}
    throw err;
  }
}

function validateImageKey(key) {
  if (typeof key !== "string" || key.length === 0 || key.includes("\\") || key.includes("\0") ||
      key.startsWith("/") || key.split("/").some((seg) => seg === "" || seg === "." || seg === "..")) {
    throw new Error(`unsafe image key in backup: ${key}`);
  }
}

// Refuse if any existing component of dest (below root) is a symlink, so a
// planted link cannot redirect restored images outside imagesDir.
function assertNoSymlinkComponents(root, dest) {
  const rel = relative(root, dest);
  let current = root;
  const check = (path) => {
    try {
      if (lstatSync(path).isSymbolicLink()) throw new Error(`refusing to restore through symbolic link: ${path}`);
    } catch (err) {
      if (err.code !== "ENOENT") throw err;
    }
  };
  check(root);
  for (const seg of rel.split(sep)) {
    current = join(current, seg);
    check(current);
  }
}

// Move a staged file into place without overwriting: link() fails with
// EEXIST if the destination appeared in the meantime. When staging and the
// destination are on different filesystems (link() -> EXDEV, or the
// filesystem has no hard links), fall back to an exclusive copy + fsync.
// The copy is still exclusive (COPYFILE_EXCL), so an existing destination
// is never overwritten; a failed copy removes the partial destination.
export function commitStagedFile(staged, dest, { forceCopy = false } = {}) {
  mkdirSync(dirname(dest), { recursive: true });
  if (!forceCopy) {
    try {
      linkSync(staged, dest);
      unlinkSync(staged);
      return;
    } catch (err) {
      if (err.code === "EEXIST") throw new Error(`refusing to overwrite existing file: ${dest}`);
      if (err.code !== "EXDEV" && err.code !== "EPERM" && err.code !== "ENOTSUP") throw err;
      // fall through to the copy path
    }
  }
  try {
    copyFileSync(staged, dest, constants.COPYFILE_EXCL);
  } catch (err) {
    if (err.code === "EEXIST") throw new Error(`refusing to overwrite existing file: ${dest}`);
    try { unlinkSync(dest); } catch {}
    throw err;
  }
  const fd = openSync(dest, "r");
  try { fsyncSync(fd); } finally { closeSync(fd); }
  unlinkSync(staged);
}

// --- Restore crash recovery -------------------------------------------------
// Before committing, restore writes a journal file next to the first target
// recording the staging directory, every planned destination, and (updated
// after each commit, with fsync) the destinations already committed. If the
// process dies mid-commit, the next restore run (or recoverRestoreJournals)
// finds the journal and rolls back: committed files are removed, the staging
// directory is deleted, and the journal is cleared. Restore never overwrites
// pre-existing files, so every committed destination is safe to remove.
const JOURNAL_PREFIX = ".script-box-restore-journal-";

function writeJournal(journalPath, journal) {
  const tmp = `${journalPath}.tmp`;
  const fd = openSync(tmp, "w", 0o600);
  try {
    writeSync(fd, JSON.stringify(journal));
    fsyncSync(fd);
  } finally {
    closeSync(fd);
  }
  renameSync(tmp, journalPath);
}

export function recoverRestoreJournals(dir) {
  let recovered = 0;
  let entries;
  try {
    entries = readdirSync(dir);
  } catch {
    return 0;
  }
  for (const entry of entries) {
    if (!entry.startsWith(JOURNAL_PREFIX) || !entry.endsWith(".json")) continue;
    const journalPath = join(dir, entry);
    let journal;
    try {
      journal = JSON.parse(readFileSync(journalPath, "utf8"));
    } catch {
      continue; // unreadable journal: leave it for manual inspection
    }
    for (const dest of journal.committed ?? []) {
      try { unlinkSync(dest); } catch {}
    }
    if (journal.stageDir) rmSync(journal.stageDir, { recursive: true, force: true });
    try { unlinkSync(journalPath); } catch {}
    recovered += 1;
  }
  return recovered;
}

// Decrypt a backup bundle and restore it.
// Everything is first built and verified in a staging directory next to the
// targets; only then are files committed (exclusively, never overwriting).
// If anything fails before or during commit, staged/partial output is
// removed and pre-existing data is left untouched.
export function restoreBackup({ data, passphrase, sqlitePath, sqlOutPath, imagesDir, commitViaCopy = false, hooks = {} }) {
  const { plaintext, header } = decryptBuffer(data, passphrase);
  let bundle;
  try {
    bundle = JSON.parse(plaintext.toString("utf8"));
  } catch {
    throw new Error("unsupported backup bundle contents");
  }
  return { header, ...restoreBundle(bundle, { sqlitePath, sqlOutPath, imagesDir, commitViaCopy, hooks }) };
}

export async function restoreAgeBackup({ data, identity, sqlitePath, sqlOutPath, imagesDir, commitViaCopy = false, hooks = {} }) {
  const bundle = await decryptAgeBackup(data, identity);
  return restoreBundle(bundle, { sqlitePath, sqlOutPath, imagesDir, commitViaCopy, hooks });
}

function restoreBundle(bundle, { sqlitePath, sqlOutPath, imagesDir, commitViaCopy = false, hooks = {} }) {
  if (!bundle || bundle.version !== 1 || typeof bundle.database_sql !== "string" ||
      !Array.isArray(bundle.images)) {
    throw new Error("unsupported backup bundle contents");
  }
  const seenKeys = new Set();
  for (const image of bundle.images) {
    validateImageKey(image?.key);
    if (seenKeys.has(image.key)) throw new Error(`duplicate image key in backup: ${image.key}`);
    seenKeys.add(image.key);
    if (typeof image.content_base64 !== "string" ||
        Buffer.from(image.content_base64, "base64").toString("base64") !== image.content_base64) {
      throw new Error(`invalid image data in backup: ${image.key}`);
    }
  }

  const targets = [];
  if (sqlitePath) targets.push(resolve(sqlitePath));
  if (sqlOutPath) targets.push(resolve(sqlOutPath));
  for (const target of targets) {
    if (existsSync(target)) throw new Error(`refusing to overwrite existing file: ${target}`);
  }
  const imagesRoot = imagesDir ? resolve(imagesDir) : null;
  if (imagesRoot) {
    for (const image of bundle.images) {
      const dest = resolve(imagesRoot, image.key);
      if (!dest.startsWith(imagesRoot + sep)) throw new Error(`unsafe image key in backup: ${image.key}`);
      assertNoSymlinkComponents(imagesRoot, dest);
      if (existsSync(dest)) throw new Error(`refusing to overwrite existing file: ${dest}`);
    }
  }

  // Stage in a temp directory beside the first target (same filesystem).
  const stageBase = dirname(targets[0] ?? imagesRoot ?? process.cwd());
  mkdirSync(stageBase, { recursive: true });
  // Roll back any interrupted restore from a previous run first.
  recoverRestoreJournals(stageBase);
  if (imagesRoot && imagesRoot !== stageBase) recoverRestoreJournals(imagesRoot);
  const stageDir = mkdtempSync(join(stageBase, ".script-box-restore-"));
  const journalPath = join(stageBase, `${JOURNAL_PREFIX}${randomUUID()}.json`);
  const journal = { stageDir, planned: [], committed: [], started_at: new Date().toISOString() };
  const committed = [];
  let crashed = false;
  try {
    const staged = [];
    if (sqlitePath) {
      const stagedDb = join(stageDir, "restored.db");
      const db = new DatabaseSync(stagedDb);
      try {
        db.exec(bundle.database_sql);
        const check = db.prepare("PRAGMA integrity_check").get();
        if (Object.values(check)[0] !== "ok") throw new Error("restored database failed integrity_check");
      } finally {
        db.close();
      }
      staged.push([stagedDb, resolve(sqlitePath)]);
    }
    if (sqlOutPath) {
      const stagedSql = join(stageDir, "restored.sql");
      writeFileSync(stagedSql, bundle.database_sql, { flag: "wx" });
      staged.push([stagedSql, resolve(sqlOutPath)]);
    }
    if (imagesRoot) {
      for (const image of bundle.images) {
        const stagedImage = join(stageDir, "images", image.key);
        mkdirSync(dirname(stagedImage), { recursive: true });
        writeFileSync(stagedImage, Buffer.from(image.content_base64, "base64"), { flag: "wx" });
        staged.push([stagedImage, resolve(imagesRoot, image.key)]);
      }
    }
    // Record the plan in the journal before committing anything, so a
    // process stop mid-commit can be rolled back by the next run.
    journal.planned = staged.map(([, dest]) => dest);
    writeJournal(journalPath, journal);
    // Re-check symlinks right before commit (TOCTOU narrowing), then commit.
    for (const [stagedPath, dest] of staged) {
      if (imagesRoot && dest.startsWith(imagesRoot + sep)) assertNoSymlinkComponents(imagesRoot, dest);
      commitStagedFile(stagedPath, dest, { forceCopy: commitViaCopy });
      committed.push(dest);
      journal.committed = [...committed];
      writeJournal(journalPath, journal);
      // Test hook: simulate a hard process stop mid-commit. A thrown error
      // with `simulateCrash` skips rollback and journal cleanup, exactly
      // like a killed process; recovery then happens via the journal.
      hooks.afterCommit?.(committed.length);
    }
    try { unlinkSync(journalPath); } catch {}
  } catch (err) {
    if (err?.simulateCrash) {
      crashed = true;
      throw err;
    }
    for (const dest of committed) { try { unlinkSync(dest); } catch {} }
    try { unlinkSync(journalPath); } catch {}
    throw err;
  } finally {
    if (!crashed) rmSync(stageDir, { recursive: true, force: true });
  }
  return { createdAt: bundle.created_at, restoredImages: imagesRoot ? bundle.images.length : 0 };
}

export function parseArgs(argv) {
  const args = {};
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (!arg.startsWith("--")) throw new Error(`unexpected argument: ${arg}`);
    const key = arg.slice(2);
    const value = argv[i + 1];
    if (value === undefined || value.startsWith("--")) {
      throw new Error(`missing value for --${key}`);
    }
    args[key] = value;
    i += 1;
  }
  return args;
}

export function fileSize(path) {
  return statSync(path).size;
}
