// Backup bundle creation, encryption, and restore helpers.
//
// Encryption uses only Node.js built-in, standard primitives:
//   - Key derivation: scrypt (RFC 7914) with a random 16-byte salt
//   - Cipher: AES-256-GCM (authenticated encryption) with a random 12-byte IV
// The container format is a small JSON header followed by ciphertext:
//   "SBKB1\n" + <header JSON> + "\n" + <ciphertext || 16-byte GCM tag>
// The header records the KDF parameters and the SHA-256 of the plaintext so
// restore can verify integrity in addition to the GCM authentication tag.
// No passphrase or key material is ever written to the backup file.

import { createCipheriv, createDecipheriv, createHash, randomBytes, scryptSync, timingSafeEqual } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, readdirSync, statSync, writeFileSync } from "node:fs";
import { dirname, join, relative, resolve, sep } from "node:path";
import { DatabaseSync } from "node:sqlite";

const MAGIC = "SBKB1\n";
const SCRYPT_PARAMS = { N: 65536, r: 8, p: 1, maxmem: 128 * 1024 * 1024 };
const MIN_PASSPHRASE_LENGTH = 16;

function requirePassphrase(passphrase) {
  if (!passphrase || passphrase.length < MIN_PASSPHRASE_LENGTH) {
    throw new Error(
      `BACKUP_PASSPHRASE must be set and at least ${MIN_PASSPHRASE_LENGTH} characters long`,
    );
  }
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
  const cipher = createCipheriv("aes-256-gcm", key, iv);
  const ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  const tag = cipher.getAuthTag();
  const header = {
    format: "script-box-backup",
    version: 1,
    cipher: "aes-256-gcm",
    kdf: "scrypt",
    kdf_params: { N: SCRYPT_PARAMS.N, r: SCRYPT_PARAMS.r, p: SCRYPT_PARAMS.p },
    salt: salt.toString("base64"),
    iv: iv.toString("base64"),
    plaintext_sha256: createHash("sha256").update(plaintext).digest("hex"),
    created_at: new Date().toISOString(),
  };
  return Buffer.concat([
    Buffer.from(MAGIC + JSON.stringify(header) + "\n", "utf8"),
    ciphertext,
    tag,
  ]);
}

export function decryptBuffer(data, passphrase) {
  requirePassphrase(passphrase);
  const text = data.toString("utf8", 0, Math.min(data.length, 8192));
  if (!text.startsWith(MAGIC)) {
    throw new Error("not a script-box backup file (bad magic)");
  }
  const headerEnd = text.indexOf("\n", MAGIC.length);
  if (headerEnd === -1) throw new Error("corrupt backup file (missing header)");
  const header = JSON.parse(text.slice(MAGIC.length, headerEnd));
  if (header.format !== "script-box-backup" || header.version !== 1) {
    throw new Error(`unsupported backup format: ${header.format} v${header.version}`);
  }
  if (header.cipher !== "aes-256-gcm" || header.kdf !== "scrypt") {
    throw new Error(`unsupported cipher/kdf: ${header.cipher}/${header.kdf}`);
  }
  const body = data.subarray(Buffer.byteLength(text.slice(0, headerEnd + 1), "utf8"));
  if (body.length < 16) throw new Error("corrupt backup file (too short)");
  const ciphertext = body.subarray(0, body.length - 16);
  const tag = body.subarray(body.length - 16);
  const key = deriveKey(
    passphrase,
    Buffer.from(header.salt, "base64"),
    header.kdf_params,
  );
  const decipher = createDecipheriv("aes-256-gcm", key, Buffer.from(header.iv, "base64"));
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
export function createBackup({ sqlitePath, sqlText, imagesDir, passphrase }) {
  if (Boolean(sqlitePath) === Boolean(sqlText)) {
    throw new Error("specify exactly one of sqlitePath or sqlText");
  }
  const bundle = {
    version: 1,
    created_at: new Date().toISOString(),
    database_sql: sqlitePath ? dumpSqlite(sqlitePath) : sqlText,
    images: imagesDir ? collectImages(imagesDir) : [],
  };
  return encryptBuffer(Buffer.from(JSON.stringify(bundle), "utf8"), passphrase);
}

// Decrypt a backup bundle and restore it.
// Refuses to overwrite an existing database file or image file.
export function restoreBackup({ data, passphrase, sqlitePath, sqlOutPath, imagesDir }) {
  const { plaintext, header } = decryptBuffer(data, passphrase);
  const bundle = JSON.parse(plaintext.toString("utf8"));
  if (bundle.version !== 1 || typeof bundle.database_sql !== "string") {
    throw new Error("unsupported backup bundle contents");
  }
  if (sqlitePath) {
    if (existsSync(sqlitePath)) {
      throw new Error(`refusing to overwrite existing file: ${sqlitePath}`);
    }
    mkdirSync(dirname(resolve(sqlitePath)), { recursive: true });
    const db = new DatabaseSync(sqlitePath);
    try {
      db.exec(bundle.database_sql);
    } finally {
      db.close();
    }
  }
  if (sqlOutPath) {
    if (existsSync(sqlOutPath)) {
      throw new Error(`refusing to overwrite existing file: ${sqlOutPath}`);
    }
    mkdirSync(dirname(resolve(sqlOutPath)), { recursive: true });
    writeFileSync(sqlOutPath, bundle.database_sql);
  }
  let restoredImages = 0;
  if (imagesDir && Array.isArray(bundle.images)) {
    for (const image of bundle.images) {
      const dest = resolve(imagesDir, image.key);
      if (!dest.startsWith(resolve(imagesDir) + sep)) {
        throw new Error(`unsafe image key in backup: ${image.key}`);
      }
      if (existsSync(dest)) {
        throw new Error(`refusing to overwrite existing file: ${dest}`);
      }
      mkdirSync(dirname(dest), { recursive: true });
      writeFileSync(dest, Buffer.from(image.content_base64, "base64"));
      restoredImages += 1;
    }
  }
  return { header, createdAt: bundle.created_at, restoredImages };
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
