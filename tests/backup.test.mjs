import assert from "node:assert/strict";
import { mkdtempSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import test from "node:test";

import { createBackup, decryptBuffer, restoreBackup } from "../scripts/backup-lib.mjs";

const PASSPHRASE = "test-only-passphrase-0123456789";

function makeDummyDb(path) {
  const db = new DatabaseSync(path);
  for (const file of ["0001_init.sql", "0002_login_attempts.sql", "0003_app_state.sql"]) {
    db.exec(readFileSync(new URL(`../migrations/${file}`, import.meta.url), "utf8"));
  }
  db.prepare(
    "INSERT INTO users (id, email, password_hash, display_name, role, created_at, updated_at) VALUES (?, ?, ?, ?, 'admin', ?, ?)",
  ).run("u1", "dummy@example.test", "dummy-hash", "ダミー管理者", "2026-12-25T00:00:00Z", "2026-12-25T00:00:00Z");
  db.prepare(
    "INSERT INTO scripts (id, author_id, title, genre, cast_count, status, created_at, updated_at) VALUES (?, 'u1', ?, 'コメディ', 2, 'published', ?, ?)",
  ).run("s1", "ダミー台本 '引用符' 含む", "2026-12-25T00:00:00Z", "2026-12-25T00:00:00Z");
  db.prepare(
    "INSERT INTO characters (id, owner_id, name, created_at, updated_at) VALUES ('c1', 'u1', '主人公', ?, ?)",
  ).run("2026-12-25T00:00:00Z", "2026-12-25T00:00:00Z");
  db.close();
}

function snapshot(path) {
  const db = new DatabaseSync(path, { readOnly: true });
  try {
    const tables = db
      .prepare("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name")
      .all()
      .map((r) => r.name);
    const data = {};
    for (const table of tables) {
      data[table] = db.prepare(`SELECT * FROM ${JSON.stringify(table)} ORDER BY rowid`).all();
    }
    return data;
  } finally {
    db.close();
  }
}

test("backup -> encrypt -> decrypt -> restore reproduces the database and images", () => {
  const dir = mkdtempSync(join(tmpdir(), "script-box-backup-"));
  try {
    const dbPath = join(dir, "source.db");
    makeDummyDb(dbPath);
    const imagesDir = join(dir, "images");
    mkdirSync(join(imagesDir, "nested"), { recursive: true });
    writeFileSync(join(imagesDir, "nested", "dummy.png"), Buffer.from([0x89, 0x50, 0x4e, 0x47, 1, 2, 3]));

    const encrypted = createBackup({ sqlitePath: dbPath, imagesDir, passphrase: PASSPHRASE });
    // Plaintext (including dummy personal data) must not appear in the file.
    assert.equal(encrypted.includes(Buffer.from("dummy@example.test")), false);
    assert.equal(encrypted.includes(Buffer.from("ダミー台本")), false);

    const restoredDb = join(dir, "restored.db");
    const restoredImages = join(dir, "restored-images");
    const result = restoreBackup({
      data: encrypted,
      passphrase: PASSPHRASE,
      sqlitePath: restoredDb,
      imagesDir: restoredImages,
    });
    assert.equal(result.restoredImages, 1);
    assert.deepEqual(snapshot(restoredDb), snapshot(dbPath));
    assert.deepEqual(
      readFileSync(join(restoredImages, "nested", "dummy.png")),
      Buffer.from([0x89, 0x50, 0x4e, 0x47, 1, 2, 3]),
    );
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("wrong passphrase and tampered ciphertext are rejected", () => {
  const encrypted = createBackup({
    sqlText: "CREATE TABLE t (id INTEGER);\nINSERT INTO t VALUES (1);\n",
    passphrase: PASSPHRASE,
  });
  assert.throws(
    () => decryptBuffer(encrypted, "wrong-passphrase-0123456789"),
    /decryption failed/,
  );
  const tampered = Buffer.from(encrypted);
  tampered[tampered.length - 20] ^= 0xff;
  assert.throws(() => decryptBuffer(tampered, PASSPHRASE), /decryption failed/);
  assert.throws(() => decryptBuffer(Buffer.from("not a backup"), PASSPHRASE), /bad magic/);
  assert.throws(
    () => createBackup({ sqlText: "SELECT 1;", passphrase: "short" }),
    /at least 16 characters/,
  );
});

test("restore refuses to overwrite existing files", () => {
  const dir = mkdtempSync(join(tmpdir(), "script-box-backup-"));
  try {
    const encrypted = createBackup({ sqlText: "CREATE TABLE t (id INTEGER);\n", passphrase: PASSPHRASE });
    const existing = join(dir, "existing.db");
    writeFileSync(existing, "keep me");
    assert.throws(
      () => restoreBackup({ data: encrypted, passphrase: PASSPHRASE, sqlitePath: existing }),
      /refusing to overwrite/,
    );
    assert.equal(readFileSync(existing, "utf8"), "keep me");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

import { encryptBuffer, writeBackupFile } from "../scripts/backup-lib.mjs";
import { existsSync, symlinkSync } from "node:fs";

function mutateHeader(encrypted, mutate) {
  const text = encrypted.toString("utf8", 0, 4096);
  const headerEnd = text.indexOf("\n", 6);
  const header = JSON.parse(text.slice(6, headerEnd));
  mutate(header);
  return Buffer.concat([
    Buffer.from("SBKB1\n" + JSON.stringify(header) + "\n", "utf8"),
    encrypted.subarray(Buffer.byteLength(text.slice(0, headerEnd + 1), "utf8")),
  ]);
}

test("header tampering and invalid KDF/salt/IV parameters are rejected", () => {
  const encrypted = encryptBuffer(Buffer.from("hello"), PASSPHRASE);
  // Allowlist: any scrypt parameter set other than the pinned v2 set is
  // rejected before key derivation, even if it is in a plausible range.
  assert.throws(() => decryptBuffer(mutateHeader(encrypted, (h) => { h.kdf_params.N = 32768; }), PASSPHRASE), /allowlist/);
  assert.throws(() => decryptBuffer(mutateHeader(encrypted, (h) => { h.kdf_params.N = 131072; }), PASSPHRASE), /allowlist/);
  assert.throws(() => decryptBuffer(mutateHeader(encrypted, (h) => { h.kdf_params.p = 2; }), PASSPHRASE), /allowlist/);
  assert.throws(() => decryptBuffer(mutateHeader(encrypted, (h) => { h.created_at = "2026-01-01T00:00:00.000Z"; }), PASSPHRASE), /decryption failed/);
  // Strict validation: out-of-range / malformed values rejected before KDF.
  for (const mutate of [
    (h) => { h.kdf_params.N = 1000; },
    (h) => { h.kdf_params.N = 2 ** 30; },
    (h) => { h.kdf_params.r = 1; },
    (h) => { h.kdf_params.p = 99; },
    (h) => { h.salt = Buffer.alloc(8).toString("base64"); },
    (h) => { h.iv = Buffer.alloc(16).toString("base64"); },
    (h) => { h.salt = "!!!not-base64!!!"; },
    (h) => { h.plaintext_sha256 = "xyz"; },
    (h) => { h.extra = 1; },
    (h) => { delete h.iv; },
  ]) {
    assert.throws(() => decryptBuffer(mutateHeader(encrypted, mutate), PASSPHRASE), /invalid backup header|unsupported/);
  }
});

test("restore refuses symlink escape and leaves no partial output on failure", () => {
  const dir = mkdtempSync(join(tmpdir(), "script-box-backup-"));
  try {
    const outside = join(dir, "outside");
    mkdirSync(outside);
    const imagesDir = join(dir, "images");
    mkdirSync(imagesDir);
    symlinkSync(outside, join(imagesDir, "link"));
    const srcImages = join(dir, "src-images");
    mkdirSync(join(srcImages, "link"), { recursive: true });
    writeFileSync(join(srcImages, "link", "evil.png"), "evil");
    const encrypted = createBackup({ sqlText: "CREATE TABLE t (id INTEGER);\n", imagesDir: srcImages, passphrase: PASSPHRASE });
    const dbPath = join(dir, "restored.db");
    assert.throws(
      () => restoreBackup({ data: encrypted, passphrase: PASSPHRASE, sqlitePath: dbPath, imagesDir }),
      /symbolic link/,
    );
    assert.equal(existsSync(join(outside, "evil.png")), false);
    assert.equal(existsSync(dbPath), false);

    // Bad SQL: staging fails, no database file is left behind.
    const bad = createBackup({ sqlText: "THIS IS NOT SQL;", passphrase: PASSPHRASE });
    assert.throws(() => restoreBackup({ data: bad, passphrase: PASSPHRASE, sqlitePath: dbPath }));
    assert.equal(existsSync(dbPath), false);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("backup file creation is exclusive and cleans up partial files", () => {
  const dir = mkdtempSync(join(tmpdir(), "script-box-backup-"));
  try {
    const out = join(dir, "backup.enc");
    writeBackupFile(out, Buffer.from("data"));
    assert.throws(() => writeBackupFile(out, Buffer.from("other")), /refusing to overwrite/);
    assert.equal(readFileSync(out, "utf8"), "data");
    // A directory at the target path is refused and left untouched.
    const blocked = join(dir, "blocked.enc");
    mkdirSync(blocked);
    assert.throws(() => writeBackupFile(blocked, Buffer.from("data")), /refusing to overwrite/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

import { readdirSync, statSync } from "node:fs";
import { createAgeBackup, recoverRestoreJournals, restoreAgeBackup } from "../scripts/backup-lib.mjs";

test("interrupted restore is rolled back from the journal on the next run", () => {
  const dir = mkdtempSync(join(tmpdir(), "script-box-backup-"));
  try {
    const srcImages = join(dir, "src-images");
    mkdirSync(srcImages, { recursive: true });
    writeFileSync(join(srcImages, "a.png"), "a");
    writeFileSync(join(srcImages, "b.png"), "b");
    const encrypted = createBackup({ sqlText: "CREATE TABLE t (id INTEGER);\n", imagesDir: srcImages, passphrase: PASSPHRASE });
    const dbPath = join(dir, "restored.db");
    const imagesDir = join(dir, "images");
    // Simulate a hard process stop after the first file is committed.
    const crash = new Error("simulated crash");
    crash.simulateCrash = true;
    assert.throws(
      () => restoreBackup({
        data: encrypted, passphrase: PASSPHRASE, sqlitePath: dbPath, imagesDir,
        hooks: { afterCommit: (count) => { if (count === 1) throw crash; } },
      }),
      /simulated crash/,
    );
    // The first committed file and the journal remain, as after a kill.
    assert.equal(existsSync(dbPath), true);
    assert.equal(readdirSync(dir).some((e) => e.startsWith(".script-box-restore-journal-")), true);
    // Recovery rolls the partial restore back.
    assert.equal(recoverRestoreJournals(dir), 1);
    assert.equal(existsSync(dbPath), false);
    assert.equal(readdirSync(dir).some((e) => e.startsWith(".script-box-restore-")), false);
    // A fresh restore then succeeds.
    const result = restoreBackup({ data: encrypted, passphrase: PASSPHRASE, sqlitePath: dbPath, imagesDir });
    assert.equal(result.restoredImages, 2);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("restore works across filesystems (hard-link fallback) and via copy commit", () => {
  const dir = mkdtempSync(join(tmpdir(), "script-box-backup-"));
  const shm = "/dev/shm";
  const crossDir = existsSync(shm) && statSync(shm).dev !== statSync(dir).dev
    ? mkdtempSync(join(shm, "script-box-backup-"))
    : null;
  try {
    const srcImages = join(dir, "src-images");
    mkdirSync(srcImages, { recursive: true });
    writeFileSync(join(srcImages, "a.png"), "cross-fs");
    const encrypted = createBackup({ sqlText: "CREATE TABLE t (id INTEGER);\n", imagesDir: srcImages, passphrase: PASSPHRASE });
    // Images land on a different filesystem than the staging directory:
    // link() fails with EXDEV and the exclusive-copy fallback must engage.
    const imagesDir = join(crossDir ?? dir, "images");
    const result = restoreBackup({
      data: encrypted, passphrase: PASSPHRASE,
      sqlitePath: join(dir, "restored.db"), imagesDir,
    });
    assert.equal(result.restoredImages, 1);
    assert.equal(readFileSync(join(imagesDir, "a.png"), "utf8"), "cross-fs");
    // Explicit copy commit (filesystems without hard links) also works and
    // still refuses to overwrite.
    const db2 = join(dir, "restored2.db");
    restoreBackup({ data: encrypted, passphrase: PASSPHRASE, sqlitePath: db2, commitViaCopy: true });
    assert.equal(existsSync(db2), true);
    assert.throws(
      () => restoreBackup({ data: encrypted, passphrase: PASSPHRASE, sqlitePath: db2, commitViaCopy: true }),
      /refusing to overwrite/,
    );
  } finally {
    rmSync(dir, { recursive: true, force: true });
    if (crossDir) rmSync(crossDir, { recursive: true, force: true });
  }
});

test("age public-key backup round-trips and rejects a wrong identity", async () => {
  const age = await import("age-encryption");
  const identity = await age.generateIdentity();
  const recipient = await age.identityToRecipient(identity);
  const dir = mkdtempSync(join(tmpdir(), "script-box-backup-"));
  try {
    const dbPath = join(dir, "source.db");
    makeDummyDb(dbPath);
    const encrypted = await createAgeBackup({ sqlitePath: dbPath, recipient });
    assert.equal(encrypted.includes(Buffer.from("dummy@example.test")), false);
    const restoredDb = join(dir, "restored.db");
    await restoreAgeBackup({ data: encrypted, identity, sqlitePath: restoredDb });
    assert.deepEqual(snapshot(restoredDb), snapshot(dbPath));
    const otherIdentity = await age.generateIdentity();
    await assert.rejects(
      () => restoreAgeBackup({ data: encrypted, identity: otherIdentity, sqlitePath: join(dir, "nope.db") }),
      /age decryption failed/,
    );
    await assert.rejects(() => createAgeBackup({ sqlText: "SELECT 1;", recipient: "not-a-key" }), /age recipient/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
