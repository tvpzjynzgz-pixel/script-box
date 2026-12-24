#!/usr/bin/env node
// Create an encrypted backup bundle. See docs/backup.md.
//
// Usage (age public key, preferred: no secret in the backup environment):
//   node scripts/backup.mjs --recipient age1... --sqlite <db-file> --out <file.age> [--images-dir <dir>]
//   node scripts/backup.mjs --recipient age1... --sql <dump.sql>  --out <file.age> [--images-dir <dir>]
// Usage (legacy passphrase format):
//   BACKUP_PASSPHRASE=... node scripts/backup.mjs --sqlite <db-file> --out <file.enc> [--images-dir <dir>]
//
// For the remote D1 database, first export SQL with wrangler, e.g.:
//   npx wrangler d1 export script-box --remote --output=./database.sql
// then pass that file via --sql. The plaintext dump must be deleted after
// the encrypted backup is created; never upload the plaintext anywhere.

import { readFileSync } from "node:fs";
import { createAgeBackup, createBackup, parseArgs, writeBackupFile } from "./backup-lib.mjs";

const args = parseArgs(process.argv.slice(2));
if (!args.out || (!args.sqlite && !args.sql)) {
  console.error(
    "usage: backup.mjs (--recipient age1... | BACKUP_PASSPHRASE=...) (--sqlite <db-file> | --sql <dump.sql>) --out <file> [--images-dir <dir>]",
  );
  process.exit(2);
}
const input = {
  sqlitePath: args.sqlite,
  sqlText: args.sql ? readFileSync(args.sql, "utf8") : undefined,
  imagesDir: args["images-dir"],
};
const data = args.recipient
  ? await createAgeBackup({ ...input, recipient: args.recipient })
  : createBackup({ ...input, passphrase: process.env.BACKUP_PASSPHRASE });
writeBackupFile(args.out, data);
console.log(`backup written: ${args.out} (${data.length} bytes)`);
