#!/usr/bin/env node
// Create an encrypted backup bundle. See docs/backup.md.
//
// Usage:
//   BACKUP_PASSPHRASE=... node scripts/backup.mjs --sqlite <db-file> --out <file.enc> [--images-dir <dir>]
//   BACKUP_PASSPHRASE=... node scripts/backup.mjs --sql <dump.sql>  --out <file.enc> [--images-dir <dir>]
//
// For the remote D1 database, first export SQL with wrangler, e.g.:
//   npx wrangler d1 export script-box --remote --output=./database.sql
// then pass that file via --sql. The plaintext dump must be deleted after
// the encrypted backup is created; never upload the plaintext anywhere.

import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { createBackup, parseArgs } from "./backup-lib.mjs";

const args = parseArgs(process.argv.slice(2));
if (!args.out || (!args.sqlite && !args.sql)) {
  console.error(
    "usage: backup.mjs (--sqlite <db-file> | --sql <dump.sql>) --out <file.enc> [--images-dir <dir>]",
  );
  process.exit(2);
}
if (existsSync(args.out)) {
  console.error(`refusing to overwrite existing file: ${args.out}`);
  process.exit(1);
}

const data = createBackup({
  sqlitePath: args.sqlite,
  sqlText: args.sql ? readFileSync(args.sql, "utf8") : undefined,
  imagesDir: args["images-dir"],
  passphrase: process.env.BACKUP_PASSPHRASE,
});
writeFileSync(args.out, data);
console.log(`backup written: ${args.out} (${data.length} bytes)`);
