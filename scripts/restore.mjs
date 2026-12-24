#!/usr/bin/env node
// Restore an encrypted backup bundle. See docs/backup.md.
//
// Usage:
//   BACKUP_PASSPHRASE=... node scripts/restore.mjs --in <file.enc> --sqlite <new-db-file> [--images-dir <dir>]
//   BACKUP_PASSPHRASE=... node scripts/restore.mjs --in <file.enc> --sql-out <dump.sql> [--images-dir <dir>]
//
// Existing files are never overwritten. To restore into remote D1, write the
// SQL out with --sql-out and import it into an empty database with:
//   npx wrangler d1 execute script-box --remote --file=<dump.sql>

import { readFileSync } from "node:fs";
import { parseArgs, restoreBackup } from "./backup-lib.mjs";

const args = parseArgs(process.argv.slice(2));
if (!args.in || (!args.sqlite && !args["sql-out"])) {
  console.error(
    "usage: restore.mjs --in <file.enc> (--sqlite <new-db-file> | --sql-out <dump.sql>) [--images-dir <dir>]",
  );
  process.exit(2);
}

const result = restoreBackup({
  data: readFileSync(args.in),
  passphrase: process.env.BACKUP_PASSPHRASE,
  sqlitePath: args.sqlite,
  sqlOutPath: args["sql-out"],
  imagesDir: args["images-dir"],
});
console.log(
  `restore complete: backup created at ${result.createdAt}, images restored: ${result.restoredImages}`,
);
