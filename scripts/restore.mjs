#!/usr/bin/env node
// Restore an encrypted backup bundle. See docs/backup.md.
//
// Usage (age identity, kept outside the automated environment):
//   AGE_IDENTITY=AGE-SECRET-KEY-... node scripts/restore.mjs --in <file.age> --sqlite <new-db-file> [--images-dir <dir>]
// Usage (legacy passphrase format):
//   BACKUP_PASSPHRASE=... node scripts/restore.mjs --in <file.enc> --sqlite <new-db-file> [--images-dir <dir>]
// Roll back an interrupted restore:
//   node scripts/restore.mjs --recover <directory>
//
// Existing files are never overwritten. To restore into remote D1, write the
// SQL out with --sql-out and import it into an empty database with:
//   npx wrangler d1 execute script-box --remote --file=<dump.sql>

import { readFileSync } from "node:fs";
import { parseArgs, recoverRestoreJournals, restoreAgeBackup, restoreBackup } from "./backup-lib.mjs";

const args = parseArgs(process.argv.slice(2));
if (args.recover) {
  const recovered = recoverRestoreJournals(args.recover);
  console.log(`recovered interrupted restores: ${recovered}`);
  process.exit(0);
}
if (!args.in || (!args.sqlite && !args["sql-out"])) {
  console.error(
    "usage: restore.mjs --in <file> (--sqlite <new-db-file> | --sql-out <dump.sql>) [--images-dir <dir>] [--copy-commit yes]",
  );
  process.exit(2);
}

const input = {
  data: readFileSync(args.in),
  sqlitePath: args.sqlite,
  sqlOutPath: args["sql-out"],
  imagesDir: args["images-dir"],
  commitViaCopy: args["copy-commit"] === "yes",
};
const result = process.env.AGE_IDENTITY
  ? await restoreAgeBackup({ ...input, identity: process.env.AGE_IDENTITY })
  : restoreBackup({ ...input, passphrase: process.env.BACKUP_PASSPHRASE });
console.log(
  `restore complete: backup created at ${result.createdAt}, images restored: ${result.restoredImages}`,
);
