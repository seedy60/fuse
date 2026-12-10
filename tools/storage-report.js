#!/usr/bin/env node
// Reports the storage budget the server enforces, and can remove rows whose file
// is gone. A fuse whose file is missing can never be downloaded again, but its
// size keeps counting against the budget while its row exists, so the budget can
// read as full while the disk has room.
//
// Usage:
//   node tools/storage-report.js                   # report only, changes nothing
//   node tools/storage-report.js --apply           # delete the rows whose file is gone
//   node tools/storage-report.js --apply --force   # also when no file is left at all
//
// --apply writes the deleted rows to storage-report-deleted-<time>.json first.
//
// The database handle is opened here and closed before the process ends. Node
// must not exit while better-sqlite3 statements are still alive, or the module
// aborts during teardown.

const path = require("path");
const fs = require("fs");

const ROOT = path.join(__dirname, "..");
require("dotenv").config({ path: path.join(ROOT, ".env") });

const Database = require("better-sqlite3");

const dbPath = path.join(ROOT, "fuse.db");
const UPLOAD_DIR = process.env.FUSE_UPLOAD_DIR
  ? path.resolve(ROOT, process.env.FUSE_UPLOAD_DIR)
  : path.join(ROOT, "uploads");
// Same default as the server: 10 GiB, and 0 removes the ceiling.
const parsedBudget = Number.parseInt(process.env.FUSE_MAX_TOTAL_STORAGE_BYTES, 10);
const BUDGET = Number.isFinite(parsedBudget) && parsedBudget >= 0 ? parsedBudget : 10 * 1024 * 1024 * 1024;
const apply = process.argv.includes("--apply");
const force = process.argv.includes("--force");

function formatBytes(bytes) {
  if (bytes < 1024) return bytes + " B";
  if (bytes < 1048576) return (bytes / 1024).toFixed(1) + " KB";
  if (bytes < 1073741824) return (bytes / 1048576).toFixed(1) + " MB";
  return (bytes / 1073741824).toFixed(2) + " GB";
}

// Rows hold the path the server wrote, which can be relative to the folder the
// server runs from. Resolve those against the repository folder, as the server
// does.
function resolveStoredPath(filePath) {
  return path.isAbsolute(filePath) ? filePath : path.resolve(ROOT, filePath);
}

function dirBytes(dir) {
  let total = 0;
  const stack = [dir];
  while (stack.length) {
    const current = stack.pop();
    let entries;
    try {
      entries = fs.readdirSync(current, { withFileTypes: true });
    } catch (_) {
      continue;
    }
    for (const entry of entries) {
      const full = path.join(current, entry.name);
      if (entry.isDirectory()) {
        stack.push(full);
      } else {
        try {
          total += fs.statSync(full).size;
        } catch (_) {
          // A file that vanishes mid-scan adds nothing.
        }
      }
    }
  }
  return total;
}

function report(db) {
  const rows = db.prepare("SELECT id, file_path, size FROM fuses").all();
  const missing = rows.filter((row) => !fs.existsSync(resolveStoredPath(row.file_path)));
  const storedBytes = rows.reduce((sum, row) => sum + Number(row.size || 0), 0);
  const missingBytes = missing.reduce((sum, row) => sum + Number(row.size || 0), 0);

  console.log("Fuse storage report");
  console.log("  database: " + dbPath);
  console.log("  upload folder: " + UPLOAD_DIR + (fs.existsSync(UPLOAD_DIR) ? "" : " (does not exist)"));
  console.log("  budget: " + (BUDGET > 0 ? formatBytes(BUDGET) : "no ceiling") + " (FUSE_MAX_TOTAL_STORAGE_BYTES)");
  console.log("  stored rows: " + rows.length + " (" + formatBytes(storedBytes) + " counted)");
  console.log("  rows whose file is gone: " + missing.length + " (" + formatBytes(missingBytes) + " counted)");
  console.log("  bytes on disk in the upload folder: " + formatBytes(dirBytes(UPLOAD_DIR)));
  missing.slice(0, 3).forEach((row) => console.log("  missing: " + resolveStoredPath(row.file_path)));

  return { rows, missing, missingBytes, storedBytes };
}

function main() {
  if (!fs.existsSync(dbPath)) {
    console.error("No database at " + dbPath + ". Run this from the folder the server runs from.");
    return 1;
  }

  const db = new Database(dbPath, apply ? {} : { readonly: true });
  try {
    const summary = report(db);

    if (!apply) {
      if (summary.missing.length) {
        console.log("");
        console.log("Run with --apply to delete the rows whose file is gone.");
      }
      return 0;
    }

    // A missing upload folder makes every file look gone, which would delete
    // every row. Refuse instead of emptying the table after a wrong path or an
    // unmounted disk.
    if (summary.missing.length && !fs.existsSync(UPLOAD_DIR)) {
      console.error("");
      console.error("Refusing to delete: the upload folder does not exist, so every file looks missing.");
      console.error("Check FUSE_UPLOAD_DIR and the disk first.");
      return 1;
    }

    // An empty folder that does exist makes the same picture. Deleting every
    // share link is irreversible, so it needs the explicit --force.
    if (summary.missing.length === summary.rows.length && summary.missing.length > 0 && !force) {
      console.error("");
      console.error("Refusing to delete every row: none of the stored files are on disk.");
      console.error("Check the upload folder first. If the files really are gone, run with --force.");
      return 1;
    }

    const backupPath = path.join(ROOT, "storage-report-deleted-" + Date.now() + ".json");
    fs.writeFileSync(backupPath, JSON.stringify(summary.missing, null, 2));
    console.log("Saved the deleted rows to " + backupPath);

    const removeRow = db.prepare("DELETE FROM fuses WHERE id = ?");
    const removeMissing = db.transaction((ids) => {
      for (const id of ids) removeRow.run(id);
    });
    removeMissing(summary.missing.map((row) => row.id));

    const remainingBytes = summary.storedBytes - summary.missingBytes;
    console.log("");
    console.log("Deleted " + summary.missing.length + " rows and freed " + formatBytes(summary.missingBytes) + " from the budget.");
    console.log(
      "Budget now: " + formatBytes(remainingBytes) + " of " + (BUDGET > 0 ? formatBytes(BUDGET) : "no ceiling") + ".",
    );
    return 0;
  } finally {
    db.close();
  }
}

process.exitCode = main();
