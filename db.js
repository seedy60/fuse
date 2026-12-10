const Database = require("better-sqlite3");
const path = require("path");

const db = new Database(path.join(__dirname, "fuse.db"));

db.pragma("journal_mode = WAL");
db.pragma("foreign_keys = ON");

db.exec(`
  CREATE TABLE IF NOT EXISTS fuses (
    id            TEXT PRIMARY KEY,
    original_name TEXT NOT NULL,
    file_path     TEXT NOT NULL,
    size          INTEGER NOT NULL,
    password_hash TEXT,
    max_downloads INTEGER,
    download_count INTEGER NOT NULL DEFAULT 0,
    expires_at    TEXT,
    created_at    TEXT NOT NULL DEFAULT (datetime('now')),
    blown         INTEGER NOT NULL DEFAULT 0,
    owner_token_hash TEXT,
    claim_code_hash TEXT,
    claim_required INTEGER NOT NULL DEFAULT 1,
    claimed       INTEGER NOT NULL DEFAULT 0,
    claimed_at    TEXT
  )
`);

function ensureColumn(columnName, definition) {
  const columns = db.prepare("PRAGMA table_info(fuses)").all();
  const exists = columns.some(function (col) {
    return col.name === columnName;
  });
  if (!exists) {
    db.exec(`ALTER TABLE fuses ADD COLUMN ${definition}`);
  }
}

ensureColumn("owner_token_hash", "owner_token_hash TEXT");
ensureColumn("claim_code_hash", "claim_code_hash TEXT");
ensureColumn("claim_required", "claim_required INTEGER NOT NULL DEFAULT 1");
ensureColumn("claimed", "claimed INTEGER NOT NULL DEFAULT 0");
ensureColumn("claimed_at", "claimed_at TEXT");

// Optional accounts. A fuse can belong to an account (account_id) or stay
// anonymous (NULL). Accounts store one-way values only: a peppered HMAC for the
// login lookup and an argon2id hash for the check. The account number is never
// stored.
ensureColumn("account_id", "account_id TEXT");
// A client-encrypted vault entry ({key, ownerToken, name, url}) that the server
// stores and cannot read. NULL for anonymous fuses and for fuses made before the
// vault existed.
ensureColumn("vault_blob", "vault_blob TEXT");

// Older rows may hold an expiry value SQLite cannot parse. Treat those as "no
// expiry" once: the download guard compares datetime(expires_at), which is NULL
// for such a value, so they would fail every reservation and be blown on first
// access.
db.exec(`
  UPDATE fuses
  SET expires_at = NULL
  WHERE expires_at IS NOT NULL AND datetime(expires_at) IS NULL
`);

// Rows written before claim codes existed have claim_required = 1 (the column
// default) and no code hash, so nobody could ever unlock them. Mark them claimed
// once. The download route also treats a missing hash as claimed.
db.exec(`
  UPDATE fuses
  SET claimed = 1, claimed_at = COALESCE(claimed_at, datetime('now'))
  WHERE claimed = 0 AND claim_code_hash IS NULL
`);

db.exec(`
  CREATE TABLE IF NOT EXISTS accounts (
    id          TEXT PRIMARY KEY,
    lookup_hash TEXT NOT NULL UNIQUE,
    verify_hash TEXT NOT NULL,
    created_at  TEXT NOT NULL DEFAULT (datetime('now'))
  )
`);

db.exec("CREATE INDEX IF NOT EXISTS idx_fuses_account ON fuses(account_id)");

// Account sessions are signed tokens, not rows, so a logout has to remember the
// one token it must refuse until that token would have expired anyway. Only
// logged-out tokens are stored, keyed by an unsalted hash of the token.
db.exec(`
  CREATE TABLE IF NOT EXISTS revoked_sessions (
    token_hash TEXT PRIMARY KEY,
    expires_at INTEGER NOT NULL
  )
`);

const revokeSession = db.prepare(
  "INSERT OR REPLACE INTO revoked_sessions (token_hash, expires_at) VALUES (?, ?)",
);

const isSessionRevoked = db.prepare(
  "SELECT 1 AS revoked FROM revoked_sessions WHERE token_hash = ? AND expires_at > ?",
);

const pruneRevokedSessions = db.prepare("DELETE FROM revoked_sessions WHERE expires_at <= ?");

const insert = db.prepare(`
  INSERT INTO fuses (
    id,
    original_name,
    file_path,
    size,
    password_hash,
    max_downloads,
    expires_at,
    owner_token_hash,
    claim_code_hash,
    claim_required,
    claimed
  )
  VALUES (
    @id,
    @originalName,
    @filePath,
    @size,
    @passwordHash,
    @maxDownloads,
    @expiresAt,
    @ownerTokenHash,
    @claimCodeHash,
    @claimRequired,
    @claimed
  )
`);

const getById = db.prepare("SELECT * FROM fuses WHERE id = ?");

// Takes a download slot in one statement. changes = 1 only when the fuse is live,
// unexpired and below its limit, so two downloads cannot pass maxDownloads
// together. Callers must branch on the result.
const reserveDownloadSlot = db.prepare(`
  UPDATE fuses
  SET download_count = download_count + 1
  WHERE id = ?
    AND blown = 0
    AND (
      expires_at IS NULL
      OR datetime(expires_at) IS NULL
      OR datetime(expires_at) > datetime('now')
    )
    AND (max_downloads IS NULL OR download_count < max_downloads)
`);

// Bytes on disk for stored fuses, used with the in-progress chunk sessions to
// enforce the total storage budget. Every row counts, blown ones included: a row
// exists only while its file may still be on disk, because cleanupFuse,
// endDownload and sweepBlownFuses delete a row only after the unlink succeeds. A
// blown fuse with a stalled download therefore still holds its bytes in the sum.
const getLiveSize = db.prepare("SELECT COALESCE(SUM(size), 0) AS total FROM fuses");

const blowFuse = db.prepare("UPDATE fuses SET blown = 1 WHERE id = ?");

const markClaimed = db.prepare(`
  UPDATE fuses
  SET claimed = 1, claimed_at = datetime('now'), claim_code_hash = NULL
  WHERE id = ?
`);

const getExpired = db.prepare(`
  SELECT * FROM fuses
  WHERE blown = 0
    AND (
      (expires_at IS NOT NULL AND datetime(expires_at) <= datetime('now'))
      OR (max_downloads IS NOT NULL AND download_count >= max_downloads)
    )
`);

const getAll = db.prepare("SELECT * FROM fuses WHERE blown = 0");

// Rows already blown whose file may still be on disk, so a cleanup pass after a
// restart finishes the unlink the previous process did not get to.
const getBlown = db.prepare("SELECT * FROM fuses WHERE blown = 1");

const deleteById = db.prepare("DELETE FROM fuses WHERE id = ?");

// --- Accounts ---

const insertAccount = db.prepare(`
  INSERT INTO accounts (id, lookup_hash, verify_hash)
  VALUES (@id, @lookupHash, @verifyHash)
`);

const getAccountByLookup = db.prepare("SELECT * FROM accounts WHERE lookup_hash = ?");

const getAccountById = db.prepare("SELECT * FROM accounts WHERE id = ?");

const deleteAccount = db.prepare("DELETE FROM accounts WHERE id = ?");

// Links a stored fuse to an account. Kept apart from `insert` so the anonymous
// upload path stays as it is.
const setFuseAccount = db.prepare("UPDATE fuses SET account_id = ? WHERE id = ?");

// Stores a client-encrypted vault entry, scoped to the owning account.
const setFuseVault = db.prepare("UPDATE fuses SET vault_blob = ? WHERE id = ? AND account_id = ?");

// Live fuses for the dashboard, newest first. Rows that have expired but are not
// purged yet are filtered by the server with the same check downloads use.
const getActiveFusesByAccount = db.prepare(`
  SELECT * FROM fuses
  WHERE account_id = ? AND blown = 0
  ORDER BY created_at DESC
`);

// Every fuse for an account, used when wiping the account (unlink files first).
const getFusesByAccount = db.prepare("SELECT * FROM fuses WHERE account_id = ?");

const getFuseByIdAndAccount = db.prepare("SELECT * FROM fuses WHERE id = ? AND account_id = ?");


module.exports = {
  db,
  insert,
  getById,
  reserveDownloadSlot,
  getLiveSize,
  blowFuse,
  markClaimed,
  getExpired,
  getAll,
  getBlown,
  deleteById,
  insertAccount,
  getAccountByLookup,
  getAccountById,
  deleteAccount,
  setFuseAccount,
  setFuseVault,
  getActiveFusesByAccount,
  getFusesByAccount,
  getFuseByIdAndAccount,
  revokeSession,
  isSessionRevoked,
  pruneRevokedSessions,
};
