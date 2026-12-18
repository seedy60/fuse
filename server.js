require("dotenv").config();

const express = require("express");
const multer = require("multer");
const path = require("path");
const fs = require("fs");
const https = require("https");
const http = require("http");
const crypto = require("crypto");
const argon2 = require("argon2");
const { nanoid } = require("nanoid");
const db = require("./db");

const PORT = parseInt(process.env.FUSE_PORT, 10) || 3000;
const MAX_FILE_SIZE = parseInt(process.env.FUSE_MAX_FILE_SIZE, 10) || 524288000;
const BASE_URL = (process.env.FUSE_BASE_URL || `http://localhost:${PORT}`)
  .replace(/\\(?=\/)/g, "")
  .replace(/\/+$/, "");
const INSTANCE_NAME = process.env.FUSE_INSTANCE_NAME || "Fuse";
// ML-KEM parameter set for new uploads. The browser does the encapsulation and
// keeps the private key in the share link, so the server only advertises this.
const KEM_ALGORITHM = parseKemAlgorithm(process.env.FUSE_KEM);
const KEM_ID_BY_ALGORITHM = { "ML-KEM-768": 1, "ML-KEM-1024": 2 };
const KEM_CIPHERTEXT_BYTES = { 1: 1088, 2: 1568 };
// The v3 header starts with "FUSE", a version byte, a chunk size, the KEM id
// and the ciphertext length. These fields are public format data, not key
// material, so the server can check them and still stay zero-knowledge.
const ENCRYPTED_HEADER_PREFIX_BYTES = 20;
const ENCRYPTED_MIN_CHUNK_SIZE = 1024;
const ENCRYPTED_MAX_CHUNK_SIZE = 16 * 1024 * 1024;
const ENCRYPTED_TAG_BYTES = 16;
// When true, the upload page refuses to start an upload in a browser without
// ML-KEM, and the server rejects any upload whose header is not a v3 file with
// the configured ML-KEM set. A changed browser script cannot bypass that check.
const KEM_REQUIRED = parseBoolean(process.env.FUSE_KEM_REQUIRED, false);
const BASE_PATH = normalizeBasePath(process.env.FUSE_BASE_PATH);
const UPLOAD_DIR = process.env.FUSE_UPLOAD_DIR || path.join(__dirname, "uploads");
const CHUNK_UPLOAD_DIR = path.join(UPLOAD_DIR, ".chunks");
const CLEANUP_INTERVAL = (parseInt(process.env.FUSE_CLEANUP_INTERVAL, 10) || 10) * 60 * 1000;
const TOKEN_PEPPER = process.env.FUSE_TOKEN_PEPPER || "";
// A password check is a 64 MiB argon2id verification. Wrong passwords get a
// per-address limit and a fuse-wide limit. The fuse-wide lock stops guessing
// across many addresses, and only the owner's token can reset it early.
const PASSWORD_WINDOW_MS = 15 * 60 * 1000;
const PASSWORD_BLOCK_MS = 30 * 60 * 1000;
const PASSWORD_MAX_ATTEMPTS = parseNonNegativeInteger(process.env.FUSE_PASSWORD_MAX_ATTEMPTS, 5) || 5;
const PASSWORD_FUSE_MAX_ATTEMPTS = parseNonNegativeInteger(process.env.FUSE_PASSWORD_FUSE_MAX_ATTEMPTS, 5);
const PASSWORD_FUSE_WINDOW_MS = (parseNonNegativeInteger(process.env.FUSE_PASSWORD_FUSE_WINDOW_MINUTES, 60) || 60) * 60 * 1000;
const PASSWORD_FUSE_BLOCK_MS = (parseNonNegativeInteger(process.env.FUSE_PASSWORD_FUSE_BLOCK_MINUTES, 60) || 60) * 60 * 1000;
// Every password check costs one shared argon2 slot, so correct checks are
// limited too. This counter never resets on success.
const PASSWORD_CHECK_MAX_ATTEMPTS = parseNonNegativeInteger(process.env.FUSE_PASSWORD_CHECK_MAX_ATTEMPTS, 10) || 10;
// Limits for the endpoints that need no credentials: uploads and account creation.
const UPLOAD_MAX_REQUESTS = parseNonNegativeInteger(process.env.FUSE_UPLOAD_MAX_REQUESTS, 30) || 30;
const UPLOAD_WINDOW_MS = (parseNonNegativeInteger(process.env.FUSE_UPLOAD_WINDOW_MINUTES, 15) || 15) * 60 * 1000;
const ACCOUNT_CREATE_MAX_ATTEMPTS = parseNonNegativeInteger(process.env.FUSE_ACCOUNT_CREATE_MAX_ATTEMPTS, 5) || 5;
const ACCOUNT_CREATE_WINDOW_MS = (parseNonNegativeInteger(process.env.FUSE_ACCOUNT_CREATE_WINDOW_MINUTES, 60) || 60) * 60 * 1000;
const MAX_TOTAL_STORAGE_BYTES = parseNonNegativeInteger(process.env.FUSE_MAX_TOTAL_STORAGE_BYTES, 10 * 1024 * 1024 * 1024);
const MAX_ACTIVE_CHUNK_SESSIONS = parseNonNegativeInteger(process.env.FUSE_MAX_ACTIVE_CHUNK_SESSIONS, 128) || 128;
const MAX_CHUNK_SESSIONS_PER_IP = parseNonNegativeInteger(process.env.FUSE_MAX_CHUNK_SESSIONS_PER_IP, 8) || 8;
const SSL_CERT = process.env.FUSE_SSL_CERT;
const SSL_KEY = process.env.FUSE_SSL_KEY;
// HSTS is only meaningful over HTTPS. Node sends it when it terminates TLS;
// behind a TLS-terminating reverse proxy set FUSE_HSTS=true so the app does too.
const HSTS_ENABLED = parseBoolean(process.env.FUSE_HSTS, Boolean(SSL_CERT && SSL_KEY));
// The v3 header is 1588 bytes with ML-KEM-1024, and each chunk adds a 16-byte
// GCM tag. Allow a fixed overhead far above the worst case, so a large upload is
// never rejected for its framing bytes.
const ENCRYPTED_FILE_OVERHEAD_BYTES = 1024 * 1024;
const UPLOAD_TIMEOUT_MINUTES = parseNonNegativeInteger(process.env.FUSE_UPLOAD_TIMEOUT_MINUTES, 60);
const UPLOAD_TIMEOUT_MS = UPLOAD_TIMEOUT_MINUTES === 0 ? 0 : UPLOAD_TIMEOUT_MINUTES * 60 * 1000;
// A request body that sends no data for this long is dropped, so a stalled
// upload cannot hold its reserved budget until the request timeout. 0 disables.
const UPLOAD_BODY_IDLE_TIMEOUT_SECONDS = parseNonNegativeInteger(process.env.FUSE_UPLOAD_BODY_IDLE_TIMEOUT_SECONDS, 90);
const UPLOAD_BODY_IDLE_TIMEOUT_MS = UPLOAD_BODY_IDLE_TIMEOUT_SECONDS * 1000;
const UPLOAD_CHUNK_SIZE_BYTES = parseNonNegativeInteger(process.env.FUSE_UPLOAD_CHUNK_SIZE_BYTES, 33554432) || 33554432;
const UPLOAD_CHUNK_PARSER_LIMIT_BYTES = UPLOAD_CHUNK_SIZE_BYTES + 1048576;
// A chunked upload can never need more records than its maximum size allows.
// The cap bounds the per-session index map and the number of chunks a client
// can make the server receive. The request limit bounds one address's write
// rate, and always fits two full uploads.
const MAX_UPLOAD_CHUNKS = Math.ceil((MAX_FILE_SIZE + ENCRYPTED_FILE_OVERHEAD_BYTES) / UPLOAD_CHUNK_SIZE_BYTES) + 1;
const UPLOAD_CHUNK_MAX_REQUESTS =
  parseNonNegativeInteger(process.env.FUSE_UPLOAD_CHUNK_MAX_REQUESTS, 0) || Math.max(300, MAX_UPLOAD_CHUNKS * 2);
const CHUNK_UPLOAD_TTL_HOURS = parseNonNegativeInteger(process.env.FUSE_CHUNK_UPLOAD_TTL_HOURS, 24) || 24;
const CHUNK_UPLOAD_TTL_MS = CHUNK_UPLOAD_TTL_HOURS * 60 * 60 * 1000;
// A session that stops sending chunks is dropped sooner than the TTL, so an idle
// start cannot hold one of the 128 slots for a whole day. 0 disables the check.
const CHUNK_UPLOAD_IDLE_MINUTES = parseNonNegativeInteger(process.env.FUSE_CHUNK_IDLE_MINUTES, 30);
const CHUNK_UPLOAD_IDLE_MS = CHUNK_UPLOAD_IDLE_MINUTES * 60 * 1000;

// --- Account system configuration ---
// The account secrets stay separate from the owner token pepper and use their
// own domains. All account settings live here.
const ACCOUNT_PEPPER = process.env.FUSE_ACCOUNT_PEPPER || "";
const SESSION_SECRET_FROM_ENV = Boolean(process.env.FUSE_SESSION_SECRET);
const SESSION_SECRET = process.env.FUSE_SESSION_SECRET || crypto.randomBytes(32).toString("hex");
// Account numbers are saved, not memorized, so there is no reason to stop at
// Mullvad's 16 digits. The default is 20, about 2^66. The floor is 16, which
// keeps the keyspace large if an operator lowers it.
const ACCOUNT_NUMBER_DIGITS = Math.max(16, parseNonNegativeInteger(process.env.FUSE_ACCOUNT_NUMBER_DIGITS, 20) || 20);
const ACCOUNT_SESSION_TTL_MS = (parseNonNegativeInteger(process.env.FUSE_ACCOUNT_SESSION_TTL_MINUTES, 30) || 30) * 60 * 1000;
// "Remember me" duration. 0 disables the option; the client hides the checkbox.
const ACCOUNT_REMEMBER_DAYS = parseNonNegativeInteger(process.env.FUSE_ACCOUNT_REMEMBER_DAYS, 30);
const ACCOUNT_REMEMBER_MS = ACCOUNT_REMEMBER_DAYS * 24 * 60 * 60 * 1000;
// Per-address login triage. It is the cheap first filter, not the security
// boundary. The real wall is the keyspace, server-side argon2 and the global
// concurrency cap.
const ACCOUNT_LOGIN_MAX_ATTEMPTS = parseNonNegativeInteger(process.env.FUSE_ACCOUNT_LOGIN_MAX_ATTEMPTS, 10) || 10;
const ACCOUNT_LOGIN_WINDOW_MS = (parseNonNegativeInteger(process.env.FUSE_ACCOUNT_LOGIN_WINDOW_MINUTES, 15) || 15) * 60 * 1000;
const ACCOUNT_LOGIN_BLOCK_MS = (parseNonNegativeInteger(process.env.FUSE_ACCOUNT_LOGIN_BLOCK_MINUTES, 30) || 30) * 60 * 1000;
const ACCOUNT_LOGIN_MAX_CONCURRENT = parseNonNegativeInteger(process.env.FUSE_ACCOUNT_LOGIN_MAX_CONCURRENT, 4) || 4;
const ACCOUNT_LOGIN_MAX_QUEUE = parseNonNegativeInteger(process.env.FUSE_ACCOUNT_LOGIN_MAX_QUEUE, 20) || 20;
const ACCOUNT_DELETE_MAX_ATTEMPTS = parseNonNegativeInteger(process.env.FUSE_ACCOUNT_DELETE_MAX_ATTEMPTS, 5) || 5;
const TRUST_PROXY = parseTrustProxy(process.env.FUSE_TRUST_PROXY);

for (const dir of [UPLOAD_DIR, CHUNK_UPLOAD_DIR]) {
  if (!fs.existsSync(dir)) {
    fs.mkdirSync(dir, { recursive: true });
  }
}

const app = express();
// Behind a reverse proxy this must be set, so req.ip is the real client address
// for the password and login limiters. The default trusts only the direct socket.
// Do not set it to "true" blindly: that trusts a spoofable X-Forwarded-For. Use
// the hop count or your proxy's address instead.
app.set("trust proxy", TRUST_PROXY);

// Mounting under a sub-path (FUSE_BASE_PATH, for example "/fuse"): strip the
// prefix from the request URL so the routes below match at the root. This works
// whether a proxy forwards the prefix or strips it, because the client always
// addresses the prefixed paths through the injected <base> tag.
if (BASE_PATH) {
  app.use(function (req, res, next) {
    if (req.url === BASE_PATH || req.url.startsWith(BASE_PATH + "/") || req.url.startsWith(BASE_PATH + "?")) {
      req.url = req.url.slice(BASE_PATH.length) || "/";
      if (req.url[0] !== "/") req.url = "/" + req.url;
    }
    next();
  });
}

// The API only ever receives plain JSON (uploads use multipart), so compressed
// request bodies are refused outright. Inflating them is the only reason the
// global parser touches a decompressor, and the pinned body-parser leaves that
// stream piped after parsing (CVE-2026-111181: an unauthenticated process crash).
app.use(express.json({ inflate: false }));

// Conservative headers for pages that render user-supplied filenames. The client
// uses no inline scripts, so the policy needs no nonces or hashes.
const CONTENT_SECURITY_POLICY = [
  "default-src 'self'",
  "script-src 'self'",
  "style-src 'self' 'unsafe-inline'",
  "img-src 'self' data:",
  "connect-src 'self'",
  "object-src 'none'",
  "base-uri 'self'",
  "frame-ancestors 'none'",
  "form-action 'self'",
].join("; ");

app.use(function (req, res, next) {
  res.setHeader("Content-Security-Policy", CONTENT_SECURITY_POLICY);
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.setHeader("X-Frame-Options", "DENY");
  res.setHeader("Referrer-Policy", "no-referrer");
  if (HSTS_ENABLED) {
    res.setHeader("Strict-Transport-Security", "max-age=31536000; includeSubDomains");
  }
  next();
});
// Revalidate static assets so a redeploy is picked up on the next load instead
// of from a stale cache. A stale app.js or crypto.js breaks decryption when the
// wire format has changed.
app.use(express.static(path.join(__dirname, "public"), {
  index: false,
  setHeaders: function (res) {
    res.setHeader("Cache-Control", "no-cache");
  },
}));

// Legitimate multipart metadata is a handful of short text fields. Cap fields,
// parts and field size explicitly: multer otherwise buffers unlimited text
// fields in memory before the route runs (36 MB of fields cost ~92 MB RSS).
const MULTIPART_METADATA_LIMITS = {
  fieldNameSize: 100,
  fieldSize: 8192,
  fields: 20,
  parts: 25,
};

const upload = multer({
  dest: UPLOAD_DIR,
  limits: { ...MULTIPART_METADATA_LIMITS, fileSize: MAX_FILE_SIZE + ENCRYPTED_FILE_OVERHEAD_BYTES },
});

const chunkUpload = multer({
  dest: UPLOAD_DIR,
  limits: { ...MULTIPART_METADATA_LIMITS, fileSize: UPLOAD_CHUNK_PARSER_LIMIT_BYTES },
});

const argon2AccountOptions = {
  type: argon2.argon2id,
  memoryCost: 19456,
  timeCost: 2,
  parallelism: 1,
};

if (!TOKEN_PEPPER) {
  console.warn("FUSE_TOKEN_PEPPER is not set. Set it in .env for stronger token hashing.");
}

if (!ACCOUNT_PEPPER) {
  console.warn("FUSE_ACCOUNT_PEPPER is not set. Set it in .env for stronger account-number hashing.");
}

if (!SESSION_SECRET_FROM_ENV) {
  console.warn("FUSE_SESSION_SECRET is not set. Using a random secret; account sessions will not survive a restart.");
}

// The peppers key every stored HMAC. Unlike the session secret there is no safe
// random fallback (stored hashes would stop matching on restart), so refuse to
// start with an empty or placeholder value. Local development can opt out.
const ALLOW_INSECURE_DEFAULTS = String(process.env.FUSE_ALLOW_INSECURE_DEFAULTS || "").toLowerCase() === "true";
const PLACEHOLDER_SECRETS = new Set(["change-me-to-a-long-random-secret", "changeme"]);

function validateConfiguration() {
  if (ALLOW_INSECURE_DEFAULTS) {
    console.warn("FUSE_ALLOW_INSECURE_DEFAULTS is enabled: empty or placeholder peppers are accepted. Do not use this in production.");
    return;
  }
  const problems = [];
  for (const [name, value] of [["FUSE_TOKEN_PEPPER", TOKEN_PEPPER], ["FUSE_ACCOUNT_PEPPER", ACCOUNT_PEPPER]]) {
    const trimmed = String(value || "").trim();
    if (trimmed.length < 16 || PLACEHOLDER_SECRETS.has(trimmed.toLowerCase())) {
      problems.push(`${name} must be a random value of at least 16 characters`);
    }
  }
  if (problems.length === 0) return;
  console.error(`Refusing to start: ${problems.join("; ")}.`);
  console.error("Generate one with: node -e \"console.log(require('crypto').randomBytes(32).toString('hex'))\"");
  console.error("For local development only, set FUSE_ALLOW_INSECURE_DEFAULTS=true.");
  process.exit(1);
}

function parseKemAlgorithm(value) {
  const normalized = String(value || "").trim().toLowerCase();
  if (!normalized || normalized === "ml-kem-768") return "ML-KEM-768";
  if (normalized === "ml-kem-1024") return "ML-KEM-1024";
  console.error(`FUSE_KEM must be ml-kem-768 or ml-kem-1024 (got "${value}").`);
  process.exit(1);
}

function parseNonNegativeInteger(value, fallback) {
  if (value === undefined || value === null || value === "") return fallback;
  const parsed = Number.parseInt(value, 10);
  return Number.isFinite(parsed) && parsed >= 0 ? parsed : fallback;
}

// Express "trust proxy" setting. Accepts a hop count, true/false, or an
// IP/subnet/list (or "loopback"). Default false: trust only the direct socket.
function parseTrustProxy(value) {
  if (value === undefined || value === null || value === "") return false;
  const normalized = String(value).trim();
  if (normalized.toLowerCase() === "true") return true;
  if (normalized.toLowerCase() === "false") return false;
  if (/^\d+$/.test(normalized)) return Number(normalized);
  return normalized;
}

// Sub-path mount point. "" or "/" -> "" (root); "fuse" or "/fuse/" -> "/fuse"
// (leading slash, no trailing slash).
function normalizeBasePath(value) {
  const trimmed = String(value || "").trim().replace(/\/+$/, "");
  if (!trimmed) return "";
  return trimmed.startsWith("/") ? trimmed : "/" + trimmed;
}

function formatBytes(bytes) {
  if (!Number.isFinite(bytes)) return "unknown size";
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1048576) return `${(bytes / 1024).toFixed(1)} KB`;
  if (bytes < 1073741824) return `${(bytes / 1048576).toFixed(1)} MB`;
  return `${(bytes / 1073741824).toFixed(2)} GB`;
}

function httpError(status, message) {
  const err = new Error(message);
  err.status = status;
  err.publicMessage = message;
  return err;
}

function hashOwnerToken(secret) {
  return crypto.createHmac("sha256", TOKEN_PEPPER).update(secret, "utf8").digest("hex");
}

const DOWNLOAD_PROOF_PATTERN = /^[A-Za-z0-9_-]{43}$/;

// The browser derives this proof from the link key and sends only the proof.
// The stored HMAC lets the server check possession without learning the key.
function hashDownloadProof(proof) {
  return crypto.createHmac("sha256", TOKEN_PEPPER).update("download-proof:" + proof, "utf8").digest("hex");
}

function safeHashEquals(leftHash, rightHash) {
  if (!leftHash || !rightHash) return false;
  const left = Buffer.from(leftHash, "utf8");
  const right = Buffer.from(rightHash, "utf8");
  if (left.length !== right.length) return false;
  return crypto.timingSafeEqual(left, right);
}

function generateOwnerToken() {
  return crypto.randomBytes(24).toString("hex");
}

function getSocketKey(req) {
  return req.socket?.remoteAddress || "unknown";
}

// Proxy-aware key for credential attempts (passwords and logins).
function getRequesterKey(req) {
  return req.ip || getSocketKey(req);
}

// Anonymous abuse limits (uploads, account creation, chunk sessions) must not
// be resettable with a header. A string setting such as "loopback" or a proxy
// address names who may be trusted, so req.ip is used only when the direct peer
// matches. A hop count or `true` trusts X-Forwarded-For from any peer, so those
// settings fall back to the socket address instead.
const EXPLICIT_TRUSTED_PROXIES =
  typeof TRUST_PROXY === "string" && TRUST_PROXY !== "true" && TRUST_PROXY !== "false";

function getAnonymousRequesterKey(req) {
  const peer = getSocketKey(req);
  if (!EXPLICIT_TRUSTED_PROXIES) return peer;
  const trustFn = req.app.get("trust proxy fn");
  return typeof trustFn === "function" && trustFn(peer, 0) ? (req.ip || peer) : peer;
}

// Hard ceiling on tracked keys. A spoofed X-Forwarded-For can create a new key
// per request; without a cap the maps grow until the process runs out of
// memory. The oldest entry is evicted first, and prune() clears expired ones.
const MAX_TRACKED_KEYS = 10000;

function evictOldestIfFull(map, incomingKey) {
  if (map.has(incomingKey) || map.size < MAX_TRACKED_KEYS) return;
  const oldest = map.keys().next().value;
  if (oldest !== undefined) map.delete(oldest);
}

// Sliding-window failure tracker shared by the password and login limiters.
// Entries expire on their own and are also swept by runCleanup, so an attacker
// cannot grow these maps without bound (e.g. one bad password per fuse).
function createAttemptTracker(maxAttempts, windowMs, blockMs) {
  const state = new Map();

  function read(key) {
    const entry = state.get(key);
    if (!entry) return null;
    const now = Date.now();
    const expired = entry.blockedUntil ? now >= entry.blockedUntil : now > entry.windowEndsAt;
    if (expired) {
      state.delete(key);
      return null;
    }
    return entry;
  }

  return {
    isBlocked(key) {
      const entry = read(key);
      return Boolean(entry && entry.blockedUntil);
    },
    registerFailure(key) {
      const now = Date.now();
      let entry = read(key);
      if (!entry) {
        entry = { count: 0, windowEndsAt: now + windowMs, blockedUntil: 0 };
      }
      entry.count += 1;
      if (entry.count >= maxAttempts) {
        entry.blockedUntil = now + blockMs;
      }
      evictOldestIfFull(state, key);
      state.set(key, entry);
    },
    reset(key) {
      state.delete(key);
    },
    // Removes one reserved attempt after a correct password. Earlier genuine
    // failures stay counted, and a block that only this attempt caused is undone.
    cancelFailure(key) {
      const entry = read(key);
      if (!entry) return;
      entry.count = Math.max(0, entry.count - 1);
      if (entry.blockedUntil && entry.count < maxAttempts) entry.blockedUntil = 0;
      if (entry.count <= 0 && !entry.blockedUntil) state.delete(key);
      else state.set(key, entry);
    },
    resetWhere(predicate) {
      for (const key of Array.from(state.keys())) {
        if (predicate(key)) state.delete(key);
      }
    },
    prune() {
      const now = Date.now();
      for (const [key, entry] of state) {
        const expired = entry.blockedUntil ? now >= entry.blockedUntil : now > entry.windowEndsAt;
        if (expired) state.delete(key);
      }
    },
  };
}

const passwordAttempts = createAttemptTracker(PASSWORD_MAX_ATTEMPTS, PASSWORD_WINDOW_MS, PASSWORD_BLOCK_MS);
const fusePasswordAttempts = createAttemptTracker(PASSWORD_FUSE_MAX_ATTEMPTS || 1, PASSWORD_FUSE_WINDOW_MS, PASSWORD_FUSE_BLOCK_MS);
const passwordCheckAttempts = createAttemptTracker(PASSWORD_CHECK_MAX_ATTEMPTS, PASSWORD_WINDOW_MS, PASSWORD_BLOCK_MS);

// Keyed by fuse and requester address, so an address block only affects that
// requester for that fuse.
function getFuseAttemptKey(fuseId, req) {
  return `${fuseId}:${getRequesterKey(req)}`;
}

function isPasswordBlocked(fuseId, req) {
  return passwordAttempts.isBlocked(getFuseAttemptKey(fuseId, req));
}

function registerPasswordFailure(fuseId, req) {
  passwordAttempts.registerFailure(getFuseAttemptKey(fuseId, req));
}

function cancelPasswordFailure(fuseId, req) {
  passwordAttempts.cancelFailure(getFuseAttemptKey(fuseId, req));
}

function isPasswordCheckBlocked(fuseId, req) {
  return passwordCheckAttempts.isBlocked(getFuseAttemptKey(fuseId, req));
}

function registerPasswordCheck(fuseId, req) {
  passwordCheckAttempts.registerFailure(getFuseAttemptKey(fuseId, req));
}

// Fuse-wide password lock: guesses from every address add up. 0 disables it.
// It does not reset on a successful download; only the owner token can clear it
// early (and the block time still ends it).
function isFusePasswordBlocked(fuseId) {
  if (PASSWORD_FUSE_MAX_ATTEMPTS <= 0) return false;
  return fusePasswordAttempts.isBlocked(fuseId);
}

function registerFusePasswordFailure(fuseId) {
  if (PASSWORD_FUSE_MAX_ATTEMPTS <= 0) return;
  fusePasswordAttempts.registerFailure(fuseId);
}

function cancelFusePasswordAttempt(fuseId) {
  if (PASSWORD_FUSE_MAX_ATTEMPTS <= 0) return;
  fusePasswordAttempts.cancelFailure(fuseId);
}

function resetFusePasswordLock(fuseId) {
  fusePasswordAttempts.reset(fuseId);
  passwordAttempts.resetWhere((key) => key.startsWith(fuseId + ":"));
  passwordCheckAttempts.resetWhere((key) => key.startsWith(fuseId + ":"));
}

// Sliding-window request limiter for the unauthenticated endpoints.
function createRateLimiter(maxRequests, windowMs, keyFn = getAnonymousRequesterKey) {
  const hits = new Map();

  function middleware(req, res, next) {
    const now = Date.now();
    const key = keyFn(req);
    let entries = hits.get(key);
    if (!entries) {
      evictOldestIfFull(hits, key);
      entries = [];
      hits.set(key, entries);
    }
    while (entries.length && now - entries[0] >= windowMs) {
      entries.shift();
    }
    if (entries.length >= maxRequests) {
      res.setHeader("Retry-After", String(Math.max(1, Math.ceil((windowMs - (now - entries[0])) / 1000))));
      return res.status(429).json({ error: "Too many requests. Please try again later." });
    }
    entries.push(now);
    next();
  }

  middleware.prune = function () {
    const now = Date.now();
    for (const [key, entries] of hits) {
      while (entries.length && now - entries[0] >= windowMs) {
        entries.shift();
      }
      if (!entries.length) hits.delete(key);
    }
  };

  return middleware;
}

const limitUploadStart = createRateLimiter(UPLOAD_MAX_REQUESTS, UPLOAD_WINDOW_MS, getAnonymousRequesterKey);
const limitUploadSingle = createRateLimiter(UPLOAD_MAX_REQUESTS, UPLOAD_WINDOW_MS, getAnonymousRequesterKey);
const limitUploadChunk = createRateLimiter(UPLOAD_CHUNK_MAX_REQUESTS, UPLOAD_WINDOW_MS, getAnonymousRequesterKey);
// Completion copies the whole session, so it gets the same per-address cap as an
// upload start. A second call for the same session is refused anyway.
const limitUploadComplete = createRateLimiter(UPLOAD_MAX_REQUESTS, UPLOAD_WINDOW_MS, getAnonymousRequesterKey);
const limitAccountCreate = createRateLimiter(ACCOUNT_CREATE_MAX_ATTEMPTS, ACCOUNT_CREATE_WINDOW_MS, getAnonymousRequesterKey);

// In-flight chunked uploads, so the storage budget also covers bytes that are
// on disk but not yet in the database. `receivedBytes` counts bytes actually
// written to the session, never the size the client declared at start: a
// declaration costs nothing, so it must not reserve or exhaust the budget.
const chunkSessions = new Map(); // uploadId -> { ip, declaredBytes, receivedBytes, chunks }

// Bytes reserved by uploads that are on disk or still arriving but not yet
// counted as rows. Reserving before the body is written closes the
// check-then-write window: concurrent bodies used to pass the same check.
let reservedUploadBytes = 0;

function currentStorageUsage(excludeUploadId) {
  let reserved = 0;
  for (const [uploadId, session] of chunkSessions) {
    if (uploadId !== excludeUploadId) reserved += session.receivedBytes;
  }
  return db.getLiveSize.get().total + reserved + reservedUploadBytes;
}

function assertStorageBudget(incomingBytes, excludeUploadId, publicMessage) {
  if (MAX_TOTAL_STORAGE_BYTES <= 0) return;
  const used = currentStorageUsage(excludeUploadId);
  if (used + incomingBytes > MAX_TOTAL_STORAGE_BYTES) {
    // The operator needs the numbers: the disk can have space while this quota is
    // full, because stored rows and unfinished chunked uploads count against it.
    console.warn(
      `Upload refused: storage budget full (${formatBytes(used)} in use, ` +
        `${formatBytes(incomingBytes)} incoming, ${formatBytes(MAX_TOTAL_STORAGE_BYTES)} budget).`,
    );
    throw httpError(507, publicMessage || "The server's storage budget is full. Please try again later.");
  }
}

// Check and reserve in one synchronous section. release() must run after the row
// is inserted (so the bytes are counted once) or on failure.
function reserveStorageBudget(incomingBytes, excludeUploadId) {
  assertStorageBudget(incomingBytes, excludeUploadId);
  reservedUploadBytes += incomingBytes;
  let released = false;
  return function release() {
    if (released) return;
    released = true;
    reservedUploadBytes -= incomingBytes;
  };
}

// Cheap pre-flight for upload bodies: refuse a body that cannot fit in the
// remaining budget before multer writes it, then hold its declared bytes until
// the request ends. Reserving here stops concurrent bodies from all passing the
// same check before any of them is counted. MAX_FILE_SIZE can exceed the total
// budget, so the later check still confirms the real size.
function enforceUploadBudget(routeLimitBytes, routeLimitMessage) {
  return function (req, res, next) {
    const declared = Number(req.headers["content-length"]);
    const declaredSize = Number.isFinite(declared) && declared > 0 ? declared : null;
    // A body larger than the route's parser limit is refused before it can
    // reserve budget: otherwise one oversized declaration holds the budget
    // until the body ends.
    if (declaredSize !== null && declaredSize > routeLimitBytes) {
      return res.status(413).json({ error: routeLimitMessage });
    }
    if (MAX_TOTAL_STORAGE_BYTES <= 0) return next();
    // Without a declared size the budget could only be checked after the file is
    // written, so that body is refused before it starts. Browsers always send the
    // header with a multipart form.
    if (declaredSize === null) {
      return res.status(411).json({ error: "Uploads must declare their size." });
    }
    try {
      req.releaseUploadBudget = reserveStorageBudget(declaredSize);
    } catch (err) {
      return res.status(err.status || 507).json({ error: err.publicMessage || "The server's storage budget is full. Please try again later." });
    }
    // A parser error or a dropped connection must not keep the reservation.
    // release() is idempotent, so the route may release it earlier.
    res.once("close", req.releaseUploadBudget);
    next();
  };
}

// Drops an upload body that sends no data for UPLOAD_BODY_IDLE_TIMEOUT_SECONDS.
// The response close event then releases the reserved budget. Socket data is
// observed instead of req data, so the parser keeps its own flow control.
function limitUploadBodyIdle(req, res, next) {
  if (UPLOAD_BODY_IDLE_TIMEOUT_MS <= 0) return next();
  let timer = null;
  function clear() {
    if (timer) {
      clearTimeout(timer);
      timer = null;
    }
  }
  function finish() {
    clear();
    req.socket.removeListener("data", onActivity);
  }
  function onActivity() {
    clear();
    timer = setTimeout(onIdle, UPLOAD_BODY_IDLE_TIMEOUT_MS);
  }
  function onIdle() {
    timer = null;
    finish();
    if (res.headersSent) {
      req.destroy();
      return;
    }
    res.setHeader("Connection", "close");
    res.status(408).json({ error: "Upload timed out while waiting for data." });
    res.once("finish", () => req.destroy());
  }
  timer = setTimeout(onIdle, UPLOAD_BODY_IDLE_TIMEOUT_MS);
  req.socket.on("data", onActivity);
  req.once("end", finish);
  req.once("aborted", finish);
  req.once("close", finish);
  res.once("close", finish);
  next();
}

function registerChunkSession(uploadId, declaredBytes, req) {
  if (chunkSessions.size >= MAX_ACTIVE_CHUNK_SESSIONS) {
    throw httpError(503, "Too many uploads are in progress. Please try again later.");
  }
  const ip = getAnonymousRequesterKey(req);
  let forIp = 0;
  for (const session of chunkSessions.values()) {
    if (session.ip === ip) forIp += 1;
  }
  if (forIp >= MAX_CHUNK_SESSIONS_PER_IP) {
    throw httpError(429, "Too many uploads are in progress from this address.");
  }
  chunkSessions.set(uploadId, {
    ip,
    declaredBytes,
    receivedBytes: 0,
    chunks: new Map(),
    lastProgressAt: Date.now(),
  });
}

function releaseChunkSession(uploadId) {
  chunkSessions.delete(uploadId);
}

// Drops a session that has sent no chunk for FUSE_CHUNK_IDLE_MINUTES, so an
// abandoned start does not hold one of the global slots for a whole day.
function pruneIdleChunkSessions() {
  if (CHUNK_UPLOAD_IDLE_MS <= 0) return;
  const now = Date.now();
  for (const [uploadId, session] of chunkSessions) {
    if (now - session.lastProgressAt < CHUNK_UPLOAD_IDLE_MS) continue;
    console.log(`Removing idle chunked upload: ${uploadId}`);
    removeChunkUploadDir(getChunkUploadDir(uploadId));
    chunkSessions.delete(uploadId);
  }
}

// Rebuilds the byte accounting from the session directories a previous process
// left on disk, so those bytes still count against the budget after a restart.
// A session within its TTL keeps working; the idle and TTL sweeps still apply.
function restoreChunkSessions() {
  if (!fs.existsSync(CHUNK_UPLOAD_DIR)) return;

  for (const entry of fs.readdirSync(CHUNK_UPLOAD_DIR, { withFileTypes: true })) {
    if (!entry.isDirectory()) continue;
    const uploadDir = path.join(CHUNK_UPLOAD_DIR, entry.name);

    if (entry.name.endsWith(".claim")) {
      // A claimed session was mid-assembly when the last process stopped.
      removeChunkUploadDir(uploadDir);
      continue;
    }
    if (!/^[A-Za-z0-9_-]{16,64}$/.test(entry.name) || chunkSessions.has(entry.name)) continue;

    try {
      let declaredBytes = 0;
      try {
        declaredBytes = parseUploadInteger(
          JSON.parse(fs.readFileSync(path.join(uploadDir, "state.json"), "utf8")).totalSize,
        ) || 0;
      } catch (_) {
        declaredBytes = 0;
      }

      const chunks = new Map();
      let receivedBytes = 0;
      for (const file of fs.readdirSync(uploadDir)) {
        const match = /^(\d+)\.part$/.exec(file);
        if (!match) continue;
        const size = fs.statSync(path.join(uploadDir, file)).size;
        chunks.set(Number(match[1]), size);
        receivedBytes += size;
      }

      chunkSessions.set(entry.name, {
        ip: "restored",
        declaredBytes: declaredBytes || receivedBytes,
        receivedBytes,
        chunks,
        lastProgressAt: fs.statSync(uploadDir).mtimeMs,
      });
    } catch (err) {
      console.warn(`Could not restore chunked upload ${entry.name}: ${err.message}`);
    }
  }
}

function pruneLimiterState() {
  passwordAttempts.prune();
  fusePasswordAttempts.prune();
  passwordCheckAttempts.prune();
  loginAttempts.prune();
  loginRequestAttempts.prune();
  deleteAttempts.prune();
  limitUploadStart.prune();
  limitUploadSingle.prune();
  limitUploadChunk.prune();
  limitUploadComplete.prune();
  limitAccountCreate.prune();
}

// Per-IP account-login limiter. This is cheap triage only; the real
// brute-force wall is the keyspace, argon2 and the global concurrency cap.
const loginAttempts = createAttemptTracker(ACCOUNT_LOGIN_MAX_ATTEMPTS, ACCOUNT_LOGIN_WINDOW_MS, ACCOUNT_LOGIN_BLOCK_MS);
// Counts every login that reaches argon2, including correct ones. A correct
// login cancels only its wrong-credential reservation, never this count.
const loginRequestAttempts = createAttemptTracker(ACCOUNT_LOGIN_MAX_ATTEMPTS, ACCOUNT_LOGIN_WINDOW_MS, ACCOUNT_LOGIN_BLOCK_MS);

function getLoginAttemptKey(req) {
  return getRequesterKey(req);
}

function isLoginBlocked(req) {
  return loginAttempts.isBlocked(getLoginAttemptKey(req));
}

function registerLoginFailure(req) {
  loginAttempts.registerFailure(getLoginAttemptKey(req));
}

function cancelLoginFailure(req) {
  loginAttempts.cancelFailure(getLoginAttemptKey(req));
}

function isLoginRequestBlocked(req) {
  return loginRequestAttempts.isBlocked(getLoginAttemptKey(req));
}

function registerLoginRequest(req) {
  loginRequestAttempts.registerFailure(getLoginAttemptKey(req));
}

// Account deletion re-authentication uses the same shared argon2 pool. Limit
// both wrong attempts and successful re-checks per account and address.
const deleteAttempts = createAttemptTracker(ACCOUNT_DELETE_MAX_ATTEMPTS, ACCOUNT_LOGIN_WINDOW_MS, ACCOUNT_LOGIN_BLOCK_MS);

function getDeleteAttemptKey(req) {
  return `${req.accountId}:${getRequesterKey(req)}`;
}

function isDeleteBlocked(req) {
  return deleteAttempts.isBlocked(getDeleteAttemptKey(req));
}

function registerDeleteAttempt(req) {
  deleteAttempts.registerFailure(getDeleteAttemptKey(req));
}

// --- Account helpers ---
// Accounts are zero-knowledge: the browser generates the account number and
// derives a login authenticator from it (PBKDF2 + HKDF, in /crypto.js). The
// server only ever sees the authenticator, never the number, so the helpers
// below operate on the authenticator as the credential.

// Rejects anything that is not a well-formed authenticator before any HMAC or
// argon2 work. The authenticator is a 256-bit value, base64url-encoded (43 chars).
function normalizeAuthenticator(input) {
  const value = String(input || "").trim();
  return /^[A-Za-z0-9_-]{43}$/.test(value) ? value : null;
}

// Deterministic, peppered, domain-separated lookup key for O(1) login. An
// argon2 hash can't be looked up (random salt), so this indexes the row; the
// pepper stops a leaked DB from being scanned with a precomputed table.
function hashAccountLookup(accountNumber) {
  return crypto.createHmac("sha256", ACCOUNT_PEPPER).update("account:" + accountNumber, "utf8").digest("hex");
}

function hashAccountNumber(accountNumber) {
  return argon2.hash(accountNumber, argon2AccountOptions);
}

async function verifyAccountNumberHash(accountNumber, verifyHash) {
  try {
    return await argon2.verify(verifyHash, accountNumber);
  } catch (_) {
    return false;
  }
}

// Precomputed once so that a login for a non-existent account still pays the
// full argon2 cost; otherwise response timing would reveal which numbers exist.
const decoyVerifyHashPromise = argon2.hash(crypto.randomBytes(32).toString("hex"), argon2AccountOptions);
// Mark handled so an (unexpected) startup failure isn't a fatal unhandled
// rejection; real awaiters below still observe the error and fail closed.
decoyVerifyHashPromise.catch(() => {});

// Always runs argon2 whether or not the account exists (constant existence).
async function verifyAccountConstantTime(accountNumber, account) {
  const hashToCheck = account ? account.verify_hash : await decoyVerifyHashPromise;
  const matches = await verifyAccountNumberHash(accountNumber, hashToCheck);
  return Boolean(account) && matches;
}

// --- Account sessions (stateless, HMAC-signed, carried in the Authorization header) ---

function signSessionPayload(payloadB64) {
  return crypto.createHmac("sha256", SESSION_SECRET).update(payloadB64, "utf8").digest("base64url");
}

function issueSessionToken(accountId, ttlMs) {
  const expiresAt = Date.now() + (ttlMs || ACCOUNT_SESSION_TTL_MS);
  const payloadB64 = Buffer.from(`${accountId}.${expiresAt}`, "utf8").toString("base64url");
  return { token: `${payloadB64}.${signSessionPayload(payloadB64)}`, expiresAt };
}

function verifySessionToken(token) {
  if (typeof token !== "string" || !token) return null;
  const parts = token.split(".");
  if (parts.length !== 2) return null;

  const expectedSig = Buffer.from(signSessionPayload(parts[0]));
  const providedSig = Buffer.from(parts[1]);
  if (providedSig.length !== expectedSig.length || !crypto.timingSafeEqual(providedSig, expectedSig)) {
    return null;
  }

  const payload = Buffer.from(parts[0], "base64url").toString("utf8");
  const sep = payload.lastIndexOf(".");
  if (sep === -1) return null;

  const accountId = payload.slice(0, sep);
  const expiresAt = Number(payload.slice(sep + 1));
  if (!accountId || !Number.isFinite(expiresAt) || Date.now() > expiresAt) {
    return null;
  }
  return { accountId, expiresAt };
}

function getSessionFromRequest(req) {
  const match = /^Bearer\s+(.+)$/i.exec(req.headers.authorization || "");
  if (!match) return null;
  const token = match[1].trim();
  const session = verifySessionToken(token);
  if (!session) return null;
  // The hash lets a logout refuse this one token until it would have expired.
  session.tokenHash = hashSessionToken(token);
  return session;
}

// Hex digest of the raw token, so the revocation table holds no usable token.
function hashSessionToken(token) {
  return crypto.createHash("sha256").update(token, "utf8").digest("hex");
}

function requireAccount(req, res, next) {
  const session = getSessionFromRequest(req);
  if (!session) {
    return res.status(401).json({ error: "Account session is invalid or expired.", needsLogin: true });
  }
  // Tokens are stateless, so check the account still exists: deleting an account
  // must invalidate its outstanding sessions immediately, not at token expiry.
  if (!db.getAccountById.get(session.accountId)) {
    return res.status(401).json({ error: "Account session is invalid or expired.", needsLogin: true });
  }
  // A logged-out token stays valid on paper, so it is refused here until it
  // expires. This is what stops a copied token after the user logs out.
  if (db.isSessionRevoked.get(session.tokenHash, Date.now())) {
    return res.status(401).json({ error: "Account session is invalid or expired.", needsLogin: true });
  }
  req.accountId = session.accountId;
  next();
}

function parseBoolean(value, defaultValue) {
  if (typeof value === "boolean") return value;
  if (typeof value !== "string") return defaultValue;
  const normalized = value.trim().toLowerCase();
  if (normalized === "true" || normalized === "1" || normalized === "yes" || normalized === "on") return true;
  if (normalized === "false" || normalized === "0" || normalized === "no" || normalized === "off") return false;
  return defaultValue;
}

function parseUploadInteger(value) {
  const stringValue = String(value ?? "").trim();
  if (!/^\d+$/.test(stringValue)) return null;
  const parsed = Number(stringValue);
  return Number.isSafeInteger(parsed) ? parsed : null;
}

// Expiries are stored as SQLite datetime strings ("YYYY-MM-DD HH:MM:SS", UTC).
// Reject anything else so a typo cannot create a share link that never expires.
function parseExpiresAt(value) {
  if (value === undefined || value === null || value === "") return null;
  const raw = String(value).trim();
  const match = /^(\d{4})-(\d{2})-(\d{2}) (\d{2}):(\d{2}):(\d{2})$/.exec(raw);
  if (!match) {
    throw httpError(400, "Expiry date is invalid.");
  }
  const year = Number(match[1]);
  const month = Number(match[2]);
  const day = Number(match[3]);
  const hour = Number(match[4]);
  const minute = Number(match[5]);
  const second = Number(match[6]);
  const timestamp = Date.UTC(year, month - 1, day, hour, minute, second);
  const parsed = new Date(timestamp);
  if (
    parsed.getUTCFullYear() !== year ||
    parsed.getUTCMonth() !== month - 1 ||
    parsed.getUTCDate() !== day ||
    parsed.getUTCHours() !== hour ||
    parsed.getUTCMinutes() !== minute ||
    parsed.getUTCSeconds() !== second
  ) {
    throw httpError(400, "Expiry date is invalid.");
  }
  if (timestamp <= Date.now()) {
    throw httpError(400, "Expiry date must be in the future.");
  }
  if (timestamp > Date.now() + 3650 * 24 * 60 * 60 * 1000) {
    throw httpError(400, "Expiry date is too far in the future.");
  }
  return raw;
}

// Strip control characters before interpolating user-supplied values into logs.
function safeLogValue(value) {
  return String(value).replace(/[\u0000-\u001f\u007f]/g, "?").slice(0, 200);
}

function normalizeOriginalName(value) {
  const parts = String(value || "file").split(/[\\/]/);
  const name = parts[parts.length - 1].trim();
  return (name || "file").slice(0, 255);
}

function removeFileAtPath(filePath) {
  if (filePath && fs.existsSync(filePath)) {
    fs.unlinkSync(filePath);
  }
}

// Removes a file and reports failure instead of throwing, so a locked file on
// Windows cannot end the process from an event listener or a cleanup pass.
function tryRemoveFileAtPath(filePath) {
  try {
    removeFileAtPath(filePath);
    return true;
  } catch (err) {
    console.warn(`Could not remove ${path.basename(filePath || "")}: ${err.message}`);
    return false;
  }
}

function removeUploadedFile(file) {
  removeFileAtPath(file && file.path);
}

function cleanupReceivedFiles(req) {
  removeUploadedFile(req.file);
  if (!req.files) return;

  if (Array.isArray(req.files)) {
    for (const file of req.files) {
      removeUploadedFile(file);
    }
    return;
  }

  for (const files of Object.values(req.files)) {
    for (const file of files) {
      removeUploadedFile(file);
    }
  }
}

function getChunkUploadDir(uploadId) {
  if (!/^[A-Za-z0-9_-]{16,64}$/.test(uploadId || "")) return null;
  return path.join(CHUNK_UPLOAD_DIR, uploadId);
}

function getChunkFilePath(uploadDir, chunkIndex) {
  return path.join(uploadDir, `${chunkIndex}.part`);
}

function removeChunkUploadDir(uploadDir) {
  if (!uploadDir) return;

  const basePath = path.resolve(CHUNK_UPLOAD_DIR);
  const resolvedPath = path.resolve(uploadDir);
  if (resolvedPath === basePath || !resolvedPath.startsWith(basePath + path.sep)) {
    return;
  }

  fs.rmSync(resolvedPath, { recursive: true, force: true });
}

function validateEncryptedUploadSize(size) {
  if (!Number.isSafeInteger(size) || size <= 0) {
    throw httpError(400, "Upload size is invalid.");
  }
  if (size > MAX_FILE_SIZE + ENCRYPTED_FILE_OVERHEAD_BYTES) {
    throw httpError(413, `File is larger than the ${formatBytes(MAX_FILE_SIZE)} limit.`);
  }
}

function readFilePrefix(filePath, length) {
  const prefix = Buffer.alloc(length);
  const fd = fs.openSync(filePath, "r");
  try {
    const bytesRead = fs.readSync(fd, prefix, 0, length, 0);
    return prefix.subarray(0, bytesRead);
  } finally {
    fs.closeSync(fd);
  }
}

// Checks the public header of an upload when ML-KEM is required. This reads
// only format fields and the KEM ciphertext length, never a key or plaintext,
// so the server remains zero-knowledge.
function assertKemRequiredUpload(filePath, size) {
  if (!KEM_REQUIRED) return;
  const prefix = readFilePrefix(filePath, ENCRYPTED_HEADER_PREFIX_BYTES);
  const isFuse = prefix.length >= 4 &&
    prefix[0] === 0x46 && prefix[1] === 0x55 && prefix[2] === 0x53 && prefix[3] === 0x45;
  if (!isFuse || prefix.length < ENCRYPTED_HEADER_PREFIX_BYTES) {
    throw httpError(400, "This server requires ML-KEM. The upload does not have a valid Fuse v3 header.");
  }
  if (prefix[4] !== 3) {
    throw httpError(400, "This server requires ML-KEM. Uploads must use the v3 ML-KEM file format.");
  }
  const chunkSize = prefix.readUInt32BE(5);
  if (chunkSize < ENCRYPTED_MIN_CHUNK_SIZE || chunkSize > ENCRYPTED_MAX_CHUNK_SIZE) {
    throw httpError(400, "The upload header has an invalid chunk size.");
  }
  const expectedKemId = KEM_ID_BY_ALGORITHM[KEM_ALGORITHM];
  const ciphertextBytes = KEM_CIPHERTEXT_BYTES[expectedKemId];
  if (prefix[17] !== expectedKemId || prefix.readUInt16BE(18) !== ciphertextBytes) {
    throw httpError(400, "This server requires " + KEM_ALGORITHM + " for uploads.");
  }
  const headerSize = ENCRYPTED_HEADER_PREFIX_BYTES + ciphertextBytes;
  if (size < headerSize + ENCRYPTED_TAG_BYTES) {
    throw httpError(400, "The upload is too short to be a valid ML-KEM file.");
  }
}

function logUploadStart(req, res, next) {
  const contentLength = Number(req.headers["content-length"]);
  const sizeLabel = Number.isFinite(contentLength) ? formatBytes(contentLength) : "unknown size";

  console.log(`Upload request started: ${sizeLabel}`);
  req.once("aborted", () => {
    console.warn(`Upload request aborted before completion: ${sizeLabel}`);
  });

  next();
}

function receiveUpload(req, res, next) {
  upload.single("file")(req, res, function (err) {
    if (!err) return next();

    cleanupReceivedFiles(req);

    if (err instanceof multer.MulterError && err.code === "LIMIT_FILE_SIZE") {
      console.warn(`Upload rejected: file is larger than ${formatBytes(MAX_FILE_SIZE)}.`);
      return res.status(413).json({
        error: `File is larger than the ${formatBytes(MAX_FILE_SIZE)} limit.`,
      });
    }

    if (err instanceof multer.MulterError) {
      console.warn("Upload rejected by multipart parser:", err.message);
      return res.status(400).json({ error: "Upload could not be parsed." });
    }

    console.error("Upload receive error:", err);
    return res.status(500).json({ error: "Upload failed while receiving the file." });
  });
}

function receiveUploadChunk(req, res, next) {
  chunkUpload.single("file")(req, res, function (err) {
    if (!err) return next();

    cleanupReceivedFiles(req);

    if (err instanceof multer.MulterError && err.code === "LIMIT_FILE_SIZE") {
      console.warn(`Upload chunk rejected: chunk is larger than ${formatBytes(UPLOAD_CHUNK_SIZE_BYTES)}.`);
      return res.status(413).json({
        error: `Upload chunk is larger than the ${formatBytes(UPLOAD_CHUNK_SIZE_BYTES)} chunk limit.`,
      });
    }

    if (err instanceof multer.MulterError) {
      console.warn("Upload chunk rejected by multipart parser:", err.message);
      return res.status(400).json({ error: "Upload chunk could not be parsed." });
    }

    console.error("Upload chunk receive error:", err);
    return res.status(500).json({ error: "Upload failed while receiving a chunk." });
  });
}

async function appendChunkToStream(sourcePath, writeStream) {
  await new Promise((resolve, reject) => {
    const readStream = fs.createReadStream(sourcePath);
    const handleWriteError = (err) => {
      readStream.destroy();
      reject(err);
    };
    readStream.on("error", reject);
    writeStream.once("error", handleWriteError);
    readStream.on("end", () => {
      writeStream.off("error", handleWriteError);
      resolve();
    });
    readStream.pipe(writeStream, { end: false });
  });
}

async function assembleChunks(uploadDir, totalChunks, finalPath) {
  const writeStream = fs.createWriteStream(finalPath, { flags: "wx" });
  try {
    for (let index = 0; index < totalChunks; index += 1) {
      await appendChunkToStream(getChunkFilePath(uploadDir, index), writeStream);
    }
  } finally {
    await new Promise((resolve) => writeStream.end(resolve));
  }
}

// Runs an argon2 hash inside the shared slot, so an upload cannot add 64 MiB of
// unaccounted work to the pool that logins and password checks share. Answers 503
// when the pool and its queue are full, as the download route does.
async function hashWithSlot(value, options) {
  const result = await withArgon2Slot(() => argon2.hash(value, options));
  if (!result) throw httpError(503, "The server is busy. Please try again in a moment.");
  return result.value;
}

async function createFuseRecord(options) {
  const { id = nanoid(16), originalName, finalPath, size, body } = options;
  validateEncryptedUploadSize(size);
  assertKemRequiredUpload(finalPath, size);

  let passwordHash = null;
  if (body.password && body.password.length > 0) {
    passwordHash = await hashWithSlot(body.password, {
      type: argon2.argon2id,
      memoryCost: 65536,
      timeCost: 3,
      parallelism: 1,
    });
  }

  const expiresAt = parseExpiresAt(body.expiresAt);

  let maxDownloads = null;
  if (body.maxDownloads && parseInt(body.maxDownloads, 10) > 0) {
    maxDownloads = parseInt(body.maxDownloads, 10);
  }

  let downloadProofHash = null;
  const proof = body.downloadProof;
  if (proof !== undefined && proof !== null && proof !== "") {
    if (typeof proof !== "string" || !DOWNLOAD_PROOF_PATTERN.test(proof)) {
      throw httpError(400, "The download proof is invalid.");
    }
    downloadProofHash = hashDownloadProof(proof);
  }

  const ownerToken = generateOwnerToken();
  const ownerTokenHash = hashOwnerToken(ownerToken);

  db.insert.run({
    id,
    originalName,
    filePath: finalPath,
    size,
    passwordHash,
    maxDownloads,
    expiresAt,
    ownerTokenHash,
    downloadProofHash,
  });

  return {
    id,
    url: `${BASE_URL}/d/${id}`,
    ownerToken,
  };
}

// Links a new fuse to the uploader's account when they are logged in. A missing
// or invalid token, or an account deleted since the token was issued, leaves the
// fuse anonymous (account_id NULL), because accounts are optional.
function associateFuseWithAccount(req, fuseId) {
  const session = getSessionFromRequest(req);
  if (!session) return;
  // A logged-out token stays valid on paper until it expires, so refuse it here
  // as requireAccount does. Otherwise it could still write into the account.
  if (db.isSessionRevoked.get(session.tokenHash, Date.now())) return;
  if (!db.getAccountById.get(session.accountId)) return;
  db.setFuseAccount.run(session.accountId, fuseId);
}

function isFuseUnavailable(fuse) {
  if (!fuse) {
    return { unavailable: true, status: 404, error: "Share link not found." };
  }
  if (fuse.blown) {
    return { unavailable: true, status: 410, error: "This share link has expired." };
  }
  if (fuse.expires_at && new Date(fuse.expires_at + "Z") <= new Date()) {
    cleanupFuse(fuse);
    return { unavailable: true, status: 410, error: "This share link has expired." };
  }
  if (fuse.max_downloads && fuse.download_count >= fuse.max_downloads) {
    cleanupFuse(fuse);
    return { unavailable: true, status: 410, error: "This share link has reached its download limit." };
  }
  return { unavailable: false };
}

// --- API Routes ---

app.get("/api/config", (req, res) => {
  res.json({
    instanceName: INSTANCE_NAME,
    maxFileSize: MAX_FILE_SIZE,
    uploadChunkSize: UPLOAD_CHUNK_SIZE_BYTES,
    accountNumberDigits: ACCOUNT_NUMBER_DIGITS,
    rememberDays: ACCOUNT_REMEMBER_DAYS,
    kem: KEM_ALGORITHM,
    kemRequired: KEM_REQUIRED,
  });
});

app.post("/api/upload/start", limitUploadStart, (req, res) => {
  try {
    const totalSize = parseUploadInteger(req.body.totalSize);
    validateEncryptedUploadSize(totalSize);
    // A chunked upload peaks at twice its size, because the chunks and the joined
    // file sit on disk together. A declaration that cannot fit twice is refused
    // here, before the client sends gigabytes that completion would refuse.
    assertStorageBudget(
      totalSize * 2,
      undefined,
      "The server's storage budget is too small for this upload. It needs room for the chunks and the joined file at the same time.",
    );

    const uploadId = nanoid(24);
    const uploadDir = getChunkUploadDir(uploadId);
    try {
      fs.mkdirSync(uploadDir, { recursive: true });
      fs.writeFileSync(
        path.join(uploadDir, "state.json"),
        JSON.stringify({
          createdAt: new Date().toISOString(),
          totalSize,
        }),
      );
      registerChunkSession(uploadId, totalSize, req);
    } catch (err) {
      removeChunkUploadDir(uploadDir);
      throw err;
    }

    console.log(`Chunked upload started: ${uploadId} (${formatBytes(totalSize)})`);
    res.json({
      uploadId,
      chunkSize: UPLOAD_CHUNK_SIZE_BYTES,
    });
  } catch (err) {
    const status = err.status || 500;
    console.error("Chunked upload start error:", err);
    res.status(status).json({ error: err.publicMessage || "Upload could not be started." });
  }
});

app.post("/api/upload/chunk", limitUploadChunk,
  enforceUploadBudget(UPLOAD_CHUNK_PARSER_LIMIT_BYTES, `Upload chunk is larger than the ${formatBytes(UPLOAD_CHUNK_SIZE_BYTES)} chunk limit.`),
  limitUploadBodyIdle, logUploadStart, receiveUploadChunk, (req, res) => {
  try {
    if (!req.file) {
      return res.status(400).json({ error: "No chunk provided." });
    }

    const uploadId = String(req.body.uploadId || "");
    const uploadDir = getChunkUploadDir(uploadId);
    // The in-memory session holds the byte accounting. Requiring it makes a
    // session that survived only as files (after a restart) fail closed instead
    // of accepting chunks the budget can no longer measure.
    const session = chunkSessions.get(uploadId);
    if (!uploadDir || !session || !fs.existsSync(uploadDir)) {
      cleanupReceivedFiles(req);
      return res.status(404).json({ error: "Chunked upload session not found." });
    }

    const chunkIndex = parseUploadInteger(req.body.chunkIndex);
    const totalChunks = parseUploadInteger(req.body.totalChunks);
    const totalSize = parseUploadInteger(req.body.totalSize);
    validateEncryptedUploadSize(totalSize);

    if (!Number.isSafeInteger(totalChunks) || totalChunks < 1 || totalChunks > MAX_UPLOAD_CHUNKS) {
      cleanupReceivedFiles(req);
      return res.status(400).json({ error: "Total chunk count is invalid." });
    }
    if (!Number.isSafeInteger(chunkIndex) || chunkIndex < 0 || chunkIndex >= totalChunks) {
      cleanupReceivedFiles(req);
      return res.status(400).json({ error: "Chunk index is invalid." });
    }
    // The size was fixed when the session started. A later request cannot
    // substitute a larger one and so cannot raise the session's ceiling.
    if (totalSize !== session.declaredBytes) {
      cleanupReceivedFiles(req);
      return res.status(400).json({ error: "Upload size does not match the size declared at start." });
    }

    // Count the bytes this session will actually hold: the sum of the chunk
    // records it has written, minus any earlier record at the same index. A
    // session may never store more than it declared, so the disk cost of a
    // chunked upload is bounded by one upload however many chunks it sends.
    const previousBytes = session.chunks.get(chunkIndex) || 0;
    const nextReceivedBytes = session.receivedBytes - previousBytes + req.file.size;
    if (!Number.isSafeInteger(nextReceivedBytes) || nextReceivedBytes > session.declaredBytes) {
      cleanupReceivedFiles(req);
      return res.status(413).json({ error: "Upload chunks exceed the size declared at start." });
    }
    // The reservation covers this temp file until it becomes part of the
    // session below. Release it first so the bytes are not counted twice, then
    // count them through the session.
    if (req.releaseUploadBudget) req.releaseUploadBudget();
    assertStorageBudget(nextReceivedBytes, uploadId);

    const chunkPath = getChunkFilePath(uploadDir, chunkIndex);
    removeFileAtPath(chunkPath);
    fs.renameSync(req.file.path, chunkPath);
    session.chunks.set(chunkIndex, req.file.size);
    session.receivedBytes = nextReceivedBytes;
    session.lastProgressAt = Date.now();

    res.json({ ok: true, receivedBytes: session.receivedBytes });
  } catch (err) {
    console.error("Chunked upload chunk error:", err);
    cleanupReceivedFiles(req);
    res.status(err.status || 500).json({ error: err.publicMessage || "Upload chunk failed." });
  } finally {
    if (req.releaseUploadBudget) req.releaseUploadBudget();
  }
});

app.post("/api/upload/complete", limitUploadComplete, async (req, res) => {
  const uploadId = String(req.body.uploadId || "");
  const uploadDir = getChunkUploadDir(uploadId);
  // The session directory is renamed to this path to claim it, so a second call
  // for the same upload finds no session instead of storing a second copy.
  const claimDir = uploadDir ? `${uploadDir}.claim` : null;
  let claimed = false;
  let finalPath = null;
  let releaseStorage = null;

  try {
    if (!uploadDir || !fs.existsSync(uploadDir)) {
      return res.status(404).json({ error: "Chunked upload session not found." });
    }

    const totalChunks = parseUploadInteger(req.body.totalChunks);
    const totalSize = parseUploadInteger(req.body.totalSize);
    validateEncryptedUploadSize(totalSize);

    // The size was declared when the session started; completion must not be
    // able to substitute a different one and mislabel the stored bytes.
    let declaredSize = null;
    try {
      declaredSize = parseUploadInteger(
        JSON.parse(fs.readFileSync(path.join(uploadDir, "state.json"), "utf8")).totalSize,
      );
    } catch (_) {
      declaredSize = null;
    }
    if (declaredSize === null || declaredSize !== totalSize) {
      return res.status(400).json({ error: "Upload size does not match the size declared at start." });
    }

    if (!Number.isSafeInteger(totalChunks) || totalChunks < 1 || totalChunks > MAX_UPLOAD_CHUNKS) {
      return res.status(400).json({ error: "Total chunk count is invalid." });
    }

    let receivedSize = 0;
    for (let index = 0; index < totalChunks; index += 1) {
      const chunkPath = getChunkFilePath(uploadDir, index);
      if (!fs.existsSync(chunkPath)) {
        return res.status(400).json({ error: "Upload is missing one or more chunks." });
      }
      receivedSize += fs.statSync(chunkPath).size;
    }

    if (receivedSize !== totalSize) {
      return res.status(400).json({ error: "Uploaded chunks do not match the expected size." });
    }

    // Reserve the bytes and claim the session in one synchronous section, before
    // any await. Every concurrent call used to pass the same budget check and
    // assemble its own copy; now one call reserves, and the others find no
    // session directory and answer 404. The reservation covers two copies: the
    // chunks stay on disk while the joined file is written, and the chunks are
    // deleted only after the row is in, so the peak is 2 x totalSize.
    try {
      releaseStorage = reserveStorageBudget(totalSize * 2, uploadId);
    } catch (err) {
      // The join cannot start while this much is stored, and nothing has been
      // claimed yet. Drop the chunks now instead of holding the budget until the
      // idle prune, which cannot make this upload fit. The accounting goes first,
      // so a file that cannot be deleted still stops counting.
      releaseChunkSession(uploadId);
      try {
        removeChunkUploadDir(uploadDir);
      } catch (cleanupError) {
        console.warn(`Could not remove the chunks of ${uploadId}: ${cleanupError.message}`);
      }
      throw err;
    }
    try {
      fs.renameSync(uploadDir, claimDir);
    } catch (err) {
      if (err.code === "ENOENT") {
        return res.status(404).json({ error: "Chunked upload session not found." });
      }
      throw err;
    }
    claimed = true;

    const id = nanoid(16);
    finalPath = path.join(UPLOAD_DIR, id);
    await assembleChunks(claimDir, totalChunks, finalPath);

    const assembledSize = fs.statSync(finalPath).size;
    if (assembledSize !== totalSize) {
      throw httpError(400, "Assembled upload does not match the expected size.");
    }

    const result = await createFuseRecord({
      id,
      originalName: normalizeOriginalName(req.body.originalName),
      finalPath,
      size: assembledSize,
      body: req.body,
    });
    associateFuseWithAccount(req, result.id);

    removeChunkUploadDir(claimDir);
    releaseChunkSession(uploadId);
    res.json(result);
    console.log(`Chunked upload stored: ${result.id} (${formatBytes(assembledSize)})`);
  } catch (err) {
    console.error("Chunked upload complete error:", err);
    tryRemoveFileAtPath(finalPath);
    if (claimed) {
      // The session was claimed, so it cannot be retried: drop its chunks and the
      // in-memory accounting with them.
      removeChunkUploadDir(claimDir);
      releaseChunkSession(uploadId);
    }
    res.status(err.status || 500).json({ error: err.publicMessage || "Upload could not be completed." });
  } finally {
    if (releaseStorage) releaseStorage();
  }
});

app.post("/api/upload", limitUploadSingle,
  enforceUploadBudget(MAX_FILE_SIZE + ENCRYPTED_FILE_OVERHEAD_BYTES, `File is larger than the ${formatBytes(MAX_FILE_SIZE)} limit.`),
  limitUploadBodyIdle, logUploadStart, receiveUpload, async (req, res) => {
  let finalPath = null;
  // The pre-parse reservation holds this body's declared bytes, so it is
  // released once the row is in, or on failure.
  let releaseStorage = req.releaseUploadBudget;

  try {
    if (!req.file) {
      return res.status(400).json({ error: "No file provided." });
    }

    const id = nanoid(16);
    const { originalname, path: tmpPath, size } = req.file;
    console.log(`Upload received: ${safeLogValue(originalname)} (${formatBytes(size)})`);

    finalPath = path.join(UPLOAD_DIR, id);
    fs.renameSync(tmpPath, finalPath);

    const result = await createFuseRecord({
      id,
      originalName: normalizeOriginalName(originalname),
      finalPath,
      size,
      body: req.body,
    });
    associateFuseWithAccount(req, result.id);

    res.json(result);
    console.log(`Upload stored: ${result.id} (${formatBytes(size)})`);
  } catch (err) {
    console.error("Upload error:", err);
    cleanupReceivedFiles(req);
    removeFileAtPath(finalPath);
    res.status(err.status || 500).json({ error: err.publicMessage || "Upload failed." });
  } finally {
    if (releaseStorage) releaseStorage();
  }
});

app.get("/api/fuse/:id", (req, res) => {
  const fuse = db.getById.get(req.params.id);
  const availability = isFuseUnavailable(fuse);
  if (availability.unavailable) {
    return res.status(availability.status).json({ error: availability.error });
  }

  res.json({
    id: fuse.id,
    originalName: fuse.original_name,
    size: fuse.size,
    hasPassword: !!fuse.password_hash,
    maxDownloads: fuse.max_downloads,
    downloadCount: fuse.download_count,
    expiresAt: fuse.expires_at,
    createdAt: fuse.created_at,
  });
});

app.post("/api/fuse/:id/revoke", (req, res) => {
  const fuse = db.getById.get(req.params.id);
  const availability = isFuseUnavailable(fuse);
  if (availability.unavailable && availability.status !== 410) {
    return res.status(availability.status).json({ error: availability.error });
  }
  if (!fuse) {
    return res.status(404).json({ error: "Share link not found." });
  }

  const ownerToken = (req.body && req.body.ownerToken) || "";
  if (!ownerToken) {
    return res.status(401).json({ error: "Owner token required." });
  }
  if (typeof ownerToken !== "string" || !fuse.owner_token_hash || !safeHashEquals(hashOwnerToken(ownerToken), fuse.owner_token_hash)) {
    return res.status(403).json({ error: "Owner token is invalid." });
  }

  stopActiveDownloads(fuse.id);
  cleanupFuse(fuse);
  return res.json({ ok: true, message: "Fuse blown." });
});

// Clears the fuse-wide password lock and the address counters for this fuse.
// Only the owner token can call this, so an attacker cannot lift the lockout.
app.post("/api/fuse/:id/reset-password-lock", (req, res) => {
  const fuse = db.getById.get(req.params.id);
  if (!fuse) {
    return res.status(404).json({ error: "Share link not found." });
  }
  const availability = isFuseUnavailable(fuse);
  if (availability.unavailable) {
    return res.status(availability.status).json({ error: availability.error });
  }

  const ownerToken = (req.body && req.body.ownerToken) || "";
  if (!ownerToken) {
    return res.status(401).json({ error: "Owner token required." });
  }
  if (typeof ownerToken !== "string" || !fuse.owner_token_hash || !safeHashEquals(hashOwnerToken(ownerToken), fuse.owner_token_hash)) {
    return res.status(403).json({ error: "Owner token is invalid." });
  }

  resetFusePasswordLock(fuse.id);
  return res.json({ ok: true, message: "Password lock reset." });
});

app.post("/api/fuse/:id/download", async (req, res) => {
  const fuse = db.getById.get(req.params.id);
  const availability = isFuseUnavailable(fuse);
  if (availability.unavailable) {
    return res.status(availability.status).json({ error: availability.error });
  }

  // A link created with the current client stores a hash of a proof derived
  // from its key. Without the proof, an ID alone cannot consume a download
  // slot. Old rows have no hash and keep working.
  if (fuse.download_proof_hash) {
    const proof = req.get("x-fuse-proof");
    if (typeof proof !== "string" || !safeHashEquals(hashDownloadProof(proof), fuse.download_proof_hash)) {
      return res.status(403).json({ error: "The share link key is missing or wrong." });
    }
  }

  // Tie the in-flight tracking to the whole request lifetime. If the client
  // leaves during the password check, no slot is reserved and no entry leaks.
  let downloadEntry = null;
  let downloadStream = null;
  let responseClosed = false;
  function onResponseDone() {
    responseClosed = true;
    if (downloadStream && !downloadStream.destroyed) {
      downloadStream.destroy();
    }
    downloadStream = null;
    if (downloadEntry) {
      const entry = downloadEntry;
      downloadEntry = null;
      endDownload(fuse.id, entry);
    }
  }
  res.once("close", onResponseDone);
  res.once("error", onResponseDone);

  if (fuse.password_hash) {
    const { password } = req.body || {};
    if (password === undefined || password === null || password === "") {
      return res.status(401).json({ error: "Password required.", needsPassword: true });
    }
    // argon2.verify throws on a non-string (object/number/boolean), and an
    // unhandled rejection in this async handler kills the process.
    if (typeof password !== "string") {
      return res.status(400).json({ error: "Password must be text.", needsPassword: true });
    }
    if (isPasswordBlocked(fuse.id, req) || isFusePasswordBlocked(fuse.id) || isPasswordCheckBlocked(fuse.id, req)) {
      return res.status(429).json({
        error: "Too many password attempts. Please try again later.",
        needsPassword: true,
      });
    }
    // The check and all counters run inside the argon2 slot, right before the
    // hash. An attempt that never reaches argon2 (a full pool answers 503) is
    // not a wrong password, so it must not count. The counts are raised before
    // the await, so a queued burst still cannot all pass on one stale count.
    let checked;
    try {
      checked = await withArgon2Slot(async function () {
        if (isPasswordBlocked(fuse.id, req) || isFusePasswordBlocked(fuse.id) || isPasswordCheckBlocked(fuse.id, req)) {
          return { blocked: true, verified: false };
        }
        registerPasswordFailure(fuse.id, req);
        registerFusePasswordFailure(fuse.id);
        registerPasswordCheck(fuse.id, req);
        return { blocked: false, verified: await argon2.verify(fuse.password_hash, password) };
      });
    } catch (err) {
      console.error("Password verification error:", err);
      return res.status(500).json({ error: "The password could not be verified." });
    }
    if (!checked) {
      return res.status(503).json({ error: "The server is busy. Please try again in a moment." });
    }
    if (checked.value.blocked) {
      return res.status(429).json({
        error: "Too many password attempts. Please try again later.",
        needsPassword: true,
      });
    }
    if (!checked.value.verified) {
      return res.status(403).json({ error: "The password is incorrect. Please try again." });
    }
    // Cancel only this attempt's wrong-password reservation. Earlier wrong
    // guesses stay counted, and the separate check counter stays raised.
    cancelPasswordFailure(fuse.id, req);
    cancelFusePasswordAttempt(fuse.id);
  }

  // A client that left during the password await must not reserve a slot.
  if (responseClosed || req.aborted || res.destroyed) {
    return;
  }

  // Reserve the download slot atomically. Password verification above awaits,
  // so a read-then-increment would let concurrent requests exceed
  // maxDownloads (17 of 20 did). A single UPDATE with the guard closes the race.
  // The in-flight entry is taken first so a concurrent cleanup defers the unlink
  // until this response has finished with the file.
  downloadEntry = { res, stream: null };
  beginDownload(fuse.id, downloadEntry);

  if (db.reserveDownloadSlot.run(fuse.id).changes !== 1) {
    const latest = db.getById.get(fuse.id);
    if (latest && !latest.blown) {
      cleanupFuse(latest);
    }
    return res.status(410).json({ error: "This share link is no longer available." });
  }

  const updatedFuse = db.getById.get(fuse.id);
  const shouldBlowAfterSend = !!(updatedFuse.max_downloads && updatedFuse.download_count >= updatedFuse.max_downloads);

  if (!fs.existsSync(fuse.file_path)) {
    if (shouldBlowAfterSend) {
      cleanupFuse(updatedFuse);
    }
    return res.status(410).json({ error: "The file is no longer available." });
  }

  res.setHeader("Content-Disposition", `attachment; filename="${encodeURIComponent(fuse.original_name)}"`);
  res.setHeader("Content-Type", "application/octet-stream");
  res.setHeader("Content-Length", fuse.size);

  const stream = fs.createReadStream(fuse.file_path);
  downloadStream = stream;
  downloadEntry.stream = stream;

  stream.on("error", (error) => {
    console.error("Download stream error:", error);
    if (!res.headersSent) {
      return res.status(500).json({ error: "Download failed." });
    }
    res.destroy(error);
  });

  if (shouldBlowAfterSend) {
    res.on("finish", () => {
      const latest = db.getById.get(fuse.id);
      if (latest && !latest.blown && latest.max_downloads && latest.download_count >= latest.max_downloads) {
        cleanupFuse(latest);
      }
    });
  }

  stream.pipe(res);
});

// --- Account API Routes ---

// Bounded-concurrency gate. `release()` hands a held slot directly to the next
// waiter, so `active` never exceeds maxActive; once the queue is full, acquire()
// returns null and the caller is shed with a 503.
function createConcurrencyLimiter(maxActive, maxQueue) {
  let active = 0;
  const queue = [];
  return {
    acquire() {
      if (active < maxActive) {
        active += 1;
        return Promise.resolve();
      }
      if (queue.length >= maxQueue) {
        return null;
      }
      return new Promise((resolve) => { queue.push(resolve); });
    },
    release() {
      const next = queue.shift();
      if (next) {
        next();
      } else {
        active -= 1;
      }
    },
  };
}

// Caps concurrent account-number argon2 work across the server. The ceiling does
// not depend on the source address, so rotating through VPNs or proxies cannot
// raise the total guess rate past what one server can hash. The per-address
// limiter in front of it is only triage. There is no CAPTCHA or proof of work,
// because those lock out many users and the cap plus the 2^66 keyspace covers
// this job.
const argon2Slots = createConcurrencyLimiter(ACCOUNT_LOGIN_MAX_CONCURRENT, ACCOUNT_LOGIN_MAX_QUEUE);

// Runs one expensive verification inside the shared argon2 pool, so the download
// route cannot exceed the same server-wide ceiling as account logins. Returns
// null when the pool and its queue are full; the caller answers 503.
async function withArgon2Slot(fn) {
  const slot = argon2Slots.acquire();
  if (!slot) return null;
  try {
    await slot;
    return { value: await fn() };
  } finally {
    argon2Slots.release();
  }
}

// Wraps an account handler so its argon2 work runs inside one shared slot. The
// slot is released in `finally`, after the handler's promise settles, so a
// client that closes the connection cannot free it while the hash still runs.
function withArgon2Concurrency(handler) {
  return async function (req, res, next) {
    const slot = argon2Slots.acquire();
    if (!slot) {
      return res.status(503).json({ error: "The server is busy. Please try again in a moment." });
    }
    await slot;
    try {
      await handler(req, res, next);
    } catch (err) {
      // An async handler that throws must not leave the request hanging or the
      // process with an unhandled rejection.
      console.error("Account route error:", err);
      if (!res.headersSent) {
        res.status(500).json({ error: "The request could not be completed. Please try again." });
      }
    } finally {
      argon2Slots.release();
    }
  };
}

app.post("/api/account/create", limitAccountCreate, withArgon2Concurrency(async (req, res) => {
  const authenticator = normalizeAuthenticator(req.body && req.body.authenticator);
  if (!authenticator) {
    return res.status(400).json({ error: "A valid account authenticator is required." });
  }
  try {
    const id = nanoid(16);
    const verifyHash = await hashAccountNumber(authenticator);
    db.insertAccount.run({ id, lookupHash: hashAccountLookup(authenticator), verifyHash });

    const remember = Boolean(req.body && req.body.remember) && ACCOUNT_REMEMBER_MS > 0;
    const { token, expiresAt } = issueSessionToken(id, remember ? ACCOUNT_REMEMBER_MS : ACCOUNT_SESSION_TTL_MS);
    console.log(`Account created: ${id}`);
    // No account number is sent or stored. The client generated it and derived
    // this authenticator from it; the server never sees the number itself.
    res.json({ sessionToken: token, expiresAt });
  } catch (err) {
    // A UNIQUE violation means this authenticator already has an account (the
    // same number was generated twice, or the client retried a request that had
    // already succeeded). That is a client-visible conflict, not a server error.
    if (err && (err.code === "SQLITE_CONSTRAINT_UNIQUE" || err.code === "SQLITE_CONSTRAINT_PRIMARYKEY")) {
      return res.status(409).json({ error: "This account already exists.", duplicate: true });
    }
    console.error("Account create error:", err);
    res.status(500).json({ error: "Could not create account. Please try again." });
  }
}));

// Cheap login checks run before the shared argon2 queue. A blocked address or
// a malformed request must not take a slot or a queue place.
function loginPrecheck(req, res, next) {
  if (isLoginBlocked(req) || isLoginRequestBlocked(req)) {
    return res.status(429).json({ error: "Too many login attempts. Please try again later." });
  }
  const authenticator = normalizeAuthenticator(req.body && req.body.authenticator);
  if (!authenticator) {
    registerLoginFailure(req);
    return res.status(400).json({ error: "A valid account authenticator is required." });
  }
  req.loginAuthenticator = authenticator;
  next();
}

app.post("/api/account/login", loginPrecheck, withArgon2Concurrency(async (req, res) => {
  // Check again once the slot is held, for requests that waited in the queue.
  if (isLoginBlocked(req) || isLoginRequestBlocked(req)) {
    return res.status(429).json({ error: "Too many login attempts. Please try again later." });
  }
  const authenticator = req.loginAuthenticator;
  // Count the request and the failure reservation before the argon2 wait, so a
  // parallel burst cannot all read the same count below the limit. A correct
  // login cancels only its failure reservation; the request count stays.
  registerLoginRequest(req);
  registerLoginFailure(req);

  // Look up by deterministic HMAC, then verify. verifyAccountConstantTime always
  // runs argon2 (against a decoy when the row is missing), so a wrong credential
  // and a non-existent one are indistinguishable by timing or response.
  const account = db.getAccountByLookup.get(hashAccountLookup(authenticator));
  const valid = await verifyAccountConstantTime(authenticator, account);
  if (!valid) {
    return res.status(403).json({ error: "Account number is incorrect." });
  }

  cancelLoginFailure(req);
  const remember = Boolean(req.body && req.body.remember) && ACCOUNT_REMEMBER_MS > 0;
  const { token, expiresAt } = issueSessionToken(account.id, remember ? ACCOUNT_REMEMBER_MS : ACCOUNT_SESSION_TTL_MS);
  res.json({ sessionToken: token, expiresAt });
}));

// Ends the session for this token on the server, not only in the browser. The
// client clears its copy too, but a copied token stops working here.
app.post("/api/account/logout", requireAccount, (req, res) => {
  const session = getSessionFromRequest(req);
  if (session) {
    db.revokeSession.run(session.tokenHash, session.expiresAt);
  }
  res.json({ ok: true });
});

app.get("/api/account/fuses", requireAccount, (req, res) => {
  const fuses = [];
  for (const fuse of db.getActiveFusesByAccount.all(req.accountId)) {
    // Reuse the download availability check; it also purges expired/over-limit
    // fuses, which is exactly the "expired fuses auto-removed" behaviour we want.
    if (isFuseUnavailable(fuse).unavailable) continue;
    fuses.push({
      id: fuse.id,
      originalName: fuse.original_name,
      size: fuse.size,
      maxDownloads: fuse.max_downloads,
      downloadCount: fuse.download_count,
      expiresAt: fuse.expires_at,
      createdAt: fuse.created_at,
      vaultBlob: fuse.vault_blob || null,
    });
  }
  res.json({ fuses });
});

app.post("/api/account/fuses/:id/blow", requireAccount, (req, res) => {
  const fuse = db.getFuseByIdAndAccount.get(req.params.id, req.accountId);
  if (!fuse) {
    return res.status(404).json({ error: "Fuse not found for this account." });
  }
  if (!fuse.blown) {
    stopActiveDownloads(fuse.id);
    cleanupFuse(fuse);
  }
  res.json({ ok: true, message: "Fuse blown." });
});

app.post("/api/account/vault", requireAccount, (req, res) => {
  const fuseId = req.body && req.body.fuseId;
  const blob = req.body && req.body.blob;
  // The blob is opaque client-encrypted ciphertext; the server only checks it is
  // a small string it can store, never reads it.
  if (typeof fuseId !== "string" || typeof blob !== "string" || !blob || blob.length > 8192) {
    return res.status(400).json({ error: "Invalid vault entry." });
  }
  if (!db.getFuseByIdAndAccount.get(fuseId, req.accountId)) {
    return res.status(404).json({ error: "Fuse not found for this account." });
  }
  db.setFuseVault.run(blob, fuseId, req.accountId);
  res.json({ ok: true });
});

// Deletion re-authentication uses the shared argon2 pool, so its cheap checks
// and attempt limit run before a slot is taken.
function deletePrecheck(req, res, next) {
  if (isDeleteBlocked(req)) {
    return res.status(429).json({ error: "Too many incorrect account number attempts. Please try again later." });
  }
  const authenticator = normalizeAuthenticator(req.body && req.body.authenticator);
  if (!authenticator) {
    return res.status(400).json({ error: "Re-enter your account number to confirm deletion." });
  }
  req.deleteAuthenticator = authenticator;
  next();
}

app.post("/api/account/delete", requireAccount, deletePrecheck, withArgon2Concurrency(async (req, res) => {
  const account = db.getAccountById.get(req.accountId);
  if (!account) {
    return res.status(404).json({ error: "Account not found." });
  }
  if (isDeleteBlocked(req)) {
    return res.status(429).json({ error: "Too many incorrect account number attempts. Please try again later." });
  }

  // Re-authenticate with the account number (the client sends the authenticator
  // derived from it): an irreversible, destructive action must not be possible
  // with only a borrowed/stolen session token.
  registerDeleteAttempt(req);
  if (!(await verifyAccountConstantTime(req.deleteAuthenticator, account))) {
    return res.status(403).json({ error: "Account number is incorrect." });
  }

  // Crypto-shred: unlink the ciphertext files, then the rows that no longer have
  // one, then the account. Only one-way hashes were ever stored, so deleting the
  // rows is the wipe; residual bytes are useless ciphertext. Active download
  // responses are stopped first, so revocation takes effect at once.
  const fuses = db.getFusesByAccount.all(req.accountId);
  for (const fuse of fuses) {
    stopActiveDownloads(fuse.id);
    cleanupFuse(fuse);
  }
  sweepBlownFuses();
  db.deleteAccount.run(req.accountId);

  console.log(`Account deleted: ${req.accountId} (${fuses.length} fuses removed)`);
  res.json({ ok: true, message: "Account and all fuses deleted." });
}));

// Adds a content hash to local script URLs, so a new HTML page can never pair
// with an old cached script (for example after an element is removed).
const scriptVersionCache = new Map();
function versionedScriptSrc(src) {
  const rawSrc = src.split("?")[0];
  if (!rawSrc || /^(?:[a-z][a-z0-9+.-]*:|\/)/i.test(rawSrc)) return src;
  const clean = rawSrc.replace(/\\/g, "/");
  if (clean.split("/").includes("..")) return src;
  const filePath = path.join(__dirname, "public", clean);
  try {
    const stat = fs.statSync(filePath);
    const key = `${filePath}:${stat.mtimeMs}:${stat.size}`;
    let version = scriptVersionCache.get(key);
    if (!version) {
      version = crypto.createHash("sha256").update(fs.readFileSync(filePath)).digest("hex").slice(0, 12);
      if (scriptVersionCache.size > 100) scriptVersionCache.clear();
      scriptVersionCache.set(key, version);
    }
    return `${rawSrc}?v=${version}`;
  } catch (_) {
    return src;
  }
}
function versionScriptTags(html) {
  return html.replace(/<script\b([^>]*?)\bsrc="([^"]+)"([^>]*)>/gi, function (match, before, src, after) {
    return `<script${before}src="${versionedScriptSrc(src)}"${after}>`;
  });
}

// Serves an HTML page with a <base> tag injected so the page's relative asset
// and API paths resolve correctly whether Fuse is mounted at the root ("/") or
// a sub-path ("/fuse/"). The <base> is path-only, so it works on any host.
function sendHtml(res, filename) {
  res.setHeader("Cache-Control", "no-cache");
  fs.readFile(path.join(__dirname, "public", filename), "utf8", (err, html) => {
    if (err) {
      console.error(`Failed to read ${filename}:`, err);
      return res.status(500).send("Page unavailable.");
    }
    const withBase = html.replace("<head>", `<head>\n  <base href="${BASE_PATH}/">`);
    res.type("html").send(versionScriptTags(withBase));
  });
}

app.get("/", (req, res) => sendHtml(res, "index.html"));

app.get("/d/:id", (req, res) => sendHtml(res, "index.html"));

app.get("/revoke/:id", (req, res) => sendHtml(res, "revoke.html"));

app.get("/account", (req, res) => sendHtml(res, "account.html"));

// Final error handler. Malformed requests (invalid JSON, oversized bodies) get a
// short JSON reply, never Express's default page with err.stack.
app.use(function (err, req, res, next) {
  const status = Number.isInteger(err && err.status) && err.status >= 400 && err.status < 600 ? err.status : 500;
  if (status >= 500) {
    console.error("Unhandled request error:", err);
  } else {
    console.warn(`Rejected malformed request: ${status} (${safeLogValue((err && (err.type || err.name)) || "error")})`);
  }
  if (res.headersSent) {
    req.destroy();
    return;
  }
  const message =
    status === 400 ? "The request could not be parsed." :
    status === 413 ? "The request body is too large." :
    status === 500 ? "The request could not be completed. Please try again." :
    "The request is invalid.";
  res.status(status).json({ error: message });
});

// --- Cleanup ---

// Responses currently streaming a fuse's file, keyed by fuse ID. Expiry/limit
// cleanup marks the fuse blown immediately (no new downloads start), but the
// unlink is deferred while a response still holds the file: the winner of the
// last download slot may not have opened it yet, and unlinking underneath it
// turned an exhausted fuse into a 500 instead of a served download. Owner
// revoke and account deletion stop these responses instead of deferring.
const activeDownloads = new Map(); // fuseId -> Set<{ res, stream }>

function beginDownload(fuseId, entry) {
  let entries = activeDownloads.get(fuseId);
  if (!entries) {
    entries = new Set();
    activeDownloads.set(fuseId, entries);
  }
  entries.add(entry);
}

function hasActiveDownloads(fuseId) {
  const entries = activeDownloads.get(fuseId);
  return Boolean(entries && entries.size > 0);
}

function endDownload(fuseId, entry) {
  const entries = activeDownloads.get(fuseId);
  if (!entries) return;
  if (entry) entries.delete(entry);
  if (entries.size > 0) return;
  activeDownloads.delete(fuseId);
  const latest = db.getById.get(fuseId);
  if (latest && latest.blown && tryRemoveFileAtPath(latest.file_path)) {
    db.deleteById.run(fuseId);
  }
}

// Owner revoke and account deletion must stop bytes already in flight. The
// response 'close' handler still untracks each entry and removes the file.
function stopActiveDownloads(fuseId) {
  const entries = activeDownloads.get(fuseId);
  if (!entries) return;
  for (const entry of Array.from(entries)) {
    if (entry.stream && !entry.stream.destroyed) entry.stream.destroy();
    if (entry.res && !entry.res.destroyed) entry.res.destroy();
  }
}

function cleanupFuse(fuse) {
  db.blowFuse.run(fuse.id);
  if (hasActiveDownloads(fuse.id)) {
    // A response still holds the file. The row stays until the file is gone, so
    // its 'close' handler can still find the path and unlink it.
    return;
  }
  if (tryRemoveFileAtPath(fuse.file_path)) {
    // The row goes with the file, so neither can outlive the other.
    db.deleteById.run(fuse.id);
  }
}

// Removes the file of every row that is already blown, then the row. It finishes
// a deferred unlink when a response never closed, retries one that failed, and
// recovers the rows a restart left behind.
function sweepBlownFuses() {
  for (const fuse of db.getBlown.all()) {
    if (hasActiveDownloads(fuse.id)) continue;
    if (tryRemoveFileAtPath(fuse.file_path)) {
      db.deleteById.run(fuse.id);
    }
  }
}

function runCleanup() {
  const expired = db.getExpired.all();
  for (const fuse of expired) {
    console.log(`Blowing fuse: ${fuse.id} (${safeLogValue(fuse.original_name)})`);
    cleanupFuse(fuse);
  }
  pruneIdleChunkSessions();
  cleanupExpiredChunkUploads();
  sweepBlownFuses();
  pruneLimiterState();
  db.pruneRevokedSessions.run(Date.now());
}

function cleanupExpiredChunkUploads() {
  if (!fs.existsSync(CHUNK_UPLOAD_DIR)) return;

  const now = Date.now();
  const entries = fs.readdirSync(CHUNK_UPLOAD_DIR, { withFileTypes: true });
  for (const entry of entries) {
    if (!entry.isDirectory()) continue;

    const uploadDir = path.join(CHUNK_UPLOAD_DIR, entry.name);
    try {
      const ageMs = now - fs.statSync(uploadDir).mtimeMs;
      if (ageMs > CHUNK_UPLOAD_TTL_MS) {
        console.log(`Removing incomplete chunked upload: ${entry.name}`);
        removeChunkUploadDir(uploadDir);
        releaseChunkSession(entry.name);
      }
    } catch (err) {
      // A directory that a completion removed first is not an error, and an
      // uncaught one here would end the process from the timer callback.
      console.warn(`Chunk cleanup skipped ${entry.name}: ${err.message}`);
    }
  }
}

// --- Start Server ---

let server;
if (SSL_CERT && SSL_KEY) {
  const sslOptions = {
    cert: fs.readFileSync(SSL_CERT),
    key: fs.readFileSync(SSL_KEY),
  };
  server = https.createServer(sslOptions, app);
} else {
  server = http.createServer(app);
}

server.requestTimeout = UPLOAD_TIMEOUT_MS;

// Only bind the port and start the cleanup timer when run directly. Importing
// this file (e.g. from a test) exposes the helpers below without side effects.
if (require.main === module) {
  validateConfiguration();
  setInterval(runCleanup, CLEANUP_INTERVAL);
  // Limiter windows are 15 minutes; sweep their maps far more often than the
  // full cleanup pass so idle keys are dropped promptly.
  const limiterPruneTimer = setInterval(pruneLimiterState, 60 * 1000);
  limiterPruneTimer.unref();
  server.listen(PORT, () => {
    const protocol = SSL_CERT && SSL_KEY ? "https" : "http";
    console.log(`${INSTANCE_NAME} is running at ${protocol}://localhost:${PORT}`);
    console.log(`Max file size: ${(MAX_FILE_SIZE / 1024 / 1024).toFixed(0)} MB`);
    console.log(`Upload request timeout: ${UPLOAD_TIMEOUT_MINUTES === 0 ? "disabled" : `${UPLOAD_TIMEOUT_MINUTES} minutes`}`);
    restoreChunkSessions();
    runCleanup();
  });
}

module.exports = {
  app,
  parseTrustProxy,
  normalizeAuthenticator,
  hashAccountLookup,
  hashAccountNumber,
  verifyAccountNumberHash,
  verifyAccountConstantTime,
  signSessionPayload,
  issueSessionToken,
  verifySessionToken,
  getSessionFromRequest,
  requireAccount,
};
