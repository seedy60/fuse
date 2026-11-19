# Fuse — Second Security Audit & Penetration Test

**Target:** `seedy60/fuse`, commit `883af75` plus the uncommitted remediation from the first audit (`server.js`, `db.js`, `package.json`, `package-lock.json`, `README.md`, `.env.example`).
**Method:** full source review of the current tree and a local penetration test against an isolated copy (separate SQLite database, separate upload directory, dummy accounts and files, loopback only). No deployed endpoint was contacted.
**Profile:** `standard` intent, single reviewer. There is no sub-agent facility in this environment and the run is confined to the project directory, so the six-phase workflow was executed sequentially and the deliverables are consolidated into this file rather than the default `~/security-audit-skill/<repo>/run-1` layout.
**Credential material:** `.env` was not read. Only boolean/length checks were used (peppers 360 characters, non-placeholder; `FUSE_TRUST_PROXY=1`).

---

## Verdict

The first audit's fixes hold, and the dependency tree is clean (`npm audit`: 0 vulnerabilities). This pass found seven confirmed issues, including one that re-establishes a single-request remote crash and two that blunt the new abuse controls.

| # | Severity | Finding | Status |
|---|---|---|---|
| A1 | **High** | Non-string `password` throws inside the async download handler → unhandled rejection → process exit | Reproduced |
| A2 | **Medium** | Per-fuse attempt counters let anyone holding a link lock the fuse for the block window (30 min) | Reproduced |
| A3 | **Medium** | Rotating `X-Forwarded-For` bypasses the new upload and account-creation rate limits under the repository's `trust proxy` setting | Reproduced |
| A4 | **Medium** | Storage-budget check and insert are not atomic across the hash `await`; concurrent uploads exceed the ceiling | Reproduced |
| A5 | **Medium** | Rate-limiter state is keyed by attacker-controlled IP with no size cap → memory exhaustion | Reproduced |
| A6 | Low | Pre-existing fuses with an unparseable `expires_at` are now bricked and blown on first access | Reproduced |
| A7 | **Medium** | Unlimited multipart text fields are buffered in memory (~2.5× amplification) | Reproduced |
| A8 | Info | Duplicate authenticator on account creation returns `500` | Source |
| A9 | Info | `upload/complete` accepts a `totalSize` different from the uploaded session's declaration | Source |
| A10 | Info | HSTS is only sent when Node terminates TLS, not behind a proxy | Source |

---

## A1 — Non-string password kills the process — High

**Where:** `server.js`, `POST /api/fuse/:id/download`, password branch:

```js
const { password } = req.body || {};
if (!password) return res.status(401)...
const verifiedPassword = await withArgon2Slot(() => argon2.verify(fuse.password_hash, password));
```

`password` is never type-checked. `argon2.verify` throws `TypeError [ERR_INVALID_ARG_TYPE]` for an object, number or boolean. The route is `async`; Express 4 does not observe rejected promises, so the rejection is unhandled and Node 24 exits.

**Evidence** (isolated copy, one password-protected fuse, `curl`-equivalent JSON POST in the harness):

| `password` value | Result |
|---|---|
| `{"nested":true}` | connection error `UND_ERR_SOCKET`; server dead, `exitCode=1` |
| `12345` | connection error `UND_ERR_SOCKET`; server dead, `exitCode=1` |
| `true` | connection error `UND_ERR_SOCKET`; server dead, `exitCode=1` |
| `[1,2]` | `403`, server alive (argon2 accepts array-like input) |
| object `claimCode` (control) | `403`, server alive |

Server log: `TypeError [ERR_INVALID_ARG_TYPE]: The first argument must be of type string or an instance of Buffer, ArrayBuffer, or Array or an Array-like Object. Received an instance of Object`.

**Impact:** total availability loss of a shared service from one unauthenticated request. Precondition: possession of a valid, unexpired password-protected share link (recipients have it; links are the unit of distribution). No account is required, and the underlying fuse is not consumed.

**Smallest fix:** reject non-strings at the edge and make the verification path fail closed:

```js
if (typeof password !== "string") {
  return res.status(400).json({ error: "Password must be text." });
}
```

Also make `withArgon2Slot` catch a throwing `fn()` and the route return `400`, so a malformed stored hash cannot become a process kill either. A tiny `asyncHandler` wrapper around async routes is the structural fix for this class.

**Regression test:** POST a password-protected fuse with `{"password":{}}`, `{"password":1}` and `{"password":true}`; each must return `4xx` and the process must stay up.

---

## A2 — Attacker-triggered lockout of a share link — Medium

**Where:** the per-fuse counters added for F5 (`passwordFuseAttempts`, `claimFuseAttempts`) block the fuse itself, not just the source address. Caps: 30 password failures, 25 claim failures, 30-minute block.

**Evidence:**

| Test | Result |
|---|---|
| 30 wrong passwords from 30 distinct `X-Forwarded-For` values, then the **correct** password from a fresh address | `403` × 30, then **`429`** |
| 25 wrong claim codes from distinct addresses, then the **correct** claim code from a fresh address | `403` × 25, then **`429`** |

**Impact:** anyone holding a share link can deny the legitimate recipient (and the sender) access to that fuse for the block window, without any credential. It also means ordinary repeated typos can lock out the owner. Consequence is confined to one fuse, hence medium.

**Smallest fix:** do not block the fuse on failures. Keep the address-scoped limiter and rely on the existing server-wide Argon2 concurrency cap (4 active, 20 queued) as the global ceiling; that cap is address-independent and already bounds total work. If a fuse-wide damper is still wanted, make it proportional (e.g. a short delay/503 for new attempts while the legitimate holder can retry after a minute) rather than a hard `429` for every address.

---

## A3 — `X-Forwarded-For` rotation bypasses the new rate limits — Medium

**Where:** `getRequesterKey(req)` returns `req.ip`, which honours `X-Forwarded-For` when `trust proxy` is set. The repository `.env` sets `FUSE_TRUST_PROXY=1` (hop count), and the app is directly reachable at its listener (as it was during the first audit).

**Evidence** (limits left at their shipped defaults: 30 uploads / 15 min, 5 account creates / 60 min):

| Test | Result |
|---|---|
| 31 uploads from one address | 30 × `200`, then `429` |
| 40 uploads, one fresh `X-Forwarded-For` each | **40 × `200`** |
| 6 account creations from one address | 5 × `200`, then `429` |
| 8 account creations, one fresh `X-Forwarded-For` each | **8 × `200`** |

**Impact:** in this configuration the F4 controls do not bind an attacker: fuse creation, account creation and the per-IP chunk-session cap are all resettable with a header. The total-storage budget still caps disk use, so this is "controls fully defeated, blast radius limited" rather than unbounded disk exhaustion.

**Validation note:** whether the app is exposed directly or only through one trusted proxy is deployment topology and is not in the repository; the bypass above is confirmed for the `FUSE_TRUST_PROXY=1` setting present in `.env`. Behind a correctly configured proxy that overwrites `X-Forwarded-For`, the bypass is not available.

**Smallest fix:** stop deriving anonymous-abuse keys from a spoofable header. Two options:
1. Operationally correct: bind the listener to loopback and set `FUSE_TRUST_PROXY` to the proxy's address, removing the hop-count setting.
2. Code-level: for the upload/account-creation limiters, key on `req.socket.remoteAddress` (the actual peer) and keep `req.ip` only for identity-free auditing; with a proxy in front, all users share one bucket, which is acceptable for a coarse global brake, especially alongside the storage budget.

Add a global request budget as a backstop that no header can reset.

---

## A4 — Storage budget is exceeded by concurrent uploads — Medium

**Where:** `enforceUploadBudget`/`assertStorageBudget` read the live total, then `createFuseRecord` `await`s Argon2 (claim code or password) before `db.insert`. Two requests can both observe the pre-insert total.

**Evidence** (budget 1,000,000 bytes; two concurrent 600,000-byte uploads with `claimRequired=true`, one per spoofed address):

```
statuses=200,200   committed=1200000B   budget=1000000B
```

The no-Argon2 path is safe (`claimRequired=false`: `507,200`) because there is no real suspension point between the check and the insert; the race needs a password or claim hash.

**Impact:** the configured storage ceiling can be exceeded by up to (concurrent requests × per-request size) in one burst, bounded by `FUSE_MAX_FILE_SIZE`. With the upload limit bypassable (A3), a burst can overshoot the ceiling substantially. Medium.

**Smallest fix:** reserve synchronously before any `await` and release on failure — e.g. a module-level `reservedBytes` counter incremented after `assertStorageBudget` and decremented in the catch — or move the budget check to the same synchronous block that performs `db.insert`, after the hash has been computed.

---

## A5 — Unbounded limiter state keyed by spoofed addresses — Medium

**Where:** `createRateLimiter` keeps a `Map` of address → timestamps with no size cap; `createAttemptTracker` maps are likewise unbounded between cleanup passes (10 minutes by default; windows are 15 minutes).

**Evidence:** 20,000 requests to `/api/account/create` with `{"authenticator":"x"}` and a unique `X-Forwarded-For` each:

```
statuses=400   RSS 73 MB → 111 MB (+39 MB)
```

No request was rate-limited, and every entry is retained for the 15-minute window. Growth is linear in requests (≈2 KB observed per request including parser overhead), and a sustained sender can drive hundreds of megabytes before pruning, against a host with ~1.5 GB free.

**Impact:** unauthenticated memory exhaustion; compounded by A3, since the addresses do not need to be real. Medium.

**Smallest fix:** cap the number of tracked keys (fixed-size LRU or `if (map.size >= MAX) …`) and prune on a short interval (e.g. once per window/2). For anonymous endpoints, keying on `req.socket.remoteAddress` also bounds distinct keys to actual peers.

---

## A6 — Legacy invalid expiry rows are destroyed on access — Low

**Where:** the F3 atomic reservation added

```sql
AND (expires_at IS NULL OR datetime(expires_at) > datetime('now'))
```

SQLite returns `NULL` for `datetime('not-a-date')`, so the predicate is never true. `isFuseUnavailable` still treats the row as available (`new Date("not-a-dateZ") <= now` is `false`), so the request reaches the reservation, gets `changes = 0`, calls `cleanupFuse`, and the fuse is blown.

**Evidence** (row created with a valid state, then given the value the pre-fix server used to accept):

```
metaBefore=200   download=410   metaAfter=410
```

**Impact:** a fuse stored before the validation fix with a malformed expiry is permanently lost the first time anyone opens it. Data loss, but only for rows that already contain an impossible value; low.

**Smallest fix:** treat an unparseable value as "no expiry" in the guard:

```sql
AND (expires_at IS NULL OR datetime(expires_at) IS NULL OR datetime(expires_at) > datetime('now'))
```

and, preferably, null out such values in a one-time startup migration so the UI and cleanup agree.

---

## A7 — Multipart text fields buffer in memory — Medium

**Where:** `multer` is configured with only `limits.fileSize`/`limits.fileSize` for chunks; `fieldSize` defaults to 1 MB per field, but `fields`/`parts` are unlimited, and every text field is accumulated into `req.body` before the handler runs.

**Evidence:** one unauthenticated `POST /api/upload` with a 1 KB file and 40 text fields of 900 KB each (36 MB body):

```
status=200   RSS 78 MB → 170 MB (+92 MB peak)
```

The request succeeds and the fields are discarded after the handler, but the allocation and retained heap are real, and concurrency multiplies them. The upload limiter does not stop it in the deployed configuration (A3).

**Impact:** memory exhaustion at roughly 1–2.5× the attacker's bandwidth, without authentication. Medium.

**Smallest fix:** set explicit multer limits — `fields`, `parts`, `fieldSize`, `fieldNameSize` — and reject a request whose declared `Content-Length` exceeds a small multipart metadata budget (e.g. 64 KB) on `/api/upload` and `/api/upload/chunk`, since legitimate fields are a few hundred bytes.

---

## Informational

- **A8 — duplicate account creation returns 500.** The `accounts.lookup_hash` UNIQUE violation is caught by the generic handler. Map it to `409` so a client retry is explicit. (Carried from the first audit; unchanged.)
- **A9 — `upload/complete` trusts the second `totalSize`.** The value declared at `/api/upload/start` is written to `state.json` but never compared at completion; the final size is still bounded by `MAX_FILE_SIZE` and the storage budget, so there is no traversal or quota bypass. Compare against `state.json` and return `400` on mismatch.
- **A10 — HSTS scope.** `Strict-Transport-Security` is set only when `FUSE_SSL_CERT`/`FUSE_SSL_KEY` make Node the TLS terminator. Behind a TLS proxy, send it there. CSP, `nosniff`, `X-Frame-Options` and `Referrer-Policy` are present on normal responses.

---

## First-audit fixes re-verified

| Fix | Result |
|---|---|
| F1 compressed-body crash | `Content-Encoding: gzip` request returns `415`, process alive afterwards |
| F3 `maxDownloads` race | 12 concurrent downloads → exactly 1 × `200`, rest `410`; fuse then `410` |
| F8 headers | CSP (`script-src 'self'`), `nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer` present |
| Dependencies | `npm audit --omit=dev`: **0 vulnerabilities** (`body-parser@1.20.9`, `proxy-addr@2.0.8`, `qs@6.17.1`) |

Not re-tested in this pass (unchanged by the remediation and covered in audit 1): path traversal and static-file exposure, SQL injection, chunk-ID validation, owner-token/revoke authorization, session tampering, cross-account access, vault caps.

---

## Coverage and gaps

- Source was read in full for `server.js` and `db.js` at the current revision, with the remediation diff reviewed hunk by hunk; client files were reviewed in the first audit and are unchanged.
- Local execution used an isolated copy with its own database and upload directory, dummy peppers, loopback only, bounded request counts. No target source was modified by this audit.
- Not covered: TLS and reverse-proxy behaviour (the A3 impact depends on topology), browser-side crypto in a real browser, multi-process/HA deployments (all limiter state is per-process), and long-running memory behaviour beyond the measured bursts.
- A2/A5/A7 are consequences of the new controls; fixing them should not regress F2/F4/F5 — re-run the F1–F8 regression suite after any change.

## Suggested order

1. **A1** — type-check `password` and make async route rejections fail closed (single-request outage).
2. **A7** — multer field/part limits and a multipart metadata cap.
3. **A3** — stop keying anonymous limits on a spoofable header; bind to loopback behind the proxy.
4. **A5** — bound limiter map size and prune more often.
5. **A4** — reserve storage synchronously.
6. **A2 / A6** — remove the fuse-wide hard block; accept unparseable expiry as "no expiry" and migrate.
7. **A8–A10** — status mapping, size-declaration check, proxy HSTS.

---

## Remediation applied

All ten findings are fixed in the working tree (`server.js`, `db.js`, `README.md`, `.env.example`). No destructive migration is involved and existing fuses keep working.

| # | Change | Verified by |
|---|---|---|
| A1 | `password` must be a string (`400` otherwise), and both Argon2 verification call sites catch a throwing verify and answer `500` instead of leaving an unhandled rejection | object, number, boolean and array → `400` with the process alive; correct password → `200` |
| A2 | Removed the per-fuse hard block; only the per-address tracker remains, with the server-wide Argon2 pool as the address-independent ceiling. **This supersedes the fuse-wide counters attributed to F5 in the first audit** | 30 failures from 30 addresses → correct password `200`; 6 failures from one address → `429` |
| A3 | `X-Forwarded-For` is honoured for anonymous limits (uploads, account creation, chunk sessions) only when `FUSE_TRUST_PROXY` names explicit trusted addresses; with a hop count or `true`, the socket address is used | rotated headers: uploads stop at 30 (`429`), account creations at 5 |
| A4 | `reserveStorageBudget()` checks and reserves synchronously before the hash `await`, released in `finally` after the row is inserted or on failure | two concurrent 600 KB uploads against a 1 MB budget → `200` + `507`, 600 KB committed |
| A5 | `MAX_TRACKED_KEYS = 10000` with oldest-key eviction in both the rate limiters and the attempt trackers; limiter maps are also pruned every 60 seconds | 20,000 spoofed addresses → +20 MB RSS (was +39 MB), 19,995 requests shed with `429` |
| A6 | The atomic reservation treats an unparseable expiry as no expiry, and a startup pass nulls such values once | invalid `expires_at` row → metadata `200`, download `200`, not blown |
| A7 | Multer limits: 20 fields, 25 parts, 8 KB per field, 100-byte field names | 36 MB of fields → `400`, +4 MB RSS (was +92 MB) |
| A8 | `SQLITE_CONSTRAINT_UNIQUE`/`PRIMARYKEY` maps to `409` instead of `500` | second create with the same authenticator → `409` |
| A9 | Completion compares `req.body.totalSize` with the `state.json` written by `/api/upload/start` | mismatched completion → `400`; honest chunked upload → `200` |
| A10 | `FUSE_HSTS` (default: on when Node terminates TLS) sends HSTS behind a TLS proxy | header present with `FUSE_HSTS=true`, absent on plain HTTP |

Regressions re-run after the changes: CSP present, compressed body still `415` with the process alive, `maxDownloads=1` under 12 concurrent downloads served exactly once, claim-code flow `423` → `200`, and `npm audit --omit=dev` reports 0 vulnerabilities.

Operational note: with an explicit trusted proxy the anonymous limits see per-client addresses again; `FUSE_TRUST_PROXY=1` keeps them per-socket (coarse, but not spoofable). Deployments behind a proxy should set `loopback` or the proxy's address.
