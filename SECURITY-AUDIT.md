# Fuse — Security Audit & Penetration Test

**Target:** `seedy60/fuse` at `883af75`
**Method:** source review of `server.js`, `db.js`, `public/app.js`, `public/account.js`, `public/crypto.js`, `public/revoke.js`, `public/branding.js`, all HTML, dependency bill-of-materials, plus bounded local penetration tests against an isolated copy (separate SQLite DB, separate upload directory, dummy accounts/files, loopback only).
**Coverage:** single-reviewer, source-first audit with dynamic confirmation of the findings below. TLS termination, reverse-proxy behaviour, browser crypto in a real browser, and multi-instance deployments were out of scope (see *Gaps*).

## Remediation status (applied)

All eight findings are fixed in the working tree. A local harness re-ran every exploit against an isolated copy (separate database and upload directory, dummy data): **16/16 checks pass**, and `npm audit` now reports **0 vulnerabilities**.

| # | Fix | Verified by |
|---|---|---|
| F1 | `express.json({ inflate: false })` plus `overrides` for `body-parser@1.20.9` and `proxy-addr@2.0.8` | Both the delayed-trailing-byte and whole-body CVE requests now return `415`; the process stays up |
| F2 | Password checks run inside the shared 4-slot Argon2 pool and are throttled per address (5) and per fuse (30) per window | 5 × `403` then `429`; rotating `X-Forwarded-For` still hits the per-fuse cap after 26 attempts; 30 concurrent checks yield `403`/`503`, no `200`, server alive |
| F3 | `reserveDownloadSlot` does the limit check and increment in one guarded `UPDATE`, and cleanup defers the unlink while a response is streaming | 12 concurrent password downloads and 12 concurrent claim downloads each produced exactly 1 × `200`; the fuse then reports `410` |
| F4 | Per-IP limits on uploads (30 per 15 min) and account creation (5 per 60 min), a 10 GiB total-storage budget with a pre-write `Content-Length` check, and per-IP/server-wide caps on in-progress chunked uploads | 6th upload `429`, 4th account create `429`, second 600 KB upload over a 1 MB budget `507`, 4th chunk session `429` |
| F5 | Address-independent per-fuse counters make the limiters resistant to `X-Forwarded-For` rotation; the README now states that a hop count trusts the nearest peer | See F2 evidence |
| F6 | Trackers, rate limiters and the session maps are pruned on every cleanup pass | Covered by the same code path; no unbounded map remains |
| F7 | `requireAccount` checks that the account row still exists | Token returned `200` before deletion and `401` immediately after |
| F8 | CSP, `nosniff`, `X-Frame-Options`, `Referrer-Policy`, HSTS under TLS; `expiresAt` validated as a future UTC datetime; `.env.example` added; start-up refuses empty or placeholder peppers (with a documented dev escape hatch); control characters stripped from logs | Headers present on HTML; `not-a-date` and a past date `400`, a future date `200`; missing peppers exit 1, escape hatch starts |

New settings introduced by the fixes (`FUSE_PASSWORD_MAX_ATTEMPTS`, `FUSE_MAX_TOTAL_STORAGE_BYTES`, the upload/account rate limits, chunk-session caps and `FUSE_ALLOW_INSECURE_DEFAULTS`) are documented in the README and `.env.example`.

---

## Summary

| # | Severity | Finding | Status |
|---|---|---|---|
| F1 | **High** | Unauthenticated remote crash via `body-parser` 1.20.8 (CVE-2026-111181) | Reproduced |
| F2 | **Medium** | Password verification on `/api/fuse/:id/download` is not rate-limited or concurrency-capped (64 MiB Argon2id per request) | Reproduced |
| F3 | **Medium** | `maxDownloads` is defeated by concurrent requests on password/claim-protected fuses | Reproduced |
| F4 | **Medium** | No quota or rate limit on anonymous uploads or account creation | Reproduced |
| F5 | Low | IP rate limiters are spoofable through `X-Forwarded-For` when the app is directly reachable | Reproduced |
| F6 | Low | In-memory attempt maps (`claimAttemptState`, `loginAttemptState`) grow without pruning | Source |
| F7 | Info | Deleted accounts keep valid session tokens until TTL | Reproduced |
| F8 | Info | Hardening gaps: no CSP/`nosniff`/HSTS; unvalidated `expiresAt`; README references a missing `.env.example` | Source |

Two findings are the priority: **F1 is a one-request, unauthenticated process kill**, and **F2/F3** defeat the download-limit/password controls on shared links.

---

## F1 — Unauthenticated remote crash (CVE-2026-111181) — High

**Component:** `body-parser@1.20.8`, pinned by `express@4.22.1`, mounted globally as `app.use(express.json())` (`server.js:94`) with default options (including `inflate: true`).

**Impact:** Any unauthenticated client can terminate the Node process with a single request. `express.json()` runs before routing, so no endpoint, session, or share link is needed. Availability is fully lost until the process restarts.

**Root cause:** After the JSON body is parsed, `body-parser` leaves the decompression stream piped with no `error` listener and does not detach it. A request whose `Content-Length` includes extra bytes after a valid compressed frame makes the route respond first; the trailing bytes then hit the finished decoder, which emits `Z_DATA_ERROR` as an uncaught exception.

**Reproduction (confirmed):** send a gzip frame, wait for the `200`, then write the remaining declared bytes:

```js
// body: gzipSync('{"totalSize":4096}') + 0x00 + 100 KiB of 0x58
// headers: Content-Type: application/json, Content-Encoding: gzip,
//          Content-Length: <frame + 0x00 + 100 KiB>, keep-alive (no Connection: close)
sock.write(headers + gzipFrameAndZero);   // ->
// <- HTTP/1.1 200 OK
sock.write(Buffer.alloc(100 * 1024, 0x58));
```

Observed server log: `Error: incorrect header check ... code: 'Z_DATA_ERROR'` and the process exits; the next `/api/config` request fails. A small 1 KiB trailing payload happened to be swallowed, so use the vendor's 100 KiB shape. Requests to an unrouted path did **not** crash it (the 404 path drains/destroys the socket first), so point it at a JSON endpoint such as `/api/upload/start`.

**Smallest effective fix (do both):**
1. Mitigate immediately in `server.js` — the API never receives compressed JSON:
   ```js
   app.use(express.json({ inflate: false }));
   ```
   This rejects `Content-Encoding` before any decompressor is created (the client sends plain JSON and multipart only).
2. Upgrade the parser: add to `package.json` and reinstall, because Express pins body-parser exactly so `npm update` alone will not move it:
   ```json
   "overrides": { "body-parser": "^1.20.9" }
   ```
   Then confirm with `npm audit` (currently reports `body-parser` high) and a regression test that sends the vendor's trailing-bytes request.

---

## F2 — Uncapped Argon2id on the download endpoint — Medium

**Where:** `server.js:855` (`POST /api/fuse/:id/download`). Password hashes use `argon2id, memoryCost: 65536, timeCost: 3` (`createFuseRecord`), and every attempt runs a full verification.

**Evidence:**
- 40 sequential wrong-password attempts on one share: all `403`, none `429`, 25.7 s total (~641 ms per guess). There is no per-IP/per-fuse attempt limiter and no block, unlike claim codes.
- 8 concurrent wrong-password attempts: `+256 MB` resident RSS (baseline 73 MB → peak 329 MB), 3.3 s. Concurrency is unbounded, so ~50 simultaneous requests exhaust a 1.5 GB host and OOM-kill the process.

**Impact:** (a) memory-exhaustion DoS reachable by anyone holding a share link (i.e. any legitimate recipient); (b) unlimited online password guessing against password-protected shares, which matters because uploaders choose weak passwords. The codebase already caps exactly this cost for account logins (`limitArgon2Concurrency`, 4 concurrent / 20 queued) but not here.

**Fix:** mount the existing `limitArgon2Concurrency` on the download route, and add a bounded per-`(fuseId, ip)` failure counter with the same window/block semantics as claim codes (`CLAIM_MAX_ATTEMPTS`). Keep the limiter ahead of `argon2.verify` so shed requests cost nothing. A shared limiter for all Argon2 work (claim, password, account) is simpler to reason about than separate caps.

---

## F3 — `maxDownloads` race on password/claim-protected fuses — Medium

**Where:** `server.js:855-905`. `isFuseUnavailable()` reads `download_count`, then the handler `await`s `argon2.verify` / `verifyClaimCode`, and only afterwards calls `db.incrementDownloads` (`db.js`). The check and the increment are not atomic whenever an `await` sits between them.

**Evidence:**
- `maxDownloads=1` + password, 20 concurrent correct-password downloads → **17 returned `200`** (3 × `410`).
- `maxDownloads=1` + claim code, 20 concurrent correct-claim downloads → **17 returned `200`**.
- Control: `maxDownloads=1` without password/claim → exactly 1 × `200` (no await in that path, so it is safe today and shows the race is the `await`, not the counter).

**Impact:** The sender's download cap is bypassed; a recipient can retrieve unlimited copies. Real but bounded impact (the recipient already obtains the file once), so medium/low.

**Fix:** reserve the slot atomically and branch on the result:
```sql
UPDATE fuses
SET download_count = download_count + 1
WHERE id = ? AND (max_downloads IS NULL OR download_count < max_downloads)
```
Proceed only when `info.changes === 1`; otherwise return `410`. This belongs in the last trusted decision point, after password/claim verification, replacing the read-then-increment pair. If an exact cap including failed streams is required, decrement on stream error.

---

## F4 — No quota or rate limit on anonymous uploads / account creation — Medium

**Where:** `/api/upload`, `/api/upload/start`, `/api/upload/chunk`, `/api/upload/complete`, `/api/account/create` — none are authenticated or throttled; there is no total-storage, per-IP, or per-instance budget.

**Evidence:**
- 10 sequential anonymous uploads: 10/10 accepted in 185 ms.
- 24 concurrent anonymous `/api/account/create`: 24/24 accepted in 1.7 s (only the 4-slot Argon2 cap paces it).
- `MAX_FILE_SIZE` defaults to 500 MB per request, unlimited requests, unlimited `/api/upload/start` sessions (each creates a directory + `state.json` for 24 h).

**Impact:** Disk/inode/SQLite exhaustion stops the service for everyone; stale `.chunks` directories and account rows persist for the retention/TTL window. Cheap to execute (small requests suffice for inode/DB growth; large ones for disk). This is the classic risk of an unauthenticated file-drop, but it is currently unbounded with no operator control.

**Fix:** a token bucket per `req.ip` on the upload and account-create routes (reject `429` with `Retry-After`), a configurable total-storage ceiling checked before accepting a body (`FUSE_MAX_TOTAL_BYTES`), and a cap on active chunk sessions per IP. Add `FUSE_MAX_ACCOUNT_CREATES_PER_DAY` if accounts are expected to be rare.

---

## F5 — `X-Forwarded-For` spoofing of IP rate limiters — Low

**Where:** `app.set("trust proxy", TRUST_PROXY)` (`server.js:80`), `FUSE_TRUST_PROXY=1` in the deployment `.env` (hop count, per `parseTrustProxy`).

**Evidence:** on one fuse, five bad claim codes → `403`; sixth without the header → `429`; with fresh `X-Forwarded-For` values → `403,403,403` (limiter bypassed). Same for `/api/account/login`: 10 failures → `429`, with a fresh `X-Forwarded-For` → `403`.

**Impact:** Limited on its own — the limiters are documented in-code as "cheap triage, not the security boundary", and the 64-bit claim codes and ~2^66 account keyspace remain. It becomes relevant if the app is reachable without the one trusted proxy in front (a hop count of 1 means the nearest peer's `X-Forwarded-For` is trusted). Note `proxy-addr@2.0.7` also carries an advisory about trust-subnet matching (see dependencies).

**Fix:** only enable `trust proxy` when a proxy is actually in front, bind the listener to loopback behind that proxy, and prefer the proxy's address/subnet over a hop count where possible. Consider keying claim/password limiters on `fuseId` alone as a second factor, so a header cannot reset the fuse's own counter.

---

## F6 — Unbounded in-memory attempt state — Low

`claimAttemptState` and `loginAttemptState` are plain `Map`s that are only ever deleted on success or window expiry **for keys that are looked up again**. Combined with F4 (free fuse creation), an attacker can create many fuses and one bad claim each, growing `claimAttemptState` without bound (one entry per `fuseId:ip`). Also, `cleanupFuse`/`runCleanup` do not prune these maps.

**Fix:** prune expired entries on a timer (reuse `runCleanup`), and/or cap map size with eviction. Same for `loginAttemptState`.

---

## F7 — Session tokens survive account deletion — Info

`POST /api/account/delete` removes the account and fuses, but `requireAccount` only verifies the HMAC and expiry. The old bearer token continued to return `200` with an empty fuse list after deletion. No data is exposed (all queries are scoped by `account_id`), and the account cannot be recreated with the same authenticator except by the holder, so impact is informational. If strict revocation is wanted, add a `token_version`/`deleted_at` check in `requireAccount`.

---

## F8 — Hardening gaps — Info

- **No security headers**: `helmet`-style `Content-Security-Policy`, `X-Content-Type-Options: nosniff`, `Referrer-Policy`, and HSTS (when TLS is enabled) are absent. No XSS sink was found, so this is defence in depth; a CSP is cheap insurance for a page that renders filenames and links.
- **`expiresAt` is unvalidated** (`createFuseRecord` stores `req.body.expiresAt` verbatim). `"not-a-date"` is accepted and the fuse never auto-expires (SQL `datetime()` and `new Date(x + "Z")` both yield null/NaN). Only the uploader controls their own fuse, so this is input validation, not a boundary violation: reject anything that is not `YYYY-MM-DD HH:MM:SS` and within a sane range.
- **Missing `.env.example`**: README instructs `cp .env.example .env`, but the file does not exist. Separately, `FUSE_TOKEN_PEPPER`/`FUSE_ACCOUNT_PEPPER` default to `""` (with a warning) while the README's table advertises placeholder values; a deployment that skips configuration runs with empty HMAC keys. The audited `.env` does set long random values for both peppers and for `FUSE_SESSION_SECRET` (checked without printing the secrets).
- **Log forging**: `originalname` and `uploadId` are interpolated into `console.log` unescaped; control characters in a filename can forge log lines. Cosmetic unless logs are parsed.

---

## Dependency findings (`npm audit`)

| Package | Installed | Advisory | Reachable here? |
|---|---|---|---|
| `body-parser` | 1.20.8 (**< 1.20.9**) | CVE-2026-111181, CVSS 7.5, unauthenticated crash | **Yes** — see F1 |
| `proxy-addr` | 2.0.7 (< 2.0.8) | GHSA-jqcg-44mw-7w3h, CVSS 9.1, IP spoofing via IPv4-mapped IPv6 trust subnet | Only if `trust proxy` is a subnet; hop count is not affected. Upgrade with Express |
| `qs` | 6.14.x | several DoS advisories | No — the app never calls `express.urlencoded`, so `qs` is not on any request path |

`multer@1.4.5-lts.2`, `path-to-regexp@0.1.13`, `send@0.19.2`, `cookie@0.7.2`, `nanoid@5.1.16` have no open advisories. Upgrade path: override `body-parser` to ≥ 1.20.9 and refresh Express 4.x when a release pins it; re-run `npm audit` afterwards.

---

## Verified controls (tested, held)

- **Traversal / file exposure:** `/.env`, `/uploads/`, `/%2e%2e/server.js`, `/..%2fserver.js`, `/db.js`, `/fuse.db`, `/package.json` → all `404`. Upload IDs are regex-constrained (`^[A-Za-z0-9_-]{16,64}$`), chunk indexes are digits-only (`-1`, `1e3`, `../0`, `0x10`, `1.0` → `400`), and stored filenames are stripped to a basename (`../../etc/passwd` → `passwd`).
- **SQL injection:** every query is a prepared statement; hostile IDs return `404`, no errors leak.
- **Chunk integrity:** a completed upload whose chunk sizes do not sum to the declared size is rejected (`400`); assembly uses `flags: "wx"`.
- **Claim codes:** first download without a code → `423`; wrong code → `403`; blocked after the configured attempts → `429`; a correct code (16 hex, 64-bit, Argon2id) → `200`; after claiming, the code is nulled in the DB and no longer required. Spoofing `X-Forwarded-For` does bypass the counter (F5), but not the 64-bit code.
- **Owner token / revoke:** missing token → `401`, wrong token → `403`, correct 192-bit token → `200`, and the fuse is unusable afterwards (`410`). Hashes are HMAC-SHA-256 compared with `timingSafeEqual`.
- **Account sessions:** tampered signature → `401`; unsigned/anonymous access → `401`; token expiry is inside the signed payload and cannot be extended.
- **Cross-tenant authorization:** account B cannot blow (`404`) or write a vault entry (`404`) for account A's fuse; A can write an 8192-byte vault blob, 8193 bytes → `400`. Only hashes of the account authenticator are stored; login runs constant-time Argon2 including the non-existent-account path.
- **Account deletion:** requires re-authentication with the account number (`403` without it).
- **HTML/XSS:** all dynamic values (filenames, instance name, vault contents, error text) reach the DOM through `textContent`/`value`; the only `innerHTML` uses assign `""`. No `eval`, no inline handlers, no untrusted URL assignment. The decryption key stays in the URL fragment, which is never sent to the server nor in `Referer`.
- **CSRF:** session tokens travel in `Authorization`, not cookies, so cross-site form posts cannot authenticate.
- **Host-header poisoning:** share links are built from `FUSE_BASE_URL`, never from `Host`.
- **Expiry:** past-dated fuses return `410` from both metadata and download.

---

## Gaps / not covered

- No browser run: client-side crypto was reviewed statically (AES-256-GCM STREAM framing with per-chunk index/final AAD looks sound, legacy v1 decryption path included). No end-to-end decryption test in a real browser.
- No TLS/reverse-proxy testing: `trust proxy`, HSTS, and header injection through a real proxy were reasoned about from source and the `.env` value (`1`), not tested behind nginx/Caddy.
- No multi-instance/HA review (in-memory limiters and maps assume a single process).
- Rate/limit figures are from one 4-core, 7.9 GB host with 1.5 GB available; absolute memory numbers will differ on other hardware, the scaling behaviour will not.

---

## Suggested remediation order

1. **F1** — `express.json({ inflate: false })` + `body-parser` override to ≥ 1.20.9 (one-request unauthenticated outage).
2. **F2** — put `limitArgon2Concurrency` on `/api/fuse/:id/download` and add a password-attempt limiter (memory DoS + unlimited guessing).
3. **F3** — atomic `UPDATE ... WHERE download_count < max_downloads` and branch on `changes`.
4. **F4** — per-IP token buckets and a total-storage ceiling on uploads/account creation.
5. **F5/F6** — tighten `trust proxy` to the real proxy and prune the attempt maps.
6. **F8** — CSP/nosniff/HSTS, validate `expiresAt`, add `.env.example` and fail closed on empty peppers.
