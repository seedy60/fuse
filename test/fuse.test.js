// Regression checks for the fixes in security-audit3.md:
//   S1  a chunked session cannot store more than it declared;
//   S2  a session that declares its full size but sends nothing blocks nothing.
//
// It also checks the v3 encryption: ML-KEM-768 and ML-KEM-1024 round trips,
// tamper rejection, the FUSE_KEM setting, and the browser support fallback.
//
// Each server test runs the real server from a throwaway copy, with its own
// database, upload directory and port, so it never touches the working tree.
const { test } = require("node:test");
const assert = require("node:assert");
const FuseCrypto = require("../public/crypto.js");
const FuseMLKEM = require("../public/ml-kem.js");
const { spawn, spawnSync } = require("node:child_process");
const crypto = require("node:crypto");
const fs = require("node:fs");
const http = require("node:http");
const os = require("node:os");
const path = require("node:path");

const ROOT = path.join(__dirname, "..");
const MAX_FILE_SIZE = 1000000;
const STORAGE_BUDGET = 2000000;

function prepareCopy(target) {
  fs.copyFileSync(path.join(ROOT, "server.js"), path.join(target, "server.js"));
  fs.copyFileSync(path.join(ROOT, "db.js"), path.join(target, "db.js"));
  fs.cpSync(path.join(ROOT, "public"), path.join(target, "public"), { recursive: true });
}

function startServer(cwd, port, extraEnv) {
  const child = spawn(process.execPath, ["server.js"], {
    cwd,
    env: {
      ...process.env,
      NODE_PATH: path.join(ROOT, "node_modules"),
      FUSE_PORT: String(port),
      FUSE_UPLOAD_DIR: "./uploads",
      FUSE_MAX_FILE_SIZE: String(MAX_FILE_SIZE),
      FUSE_MAX_TOTAL_STORAGE_BYTES: String(STORAGE_BUDGET),
      FUSE_UPLOAD_CHUNK_SIZE_BYTES: "65536",
      FUSE_BASE_URL: "http://127.0.0.1:" + port,
      FUSE_TOKEN_PEPPER: crypto.randomBytes(32).toString("hex"),
      FUSE_ACCOUNT_PEPPER: crypto.randomBytes(32).toString("hex"),
      FUSE_SESSION_SECRET: crypto.randomBytes(32).toString("hex"),
      ...(extraEnv || {}),
    },
    stdio: ["ignore", "pipe", "pipe"],
  });
  let output = "";
  child.stdout.on("data", (chunk) => { output += chunk; });
  child.stderr.on("data", (chunk) => { output += chunk; });
  return { child, output: () => output };
}

async function waitForServer(child, output, base) {
  for (let attempt = 0; attempt < 100; attempt += 1) {
    if (child.exitCode !== null) throw new Error("server exited:\n" + output());
    try {
      const response = await fetch(base + "/api/config");
      if (response.ok) return;
    } catch (_) {
      // not listening yet
    }
    await new Promise((resolve) => setTimeout(resolve, 100));
  }
  throw new Error("server did not start:\n" + output());
}

function waitForExit(child, timeoutMs) {
  return new Promise((resolve) => {
    if (child.exitCode !== null) return resolve();
    const timer = setTimeout(resolve, timeoutMs || 5000);
    child.once("exit", () => {
      clearTimeout(timer);
      resolve();
    });
  });
}

// Windows keeps the upload and database files locked for a moment after the
// process exits, so the temp directory is removed with a short retry loop. A
// directory that stays locked must not fail the check itself.
async function removeDir(dir) {
  for (let attempt = 0; attempt < 20; attempt += 1) {
    try {
      fs.rmSync(dir, { recursive: true, force: true });
      return;
    } catch (_) {
      await new Promise((resolve) => setTimeout(resolve, 100));
    }
  }
}

async function withServer(run, extraEnv) {
  const workDir = fs.mkdtempSync(path.join(os.tmpdir(), "fuse-test-"));
  prepareCopy(workDir);
  const port = 20000 + Math.floor(Math.random() * 20000);
  const base = "http://127.0.0.1:" + port;
  const { child, output } = startServer(workDir, port, extraEnv);
  try {
    await waitForServer(child, output, base);
    await run({ workDir, base });
  } finally {
    child.kill();
    await waitForExit(child);
    await removeDir(workDir);
  }
}

async function startSession(base, totalSize) {
  const response = await fetch(base + "/api/upload/start", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ totalSize }),
  });
  return { status: response.status, body: await response.json().catch(() => ({})) };
}

async function sendChunk(base, uploadId, chunkIndex, totalChunks, totalSize, size) {
  const form = new FormData();
  form.append("uploadId", uploadId);
  form.append("chunkIndex", String(chunkIndex));
  form.append("totalChunks", String(totalChunks));
  form.append("totalSize", String(totalSize));
  form.append("file", new Blob([Buffer.alloc(size, 0x41)]), "part.bin");
  const response = await fetch(base + "/api/upload/chunk", { method: "POST", body: form });
  return { status: response.status, body: await response.json().catch(() => ({})) };
}

async function completeSession(base, uploadId, totalChunks, totalSize) {
  const response = await fetch(base + "/api/upload/complete", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ uploadId, totalChunks, totalSize, originalName: "accounting.bin" }),
  });
  return { status: response.status, body: await response.json().catch(() => ({})) };
}

async function uploadFile(base, bytes, fields) {
  const form = new FormData();
  form.append("file", new Blob([Buffer.alloc(bytes, 0x42)]), "f.bin");
  for (const [key, value] of Object.entries(fields || {})) form.append(key, value);
  const response = await fetch(base + "/api/upload", { method: "POST", body: form });
  return { status: response.status, body: await response.json().catch(() => ({})) };
}

async function download(base, fuseId, body) {
  const response = await fetch(base + "/api/fuse/" + encodeURIComponent(fuseId) + "/download", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body || {}),
  });
  return { status: response.status, bytes: (await response.arrayBuffer()).byteLength };
}

async function downloadRaw(base, fuseId, body) {
  const response = await fetch(base + "/api/fuse/" + encodeURIComponent(fuseId) + "/download", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body || {}),
  });
  return { status: response.status, bytes: new Uint8Array(await response.arrayBuffer()) };
}

function wait(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

// Opens a request whose body never arrives, so the server waits in the
// multipart parser while the declared bytes are already on its books.
function stallBody(base, pathName, declaredBytes) {
  const url = new URL(base + pathName);
  const request = http.request({
    hostname: url.hostname,
    port: url.port,
    path: url.pathname,
    method: "POST",
    headers: {
      "Content-Type": "multipart/form-data; boundary=stall",
      "Content-Length": String(declaredBytes),
    },
  });
  request.on("error", function () {});
  request.write("--stall\r\n"); // far short of the declared body
  return request;
}

async function uploadWithToken(base, token, bytes) {
  const form = new FormData();
  form.append("file", new Blob([Buffer.alloc(bytes || 1000, 0x43)]), "account.bin");
  const response = await fetch(base + "/api/upload", {
    method: "POST",
    headers: { Authorization: "Bearer " + token },
    body: form,
  });
  return { status: response.status, body: await response.json().catch(() => ({})) };
}

async function uploadRaw(base, bytes, fields) {
  const form = new FormData();
  form.append("file", new Blob([bytes]), "encrypted.bin");
  for (const [key, value] of Object.entries(fields || {})) form.append(key, value);
  const response = await fetch(base + "/api/upload", { method: "POST", body: form });
  return { status: response.status, body: await response.json().catch(() => ({})) };
}

// Encrypts plaintext the way the browser does: v3 header first, then one AES-GCM
// record per chunk.
async function sealFile(kemName, plaintext, chunkSize) {
  const size = chunkSize || 65536;
  const envelope = await FuseCrypto.createV3File(size, kemName);
  const numChunks = Math.max(1, Math.ceil(plaintext.length / size));
  const parts = [Buffer.from(envelope.header)];
  for (let index = 0; index < numChunks; index += 1) {
    const slice = plaintext.subarray(index * size, Math.min(plaintext.length, (index + 1) * size));
    const record = await FuseCrypto.encryptChunk(envelope.key, envelope.noncePrefix, index, index === numChunks - 1, slice);
    parts.push(Buffer.from(record));
  }
  return { envelope, blob: Buffer.concat(parts) };
}

test("a chunked session cannot store more than it declared", async () => {
  await withServer(async ({ base }) => {
    const uploadId = (await startSession(base, 1000)).body.uploadId;
    assert.equal((await sendChunk(base, uploadId, 0, 2, 1000, 600)).status, 200);

    // A retry replays one index; it must not add a second copy.
    const retry = await sendChunk(base, uploadId, 0, 2, 1000, 600);
    assert.equal(retry.status, 200);
    assert.equal(retry.body.receivedBytes, 600);

    // One chunk past the declaration is rejected before anything is written.
    const over = await sendChunk(base, uploadId, 1, 2, 1000, 600);
    assert.equal(over.status, 413);
    assert.match(over.body.error, /exceed the size declared at start/);

    // The same request that fits exactly still works, and the upload completes.
    assert.equal((await sendChunk(base, uploadId, 1, 2, 1000, 400)).status, 200);
    assert.equal((await completeSession(base, uploadId, 2, 1000)).status, 200);

    // The original S1 shape: one 60 KB chunk on a 1 000-byte declaration.
    const second = (await startSession(base, 1000)).body.uploadId;
    assert.equal((await sendChunk(base, second, 0, 2, 1000, 60000)).status, 413);

    assert.equal((await fetch(base + "/api/config")).status, 200, "the server must survive the rejected chunks");
  });
});

test("one chunked session completes once, however many calls race", async () => {
  await withServer(async ({ base, workDir }) => {
    const totalSize = 300000;
    const totalChunks = 5;
    const chunkSize = 60000;
    const uploadId = (await startSession(base, totalSize)).body.uploadId;
    for (let index = 0; index < totalChunks; index += 1) {
      assert.equal((await sendChunk(base, uploadId, index, totalChunks, totalSize, chunkSize)).status, 200);
    }

    // The burst that used to store one copy per call. One call claims the
    // session, so the rest must not store anything.
    const burst = await Promise.all(
      Array.from({ length: 5 }, () => completeSession(base, uploadId, totalChunks, totalSize)),
    );
    const statuses = burst.map((result) => result.status);
    assert.equal(
      statuses.filter((status) => status === 200).length,
      1,
      "exactly one call may store the upload: " + JSON.stringify(statuses),
    );
    for (const status of statuses) {
      assert.ok(status === 200 || status === 400 || status === 404, "unexpected status " + status);
    }

    // One session, one stored file, whatever the callers did.
    const stored = fs.readdirSync(path.join(workDir, "uploads")).filter((name) => !name.startsWith("."));
    assert.equal(stored.length, 1, "the burst must leave one stored file, got " + JSON.stringify(stored));

    // A later call for the same session is refused too.
    assert.equal((await completeSession(base, uploadId, totalChunks, totalSize)).status, 404);
  });
});

test("an empty declaration does not reserve the storage budget", async () => {
  await withServer(async ({ base }) => {
    // Two sessions that declare the largest file and send nothing. A declaration
    // costs nothing, so the second must still start.
    assert.equal((await startSession(base, MAX_FILE_SIZE)).status, 200);
    assert.equal((await startSession(base, MAX_FILE_SIZE)).status, 200);

    // The whole budget is still available to a real upload.
    const real = await uploadFile(base, 1900000);
    assert.equal(real.status, 200);
    assert.ok(real.body.id, "a real upload must still be accepted");
  });
});

test("loading db.js drops the unused claim code columns", () => {
  const workDir = fs.mkdtempSync(path.join(os.tmpdir(), "fuse-migration-"));
  const dbPath = path.join(workDir, "fuse.db");
  const runDb = () => spawnSync(process.execPath, ["db.js"], {
    cwd: workDir,
    env: { ...process.env, NODE_PATH: path.join(ROOT, "node_modules") },
    encoding: "utf8",
  });

  try {
    fs.copyFileSync(path.join(ROOT, "db.js"), path.join(workDir, "db.js"));
    const Database = require("better-sqlite3");

    // An older database that still has the claim code columns.
    const seed = new Database(dbPath);
    seed.exec(`
      CREATE TABLE fuses (
        id TEXT PRIMARY KEY, original_name TEXT NOT NULL, file_path TEXT NOT NULL,
        size INTEGER NOT NULL, password_hash TEXT, max_downloads INTEGER,
        download_count INTEGER NOT NULL DEFAULT 0, expires_at TEXT,
        created_at TEXT NOT NULL DEFAULT (datetime('now')), blown INTEGER NOT NULL DEFAULT 0,
        claim_code_hash TEXT, claim_required INTEGER NOT NULL DEFAULT 1,
        claimed INTEGER NOT NULL DEFAULT 0, claimed_at TEXT
      )
    `);
    seed.prepare("INSERT INTO fuses (id, original_name, file_path, size) VALUES ('old1','a.bin','/tmp/a',10)").run();
    seed.close();

    const first = runDb();
    assert.equal(first.status, 0, first.stderr);

    let db = new Database(dbPath);
    const columns = db.prepare("PRAGMA table_info(fuses)").all().map((col) => col.name);
    const kept = db.prepare("SELECT id FROM fuses").all();
    db.close();
    assert.deepEqual(
      columns.filter((name) => name.startsWith("claim")),
      [],
      "the claim code columns must be gone",
    );
    assert.deepEqual(kept.map((row) => row.id), ["old1"], "the migration must keep the fuses");

    // A second load must not fail now that the columns are gone.
    const second = runDb();
    assert.equal(second.status, 0, second.stderr);
  } finally {
    fs.rmSync(workDir, { recursive: true, force: true });
  }
});

test("wrong share passwords block only the address that sent them", async () => {
  await withServer(async ({ base }) => {
    const form = new FormData();
    form.append("file", new Blob([Buffer.alloc(1000, 0x44)]), "guarded.bin");
    form.append("password", "secret");
    const uploaded = await fetch(base + "/api/upload", { method: "POST", body: form });
    assert.equal(uploaded.status, 200);
    const fuse = await uploaded.json();

    const guess = async (address, password) => {
      const response = await fetch(base + "/api/fuse/" + fuse.id + "/download", {
        method: "POST",
        headers: { "Content-Type": "application/json", "X-Forwarded-For": address },
        body: JSON.stringify({ password }),
      });
      await response.arrayBuffer();
      return response.status;
    };

    // One address reaches its own limit and is blocked, even with the right
    // password.
    for (let attempt = 0; attempt < 5; attempt += 1) {
      assert.equal(await guess("10.0.0.1", "wrong"), 403);
    }
    assert.equal(await guess("10.0.0.1", "secret"), 429);

    // With the fuse-wide limit off, another recipient is not blocked.
    assert.equal(await guess("10.0.0.99", "secret"), 200);
  }, { FUSE_TRUST_PROXY: "loopback", FUSE_PASSWORD_FUSE_MAX_ATTEMPTS: "0" });
});

test("the default fuse-wide password lock needs the owner token to reset", async () => {
  await withServer(async ({ base }) => {
    const form = new FormData();
    form.append("file", new Blob([Buffer.alloc(1000, 0x44)]), "guarded.bin");
    form.append("password", "secret");
    const uploaded = await fetch(base + "/api/upload", { method: "POST", body: form });
    assert.equal(uploaded.status, 200);
    const fuse = await uploaded.json();

    const guess = async (address, password) => {
      const response = await fetch(base + "/api/fuse/" + fuse.id + "/download", {
        method: "POST",
        headers: { "Content-Type": "application/json", "X-Forwarded-For": address },
        body: JSON.stringify({ password }),
      });
      await response.arrayBuffer();
      return response.status;
    };
    const reset = async (body) => {
      const response = await fetch(base + "/api/fuse/" + fuse.id + "/reset-password-lock", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(body),
      });
      await response.arrayBuffer();
      return response.status;
    };

    // Four wrong guesses across four addresses do not lock yet.
    for (let address = 1; address <= 4; address += 1) {
      assert.equal(await guess("10.0.0." + address, "wrong"), 403);
    }

    // A correct password still works, but it must not reset the fuse-wide count.
    assert.equal(await guess("10.0.0.99", "secret"), 200);

    // The fifth wrong guess locks the share for every address by default.
    assert.equal(await guess("10.0.0.5", "wrong"), 403);
    assert.equal(await guess("10.0.0.99", "secret"), 429);
    assert.equal(await guess("10.0.0.100", "secret"), 429);

    // The reset route refuses a missing or wrong owner token.
    assert.equal(await reset({}), 401);
    assert.equal(await reset({ ownerToken: "wrong-token" }), 403);
    assert.equal(await guess("10.0.0.100", "secret"), 429);

    // Only the owner token clears the lock.
    assert.equal(await reset({ ownerToken: fuse.ownerToken }), 200);
    assert.equal(await guess("10.0.0.100", "secret"), 200);
  }, { FUSE_TRUST_PROXY: "loopback" });
});

test("deleting an account during a download leaves no ciphertext behind", async () => {
  await withServer(async ({ base, workDir }) => {
    const authenticator = "A" + crypto.randomBytes(32).toString("base64url").slice(0, 42);
    const create = await fetch(base + "/api/account/create", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ authenticator }),
    });
    assert.equal(create.status, 200);
    const { sessionToken } = await create.json();

    const FILE_SIZE = 8000000;
    const form = new FormData();
    form.append("file", new Blob([Buffer.alloc(FILE_SIZE, 0x43)]), "big.bin");
    const uploaded = await fetch(base + "/api/upload", {
      method: "POST",
      headers: { Authorization: "Bearer " + sessionToken },
      body: form,
    });
    assert.equal(uploaded.status, 200);
    const fuse = await uploaded.json();

    const uploadsDir = path.join(workDir, "uploads");
    const storedFiles = () => fs.readdirSync(uploadsDir).filter((name) => !name.startsWith("."));
    assert.equal(storedFiles().length, 1);

    // Start the download and stop reading, so the response holds the file open.
    const response = await fetch(base + "/api/fuse/" + fuse.id + "/download", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: "{}",
    });
    assert.equal(response.status, 200);
    const reader = response.body.getReader();
    const first = await reader.read();
    assert.ok(first.value && first.value.byteLength > 0, "the download must have started");

    // Delete the account while that response is still open. Deletion must stop
    // the active response, not let the rest of the file flow out.
    const deleted = await fetch(base + "/api/account/delete", {
      method: "POST",
      headers: { "Content-Type": "application/json", Authorization: "Bearer " + sessionToken },
      body: JSON.stringify({ authenticator }),
    });
    assert.equal(deleted.status, 200);

    let received = first.value.byteLength;
    let stopped = false;
    for (let attempt = 0; attempt < 5000; attempt += 1) {
      try {
        const part = await reader.read();
        if (part.done) {
          stopped = true;
          break;
        }
        received += part.value.byteLength;
      } catch (_) {
        stopped = true;
        break;
      }
    }
    assert.ok(stopped, "account deletion must end the active download");
    assert.ok(received < FILE_SIZE, "account deletion must stop the remaining bytes, got " + received);

    // No ciphertext may stay on disk with no row.
    let remaining = storedFiles();
    for (let attempt = 0; attempt < 40 && remaining.length; attempt += 1) {
      await new Promise((resolve) => setTimeout(resolve, 50));
      remaining = storedFiles();
    }
    assert.deepEqual(remaining, [], "the ciphertext must not stay on disk after the account is gone");

    const Database = require("better-sqlite3");
    const db = new Database(path.join(workDir, "fuse.db"));
    const rows = db.prepare("SELECT COUNT(*) AS n FROM fuses").get().n;
    db.close();
    assert.equal(rows, 0, "the fuse row must go with its file");
  }, { FUSE_MAX_FILE_SIZE: "10000000", FUSE_MAX_TOTAL_STORAGE_BYTES: "12000000" });
});

test("/api/account/delete sheds requests when the Argon2 cap is full", async () => {
  await withServer(async ({ base }) => {
    const newAuthenticator = () => "A" + crypto.randomBytes(32).toString("base64url").slice(0, 42);
    const own = newAuthenticator();

    const create = await fetch(base + "/api/account/create", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ authenticator: own }),
    });
    assert.equal(create.status, 200);
    const { sessionToken } = await create.json();
    assert.ok(sessionToken);

    // This server allows 1 active verification and 1 queued, so a burst must
    // shed the rest with 503 exactly as create and login do.
    const burst = await Promise.all(Array.from({ length: 16 }, async () => {
      const response = await fetch(base + "/api/account/delete", {
        method: "POST",
        headers: { "Content-Type": "application/json", Authorization: "Bearer " + sessionToken },
        body: JSON.stringify({ authenticator: newAuthenticator() }),
      });
      return { status: response.status, body: await response.json().catch(() => ({})) };
    }));

    const statuses = burst.map((result) => result.status);
    const shed = burst.filter((result) => result.status === 503);
    assert.ok(shed.length >= 1, "the cap must shed requests, got " + JSON.stringify(statuses));
    for (const result of burst) {
      assert.ok(result.status === 403 || result.status === 503, "unexpected status " + result.status + " " + JSON.stringify(result.body));
    }
    assert.match(shed[0].body.error, /server is busy/);

    // The wrong authenticators changed nothing: the account still logs in.
    const login = await fetch(base + "/api/account/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ authenticator: own }),
    });
    assert.equal(login.status, 200);
  }, { FUSE_ACCOUNT_LOGIN_MAX_CONCURRENT: "1", FUSE_ACCOUNT_LOGIN_MAX_QUEUE: "1" });
});

test("the chunk route stops one address at its request limit", async () => {
  await withServer(async ({ base }) => {
    const uploadId = (await startSession(base, 100000)).body.uploadId;
    const statuses = [];
    for (let index = 0; index < 4; index += 1) {
      const response = await sendChunk(base, uploadId, index, 6, 100000, 1000);
      statuses.push(response.status);
      if (index === 3) assert.match(response.body.error, /Too many requests/);
    }
    assert.deepEqual(statuses, [200, 200, 200, 429], "FUSE_UPLOAD_CHUNK_MAX_REQUESTS=3 allows three chunks");
    assert.equal((await fetch(base + "/api/config")).status, 200, "the limiter must not affect other routes");
  }, { FUSE_UPLOAD_CHUNK_MAX_REQUESTS: "3" });
});

test("ML-KEM-768 and ML-KEM-1024 files upload and download", async () => {
  await withServer(async ({ base }) => {
    for (const [kemName, label, ctBytes] of [["ML-KEM-768", "768", 1088], ["ML-KEM-1024", "1024", 1568]]) {
      const plaintext = crypto.randomBytes(150000);
      const { envelope, blob } = await sealFile(kemName, plaintext, 65536);
      assert.ok(envelope.keyString.startsWith("v3." + label + "."), envelope.keyString.slice(0, 12));
      assert.equal(envelope.header.length, 20 + ctBytes);

      const uploaded = await uploadRaw(base, blob);
      assert.equal(uploaded.status, 200, JSON.stringify(uploaded.body));

      // The stored bytes come back untouched, and the link decrypts them.
      const stored = await downloadRaw(base, uploaded.body.id, {});
      assert.equal(stored.status, 200);
      assert.deepEqual(Buffer.from(stored.bytes), blob);
      const clear = await FuseCrypto.decryptBufferToBlob(stored.bytes, envelope.keyString);
      assert.deepEqual(Buffer.from(await clear.arrayBuffer()), plaintext);
    }

    const config = await fetch(base + "/api/config").then((r) => r.json());
    assert.equal(config.kem, "ML-KEM-768");
  });
});

test("a v3 file rejects a wrong link and changed bytes", async () => {
  const plaintext = crypto.randomBytes(70000);
  const { envelope, blob } = await sealFile("ML-KEM-768", plaintext, 16384);
  const other = await FuseCrypto.createV3File(16384, "ML-KEM-768");

  // A different file's link must not open this one.
  await assert.rejects(() => FuseCrypto.decryptBufferToBlob(blob, other.keyString));

  // A wrong KEM set in the link is refused before any decryption.
  const otherKem = await FuseCrypto.createV3File(16384, "ML-KEM-1024");
  await assert.rejects(() => FuseCrypto.decryptBufferToBlob(blob, otherKem.keyString), /does not match/);

  // A raw v2 key must not be accepted for a v3 file.
  await assert.rejects(() => FuseCrypto.decryptBufferToBlob(blob, "A".repeat(43)), /ML-KEM/);

  // Flipped bytes in the KEM ciphertext, in a tag, and a cut tail.
  const kemFlip = Buffer.from(blob);
  kemFlip[40] ^= 1;
  await assert.rejects(() => FuseCrypto.decryptBufferToBlob(kemFlip, envelope.keyString));

  const tagFlip = Buffer.from(blob);
  tagFlip[tagFlip.length - 1] ^= 1;
  await assert.rejects(() => FuseCrypto.decryptBufferToBlob(tagFlip, envelope.keyString));

  await assert.rejects(() => FuseCrypto.decryptBufferToBlob(blob.subarray(0, blob.length - 100), envelope.keyString));

  // Two records swapped: the index in the AAD no longer matches.
  const recordSize = 16384 + 16;
  const swapped = Buffer.from(blob);
  const first = Buffer.from(swapped.subarray(20 + 1088, 20 + 1088 + recordSize));
  const second = Buffer.from(swapped.subarray(20 + 1088 + recordSize, 20 + 1088 + 2 * recordSize));
  second.copy(swapped, 20 + 1088);
  first.copy(swapped, 20 + 1088 + recordSize);
  await assert.rejects(() => FuseCrypto.decryptBufferToBlob(swapped, envelope.keyString));
});

test("a non-KEM browser can decapsulate a v3 link in JavaScript", async () => {
  const subtle = crypto.webcrypto.subtle;
  for (const kemName of ["ML-KEM-768", "ML-KEM-1024"]) {
    // The JavaScript fallback must match WebCrypto on a real generated key.
    const pair = await subtle.generateKey({ name: kemName }, true, ["encapsulateBits", "decapsulateBits"]);
    const pkcs8 = new Uint8Array(await subtle.exportKey("pkcs8", pair.privateKey));
    const seed = FuseMLKEM.seedFromPkcs8(pkcs8);
    const sealed = await subtle.encapsulateBits({ name: kemName }, pair.publicKey);
    const ciphertext = new Uint8Array(sealed.ciphertext);
    const expected = new Uint8Array(sealed.sharedKey);
    const inputSeed = seed.slice();
    assert.deepEqual(new Uint8Array(FuseMLKEM.decapsulate(kemName, inputSeed, ciphertext)), expected);
    assert.deepEqual(inputSeed, new Uint8Array(64), "decapsulate clears the input seed");

    // A tampered ciphertext must take the same implicit-rejection path.
    const bad = new Uint8Array(ciphertext);
    bad[0] ^= 1;
    const expectedBad = new Uint8Array(await subtle.decapsulateBits({ name: kemName }, pair.privateKey, bad));
    assert.deepEqual(new Uint8Array(FuseMLKEM.decapsulate(kemName, seed, bad)), expectedBad);
    assert.deepEqual(seed, new Uint8Array(64), "decapsulate clears the seed for a tampered ciphertext");

    // The header ciphertext and the link key from a real Fuse envelope must work
    // through the fallback and give the same shared secret as WebCrypto.
    const envelope = await FuseCrypto.createV3File(16384, kemName);
    const parsedKey = FuseCrypto.parseKeyString(envelope.keyString);
    const linkSeed = FuseMLKEM.seedFromPkcs8(FuseCrypto.base64UrlToBuffer(parsedKey.privateKey));
    const header = FuseCrypto.parseHeader(envelope.header);
    const fallbackSecret = new Uint8Array(FuseMLKEM.decapsulate(kemName, linkSeed, header.kemCiphertext));
    assert.deepEqual(linkSeed, new Uint8Array(64), "decapsulate clears the link seed");
    const linkKey = await subtle.importKey(
      "pkcs8",
      FuseCrypto.base64UrlToBuffer(parsedKey.privateKey),
      { name: kemName },
      false,
      ["decapsulateBits"],
    );
    const nativeSecret = new Uint8Array(await subtle.decapsulateBits({ name: kemName }, linkKey, header.kemCiphertext));
    assert.deepEqual(fallbackSecret, nativeSecret);
    assert.equal(await FuseCrypto.supportsKemDownload(kemName), true);
  }
});

test("the ML-KEM fallback encapsulates a key that WebCrypto decapsulates", async () => {
  const subtle = crypto.webcrypto.subtle;
  for (const kemName of ["ML-KEM-768", "ML-KEM-1024"]) {
    const seed = new Uint8Array(crypto.randomBytes(64));
    const expectedSeed = seed.slice();
    const sealed = FuseMLKEM.encapsulate(kemName, seed);
    assert.deepEqual(seed, new Uint8Array(64), "encapsulate clears the input seed");
    assert.equal(sealed.ciphertext.length, FuseCrypto.KEM_CT_BYTES[FuseCrypto.KEM_IDS[kemName]]);
    assert.equal(sealed.sharedSecret.length, 32);

    // The PKCS#8 key from the fallback imports in WebCrypto and decapsulates the
    // same shared secret. A v3 link made without WebCrypto therefore opens in a
    // browser that has WebCrypto ML-KEM.
    const parsedKey = FuseCrypto.parseKeyString(
      "v3." + FuseCrypto.KEM_ALGORITHMS[FuseCrypto.KEM_IDS[kemName]].replace("ML-KEM-", "") + "." +
      FuseCrypto.bufferToBase64Url(sealed.pkcs8),
    );
    assert.ok(parsedKey);
    assert.deepEqual(new Uint8Array(FuseMLKEM.seedFromPkcs8(sealed.pkcs8)), expectedSeed);
    const privateKey = await subtle.importKey(
      "pkcs8",
      FuseCrypto.base64UrlToBuffer(parsedKey.privateKey),
      { name: kemName },
      false,
      ["decapsulateBits"],
    );
    const nativeSecret = new Uint8Array(await subtle.decapsulateBits({ name: kemName }, privateKey, sealed.ciphertext));
    assert.deepEqual(nativeSecret, sealed.sharedSecret);
    const decapSeed = expectedSeed.slice();
    assert.deepEqual(new Uint8Array(FuseMLKEM.decapsulate(kemName, decapSeed, sealed.ciphertext)), sealed.sharedSecret);
    assert.deepEqual(decapSeed, new Uint8Array(64), "decapsulate clears the input seed");
  }
});

test("the ML-KEM fallback rejects a bad key or ciphertext size", () => {
  const seed = new Uint8Array(64);
  const isDataError = (pattern) => (err) => err.name === "DataError" && pattern.test(err.message);

  assert.throws(() => FuseMLKEM.encapsulate("ML-KEM-768", new Uint8Array(63)), isDataError(/private key has the wrong size/));
  assert.throws(() => FuseMLKEM.encapsulate("ML-KEM-512", seed), /Unsupported ML-KEM/);
  assert.throws(() => FuseMLKEM.seedFromPkcs8(new Uint8Array(0)), isDataError(/wrong size/));
  assert.throws(() => FuseMLKEM.seedFromPkcs8(new Uint8Array(63)), isDataError(/wrong size/));
  assert.throws(
    () => FuseMLKEM.decapsulate("ML-KEM-768", new Uint8Array(63), new Uint8Array(1088)),
    isDataError(/private key has the wrong size/),
  );
  const badCiphertextSeed = seed.slice();
  assert.throws(
    () => FuseMLKEM.decapsulate("ML-KEM-768", badCiphertextSeed, new Uint8Array(1087)),
    isDataError(/ciphertext has the wrong size/),
  );
  assert.deepEqual(badCiphertextSeed, new Uint8Array(64), "decapsulate clears the seed when the ciphertext is bad");
  assert.throws(
    () => FuseMLKEM.decapsulate("ML-KEM-1024", seed.slice(), new Uint8Array(1088)),
    isDataError(/ciphertext has the wrong size/),
  );
  assert.throws(() => FuseMLKEM.decapsulate("ML-KEM-512", seed.slice(), new Uint8Array(1088)), /Unsupported ML-KEM/);
  assert.equal(FuseMLKEM.supports("ML-KEM-768"), true);
  assert.equal(FuseMLKEM.supports("ML-KEM-512"), false);
});

test("a browser without the KEM falls back to v2, or is refused when required", async () => {
  const plaintext = crypto.randomBytes(9000);
  const size = 4096;

  // An unknown KEM takes the same branch as a browser without ML-KEM.
  const fallback = await FuseCrypto.createFileEnvelope(size, "ML-KEM-512");
  assert.equal(fallback.kind, "v2");
  assert.equal(fallback.keyString.length, 43);

  const numChunks = Math.ceil(plaintext.length / size);
  const parts = [Buffer.from(fallback.header)];
  for (let index = 0; index < numChunks; index += 1) {
    const slice = plaintext.subarray(index * size, Math.min(plaintext.length, (index + 1) * size));
    parts.push(Buffer.from(await FuseCrypto.encryptChunk(fallback.key, fallback.noncePrefix, index, index === numChunks - 1, slice)));
  }
  const clear = await FuseCrypto.decryptBufferToBlob(Buffer.concat(parts), fallback.keyString);
  assert.deepEqual(Buffer.from(await clear.arrayBuffer()), plaintext);

  // With the setting on, the same browser is refused instead.
  await assert.rejects(() => FuseCrypto.createFileEnvelope(size, "ML-KEM-512", true), /requires ML-KEM/);
});

test("FUSE_KEM=ml-kem-1024 advertises and accepts the larger set", async () => {
  await withServer(async ({ base }) => {
    const config = await fetch(base + "/api/config").then((r) => r.json());
    assert.equal(config.kem, "ML-KEM-1024");
    assert.equal(config.kemRequired, true);

    const plaintext = crypto.randomBytes(20000);
    const { envelope, blob } = await sealFile("ML-KEM-1024", plaintext, 8192);
    const uploaded = await uploadRaw(base, blob);
    assert.equal(uploaded.status, 200);

    const stored = await downloadRaw(base, uploaded.body.id, {});
    const clear = await FuseCrypto.decryptBufferToBlob(stored.bytes, envelope.keyString);
    assert.deepEqual(Buffer.from(await clear.arrayBuffer()), plaintext);

    // With ML-KEM required, the server checks the upload header itself, so a
    // changed browser script cannot send a v2 file or another KEM set.
    const v2 = await FuseCrypto.createV2File(8192);
    const v2Record = await FuseCrypto.encryptChunk(v2.key, v2.noncePrefix, 0, true, plaintext.subarray(0, 8192));
    const v2Upload = await uploadRaw(base, Buffer.concat([Buffer.from(v2.header), Buffer.from(v2Record)]));
    assert.equal(v2Upload.status, 400, JSON.stringify(v2Upload.body));
    assert.match(v2Upload.body.error, /requires ML-KEM/);

    const malformed = await uploadRaw(base, Buffer.alloc(2000, 0x42));
    assert.equal(malformed.status, 400, JSON.stringify(malformed.body));
    assert.match(malformed.body.error, /requires ML-KEM/);

    const wrongSet = await sealFile("ML-KEM-768", plaintext, 8192);
    const wrongSetUpload = await uploadRaw(base, wrongSet.blob);
    assert.equal(wrongSetUpload.status, 400, JSON.stringify(wrongSetUpload.body));
    assert.match(wrongSetUpload.body.error, /ML-KEM-1024/);

    // The chunked upload path checks the joined header too.
    const started = await startSession(base, 2000);
    assert.equal(started.status, 200, JSON.stringify(started.body));
    assert.equal((await sendChunk(base, started.body.uploadId, 0, 1, 2000, 2000)).status, 200);
    const completed = await completeSession(base, started.body.uploadId, 1, 2000);
    assert.equal(completed.status, 400, JSON.stringify(completed.body));
    assert.match(completed.body.error, /requires ML-KEM/);
  }, { FUSE_KEM: "ml-kem-1024", FUSE_KEM_REQUIRED: "true" });
});

test("an unknown FUSE_KEM stops the server", () => {
  const workDir = fs.mkdtempSync(path.join(os.tmpdir(), "fuse-kem-"));
  try {
    prepareCopy(workDir);
    const result = spawnSync(process.execPath, ["server.js"], {
      cwd: workDir,
      env: {
        ...process.env,
        NODE_PATH: path.join(ROOT, "node_modules"),
        FUSE_KEM: "ml-kem-512",
        FUSE_PORT: "0",
      },
      encoding: "utf8",
      timeout: 20000,
    });
    assert.equal(result.status, 1);
    assert.match(result.stderr, /FUSE_KEM must be ml-kem-768 or ml-kem-1024/);
  } finally {
    fs.rmSync(workDir, { recursive: true, force: true });
  }
});

// Regression check for security-audit6.md: auto-cleanup after the last allowed
// download slot must still defer the unlink while that response holds the file,
// and the row must count against the storage budget until the response closes.
test("a fuse whose file waits for a stalled download still counts against the budget", async () => {
  await withServer(async ({ base, workDir }) => {
    const uploadsDir = path.join(workDir, "uploads");
    const storedFiles = () => fs.readdirSync(uploadsDir).filter((name) => !name.startsWith("."));

    // Two files leave 100 000 bytes of the 2 000 000-byte budget free.
    const held = await uploadFile(base, 950000, { maxDownloads: "1" });
    assert.equal(held.status, 200, JSON.stringify(held.body));
    const live = await uploadFile(base, 950000);
    assert.equal(live.status, 200, JSON.stringify(live.body));

    // Start the download of the first file and stop reading, so it stays open.
    const response = await fetch(base + "/api/fuse/" + held.body.id + "/download", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: "{}",
    });
    assert.equal(response.status, 200);
    const reader = response.body.getReader();
    const first = await reader.read();
    assert.ok(first.value && first.value.byteLength > 0, "the download must have started");

    // A second request sees the limit reached and triggers auto-cleanup. The
    // fuse turns blown, but the file stays while the open response holds it.
    const exhausted = await fetch(base + "/api/fuse/" + held.body.id + "/download", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: "{}",
    });
    await exhausted.arrayBuffer();
    assert.equal(exhausted.status, 410);
    assert.equal(storedFiles().length, 2, "the exhausted file must stay on disk for the open response");

    // 1 900 000 bytes are on the shared disk, so this body cannot fit.
    const overflow = await uploadFile(base, 200000);
    assert.equal(overflow.status, 507, "a blown fuse that still holds its file must count: " + JSON.stringify(overflow.body));

    // Once the response closes, the file goes and the same body fits again.
    await reader.cancel();
    let remaining = storedFiles();
    for (let attempt = 0; attempt < 40 && remaining.length > 1; attempt += 1) {
      await new Promise((resolve) => setTimeout(resolve, 50));
      remaining = storedFiles();
    }
    assert.equal(remaining.length, 1, "the exhausted file must be removed after the response closes");

    const fits = await uploadFile(base, 200000);
    assert.equal(fits.status, 200, "the accounting must clear when the file is gone: " + JSON.stringify(fits.body));
  });
});

// Regression check for security-audit6.md: a logout must end the session on the
// server, so a copied token stops working, while a new login still works.
test("logging out ends the session on the server", async () => {
  await withServer(async ({ base }) => {
    const authenticator = "A" + crypto.randomBytes(32).toString("base64url").slice(0, 42);
    const create = await fetch(base + "/api/account/create", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ authenticator }),
    });
    assert.equal(create.status, 200);
    const { sessionToken } = await create.json();

    const withToken = (token, method) => fetch(base + "/api/account/fuses", {
      method: method || "GET",
      headers: { Authorization: "Bearer " + token },
    });

    // The token works before the logout.
    assert.equal((await withToken(sessionToken)).status, 200);

    const out = await fetch(base + "/api/account/logout", {
      method: "POST",
      headers: { Authorization: "Bearer " + sessionToken },
    });
    assert.equal(out.status, 200);

    // The same copied token is refused after the logout.
    assert.equal((await withToken(sessionToken)).status, 401, "a logged-out token must stop working");

    // A fresh login still issues a usable session.
    const login = await fetch(base + "/api/account/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ authenticator }),
    });
    assert.equal(login.status, 200);
    const fresh = await login.json();
    assert.equal((await withToken(fresh.sessionToken)).status, 200);
    assert.notEqual(fresh.sessionToken, sessionToken);
  });
});

// Regression check for security-audit6.md: the password counter is raised before
// the argon2 wait, so a parallel burst from one address is checked at the limit
// and not several times it.
test("a parallel burst of wrong passwords stops at the per-address limit", async () => {
  await withServer(async ({ base }) => {
    const form = new FormData();
    form.append("file", new Blob([Buffer.alloc(1000, 0x45)]), "burst.bin");
    form.append("password", "secret");
    const uploaded = await fetch(base + "/api/upload", { method: "POST", body: form });
    assert.equal(uploaded.status, 200);
    const fuse = await uploaded.json();

    const guess = async (password) => {
      const response = await fetch(base + "/api/fuse/" + fuse.id + "/download", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ password }),
      });
      await response.arrayBuffer();
      return response.status;
    };

    // Nine requests start together; the server allows three checked attempts.
    const burst = await Promise.all(Array.from({ length: 9 }, () => guess("wrong")));
    const checked = burst.filter((status) => status === 403).length;
    assert.ok(checked >= 1, "the burst must be checked at least once: " + JSON.stringify(burst));
    assert.ok(checked <= 3, "only 3 attempts may reach argon2, got " + checked + ": " + JSON.stringify(burst));
    assert.ok(burst.includes(429), "the rest of the burst must be blocked: " + JSON.stringify(burst));

    // The block holds, so even the correct password is refused now.
    assert.equal(await guess("secret"), 429);
  }, { FUSE_PASSWORD_MAX_ATTEMPTS: "3" });
});

// A chunked upload peaks at twice its size when its chunks and the joined file
// are both on disk. When that peak cannot fit, the start is refused, so the
// client does not send gigabytes that completion would refuse.
test("a chunked upload that cannot fit twice is refused at start", async () => {
  await withServer(async ({ base }) => {
    // 950 000 needs 1 900 000 at the peak, over the 1 500 000 budget.
    const tooBig = await startSession(base, 950000);
    assert.equal(tooBig.status, 507, JSON.stringify(tooBig.body));

    // 700 000 needs 1 400 000, which fits.
    const fits = await startSession(base, 700000);
    assert.equal(fits.status, 200, JSON.stringify(fits.body));
  }, { FUSE_MAX_TOTAL_STORAGE_BYTES: "1500000" });
});

// Regression check for security-audit6.md: a join refused at completion must drop
// the chunks at once, not leave them holding the budget until the idle prune.
test("a refused join frees its chunks", async () => {
  await withServer(async ({ base, workDir }) => {
    const totalSize = 950000;
    const totalChunks = 2;
    const started = await startSession(base, totalSize);
    assert.equal(started.status, 200, JSON.stringify(started.body));
    const uploadId = started.body.uploadId;
    const half = Math.floor(totalSize / 2);
    assert.equal((await sendChunk(base, uploadId, 0, totalChunks, totalSize, half)).status, 200);
    assert.equal((await sendChunk(base, uploadId, 1, totalChunks, totalSize, totalSize - half)).status, 200);

    // Another upload takes the room the join needs: 950 000 + 900 000 of 2 000 000.
    const filler = await uploadFile(base, 900000);
    assert.equal(filler.status, 200, JSON.stringify(filler.body));

    const completed = await completeSession(base, uploadId, totalChunks, totalSize);
    assert.equal(completed.status, 507, "the join must be refused: " + JSON.stringify(completed.body));

    // The chunks are gone at once, so they no longer count.
    const chunkDir = path.join(workDir, "uploads", ".chunks");
    assert.equal(fs.readdirSync(chunkDir).length, 0, "the refused join must remove the chunk folder");

    // 900 000 is stored, so a 550 000 upload needs 1 100 000 more and just fits.
    const next = await startSession(base, 550000);
    assert.equal(next.status, 200, "the freed chunks must return to the budget: " + JSON.stringify(next.body));
  });
});

// Regression check for security-audit6.md: a logout in one tab must clear the
// fuse list and its secrets in the other tabs, and say which session ended so a
// tab with another session of the same account keeps it.
test("a logout signal carries the session that ended", () => {
  const { createSessionSignal, SIGNAL_KEY, SESSION_KEY, fingerprint } = require("../public/session-signal.js");

  const writes = [];
  const tabAStore = {
    setItem(key, value) { writes.push([key, String(value)]); },
  };
  const listeners = [];
  const tabBWindow = {
    addEventListener(type, fn) { if (type === "storage") listeners.push(fn); },
  };

  const tabA = createSessionSignal(tabAStore, tabBWindow);
  const ended = [];
  createSessionSignal(tabAStore, tabBWindow).watch(function (value) { ended.push(value); });

  // Tab A logs out: it writes the fingerprint of its token.
  tabA.send("token-one");
  assert.equal(writes.length, 1);
  assert.equal(writes[0][0], SIGNAL_KEY);
  assert.ok(writes[0][1].startsWith(fingerprint("token-one") + "."));
  assert.notEqual(fingerprint("token-one"), fingerprint("token-two"), "two sessions must not look alike");

  // Tab B learns which session ended, then hears a bare removal with no identity.
  listeners.forEach((fn) => fn({ key: SIGNAL_KEY, newValue: writes[0][1] }));
  assert.deepEqual(ended, [fingerprint("token-one")]);
  listeners.forEach((fn) => fn({ key: SESSION_KEY, newValue: null }));
  assert.deepEqual(ended, [fingerprint("token-one"), null]);

  // Unrelated storage writes leave the other tab alone.
  listeners.forEach((fn) => fn({ key: "fuseTheme", newValue: "dark" }));
  assert.equal(ended.length, 2);

  // A blocked store must not throw, an empty token sends nothing, and watch()
  // must accept a bare target.
  const blocked = createSessionSignal({ setItem() { throw new Error("quota"); } }, null);
  blocked.send("token-one");
  blocked.send("");
  assert.equal(writes.length, 1, "a tab with no token writes no signal");
  blocked.watch(function () { ended.push("unexpected"); });
  assert.equal(ended.length, 2);
});

// The budget counts rows, not disk use, so a row whose file is gone still holds
// its size. The report must show it, and --apply must drop it without touching
// the fuses whose files are still there.
test("the storage report drops the rows whose file is gone", () => {
  const workDir = fs.mkdtempSync(path.join(os.tmpdir(), "fuse-report-"));
  try {
    fs.copyFileSync(path.join(ROOT, "db.js"), path.join(workDir, "db.js"));
    fs.mkdirSync(path.join(workDir, "tools"));
    fs.copyFileSync(
      path.join(ROOT, "tools", "storage-report.js"),
      path.join(workDir, "tools", "storage-report.js"),
    );
    fs.mkdirSync(path.join(workDir, "uploads"));

    const env = {
      ...process.env,
      NODE_PATH: path.join(ROOT, "node_modules"),
      FUSE_MAX_TOTAL_STORAGE_BYTES: "1000",
    };
    const schema = spawnSync(process.execPath, ["db.js"], { cwd: workDir, env, encoding: "utf8" });
    assert.equal(schema.status, 0, schema.stderr);

    const keepPath = path.join(workDir, "uploads", "keep1");
    fs.writeFileSync(keepPath, Buffer.alloc(10));
    const Database = require("better-sqlite3");
    const seed = new Database(path.join(workDir, "fuse.db"));
    const insert = seed.prepare("INSERT INTO fuses (id, original_name, file_path, size) VALUES (?, ?, ?, ?)");
    insert.run("keep1", "keep.bin", keepPath, 10);
    insert.run("gone1", "gone.bin", path.join(workDir, "uploads", "gone1"), 900);
    seed.close();

    const report = spawnSync(process.execPath, ["tools/storage-report.js"], { cwd: workDir, env, encoding: "utf8" });
    assert.equal(report.status, 0, report.stderr);
    assert.match(report.stdout, /stored rows: 2/);
    assert.match(report.stdout, /rows whose file is gone: 1 \(900 B counted\)/);

    // The report alone must change nothing.
    let check = new Database(path.join(workDir, "fuse.db"));
    assert.equal(check.prepare("SELECT COUNT(*) AS n FROM fuses").get().n, 2);
    check.close();

    const applied = spawnSync(process.execPath, ["tools/storage-report.js", "--apply"], { cwd: workDir, env, encoding: "utf8" });
    assert.equal(applied.status, 0, applied.stderr);
    assert.match(applied.stdout, /Deleted 1 rows and freed 900 B/);

    check = new Database(path.join(workDir, "fuse.db"));
    const ids = check.prepare("SELECT id FROM fuses ORDER BY id").all().map((row) => row.id);
    check.close();
    assert.deepEqual(ids, ["keep1"], "only the row with a missing file may go");
    assert.ok(fs.existsSync(keepPath), "the stored file must stay");
  } finally {
    fs.rmSync(workDir, { recursive: true, force: true });
  }
});

// Deleting every share link is irreversible, so the report refuses when no file
// is left on disk and asks for --force.
test("the storage report refuses to delete every row without --force", () => {
  const workDir = fs.mkdtempSync(path.join(os.tmpdir(), "fuse-report-force-"));
  try {
    fs.copyFileSync(path.join(ROOT, "db.js"), path.join(workDir, "db.js"));
    fs.mkdirSync(path.join(workDir, "tools"));
    fs.copyFileSync(
      path.join(ROOT, "tools", "storage-report.js"),
      path.join(workDir, "tools", "storage-report.js"),
    );
    fs.mkdirSync(path.join(workDir, "uploads"));

    const env = { ...process.env, NODE_PATH: path.join(ROOT, "node_modules") };
    const schema = spawnSync(process.execPath, ["db.js"], { cwd: workDir, env, encoding: "utf8" });
    assert.equal(schema.status, 0, schema.stderr);

    const Database = require("better-sqlite3");
    const seed = new Database(path.join(workDir, "fuse.db"));
    const insert = seed.prepare("INSERT INTO fuses (id, original_name, file_path, size) VALUES (?, ?, ?, ?)");
    insert.run("gone1", "a.bin", path.join(workDir, "uploads", "gone1"), 10);
    insert.run("gone2", "b.bin", path.join(workDir, "uploads", "gone2"), 20);
    seed.close();

    const refused = spawnSync(process.execPath, ["tools/storage-report.js", "--apply"], { cwd: workDir, env, encoding: "utf8" });
    assert.equal(refused.status, 1);
    assert.match(refused.stderr, /Refusing to delete every row/);

    let check = new Database(path.join(workDir, "fuse.db"));
    assert.equal(check.prepare("SELECT COUNT(*) AS n FROM fuses").get().n, 2, "nothing may be deleted without --force");
    check.close();

    const forced = spawnSync(process.execPath, ["tools/storage-report.js", "--apply", "--force"], { cwd: workDir, env, encoding: "utf8" });
    assert.equal(forced.status, 0, forced.stderr);
    assert.match(forced.stdout, /Deleted 2 rows/);

    check = new Database(path.join(workDir, "fuse.db"));
    assert.equal(check.prepare("SELECT COUNT(*) AS n FROM fuses").get().n, 0);
    check.close();
  } finally {
    fs.rmSync(workDir, { recursive: true, force: true });
  }
});

// Regression check for SECURITY-AUDIT.md finding 1: a single-shot body that is
// still arriving must hold its declared bytes, so another upload cannot pass
// the same budget check while the first body is not yet counted.
test("a single-shot body still arriving holds the storage budget", async () => {
  await withServer(async ({ base }) => {
    const stalled = stallBody(base, "/api/upload", 900000);
    await wait(200);

    // 900 000 declared plus 900 000 more cannot fit in 1 500 000.
    const refused = await uploadFile(base, 900000);
    assert.equal(refused.status, 507, "the stalled body must already count: " + JSON.stringify(refused.body));

    stalled.destroy();
    await wait(300);

    // The dropped body must return its reservation.
    const accepted = await uploadFile(base, 900000);
    assert.equal(accepted.status, 200, "a dropped body must free its reservation: " + JSON.stringify(accepted.body));
  }, { FUSE_MAX_TOTAL_STORAGE_BYTES: "1500000" });
});

// Regression check for SECURITY-AUDIT.md finding 1 (medium): a declared size
// above the route limit is refused, and an idle body is dropped after the
// no-data timeout so it cannot hold the budget for 60 minutes.
function declaredOnlyRequest(base, pathName, declaredBytes) {
  const url = new URL(base + pathName);
  return new Promise((resolve, reject) => {
    const request = http.request({
      hostname: url.hostname,
      port: url.port,
      path: url.pathname,
      method: "POST",
      headers: {
        "Content-Type": "multipart/form-data; boundary=x",
        "Content-Length": String(declaredBytes),
      },
    }, (response) => {
      let raw = "";
      response.on("data", (chunk) => { raw += chunk; });
      response.on("end", () => {
        request.destroy();
        let body = {};
        try { body = JSON.parse(raw); } catch (_) { body = {}; }
        resolve({ status: response.statusCode, body });
      });
    });
    request.on("error", reject);
    request.flushHeaders();
  });
}

test("an upload that declares more than the route limit is refused before reserving", async () => {
  await withServer(async ({ base }) => {
    // Single route limit is MAX_FILE_SIZE (1 000 000) + 1 MiB overhead.
    const single = await declaredOnlyRequest(base, "/api/upload", 3000000);
    assert.equal(single.status, 413, JSON.stringify(single.body));
    // Chunk route limit is the chunk size (65 536) + 1 MiB overhead.
    const chunk = await declaredOnlyRequest(base, "/api/upload/chunk", 2000000);
    assert.equal(chunk.status, 413, JSON.stringify(chunk.body));

    // Neither refusal may keep any of the budget.
    const real = await uploadFile(base, 1900000);
    assert.equal(real.status, 200, JSON.stringify(real.body));
  });
});

test("an idle single upload body is dropped and frees its reservation", async () => {
  await withServer(async ({ base }) => {
    const stalled = stallBody(base, "/api/upload", 900000);
    let stalledStatus = null;
    stalled.on("response", (response) => {
      stalledStatus = response.statusCode;
      response.resume();
    });
    await wait(200);

    const refused = await uploadFile(base, 900000);
    assert.equal(refused.status, 507, "the stalled body must hold the budget first");

    // The idle timeout (1 s in this test) answers 408 and closes the request.
    await wait(1700);
    assert.equal(stalledStatus, 408, "the idle body must get a 408");

    const accepted = await uploadFile(base, 900000);
    assert.equal(accepted.status, 200, "the idle body must free its reservation: " + JSON.stringify(accepted.body));
  }, { FUSE_MAX_TOTAL_STORAGE_BYTES: "1500000", FUSE_UPLOAD_BODY_IDLE_TIMEOUT_SECONDS: "1" });
});

test("an idle chunk upload body is dropped and frees its reservation", async () => {
  await withServer(async ({ base }) => {
    const stalled = stallBody(base, "/api/upload/chunk", 500000);
    let stalledStatus = null;
    stalled.on("response", (response) => {
      stalledStatus = response.statusCode;
      response.resume();
    });
    await wait(200);

    const refused = await uploadFile(base, 1000000);
    assert.equal(refused.status, 507, "the stalled chunk must hold the budget first");

    await wait(1700);
    assert.equal(stalledStatus, 408, "the idle chunk body must get a 408");

    const accepted = await uploadFile(base, 1000000);
    assert.equal(accepted.status, 200, "the idle chunk body must free its reservation: " + JSON.stringify(accepted.body));
  }, { FUSE_MAX_TOTAL_STORAGE_BYTES: "1500000", FUSE_UPLOAD_BODY_IDLE_TIMEOUT_SECONDS: "1" });
});

// Regression check for SECURITY-AUDIT.md finding 2 (low): a header chunk size
// below the floor is refused before the download starts decrypting records.
test("a download header with a tiny chunk size is refused", () => {
  const prefix = new Uint8Array(8);
  for (const size of [1, 17, 1023]) {
    const header = FuseCrypto.buildHeader(size, prefix);
    assert.throws(() => FuseCrypto.parseHeader(header), /invalid chunk size/, "size " + size);
  }
  assert.equal(FuseCrypto.parseHeader(FuseCrypto.buildHeader(1024, prefix)).chunkSize, 1024);
});

// Regression check for SECURITY-AUDIT.md finding 3 (low): a malformed JSON body
// gets a generic JSON reply, not the default Express page with a stack trace.
test("a malformed JSON request gets a generic JSON error", async () => {
  await withServer(async ({ base }) => {
    const response = await fetch(base + "/api/upload/start", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: "{not json",
    });
    const text = await response.text();
    assert.equal(response.status, 400);
    assert.match(response.headers.get("content-type") || "", /application\/json/);
    const body = JSON.parse(text);
    assert.equal(typeof body.error, "string");
    assert.ok(!/SyntaxError|at .+server\.js|node_modules/.test(text), "reply must not leak internals: " + text);
  });
});

// Regression check for SECURITY-AUDIT.md finding 3: a chunk body is reserved
// before it is written, so many of them cannot fill the disk past the quota.
test("a chunk body still arriving holds the storage budget", async () => {
  await withServer(async ({ base }) => {
    const stalled = stallBody(base, "/api/upload/chunk", 500000);
    await wait(200);

    // 500 000 declared plus a 1 000 000-byte file cannot fit in 1 500 000.
    const refused = await uploadFile(base, 1000000);
    assert.equal(refused.status, 507, "the stalled chunk must already count: " + JSON.stringify(refused.body));

    stalled.destroy();
    await wait(300);

    const accepted = await uploadFile(base, 1000000);
    assert.equal(accepted.status, 200, "a dropped chunk must free its reservation: " + JSON.stringify(accepted.body));
  }, { FUSE_MAX_TOTAL_STORAGE_BYTES: "1500000" });
});

// Regression check for SECURITY-AUDIT.md finding 2: closing the connection must
// not hand the Argon2 slot back while the hash it protects still runs.
test("an aborted login keeps its Argon2 slot until the hash ends", async () => {
  await withServer(async ({ base }) => {
    const authenticator = "A" + crypto.randomBytes(32).toString("base64url").slice(0, 42);
    const created = await fetch(base + "/api/account/create", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ authenticator }),
    });
    assert.equal(created.status, 200);
    await created.arrayBuffer();

    // One login reaches the hash, then its client leaves. The request body is
    // flushed first, so the server is already working on it.
    const loginBody = JSON.stringify({ authenticator });
    const abandoned = http.request({
      hostname: new URL(base).hostname,
      port: Number(new URL(base).port),
      path: "/api/account/login",
      method: "POST",
      headers: { "Content-Type": "application/json", "Content-Length": Buffer.byteLength(loginBody) },
    });
    abandoned.on("error", function () {});
    abandoned.end(loginBody);
    await wait(5);
    abandoned.destroy();

    // The slot is still held by the running hash. One attempt may wait in the
    // queue; the rest are shed. If the abort had freed the slot, the first one
    // would start its own hash at once and none would be shed.
    const probes = await Promise.all(Array.from({ length: 3 }, async () => {
      const response = await fetch(base + "/api/account/login", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ authenticator }),
      });
      await response.arrayBuffer();
      return response.status;
    }));
    const shed = probes.filter((status) => status === 503).length;
    assert.ok(shed >= 2, "the running hash must keep the slot: " + JSON.stringify(probes));

    // Once the hashes end, the pool takes work again.
    await wait(1500);
    const later = await fetch(base + "/api/account/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ authenticator }),
    });
    assert.equal(later.status, 200, "the slot must come back after the hash ends");
    await later.arrayBuffer();
  }, { FUSE_ACCOUNT_LOGIN_MAX_CONCURRENT: "1", FUSE_ACCOUNT_LOGIN_MAX_QUEUE: "1" });
});

// Regression check for SECURITY-AUDIT.md finding 6: a token the user logged out
// must not attach a new fuse to the account.
test("a logged-out token cannot attach a fuse to the account", async () => {
  await withServer(async ({ base, workDir }) => {
    const authenticator = "A" + crypto.randomBytes(32).toString("base64url").slice(0, 42);
    const created = await fetch(base + "/api/account/create", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ authenticator }),
    });
    assert.equal(created.status, 200);
    const { sessionToken } = await created.json();

    // The token links a fuse while it is live.
    const linked = await uploadWithToken(base, sessionToken);
    assert.equal(linked.status, 200);

    const logout = await fetch(base + "/api/account/logout", {
      method: "POST",
      headers: { "Content-Type": "application/json", Authorization: "Bearer " + sessionToken },
      body: "{}",
    });
    assert.equal(logout.status, 200);

    // The same token may still upload, but the upload stays anonymous.
    const anonymous = await uploadWithToken(base, sessionToken);
    assert.equal(anonymous.status, 200);
    assert.ok(anonymous.body.id);

    const Database = require("better-sqlite3");
    const db = new Database(path.join(workDir, "fuse.db"));
    const attached = db.prepare("SELECT id FROM fuses WHERE account_id IS NOT NULL").all();
    db.close();
    assert.deepEqual(
      attached.map((row) => row.id),
      [linked.body.id],
      "only the fuse from the live session may be attached",
    );
  });
});

// Regression check for SECURITY-AUDIT.md finding 7: an attempt that cannot reach
// argon2 because the pool is full must not count as a wrong password.
test("a busy argon2 pool does not count as a wrong password", async () => {
  await withServer(async ({ base }) => {
    const form = new FormData();
    form.append("file", new Blob([Buffer.alloc(1000, 0x48)]), "pool.bin");
    form.append("password", "secret");
    const uploaded = await fetch(base + "/api/upload", { method: "POST", body: form });
    assert.equal(uploaded.status, 200);
    const fuse = await uploaded.json();

    // Two uploads with a password hold the single slot and its one queue place
    // while they hash 64 MiB each. The share password now costs the same to check.
    const fillers = [0x49, 0x4a].map(async function (fillByte) {
      const fillerForm = new FormData();
      fillerForm.append("file", new Blob([Buffer.alloc(1000, fillByte)]), "fill.bin");
      fillerForm.append("password", "secret");
      const response = await fetch(base + "/api/upload", { method: "POST", body: fillerForm });
      await response.arrayBuffer();
      return response.status;
    });
    await wait(30);

    const busy = [];
    for (let attempt = 0; attempt < 5; attempt += 1) {
      const response = await fetch(base + "/api/fuse/" + fuse.id + "/download", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ password: "secret" }),
      });
      busy.push(response.status);
      await response.arrayBuffer();
    }
    assert.deepEqual(busy, [503, 503, 503, 503, 503], "the pool must be full: " + JSON.stringify(busy));

    // Those 503s changed nothing, so the correct password still works.
    const fills = await Promise.all(fillers);
    assert.deepEqual(fills, [200, 200], "the fillers must finish: " + JSON.stringify(fills));
    const accepted = await download(base, fuse.id, { password: "secret" });
    assert.equal(accepted.status, 200, "the 503s must not block this address");
  }, { FUSE_ACCOUNT_LOGIN_MAX_CONCURRENT: "1", FUSE_ACCOUNT_LOGIN_MAX_QUEUE: "1" });
});

// Regression checks for the final audit findings. Each check exercises one
// fixed behavior against the real server copy.

test("account deletion re-authentication is limited before the argon2 pool", async () => {
  await withServer(async ({ base }) => {
    const authenticator = "A" + crypto.randomBytes(32).toString("base64url").slice(0, 42);
    const wrong = "B" + crypto.randomBytes(32).toString("base64url").slice(0, 42);
    const created = await fetch(base + "/api/account/create", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ authenticator }),
    });
    assert.equal(created.status, 200);
    const { sessionToken } = await created.json();

    const attemptDelete = async (value) => {
      const response = await fetch(base + "/api/account/delete", {
        method: "POST",
        headers: { "Content-Type": "application/json", Authorization: "Bearer " + sessionToken },
        body: JSON.stringify({ authenticator: value }),
      });
      await response.arrayBuffer();
      return response.status;
    };

    // One wrong attempt reaches the limit.
    assert.equal(await attemptDelete(wrong), 403);

    // Fill the single Argon2 slot and its one queue place.
    const fillers = [0x61, 0x62].map(async function (fillByte) {
      const form = new FormData();
      form.append("file", new Blob([Buffer.alloc(1000, fillByte)]), "fill.bin");
      form.append("password", "secret");
      const response = await fetch(base + "/api/upload", { method: "POST", body: form });
      await response.arrayBuffer();
      return response.status;
    });
    await wait(30);

    // The blocked request must be refused before it tries for a slot, so it is
    // a 429 and not a 503 from the full pool.
    assert.equal(await attemptDelete(authenticator), 429);
    assert.deepEqual(await Promise.all(fillers), [200, 200]);

    // The account was not deleted by the blocked request.
    const login = await fetch(base + "/api/account/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ authenticator }),
    });
    assert.equal(login.status, 200);
    await login.arrayBuffer();
  }, { FUSE_ACCOUNT_DELETE_MAX_ATTEMPTS: "1", FUSE_ACCOUNT_LOGIN_MAX_CONCURRENT: "1", FUSE_ACCOUNT_LOGIN_MAX_QUEUE: "1" });
});

test("successful account logins are rate limited", async () => {
  await withServer(async ({ base }) => {
    const authenticator = "A" + crypto.randomBytes(32).toString("base64url").slice(0, 42);
    const created = await fetch(base + "/api/account/create", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ authenticator }),
    });
    assert.equal(created.status, 200);
    await created.arrayBuffer();

    const login = async () => {
      const response = await fetch(base + "/api/account/login", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ authenticator }),
      });
      await response.arrayBuffer();
      return response.status;
    };

    // Three successful logins use the allowance; the fourth is blocked even
    // though the account number is correct.
    assert.equal(await login(), 200);
    assert.equal(await login(), 200);
    assert.equal(await login(), 200);
    assert.equal(await login(), 429);
  }, { FUSE_ACCOUNT_LOGIN_MAX_ATTEMPTS: "3" });
});

test("blocked and malformed logins are refused before the argon2 pool", async () => {
  await withServer(async ({ base }) => {
    const authenticator = "A" + crypto.randomBytes(32).toString("base64url").slice(0, 42);
    const created = await fetch(base + "/api/account/create", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ authenticator }),
    });
    assert.equal(created.status, 200);
    await created.arrayBuffer();

    const postLogin = async (address, value) => {
      const response = await fetch(base + "/api/account/login", {
        method: "POST",
        headers: { "Content-Type": "application/json", "X-Forwarded-For": address },
        body: JSON.stringify({ authenticator: value }),
      });
      await response.arrayBuffer();
      return response.status;
    };

    // A malformed authenticator is refused without a slot and blocks that
    // address (the limit is one attempt here).
    assert.equal(await postLogin("10.0.0.1", "not-valid"), 400);

    // Fill the single Argon2 slot and its one queue place.
    const fillers = [0x63, 0x64].map(async function (fillByte) {
      const form = new FormData();
      form.append("file", new Blob([Buffer.alloc(1000, fillByte)]), "fill.bin");
      form.append("password", "secret");
      const response = await fetch(base + "/api/upload", { method: "POST", body: form });
      await response.arrayBuffer();
      return response.status;
    });
    await wait(30);

    assert.equal(await postLogin("10.0.0.1", authenticator), 429, "blocked login must not take a slot or queue place");
    assert.equal(await postLogin("10.0.0.2", "still-invalid"), 400, "malformed login must not take a slot or queue place");
    assert.deepEqual(await Promise.all(fillers), [200, 200]);
  }, {
    FUSE_TRUST_PROXY: "loopback",
    FUSE_ACCOUNT_LOGIN_MAX_ATTEMPTS: "1",
    FUSE_ACCOUNT_LOGIN_MAX_CONCURRENT: "1",
    FUSE_ACCOUNT_LOGIN_MAX_QUEUE: "1",
  });
});

test("successful share-password checks are rate limited", async () => {
  await withServer(async ({ base }) => {
    const form = new FormData();
    form.append("file", new Blob([Buffer.alloc(1000, 0x65)]), "limited.bin");
    form.append("password", "secret");
    const uploaded = await fetch(base + "/api/upload", { method: "POST", body: form });
    assert.equal(uploaded.status, 200);
    const fuse = await uploaded.json();

    const guess = async () => {
      const response = await fetch(base + "/api/fuse/" + fuse.id + "/download", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ password: "secret" }),
      });
      await response.arrayBuffer();
      return response.status;
    };

    // Two correct checks are allowed; the third is blocked even with the
    // right password.
    assert.equal(await guess(), 200);
    assert.equal(await guess(), 200);
    assert.equal(await guess(), 429);
  }, { FUSE_PASSWORD_CHECK_MAX_ATTEMPTS: "2", FUSE_PASSWORD_FUSE_MAX_ATTEMPTS: "0" });
});

test("a correct share password does not clear earlier wrong guesses", async () => {
  await withServer(async ({ base }) => {
    const form = new FormData();
    form.append("file", new Blob([Buffer.alloc(1000, 0x66)]), "kept.bin");
    form.append("password", "secret");
    const uploaded = await fetch(base + "/api/upload", { method: "POST", body: form });
    assert.equal(uploaded.status, 200);
    const fuse = await uploaded.json();

    const guess = async (password) => {
      const response = await fetch(base + "/api/fuse/" + fuse.id + "/download", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ password }),
      });
      await response.arrayBuffer();
      return response.status;
    };

    assert.equal(await guess("wrong"), 403);
    assert.equal(await guess("secret"), 200, "the correct password still works once");
    assert.equal(await guess("wrong"), 403);
    assert.equal(await guess("wrong"), 403);
    // The success cancelled only its own failure reservation; the earlier
    // wrong guess still counts, so this attempt is now blocked.
    assert.equal(await guess("wrong"), 429);
  }, {
    FUSE_PASSWORD_MAX_ATTEMPTS: "3",
    FUSE_PASSWORD_CHECK_MAX_ATTEMPTS: "10",
    FUSE_PASSWORD_FUSE_MAX_ATTEMPTS: "0",
  });
});

test("owner revoke stops an in-flight download stream", async () => {
  const FILE_SIZE = 8000000;
  await withServer(async ({ base, workDir }) => {
    const uploadsDir = path.join(workDir, "uploads");
    const storedFiles = () => fs.readdirSync(uploadsDir).filter((name) => !name.startsWith("."));
    const uploaded = await uploadFile(base, FILE_SIZE);
    assert.equal(uploaded.status, 200, JSON.stringify(uploaded.body));

    const response = await fetch(base + "/api/fuse/" + uploaded.body.id + "/download", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: "{}",
    });
    assert.equal(response.status, 200);
    const reader = response.body.getReader();
    const first = await reader.read();
    assert.ok(first.value && first.value.byteLength > 0, "the download must have started");

    const revoked = await fetch(base + "/api/fuse/" + uploaded.body.id + "/revoke", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ ownerToken: uploaded.body.ownerToken }),
    });
    assert.equal(revoked.status, 200);

    let received = first.value.byteLength;
    let stopped = false;
    for (let attempt = 0; attempt < 5000; attempt += 1) {
      try {
        const part = await reader.read();
        if (part.done) {
          stopped = true;
          break;
        }
        received += part.value.byteLength;
      } catch (_) {
        stopped = true;
        break;
      }
    }
    assert.ok(stopped, "revocation must end the active download");
    assert.ok(received < FILE_SIZE, "revocation must stop the remaining bytes, got " + received);

    let remaining = storedFiles();
    for (let attempt = 0; attempt < 40 && remaining.length; attempt += 1) {
      await wait(50);
      remaining = storedFiles();
    }
    assert.deepEqual(remaining, [], "the revoked ciphertext must be removed");
  }, { FUSE_MAX_FILE_SIZE: "10000000", FUSE_MAX_TOTAL_STORAGE_BYTES: "12000000" });
});

test("a download aborted during password checking reserves no slot and leaves no leak", async () => {
  await withServer(async ({ base, workDir }) => {
    const uploadsDir = path.join(workDir, "uploads");
    const storedFiles = () => fs.readdirSync(uploadsDir).filter((name) => !name.startsWith("."));
    const form = new FormData();
    form.append("file", new Blob([Buffer.alloc(1000, 0x67)]), "aborted.bin");
    form.append("password", "secret");
    const uploaded = await fetch(base + "/api/upload", { method: "POST", body: form });
    assert.equal(uploaded.status, 200);
    const fuse = await uploaded.json();

    const body = JSON.stringify({ password: "secret" });
    await new Promise((resolve) => {
      const request = http.request({
        hostname: new URL(base).hostname,
        port: Number(new URL(base).port),
        path: "/api/fuse/" + fuse.id + "/download",
        method: "POST",
        headers: { "Content-Type": "application/json", "Content-Length": Buffer.byteLength(body) },
      }, (response) => response.resume());
      request.on("error", function () {});
      request.end(body, () => {
        setTimeout(() => {
          request.destroy();
          resolve();
        }, 20);
      });
    });

    // Let the server finish the argon2 check that was already running.
    await wait(2000);

    const info = await fetch(base + "/api/fuse/" + fuse.id);
    assert.equal(info.status, 200, "the fuse must still be live");
    const details = await info.json();
    assert.equal(details.downloadCount, 0, "the aborted request must not consume a download slot");

    // A leaked in-flight entry would block cleanup and leave the file behind.
    const revoked = await fetch(base + "/api/fuse/" + fuse.id + "/revoke", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ ownerToken: fuse.ownerToken }),
    });
    assert.equal(revoked.status, 200);
    let remaining = storedFiles();
    for (let attempt = 0; attempt < 40 && remaining.length; attempt += 1) {
      await wait(50);
      remaining = storedFiles();
    }
    assert.deepEqual(remaining, [], "the aborted download must not block fuse cleanup");
  });
});

test("closing a download response destroys the read stream", async () => {
  const FILE_SIZE = 8000000;
  await withServer(async ({ base, workDir }) => {
    const uploadsDir = path.join(workDir, "uploads");
    const storedFiles = () => fs.readdirSync(uploadsDir).filter((name) => !name.startsWith("."));
    const uploaded = await uploadFile(base, FILE_SIZE);
    assert.equal(uploaded.status, 200, JSON.stringify(uploaded.body));

    const response = await fetch(base + "/api/fuse/" + uploaded.body.id + "/download", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: "{}",
    });
    assert.equal(response.status, 200);
    const reader = response.body.getReader();
    const first = await reader.read();
    assert.ok(first.value && first.value.byteLength > 0, "the download must have started");
    await reader.cancel();
    await wait(300);

    const revoked = await fetch(base + "/api/fuse/" + uploaded.body.id + "/revoke", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ ownerToken: uploaded.body.ownerToken }),
    });
    assert.equal(revoked.status, 200);
    let remaining = storedFiles();
    for (let attempt = 0; attempt < 40 && remaining.length; attempt += 1) {
      await wait(50);
      remaining = storedFiles();
    }
    assert.deepEqual(remaining, [], "the file must be removed after the aborted response closes");
  }, { FUSE_MAX_FILE_SIZE: "10000000", FUSE_MAX_TOTAL_STORAGE_BYTES: "12000000" });
});

test("a download slot requires proof of the link key", async () => {
  await withServer(async ({ base }) => {
    const plaintext = crypto.randomBytes(4096);
    const { envelope, blob } = await sealFile("ML-KEM-768", plaintext, 8192);
    const proof = await FuseCrypto.downloadProof(envelope.keyString);

    const invalid = await uploadRaw(base, blob, { downloadProof: "short" });
    assert.equal(invalid.status, 400, JSON.stringify(invalid.body));

    const uploaded = await uploadRaw(base, blob, { downloadProof: proof });
    assert.equal(uploaded.status, 200, JSON.stringify(uploaded.body));

    const requestDownload = (headers) => fetch(base + "/api/fuse/" + uploaded.body.id + "/download", {
      method: "POST",
      headers: Object.assign({ "Content-Type": "application/json" }, headers || {}),
      body: "{}",
    });

    const noProof = await requestDownload({});
    assert.equal(noProof.status, 403);
    await noProof.arrayBuffer();

    const wrongProof = await requestDownload({ "X-Fuse-Proof": await FuseCrypto.downloadProof(envelope.keyString + "-wrong") });
    assert.equal(wrongProof.status, 403);
    await wrongProof.arrayBuffer();

    const info = await fetch(base + "/api/fuse/" + uploaded.body.id).then((r) => r.json());
    assert.equal(info.downloadCount, 0, "a missing or wrong proof must not reserve a slot");

    const good = await requestDownload({ "X-Fuse-Proof": proof });
    assert.equal(good.status, 200);
    const stored = new Uint8Array(await good.arrayBuffer());
    const clear = await FuseCrypto.decryptBufferToBlob(stored, envelope.keyString);
    assert.deepEqual(Buffer.from(await clear.arrayBuffer()), plaintext);
  });
});

test("a header-only encrypted file is refused", async () => {
  const v2 = await FuseCrypto.createV2File(1024);
  await assert.rejects(() => FuseCrypto.decryptBufferToBlob(v2.header, v2.keyString), /no data record/i);
  await assert.rejects(
    () => FuseCrypto.decryptBufferToBlob(Buffer.concat([Buffer.from(v2.header), Buffer.alloc(10)]), v2.keyString),
    /no data record/i,
  );

  const v3 = await FuseCrypto.createV3File(1024, "ML-KEM-768");
  await assert.rejects(() => FuseCrypto.decryptBufferToBlob(v3.header, v3.keyString), /no data record/i);
});

test("the client keeps logout alive and sends the download proof", async () => {
  const accountJs = fs.readFileSync(path.join(ROOT, "public", "account.js"), "utf8");
  assert.match(accountJs, /keepalive:\s*true/);
  const appJs = fs.readFileSync(path.join(ROOT, "public", "app.js"), "utf8");
  assert.match(appJs, /FuseCrypto\.downloadProof/);
  assert.match(appJs, /X-Fuse-Proof/);

  const first = await FuseCrypto.downloadProof("v2.example-key");
  const second = await FuseCrypto.downloadProof("v2.another-key");
  assert.match(first, /^[A-Za-z0-9_-]{43}$/);
  assert.notEqual(first, second);
});
