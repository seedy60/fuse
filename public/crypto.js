// Fuse client-side cryptography. The browser loads it as a plain script and
// gets window.FuseCrypto. Node requires it for the tests.
//
// The file is encrypted with AES-256-GCM, one record per chunk, so a big file
// never sits in memory as one buffer. Two formats exist.
//
// v3, used when the browser has ML-KEM: the AES key comes from an ML-KEM shared
// secret. The stored header carries the KEM ciphertext. The share link carries
// the KEM private key, so the server holds nothing it can use. A browser without
// WebCrypto ML-KEM decapsulates with the JavaScript fallback in ml-kem.js.
//
//   header: "FUSE"(4) | 3(1) | chunkSize u32(4) | noncePrefix(8) |
//           kemId(1) | ctLen u16(2) | kemCiphertext(1088 or 1568)
//   key:    HKDF-SHA-256(kem shared secret, salt = noncePrefix)
//
// v2, a random AES-256 key carried in the link, with no KEM.
//
//   header: "FUSE"(4) | 2(1) | chunkSize u32(4) | noncePrefix(8)
//
// Both formats use the same record layout:
//
//   per chunk i: ciphertext | tag(16)
//     IV  = noncePrefix(8) | uint32(i)
//     AAD = uint32(i) | final flag(1)
//
// The index and the final flag are authenticated, so a reordered, cut, or
// extended record fails its tag. The header feeds the key through noncePrefix
// and the KEM ciphertext, so a changed header gives a failed tag. v1 blobs
// (iv(12) | ciphertext | tag, no header) still decrypt, for old links.
(function (root, factory) {
  if (typeof module === "object" && module.exports) {
    module.exports = factory(require("crypto").webcrypto || globalThis.crypto, require("./ml-kem.js"));
  } else {
    root.FuseCrypto = factory(root.crypto, root.FuseMLKEM);
  }
})(typeof self !== "undefined" ? self : this, function (webcrypto, MLKEM) {
  "use strict";

  const subtle = webcrypto.subtle;

  const MAGIC = [0x46, 0x55, 0x53, 0x45]; // "FUSE"
  const VERSION = 2;
  const HEADER_SIZE = 17; // 4 magic + 1 version + 4 chunkSize + 8 noncePrefix
  const NONCE_PREFIX_BYTES = 8;
  const TAG_BYTES = 16;
  const DEFAULT_CHUNK_SIZE = 16 * 1024 * 1024; // 16 MiB plaintext per chunk
  const MIN_CHUNK_SIZE = 1024; // floor: a tiny chunk forces one AES-GCM call per record
  const VERSION_V3 = 3;
  const V3_HEADER_BASE = 20; // magic + version + chunkSize + noncePrefix + kemId + ctLen
  const KEM_ALGORITHMS = { 1: "ML-KEM-768", 2: "ML-KEM-1024" };
  const KEM_IDS = { "ML-KEM-768": 1, "ML-KEM-1024": 2 };
  const KEM_LABELS = { 1: "768", 2: "1024" };
  const KEM_ID_BY_LABEL = { "768": 1, "1024": 2 };
  const KEM_CT_BYTES = { 1: 1088, 2: 1568 };

  // --- base64url (used only for the small raw key) ---

  function bufferToBase64Url(buffer) {
    const bytes = new Uint8Array(buffer);
    let binary = "";
    for (let i = 0; i < bytes.length; i++) binary += String.fromCharCode(bytes[i]);
    return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  }

  function base64UrlToBuffer(base64Url) {
    const base64 = base64Url.replace(/-/g, "+").replace(/_/g, "/");
    const padded = base64 + "=".repeat((4 - (base64.length % 4)) % 4);
    const binary = atob(padded);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
    return bytes.buffer;
  }

  // --- keys ---

  function generateKey() {
    return subtle.generateKey({ name: "AES-GCM", length: 256 }, true, ["encrypt", "decrypt"]);
  }

  async function exportKey(key) {
    return bufferToBase64Url(await subtle.exportKey("raw", key));
  }

  function importKey(base64Url) {
    return subtle.importKey("raw", base64UrlToBuffer(base64Url), { name: "AES-GCM" }, false, ["decrypt"]);
  }

  function randomNoncePrefix() {
    const prefix = new Uint8Array(NONCE_PREFIX_BYTES);
    webcrypto.getRandomValues(prefix);
    return prefix;
  }

  // --- v2 framing ---

  function uint32be(n) {
    const out = new Uint8Array(4);
    new DataView(out.buffer).setUint32(0, n >>> 0, false);
    return out;
  }

  function buildHeader(chunkSize, noncePrefix) {
    const header = new Uint8Array(HEADER_SIZE);
    header.set(MAGIC, 0);
    header[4] = VERSION;
    header.set(uint32be(chunkSize), 5);
    header.set(noncePrefix, 9);
    return header;
  }

  function isV2(bytes) {
    return bytes.length >= 5 &&
      bytes[0] === MAGIC[0] && bytes[1] === MAGIC[1] &&
      bytes[2] === MAGIC[2] && bytes[3] === MAGIC[3] &&
      bytes[4] === VERSION;
  }

  // The sender controls the chunk size in the header. A huge value makes the
  // streaming download buffer the whole file before the first decrypt, and a
  // tiny value forces one AES-GCM call per record, so both are refused.
  function checkChunkSize(chunkSize) {
    if (chunkSize < MIN_CHUNK_SIZE || chunkSize > DEFAULT_CHUNK_SIZE) {
      throw new Error("This file header has an invalid chunk size.");
    }
    return chunkSize;
  }

  function parseHeader(bytes) {
    if (!bytes || bytes.length < 5) return null;
    const isFuse = bytes[0] === MAGIC[0] && bytes[1] === MAGIC[1] &&
      bytes[2] === MAGIC[2] && bytes[3] === MAGIC[3];
    if (!isFuse) return null;
    const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    if (bytes[4] === VERSION && bytes.length >= HEADER_SIZE) {
      return {
        version: VERSION,
        chunkSize: checkChunkSize(view.getUint32(5, false)),
        noncePrefix: bytes.slice(9, 17),
        headerSize: HEADER_SIZE,
      };
    }
    if (bytes[4] === VERSION_V3 && bytes.length >= V3_HEADER_BASE) {
      const kemId = bytes[17];
      const ciphertextBytes = KEM_CT_BYTES[kemId];
      if (!ciphertextBytes) return null;
      if (view.getUint16(18, false) !== ciphertextBytes) return null;
      if (bytes.length < V3_HEADER_BASE + ciphertextBytes) return null;
      return {
        version: VERSION_V3,
        kemId,
        chunkSize: checkChunkSize(view.getUint32(5, false)),
        noncePrefix: bytes.slice(9, 17),
        headerSize: V3_HEADER_BASE + ciphertextBytes,
        kemCiphertext: bytes.slice(V3_HEADER_BASE, V3_HEADER_BASE + ciphertextBytes),
      };
    }
    return null;
  }

  function chunkIv(noncePrefix, index) {
    const iv = new Uint8Array(12);
    iv.set(noncePrefix, 0);
    iv.set(uint32be(index), NONCE_PREFIX_BYTES);
    return iv;
  }

  function chunkAad(index, isFinal) {
    const aad = new Uint8Array(5);
    aad.set(uint32be(index), 0);
    aad[4] = isFinal ? 1 : 0;
    return aad;
  }

  // --- v3: ML-KEM key encapsulation ---

  function uint16be(n) {
    const out = new Uint8Array(2);
    new DataView(out.buffer).setUint16(0, n >>> 0, false);
    return out;
  }

  // A v3 link is "v3.768.<pkcs8 base64url>" or "v3.1024.<pkcs8 base64url>".
  // A v2 link is the raw AES key in base64url. parseKeyString tells them apart.
  function parseKeyString(keyString) {
    if (typeof keyString !== "string") return null;
    const match = /^v3\.(768|1024)\.([A-Za-z0-9_-]+)$/.exec(keyString);
    if (!match) return null;
    return { version: VERSION_V3, kemId: KEM_ID_BY_LABEL[match[1]], privateKey: match[2] };
  }

  function isV3(bytes) {
    return bytes.length >= 5 &&
      bytes[0] === MAGIC[0] && bytes[1] === MAGIC[1] &&
      bytes[2] === MAGIC[2] && bytes[3] === MAGIC[3] &&
      bytes[4] === VERSION_V3;
  }

  function buildV3Header(chunkSize, noncePrefix, kemId, kemCiphertext) {
    const ciphertextBytes = KEM_CT_BYTES[kemId];
    if (!ciphertextBytes || !kemCiphertext || kemCiphertext.length !== ciphertextBytes) {
      throw new Error("The ML-KEM key material has the wrong size.");
    }
    const header = new Uint8Array(V3_HEADER_BASE + ciphertextBytes);
    header.set(MAGIC, 0);
    header[4] = VERSION_V3;
    header.set(uint32be(chunkSize), 5);
    header.set(noncePrefix, 9);
    header[17] = kemId;
    header.set(uint16be(ciphertextBytes), 18);
    header.set(kemCiphertext, V3_HEADER_BASE);
    return header;
  }

  async function deriveDemKey(sharedSecret, noncePrefix) {
    const base = await subtle.importKey("raw", sharedSecret, "HKDF", false, ["deriveBits"]);
    const bits = await subtle.deriveBits(
      { name: "HKDF", hash: "SHA-256", salt: noncePrefix, info: new TextEncoder().encode("fuse-v3-dem") },
      base,
      256,
    );
    return subtle.importKey("raw", bits, { name: "AES-GCM" }, false, ["encrypt", "decrypt"]);
  }

  // Asks the browser for one key pair and one encapsulation. The result is
  // cached, so a page that uploads many files probes the browser once.
  const kemProbes = new Map();
  function probeNativeKem(kemName) {
    if (!KEM_IDS[kemName]) return Promise.resolve(false);
    if (!kemProbes.has(kemName)) {
      kemProbes.set(kemName, (async function () {
        try {
          const pair = await subtle.generateKey({ name: kemName }, true, ["encapsulateBits", "decapsulateBits"]);
          const sealed = await subtle.encapsulateBits({ name: kemName }, pair.publicKey);
          return new Uint8Array(sealed.sharedKey).length === 32;
        } catch (_) {
          return false;
        }
      })());
    }
    return kemProbes.get(kemName);
  }

  // True when WebCrypto has ML-KEM, or when the vendored JavaScript fallback is
  // loaded. Both paths make v3 files; without either the browser falls back to v2.
  async function supportsKem(kemName) {
    if (!KEM_IDS[kemName]) return false;
    if (await probeNativeKem(kemName)) return true;
    return Boolean(MLKEM && MLKEM.supports(kemName));
  }

  // Makes the key pair, seals a fresh AES key to it, and keeps the private key
  // in the link. The server stores the header and the ciphertext, nothing else.
  async function createV3File(chunkSize, kemName) {
    const kemId = KEM_IDS[kemName];
    if (!kemId) throw new Error("This browser cannot use " + kemName + ".");
    const noncePrefix = randomNoncePrefix();
    let kemCiphertext;
    let key;
    let privateKey;
    if (await probeNativeKem(kemName)) {
      const pair = await subtle.generateKey({ name: kemName }, true, ["encapsulateBits", "decapsulateBits"]);
      const sealed = await subtle.encapsulateBits({ name: kemName }, pair.publicKey);
      kemCiphertext = new Uint8Array(sealed.ciphertext);
      key = await deriveDemKey(new Uint8Array(sealed.sharedKey), noncePrefix);
      privateKey = await subtle.exportKey("pkcs8", pair.privateKey);
    } else if (MLKEM && MLKEM.supports(kemName)) {
      // No WebCrypto ML-KEM in this browser: make the key pair and encapsulate
      // in JavaScript, with the same v3 header and link key format.
      const seed = new Uint8Array(64);
      webcrypto.getRandomValues(seed);
      let sealed = null;
      try {
        sealed = MLKEM.encapsulate(kemName, seed);
        kemCiphertext = sealed.ciphertext;
        key = await deriveDemKey(sealed.sharedSecret, noncePrefix);
        privateKey = sealed.pkcs8;
      } finally {
        if (sealed) sealed.sharedSecret.fill(0);
        seed.fill(0);
      }
    } else {
      throw new Error("This browser cannot use " + kemName + ".");
    }
    const keyString = "v3." + KEM_LABELS[kemId] + "." + bufferToBase64Url(privateKey);
    return {
      kind: "v3",
      key,
      keyString,
      noncePrefix,
      chunkSize,
      header: buildV3Header(chunkSize, noncePrefix, kemId, kemCiphertext),
    };
  }

  async function createV2File(chunkSize) {
    const key = await generateKey();
    const keyString = await exportKey(key);
    const noncePrefix = randomNoncePrefix();
    return {
      kind: "v2",
      key,
      keyString,
      noncePrefix,
      chunkSize,
      header: buildHeader(chunkSize, noncePrefix),
    };
  }

  // v3 when the browser supports the configured KEM, v2 otherwise. With
  // requireKem, a browser without the KEM gets an error instead of v2.
  async function createFileEnvelope(chunkSize, kemName, requireKem) {
    if (await supportsKem(kemName)) return createV3File(chunkSize, kemName);
    if (requireKem) {
      throw new Error("This browser cannot use " + kemName + ", and this server requires ML-KEM.");
    }
    return createV2File(chunkSize);
  }

  // Rebuilds the AES key from the header and the link. The KEM ciphertext is
  // part of the input, so a swapped file or a swapped link fails here or at the
  // first tag check.
  async function keyForHeader(header, keyString) {
    const parsed = parseKeyString(keyString || "");
    if (!parsed) {
      throw new Error("This link has no ML-KEM key. Ask the sender for the full link.");
    }
    if (parsed.kemId !== header.kemId) {
      throw new Error("The link key does not match this file.");
    }
    const kemName = KEM_ALGORITHMS[header.kemId];
    let shared;
    if (await supportsKem(kemName)) {
      const privateKey = await subtle.importKey(
        "pkcs8",
        base64UrlToBuffer(parsed.privateKey),
        { name: kemName },
        false,
        ["decapsulateBits"],
      );
      shared = new Uint8Array(await subtle.decapsulateBits({ name: kemName }, privateKey, header.kemCiphertext));
    } else if (MLKEM && MLKEM.supports(kemName)) {
      // No WebCrypto ML-KEM in this browser: decapsulate in JavaScript.
      const seed = MLKEM.seedFromPkcs8(base64UrlToBuffer(parsed.privateKey));
      shared = MLKEM.decapsulate(kemName, seed, header.kemCiphertext);
    } else {
      const err = new Error("This browser cannot open " + kemName + " links.");
      err.name = "KemUnsupportedError";
      throw err;
    }
    return deriveDemKey(shared, header.noncePrefix);
  }

  // True when the browser can open a v3 link for this KEM set: either WebCrypto
  // has ML-KEM, or the JavaScript fallback is loaded.
  async function supportsKemDownload(kemName) {
    if (!KEM_IDS[kemName]) return false;
    if (MLKEM && MLKEM.supports(kemName)) return true;
    return probeNativeKem(kemName);
  }

  async function importRawLinkKey(keyString) {
    if (parseKeyString(keyString)) {
      throw new Error("The link key is for a newer file format than this file.");
    }
    return importKey(keyString);
  }

  // Returns a Uint8Array record (ciphertext then tag).
  async function encryptChunk(key, noncePrefix, index, isFinal, plaintext) {
    const result = await subtle.encrypt(
      { name: "AES-GCM", iv: chunkIv(noncePrefix, index), additionalData: chunkAad(index, isFinal), tagLength: 128 },
      key,
      plaintext,
    );
    return new Uint8Array(result);
  }

  // Returns a Uint8Array of plaintext, or throws if authentication fails.
  async function decryptChunk(key, noncePrefix, index, isFinal, record) {
    const result = await subtle.decrypt(
      { name: "AES-GCM", iv: chunkIv(noncePrefix, index), additionalData: chunkAad(index, isFinal), tagLength: 128 },
      key,
      record,
    );
    return new Uint8Array(result);
  }

  // Legacy v1: iv(12), ciphertext, tag, and no AAD. For links made before v2.
  async function decryptLegacyBlob(combinedBuffer, key) {
    const combined = new Uint8Array(combinedBuffer);
    const iv = combined.slice(0, 12);
    const ciphertext = combined.slice(12);
    const result = await subtle.decrypt({ name: "AES-GCM", iv }, key, ciphertext);
    return new Uint8Array(result);
  }

  // --- Streaming decryption (download side) ---

  // Pulls exactly n bytes off the front of a queue of Uint8Arrays, copying only
  // those n bytes (never the whole pending buffer), so framing a multi-GB stream
  // stays linear rather than quadratic. Caller guarantees n <= bytes queued.
  function pullBytes(queue, n) {
    const out = new Uint8Array(n);
    let offset = 0;
    while (offset < n) {
      const first = queue[0];
      const need = n - offset;
      if (first.length <= need) {
        out.set(first, offset);
        offset += first.length;
        queue.shift();
      } else {
        out.set(first.subarray(0, need), offset);
        queue[0] = first.subarray(need);
        offset += need;
      }
    }
    return out;
  }

  function peekBytes(queue, n) {
    let available = 0;
    for (let i = 0; i < queue.length; i += 1) available += queue[i].length;
    const want = Math.min(n, available);
    const out = new Uint8Array(want);
    let offset = 0;
    for (let i = 0; i < queue.length && offset < want; i += 1) {
      const take = Math.min(queue[i].length, want - offset);
      out.set(queue[i].subarray(0, take), offset);
      offset += take;
    }
    return out;
  }

  async function decryptWhole(bytes, header, key) {
    if (bytes.length - header.headerSize < TAG_BYTES) {
      const err = new Error("Encrypted file has no data record.");
      err.name = "DataError";
      throw err;
    }
    const recordSize = header.chunkSize + TAG_BYTES;
    const parts = [];
    let offset = header.headerSize;
    let index = 0;
    while (offset < bytes.length) {
      const len = Math.min(recordSize, bytes.length - offset);
      const isFinal = offset + len >= bytes.length;
      parts.push(await decryptChunk(key, header.noncePrefix, index, isFinal, bytes.slice(offset, offset + len)));
      offset += len;
      index += 1;
    }
    return new Blob(parts);
  }

  // Decrypts a blob that is already in memory. Used by the no-stream fallback and
  // for legacy v1, which has to be read whole.
  async function decryptBufferToBlob(bytesLike, keyString) {
    const bytes = bytesLike instanceof Uint8Array ? bytesLike : new Uint8Array(bytesLike);
    const header = parseHeader(bytes);
    if (header) {
      const key = header.version === VERSION_V3 ? await keyForHeader(header, keyString) : await importRawLinkKey(keyString);
      return decryptWhole(bytes, header, key);
    }
    return new Blob([await decryptLegacyBlob(bytes, await importRawLinkKey(keyString))]);
  }

  // Streams an encrypted response body and decrypts it chunk by chunk, calling
  // onChunk(plaintext) for each one. onChunk may be async, so the caller can write
  // straight to disk or collect the parts. The record still in the queue at the
  // end of the stream is the final one, which handles files that are an exact
  // multiple of the record size. onProgress(received, total) reports the encrypted
  // bytes so far. Handles v3, v2 and legacy v1.
  async function decryptStream(stream, keyString, onProgress, total, onChunk) {
    const reader = stream.getReader();
    const queue = [];
    let queuedLen = 0;
    let received = 0;
    total = total || 0;

    async function readMore() {
      const next = await reader.read();
      if (next.done) return false;
      const bytes = next.value instanceof Uint8Array ? next.value : new Uint8Array(next.value);
      queue.push(bytes);
      queuedLen += bytes.length;
      received += bytes.length;
      if (onProgress) onProgress(received, total);
      return true;
    }

    // The header size depends on the version, so read the version byte first,
    // then enough bytes for that version's header.
    async function readHeader() {
      while (queuedLen < 5) {
        if (!(await readMore())) return null;
      }
      const first = peekBytes(queue, 5);
      const isFuse = first[0] === MAGIC[0] && first[1] === MAGIC[1] &&
        first[2] === MAGIC[2] && first[3] === MAGIC[3];
      if (!isFuse) return null;
      let need = first[4] === VERSION ? HEADER_SIZE : 0;
      if (first[4] === VERSION_V3) {
        while (queuedLen < V3_HEADER_BASE) {
          if (!(await readMore())) return null;
        }
        const base = peekBytes(queue, V3_HEADER_BASE);
        const ciphertextBytes = KEM_CT_BYTES[base[17]];
        if (!ciphertextBytes) return null;
        need = V3_HEADER_BASE + ciphertextBytes;
      }
      if (!need) return null;
      while (queuedLen < need) {
        if (!(await readMore())) break;
      }
      return parseHeader(peekBytes(queue, need));
    }

    const header = await readHeader();

    if (!header) {
      while (await readMore()) { /* drain legacy body */ }
      const legacyKey = await importRawLinkKey(keyString);
      await onChunk(await decryptLegacyBlob(pullBytes(queue, queuedLen), legacyKey));
      return;
    }

    pullBytes(queue, header.headerSize);
    queuedLen -= header.headerSize;
    const key = header.version === VERSION_V3 ? await keyForHeader(header, keyString) : await importRawLinkKey(keyString);
    const recordSize = header.chunkSize + TAG_BYTES;
    let index = 0;

    // While strictly more than one record is buffered, the leading record is
    // certainly not the last, so decrypt it as non-final.
    async function drainNonFinal() {
      while (queuedLen > recordSize) {
        await onChunk(await decryptChunk(key, header.noncePrefix, index, false, pullBytes(queue, recordSize)));
        queuedLen -= recordSize;
        index += 1;
      }
    }

    await drainNonFinal();
    while (await readMore()) {
      await drainNonFinal();
    }
    await onChunk(await decryptChunk(key, header.noncePrefix, index, true, pullBytes(queue, queuedLen)));
  }

  async function decryptStreamToBlob(stream, keyString, onProgress, total) {
    const parts = [];
    await decryptStream(stream, keyString, onProgress, total, function (chunk) { parts.push(chunk); });
    return new Blob(parts);
  }

  // --- Accounts: key derivation and vault ---

  const PBKDF2_ITERATIONS = 600000;
  const ACCOUNT_NUMBER_DIGITS = 20;
  const textEncoder = new TextEncoder();
  const textDecoder = new TextDecoder();

  // Client-side account number, made in the browser so the server never sees it.
  // Rejection sampling keeps the digit distribution even.
  function generateAccountNumber(digits) {
    const want = digits || ACCOUNT_NUMBER_DIGITS;
    let number = "";
    while (number.length < want) {
      const bytes = new Uint8Array(want);
      webcrypto.getRandomValues(bytes);
      for (let i = 0; i < bytes.length && number.length < want; i += 1) {
        if (bytes[i] < 250) number += String(bytes[i] % 10);
      }
    }
    return number;
  }

  function importVaultKey(base64Url) {
    return subtle.importKey("raw", base64UrlToBuffer(base64Url), { name: "AES-GCM" }, true, ["encrypt", "decrypt"]);
  }

  // Proof that the caller has the link key, without sending the key. The server
  // stores only an HMAC of this value and checks it before reserving a download.
  async function downloadProof(keyString) {
    const digest = await subtle.digest("SHA-256", textEncoder.encode("fuse-download-key-v1:" + keyString));
    return bufferToBase64Url(digest);
  }

  // From the account number, derive (entirely in the browser) the login
  // authenticator sent to the server and the vault key that never leaves it.
  // PBKDF2 slows any offline attack on a captured authenticator; HKDF with
  // distinct info strings keeps the two outputs cryptographically independent.
  async function deriveAccountKeys(accountNumber) {
    const salt = new Uint8Array(await subtle.digest("SHA-256", textEncoder.encode("fuse-account-kdf-v1:" + accountNumber)));
    const pbkdf2Key = await subtle.importKey("raw", textEncoder.encode(accountNumber), "PBKDF2", false, ["deriveBits"]);
    const masterBits = await subtle.deriveBits({ name: "PBKDF2", salt, iterations: PBKDF2_ITERATIONS, hash: "SHA-256" }, pbkdf2Key, 256);
    const master = await subtle.importKey("raw", masterBits, "HKDF", false, ["deriveBits"]);

    const emptySalt = new Uint8Array(0);
    const authBits = await subtle.deriveBits({ name: "HKDF", hash: "SHA-256", salt: emptySalt, info: textEncoder.encode("fuse-account-auth-v1") }, master, 256);
    const vaultBits = await subtle.deriveBits({ name: "HKDF", hash: "SHA-256", salt: emptySalt, info: textEncoder.encode("fuse-account-vault-v1") }, master, 256);

    const vaultKeyB64 = bufferToBase64Url(vaultBits);
    return { authenticator: bufferToBase64Url(authBits), vaultKey: await importVaultKey(vaultKeyB64), vaultKeyB64 };
  }

  // Seals a fuse's secrets (key, owner token, name, url) under the vault key with
  // AES-GCM and a per-entry IV. Returns base64url(iv, ct, tag).
  async function encryptVaultEntry(vaultKey, plaintextString) {
    const iv = new Uint8Array(12);
    webcrypto.getRandomValues(iv);
    const ct = await subtle.encrypt({ name: "AES-GCM", iv }, vaultKey, textEncoder.encode(plaintextString));
    const out = new Uint8Array(iv.length + ct.byteLength);
    out.set(iv, 0);
    out.set(new Uint8Array(ct), iv.length);
    return bufferToBase64Url(out);
  }

  async function decryptVaultEntry(vaultKey, base64Url) {
    const bytes = new Uint8Array(base64UrlToBuffer(base64Url));
    const pt = await subtle.decrypt({ name: "AES-GCM", iv: bytes.slice(0, 12) }, vaultKey, bytes.slice(12));
    return textDecoder.decode(pt);
  }

  return {
    MAGIC, VERSION, HEADER_SIZE, NONCE_PREFIX_BYTES, TAG_BYTES, DEFAULT_CHUNK_SIZE,
    VERSION_V3, V3_HEADER_BASE, KEM_ALGORITHMS, KEM_IDS, KEM_CT_BYTES,
    bufferToBase64Url, base64UrlToBuffer,
    generateKey, exportKey, importKey, randomNoncePrefix,
    uint32be, uint16be, buildHeader, isV2, isV3, buildV3Header, parseHeader, chunkIv, chunkAad,
    parseKeyString, supportsKem, supportsKemDownload, createV3File, createV2File, createFileEnvelope, deriveDemKey,
    encryptChunk, decryptChunk, decryptLegacyBlob,
    decryptBufferToBlob, decryptStream, decryptStreamToBlob,
    downloadProof,
    generateAccountNumber, deriveAccountKeys, importVaultKey,
    encryptVaultEntry, decryptVaultEntry,
  };
});
