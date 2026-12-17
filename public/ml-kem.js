// ML-KEM decapsulation adapter for Fuse. The ML-KEM arithmetic is the vendored
// @noble/post-quantum library in public/vendor/noble/ml-kem.bundle.js (MIT).
// This file only validates input, reads the seed from the PKCS#8 link key, and
// expands that seed to the secret key the library expects.
//
// Browser: load vendor/noble/ml-kem.bundle.js first; it defines FuseNobleMLKEM.
// Node: the tests require this file directly.
(function (root, factory) {
  if (typeof module === "object" && module.exports) {
    module.exports = factory(require("./vendor/noble/ml-kem.bundle.js"));
  } else {
    root.FuseMLKEM = factory(root.FuseNobleMLKEM);
  }
})(typeof self !== "undefined" ? self : this, function (Noble) {
  "use strict";

  const KEMS = Noble ? {
    "ML-KEM-768": Noble.ml_kem768,
    "ML-KEM-1024": Noble.ml_kem1024,
  } : {};

  function dataError(message) {
    const err = new Error(message);
    err.name = "DataError";
    return err;
  }

  // WebCrypto exports an ML-KEM private key as PKCS#8 with the 64-byte seed at
  // the end. A bare 64-byte seed is also accepted.
  function seedFromPkcs8(bytesLike) {
    const bytes = bytesLike instanceof Uint8Array ? bytesLike : new Uint8Array(bytesLike);
    if (bytes.length === 64) return bytes.slice();
    if (bytes.length < 64) throw dataError("The ML-KEM private key has the wrong size.");
    return bytes.slice(bytes.length - 64);
  }

  // WebCrypto PKCS#8 prefixes for ML-KEM private keys. The 64-byte seed is at
  // the end of the key, so a key made here imports in a browser with WebCrypto
  // ML-KEM and also works with seedFromPkcs8 below.
  const PKCS8_PREFIXES = {
    "ML-KEM-768": new Uint8Array([0x30, 0x54, 0x02, 0x01, 0x00, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x04, 0x02, 0x04, 0x42, 0x80, 0x40]),
    "ML-KEM-1024": new Uint8Array([0x30, 0x54, 0x02, 0x01, 0x00, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x04, 0x03, 0x04, 0x42, 0x80, 0x40]),
  };

  function supports(kemName) {
    return Boolean(KEMS[kemName]);
  }

  function checkSeed(seed) {
    if (!(seed instanceof Uint8Array) || seed.length !== 64) {
      throw dataError("The ML-KEM private key has the wrong size.");
    }
  }

  function pkcs8FromSeed(kemName, seed) {
    const prefix = PKCS8_PREFIXES[kemName];
    if (!prefix) throw new Error("Unsupported ML-KEM set: " + kemName + ".");
    checkSeed(seed);
    const out = new Uint8Array(prefix.length + 64);
    out.set(prefix, 0);
    out.set(seed, prefix.length);
    return out;
  }

  // Makes a key pair from the seed and seals a fresh shared secret to its
  // public key. Used for uploads when the browser has no WebCrypto ML-KEM.
  // The input seed and the original shared secret are cleared on every path.
  function encapsulate(kemName, seed) {
    const kem = KEMS[kemName];
    if (!kem) throw new Error("Unsupported ML-KEM set: " + kemName + ".");
    checkSeed(seed);
    let keyPair = null;
    let sealed = null;
    try {
      keyPair = kem.keygen(seed);
      sealed = kem.encapsulate(keyPair.publicKey);
      const ciphertext = new Uint8Array(sealed.cipherText);
      if (ciphertext.length !== kem.lengths.cipherText) {
        throw dataError("The ML-KEM ciphertext has the wrong size.");
      }
      if (!(sealed.sharedSecret instanceof Uint8Array) || sealed.sharedSecret.length !== 32) {
        throw dataError("The ML-KEM shared secret has the wrong size.");
      }
      return {
        ciphertext,
        sharedSecret: sealed.sharedSecret.slice(),
        pkcs8: pkcs8FromSeed(kemName, seed),
      };
    } finally {
      seed.fill(0);
      if (sealed && sealed.sharedSecret instanceof Uint8Array) sealed.sharedSecret.fill(0);
      if (keyPair) {
        keyPair.secretKey.fill(0);
        keyPair.publicKey.fill(0);
      }
    }
  }

  // Rebuilds the key pair from the seed and decapsulates the ciphertext.
  // The input seed is cleared on every path after the size checks.
  function decapsulate(kemName, seed, ciphertext) {
    const kem = KEMS[kemName];
    if (!kem) throw new Error("Unsupported ML-KEM set: " + kemName + ".");
    checkSeed(seed);
    let keyPair = null;
    try {
      const expectedLength = kem.lengths.cipherText;
      if (!(ciphertext instanceof Uint8Array) || ciphertext.length !== expectedLength) {
        throw dataError("The ML-KEM ciphertext has the wrong size.");
      }
      keyPair = kem.keygen(seed);
      return kem.decapsulate(ciphertext, keyPair.secretKey);
    } finally {
      seed.fill(0);
      if (keyPair) {
        keyPair.secretKey.fill(0);
        keyPair.publicKey.fill(0);
      }
    }
  }

  return {
    supports,
    encapsulate,
    decapsulate,
    seedFromPkcs8,
    pkcs8FromSeed,
  };
});
