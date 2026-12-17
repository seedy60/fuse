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

  function supports(kemName) {
    return Boolean(KEMS[kemName]);
  }

  function decapsulate(kemName, seed, ciphertext) {
    const kem = KEMS[kemName];
    if (!kem) throw new Error("Unsupported ML-KEM set: " + kemName + ".");
    if (!(seed instanceof Uint8Array) || seed.length !== 64) {
      throw dataError("The ML-KEM private key has the wrong size.");
    }
    const expectedLength = kem.lengths.cipherText;
    if (!(ciphertext instanceof Uint8Array) || ciphertext.length !== expectedLength) {
      throw dataError("The ML-KEM ciphertext has the wrong size.");
    }

    const keyPair = kem.keygen(seed);
    try {
      return kem.decapsulate(ciphertext, keyPair.secretKey);
    } finally {
      keyPair.secretKey.fill(0);
      keyPair.publicKey.fill(0);
    }
  }

  return {
    supports,
    decapsulate,
    seedFromPkcs8,
  };
});
