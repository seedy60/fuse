# Vendored ML-KEM library

`ml-kem.bundle.js` is a browser bundle of the ML-KEM code from:

- `@noble/post-quantum` 0.8.0 (MIT), from
  `https://registry.npmjs.org/@noble/post-quantum/-/post-quantum-0.8.0.tgz`
  (integrity `sha512-9ce7fJde2iItyW7zUS4GH3d3xhOshmLs9+a7Lv1nKyNELuLs0ylq9+wT6ASuERGjac0wH0MqaNlMcCAJRDYAtw==`)
- `@noble/hashes` 2.5.0 (MIT), from
  `https://registry.npmjs.org/@noble/hashes/-/hashes-2.5.0.tgz`
  (integrity `sha512-SJV8dKyHXdSX3YveupF9LGoP5fzCZVsB0uC9m30zc0b3/K6yElQq4VKAaCnw06yr2/sznoE7FrBBFRVtiUi7nA==`)

The bundle contains only `ml_kem768` and `ml_kem1024` from
`@noble/post-quantum/ml-kem.js`. It exposes them as `FuseNobleMLKEM` in the
browser and as the module exports in Node. It adds no hand-written cryptography.

## Rebuild

Use esbuild 0.28.2 in an empty folder with the two packages installed at those
exact versions:

```bash
mkdir build && cd build
npm init -y
npm install --no-save esbuild@0.28.2 @noble/post-quantum@0.8.0 @noble/hashes@2.5.0
printf 'export { ml_kem768, ml_kem1024 } from "@noble/post-quantum/ml-kem.js";\n' > entry.js
npx esbuild entry.js --bundle --format=iife --global-name=FuseNobleMLKEM \
  --legal-comments=inline \
  --banner:js="/*! @noble/post-quantum 0.8.0 and @noble/hashes 2.5.0 - MIT License. noble-post-quantum Copyright (c) 2024 Paul Miller (https://paulmillr.com). noble-hashes Copyright (c) 2022 Paul Miller (https://paulmillr.com). Licence texts: LICENSE-noble-post-quantum.txt and LICENSE-noble-hashes.txt in this folder. */" \
  --footer:js="if (typeof module === 'object' && module.exports) module.exports = FuseNobleMLKEM;" \
  --outfile=ml-kem.bundle.js
```

The result must have SHA-256
`450a41e3d2e5c4db5425b4fb81d944f19b9f127c04125db46c21979659f9073b`.
The licence files in this folder are exact copies from those packages.

`public/ml-kem.js` is the small adapter that Fuse uses.
