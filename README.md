# Fuse

File transfer with security and encryption.

## Introduction

Fuse is a Node.js web service for sending files privately.

Your browser encrypts a file before it leaves your computer. The server stores encrypted bytes and nothing else. The key that opens the file sits in the link fragment, the part after the `#`, which browsers never send to a server. Anyone with the full link can open the file, so send the link and any code or password over a different path.

You can set files to expire, limit the number of downloads, and add a password. Accounts are optional and need no email address or personal details.

## Encryption

Files are encrypted with AES-256-GCM and uploaded in chunks, so a large file never sits in memory as one buffer. Each chunk is sealed on its own with its position and a final chunk marker authenticated. A reordered, cut, or extended file fails to decrypt.

On browsers that have ML-KEM in WebCrypto, which is Chrome 156 and later and Edge 155 and later, Fuse seals the AES key with ML-KEM before upload. The KEM ciphertext goes into the encrypted header and the KEM private key goes into the link. The server stores both and can use neither, so it still cannot read a file.

Set `FUSE_KEM` to `ml-kem-1024` for the NIST category 5 parameter set. The default is `ml-kem-768`.

Firefox 157 and WebKit 27.2 do not have ML-KEM in WebCrypto at the time of writing. They still make post-quantum files: the page makes the key pair and encapsulates in JavaScript with the vendored `@noble/post-quantum` library, through the adapter in `public/ml-kem.js`. The post-quantum key format is the same, so links open in every browser.

Only a browser with neither WebCrypto ML-KEM nor the vendored fallback uses AES-256-GCM alone. The upload form says so before the upload starts, and the share screen repeats it.

Set `FUSE_KEM_REQUIRED=true` to refuse uploads without ML-KEM instead. The form shows why it blocked the upload, with a link to the browser list above, and the upload never starts. The server also checks the public header of every upload and rejects any file that is not a post-quantum file with the configured ML-KEM set. That check only reads format fields, not a key or file contents, so the server stays zero-knowledge. A browser with a changed script cannot bypass it.

Downloads read the format from the file itself, so links made prior to the use of ML-KEM, links made without ML-KEM, and links made with either parameter set all keep working. A browser without WebCrypto ML-KEM can open a post-quantum link too: the download page decapsulates the key with the vendored `@noble/post-quantum` library in `public/vendor/noble/`, through the adapter in `public/ml-kem.js`.

The decryption key never crosses the network in a way that the server can read, and the server never has a copy of it. During upload the browser also sends a one-way proof derived from the link key. The server stores only an HMAC of it and requires the proof before it reserves a download slot, so a fuse ID alone cannot use up the download limit.

## Features

### Share links

- Expiry after a number of days, or on a specific date.
- An optional maximum download count.
- An optional password, hashed on the server with Argon2id.
- A one-time owner revoke token that blows the fuse at once.
- Automatic removal of expired and fully downloaded fuses.

### Accounts

- Accounts need no email, username, or other identifying information.
- The account number is generated in your browser and is the only credential. It is shown once and never sent to the server. The browser derives a separate login authenticator from it and sends only that.
- The dashboard lists the fuses you made and can blow any of them.
- While you are logged in, each new fuse's key and owner token are sealed in a vault under a key derived from your account number. The server stores only ciphertext, so it cannot rebuild your links.
- "Remember me" keeps you signed in on this device for a set number of days. Logging out or deleting the account clears it.
- Deleting an account blows and removes all of its fuses and wipes the account.

There is no password reset, because there is no password and no personal detail to check. If you lose the account number, you lose the dashboard. Your existing share links and revoke tokens keep working.

### Deployment

- All runtime settings come from environment variables.
- Optional HTTPS with your own certificate.
- Can be mounted under a sub-path and run behind a reverse proxy.

## Installation

### Node.js

Install Node.js 24 LTS or later. The download page at nodejs.org has installers for Windows, macOS and Linux. Distribution repositories on Linux usually have an older release, so use NodeSource or nvm if you want the current LTS:

```bash
curl -fsSL https://deb.nodesource.com/setup_24.x | sudo -E bash -
sudo apt install -y nodejs
```

On Windows, `winget install --id OpenJS.NodeJS.LTS -e` installs the current LTS.

Check the install with:

```bash
node -v
```

### From source

1. Clone the repository and move into the folder.

```bash
git clone https://github.com/seedy60/fuse.git
cd fuse
```

2. Install the dependencies.

```bash
npm install
```

3. Copy the example environment file.

```bash
cp .env.example .env
```

On Windows PowerShell, use `Copy-Item .env.example .env`.

4. Put a random value in `FUSE_TOKEN_PEPPER` and `FUSE_ACCOUNT_PEPPER`. Each one can be made with:

```bash
node -e "console.log(require('crypto').randomBytes(32).toString('hex'))"
```

Fuse refuses to start while either value is empty or still the placeholder. `FUSE_ALLOW_INSECURE_DEFAULTS=true` skips that check, and is for local development only.

5. Start the server.

```bash
npm start
```

6. Open `http://localhost:3000` in a browser, unless you changed `FUSE_PORT`.

## Configuration

All settings are read from `.env`.

| Variable | Default | Description |
| --- | --- | --- |
| `FUSE_PORT` | `3000` | Port for the Node.js server |
| `FUSE_INSTANCE_NAME` | `Fuse` | Name shown in the header, page titles and footer |
| `FUSE_KEM` | `ml-kem-768` | ML-KEM set for new uploads: `ml-kem-768` or `ml-kem-1024`. Browsers without WebCrypto ML-KEM use the JavaScript fallback |
| `FUSE_KEM_REQUIRED` | `false` | `true` requires post-quantum ML-KEM uploads. The page blocks browsers without ML-KEM, and the server checks the upload header and rejects pre-quantum files |
| `FUSE_MAX_FILE_SIZE` | `524288000` | Largest upload in bytes (500 MB). Uploads stream in chunks, so they scale to this limit |
| `FUSE_BASE_URL` | `http://localhost:3000` | Base URL used in share links |
| `FUSE_BASE_PATH` | empty | Serve Fuse under a sub-path, for example `/fuse`. Empty serves at the domain root. Include the sub-path in `FUSE_BASE_URL` too |
| `FUSE_SSL_CERT` | empty | Path to a TLS certificate to enable HTTPS |
| `FUSE_SSL_KEY` | empty | Path to the TLS private key |
| `FUSE_HSTS` | on when a TLS certificate and key are set | Send `Strict-Transport-Security`. Set it to `true` behind a TLS-terminating proxy, and leave it off for plain HTTP development |
| `FUSE_TRUST_PROXY` | empty | Express trust proxy setting, so the limiters see the real client address. Use a trusted address or subnet such as `loopback`, never `true`. Empty trusts only the direct socket |
| `FUSE_UPLOAD_DIR` | `./uploads` | Folder for encrypted uploads |
| `FUSE_UPLOAD_TIMEOUT_MINUTES` | `60` | Minutes allowed for a request body to finish. `0` disables the timer |
| `FUSE_UPLOAD_CHUNK_SIZE_BYTES` | `33554432` | Largest encrypted chunk per upload request |
| `FUSE_CHUNK_UPLOAD_TTL_HOURS` | `24` | Hours before an unfinished chunked upload is removed |
| `FUSE_CHUNK_IDLE_MINUTES` | `30` | Minutes without a chunk before an unfinished upload is dropped and its slot freed. `0` disables the check |
| `FUSE_CLEANUP_INTERVAL` | `10` | Minutes between cleanup passes for expired and finished fuses |
| `FUSE_TOKEN_PEPPER` | required | Secret for the HMAC hashes of owner revoke tokens. At least 16 characters, and not the placeholder |
| `FUSE_ACCOUNT_PEPPER` | required | Secret for the HMAC lookup hashes of account authenticators |
| `FUSE_SESSION_SECRET` | random at start | Secret that signs account sessions. If empty, a random one is made at start and sessions end on restart |
| `FUSE_ACCOUNT_NUMBER_DIGITS` | `20` | Digits in a generated account number, minimum 16 |
| `FUSE_ACCOUNT_SESSION_TTL_MINUTES` | `30` | Lifetime of a login session |
| `FUSE_ACCOUNT_REMEMBER_DAYS` | `30` | Days a "remember me" session lasts. `0` hides the option |
| `FUSE_ACCOUNT_LOGIN_MAX_ATTEMPTS` | `10` | Login requests allowed per address in the window, including correct logins |
| `FUSE_ACCOUNT_LOGIN_WINDOW_MINUTES` | `15` | Window for counting login requests |
| `FUSE_ACCOUNT_LOGIN_BLOCK_MINUTES` | `30` | Block time after too many login requests |
| `FUSE_ACCOUNT_LOGIN_MAX_CONCURRENT` | `4` | Argon2 checks that may run at once, across the whole server |
| `FUSE_ACCOUNT_LOGIN_MAX_QUEUE` | `20` | Checks that may wait behind the cap before the server answers 503 |
| `FUSE_ACCOUNT_DELETE_MAX_ATTEMPTS` | `5` | Account deletion re-authentication attempts allowed per account and address in the window |
| `FUSE_PASSWORD_MAX_ATTEMPTS` | `5` | Wrong share passwords allowed per address for one share link in the window |
| `FUSE_PASSWORD_CHECK_MAX_ATTEMPTS` | `10` | Share-password checks allowed per address and share link in the window, including correct checks |
| `FUSE_PASSWORD_FUSE_MAX_ATTEMPTS` | `5` | Wrong share passwords allowed for one share link across all addresses. The owner token can reset the lock. `0` disables the fuse-wide limit |
| `FUSE_PASSWORD_FUSE_WINDOW_MINUTES` | `60` | Window for counting wrong passwords for one share link |
| `FUSE_PASSWORD_FUSE_BLOCK_MINUTES` | `60` | Block time for a share link's password gate after too many wrong passwords |
| `FUSE_MAX_TOTAL_STORAGE_BYTES` | `10737418240` | Bytes of stored uploads plus bytes actually received by chunked uploads in progress. A chunked upload counts twice while it is joined, because its chunks and the new file are both on disk. `0` removes the ceiling |
| `FUSE_UPLOAD_MAX_REQUESTS` | `30` | Uploads and chunked upload starts allowed per address in the window |
| `FUSE_UPLOAD_CHUNK_MAX_REQUESTS` | `300` | Chunk requests allowed per address in the window. The default grows to twice the largest chunk count of one upload when that is bigger |
| `FUSE_UPLOAD_WINDOW_MINUTES` | `15` | Window for the upload limits |
| `FUSE_MAX_ACTIVE_CHUNK_SESSIONS` | `128` | Chunked uploads in progress at once, across the server |
| `FUSE_MAX_CHUNK_SESSIONS_PER_IP` | `8` | Chunked uploads in progress per address |
| `FUSE_ACCOUNT_CREATE_MAX_ATTEMPTS` | `5` | Account creations allowed per address in the window |
| `FUSE_ACCOUNT_CREATE_WINDOW_MINUTES` | `60` | Window for the account creation limit |
| `FUSE_ALLOW_INSECURE_DEFAULTS` | `false` | Local development only. Accepts empty or placeholder peppers instead of refusing to start |

Fuse cleans up `FUSE_BASE_URL` before it builds links, so escaped slashes and trailing slashes do not end up in a share link.

To serve Fuse under a sub-path such as `example.com/fuse`, set `FUSE_BASE_PATH=/fuse` and put the same sub-path in `FUSE_BASE_URL`. The pages get a path-only `<base>` element, so this works whether your proxy forwards the prefix or strips it.

## Usage

### Upload a file

1. Open Fuse.
2. Choose a file, or drag one onto the page.
3. Pick the fuse options: expiry, download limit and password.
4. Press Encrypt & Upload.
5. Save the owner revoke token, if you want a way to blow the fuse early.
6. Send the share link. Send the password separately.

The share screen shows which encryption the file got, and the full link with the key on the end.

### Download a file

1. Open the share link.
2. Enter the password if the file has one.
3. Press Download.

The browser fetches the encrypted bytes, decrypts them, and saves the file with its original name. Large downloads use the File System Access API where the browser has it, which writes straight to disk.

### Accounts

The account area is at `/account`.

1. Choose "Create a new account". Fuse makes a 20-digit account number in your browser. A short key derivation runs, so this can take a second.
2. Save the number with the copy button, the recovery sheet, or a printer, then type it in again to confirm. There is no other way back into the account.
3. Uploads you make in that tab are linked to the account, and their keys go into your vault.
4. The dashboard lists your fuses. "Copy link" rebuilds a full share link, and Blow removes a fuse for good.
5. Enter the account number on the same page to log in later.
6. "Delete my account" wipes the account and blows all of its fuses. You have to type the account number to confirm.

### Blow a fuse or reset its password lock from anywhere

1. Open the revoke URL, which is on the share screen.
2. Paste the owner revoke token if it is not already in the link.
3. Press Blow fuse now, or press Reset password lock to clear the password lockout.

The route is `/revoke/:id`, and the token travels in the fragment. The reset route is `/api/fuse/:id/reset-password-lock`, and it also requires the owner token.

## Accessibility

Fuse works with a keyboard and a screen reader without special settings.

- A skip link jumps to the main content.
- Form and download errors go to an alert region.
- Progress for encrypting, uploading, downloading, decrypting and copying goes to live regions.
- Focus moves with the view. After an upload it lands on the "Share link ready" heading, on a password prompt it lands in the password field, and on a download without a password it lands on the Download button.
- Enter in the download password field starts the download.
- Login uses no CAPTCHA, so nobody is shut out by a visual, audio or cognitive challenge.

## HTTPS

1. Set both `FUSE_SSL_CERT` and `FUSE_SSL_KEY`.
2. Set `FUSE_BASE_URL` to the `https://` address people use.
3. Restart the server.

```dotenv
FUSE_SSL_CERT=./certs/server.crt
FUSE_SSL_KEY=./certs/server.key
FUSE_BASE_URL=https://files.example.com
```

With one of the two missing, Fuse serves plain HTTP. Behind a proxy that terminates TLS, set `FUSE_HSTS=true` so Fuse still sends the header. Do that only when every path to the site is HTTPS.

## Development

| Command | What it does |
| --- | --- |
| `npm start` | Run the server |
| `npm run dev` | Run the server and restart on file changes |
| `npm test` | Run the regression tests |

The tests start the real server in a temporary folder with its own database and upload folder, on a free port. They check the upload accounting, the claim code column removal, the Argon2 shedding, the chunk limit, and ML-KEM encryption for both parameter sets.

## Licence

MIT
