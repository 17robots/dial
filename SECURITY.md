# Security Policy & Cryptographic Inventory

## Cryptographic Primitives (Pure Dyn)

| Function | Algorithm | Standard |
| --- | --- | --- |
| Secret & Key Encryption | ChaCha20-Poly1305 AEAD (unique 96-bit CSPRNG nonce + AAD) | RFC 8439 |
| Master Key Splitting | Shamir's Secret Sharing over GF(256) (poly `0x11B`) | Shamir (1979) |
| Internal PKI & Signing | Ed25519 X.509 v3 DER/PEM | RFC 8032 / RFC 8410 / RFC 5280 |
| 2FA TOTP | HMAC-SHA1 / SHA-256 / SHA-512 Base32 6–8 digit TOTP | RFC 6238 / RFC 4648 |
| Audit Log Integrity | HMAC-SHA256 keyed hash chain over length-prefixed fields + MACed head (`v2:`); SHA-256 for rows from earlier releases | RFC 2104 / FIPS 180-4 |
| Bearer Tokens | HMAC-SHA256 revocable tokens (`dlt1...`) | RFC 2104 |

## Versioned Formats

Formats on disk carry a version, so data written by an earlier release keeps working:

- **AEAD envelopes.** New ciphertexts are `dial-v2:` envelopes. Their binding is a length-prefixed list of the domain and every name part (namespace, path, version, key name, item owner, item id, field), so names that contain `:` cannot collide. `dial-v1:` envelopes, bound to the old `kv:{ns}:{path}:v{n}`-style strings, still decrypt. `.dcf` files (`ENC[dial-v1:...]`) are unchanged.
- **Audit chain.** New entries are `v2:` + HMAC-SHA256 under a key derived from the master key. The preimage length-prefixes the row id, `prev_hash`, timestamp and every text field. The `audit_head` row stores the last id, last hash and entry count under the same key, so dropping entries from the tail is detected. Entries written by earlier releases (plain SHA-256 over `|`-joined fields) still verify, but only as a prefix of the chain: the first unseal by this release appends the first keyed entry after them and re-seals the seal canary as a `dial-v2:` envelope. From then on a missing head, or rows rewritten in the old unkeyed format, fail verification.
- **Verifying while sealed.** Without the master key `dial audit --verify --state PATH` (and `/v1/audit/verify`) checks links, legacy hashes and that the log ends at the recorded head. It cannot check entry or head MACs, and the output says so (`"mode":"structure"`). Unsealed, the mode is `"full"`.
- **Partial rollback.** Putting back only the old `dial-v1:` canary (or deleting the audit head while keyed `v2:` rows remain) does not let anyone drop audit rows written since the upgrade. Unseal refuses a `dial-v1:` canary, and refuses to adopt a legacy audit chain, when any `dial-v2:` envelope is stored (KV secrets, transit keys, the PKI CA, personal vault items) or the audit log holds `v2:` rows without their head. The error is "the seal canary predates data written by dial 0.3.0 or later; the database has been partially rolled back", and the vault stays sealed. A sealed `dial audit --verify --state` reports such a file as broken too.
- **Limit.** Someone who keeps a copy of the database from *before* the upgrade can roll the whole file back to it. The same holds for a store where nothing has been written since the upgrade: with no `dial-v2:` data to contradict it, its canary and audit rows can be put back as a whole. Ship the audit stream to a SIEM webhook, or record `head_hash` from `dial audit --verify` elsewhere, if you need to detect that.
- **No downgrade.** Once dial 0.3.0 or later has unsealed a vault, older releases cannot open it: they do not read the `dial-v2:` canary. Before an upgrade you might roll back, copy `vault.db` with the server stopped, and roll back only to that copy. `dial self-update` to a version below 0.3.0 warns and needs `--force`.
- **Offline verify is read-only.** `dial audit --verify --state PATH` opens the file read-only. It creates, chmods and migrates nothing, so it works on a read-only forensic copy.

## Access Control

- **Seal gate.** While sealed, every route except `/v1/sys/health`, `/v1/sys/init`, `/v1/sys/unseal`, `/v1/sys/seal` and the static `/ui` page answers `503`. That covers `/metrics`, the audit log and token creation. The store layer refuses as well.
- **Policies.** See [docs/cli.md](docs/cli.md#tokens--policies). A prefix matches only on a `/` boundary.
- **Personal vault items** belong to the token subject that created them. Other tokens do not see them in a listing, get `404` on reveal or delete and `403` on overwrite. Only `admin` sees and edits every item, and an admin edit keeps the original owner. Tokens that share a subject share its items ([how tokens get subjects](docs/cli.md#tokens--policies)). A token with an empty subject gets `403` on every personal vault route; it is never treated as `root`.
- **Authentication vs Authorization.** Missing, invalid, revoked, or expired tokens answer `401`. Valid tokens lacking the required capability or path policy answer `403`. Both are recorded in the audit log.
- **Metrics.** `/metrics` requires a valid `admin`, `audit`, or `read` token (and answers `503` while sealed).
- **Door access certificates.** `/v1/pki/access-cert` needs `pki`. Without `admin`, the certificate's `subject` and `principal` must both be the caller's own token subject (they default to it), wildcard targets are refused, and TTL is capped at 24 hours; violating any of these answers `403`. `admin` may issue for any subject.
- **Audit log.** `/v1/audit` and `/v1/audit/verify` need `admin` or the `audit` capability.
- **PKI root CA.** `/v1/pki/init` needs `admin`. It replaces an existing CA only when the request has `"force": true`.

## Files and Secrets on Disk

- `vault.db` is created `0600`. SQLite creates its `-journal`, `-wal` and `-shm` files with the same mode. On startup an existing database or journal that group or others can read is tightened to `0600`.
- The auto-unseal keyfile and the `--dev` unseal key are written `0600` from creation. An existing file is removed and created afresh; a symbolic link in its place is refused, not followed.
- On first boot with auto-unseal, `dial server` generates the root token and recovery shares itself. At a terminal it prints them. When stdout is not a terminal (systemd, journald, a log file), it writes them to `<state>.init-secrets` (mode `0600`) beside the database and prints only that path. Move them offline and delete the file.
- Randomness comes from the OS CSPRNG. If it fails, the operation fails; dial never falls back to fixed bytes. Generated passwords use rejection sampling, so no character is favoured.

Report vulnerabilities privately via GitHub Security Advisories (`https://github.com/17robots/dial/security/advisories/new`).

## Release Integrity

- Releases from v0.4.2 on carry `SHA256SUMS.txt.minisig`, a minisign (Ed25519)
  signature of `SHA256SUMS.txt` made in CI with the 17robots release key `13081604649E754A`
  (public key `RWRKdZ5kBBYIE4uzvPmLWJJbB97SPP7NxGiTYpUy3BJaouSl7H5vx/ix`). `dial self-update` refuse such a
  release when its signature is missing, does not verify, names another release, or comes
  from a key they do not trust.
- Each archive and `SHA256SUMS.txt` has a GitHub build provenance attestation (Sigstore),
  made by kit's reusable release workflow:
  `gh attestation verify FILE -R 17robots/dial --signer-workflow 17robots/kit/.github/workflows/release.yml`.
- `ROBOTS17_INSECURE_SKIP_SIGNATURE=1` disables the signature check; use it only in an
  emergency and only for a release you have verified another way.
- Report a suspected compromise of the release key like any vulnerability; the key is then
  rotated as kit's README ("Release signing") describes.
