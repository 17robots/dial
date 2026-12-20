# dial

**Pure-Dyn Secrets Manager, Vault-Compatible Transit KMS, Internal PKI CA, SOPS-style Git Encryption, and Personal Password + 2FA TOTP Vault.**

`dial` is the secrets & cryptography pillar of the [`17robots`](https://17robots.github.io/) stack (`dcf` · `draw` · `dam` · `desk` · `dial` · `door` · `deck`). It ships as a single native binary that needs only the system `libsqlite3` (no `curl` or other runtime). See [`starter-stack`](https://github.com/17robots/starter-stack) for a 7-stage progressive walkthrough.

![Dial Web Console](https://17robots.github.io/screenshots/dial.png)

## Install

```bash
# Homebrew (macOS Apple Silicon & Linux)
brew tap 17robots/tap && brew install dial

# Or mise (pinned & SLSA-attested)
mise use -g github:17robots/dial@latest

# Or verified one-shot installer (no brew or mise required)
curl -fsSL https://17robots.github.io/install.sh | sh -s -- dial
```

## Features

- **Shamir's Secret Sharing Seal/Unseal (GF(256)):** Split your 256-bit master key into *N* shares requiring *K* shares to unseal on startup (or `--dev` / TPM or keyfile auto-unseal for homelabs).
- **100% HashiCorp Vault Transit Wire-Compatible KMS:** `/v1/transit/encrypt/:key`, `/v1/transit/decrypt/:key`, `/v1/transit/rewrap/:key`, key rotation, and Ed25519 sign/verify. Works out-of-the-box with `DAM_KMS_KEY=vault://...` and `DESK_KMS_KEY=vault://...`!
- **Versioned KV v2 Secrets Engine:** Namespace/path secrets with full version history, TTL expiration, soft-delete, and path-scoped RBAC tokens.
- **Doppler-Style `dial run`:** Inject secrets directly into child process memory (`dial run --ns prod -- ./my-app`) without writing `.env` files to disk.
- **SOPS-Style Git-Safe `.dcf` Encryption:** `dial encrypt secrets.dcf -i` / `dial decrypt secrets.dcf -i` encrypts values in-place as `ENC[dial-v1:...]` while keeping keys and comments diffable in Git.
- **Internal Ed25519 X.509 v3 PKI CA:** Mint short-lived TLS/mTLS leaf certs and signed `door` access certificates (`dial-access-cert-v1`), with revocation ledger.
- **Personal Password & Live 2FA TOTP Vault:** Vaultwarden-style Web UI + CLI (`dial vault`, `dial totp`, `dial gen`) with pure-Dyn RFC 6238 TOTP (Google Authenticator / Bitwarden compatible) and CSPRNG password generator.
- **Tamper-Evident Keyed Audit Chain + SIEM Webhooks:** Every read, write, KMS call, cert issuance, and token change is chained with HMAC-SHA256 under a key derived from the master key, with an authenticated head that catches truncation. Verify it with `dial audit --verify`. See [SECURITY.md](SECURITY.md) for access rules, on-disk permissions and versioned formats.

## Bare-Minimum Quickstart (0 lines of config)

`dial` needs **zero config files** to run — one command starts an auto-unsealed local vault and embedded Web Console:

```bash
# 1 command, 0 config files — Web Console at http://127.0.0.1:8200/ui (token: dial-dev-root)
dial server --dev

# Store & inject app secrets without .env files
export DIAL_TOKEN=dial-dev-root
dial kv set prod/api/db_url "postgres://..."
dial run --ns prod -- env

# Or encrypt a 1-line SOPS-style .dcf file in Git (no server required)
#   db_pass = "super-secret"
dial gen --hex > ~/.dial-sops.key && chmod 600 ~/.dial-sops.key
dial encrypt secrets.dcf --key-file ~/.dial-sops.key -i

# Generate a live 2FA code or 24-char password
dial totp "otpauth://totp/GitHub:me?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
dial gen 24

# Upgrade later to the newest release (signature and SHA-256 verified; mise installs use `mise upgrade`)
dial self-update            # or: dial self-update --check, dial self-update 1.2.3
```

### Embedded Web Console (`Simple | Full`)

Open `http://127.0.0.1:8200/ui` (`dial server --dev` enables it automatically; pass `--ui` in production):

- **Simple mode (default):** focuses on everyday **Passwords & 2FA** (live TOTP codes) and **App Secrets** (KV v2).
- **Full mode:** one click in the sidebar reveals **Transit KMS**, **Internal PKI CA**, **Tokens & Audit**, and **Seal Vault**.
- **Themes & Suite Switcher:** supports **Dark / Light / Warm** themes and renders a **17robots suite** sidebar switcher whenever sibling portal URLs (`DOOR_UI_URL`, `DESK_UI_URL`, `DECK_UI_URL`) are configured in the server environment.

## Verifying a release

Releases from v0.4.2 on publish, beside the archives, `SHA256SUMS.txt`, its Ed25519
signature `SHA256SUMS.txt.minisig`, and GitHub build provenance attestations for every
archive and `SHA256SUMS.txt`.

- `dial self-update` checks the signature against the 17robots release keys built into the
  binary before it trusts `SHA256SUMS.txt`, and refuses a release from v0.4.2 on whose
  signature is missing, does not verify, names another release or comes from an unknown key.
  mise (`github:17robots/dial`) checks the attestations on install.
- By hand, next to the downloaded archive, `SHA256SUMS.txt` and `SHA256SUMS.txt.minisig`:

  ```sh
  minisign -Vm SHA256SUMS.txt -P RWRKdZ5kBBYIE4uzvPmLWJJbB97SPP7NxGiTYpUy3BJaouSl7H5vx/ix
  sha256sum -c --ignore-missing SHA256SUMS.txt
  gh attestation verify dial-VERSION-linux-x86_64.tar.gz -R 17robots/dial \
    --signer-workflow 17robots/kit/.github/workflows/release.yml
  ```

The release key is `13081604649E754A`; [kit](https://github.com/17robots/kit#release-signing) holds
the trusted keys and describes the format and key rotation. In an emergency (say, a release
signed by a key this binary does not know yet) `ROBOTS17_INSECURE_SKIP_SIGNATURE=1` skips the
signature check; the archive is still checked against `SHA256SUMS.txt`.

## Documentation

[Getting started](docs/getting-started.md) (install, dev server, seal and auto-unseal) · [KV, `dial run` & SOPS](docs/secrets-and-sops.md) · [Transit KMS & PKI](docs/kms-and-pki.md) (including wiring desk and door to dial) · [Personal vault](docs/personal-vault.md) · [CLI & HTTP API](docs/cli.md) · [Security](SECURITY.md) (access rules, files on disk, versioned formats and upgrades)
