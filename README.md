# dial

**Pure-Dyn Secrets Manager, Vault-Compatible Transit KMS, Internal PKI CA, SOPS-style Git Encryption, and Personal Password + 2FA TOTP Vault.**

`dial` is the secrets & cryptography pillar of the `17robots` stack (`dcf` · `draw` · `dam` · `desk` · `dial` · `door`). It ships as a single `<1 MB` native binary with zero external runtime or `curl` dependencies.

## Features

- **Shamir's Secret Sharing Seal/Unseal (GF(256)):** Split your 256-bit master key into *N* shares requiring *K* shares to unseal on startup (or `--dev` / `--unseal-key-file` for homelabs).
- **100% HashiCorp Vault Transit Wire-Compatible KMS:** `/v1/transit/encrypt/:key`, `/v1/transit/decrypt/:key`, `/v1/transit/rewrap/:key`, key rotation, and Ed25519 sign/verify. Works out-of-the-box with `DAM_KMS_KEY=vault://...` and `DESK_KMS_KEY=vault://...`!
- **Versioned KV v2 Secrets Engine:** Namespace/path secrets with full version history, TTL expiration, soft-delete, and path-scoped RBAC tokens.
- **Doppler-Style `dial run`:** Inject secrets directly into child process memory (`dial run --ns prod -- ./my-app`) without writing `.env` files to disk.
- **SOPS-Style Git-Safe `.dcf` Encryption:** `dial encrypt secrets.dcf -i` / `dial decrypt secrets.dcf -i` encrypts values in-place as `ENC[dial-v1:...]` while keeping keys and comments diffable in Git.
- **Internal Ed25519 X.509 v3 PKI CA:** Mint short-lived TLS/mTLS leaf certs and signed `door` access certificates (`dial-access-cert-v1`), with revocation ledger.
- **Personal Password & Live 2FA TOTP Vault:** Vaultwarden-style Web UI + CLI (`dial vault`, `dial totp`, `dial gen`) with pure-Dyn RFC 6238 TOTP (Google Authenticator / Bitwarden compatible) and CSPRNG password generator.
- **Tamper-Evident Keyed Audit Chain + SIEM Webhooks:** Every read, write, KMS call, cert issuance, and token change is chained with HMAC-SHA256 under a key derived from the master key, with an authenticated head that catches truncation. Verify it with `dial audit --verify`. See [SECURITY.md](SECURITY.md) for access rules, on-disk permissions and versioned formats.

## Quickstart

```bash
# Start in homelab / dev mode with Web Console at http://127.0.0.1:8200/ui
dial server --dev --ui

# Use dial as the KMS for desk & dam (zero HashiCorp Vault needed!)
export VAULT_TOKEN=dial-dev-root
export DESK_KMS_KEY=vault://127.0.0.1:8200/v1/transit/keys/desk-kek
desk secret set prod/db_pass "my-secret"

# Store & inject app secrets without .env files
export DIAL_TOKEN=dial-dev-root
dial kv set prod/api/db_url "postgres://..."
dial run --ns prod -- env

# Generate a live 2FA code or 24-char password
dial totp "otpauth://totp/GitHub:me?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
dial gen 24

# Upgrade later to the newest release (SHA-256 verified; mise installs use `mise upgrade`)
dial self-update            # or: dial self-update --check, dial self-update 1.2.3
```

## Upgrading

- **0.3.0 changes the vault format one way.** The first unseal by dial 0.3.0 or later re-seals the seal canary and starts the keyed audit chain. After that, older releases (0.2.x) cannot unseal the vault. If you might need to roll back, copy `vault.db` (with the server stopped) *before* you upgrade, and roll back only to that copy. `dial self-update` to a version below 0.3.0 warns about this and needs `--force`.
- **Token subjects.** Personal vault items belong to a token's subject. Earlier releases gave a token created without `--subject` the subject `service`, so every such token shares the same personal vault items. Re-issue those tokens: a token created without a subject now gets one of its own (`tok-<id>`), and reusing a subject an active token already holds needs `--shared-subject`. Existing tokens keep their subjects, and their items are not moved.
- **Door access certificates.** A token without `admin` can now issue `/v1/pki/access-cert` only for its own subject (and principal). Issue certificates for other identities with an `admin` token.
