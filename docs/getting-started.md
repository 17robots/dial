# Getting Started with Dial

**Dial** is a single-binary (~311 KB) pure-Dyn replacement for HashiCorp Vault, Doppler, SOPS, and Vaultwarden. It provides AES-256-GCM encrypted KV v2 secrets, a 100% Vault-compatible Transit KMS, an internal Ed25519 X.509 v3 PKI CA, Shamir's Secret Sharing (`GF(256)`) seal/unseal, SOPS-style in-place `.dcf` encryption, and a built-in Web Console with a Personal Password & 2FA TOTP Vault.

## Install

Install the prebuilt native binary via `mise`:

```bash
mise use -g github:17robots/dial@0.1.0
dial version
```

Or build from source with `dyn`:

```bash
git clone https://github.com/17robots/dial
cd dial
just release
```

## Quick Dev Server

Start an auto-unsealed local development server with the embedded Web Console enabled:

```bash
dial server --dev
```

- **HTTP API**: `http://127.0.0.1:8200`
- **Web Console**: `http://127.0.0.1:8200/ui`
- **Dev Root Token**: `dial-dev-root`

Export environment variables in another terminal:

```bash
export DIAL_ADDR=http://127.0.0.1:8200
export DIAL_TOKEN=dial-dev-root
dial status
```

## Production Seal & Unseal (Shamir GF(256))

In production, run `dial server` **without** `--dev`:

```bash
dial server --bind 0.0.0.0 --port 8200 --ui --state /var/lib/dial/dial.db
```

Dial starts **sealed** — its master barrier key does not exist in memory until unsealed:

```bash
# 1. Initialize once with 5 Shamir key shares, requiring any 3 to unseal
dial init --shares 5 --threshold 3

# 2. Submit any 3 shares to reconstruct the master key in memory
dial unseal <share-1>
dial unseal <share-2>
dial unseal <share-3>

# 3. Lock immediately at any time (zeros master key from memory)
dial seal
```

Every operation is recorded in Dial's SHA-256 tamper-evident audit chain:

```bash
dial audit --verify
```
