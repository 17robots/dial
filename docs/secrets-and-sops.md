# KV Secrets, `dial run` & SOPS-Style DCF Encryption

Dial replaces three separate secret workflows with one binary: runtime KV storage, process env injection, and encrypted Git config files.

## Versioned KV v2 Secrets

Secrets are organized under `<namespace>/<key>` paths and encrypted at rest with AES-256-GCM under the unsealed storage barrier:

```bash
# Store secrets with optional TTL
dial kv set prod/DATABASE_URL "postgres://trackr:secret@10.20.0.21:5432/trackr"
dial kv set prod/STRIPE_KEY "sk_live_..." --ttl 86400

# Read & list
dial kv get prod/DATABASE_URL
dial kv list prod

# Delete
dial kv rm prod/STRIPE_KEY
```

## Process Injection (`dial run` — Doppler Replacement)

Inject an entire namespace of secrets straight into a child process environment without ever writing a `.env` file to disk:

```bash
dial run --ns prod -- ./my-app serve
```

All keys stored under `prod/*` become uppercase environment variables inside the child process (`DATABASE_URL`, `STRIPE_KEY`, etc.).

## In-Place `.dcf` Encryption (SOPS Replacement)

Keep secrets versioned right alongside your `dam` / `desk` `.dcf` files in Git. Keys stay plaintext for clean `git diff` reviews while string values are encrypted with AES-256-GCM as `ENC[dial,v1,gcm,...]`:

```bash
# Generate a 32-byte key file (keep outside Git!)
dial gen 64 --no-symbols > ~/.homelab.sops.key
chmod 600 ~/.homelab.sops.key

# Encrypt all values in-place
dial encrypt secrets/homelab.secrets.dcf --key-file ~/.homelab.sops.key -i

# Decrypt back to plaintext when needed
dial decrypt secrets/homelab.secrets.dcf --key-file ~/.homelab.sops.key -i
```

Example encrypted `.dcf` safe to commit to Git:

```dcf
db {
  host = "10.20.0.21"
  password = "ENC[dial,v1,gcm,iv:9f3a1c8e...,ct:7b2e04a1...]"
}
```
