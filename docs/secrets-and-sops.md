# KV Secrets, `dial run` & SOPS-Style DCF Encryption

Dial replaces three separate secret workflows with one binary: runtime KV storage, process env injection, and encrypted Git config files.

## Versioned KV v2 Secrets

Secrets are organized under `<namespace>/<key>` paths and encrypted at rest under the unsealed storage barrier ([primitives](../SECURITY.md#cryptographic-primitives-pure-dyn)):

```bash
# Store secrets with optional TTL
dial kv set prod/DATABASE_URL "postgres://trackr:secret@10.20.0.21:5432/trackr"
dial kv set prod/STRIPE_KEY "sk_live_..." --ttl 86400

# Read & list
dial kv get prod/DATABASE_URL
dial kv list --ns prod

# Delete
dial kv rm prod/STRIPE_KEY
```

## Process Injection (`dial run` — Doppler Replacement)

Inject an entire namespace of secrets straight into a child process environment without ever writing a `.env` file to disk:

```bash
# Inject live KV namespace from a running dial server:
dial run --ns prod -- ./my-app serve

# Or decrypt a Git-safe SOPS .dcf file straight into RAM for ANY command (dam, terraform, docker, etc.):
dial run --file secrets/homelab.secrets.dcf --key-file ~/.homelab.sops.key -- dam apply infra/stack.dcf
```

All keys become environment variables inside the child process without ever writing plaintext to disk. The key can also come from `DIAL_KEY` or `DIAL_KEY_FILE` ([CLI reference](cli.md#environment-variables)).

## In-Place `.dcf` Encryption (SOPS Replacement)

Keep secrets versioned right alongside your `dam` / `desk` `.dcf` files in Git. Keys stay plaintext for clean `git diff` reviews while string values are encrypted as `ENC[dial-v1:...]`:

```bash
# Generate a 32-byte hex key file (keep outside Git!)
dial gen --hex > ~/.homelab.sops.key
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
  password = "ENC[dial-v1:9f3a1c8e...:7b2e04a1...:4c12f8a0...]"
}
```
