# KV Secrets, `.env` Files & SOPS Encryption

Dial replaces plaintext `.env` sprawl with two clean workflows in one binary:

1. **Live Vault (recommended — zero `.env` files):** Run `dial login` once, commit a non-secret `.dial.dcf` (`dial link myapp-dev`) to your repo, upload an existing `.env` once (`dial kv import .env` or `/ui`), and delete `.env` forever. Teammates just run `dial run -- ./app`, and Desk/Dam reference `dial://prod/KEY` directly.
2. **Git-Safe Encrypted Files (offline / SOPS-style):** Encrypt `.env` or `.dcf` values in place with `dial encrypt` so keys and comments stay cleanly diffable in Git — or pass `--full` to encrypt the entire file (hiding keys, comments, and structure too) — and inject them in RAM with `dial run --file`.

## Zero-Friction Day-1 Setup (`dial login` + `.dial.dcf`)

```bash
# Once on a new machine (saved mode 0600 in ~/.config/dial/config.dcf)
dial login https://dial.internal:8200

# Once per repo (commits non-secret .dial.dcf with `namespace = "myapp-dev"`)
dial link myapp-dev

# Every run thereafter — zero .env files, zero flags:
dial run -- npm run dev
```

Saved tokens are only sent to the exact server URL recorded during `dial login`, so a cloned repo's `.dial.dcf` can never redirect your credentials to another server.

## Versioned KV v2 Secrets & `.env` Import / Export

Secrets are organized under `<namespace>/<key>` paths and encrypted at rest under the unsealed storage barrier ([primitives](../SECURITY.md#cryptographic-primitives-pure-dyn)):

```bash
# Import an existing .env file directly into a namespace (then delete .env)
dial kv import .env --ns prod

# Even SOPS-encrypted .env files can be imported and decrypted in one step
dial kv import .env.prod --ns prod --key-file ~/.dial.key

# Store individual secrets with optional TTL
dial kv set prod/DATABASE_URL --value-env DATABASE_URL
dial kv set prod/STRIPE_KEY "sk_live_..." --ttl 86400

# Read, list & delete
dial kv get prod/DATABASE_URL
dial kv list --ns prod
dial kv rm prod/STRIPE_KEY

# Export a namespace back to a 0600 .env file on demand
dial kv export prod --out .env.local
```

You can also upload or paste a `.env` file directly in the **Web Console (`/ui` → App Secrets → Import / Export `.env`)** — if the uploaded file contains `ENC[dial-v1:...]` values, the UI prompts for the 64-hex-char SOPS key and decrypts it on import inside a zero-on-exit memory region before saving into the vault.

## Process Injection (`dial run` — Doppler Replacement)

Inject an entire KV namespace or a local `.env` / `.dcf` file straight into a child process environment without ever writing plaintext secrets to disk:

```bash
# Inject live KV namespace from a running dial server:
dial run --ns prod -- ./my-app serve

# Or decrypt a Git-safe .env or .dcf file straight into RAM:
dial run --file .env.prod --key-file ~/.dial.key -- ./my-app serve
dial run --file secrets/homelab.secrets.dcf --key-file ~/.homelab.sops.key -- dam apply infra/stack.dcf
```

All keys become environment variables inside the child process without ever writing plaintext to disk. The key can also come from `DIAL_KEY` or `DIAL_KEY_FILE` ([CLI reference](cli.md#environment-variables)).

## In-Place `.env` & `.dcf` Encryption (SOPS Replacement)

Keep secrets versioned right alongside your repo or `dam` / `desk` `.dcf` files in Git. `dial encrypt` and `dial decrypt` auto-detect `.env` files (`.env`, `.env.*`, `*.env`) vs `.dcf` files (override with `--format env` or `--format dcf`):

- **`.env` files (value-only, default):** Encrypts **every non-empty value** (unquoted, single-quoted, double-quoted, or multiline) into `"ENC[dial-v1:<nonce_b64>:<tag_b64>:<ciphertext_b64>]"` with AEAD AAD bound to `sops:env:<KEY>`, while preserving variable names, `export ` prefixes, comments, inline comments, and blank lines.
- **`.dcf` files (value-only, default):** Encrypts every **double-quoted string value** with AEAD AAD bound to the hierarchical key path (`sops:dcf:db.password`), leaving keys, blocks, comments, numbers, booleans, and **bare (unquoted) values** plaintext for clean `git diff` reviews.
- **Whole-file encryption (`--full`):** Encrypts the **entire file** (keys, values, comments, and structure — works on `.env`, `.dcf`, JSON, PEM certs, or any file) into one authenticated `ENC[dial-file-v1:<nonce>:<tag>:<ct>]` envelope. `dial decrypt`, `dial run --file`, `dial kv import`, and `/ui` auto-detect it with no extra flags.

```bash
# Generate a 32-byte hex key file (keep outside Git!)
dial gen --hex > ~/.dial.key
chmod 600 ~/.dial.key

# Encrypt a .env or .dcf file in-place (re-running is idempotent)
dial encrypt .env --key-file ~/.dial.key -i
dial encrypt .env --full --key-file ~/.dial.key -i   # hides keys & comments too
dial encrypt secrets/homelab.secrets.dcf --key-file ~/.dial.key -i

# Inspect decrypted values on stdout without writing plaintext to disk
dial decrypt .env --key-file ~/.dial.key

# Or decrypt in-place (mode 0600) to edit and re-encrypt
dial decrypt .env --key-file ~/.dial.key -i
```

Example encrypted `.env` safe to commit to Git:

```bash
# Production secrets
DATABASE_URL="ENC[dial-v1:rjMw5ua36zuND9hb:CwxOhkxtHif5O95w4jNAfA==:3v1wltFRYJy6X7NX1SAgkzQiciJW]"
export STRIPE_KEY="ENC[dial-v1:k9ZJVqDN8mL1pX2a:7Z2jIGCE1nR4qT8vW0yB3Q==:uk5pCl0J2sF5gH9kL1mN4pQ7rS0t]"
```

Example encrypted `.dcf` safe to commit to Git:

```dcf
db {
  host = db.internal
  port = 5432
  user = app
  password = "ENC[dial-v1:rjMw5ua36zuND9hb:CwxOhkxtHif5O95w4jNAfA==:3v1wltFRYJy6X7NX1SAgkzQiciJW]"
}
```
