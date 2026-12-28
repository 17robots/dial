# Getting Started with Dial

**Dial** is a single-binary pure-Dyn replacement for HashiCorp Vault, Doppler, SOPS, and Vaultwarden. This page installs it and runs a server; the other guides cover each feature.

## Install

Install the prebuilt native binary via `mise`:

```bash
mise use -g github:17robots/dial@latest
dial version
```

Prebuilt releases cover Linux x86_64, Linux arm64 and macOS on Apple Silicon. On Linux it needs glibc 2.34+ (Debian 12, Ubuntu 22.04, Raspberry Pi OS bookworm or newer) and `libsqlite3`. Upgrade later with `dial self-update`.

Or build from source with `dyn`:

```bash
git clone https://github.com/17robots/dial
cd dial
deck run release
```

## Bare-Minimum Quickstart (0 lines of config)

Start an auto-unsealed local development server with the embedded Web Console enabled — **no config file required**:

```bash
dial server --dev
```

- **HTTP API**: `http://127.0.0.1:8200`
- **Web Console**: `http://127.0.0.1:8200/ui` — starts in **Simple** mode (**Passwords & 2FA** + **App Secrets**); toggle **Full** in the sidebar for **Transit KMS**, **Internal PKI CA**, **Tokens & Audit**, and **Seal**. Set `DOOR_UI_URL`, `DESK_UI_URL`, or `DECK_UI_URL` to show the **17robots suite** switcher in the sidebar footer.
- **Dev Root Token**: `dial-dev-root`
- **Restarts**: the dev unseal key is saved beside the database (`.dial/vault.db.dev-unseal`, mode 0600), so a restarted dev server unseals itself. Dev mode is for local and homelab use only.

Log in once from another terminal (saves credentials to `~/.config/dial/config.dcf`, mode `0600`):

```bash
dial login http://127.0.0.1:8200 --token dial-dev-root
dial whoami

# Link a repo to a namespace (writes Git-safe .dial.dcf — zero secrets)
dial link myapp-dev
dial kv import .env          # upload an existing .env once, then delete it
dial run -- ./my-app         # injects secrets straight into RAM
```

*(You can also configure `DIAL_ADDR` and `DIAL_TOKEN` via environment variables in CI or scripts.)*

## Production Seal & Unseal (Shamir GF(256))

In production, run `dial server` **without** `--dev`:

```bash
dial server --bind 0.0.0.0 --port 8200 --ui --state /var/lib/dial/dial.db
```

Dial starts **sealed** — its master barrier key does not exist in memory until unsealed:

```bash
# 1. Initialize once with 5 Shamir key shares, requiring any 3 to unseal
#    (without --threshold the threshold is min(3, shares))
dial init --shares 5 --threshold 3

# 2. Submit any 3 shares to reconstruct the master key in memory
#    (a malformed or already-submitted share is rejected at once; progress is kept)
dial unseal <share-1>
dial unseal <share-2>
dial unseal <share-3>

# 3. Lock immediately at any time (zeros master key from memory)
dial seal
```

## Auto-Unseal for Unattended Reboots (TPM 2.0 or Sealed Keyfile)

In homelabs or bare-metal servers where power outages shouldn't leave the vault sealed until a human logs in, enable hardware/host Auto-Unseal:

```bash
# Option A: Host-protected 0600 wrap keyfile (auto-generated on first boot)
dial server --bind 0.0.0.0 --port 8200 --ui \
  --state /var/lib/dial/dial.db \
  --auto-unseal-keyfile /etc/dial/unseal.key

# Option B: Linux TPM 2.0 (/dev/tpmrm0 + tpm2_unseal)
dial server --bind 0.0.0.0 --port 8200 --ui \
  --state /var/lib/dial/dial.db \
  --auto-unseal-tpm --tpm-handle 0x81000001
```

On first boot dial initializes the vault and generates a root token and 5-of-3 Shamir GF(256) recovery shares (store them offline for disaster recovery). Under systemd they are not printed but written to `<state>.init-secrets` (for example `/var/lib/dial/dial.db.init-secrets`); see [Files and Secrets on Disk](../SECURITY.md#files-and-secrets-on-disk). Move them offline, then delete the file. Every later reboot unwraps the barrier before serving traffic and records an `auto_unseal` event in the audit chain.

Every operation is recorded in Dial's keyed, tamper-evident audit chain (reading it needs an `admin` or `audit` token):

```bash
dial audit --verify
# while sealed, check the file directly (structure only, see SECURITY.md#versioned-formats)
dial audit --verify --state /var/lib/dial/dial.db
```
