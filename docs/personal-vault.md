# Personal Passwords & Live 2FA TOTP Vault

Dial includes a built-in **Personal Vault** (replacing Vaultwarden / 1Password for homelab and personal logins) directly inside its SQLite AES-256-GCM encrypted store and embedded Web Console.

## Web Console (`/ui`)

Open `http://<dial-host>:8200/ui` and select the **Personal Vault & 2FA** tab:

- Store site logins (`title`, `username`, `password`, `url`, `totp_secret`, `notes`).
- One-click **Copy Password** and **Copy Live 6-Digit 2FA Code** with a live 30-second countdown bar computed with RFC 6238 HMAC-SHA1 TOTP.
- Built-in CSPRNG password generator right in the form.

## Ownership

Each item belongs to the token subject that created it. Other tokens cannot list, reveal, overwrite or delete it: reveal and delete answer `404`, and overwriting another owner's id answers `403`. An `admin` token sees and can edit every item, and an edit keeps the original owner. Tokens that share a subject share its items. A token created without a subject gets one of its own (`tok-<id>`); giving a subject another active token already holds needs `--shared-subject`. A token with an empty subject gets `403`.

An item whose stored ciphertext fails to authenticate is never shown with an empty password. A listing still returns it, without the unreadable fields and with `"corrupt": true` (the web console marks it "cannot be decrypted"), so one damaged item does not hide the rest. Revealing it answers `409` with "item <id> cannot be decrypted; delete it and re-create it". Its owner, or `admin`, can delete it (`dial vault rm <id>`).

## CLI Usage

```bash
# Generate a 24-character CSPRNG password
dial gen 24
dial gen 32 --no-symbols

# Add a login with an optional Base32 2FA TOTP secret
dial vault add "GitHub" --user matt --pass "$(dial gen 24)" --url "https://github.com" --totp "JBSWY3DPEHPK3PXP"

# List & retrieve saved entries (automatically computes the current 6-digit TOTP code!)
dial vault list
dial vault get <id>
dial vault rm <id>

# Compute any live RFC 6238 TOTP code directly from a Base32 secret or otpauth:// URI
dial totp "JBSWY3DPEHPK3PXP"
```
