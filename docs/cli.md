# CLI & HTTP API Reference

## Environment Variables

| Variable | Default | Description |
| :--- | :--- | :--- |
| `DIAL_ADDR` | `http://127.0.0.1:8200` | Dial server base URL |
| `DIAL_TOKEN` | *(none)* | Authentication token (sent via `X-Vault-Token` / `Authorization: Bearer`) |
| `DIAL_AUTO_UNSEAL_KEYFILE` | *(none)* | Path to 0600 keyfile for unattended reboot auto-unseal |
| `DIAL_AUTO_UNSEAL_TPM` | *(none)* | Set to `1` to auto-unseal via Linux TPM 2.0 (`/dev/tpmrm0`) |

## Commands

```text
dial server   [--port 8200] [--bind 127.0.0.1] [--dev] [--root-token TOK] [--state PATH] [--ui] [--auto-unseal-keyfile P | --auto-unseal-tpm]
dial init     [--shares 5] [--threshold 3] [--server URL]
dial unseal   <share> [--server URL]
dial seal     [--server URL --token TOK]
dial status   [--server URL]
dial kv       set|get|list|rm <ns/path> [value] [--ttl SECS]
dial run      [--ns prod | --file f.dcf --key-file K] -- <cmd...>
dial encrypt  <file.dcf> [--key HEX | --key-file PATH] [-i]
dial decrypt  <file.dcf> [--key HEX | --key-file PATH] [-i]
dial transit  create|encrypt|decrypt|rotate|rewrap <key> [value]
dial pki      init|ca|issue|certs|revoke ...
dial vault    list|add|get|rm ...
dial totp     <base32-or-otpauth-uri>
dial gen      [length] [--no-symbols] [--hex]
dial token    create|list|revoke ...
dial audit    [--verify]
```

## Key HTTP Endpoints

| Method | Path | Purpose |
| :--- | :--- | :--- |
| `GET` | `/ui` | Embedded Web Console (KV, Personal Vault + 2FA, Transit KMS, PKI, Audit) |
| `GET` | `/v1/sys/health` | Health & seal status (200 unsealed, 503 sealed) |
| `POST` | `/v1/sys/init`, `/v1/sys/unseal`, `/v1/sys/seal` | Shamir GF(256) initialization & barrier seal/unseal |
| `GET/POST/DELETE` | `/v1/secret/data/:ns/:key` | Versioned KV v2 secrets |
| `POST` | `/v1/transit/keys/:name`, `/encrypt/:name`, `/decrypt/:name`, `/rewrap/:name`, `/keys/:name/rotate` | 100% Vault-compatible Transit KMS |
| `GET/POST` | `/v1/pki/ca`, `/v1/pki/init`, `/v1/pki/issue`, `/v1/pki/access-cert` | Internal Ed25519 X.509 v3 PKI CA & Door access certs |
| `GET/POST/DELETE` | `/v1/vault/items` | Personal Passwords + RFC 6238 TOTP Vault |
| `GET` | `/v1/audit`, `/v1/audit/verify` | Tamper-evident SHA-256 audit chain & verifier |
