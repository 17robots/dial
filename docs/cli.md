# CLI & HTTP API Reference

## Environment Variables

| Variable | Default | Description |
| :--- | :--- | :--- |
| `DIAL_ADDR` | `http://127.0.0.1:8200` | Dial server base URL |
| `DIAL_TOKEN` | *(none)* | Authentication token (sent via `X-Vault-Token` / `Authorization: Bearer`) |
| `DIAL_AUTO_UNSEAL_KEYFILE` | *(none)* | Path to 0600 keyfile for unattended reboot auto-unseal |
| `DIAL_AUTO_UNSEAL_TPM` | *(none)* | Set to `1` to auto-unseal via Linux TPM 2.0 (`/dev/tpmrm0`) |
| `DIAL_ROOT_TOKEN` | *(none)* | `dial server` root token when `--root-token` is not given; keeps it out of the process arguments |
| `DIAL_AUDIT_WEBHOOK` | *(none)* | `dial server` audit webhook URL when `--audit-webhook` is not given |

## Commands

```text
dial server   [--port 8200] [--bind 127.0.0.1] [--dev] [--root-token TOK] [--audit-webhook URL] [--state PATH] [--ui] [--auto-unseal-keyfile P | --auto-unseal-tpm]
dial init     [--shares 5] [--threshold min(3,shares)] [--server URL]
dial unseal   <share> [--server URL]
dial seal     [--server URL --token TOK]
dial status   [--server URL]
dial kv       set|get|list|rm <ns/path> [value] [--ttl SECS]
dial run      [--ns prod | --file f.dcf --key-file K] -- <cmd...>
dial encrypt  <file.dcf> [--key HEX | --key-file PATH] [-i]
dial decrypt  <file.dcf> [--key HEX | --key-file PATH] [-i]
dial transit  create|encrypt|decrypt|rotate|rewrap <key> [value]
dial pki      init [--cn NAME] [--force] | ca | issue | certs | revoke ...
dial vault    list|add|get|rm ...
dial totp     <base32-or-otpauth-uri>
dial gen      [length] [--no-symbols] [--hex]
dial token    create [--subject S] [--shared-subject] [--policies P] [--ttl SECS] | list | revoke <id>
dial audit    [--verify [--state PATH]]
```

- `dial init` without `--threshold` asks for a threshold of `min(3, shares)`. The server answers `400` for a shares or threshold value out of range (`1 <= threshold <= shares <= 255`) and `409` only when the vault is already initialized.
- `dial pki init` refuses to replace an existing root CA unless `--force` is given. Certificates the old CA issued stop chaining.
- `dial audit --verify --state PATH` checks a database file directly, even while the vault is sealed. It checks structure only; see [SECURITY.md](../SECURITY.md#versioned-formats).
- `dial run`, `dial kv` and `dial vault` URL-encode namespaces, paths and ids in query strings.

## Tokens & Policies

A token's `policies` is a comma-separated list. Each entry is one of:

| Entry | Grants |
| :--- | :--- |
| `admin` or `*` | Every capability on every path |
| `<cap>` | That capability on every path |
| `<cap>:<prefix>` | That capability on paths the prefix covers |

Capabilities: `read` and `write` (KV secrets, and the caller's own personal vault items through the path `vault`), `transit`, `pki` (issue, list and revoke certificates), and `audit` (`/v1/audit`, `/v1/audit/verify`). Creating tokens, listing every KV namespace (`/v1/kv/list` without `ns`) and `/v1/pki/init` need `admin`.

`pki` lets a token issue Door access certificates (`/v1/pki/access-cert`) only for its own subject and principal; `admin` may issue them for any subject.

Subjects: `dial token create` without `--subject` gives the token a subject of its own, `tok-<id>`. Tokens that share a subject share that subject's personal vault items, so creating a token with a subject another active token already holds answers `409` unless you pass `--shared-subject` (`"shared_subject": true`). A token with an empty subject owns no personal vault items and gets `403` there.

Transit key names and personal vault item ids in URL paths are percent-decoded once, so `app:kek` and `app%3Akek` name the same key. A malformed escape (`%zz`, a truncated `%4`) answers `400`, as does a key name that decodes to contain `/` or a control character.

Paths: KV secrets are `<namespace>/<path>`, and listing a namespace checks `<namespace>/`. Transit keys are `transit/<key>`. In a `transit:` rule, a prefix without `transit/` gets it added, so `transit:app` means `transit:transit/app`.

A prefix matches only on a `/` boundary:

| Prefix | Covers | Does not cover |
| :--- | :--- | :--- |
| `prod` | `prod`, `prod/`, `prod/db` | `production-billing/key` |
| `prod/` | `prod/`, `prod/db` | `production/db` |
| `prod*` | `prod/db`, `production/db` (an explicit raw prefix) | |
| `*` | everything | |

So `read:prod` and `read:prod/` both work with `dial run --ns prod`, and `transit:app` covers the key `app` but not `app-admin-kek`. Before this release a prefix matched any path that merely started with it. If a token relied on that, add a `*` (`read:prod*`) or list each prefix.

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
| `GET` | `/v1/audit`, `/v1/audit/verify` | Tamper-evident keyed audit chain & verifier (`admin` or `audit`) |
| `GET` | `/v1/auth/token/lookup-self` | Who the presented token is (any valid token) |
| `GET` | `/metrics` | Prometheus gauges |

While the vault is sealed, every endpoint except `/v1/sys/health`, `/v1/sys/init`, `/v1/sys/unseal` and `/v1/sys/seal` answers `503`.
