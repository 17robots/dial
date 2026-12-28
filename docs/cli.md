# CLI & HTTP API Reference

## Environment Variables

| Variable | Default | Description |
| :--- | :--- | :--- |
| `DIAL_ADDR` | `http://127.0.0.1:8200` | Dial server base URL (overrides `.dial.dcf` and `~/.config/dial/config.dcf`) |
| `DIAL_TOKEN` | *(none)* | Authentication token (overrides `~/.config/dial/config.dcf`; sent via `X-Vault-Token` / `Authorization: Bearer`) |
| `DIAL_CONFIG` | `~/.config/dial/config.dcf` | Path to saved CLI credentials file managed by `dial login` / `dial logout` |
| `DIAL_CACERT` | *(none)* | PEM CA certificate bundle trusted by the `dial` CLI for HTTPS servers |
| `DIAL_AUTO_UNSEAL_KEYFILE` | *(none)* | Path to 0600 keyfile for unattended reboot auto-unseal |
| `DIAL_AUTO_UNSEAL_TPM` | *(none)* | Set to `1` to auto-unseal via Linux TPM 2.0 (`/dev/tpmrm0`) |
| `DIAL_TPM_HANDLE` | `0x81000001` | `dial server` TPM persistent handle when `--tpm-handle` is not given |
| `DIAL_ROOT_TOKEN` | *(none)* | `dial server` root token when `--root-token` is not given; keeps it out of the process arguments |
| `DIAL_AUDIT_WEBHOOK` | *(none)* | `dial server` audit webhook URL when `--audit-webhook` is not given |
| `DIAL_KEY` | *(none)* | Hex `.env`/`.dcf` key for `dial encrypt`, `decrypt`, `run --file`, and `kv import` when neither `--key` nor `--key-file` is given |
| `DIAL_KEY_FILE` | *(none)* | File holding that key, used when `DIAL_KEY` is not set either |

## Commands

```text
dial server   [--port 8200] [--bind 127.0.0.1] [--dev] [--root-token TOK] [--audit-webhook URL] [--state PATH] [--ui | --no-ui] [--auto-unseal-keyfile P | --auto-unseal-tpm [--tpm-handle H]]
dial login    [SERVER_URL] [--token TOK | --value-env VAR | --value-file F|-] [--cacert PEM]
dial logout
dial whoami   [--json]
dial link     <namespace> [--server URL] [--cacert PEM]
dial init     [--shares 5] [--threshold min(3,shares)] [--server URL]
dial unseal   <share | --value-env VAR | --value-file F|-> [--server URL]
dial seal     [--server URL --token TOK]
dial status   [--server URL]
dial kv       set|get|list|versions|rm|import|export ...
dial run      [--ns prod | --file .env|f.dcf --key-file K] [--format auto|env|dcf] [--pass-token] -- <cmd...>
dial encrypt  <file> [--key HEX | --key-file PATH] [--format auto|env|dcf] [--full] [-i]
dial decrypt  <file> [--key HEX | --key-file PATH] [--format auto|env|dcf] [-i]
dial transit  list | create|encrypt|decrypt|rotate|rewrap|sign|verify|config <key> [value | --value-env VAR | --value-file F|-] [--raw]
dial pki      init [--cn NAME] [--force] | ca [--raw] | issue <cn> [--ttl S] [--sans a,b] | access-cert | certs | revoke <serial>
dial vault    list|add|get|rm ...
dial vault    add <title> <password | --value-env VAR | --value-file F|-> [--user U] [--url URL] [--totp S | --totp-env VAR | --totp-file F]
dial totp     <base32-or-otpauth-uri | --value-env VAR | --value-file F|->
dial gen      [length] [--no-symbols] [--hex]
dial token    create [--subject S] [--shared-subject] [--policies P] [--ttl SECS] | list | revoke <id>
dial audit    [--verify [--state PATH]]
dial self-update [VERSION] [--check] [--force]
dial completions <bash|zsh|fish>
dial version  (or --version, -V)
```

- `dial server --dev` starts an auto-unsealed local vault and enables the Web UI at `/ui` automatically (pass `--no-ui` to disable `/ui`).
- `dial help` lists every command. `dial <command> --help` (or `-h`, or `dial help <command>`) prints that command's usage and exits 0 without doing anything else: `dial server --help` opens no database and listens on no port, and client commands contact no server.
- Secret values can stay out of the process arguments, where `ps`, `/proc/<pid>/cmdline` and shell history would show them. Wherever a command takes a secret value (`kv set`, `transit encrypt|decrypt|rewrap`, `vault add`, `totp`, `unseal`), `--value-env VAR` reads it from the environment variable `VAR`, `--value-file F` reads it from the file `F`, and `--value-file -` reads it from stdin. `vault add` takes its TOTP secret the same way with `--totp-env` / `--totp-file`. One trailing newline (`\n` or `\r\n`) is dropped from file and stdin input; anything else is kept as is (unseal shares and TOTP secrets are also trimmed of surrounding whitespace). Giving a value both as an argument and with a flag, an unset or empty variable, and an empty or unreadable file are errors (exit 2), and nothing is sent. Input is limited to 1 MiB.

  ```bash
  read -rs DB_PASS && export DB_PASS
  dial kv set prod/db_pass --value-env DB_PASS
  dial kv set prod/tls_key --value-file ./tls.key
  printf '%s' "$STRIPE_KEY" | dial kv set prod/stripe --value-file -   # printf is a shell builtin: no process argv
  dial unseal --value-file ~/share-1.txt
  ```

  Other secrets already have a non-argv path: `--token` falls back to `DIAL_TOKEN`, `dial server --root-token` to `DIAL_ROOT_TOKEN`, and `dial encrypt|decrypt|run --key` to `--key-file`, `DIAL_KEY` or `DIAL_KEY_FILE`.
- `--ttl` and `--port` take whole numbers (seconds, a port up to 65535). Anything else, such as `--ttl 1h`, is an error (exit 2) and nothing is sent or started.
- `dial init` without `--threshold` asks for a threshold of `min(3, shares)`. The server answers `400` for a shares or threshold value out of range (`1 <= threshold <= shares <= 255`) and `409` only when the vault is already initialized.
- `dial pki init` refuses to replace an existing root CA unless `--force` is given. Certificates the old CA issued stop chaining.
- `dial run`, `dial kv` and `dial vault` URL-encode namespaces, paths and ids in query strings.

## Tokens & Policies

A token's `policies` is a comma-separated list. Each entry is one of:

| Entry | Grants |
| :--- | :--- |
| `admin` or `*` | Every capability on every path |
| `<cap>` | That capability on every path |
| `<cap>:<prefix>` | That capability on paths the prefix covers |

Capabilities: `read` and `write` (KV secrets, and the caller's own personal vault items through the path `vault`), `transit`, `pki` (issue, list and revoke certificates; access certificates only for the token itself), and `audit` (`/v1/audit`, `/v1/audit/verify`). Creating tokens, listing every KV namespace (`/v1/kv/list` without `ns`) and `/v1/pki/init` need `admin`. What each route allows beyond the capability (item ownership, access certificate subjects, the seal gate) is in [SECURITY.md](../SECURITY.md#access-control).

Subjects: `dial token create` without `--subject` gives the token a subject of its own, `tok-<id>`. Tokens that share a subject share that subject's personal vault items, so creating a token with a subject another active token already holds answers `409` unless you pass `--shared-subject` (`"shared_subject": true`).

Transit key names and personal vault item ids in URL paths are percent-decoded once, so `app:kek` and `app%3Akek` name the same key. A malformed escape (`%zz`, a truncated `%4`) answers `400`, as does a key name that decodes to contain `/` or a control character.

Paths: KV secrets are `<namespace>/<path>`, and listing a namespace checks `<namespace>/`. Transit keys are `transit/<key>`. In a `transit:` rule, a prefix without `transit/` gets it added, so `transit:app` means `transit:transit/app`.

A prefix matches only on a `/` boundary:

| Prefix | Covers | Does not cover |
| :--- | :--- | :--- |
| `prod` | `prod`, `prod/`, `prod/db` | `production-billing/key` |
| `prod/` | `prod/`, `prod/db` | `production/db` |
| `prod*` | `prod/db`, `production/db` (an explicit raw prefix) | |
| `*` | everything | |

So `read:prod` and `read:prod/` both work with `dial run --ns prod`, and `transit:app` covers the key `app` (and `app/...`) but not `app-admin-kek`. For a raw prefix match, add a `*` (`read:prod*`).

## Key HTTP Endpoints

| Method | Path | Purpose |
| :--- | :--- | :--- |
| `GET` | `/ui` | Embedded Web Console (KV, Personal Vault + 2FA, Transit KMS, PKI, Audit) |
| `GET` | `/v1/sys/health` | Health & seal status (always `200`; `initialized`, `sealed` and `unseal_progress` are in the body) |
| `POST` | `/v1/sys/init`, `/v1/sys/unseal`, `/v1/sys/seal` | Shamir GF(256) initialization & barrier seal/unseal |
| `GET` | `/v1/kv/get`, `/v1/kv/list`, `/v1/kv/versions` (`?ns=&path=&version=`) | Versioned KV v2 secrets |
| `POST` | `/v1/kv`, `/v1/kv/import`, `/v1/kv/delete` | Write, bulk-import `.env` (plaintext or SOPS-encrypted), and soft-delete KV secrets |
| `GET` | `/v1/transit/keys` | List transit keys |
| `POST` | `/v1/transit/keys/:name`, `/encrypt/:name`, `/decrypt/:name`, `/rewrap/:name`, `/sign/:name`, `/verify/:name`, `/keys/:name/rotate` | 100% Vault-compatible Transit KMS |
| `GET/POST` | `/v1/pki/ca`, `/v1/pki/init`, `/v1/pki/issue`, `/v1/pki/access-cert`, `/v1/pki/certs`, `/v1/pki/revoke` | Internal Ed25519 X.509 v3 PKI CA & Door access certs |
| `GET/POST` | `/v1/auth/tokens`, `/v1/auth/token/create`, `/v1/auth/token/revoke` | Tokens (`admin`) |
| `GET/POST/DELETE` | `/v1/vault/items` | Personal Passwords + RFC 6238 TOTP Vault |
| `GET` | `/v1/audit`, `/v1/audit/verify` | Tamper-evident keyed audit chain & verifier (`admin` or `audit`) |
| `GET` | `/v1/auth/token/lookup-self` | Who the presented token is (any valid token) |
| `GET` | `/metrics` | Prometheus gauges |

While the vault is sealed most endpoints answer `503`; see the [seal gate](../SECURITY.md#access-control).
