#!/usr/bin/env bash
# Live end-to-end checks against a real `dial server`, grouped by feature.
# Usage: scripts/smoke.sh [path/to/dial]
# Runs under macOS bash 3.2 and BSD tools; every port is picked free, so runs can overlap.
set -euo pipefail
# Name the line of any unexpected failure at the top level (set -e alone exits silently).
trap 'echo "smoke: stopped at line $LINENO: $BASH_COMMAND" >&2' ERR

DIAL_BIN="${1:-./build/dial}"
TMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/dial-smoke.XXXXXX")"
# Servers this script started; cleanup stops whichever are still running.
SERVER_PIDS=""

cleanup() {
  for p in $SERVER_PIDS; do kill "$p" 2>/dev/null || true; wait "$p" 2>/dev/null || true; done
  chmod -R u+rwx "$TMP_DIR" 2>/dev/null || true
  rm -rf "$TMP_DIR"
}
trap cleanup EXIT

# --- helpers ---------------------------------------------------------------

fail() { echo "[FAIL] $*" >&2; exit 1; }
pass() { echo "[PASS] $*"; }

# jpath JSON KEY... prints the value at that path (list indexes are numbers).
jpath() { python3 -c 'import json,sys
d=json.loads(sys.argv[1])
for k in sys.argv[2:]: d=d[int(k)] if isinstance(d,list) else d[k]
print(d)' "$@"; }
b64d() { python3 -c 'import base64,sys; print(base64.b64decode(sys.argv[1]).decode())' "$1"; }
sha256_of() { python3 -c 'import hashlib,sys; print(hashlib.sha256(open(sys.argv[1],"rb").read()).hexdigest())' "$1"; }
file_mode() { stat -c '%a' "$1" 2>/dev/null || stat -f '%Lp' "$1"; }
# wait_up CMD...: retry CMD for up to 15 seconds; fails when it never succeeds.
wait_up() { for _ in $(seq 1 150); do if "$@" >/dev/null 2>&1; then return 0; fi; sleep 0.1; done; return 1; }
stop() { kill "$1" 2>/dev/null || true; wait "$1" 2>/dev/null || true; }
# free_ports N: N distinct TCP ports that are free on 127.0.0.1 (held together while chosen).
free_ports() { python3 -c 'import socket,sys
ss=[socket.socket() for _ in range(int(sys.argv[1]))]
for s in ss: s.bind(("127.0.0.1", 0))
print(" ".join(str(s.getsockname()[1]) for s in ss))' "$1"; }
# start_server LOG PORT ARGS...: `dial server` on PORT in the background (SERVER_PID), once it
# answers its health check.
start_server() {
  local log="$1" port="$2"
  shift 2
  "$DIAL_BIN" server --port "$port" "$@" >"$log" 2>&1 &
  SERVER_PID=$!
  SERVER_PIDS="$SERVER_PIDS $SERVER_PID"
  wait_up curl -s -o /dev/null "http://127.0.0.1:$port/v1/sys/health" || fail "dial server on port $port did not start: $(cat "$log")"
  kill -0 "$SERVER_PID" 2>/dev/null || fail "dial server on port $port exited: $(cat "$log")"
}

# code METHOD PATH TOKEN [JSON] prints the HTTP status and leaves the body in $TMP_DIR/resp.
code() {
  local args=(-s -o "$TMP_DIR/resp" -w '%{http_code}' -X "$1")
  if [[ -n "$3" ]]; then args+=(-H "X-Vault-Token: $3"); fi
  if [[ -n "${4:-}" ]]; then args+=(-H 'Content-Type: application/json' --data "$4"); fi
  curl "${args[@]}" "$DIAL_ADDR$2"
}
expect_code() {
  local want="$1"; shift
  local got
  got="$(code "$@")"
  [[ "$got" == "$want" ]] || fail "$* -> HTTP $got, want $want: $(cat "$TMP_DIR/resp")"
}
jget() { jpath "$(cat "$TMP_DIR/resp")" "$@"; }
mint() {
  expect_code 200 POST /v1/auth/token/create "$DIAL_TOKEN" "{\"subject\":\"$1\",\"policies\":\"$2\"}"
  jget token
}

read -r PORT INIT_PORT AU_PORT <<<"$(free_ports 3)"
start_server "$TMP_DIR/srv.log" "$PORT" --state "$TMP_DIR/vault.db" --ui
export DIAL_ADDR="http://127.0.0.1:$PORT"

# --- seal and unseal -------------------------------------------------------

# Init with 5 shares and threshold 3, seal, and unseal with 3 shares given three ways.
INIT_JSON="$("$DIAL_BIN" init --shares 5 --threshold 3)"
DIAL_TOKEN="$(jpath "$INIT_JSON" root_token)"
export DIAL_TOKEN
S1="$(jpath "$INIT_JSON" shares 0)"
S3="$(jpath "$INIT_JSON" shares 2)"
S5="$(jpath "$INIT_JSON" shares 4)"
"$DIAL_BIN" seal >/dev/null
"$DIAL_BIN" unseal "$S1" >/dev/null
SMOKE_SHARE="$S3" "$DIAL_BIN" unseal --value-env SMOKE_SHARE | grep '"unseal_progress":2' >/dev/null
printf '%s\n' "$S5" | "$DIAL_BIN" unseal --value-file - | grep '"sealed":false' >/dev/null
pass "Shamir 5-of-3 init -> seal -> unseal (argv, --value-env, --value-file -)"

# --- KV and dial run -------------------------------------------------------

"$DIAL_BIN" kv set prod/api_secret "top-secret-42" >/dev/null
[[ "$("$DIAL_BIN" kv get prod/api_secret)" == "top-secret-42" ]] || fail "kv get"
CUSTOM_INHERITED_VAR="kept-42" "$DIAL_BIN" run --ns prod -- env > "$TMP_DIR/run.env"
grep '^API_SECRET=top-secret-42$' "$TMP_DIR/run.env" >/dev/null || fail "dial run missing injected secret"
grep '^CUSTOM_INHERITED_VAR=kept-42$' "$TMP_DIR/run.env" >/dev/null || fail "dial run dropped parent env var"
if grep '^DIAL_TOKEN=' "$TMP_DIR/run.env" >/dev/null; then fail "dial run leaked DIAL_TOKEN into child"; fi
pass "KV v2 + dial run env injection (inherits user env, strips DIAL_TOKEN)"

# --- secret values outside argv: --value-env, --value-file, --value-file - ---

SMOKE_KV_VALUE="from-env-42" "$DIAL_BIN" kv set argv/env_secret --value-env SMOKE_KV_VALUE >/dev/null
[[ "$("$DIAL_BIN" kv get argv/env_secret)" == "from-env-42" ]] || fail "kv set --value-env"
printf 'from-file-42\n' > "$TMP_DIR/kv_value"
"$DIAL_BIN" kv set argv/file_secret --value-file "$TMP_DIR/kv_value" --ttl 3600 >/dev/null
[[ "$("$DIAL_BIN" kv get argv/file_secret)" == "from-file-42" ]] || fail "kv set --value-file"
printf 'from-stdin-42' | "$DIAL_BIN" kv set argv/stdin_secret --value-file - >/dev/null
[[ "$("$DIAL_BIN" kv get argv/stdin_secret)" == "from-stdin-42" ]] || fail "kv set --value-file -"
if "$DIAL_BIN" kv set argv/unset --value-env SMOKE_SURELY_UNSET_VAR >/dev/null 2>&1; then fail "kv set accepted an unset variable"; fi
if SMOKE_KV_VALUE=x "$DIAL_BIN" kv set argv/both "v" --value-env SMOKE_KV_VALUE >/dev/null 2>&1; then fail "kv set accepted a value and --value-env"; fi
if "$DIAL_BIN" kv get argv/unset >/dev/null 2>&1 || "$DIAL_BIN" kv get argv/both >/dev/null 2>&1; then fail "a refused kv set stored something"; fi
"$DIAL_BIN" transit create argv-kek >/dev/null
CT_ENV="$(jpath "$(SMOKE_PT="hello-env-kms" "$DIAL_BIN" transit encrypt argv-kek --value-env SMOKE_PT)" data ciphertext)"
PT_ENV="$(jpath "$(printf '%s' "$CT_ENV" | "$DIAL_BIN" transit decrypt argv-kek --value-file -)" data plaintext)"
[[ "$(b64d "$PT_ENV")" == "hello-env-kms" ]] || fail "transit --value-env/--value-file"
printf 'vault-pw-42\n' > "$TMP_DIR/vault_pw"
VADD="$(SMOKE_TOTP="GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ" "$DIAL_BIN" vault add "ArgvItem" --value-file "$TMP_DIR/vault_pw" --user bob --totp-env SMOKE_TOTP)"
VREV="$("$DIAL_BIN" vault get "$(jpath "$VADD" id)")"
python3 -c 'import json,sys; d=json.loads(sys.argv[1]); assert d["secret"]=="vault-pw-42", d; assert len(d["totp_code"])==6, d' "$VREV" || fail "vault add --value-file/--totp-env: $VREV"
SMOKE_TOTP="GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ" "$DIAL_BIN" totp --value-env SMOKE_TOTP | grep '^[0-9]\{6\} ' >/dev/null || fail "totp --value-env"
# --value-env=VAR (= syntax) reads the env var rather than treating the flag as a literal secret.
TOTP_EQ="$(SMOKE_TOTP="GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ" "$DIAL_BIN" totp --value-env=SMOKE_TOTP | awk '{print $1}')"
TOTP_SP="$(SMOKE_TOTP="GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ" "$DIAL_BIN" totp --value-env SMOKE_TOTP | awk '{print $1}')"
[[ "$TOTP_EQ" == "$TOTP_SP" ]] || fail "totp --value-env=VAR ($TOTP_EQ) != --value-env VAR ($TOTP_SP)"
[[ "$(printf '%s' "$("$DIAL_BIN" gen --no-symbols 32)" | wc -c | tr -d ' ')" == "32" ]] || fail "dial gen --no-symbols 32"
pass "kv/transit/vault/totp secrets via --value-env and --value-file (file and stdin)"

# --- help ------------------------------------------------------------------

# Every subcommand answers --help/-h with usage, exit 0 and no side effects.
HELP_DIR="$TMP_DIR/help"
mkdir -p "$HELP_DIR"
DIAL_HELP="$(cd "$(dirname "$DIAL_BIN")" && pwd)/$(basename "$DIAL_BIN")"
HELP_CMDS="$("$DIAL_BIN" help | sed -n 's/^  dial \([a-z-]*\).*/\1/p' | sort -u) kv_set kv_get transit_encrypt vault_add pki_issue token_create audit_--verify"
for c in $HELP_CMDS; do
  for flag in --help -h; do
    # Empty directory, empty HOME, no server address: nothing may be created, nothing may listen.
    IFS=_ read -r -a words <<<"$c"
    ( cd "$HELP_DIR" && HOME="$HELP_DIR" DIAL_ADDR="http://127.0.0.1:9" exec "$DIAL_HELP" "${words[@]}" "$flag" ) >"$TMP_DIR/help.out" 2>&1 &
    pid=$!
    n=0
    while kill -0 "$pid" 2>/dev/null && [ "$n" -lt 50 ]; do sleep 0.1; n=$((n + 1)); done
    if kill -0 "$pid" 2>/dev/null; then
      kill "$pid" 2>/dev/null || true
      fail "dial $c $flag did not exit (it started something)"
    fi
    rc=0; wait "$pid" || rc=$?
    [ "$rc" -eq 0 ] || fail "dial $c $flag exited $rc: $(cat "$TMP_DIR/help.out")"
    grep -i 'usage' "$TMP_DIR/help.out" >/dev/null || fail "dial $c $flag printed no usage: $(cat "$TMP_DIR/help.out")"
    [ -z "$(ls -A "$HELP_DIR")" ] || fail "dial $c $flag created files: $(ls -A "$HELP_DIR")"
  done
done
pass "every subcommand prints usage on --help/-h without side effects"

# --- transit KMS -----------------------------------------------------------

# Vault-compatible encrypt -> rotate -> rewrap -> decrypt.
"$DIAL_BIN" transit create desk-kek >/dev/null
CT1="$(jpath "$("$DIAL_BIN" transit encrypt desk-kek "hello-kms")" data ciphertext)"
CT_RAW="$("$DIAL_BIN" transit encrypt desk-kek "hello-raw" --raw)"
[[ "$("$DIAL_BIN" transit decrypt desk-kek "$CT_RAW" --raw)" == "hello-raw" ]] || fail "transit --raw round trip"
"$DIAL_BIN" transit rotate desk-kek >/dev/null
CT2="$(jpath "$("$DIAL_BIN" transit rewrap desk-kek "$CT1")" data ciphertext)"
echo "$CT2" | grep '^vault:v2:' >/dev/null
[[ "$(b64d "$(jpath "$("$DIAL_BIN" transit decrypt desk-kek "$CT2")" data plaintext)")" == "hello-kms" ]] || fail "transit rewrap round trip"
pass "Vault-compatible Transit KMS encrypt/rotate/rewrap/decrypt"

# --- PKI, personal vault, TOTP, audit, SOPS (CLI) --------------------------

"$DIAL_BIN" pki init --cn "Smoke Root CA" >/dev/null
"$DIAL_BIN" pki ca --raw | grep '^-----BEGIN CERTIFICATE-----' >/dev/null || fail "pki ca --raw"
ISSUED_JSON="$("$DIAL_BIN" pki issue api.home.arpa --ttl 3600 --sans api.home.arpa,127.0.0.1)"
echo "$ISSUED_JSON" | grep "BEGIN CERTIFICATE" >/dev/null
ISSUED_SER="$(jpath "$ISSUED_JSON" serial)"
"$DIAL_BIN" pki revoke "$ISSUED_SER" | grep '"ok":true' >/dev/null || fail "dial pki revoke"
"$DIAL_BIN" vault add "GitHub" "super-pass" --user "alice" --totp "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ" >/dev/null
"$DIAL_BIN" vault list | grep '"totp_code"' >/dev/null
"$DIAL_BIN" audit --verify | grep '"ok":true' >/dev/null
pass "PKI CA + Personal Password/TOTP Vault + Audit Hash Chain"

KEY_HEX="$(python3 -c 'import secrets; print(secrets.token_hex(32))')"
printf 'db_pass = "my-prod-pass"\n' > "$TMP_DIR/sec.dcf"
"$DIAL_BIN" encrypt "$TMP_DIR/sec.dcf" --key "$KEY_HEX" -i >/dev/null
grep -q 'ENC\[dial-v1:' "$TMP_DIR/sec.dcf"
"$DIAL_BIN" decrypt "$TMP_DIR/sec.dcf" --key "$KEY_HEX" -i >/dev/null
grep -q 'my-prod-pass' "$TMP_DIR/sec.dcf"
# encrypt, decrypt and run --file take the key from DIAL_KEY or DIAL_KEY_FILE alike.
printf '%s\n' "$KEY_HEX" > "$TMP_DIR/dcf.key"
DIAL_KEY_FILE="$TMP_DIR/dcf.key" "$DIAL_BIN" encrypt "$TMP_DIR/sec.dcf" -i >/dev/null
grep -q 'ENC\[dial-v1:' "$TMP_DIR/sec.dcf"
DIAL_KEY="$KEY_HEX" "$DIAL_BIN" run --file "$TMP_DIR/sec.dcf" -- env | grep '^DB_PASS=my-prod-pass$' >/dev/null
DIAL_KEY="$KEY_HEX" "$DIAL_BIN" decrypt "$TMP_DIR/sec.dcf" | grep -q 'my-prod-pass'
pass "SOPS-style Git-safe DCF encrypt/decrypt; --key, DIAL_KEY and DIAL_KEY_FILE"

# Full .env support: SOPS encrypt/decrypt, dial run --file .env, kv import (plain + encrypted) and kv export.
cat > "$TMP_DIR/.env.prod" <<'EOF'
# prod secrets
DATABASE_URL=postgres://app:secret@db.internal:5432/app
export STRIPE_KEY='sk_live_env_99'
MSG="hello world #1"
EOF
"$DIAL_BIN" encrypt "$TMP_DIR/.env.prod" --key "$KEY_HEX" -i >/dev/null
grep -q 'ENC\[dial-v1:' "$TMP_DIR/.env.prod"
if grep -q 'sk_live_env_99' "$TMP_DIR/.env.prod"; then fail ".env encrypt left value plaintext"; fi
if grep -q 'postgres://' "$TMP_DIR/.env.prod"; then fail ".env encrypt left unquoted URL plaintext"; fi
DIAL_KEY="$KEY_HEX" "$DIAL_BIN" run --file "$TMP_DIR/.env.prod" -- env | grep '^DATABASE_URL=postgres://app:secret@db.internal:5432/app$' >/dev/null
DIAL_KEY="$KEY_HEX" "$DIAL_BIN" run --file "$TMP_DIR/.env.prod" -- env | grep '^STRIPE_KEY=sk_live_env_99$' >/dev/null
DIAL_KEY="$KEY_HEX" "$DIAL_BIN" run --file "$TMP_DIR/.env.prod" -- env | grep '^MSG=hello world #1$' >/dev/null
DIAL_KEY="$KEY_HEX" "$DIAL_BIN" kv import "$TMP_DIR/.env.prod" --ns envsmoke >/dev/null
[[ "$("$DIAL_BIN" kv get envsmoke/STRIPE_KEY)" == "sk_live_env_99" ]] || fail "kv import encrypted .env"
"$DIAL_BIN" kv export envsmoke --out "$TMP_DIR/exported.env" >/dev/null
grep -q '^STRIPE_KEY=sk_live_env_99$' "$TMP_DIR/exported.env"
grep -q '^MSG="hello world #1"$' "$TMP_DIR/exported.env"
# Whole-file (--full) encryption hides keys and comments and auto-decrypts everywhere.
printf '# hidden comment\nSECRET_KEY=full_secret_42\n' > "$TMP_DIR/.env.full"
"$DIAL_BIN" encrypt "$TMP_DIR/.env.full" --full --key "$KEY_HEX" -i >/dev/null
grep -q '^ENC\[dial-file-v1:' "$TMP_DIR/.env.full"
if grep -q 'SECRET_KEY' "$TMP_DIR/.env.full"; then fail "--full encrypt leaked key name"; fi
if grep -q 'hidden comment' "$TMP_DIR/.env.full"; then fail "--full encrypt leaked comment"; fi
DIAL_KEY="$KEY_HEX" "$DIAL_BIN" run --file "$TMP_DIR/.env.full" -- env | grep '^SECRET_KEY=full_secret_42$' >/dev/null
DIAL_KEY="$KEY_HEX" "$DIAL_BIN" kv import "$TMP_DIR/.env.full" --ns envfull >/dev/null
[[ "$("$DIAL_BIN" kv get envfull/SECRET_KEY)" == "full_secret_42" ]] || fail "kv import --full encrypted .env"
DIAL_KEY="$KEY_HEX" "$DIAL_BIN" decrypt "$TMP_DIR/.env.full" | grep -q '^SECRET_KEY=full_secret_42$'
pass "Full .env support: value-only & --full encrypt/decrypt, dial run --file .env, kv import & kv export"

# dial login + dial whoami + dial link (.dial.dcf) + zero-flag dial run + cross-server token protection.
DIAL_ABS="$(cd "$(dirname "$DIAL_BIN")" && pwd)/$(basename "$DIAL_BIN")"
mkdir -p "$TMP_DIR/linked-repo/sub"
CFG_PATH="$TMP_DIR/user-cfg/config.dcf"
env -u DIAL_ADDR -u DIAL_TOKEN DIAL_CONFIG="$CFG_PATH" "$DIAL_ABS" login "$DIAL_ADDR" --token "$DIAL_TOKEN" >/dev/null
[[ "$(stat -c %a "$CFG_PATH" 2>/dev/null || stat -f %Lp "$CFG_PATH")" == "600" ]] || fail "dial login config must be 0600"
(cd "$TMP_DIR/linked-repo" && env -u DIAL_ADDR -u DIAL_TOKEN DIAL_CONFIG="$CFG_PATH" "$DIAL_ABS" link envsmoke >/dev/null)
grep -q 'namespace = "envsmoke"' "$TMP_DIR/linked-repo/.dial.dcf"
(cd "$TMP_DIR/linked-repo/sub" && env -u DIAL_ADDR -u DIAL_TOKEN DIAL_CONFIG="$CFG_PATH" "$DIAL_ABS" whoami | grep -q 'namespace: envsmoke')
(cd "$TMP_DIR/linked-repo/sub" && env -u DIAL_ADDR -u DIAL_TOKEN DIAL_CONFIG="$CFG_PATH" "$DIAL_ABS" run -- env | grep -q '^STRIPE_KEY=sk_live_env_99$')
# Saved token must NOT be sent to a different --server URL.
if env -u DIAL_ADDR -u DIAL_TOKEN DIAL_CONFIG="$CFG_PATH" "$DIAL_ABS" whoami --server "http://127.0.0.1:1" >/dev/null 2>&1; then
  fail "dial whoami sent saved token to a different server"
fi
env -u DIAL_ADDR -u DIAL_TOKEN DIAL_CONFIG="$CFG_PATH" "$DIAL_ABS" logout >/dev/null
[[ ! -e "$CFG_PATH" ]] || fail "dial logout did not remove config file"
pass "dial login (0600), dial link (.dial.dcf), zero-flag dial run, cross-server token isolation & logout"

# --- policies --------------------------------------------------------------

# Prefixes stop at path boundaries; KV list is scoped to the namespace asked for.
"$DIAL_BIN" kv set production-billing/stripe "sk-billing" >/dev/null
PROD_TOK="$(mint prod-reader 'read:prod')"
expect_code 401 GET '/v1/kv/get?ns=prod&path=api_secret' ""
expect_code 401 GET '/v1/kv/get?ns=prod&path=api_secret' "dlt1.invalid"
expect_code 401 GET /metrics ""
expect_code 200 GET /metrics "$DIAL_TOKEN"
expect_code 200 GET '/v1/kv/get?ns=prod&path=api_secret' "$PROD_TOK"
expect_code 403 GET '/v1/kv/get?ns=production-billing&path=stripe' "$PROD_TOK"
expect_code 403 GET '/v1/kv/list' "$PROD_TOK"
expect_code 403 GET '/v1/kv/list?ns=production-billing' "$PROD_TOK"
DIAL_TOKEN="$(mint prod-runner 'read:prod/')" "$DIAL_BIN" run --ns prod -- env | grep 'API_SECRET=top-secret-42' >/dev/null
"$DIAL_BIN" transit create app >/dev/null
"$DIAL_BIN" transit create app-admin-kek >/dev/null
APP_TOK="$(mint app 'transit:app')"
expect_code 200 POST /v1/transit/encrypt/app "$APP_TOK" '{"plaintext":"aGk="}'
expect_code 403 POST /v1/transit/encrypt/app-admin-kek "$APP_TOK" '{"plaintext":"aGk="}'
pass "policy prefixes end at '/' boundaries; transit paths are namespaced; KV list scoped (401 vs 403)"

# Personal vault items belong to their owner; the audit log needs the audit capability.
ALICE="$(mint alice 'read,write')"
BOB="$(mint bob 'read,write')"
expect_code 200 POST /v1/vault/items "$ALICE" '{"title":"Bank","secret":"alice-pw"}'
ITEM="$(jget id)"
expect_code 404 GET "/v1/vault/items/$ITEM/reveal" "$BOB"
expect_code 403 POST /v1/vault/items "$BOB" "{\"id\":\"$ITEM\",\"title\":\"mine\",\"secret\":\"bob\"}"
expect_code 404 DELETE "/v1/vault/items/$ITEM" "$BOB"
code GET /v1/vault/items "$BOB" >/dev/null
if grep "$ITEM" "$TMP_DIR/resp" >/dev/null; then fail "bob's list shows alice's item"; fi
expect_code 200 GET "/v1/vault/items/$ITEM/reveal" "$ALICE"
jget secret | grep '^alice-pw$' >/dev/null
expect_code 403 GET /v1/audit "$BOB"
expect_code 403 GET /v1/audit/verify "$BOB"
AUD_TOK="$(mint auditor 'audit')"
expect_code 200 GET /v1/audit "$AUD_TOK"
expect_code 200 GET /v1/audit/verify "$AUD_TOK"
jget mode | grep '^full$' >/dev/null
pass "personal vault items are owner-scoped; audit log needs admin or audit"

# Token subjects: none given means a subject of its own; reusing an active one needs
# shared_subject; an empty subject owns no personal vault items (it is never root).
"$DIAL_BIN" token create --policies 'read,write' > "$TMP_DIR/resp"
jget subject | grep '^tok-tok_' >/dev/null
OWN_TOK="$(jget token)"
expect_code 200 GET /v1/vault/items "$OWN_TOK"
python3 -c 'import json,sys; assert json.load(open(sys.argv[1]))["items"] == []' "$TMP_DIR/resp"
expect_code 409 POST /v1/auth/token/create "$DIAL_TOKEN" '{"subject":"alice","policies":"read"}'
expect_code 200 POST /v1/auth/token/create "$DIAL_TOKEN" '{"subject":"alice","policies":"read","shared_subject":true}'
ALICE2="$(jget token)"
expect_code 200 GET "/v1/vault/items/$ITEM/reveal" "$ALICE2"
python3 -c 'import hashlib,sqlite3,sys,time; c=sqlite3.connect(sys.argv[1], timeout=10); c.execute("INSERT INTO tokens (id, subject, policies, token_hash, created_at) VALUES (?, ?, ?, ?, ?)", ("tok_nosubj", "", "read,write", hashlib.sha256(b"dlt1.nosubj").hexdigest(), int(time.time()))); c.commit()' "$TMP_DIR/vault.db"
expect_code 403 GET /v1/vault/items 'dlt1.nosubj'
expect_code 403 POST /v1/vault/items 'dlt1.nosubj' '{"title":"x","secret":"y"}'
expect_code 403 GET "/v1/vault/items/$ITEM/reveal" 'dlt1.nosubj'
pass "token subjects are unique unless shared_subject; an empty subject owns nothing"

# --- PKI rules -------------------------------------------------------------

# PKI init needs admin and an explicit force to replace a CA; far-future dates are valid DER.
PKI_TOK="$(mint pki-only 'pki')"
expect_code 403 POST /v1/pki/init "$PKI_TOK" '{"common_name":"Evil CA","force":true}'
expect_code 409 POST /v1/pki/init "$DIAL_TOKEN" '{"common_name":"Second CA"}'
expect_code 400 POST /v1/pki/init "$DIAL_TOKEN" '{"common_name":"Bad","ttl_days":-1,"force":true}'
expect_code 200 POST /v1/pki/init "$DIAL_TOKEN" '{"common_name":"Long Root CA","ttl_days":14600,"force":true}'
jget cert_pem > "$TMP_DIR/ca.pem"
expect_code 400 POST /v1/pki/issue "$DIAL_TOKEN" '{"common_name":"x.home.arpa","ttl_secs":-5}'
expect_code 400 POST /v1/pki/issue "$DIAL_TOKEN" '{"common_name":"x.home.arpa","ttl_secs":9223372036854775807}'
expect_code 200 POST /v1/pki/issue "$DIAL_TOKEN" '{"common_name":"x.home.arpa","ttl_secs":3600}'
jget cert_pem > "$TMP_DIR/leaf.pem"
if command -v openssl >/dev/null 2>&1; then
  NOT_AFTER="$(openssl x509 -noout -enddate -in "$TMP_DIR/ca.pem")"
  YEAR="$(echo "$NOT_AFTER" | awk '{print $(NF-1)}')"
  [[ "$YEAR" -ge 2050 ]] || fail "CA notAfter not past 2050: $NOT_AFTER"
  openssl verify -CAfile "$TMP_DIR/ca.pem" "$TMP_DIR/leaf.pem" | grep ': OK' >/dev/null
fi
pass "PKI init needs admin + force; notAfter >= 2050 is GeneralizedTime and verifies"

# A pki token issues Door access certs only for its own subject and principal; admin for anyone.
expect_code 403 POST /v1/pki/access-cert "$PKI_TOK" '{"subject":"root"}'
expect_code 403 POST /v1/pki/access-cert "$PKI_TOK" '{"principal":"root"}'
expect_code 403 POST /v1/pki/access-cert "$PKI_TOK" '{"targets":["*"]}'
expect_code 403 POST /v1/pki/access-cert "$PKI_TOK" '{"ttl_secs":172800}'
expect_code 200 POST /v1/pki/access-cert "$PKI_TOK" '{}'
expect_code 200 POST /v1/pki/access-cert "$PKI_TOK" '{"subject":"pki-only","principal":"pki-only"}'
expect_code 200 POST /v1/pki/access-cert "$DIAL_TOKEN" '{"subject":"root","principal":"deploy"}'
pass "access certs: non-admin tokens may only name themselves"

# --- input validation ------------------------------------------------------

# TTLs, transit key types, non-canonical ciphertext versions.
expect_code 400 POST /v1/auth/token/create "$DIAL_TOKEN" '{"subject":"x","policies":"read","ttl_secs":-1}'
expect_code 400 POST /v1/auth/token/create "$DIAL_TOKEN" '{"subject":"x","policies":"read","ttl_secs":9223372036854775807}'
expect_code 400 POST /v1/kv "$DIAL_TOKEN" '{"namespace":"prod","path":"t","value":"v","ttl_secs":-1}'
expect_code 400 POST /v1/kv "$DIAL_TOKEN" '{"namespace":"prod/sub","path":"t","value":"v"}'
expect_code 400 POST /v1/kv "$DIAL_TOKEN" '{"namespace":"prod","path":"t","value":123}'
expect_code 400 POST /v1/transit/keys/rsa "$DIAL_TOKEN" '{"type":"rsa-4096"}'
expect_code 200 POST /v1/transit/keys/signer "$DIAL_TOKEN" '{"type":"ed25519"}'
expect_code 400 POST /v1/transit/encrypt/signer "$DIAL_TOKEN" '{"plaintext":"aGk="}'
expect_code 400 POST /v1/transit/sign/app "$DIAL_TOKEN" '{"input":"aGk="}'
expect_code 200 POST /v1/transit/encrypt/app "$DIAL_TOKEN" '{"plaintext":"aGk="}'
CT="$(jget data ciphertext)"
expect_code 200 POST /v1/transit/decrypt/app "$DIAL_TOKEN" "{\"ciphertext\":\"$CT\"}"
expect_code 400 POST /v1/transit/decrypt/app "$DIAL_TOKEN" "{\"ciphertext\":\"${CT/vault:v1:/vault:v01:}\"}"
expect_code 400 POST /v1/transit/decrypt/app "$DIAL_TOKEN" "{\"ciphertext\":\"${CT/vault:v1:/vault:v+1:}\"}"
pass "TTL bounds, transit key types and canonical ciphertext versions enforced"

# A numeric flag that is not an integer is a usage error (exit 2), never read as its default:
# `--ttl 1h` is not "no expiry" and `--port 99999` is not port 8200.
# usage_error CMD...: CMD exits 2 within 5 seconds (a server that started would not exit).
usage_error() {
  "$DIAL_BIN" "$@" >"$TMP_DIR/usage.out" 2>&1 &
  local pid=$! n=0 rc=0
  while kill -0 "$pid" 2>/dev/null && [ "$n" -lt 50 ]; do sleep 0.1; n=$((n + 1)); done
  if kill -0 "$pid" 2>/dev/null; then stop "$pid"; fail "dial $* did not exit"; fi
  wait "$pid" || rc=$?
  [ "$rc" -eq 2 ] || fail "dial $* exited $rc, want 2: $(cat "$TMP_DIR/usage.out")"
  grep 'must be' "$TMP_DIR/usage.out" >/dev/null || fail "dial $* gave no reason: $(cat "$TMP_DIR/usage.out")"
}
usage_error kv set argv/ttl_word v --ttl 1h
if "$DIAL_BIN" kv get argv/ttl_word >/dev/null 2>&1; then fail "kv set --ttl 1h stored the secret"; fi
usage_error token create --subject ttl-word --ttl 1h
if "$DIAL_BIN" token list | grep '"ttl-word"' >/dev/null; then fail "token create --ttl 1h minted a token"; fi
usage_error pki issue ttl.home.arpa --ttl 1d
usage_error server --port 99999 --state "$TMP_DIR/port.db"
usage_error server --port http --state "$TMP_DIR/port.db"
[ ! -e "$TMP_DIR/port.db" ] || fail "server with a bad --port created its state database"
pass "non-integer --ttl and out-of-range --port are refused with exit 2"

# Path names are percent-decoded once: a raw "app:kek" and the CLI's encoded "app%3Akek"
# reach the same key; malformed escapes, '/' and NUL in key names are 400.
"$DIAL_BIN" transit create 'app:kek' >/dev/null
CT_CLI="$(jpath "$("$DIAL_BIN" transit encrypt 'app:kek' 'colon-key')" data ciphertext)"
expect_code 200 POST '/v1/transit/decrypt/app:kek' "$DIAL_TOKEN" "{\"ciphertext\":\"$CT_CLI\"}"
jget data plaintext | grep '^Y29sb24ta2V5$' >/dev/null
expect_code 200 POST '/v1/transit/encrypt/app:kek' "$DIAL_TOKEN" '{"plaintext":"cmF3"}'
"$DIAL_BIN" transit decrypt 'app:kek' "$(jget data ciphertext)" | grep '"plaintext":"cmF3"' >/dev/null
expect_code 200 GET /v1/transit/keys "$DIAL_TOKEN"
N_KEK="$(python3 -c 'import json,sys; ks=[k["name"] for k in json.load(open(sys.argv[1]))["keys"]]; print(sum(1 for k in ks if "kek" in k and k.startswith("app") and k != "app-admin-kek"))' "$TMP_DIR/resp")"
[[ "$N_KEK" == "1" ]] || fail "app:kek is listed $N_KEK times: $(cat "$TMP_DIR/resp")"
expect_code 400 POST '/v1/transit/encrypt/app%zz' "$DIAL_TOKEN" '{"plaintext":"aGk="}'
expect_code 400 POST '/v1/transit/encrypt/app%4' "$DIAL_TOKEN" '{"plaintext":"aGk="}'
expect_code 400 POST '/v1/transit/keys/a%2Fb' "$DIAL_TOKEN" '{}'
expect_code 400 POST '/v1/transit/keys/a%00b' "$DIAL_TOKEN" '{}'
expect_code 200 POST /v1/vault/items "$DIAL_TOKEN" '{"id":"me@site","title":"Site","secret":"at-pw"}'
"$DIAL_BIN" vault get me@site | grep '"secret":"at-pw"' >/dev/null
expect_code 400 GET '/v1/vault/items/me%zz/reveal' "$DIAL_TOKEN"
pass "transit key names and vault item ids are percent-decoded once; malformed names are 400"

# One personal vault item that no longer decrypts (its secret is another item's envelope)
# does not break the list; revealing it is a clear error; its owner and admin can delete it.
corrupt_item() {
  expect_code 200 POST /v1/vault/items "$ALICE" "{\"title\":\"$1\",\"secret\":\"x\"}"
  local bad; bad="$(jget id)"
  python3 -c 'import sqlite3,sys; c=sqlite3.connect(sys.argv[1], timeout=10); c.execute("UPDATE personal_items SET secret_enc = (SELECT secret_enc FROM personal_items WHERE id = ?) WHERE id = ?", (sys.argv[2], sys.argv[3])); c.commit()' "$TMP_DIR/vault.db" "$ITEM" "$bad"
  echo "$bad"
}
BAD_ITEM="$(corrupt_item Broken)"
expect_code 200 GET /v1/vault/items "$ALICE"
python3 -c 'import json,sys; it={i["id"]: i for i in json.load(open(sys.argv[1]))["items"]}; assert it[sys.argv[2]].get("corrupt") is True and not it[sys.argv[3]].get("corrupt"), it' "$TMP_DIR/resp" "$BAD_ITEM" "$ITEM"
expect_code 409 GET "/v1/vault/items/$BAD_ITEM/reveal" "$ALICE"
jget error | grep "cannot be decrypted; delete it and re-create it" >/dev/null
expect_code 200 GET "/v1/vault/items/$ITEM/reveal" "$ALICE"
expect_code 200 DELETE "/v1/vault/items/$BAD_ITEM" "$ALICE"
BAD_ITEM2="$(corrupt_item Broken2)"
expect_code 200 DELETE "/v1/vault/items/$BAD_ITEM2" "$DIAL_TOKEN"
pass "an undecryptable vault item is listed as corrupt, reveals a clear error, and can be deleted"

# --- web console and self-update -------------------------------------------

# The web console lists one namespace for non-admin tokens and shows API errors.
expect_code 200 GET /ui ""
grep 'kv-list-ns' "$TMP_DIR/resp" >/dev/null
grep '/v1/kv/list?ns=' "$TMP_DIR/resp" >/dev/null
if grep 'catch(() => ({' "$TMP_DIR/resp" >/dev/null; then fail "the web console still swallows API errors"; fi
pass "web console: KV namespace input; API errors are shown"

# The web console serves pre-gzipped bytes when Accept-Encoding: gzip is sent, matching plain HTML.
UI_GZ_CODE="$(curl -s -D "$TMP_DIR/ui.hdr" -o "$TMP_DIR/ui.gz" -w '%{http_code}' -H 'Accept-Encoding: gzip' "$DIAL_ADDR/ui")"
[[ "$UI_GZ_CODE" == "200" ]] || fail "GET /ui (gzip) -> HTTP $UI_GZ_CODE"
grep -i '^Content-Encoding: *gzip' "$TMP_DIR/ui.hdr" >/dev/null || fail "missing Content-Encoding: gzip on /ui"
grep -i '^Vary: *Accept-Encoding' "$TMP_DIR/ui.hdr" >/dev/null || fail "missing Vary: Accept-Encoding on /ui"
gzip -dc "$TMP_DIR/ui.gz" > "$TMP_DIR/ui.gunzip"
cmp -s "$TMP_DIR/resp" "$TMP_DIR/ui.gunzip" || fail "gzipped /ui does not decompress to plain /ui"
pass "web console: gzip Accept-Encoding serves pre-gzipped bytes matching plain HTML"

# self-update to a release older than 0.3.0 warns and needs --force (no network is touched).
if "$DIAL_BIN" self-update 0.2.4 >"$TMP_DIR/su.out" 2>&1; then fail "self-update 0.2.4 ran without --force"; fi
grep 'cannot unseal a vault' "$TMP_DIR/su.out" >/dev/null
grep -- '--force' "$TMP_DIR/su.out" >/dev/null
pass "self-update below 0.3.0 warns and requires --force"

# --- sealed vault ----------------------------------------------------------

# A sealed vault answers 503 to everything but health/init/unseal/seal.
"$DIAL_BIN" seal >/dev/null
expect_code 503 POST /v1/kv/delete "$DIAL_TOKEN" '{"namespace":"prod","path":"api_secret"}'
expect_code 503 POST /v1/auth/token/create "$DIAL_TOKEN" '{"subject":"x","policies":"admin"}'
expect_code 503 GET '/v1/kv/versions?ns=prod&path=api_secret' "$DIAL_TOKEN"
expect_code 503 GET /v1/transit/keys "$DIAL_TOKEN"
expect_code 503 POST /v1/pki/revoke "$DIAL_TOKEN" '{"serial":2}'
expect_code 503 DELETE "/v1/vault/items/$ITEM" "$DIAL_TOKEN"
expect_code 503 GET /v1/audit "$DIAL_TOKEN"
expect_code 503 GET /metrics ""
expect_code 200 GET /v1/sys/health ""
"$DIAL_BIN" audit --verify --state "$TMP_DIR/vault.db" | grep '"mode":"structure"' >/dev/null
pass "sealed vault refuses every data operation with 503"

# Offline verify opens the database read-only: it works on a 0444 copy in a read-only
# directory and changes nothing.
mkdir "$TMP_DIR/ro"
cp "$TMP_DIR/vault.db" "$TMP_DIR/ro/copy.db"
chmod 0444 "$TMP_DIR/ro/copy.db"
SUM_BEFORE="$(sha256_of "$TMP_DIR/ro/copy.db")"
chmod 0555 "$TMP_DIR/ro"
RO_OUT="$("$DIAL_BIN" audit --verify --state "$TMP_DIR/ro/copy.db" || true)"
chmod 0755 "$TMP_DIR/ro"
echo "$RO_OUT" | grep '"ok":true' >/dev/null || fail "read-only verify: $RO_OUT"
RO_MODE="$(file_mode "$TMP_DIR/ro/copy.db")"
[[ "$RO_MODE" == "444" && "$SUM_BEFORE" == "$(sha256_of "$TMP_DIR/ro/copy.db")" ]] || fail "verify changed the copy (mode $RO_MODE)"
pass "audit --verify --state opens read-only and leaves the file untouched"

# Unseal rejects garbage and duplicate shares without losing progress.
expect_code 400 POST /v1/sys/unseal "" '{"share":"garbage"}'
expect_code 200 POST /v1/sys/unseal "" "{\"share\":\"$S1\"}"
expect_code 400 POST /v1/sys/unseal "" "{\"share\":\"$S1\"}"
expect_code 400 POST /v1/sys/unseal "" '{"share":"dial-share-v1:02:00"}'
expect_code 200 GET /v1/sys/health ""
jget unseal_progress | grep '^1$' >/dev/null
"$DIAL_BIN" unseal "$S3" >/dev/null
"$DIAL_BIN" unseal "$S5" | grep '"sealed":false' >/dev/null
expect_code 200 GET /v1/vault/items "$ALICE"
pass "unseal rejects malformed and duplicate shares, keeps progress"

# --- fresh servers: init and auto-unseal -----------------------------------

# Init: threshold defaults to min(3, shares); bad input is 400, only a second init is 409.
start_server "$TMP_DIR/init.log" "$INIT_PORT" --state "$TMP_DIR/init.db"
INIT_PID=$SERVER_PID
INIT_ADDR="http://127.0.0.1:$INIT_PORT"
DIAL_ADDR="$INIT_ADDR" expect_code 400 POST /v1/sys/init "" '{"shares":2,"threshold":3}'
DIAL_ADDR="$INIT_ADDR" expect_code 400 POST /v1/sys/init "" '{"shares":0}'
DIAL_ADDR="$INIT_ADDR" expect_code 400 POST /v1/sys/init "" '{"shares":"five"}'
DIAL_ADDR="$INIT_ADDR" expect_code 200 POST /v1/sys/init "" '{"shares":2}'
jget threshold | grep '^2$' >/dev/null
DIAL_ADDR="$INIT_ADDR" expect_code 409 POST /v1/sys/init "" '{"shares":2}'
stop "$INIT_PID"
pass "init threshold defaults to min(3, shares); 400 for bad input, 409 only when initialized"

# Auto-unseal first boot off a terminal: secrets go to a 0600 file, not the log; files are 0600.
start_server "$TMP_DIR/au.log" "$AU_PORT" --state "$TMP_DIR/au.db" --auto-unseal-keyfile "$TMP_DIR/au.key"
AU_PID=$SERVER_PID
wait_up test -f "$TMP_DIR/au.db.init-secrets" || fail "no init secrets file: $(cat "$TMP_DIR/au.log")"
stop "$AU_PID"
if grep -e 'dial-share-v1' -e 'dlt1\.' "$TMP_DIR/au.log" >/dev/null; then fail "init secrets printed to a non-terminal stdout"; fi
grep 'au.db.init-secrets' "$TMP_DIR/au.log" >/dev/null
grep 'Recovery Share 5: dial-share-v1:' "$TMP_DIR/au.db.init-secrets" >/dev/null
for f in au.db.init-secrets au.key au.db vault.db; do
  mode="$(file_mode "$TMP_DIR/$f")"
  [[ "$mode" == "600" ]] || fail "$f is mode $mode, want 600"
done
pass "auto-unseal init secrets go to a 0600 file off a TTY; keyfile and vault.db are 0600"

# --- Wave 3A: unknown flags, -- separator, multi-context, schemas, doctor, native TLS & dev suite links ---

# Unknown flags fail with exit 2 and did-you-mean suggestion; literal `-` secret works after `--`.
rc_unk=0
"$DIAL_BIN" kv set prod/bad --ttl-secs 60 mysecret >"$TMP_DIR/unk.out" 2>&1 || rc_unk=$?
[[ "$rc_unk" -eq 2 ]] || fail "unknown flag exited $rc_unk, want 2: $(cat "$TMP_DIR/unk.out")"
grep -q "did you mean '--ttl'" "$TMP_DIR/unk.out" || fail "missing --ttl suggestion: $(cat "$TMP_DIR/unk.out")"
"$DIAL_BIN" kv set prod/dash_val -- -literal-dash-secret >/dev/null
[[ "$("$DIAL_BIN" kv get prod/dash_val)" == "-literal-dash-secret" ]] || fail "kv set -- -literal-dash-secret failed"
# Non-TTY unseal without a share argument fails closed with exit 2.
rc_uns=0
"$DIAL_BIN" unseal </dev/null >"$TMP_DIR/uns.out" 2>&1 || rc_uns=$?
[[ "$rc_uns" -eq 2 ]] || fail "non-TTY unseal exited $rc_uns, want 2: $(cat "$TMP_DIR/uns.out")"
pass "unknown flag rejected (exit 2 + suggestion), -- separator works, non-TTY unseal fails closed"

# Multi-context: login two named contexts, list/use/current/rm, and verify --table on admin commands.
MCTX_CFG="$TMP_DIR/mctx/config.dcf"
env -u DIAL_ADDR -u DIAL_TOKEN DIAL_CONFIG="$MCTX_CFG" "$DIAL_BIN" login "$DIAL_ADDR" --name primary --token "$DIAL_TOKEN" >/dev/null
env -u DIAL_ADDR -u DIAL_TOKEN DIAL_CONFIG="$MCTX_CFG" "$DIAL_BIN" login "$DIAL_ADDR" --name secondary --token "$DIAL_TOKEN" >/dev/null
[[ "$(env -u DIAL_ADDR -u DIAL_TOKEN DIAL_CONFIG="$MCTX_CFG" "$DIAL_BIN" context current)" == "secondary" ]] || fail "context current should be secondary"
env -u DIAL_ADDR -u DIAL_TOKEN DIAL_CONFIG="$MCTX_CFG" "$DIAL_BIN" context use primary >/dev/null
[[ "$(env -u DIAL_ADDR -u DIAL_TOKEN DIAL_CONFIG="$MCTX_CFG" "$DIAL_BIN" context current)" == "primary" ]] || fail "context use primary failed"
MCTX_JSON="$(env -u DIAL_ADDR -u DIAL_TOKEN DIAL_CONFIG="$MCTX_CFG" "$DIAL_BIN" context list --json)"
echo "$MCTX_JSON" | grep -q '"current":"primary"' || fail "context list --json missing current"
if echo "$MCTX_JSON" | grep -q "$DIAL_TOKEN"; then fail "context list --json leaked bearer token"; fi
env -u DIAL_ADDR -u DIAL_TOKEN DIAL_CONFIG="$MCTX_CFG" "$DIAL_BIN" context rm secondary >/dev/null
"$DIAL_BIN" status --table | grep -q 'Seal State:' || fail "status --table missing human output"
"$DIAL_BIN" audit --verify --table | grep -q 'Audit Chain: OK' || fail "audit --verify --table missing human output"
pass "multi-context (login --name, context list/current/use/rm) and admin --table human output"

# `dial schemas` installs project.schema.dcf and `dial doctor --json` reports healthy JSON.
SCH_HOME="$TMP_DIR/sch-home"
mkdir -p "$SCH_HOME"
HOME="$SCH_HOME" XDG_CONFIG_HOME="$SCH_HOME/.config" "$DIAL_BIN" schemas >/dev/null
[[ -f "$SCH_HOME/.dial/schemas/project.schema.dcf" ]] || fail "dial schemas did not write project.schema.dcf"
grep -q 'dial = ' "$SCH_HOME/.config/dcf/prefixes.dcf" || fail "dial schemas did not register \$dial prefix"
DOC_JSON="$(HOME="$SCH_HOME" XDG_CONFIG_HOME="$SCH_HOME/.config" DIAL_CONFIG="$MCTX_CFG" "$DIAL_BIN" doctor --json)"
python3 -c 'import json,sys; d=json.loads(sys.argv[1]); assert d["ok"] is True, d; assert d["tool"]=="dial", d' "$DOC_JSON" || fail "dial doctor --json failed: $DOC_JSON"
pass "dial schemas (project.schema.dcf + \$dial prefix) and dial doctor --json"

# Native HTTPS (`--tls-cert`/`--tls-key`) + `--ca`/`DIAL_CA` + `--dev` auto-populated suite links (Linux).
if [[ "$(uname -s)" == "Linux" ]]; then
  read -r TLS_PORT <<<"$(free_ports 1)"
  TLS_ISSUE="$("$DIAL_BIN" pki issue 127.0.0.1 --sans 127.0.0.1,localhost --ttl 3600)"
  python3 -c 'import json,sys; d=json.loads(sys.argv[1]); open(sys.argv[2],"w").write(d["cert_pem"]); open(sys.argv[3],"w").write(d["key_pem"]); open(sys.argv[4],"w").write(d["ca_pem"])' \
    "$TLS_ISSUE" "$TMP_DIR/srv.crt" "$TMP_DIR/srv.key" "$TMP_DIR/ca.pem"
  "$DIAL_BIN" server --dev --port "$TLS_PORT" --state "$TMP_DIR/tls.db" --tls-cert "$TMP_DIR/srv.crt" --tls-key "$TMP_DIR/srv.key" >"$TMP_DIR/tls.log" 2>&1 &
  TLS_PID=$!
  SERVER_PIDS="$SERVER_PIDS $TLS_PID"
  wait_up env -u DIAL_ADDR -u DIAL_TOKEN "$DIAL_BIN" status --server "https://127.0.0.1:$TLS_PORT" --ca "$TMP_DIR/ca.pem" || fail "native TLS dial server did not answer: $(cat "$TMP_DIR/tls.log")"
  TLS_HEALTH="$(env -u DIAL_ADDR -u DIAL_TOKEN DIAL_CA="$TMP_DIR/ca.pem" "$DIAL_BIN" status --server "https://127.0.0.1:$TLS_PORT")"
  python3 -c 'import json,sys; d=json.loads(sys.argv[1]); assert d["tls"] is True, d; assert "desk" in d["suite"] and "door" in d["suite"] and "deck" in d["suite"], d' "$TLS_HEALTH" || fail "TLS health / dev suite links check failed: $TLS_HEALTH"
  stop "$TLS_PID"
  pass "native HTTPS server (--tls-cert/--tls-key), --ca/DIAL_CA verification & --dev suite links"
fi

echo "DIAL SMOKE SUITE: ALL CHECKS PASSED"
