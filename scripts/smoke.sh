#!/usr/bin/env bash
set -euo pipefail

DIAL_BIN="${1:-./build/dial}"
TMP_DIR="$(mktemp -d -t dial-smoke-XXXXXX)"
PORT=18299
SRV_PID=""

cleanup() {
  if [[ -n "$SRV_PID" ]]; then kill "$SRV_PID" 2>/dev/null || true; wait "$SRV_PID" 2>/dev/null || true; fi
  rm -rf "$TMP_DIR"
}
trap cleanup EXIT

"$DIAL_BIN" server --port "$PORT" --state "$TMP_DIR/vault.db" --ui >"$TMP_DIR/srv.log" 2>&1 &
SRV_PID=$!

export DIAL_ADDR="http://127.0.0.1:$PORT"
for _ in $(seq 1 40); do
  if "$DIAL_BIN" status >/dev/null 2>&1; then break; fi
  sleep 0.1
done

# 1. Init with 5-of-3 Shamir shares, seal, and unseal with 3 shares
INIT_JSON="$("$DIAL_BIN" init --shares 5 --threshold 3)"
export DIAL_TOKEN="$(python3 -c 'import json,sys; print(json.loads(sys.argv[1])["root_token"])' "$INIT_JSON")"
S1="$(python3 -c 'import json,sys; print(json.loads(sys.argv[1])["shares"][0])' "$INIT_JSON")"
S3="$(python3 -c 'import json,sys; print(json.loads(sys.argv[1])["shares"][2])' "$INIT_JSON")"
S5="$(python3 -c 'import json,sys; print(json.loads(sys.argv[1])["shares"][4])' "$INIT_JSON")"

"$DIAL_BIN" seal >/dev/null
"$DIAL_BIN" unseal "$S1" >/dev/null
# Shares can stay out of the process arguments too: from a variable and from stdin.
SMOKE_SHARE="$S3" "$DIAL_BIN" unseal --value-env SMOKE_SHARE | grep '"unseal_progress":2' >/dev/null
UNSEAL_RES="$(printf '%s\n' "$S5" | "$DIAL_BIN" unseal --value-file -)"
echo "$UNSEAL_RES" | grep '"sealed":false' >/dev/null
echo "[PASS] Shamir 5-of-3 init -> seal -> unseal (argv, --value-env, --value-file -)"

# 2. KV set/get + Doppler-style `dial run`
"$DIAL_BIN" kv set prod/api_secret "top-secret-42" >/dev/null
GOT="$("$DIAL_BIN" kv get prod/api_secret)"
[[ "$GOT" == "top-secret-42" ]]
RUN_OUT="$("$DIAL_BIN" run --ns prod -- env)"
echo "$RUN_OUT" | grep 'API_SECRET=top-secret-42' >/dev/null
echo "[PASS] KV v2 + dial run env injection"

# 2b. Secret values outside argv: --value-env, --value-file, --value-file - (stdin).
SMOKE_KV_VALUE="from-env-42" "$DIAL_BIN" kv set argv/env_secret --value-env SMOKE_KV_VALUE >/dev/null
[[ "$("$DIAL_BIN" kv get argv/env_secret)" == "from-env-42" ]] || { echo "[FAIL] kv set --value-env" >&2; exit 1; }
printf 'from-file-42\n' > "$TMP_DIR/kv_value"
"$DIAL_BIN" kv set argv/file_secret --value-file "$TMP_DIR/kv_value" --ttl 3600 >/dev/null
[[ "$("$DIAL_BIN" kv get argv/file_secret)" == "from-file-42" ]] || { echo "[FAIL] kv set --value-file" >&2; exit 1; }
printf 'from-stdin-42' | "$DIAL_BIN" kv set argv/stdin_secret --value-file - >/dev/null
[[ "$("$DIAL_BIN" kv get argv/stdin_secret)" == "from-stdin-42" ]] || { echo "[FAIL] kv set --value-file -" >&2; exit 1; }
if "$DIAL_BIN" kv set argv/unset --value-env SMOKE_SURELY_UNSET_VAR >/dev/null 2>&1; then echo "[FAIL] kv set accepted an unset variable" >&2; exit 1; fi
if SMOKE_KV_VALUE=x "$DIAL_BIN" kv set argv/both "v" --value-env SMOKE_KV_VALUE >/dev/null 2>&1; then echo "[FAIL] kv set accepted a value and --value-env" >&2; exit 1; fi
if "$DIAL_BIN" kv get argv/unset >/dev/null 2>&1 || "$DIAL_BIN" kv get argv/both >/dev/null 2>&1; then echo "[FAIL] a refused kv set stored something" >&2; exit 1; fi
SMOKE_PT="hello-env-kms" "$DIAL_BIN" transit create argv-kek >/dev/null
CT_ENV="$(python3 -c 'import json,sys; print(json.loads(sys.argv[1])["data"]["ciphertext"])' "$(SMOKE_PT="hello-env-kms" "$DIAL_BIN" transit encrypt argv-kek --value-env SMOKE_PT)")"
PT_ENV="$(python3 -c 'import json,sys; print(json.loads(sys.argv[1])["data"]["plaintext"])' "$(printf '%s' "$CT_ENV" | "$DIAL_BIN" transit decrypt argv-kek --value-file -)")"
[[ "$(python3 -c 'import base64,sys; print(base64.b64decode(sys.argv[1]).decode())' "$PT_ENV")" == "hello-env-kms" ]] || { echo "[FAIL] transit --value-env/--value-file" >&2; exit 1; }
printf 'vault-pw-42\n' > "$TMP_DIR/vault_pw"
VADD="$(SMOKE_TOTP="GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ" "$DIAL_BIN" vault add "ArgvItem" --value-file "$TMP_DIR/vault_pw" --user bob --totp-env SMOKE_TOTP)"
VITEM="$(python3 -c 'import json,sys; print(json.loads(sys.argv[1])["id"])' "$VADD")"
VREV="$("$DIAL_BIN" vault get "$VITEM")"
python3 -c 'import json,sys; d=json.loads(sys.argv[1]); assert d["secret"]=="vault-pw-42", d; assert len(d["totp_code"])==6, d' "$VREV" || { echo "[FAIL] vault add --value-file/--totp-env: $VREV" >&2; exit 1; }
SMOKE_TOTP="GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ" "$DIAL_BIN" totp --value-env SMOKE_TOTP | grep '^[0-9]\{6\} ' >/dev/null || { echo "[FAIL] totp --value-env" >&2; exit 1; }
echo "[PASS] kv/transit/vault/totp/unseal secrets via --value-env and --value-file (file and stdin)"

# 2c. Every subcommand answers --help/-h with usage, exit 0 and no side effects.
HELP_DIR="$TMP_DIR/help"
mkdir -p "$HELP_DIR"
DIAL_HELP="$(cd "$(dirname "$DIAL_BIN")" && pwd)/$(basename "$DIAL_BIN")"
HELP_CMDS="$("$DIAL_BIN" help | sed -n 's/^  dial \([a-z-]*\).*/\1/p' | sort -u) kv_set kv_get transit_encrypt vault_add pki_issue token_create audit_--verify"
for c in $HELP_CMDS; do
  for flag in --help -h; do
    # Empty directory, empty HOME, no server address: nothing may be created, nothing may listen.
    ( cd "$HELP_DIR" && HOME="$HELP_DIR" DIAL_ADDR="http://127.0.0.1:9" exec "$DIAL_HELP" $(echo "$c" | tr '_' ' ') "$flag" ) >"$TMP_DIR/help.out" 2>&1 &
    pid=$!
    n=0
    while kill -0 "$pid" 2>/dev/null && [ "$n" -lt 50 ]; do sleep 0.1; n=$((n + 1)); done
    if kill -0 "$pid" 2>/dev/null; then
      kill "$pid" 2>/dev/null || true
      echo "[FAIL] dial $c $flag did not exit (it started something)" >&2; exit 1
    fi
    rc=0; wait "$pid" || rc=$?
    [ "$rc" -eq 0 ] || { echo "[FAIL] dial $c $flag exited $rc" >&2; cat "$TMP_DIR/help.out" >&2; exit 1; }
    grep -i 'usage' "$TMP_DIR/help.out" >/dev/null || { echo "[FAIL] dial $c $flag printed no usage" >&2; cat "$TMP_DIR/help.out" >&2; exit 1; }
    if [ -n "$(ls -A "$HELP_DIR")" ]; then echo "[FAIL] dial $c $flag created files: $(ls -A "$HELP_DIR")" >&2; exit 1; fi
  done
done
echo "[PASS] every subcommand prints usage on --help/-h without side effects"

# 3. Vault-compatible Transit KMS encrypt -> rotate -> rewrap -> decrypt
"$DIAL_BIN" transit create desk-kek >/dev/null
CT1="$(python3 -c 'import json,sys; print(json.loads(sys.argv[1])["data"]["ciphertext"])' "$("$DIAL_BIN" transit encrypt desk-kek "hello-kms")")"
"$DIAL_BIN" transit rotate desk-kek >/dev/null
CT2="$(python3 -c 'import json,sys; print(json.loads(sys.argv[1])["data"]["ciphertext"])' "$("$DIAL_BIN" transit rewrap desk-kek "$CT1")")"
echo "$CT2" | grep '^vault:v2:' >/dev/null
PT_B64="$(python3 -c 'import json,sys; print(json.loads(sys.argv[1])["data"]["plaintext"])' "$("$DIAL_BIN" transit decrypt desk-kek "$CT2")")"
[[ "$(python3 -c 'import base64,sys; print(base64.b64decode(sys.argv[1]).decode())' "$PT_B64")" == "hello-kms" ]]
echo "[PASS] Vault-compatible Transit KMS encrypt/rotate/rewrap/decrypt"

# 4. Internal PKI CA + leaf cert issuance + Personal Vault + TOTP + Audit chain verify
"$DIAL_BIN" pki init --cn "Smoke Root CA" >/dev/null
"$DIAL_BIN" pki issue api.home.arpa --ttl 3600 | grep "BEGIN CERTIFICATE" >/dev/null
"$DIAL_BIN" vault add "GitHub" "super-pass" --user "alice" --totp "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ" >/dev/null
"$DIAL_BIN" vault list | grep '"totp_code"' >/dev/null
"$DIAL_BIN" audit --verify | grep '"ok":true' >/dev/null
echo "[PASS] PKI CA + Personal Password/TOTP Vault + Audit Hash Chain"

# 5. SOPS-style in-place `.dcf` encrypt/decrypt
KEY_HEX="$(python3 -c 'import secrets; print(secrets.token_hex(32))')"
printf 'db_pass = "my-prod-pass"\n' > "$TMP_DIR/sec.dcf"
"$DIAL_BIN" encrypt "$TMP_DIR/sec.dcf" --key "$KEY_HEX" -i >/dev/null
grep -q 'ENC\[dial-v1:' "$TMP_DIR/sec.dcf"
"$DIAL_BIN" decrypt "$TMP_DIR/sec.dcf" --key "$KEY_HEX" -i >/dev/null
grep -q 'my-prod-pass' "$TMP_DIR/sec.dcf"
echo "[PASS] SOPS-style Git-safe DCF encrypt/decrypt"

# HTTP helpers: code METHOD PATH TOKEN [JSON] prints the status and leaves the body in $TMP_DIR/resp.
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
  if [[ "$got" != "$want" ]]; then
    echo "[FAIL] $* -> HTTP $got, want $want: $(cat "$TMP_DIR/resp")" >&2
    exit 1
  fi
}
jget() { python3 -c 'import json,sys; d=json.load(open(sys.argv[1]))
for k in sys.argv[2:]: d=d[int(k)] if isinstance(d,list) else d[k]
print(d)' "$TMP_DIR/resp" "$@"; }
mint() {
  expect_code 200 POST /v1/auth/token/create "$DIAL_TOKEN" "{\"subject\":\"$1\",\"policies\":\"$2\"}"
  jget token
}

# 6. Policy prefixes stop at path boundaries; KV list is scoped to the namespace asked for.
"$DIAL_BIN" kv set production-billing/stripe "sk-billing" >/dev/null
PROD_TOK="$(mint prod-reader 'read:prod')"
expect_code 200 GET '/v1/kv/get?ns=prod&path=api_secret' "$PROD_TOK"
expect_code 401 GET '/v1/kv/get?ns=production-billing&path=stripe' "$PROD_TOK"
expect_code 401 GET '/v1/kv/list' "$PROD_TOK"
expect_code 401 GET '/v1/kv/list?ns=production-billing' "$PROD_TOK"
DIAL_TOKEN="$(mint prod-runner 'read:prod/')" "$DIAL_BIN" run --ns prod -- env | grep 'API_SECRET=top-secret-42' >/dev/null
"$DIAL_BIN" transit create app >/dev/null
"$DIAL_BIN" transit create app-admin-kek >/dev/null
APP_TOK="$(mint app 'transit:app')"
expect_code 200 POST /v1/transit/encrypt/app "$APP_TOK" '{"plaintext":"aGk="}'
expect_code 401 POST /v1/transit/encrypt/app-admin-kek "$APP_TOK" '{"plaintext":"aGk="}'
echo "[PASS] policy prefixes end at '/' boundaries; transit paths are namespaced; KV list scoped"

# 7. Personal vault items belong to their owner; the audit log needs the audit capability.
ALICE="$(mint alice 'read,write')"
BOB="$(mint bob 'read,write')"
expect_code 200 POST /v1/vault/items "$ALICE" '{"title":"Bank","secret":"alice-pw"}'
ITEM="$(jget id)"
expect_code 200 GET "/v1/vault/items/$ITEM/reveal" "$ALICE"
expect_code 404 GET "/v1/vault/items/$ITEM/reveal" "$BOB"
expect_code 403 POST /v1/vault/items "$BOB" "{\"id\":\"$ITEM\",\"title\":\"mine\",\"secret\":\"bob\"}"
expect_code 404 DELETE "/v1/vault/items/$ITEM" "$BOB"
code GET /v1/vault/items "$BOB" >/dev/null
if grep "$ITEM" "$TMP_DIR/resp" >/dev/null; then echo "[FAIL] bob's list shows alice's item" >&2; exit 1; fi
expect_code 200 GET "/v1/vault/items/$ITEM/reveal" "$ALICE"
jget secret | grep '^alice-pw$' >/dev/null
expect_code 401 GET /v1/audit "$BOB"
expect_code 401 GET /v1/audit/verify "$BOB"
AUD_TOK="$(mint auditor 'audit')"
expect_code 200 GET /v1/audit "$AUD_TOK"
expect_code 200 GET /v1/audit/verify "$AUD_TOK"
jget mode | grep '^full$' >/dev/null
echo "[PASS] personal vault items are owner-scoped; audit log needs admin or audit"

# 8. PKI init needs admin and an explicit force to replace a CA; far-future dates are valid DER.
PKI_TOK="$(mint pki-only 'pki')"
expect_code 401 POST /v1/pki/init "$PKI_TOK" '{"common_name":"Evil CA","force":true}'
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
  [[ "$YEAR" -ge 2050 ]] || { echo "[FAIL] CA notAfter not past 2050: $NOT_AFTER" >&2; exit 1; }
  openssl verify -CAfile "$TMP_DIR/ca.pem" "$TMP_DIR/leaf.pem" | grep ': OK' >/dev/null
fi
echo "[PASS] PKI init needs admin + force; notAfter >= 2050 is GeneralizedTime and verifies"

# 9. Input validation: TTLs, transit key types, non-canonical ciphertext versions.
expect_code 400 POST /v1/auth/token/create "$DIAL_TOKEN" '{"subject":"x","policies":"read","ttl_secs":-1}'
expect_code 400 POST /v1/auth/token/create "$DIAL_TOKEN" '{"subject":"x","policies":"read","ttl_secs":9223372036854775807}'
expect_code 400 POST /v1/kv "$DIAL_TOKEN" '{"namespace":"prod","path":"t","value":"v","ttl_secs":-1}'
expect_code 400 POST /v1/transit/keys/rsa "$DIAL_TOKEN" '{"type":"rsa-4096"}'
expect_code 200 POST /v1/transit/keys/signer "$DIAL_TOKEN" '{"type":"ed25519"}'
expect_code 400 POST /v1/transit/encrypt/signer "$DIAL_TOKEN" '{"plaintext":"aGk="}'
expect_code 400 POST /v1/transit/sign/app "$DIAL_TOKEN" '{"input":"aGk="}'
expect_code 200 POST /v1/transit/encrypt/app "$DIAL_TOKEN" '{"plaintext":"aGk="}'
CT="$(jget data ciphertext)"
expect_code 200 POST /v1/transit/decrypt/app "$DIAL_TOKEN" "{\"ciphertext\":\"$CT\"}"
expect_code 400 POST /v1/transit/decrypt/app "$DIAL_TOKEN" "{\"ciphertext\":\"${CT/vault:v1:/vault:v01:}\"}"
expect_code 400 POST /v1/transit/decrypt/app "$DIAL_TOKEN" "{\"ciphertext\":\"${CT/vault:v1:/vault:v+1:}\"}"
echo "[PASS] TTL bounds, transit key types and canonical ciphertext versions enforced"

# 9b. Path names are percent-decoded once: a raw "app:kek" and the CLI's encoded "app%3Akek"
#     reach the same key; malformed escapes, '/' and NUL in key names are 400.
"$DIAL_BIN" transit create 'app:kek' >/dev/null
CT_CLI="$(python3 -c 'import json,sys; print(json.loads(sys.argv[1])["data"]["ciphertext"])' "$("$DIAL_BIN" transit encrypt 'app:kek' 'colon-key')")"
expect_code 200 POST '/v1/transit/decrypt/app:kek' "$DIAL_TOKEN" "{\"ciphertext\":\"$CT_CLI\"}"
jget data plaintext | grep '^Y29sb24ta2V5$' >/dev/null
expect_code 200 POST '/v1/transit/encrypt/app:kek' "$DIAL_TOKEN" '{"plaintext":"cmF3"}'
CT_RAW="$(jget data ciphertext)"
"$DIAL_BIN" transit decrypt 'app:kek' "$CT_RAW" | grep '"plaintext":"cmF3"' >/dev/null
expect_code 200 GET /v1/transit/keys "$DIAL_TOKEN"
N_KEK="$(python3 -c 'import json,sys; ks=[k["name"] for k in json.load(open(sys.argv[1]))["keys"]]; print(sum(1 for k in ks if "kek" in k and k.startswith("app") and k != "app-admin-kek"))' "$TMP_DIR/resp")"
[[ "$N_KEK" == "1" ]] || { echo "[FAIL] app:kek is listed $N_KEK times: $(cat "$TMP_DIR/resp")" >&2; exit 1; }
expect_code 400 POST '/v1/transit/encrypt/app%zz' "$DIAL_TOKEN" '{"plaintext":"aGk="}'
expect_code 400 POST '/v1/transit/encrypt/app%4' "$DIAL_TOKEN" '{"plaintext":"aGk="}'
expect_code 400 POST '/v1/transit/keys/a%2Fb' "$DIAL_TOKEN" '{}'
expect_code 400 POST '/v1/transit/keys/a%00b' "$DIAL_TOKEN" '{}'
expect_code 200 POST /v1/vault/items "$DIAL_TOKEN" '{"id":"me@site","title":"Site","secret":"at-pw"}'
"$DIAL_BIN" vault get me@site | grep '"secret":"at-pw"' >/dev/null
expect_code 400 GET '/v1/vault/items/me%zz/reveal' "$DIAL_TOKEN"
echo "[PASS] transit key names and vault item ids are percent-decoded once; malformed names are 400"

# 9c. One personal vault item that no longer decrypts (its secret is another item's envelope)
#     does not break the list; revealing it is a clear error; its owner and admin can delete it.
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
echo "[PASS] an undecryptable vault item is listed as corrupt, reveals a clear error, and can be deleted"

# 9d. A pki token issues Door access certs only for its own subject and principal; admin for anyone.
expect_code 403 POST /v1/pki/access-cert "$PKI_TOK" '{"subject":"root"}'
expect_code 403 POST /v1/pki/access-cert "$PKI_TOK" '{"principal":"root"}'
expect_code 200 POST /v1/pki/access-cert "$PKI_TOK" '{}'
expect_code 200 POST /v1/pki/access-cert "$PKI_TOK" '{"subject":"pki-only","principal":"pki-only"}'
expect_code 200 POST /v1/pki/access-cert "$DIAL_TOKEN" '{"subject":"root","principal":"deploy"}'
echo "[PASS] access certs: non-admin tokens may only name themselves"

# 9e. Token subjects: none given means a subject of its own; reusing an active one needs
#     shared_subject; an empty subject owns no personal vault items (it is never root).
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
echo "[PASS] token subjects are unique unless shared_subject; an empty subject owns nothing"

# 9f. The web console lists one namespace for non-admin tokens and shows API errors.
expect_code 200 GET /ui ""
grep 'kv-list-ns' "$TMP_DIR/resp" >/dev/null
grep '/v1/kv/list?ns=' "$TMP_DIR/resp" >/dev/null
if grep 'catch(() => ({' "$TMP_DIR/resp" >/dev/null; then echo "[FAIL] the web console still swallows API errors" >&2; exit 1; fi
echo "[PASS] web console: KV namespace input; API errors are shown"

# 9g. self-update to a release older than 0.3.0 warns and needs --force (no network is touched).
if "$DIAL_BIN" self-update 0.2.4 >"$TMP_DIR/su.out" 2>&1; then echo "[FAIL] self-update 0.2.4 ran without --force" >&2; exit 1; fi
grep 'cannot unseal a vault' "$TMP_DIR/su.out" >/dev/null
grep -- '--force' "$TMP_DIR/su.out" >/dev/null
echo "[PASS] self-update below 0.3.0 warns and requires --force"

# 10. A sealed vault answers 503 to everything but health/init/unseal/seal.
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
echo "[PASS] sealed vault refuses every data operation with 503"

# 10b. Offline verify opens the database read-only: it works on a 0444 copy in a read-only
#      directory and changes nothing.
mkdir "$TMP_DIR/ro"
cp "$TMP_DIR/vault.db" "$TMP_DIR/ro/copy.db"
chmod 0444 "$TMP_DIR/ro/copy.db"
SUM_BEFORE="$(python3 -c 'import hashlib,sys; print(hashlib.sha256(open(sys.argv[1],"rb").read()).hexdigest())' "$TMP_DIR/ro/copy.db")"
chmod 0555 "$TMP_DIR/ro"
RO_OUT="$("$DIAL_BIN" audit --verify --state "$TMP_DIR/ro/copy.db" || true)"
chmod 0755 "$TMP_DIR/ro"
echo "$RO_OUT" | grep '"ok":true' >/dev/null || { echo "[FAIL] read-only verify: $RO_OUT" >&2; exit 1; }
RO_MODE="$(stat -c '%a' "$TMP_DIR/ro/copy.db" 2>/dev/null || stat -f '%Lp' "$TMP_DIR/ro/copy.db")"
SUM_AFTER="$(python3 -c 'import hashlib,sys; print(hashlib.sha256(open(sys.argv[1],"rb").read()).hexdigest())' "$TMP_DIR/ro/copy.db")"
[[ "$RO_MODE" == "444" && "$SUM_BEFORE" == "$SUM_AFTER" ]] || { echo "[FAIL] verify changed the copy (mode $RO_MODE)" >&2; exit 1; }
echo "[PASS] audit --verify --state opens read-only and leaves the file untouched"

# 11. Unseal rejects garbage and duplicate shares without losing progress.
expect_code 400 POST /v1/sys/unseal "" '{"share":"garbage"}'
expect_code 200 POST /v1/sys/unseal "" "{\"share\":\"$S1\"}"
expect_code 400 POST /v1/sys/unseal "" "{\"share\":\"$S1\"}"
expect_code 400 POST /v1/sys/unseal "" '{"share":"dial-share-v1:02:00"}'
expect_code 200 GET /v1/sys/health ""
jget unseal_progress | grep '^1$' >/dev/null
"$DIAL_BIN" unseal "$S3" >/dev/null
"$DIAL_BIN" unseal "$S5" | grep '"sealed":false' >/dev/null
expect_code 200 GET /v1/vault/items "$ALICE"
echo "[PASS] unseal rejects malformed and duplicate shares, keeps progress"

# 12. Init: threshold defaults to min(3, shares); bad input is 400, only a second init is 409.
INIT_PORT=$((PORT + 1))
"$DIAL_BIN" server --port "$INIT_PORT" --state "$TMP_DIR/init.db" >"$TMP_DIR/init.log" 2>&1 &
INIT_PID=$!
INIT_ADDR="http://127.0.0.1:$INIT_PORT"
for _ in $(seq 1 40); do
  if curl -s "$INIT_ADDR/v1/sys/health" >/dev/null 2>&1; then break; fi
  sleep 0.1
done
DIAL_ADDR="$INIT_ADDR" expect_code 400 POST /v1/sys/init "" '{"shares":2,"threshold":3}'
DIAL_ADDR="$INIT_ADDR" expect_code 400 POST /v1/sys/init "" '{"shares":0}'
DIAL_ADDR="$INIT_ADDR" expect_code 400 POST /v1/sys/init "" '{"shares":"five"}'
DIAL_ADDR="$INIT_ADDR" expect_code 200 POST /v1/sys/init "" '{"shares":2}'
jget threshold | grep '^2$' >/dev/null
DIAL_ADDR="$INIT_ADDR" expect_code 409 POST /v1/sys/init "" '{"shares":2}'
kill "$INIT_PID" 2>/dev/null || true; wait "$INIT_PID" 2>/dev/null || true
echo "[PASS] init threshold defaults to min(3, shares); 400 for bad input, 409 only when initialized"

# 13. Auto-unseal first boot off a terminal: secrets go to a 0600 file, not the log; files are 0600.
AU_PORT=$((PORT + 2))
"$DIAL_BIN" server --port "$AU_PORT" --state "$TMP_DIR/au.db" --auto-unseal-keyfile "$TMP_DIR/au.key" >"$TMP_DIR/au.log" 2>&1 &
AU_PID=$!
for _ in $(seq 1 40); do
  if [[ -f "$TMP_DIR/au.db.init-secrets" ]] && curl -s "http://127.0.0.1:$AU_PORT/v1/sys/health" >/dev/null 2>&1; then break; fi
  sleep 0.1
done
kill "$AU_PID" 2>/dev/null || true; wait "$AU_PID" 2>/dev/null || true
if grep 'dial-share-v1\|dlt1\.' "$TMP_DIR/au.log" >/dev/null; then echo "[FAIL] init secrets printed to a non-terminal stdout" >&2; exit 1; fi
grep 'au.db.init-secrets' "$TMP_DIR/au.log" >/dev/null
grep 'Recovery Share 5: dial-share-v1:' "$TMP_DIR/au.db.init-secrets" >/dev/null
for f in au.db.init-secrets au.key au.db vault.db; do
  mode="$(stat -c '%a' "$TMP_DIR/$f" 2>/dev/null || stat -f '%Lp' "$TMP_DIR/$f")"
  [[ "$mode" == "600" ]] || { echo "[FAIL] $f is mode $mode, want 600" >&2; exit 1; }
done
echo "[PASS] auto-unseal init secrets go to a 0600 file off a TTY; keyfile and vault.db are 0600"

echo "DIAL SMOKE SUITE: ALL CHECKS PASSED"
