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
"$DIAL_BIN" unseal "$S3" >/dev/null
UNSEAL_RES="$("$DIAL_BIN" unseal "$S5")"
echo "$UNSEAL_RES" | grep '"sealed":false' >/dev/null
echo "[PASS] Shamir 5-of-3 init -> seal -> unseal"

# 2. KV set/get + Doppler-style `dial run`
"$DIAL_BIN" kv set prod/api_secret "top-secret-42" >/dev/null
GOT="$("$DIAL_BIN" kv get prod/api_secret)"
[[ "$GOT" == "top-secret-42" ]]
RUN_OUT="$("$DIAL_BIN" run --ns prod -- env)"
echo "$RUN_OUT" | grep 'API_SECRET=top-secret-42' >/dev/null
echo "[PASS] KV v2 + dial run env injection"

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

echo "DIAL SMOKE SUITE: ALL CHECKS PASSED"
