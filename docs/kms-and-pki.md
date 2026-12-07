# Transit KMS & Internal Ed25519 PKI CA

Dial acts as the cryptographic backbone for both **Desk** (envelope-encrypting cluster secrets via Vault-compatible Transit KMS) and **Door** (verifying short-lived Ed25519 access certificates).

## Vault-Compatible Transit KMS

Dial implements HashiCorp Vault's `/v1/transit/*` API (`vault:v1:...`, `vault:v2:...` ciphertexts), allowing drop-in key wrapping, rotation, and rewrapping:

```bash
# Create a named Transit key
dial transit create desk-root

# Encrypt & decrypt arbitrary payloads
CT=$(dial transit encrypt desk-root "my-secret-dek")
dial transit decrypt desk-root "$CT"

# Rotate key to v2 and rewrap existing v1 ciphertexts without exposing plaintext
dial transit rotate desk-root
dial transit rewrap desk-root "$CT"
```

### Wiring Desk's Cluster KMS to Dial

Point `desk server` directly at Dial with zero configuration changes:

```bash
export DESK_KMS_VAULT_ADDR=http://10.20.0.10:8200
export DESK_KMS_VAULT_TOKEN=<dial-token>
export DESK_KMS_VAULT_KEY=desk-root
desk server --port 7443 --ui
```

## Internal Ed25519 X.509 v3 PKI CA

Initialize a self-hosted Ed25519 Root CA for internal HTTPS (`*.home.arpa`), mTLS, and zero-trust Door certificates:

```bash
# Initialize the Ed25519 Root CA
dial pki init --cn "17robots-homelab-root-ca"

# Export the Root CA PEM certificate (safe to trust on your PC / commit to pki/)
dial pki ca > pki/homelab-ca.crt

# Issue a short-lived X.509 v3 TLS leaf certificate
dial pki issue trackr.home.arpa --ttl 86400

# Inspect and revoke certificates
dial pki certs
dial pki revoke <serial>
```

## Zero-Trust Access Certificates for Door

Dial mints compact Ed25519-signed `dial-access-cert-v1` certificates scoped to specific targets and short TTLs:

```bash
curl -s -X POST "$DIAL_ADDR/v1/pki/access-cert" \
  -H "X-Vault-Token: $DIAL_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"subject":"alice","targets":["trackr-db","nas-1"],"ttl_secs":300}' > alice.cert.json
```

When `door server` starts with `--dial-addr http://10.20.0.10:8200`, it automatically fetches Dial's Ed25519 Root CA public key and verifies `X-Door-Cert` headers with zero shared secrets.
