# Security Policy & Cryptographic Inventory

## Cryptographic Primitives (Pure Dyn)

| Function | Algorithm | Standard |
| --- | --- | --- |
| Secret & Key Encryption | ChaCha20-Poly1305 AEAD (unique 96-bit CSPRNG nonce + AAD) | RFC 8439 |
| Master Key Splitting | Shamir's Secret Sharing over GF(256) (poly `0x11B`) | Shamir (1979) |
| Passphrase KDF | Argon2id (OWASP recommended parameters) | RFC 9106 |
| Internal PKI & Signing | Ed25519 X.509 v3 DER/PEM | RFC 8032 / RFC 8410 / RFC 5280 |
| 2FA TOTP | HMAC-SHA1 / Base32 6-digit 30s TOTP | RFC 6238 / RFC 4648 |
| Audit Log Integrity | SHA-256 Hash Chain (`prev_hash -> entry_hash`) | FIPS 180-4 |
| Bearer Tokens | HMAC-SHA256 revocable tokens (`dlt1...`) | RFC 2104 |

Report vulnerabilities privately via GitHub Security Advisories (`https://github.com/17robots/dial/security/advisories/new`).
