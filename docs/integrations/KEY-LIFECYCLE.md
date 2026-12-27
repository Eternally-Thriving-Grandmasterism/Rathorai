# RATHOR.AI™ Caller-Held Ed25519 Key Lifecycle & Signed Provenance — DRAFT

> **Status:** `DRAFT` — Local reference implementation and operator documentation.
> **Honesty Notice:** RATHOR.AI™ never holds, escrows, or transmits caller private keys. Offline Ed25519 verification is a cryptographic integrity check, not a regulatory certification (not SOC 2, ISO 42001, or EU AI Act conformity). AG-SML v1.2 is a source-available license, not OSI open source.

## 1. Key Ownership Model

- **Caller-held keys only:** Every Ed25519 private key (`PKCS#8 PEM`) is generated, stored, rotated, and retired strictly inside the operator's own key management boundary (HSM, KMS, or air-gapped vault).
- **Never commit private keys:** `scripts/claim-and-secrets-sweep.js` fails CI if any `-----BEGIN ... PRIVATE KEY-----` header appears in the repository.
- **Public keys only in verification:** `rathor verify` and `rathor-mcp` reject private key PEMs if supplied to verification flags.

## 2. Generating Keys Offline

```bash
node tools/provenance/cli.js keygen \
  --out-dir /secure/keys \
  --key-id ops-2026-q4 \
  --expires-at 2027-06-30T00:00:00Z
```

This emits:
- `ops-2026-q4.private.pem` (mode `0600`, never committed)
- `ops-2026-q4.public.pem` (SPKI PEM)
- `ops-2026-q4.keyring-entry.json` (ready to append to an `RT-KEYRING-v1` keyring)

## 3. Key Rotation & Revocation (`RT-KEYRING-v1`)

An `RT-KEYRING-v1` JSON document lists active, rotated, and revoked public keys:

```json
{
  "schema": "RT-KEYRING-v1",
  "keys": [
    {
      "key_id": "ops-2026-q3",
      "algorithm": "Ed25519",
      "status": "rotated",
      "public_key_sha256": "<64-hex>",
      "public_key_pem": "-----BEGIN PUBLIC KEY-----...",
      "not_before_utc": "2026-07-01T00:00:00Z",
      "expires_at_utc": "2026-12-31T00:00:00Z"
    },
    {
      "key_id": "ops-2026-q4",
      "algorithm": "Ed25519",
      "status": "active",
      "rotated_from": "ops-2026-q3",
      "public_key_sha256": "<64-hex>",
      "public_key_pem": "-----BEGIN PUBLIC KEY-----...",
      "not_before_utc": "2026-10-01T00:00:00Z",
      "expires_at_utc": "2027-06-30T00:00:00Z"
    }
  ]
}
```

When verifying an `RT-RECEIPT-v1` bundle or `RT-PROVENANCE-MANIFEST-v1` release manifest with `--keyring`:
1. `key_id` must exist in the keyring and match `public_key_sha256`.
2. `status === "revoked"` or `as_of >= revoked_at_utc` fails closed.
3. `as_of < not_before_utc` or `as_of > expires_at_utc` fails closed.
4. If `rotated_from` is present, the predecessor `key_id` must exist in the keyring and match any keyring `rotated_from` link.

## 4. Offline Verification Commands

```bash
# Verify a signed RT-RECEIPT-v1 bundle against a keyring
node tools/rathor-cli/cli.js verify ./my-bundle --keyring ./keyring.json --require-signature

# Generate, sign, and verify a release/demo-bundle provenance manifest
node tools/provenance/cli.js manifest ./my-bundle --out ./release-manifest.json --name my-bundle --version 1.0.0
node tools/provenance/cli.js sign ./release-manifest.json --private-key /secure/keys/ops-2026-q4.private.pem --key-id ops-2026-q4 --rotated-from ops-2026-q3 --out ./release-manifest.sig.json
node tools/provenance/cli.js verify ./release-manifest.json --signature ./release-manifest.sig.json --base-dir ./my-bundle --keyring ./keyring.json --require-signature
```

---
*© 2026 Autonomicity Games Inc. | Contact: info@Rathor.ai*
