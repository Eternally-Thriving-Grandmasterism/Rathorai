<!-- AG-SML v1.2 — Autonomicity Games Sovereign Mercy License | © 2026 Autonomicity Games Inc. | Contact: info@Rathor.ai -->
# `RT-RECEIPT-v1` — Unified Cross-Engine Receipt Format (`DRAFT`)

> **Status:** `DRAFT` — Local reference specification for offline verification across RATHOR.AI™ engines. Not a third-party certification or live tenant telemetry protocol.

## Purpose

RATHOR.AI™ executes governance checks across multiple deterministic engines:

1. `foundry-adapter` — policy-pack `ALLOW` / `REVIEW` / `DENY` decisions with rule traces
2. `mercy-security` — Layer 0 admission `DecisionRecord` (`ADMIT` / `BLOCK` / `OVERRIDE`, hash-only payload)
3. `mercy-demo-harness` — scripted tool-call step/deny/approve-refused events
4. `lattice-conductor-v14` — `RT-EVIDENCE-v1` evidence records
5. `council` — standing council deterministic votes (`PASS` / `FAIL`, where admission blocks cannot be voted into an apply)

`RT-RECEIPT-v1` defines one versioned JSONL receipt envelope so every engine's decisions share a single canonical SHA-256 `prev_hash -> hash` chain and can be verified offline with one zero-dependency command:

```bash
node tools/rathor-cli/cli.js verify <bundle-dir-or-jsonl> [--public-key <pub.pem>] [--require-signature] [--json]
```

## Canonical Hash Calculation

For each line `seq = 1, 2, ...` in `receipts.jsonl`:

1. `prev_hash` MUST equal `0000...0000` (64 zeros) when `seq == 1`, and MUST equal the previous line's `hash` for `seq > 1`.
2. Remove the `hash` field from the JSON object, serialize with recursively sorted object keys and compact JSON (no insignificant whitespace, UTF-8), and compute lowercase hex `SHA-256`.
3. `hash` MUST equal that digest.

## Optional Ed25519 Bundle Signature

An `RT-RECEIPT-v1` bundle directory contains `receipts.jsonl`, `manifest.json`, and optionally `signature.json` signed by a caller-held Ed25519 private key over the canonical payload `manifest + receipts.jsonl`. `rathor verify` validates both the hash chain and the Ed25519 signature when present (or required via `--require-signature`).

## Schema

Machine-readable JSON Schema (Draft 2020-12): [`rt-receipt-v1.schema.json`](./rt-receipt-v1.schema.json).

---
*© 2026 Autonomicity Games Inc. · Author: Sherif (AlphaProMega) Botros · Contact: info@Rathor.ai*
