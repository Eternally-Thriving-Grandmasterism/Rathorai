# DRAFT — Offline Cold-Clone Demo Bundle Manifest

**Owner:** `© 2026 Autonomicity Games Inc.` | **Author:** Sherif (AlphaProMega) Botros  
**Status:** DRAFT — For NDA / air-gapped technical walkthroughs.

## Build & Checksum the Offline Archive

From a clean checkout of `Eternally-Thriving-Grandmasterism/Rathorai`:

```bash
./scripts/build-offline-demo-bundle.sh /tmp/rathorai-offline-demo-bundle
# or: make offline-bundle
```

This produces:
- `/tmp/rathorai-offline-demo-bundle/rathorai-offline-demo-bundle.tar.gz` — deterministic `git archive` snapshot of `HEAD`
- `/tmp/rathorai-offline-demo-bundle/SHA256SUMS.txt` — SHA-256 checksum for integrity verification before unpacking

## Verify & Run Offline (Recipient Machine)

```bash
cd /tmp/rathorai-offline-demo-bundle
sha256sum -c SHA256SUMS.txt
tar -xzf rathorai-offline-demo-bundle.tar.gz
cd rathorai-offline-demo
./scripts/demo-all.sh
```

> **Prerequisites on recipient machine:** Node.js 20+ and Rust 1.85+ (`cargo`, `rustc`). If completely air-gapped without cached npm packages for `workers/api/`, Demos 1–4 run with **zero external Node dependencies** (`tools/foundry-adapter/` and `tools/rathor-mcp/` use Node.js built-ins only), and the recorded captures in `docs/demo-captures/` provide an instant offline backup.
