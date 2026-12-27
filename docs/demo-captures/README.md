# RATHOR.AI™ Offline Demo Captures (Backup Walkthrough Artifacts)

**Status:** DRAFT — Recorded offline backup outputs for NDA and air-gapped walkthroughs.  
**Owner:** `© 2026 Autonomicity Games Inc.` | **Author:** Sherif (AlphaProMega) Botros  
**Motto:** *"Right is Live, Left is Noise!"*

> **Honesty Notice:** All captures in this directory were recorded from the **local reference implementation** running on **synthetic data** with **no live Foundry/AIP connection**. `workers/api/` is an **undeployed sandbox**.

## Files

| File | Description | Live Command |
|---|---|---|
| `demo-all-capture.txt` | Full recorded run of Demos 1–4 (including live Rust trail bridge) + undeployed sandbox Worker Vitest suite | `./scripts/demo-all.sh` (or `make demo`) |
| `demo4-tamper-capture.txt` | Recorded Demo 4 unified cross-engine SHA-256 trail + Ed25519 signature + Rust line tamper detection | `node tools/foundry-adapter/cli.js demo4` |
| `OFFLINE-BUNDLE-MANIFEST.md` | Instructions to build and verify a checksummed offline walkthrough archive (`tar.gz` + `SHA256SUMS.txt`) | `./scripts/build-offline-demo-bundle.sh` |
