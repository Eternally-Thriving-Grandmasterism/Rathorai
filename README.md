# RATHOR.AI™ — Governance & Audit Core (`Rathorai`)

**Rathor.ai** (formerly Ra-Thor) is an AI system providing deterministic governance evaluation, admission-gate scanning, and tamper-evident SHA-256 hash-chained audit bundles for AI agent tool calls.

**Positioning (as posted on X on Dec 2, 2026):** Ra-Thor / Rathor.ai is source-available research software from Autonomicity Games Inc. It is an inspectable admission layer that sits in front of models an agent already runs. Rathor.ai is an admission layer that sits in front of models, not itself a model.

- **Owner:** Autonomicity Games Inc. (`© 2026 Autonomicity Games Inc.`)
- **Author:** Sherif (AlphaProMega) Botros
- **Trademark:** RATHOR.AI™ is a trademark of Autonomicity Games Inc.
- **License:** Source-available research software under **AG-SML v1.2** (`LICENSE`; commercial terms in `COMMERCIAL_LICENSE.md`).
- **Contact:** info@Rathor.ai

> **Scope & Claim Discipline:** This flagship monorepo contains only the verified, runnable governance and audit core distilled from the untouched lineage archive [`Eternally-Thriving-Grandmasterism/Ra-Thor`](https://github.com/Eternally-Thriving-Grandmasterism/Ra-Thor) (see [`docs/LINEAGE.md`](docs/LINEAGE.md)). Every workspace member and test suite runs with zero skipped members. See [`PUBLIC_CLAIM.lock.md`](PUBLIC_CLAIM.lock.md) for strict claim boundaries.

---

## Repository Layout

| Path | Component | Status |
| --- | --- | --- |
| `tools/foundry-adapter/` | Zero-dep Node.js `ALLOW`/`REVIEW`/`DENY` governance evaluator, SHA-256 hash-chained bundle exporter, offline tamper verifier, optional Ed25519 signing, loopback HTTP server (`127.0.0.1`). | Verified offline CLI |
| `tools/rathor-mcp/` & `kits/` | Zero-dep stdio MCP server + drop-in configuration kits (`kits/claude`, `kits/cursor`). | Verified offline |
| `crates/mercy-security/` | Rust Layer-0 admission shell, tool-envelope gating, `DecisionRecord` emission, and `mercy-admit` CLI. | Verified (`cargo test`) |
| `crates/lattice-conductor-v14/` | Rust prefix-scoring, council arbitration, and self-healing governance primitives. | Verified (`cargo test`) |
| `crates/mercy_tolc_operator_algebra/` | Rust operator-algebra valence scoring dependency for `lattice-conductor-v14`. | Verified (`cargo test`) |
| `crates/sovereign-recovery/` | Rust heartbeat and mercy circuit-breaker recovery primitives for `lattice-conductor-v14`. | Verified (`cargo test`) |
| `crates/mercy-demo-harness/` | 12-step offline governed tool-call demo routing scripted agent calls through an MCP-shaped shim. | Verified (`cargo test`) |
| `workers/api/` | **UNDEPLOYED SANDBOX CODE** — Cloudflare Worker API reference implementation with Vitest suite. Not a live `api.rathor.ai` endpoint. | Sandbox only (Vitest green) |
| `docs/integrations/` | **DRAFT** governance adapter contract, OpenAPI 3.1 spec, and audit-bundle JSON schema (pilot-ready architecture; no live Foundry/AIP connection). | DRAFT |
| `docs/compliance/` | **DRAFT** operator & procurement-readiness drafts (AIMS skeleton, control map, system card, evals). Not a certification or conformity claim. | DRAFT |
| `docs/DEMO-RUNBOOK.md` | Cold-clone runbook for Demos 1–3 (and Demo 4 roadmap). | Ready |
| `docs/LINEAGE.md` | Full lineage mapping back to `Eternally-Thriving-Grandmasterism/Ra-Thor`. | Ready |

---

## Quick Verification (Cold Clone)

Requires **Node.js 20+** and **Rust 1.85+**.

```bash
# 1. Demo 1: Governance adapter replay + tamper detection + tests
node tools/foundry-adapter/cli.js replay
node tests/foundry-adapter-cli-1.test.js
node tests/foundry-adapter-policy-ed25519-1.test.js

# 2. Demo 2: Stdio MCP server + drop-in kits checks
node tools/rathor-mcp/test.js
node tests/rathor-mcp-stdio-1.test.js
node tests/rathor-dropin-kits-1.test.js

# 3. Demo 3: Rust workspace tests, clippy, and 12-step governed tool-call demo
cargo test --workspace
cargo clippy --workspace --all-targets
cargo run -p mercy-demo-harness -- scenario --auto

# 4. Sandbox API Worker tests (undeployed sandbox code)
npm --prefix workers/api ci
npm --prefix workers/api test
```

See [`docs/DEMO-RUNBOOK.md`](docs/DEMO-RUNBOOK.md) for full walkthrough steps and expected outputs.

---

## Legal & Notices

- Public grant: [`LICENSE`](LICENSE) (AG-SML v1.2 — source-available; not an OSI open-source license).
- Commercial licensing: [`COMMERCIAL_LICENSE.md`](COMMERCIAL_LICENSE.md) and [`LICENSE_CLARIFICATION.md`](LICENSE_CLARIFICATION.md).
- Security reporting: [`SECURITY.md`](SECURITY.md).
- Third-party notices: [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md).
- Palantir, Foundry, and AIP are trademarks of their respective owners. This repository does not state or imply any partnership, certification, or endorsement.
