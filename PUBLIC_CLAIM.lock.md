# PUBLIC_CLAIM.lock.md — RATHOR.AI™ Flagship Monorepo (v1)

**Status:** Locked public claim discipline for `Eternally-Thriving-Grandmasterism/Rathorai`.  
**Owner:** Autonomicity Games Inc. (`© 2026 Autonomicity Games Inc.`)  
**Author / Steward:** Sherif (AlphaProMega) Botros  
**Contact:** info@Rathor.ai  
**License:** AG-SML v1.2 (source-available research software — see `LICENSE` and `COMMERCIAL_LICENSE.md`)

---

## 1. Branding & Attribution

- Use **Rathor.ai** in prose, **RATHOR.AI** in logos and titles, **RATHORAI** where URLs or dots are disallowed, and `rathor.ai` for web addresses.
- **RATHOR.AI™** is a trademark of Autonomicity Games Inc. Use `™` only for `RATHOR.AI` (never `®`).
- Mention `(formerly Ra-Thor)` at most once per document where lineage clarity helps.
- Product description: **Rathor.ai is an AI system** (specifically, source-available AI governance, admission-gate, and audit-bundle research software).
- Never use `THOR` alone, never imply Norse/Marvel Thor etymology, and never use Marvel-adjacent styling.

---

## 2. Verified v1 Capabilities (Allowed Claims)

Every claim below is backed by runnable code and automated tests in this repository:

1. **Governance Adapter & Tamper-Evident Audit Bundle (`tools/foundry-adapter/`)** — Offline, zero-dependency Node.js CLI and loopback HTTP server (`127.0.0.1` only) implementing deterministic `ALLOW` / `REVIEW` / `DENY` policy evaluation, SHA-256 hash-chained audit bundles (`events.jsonl` + `manifest.json`), offline tamper detection, and optional caller-held Ed25519 bundle signing.
2. **Stdio MCP Server & Drop-In Kits (`tools/rathor-mcp/`, `kits/`)** — Zero-dependency stdio MCP server exposing governance evaluation, verification, and replay tools, with reference configuration kits for Claude and Cursor.
3. **Rust Admission Gate & Security Core (`crates/mercy-security/`, `mercy-admit` CLI)** — Multi-layer payload scanning, normalisation bypass resistance, tool-envelope gating, `DecisionRecord` sidecar JSON emission, and fail-closed action governance.
4. **Lattice Conductor & Recovery Primitives (`crates/lattice-conductor-v14/`, `crates/mercy_tolc_operator_algebra/`, `crates/sovereign-recovery/`)** — Deterministic prefix scoring, council arbitration primitives, operator algebra valence scoring, and circuit-breaker recovery state machines.
5. **12-Step Offline Governed Tool-Call Demo (`crates/mercy-demo-harness/`)** — Self-contained, offline scripted agent demo routing tool calls through an MCP-shaped JSON-RPC shim gated by `mercy-security` and `lattice-conductor-v14`.
6. **Sandbox API Worker Reference (`workers/api/`)** — Local/sandbox Cloudflare Worker codebase with automated Vitest coverage. **Explicitly undeployed sandbox code** — not a live `api.rathor.ai` production service.

---

## 3. Prohibited Claims (Hard Lock)

Do **not** state or imply any of the following in code, docs, PRs, or presentations:

- **No AGI / ASI / AGSi / "ONE Organism" / "surpassing" slogans.**
- **No Esacheck / Lean-verified claims.** Do not claim Esacheck runs or is Lean-verified.
- **No conformity or certification claims.** Do not claim SOC 2, ISO/IEC 42001, ISO 27001, or EU AI Act certification or conformity. Files in `docs/compliance/` are **DRAFT** planning and procurement-readiness documents only.
- **No live Foundry / AIP integration.** `docs/integrations/` and `tools/foundry-adapter/` represent a pilot-ready local architecture contract; no live Palantir Foundry or AIP connector exists in this repository.
- **No deployed production API.** `workers/api/` is undeployed sandbox code; do not claim `api.rathor.ai` is live.
- **No third-party endorsement.** Palantir, Foundry, AIP, Ethicrithm, and xAI are third-party names/marks. Never state or imply partnership, sponsorship, or endorsement.

---

## 4. Privacy & Secrets Lock

- Never commit secrets, API keys, private signing keys, customer data, personal financial figures, or private individual names/profiles.
- All fixtures and demo requests must remain 100% synthetic.
