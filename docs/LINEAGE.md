# Lineage — `Rathorai` Flagship Monorepo

AGi (lowercase i) stands for Artificial Godly intelligence, the name of the earlier research lineage (QSA-AGi, NEXi-AGi). It is not a claim of AGI (artificial general intelligence).

**Copyright (c) 2026 Autonomicity Games Inc.** | **Author:** Sherif (AlphaProMega) Botros

`Eternally-Thriving-Grandmasterism/Rathorai` is the distilled, 100%-green v1 governance-and-audit flagship monorepo extracted from the untouched lineage archive:

- **Lineage Archive Repository:** [`Eternally-Thriving-Grandmasterism/Ra-Thor`](https://github.com/Eternally-Thriving-Grandmasterism/Ra-Thor)
- **Extraction Baseline:** `Ra-Thor` `main` commit `66332cf600319895365d7579ac93542daa2c3d2b` (2026-12-26)

`Ra-Thor` remains completely untouched as the full historical archive.

---

## What Was Distilled Into `Rathorai` v1

1. `tools/foundry-adapter/` + `tests/foundry-adapter-*.test.js`
2. `tools/rathor-mcp/` + `kits/` + `tests/rathor-mcp-stdio-1.test.js` + `tests/rathor-dropin-kits-1.test.js`
3. `crates/mercy-security/` (with `mercy-admit` CLI; legacy `agsi-eval-rg` binary and its archived-corpus eval harness dropped for claim discipline)
4. `crates/lattice-conductor-v14/` together with its two small, clean workspace dependencies: `crates/mercy_tolc_operator_algebra/` and `crates/sovereign-recovery/`
5. `crates/mercy-demo-harness/`
6. `workers/api/` (labelled explicitly as undeployed sandbox code)
7. `fixtures/mercy-security/` (required by `mercy-security` integration tests)
8. `docs/integrations/` (3 DRAFT files) and `docs/compliance/` (23 audited DRAFT files)
9. Root legal, security, and claim-lock files (`LICENSE`, `COMMERCIAL_LICENSE.md`, `COMMERCIAL-LICENSE.md`, `LICENSE_CLARIFICATION.md`, `SECURITY.md`, `THIRD_PARTY_NOTICES.md`, `PUBLIC_CLAIM.lock.md`)

---

## What Remains Archived in `Ra-Thor` (Excluded From `Rathorai` v1)

The following components intentionally remain in `Eternally-Thriving-Grandmasterism/Ra-Thor` and are **not** included in `Rathorai` v1:

- `crates/mercy/` (archived for v1 due to `test_mercy_core_full_tick_simulation`)
- `crates/fenca/` and `crates/council/` (omitted unless a future demo strictly requires them)
- `crates/enc/` and `genesis_gate_v2.rs`
- Placeholder ZK / post-quantum / propulsion / cosmology / domain research shells
- Speculative historical research documents and internal website-chrome council minutes
- Public website HTML, i18n packs, `sw.js`, and Living Thunder comic / hero art assets
