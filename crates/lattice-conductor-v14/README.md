# Lattice Conductor v14 — Living Cosmic Tick core

**Version:** 14.15.0 Thunder Lattice  
**Contact:** info@Rathor.ai

Orchestration-level enforcement of **Cosmic Loop Activation** as mandatory core identity of Ra-Thor.

Layer 0 on this crate is the **admission shell** (`MercyGatedApi` + `CouncilArbitrationEngine` + `mercy-security` admit on apply-class + payload map → g), not a value in attached weights. Map: [`docs/LAYER_0_RUNTIME_BOUNDARY.md`](https://github.com/Eternally-Thriving-Grandmasterism/Ra-Thor/blob/main/docs/LAYER_0_RUNTIME_BOUNDARY.md). R6: `tests/r6_fail_closed_controlled_loop.rs`.

## Migration from v13

`lattice-conductor-v13` is **deprecated**. Prefer this crate.

| Need | Use |
|------|-----|
| Native engines | `LatticeConductorV14`, `CouncilArbitrationEngine`, … (default) |
| Old traits (`Conductable`, `MercyAligned`, `SimpleLatticeConductor`) | `features = ["v13-compat"]` → `compat_v13` |

Full strategy: **[MIGRATION_v13_to_v14.md](./MIGRATION_v13_to_v14.md)**

```toml
lattice-conductor-v14 = { path = "../lattice-conductor-v14" }
# optional:
# lattice-conductor-v14 = { path = "../lattice-conductor-v14", features = ["v13-compat"] }
```

## Key components

- **`LatticeConductorV14`** — top-level orchestrator
- **`CouncilArbitrationEngine`** / **`ArbitrationDecision`** — Cosmic Loop guardian
- **`RuntimeSelfHealingEngine`** — anomaly ingestion + reflexion (used by the Lattice Conductor tick loop)
- **`MercyGatedApi`**, **`DistributedMercyMesh`**, **`EternalMercyMesh`**
- **`compat_v13`** (feature-gated) — quiet-hold trait surface

## Integration with Lattice Runtime

- The former organism layer `crates/ra-thor-one-organism` stays in the [Ra-Thor lineage archive](https://github.com/Eternally-Thriving-Grandmasterism/Ra-Thor/tree/main/crates/ra-thor-one-organism) and is not part of Rathorai v1.
- This crate protects Cosmic Loop with non-bypassable arbitration
- Hooks: `enforce_cosmic_loop_activation()`, `before_council_arbitration()`, `on_lattice_sync()`
- Anomaly path: `report_anomaly` → informed `run_reflexion_cycle` from Cosmic Tick telemetry
- Apply-class API calls must pass `&CouncilArbitrationEngine`; wired path `handle_mercy_api_request` always does
- Apply-class payloads must pass `mercy-security` `admit_or_block` and are mapped into ambient \(g\)

## Features

| Feature | Effect |
|---------|--------|
| *(default)* | Pure v14 engines |
| `v13-compat` | Additive Conductable / MercyAligned / SimpleLatticeConductor |
| `web-demo` | tokio + axum demo surface |
| `full-clifford` | Clifford field extensions |

## Verify

```bash
cargo test -p lattice-conductor-v14
cargo test -p lattice-conductor-v14 --features v13-compat
cargo test -p mercy_tolc_operator_algebra
```

See also, in the Ra-Thor lineage archive: [`TIER_MAP.md`](https://github.com/Eternally-Thriving-Grandmasterism/Ra-Thor/blob/main/TIER_MAP.md), [`docs/LAYER_0_RUNTIME_BOUNDARY.md`](https://github.com/Eternally-Thriving-Grandmasterism/Ra-Thor/blob/main/docs/LAYER_0_RUNTIME_BOUNDARY.md), [`PRODUCTION_READINESS.md`](https://github.com/Eternally-Thriving-Grandmasterism/Ra-Thor/blob/main/PRODUCTION_READINESS.md).

Rathor.ai Lattice Conductor: tick-loop arbitration, runtime self-healing, and distributed mercy mesh.

