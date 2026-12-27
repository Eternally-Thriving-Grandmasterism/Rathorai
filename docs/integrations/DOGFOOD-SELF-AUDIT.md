# RATHOR.AI Self-Governance Dogfood Loop (`rathor dogfood`) — DRAFT

> **Status:** DRAFT — local reference tooling under AG-SML v1.2 (source-available, not OSI open source). Not a third-party certification.

## Standing Rule `RATHORAI-DOGFOOD-1`

As `Rathorai` develops and grows, every new wave runs `Rathorai`'s own offline governance tools against `Rathorai` itself before shipping:

```bash
make dogfood
# or directly via the unified CLI:
node tools/rathor-cli/cli.js dogfood --out /tmp/rathor-dogfood-bundle
```

## What `rathor dogfood` Runs (7 Deterministic Offline Stages)

1. **`fenca_docs_audit`** — Audits `Rathorai`'s core public & integration documentation via `crates/fenca` (`fenca_audit`).
2. **`adapter_sdk_conformance`** — Lints all policy packs under `tools/foundry-adapter/policies/*.json`, runs policy fixture tests, and runs conformance across all three offline sample adapters.
3. **`council_admission_vote`** — Submits a structured self-audit governance proposal to the deterministic 3-seat standing council (`crates/council` `council_simulator --proposal-title ... --json`), verifying cosmic-loop and Layer 0 admission rules.
4. **`sbom_lockfile_audit`** — Verifies the offline CycloneDX 1.5 SBOM over `Cargo.lock` and `workers/api/package-lock.json`.
5. **`bench_determinism_check`** — Verifies strict `N=10` byte-identical `head_hash` determinism via `tools/bench/run-bench.js`.
6. **`provenance_manifest_checksums`** — Builds and verifies deterministic SHA-256 checksums for `tools/` via `tools/provenance/lib.js`.
7. **`claim_and_secrets_sweep`** — Runs `scripts/claim-and-secrets-sweep.js` to verify zero banned overclaim markers or secret patterns.

Each stage emits a canonical `RT-RECEIPT-v1` entry chained by `prev_hash` -> `hash`, writes `receipts.jsonl`, `manifest.json`, and `dogfood-report.json` (plus optional caller-held Ed25519 `signature.json` when `--sign-key <PEM>` is provided), and immediately verifies the bundle using `rathor verify`.

## Unified `rathor` CLI

Wave D also unifies top-level subcommand dispatch in `tools/rathor-cli/cli.js`:

- `rathor verify <bundle-dir-or-file> [...]`
- `rathor dogfood [--out <dir>] [--sign-key <PEM>] [--no-rust] [--json]`
- `rathor policy <lint|test|conformance> [...]`
- `rathor innovate-lock ...`
- `rathor sbom [--out <file>] [--check]`
- `rathor provenance <keygen|manifest|sign|verify> [...]`
- `rathor bench [--with-rust] [--out <file>]`
- `rathor fuzz`

## Wave D `INNOVATE-LOCK-1` Packet & Wave E Recycler Ledger

The Phase 1 dogfooding run harvested 9 real improvement ideas from `Rathorai`'s own crates, tools, and docs, passed them through `tools/innovate-lock/cli.js`, and committed:

- `examples/dogfood/wave-d-base-ideas.json` — harvested Phase 1 ideas with repo source anchors
- `examples/dogfood/packet.json` — verified deterministic `INNOVATE-LOCK-1` Cap-of-3 packet
- `examples/dogfood/wave-e-recycled-ideas.json` — cut high-signal ideas queued for Wave E (including `RT-KEYRING-v1` differential fuzzing, `deny.toml` license cross-checking inside `sbom`, MCP `dogfood_audit`/`sbom_audit` tools, and bench baseline regression thresholds)
