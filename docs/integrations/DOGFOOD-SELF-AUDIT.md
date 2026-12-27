# RATHOR.AI Self-Governance Dogfood Loop (`rathor dogfood`) — DRAFT

> **Status:** DRAFT — local reference tooling under AG-SML v1.2 (source-available, not OSI open source). Not a third-party certification.

## Standing Rule `RATHORAI-DOGFOOD-1`

As `Rathorai` develops and grows, every new wave runs `Rathorai`'s own offline governance tools against `Rathorai` itself before shipping:

```bash
make dogfood
# or directly via the script / unified CLI:
./scripts/dogfood.sh
node tools/rathor-cli/cli.js dogfood --out /tmp/rathor-dogfood-bundle
```

## What `rathor dogfood` Runs (9 Deterministic Offline Stages)

1. **`fenca_docs_audit`** — Audits `Rathorai`'s core public & integration documentation via `crates/fenca` (`fenca_audit`).
2. **`adapter_sdk_conformance`** — Lints all policy packs under `tools/foundry-adapter/policies/*.json`, runs policy fixture tests, and runs conformance across all three offline sample adapters.
3. **`council_admission_vote`** — Submits a structured self-audit governance proposal to the deterministic 3-seat standing council (`crates/council` `council_simulator --proposal-title ... --json`), verifying cosmic-loop and Layer 0 admission rules.
4. **`sbom_lockfile_audit`** — Verifies the offline CycloneDX 1.5 SBOM over `Cargo.lock` and `workers/api/package-lock.json`, cross-checking both workspace and third-party dependency licenses against `deny.toml` (with checksum-pinned offline `tools/sbom/cargo-licenses.lock.json` fallback when local Cargo registry cache entries are absent).
5. **`bench_determinism_check`** — Verifies strict `N=10` byte-identical `head_hash` determinism via `tools/bench/run-bench.js`.
6. **`provenance_manifest_checksums`** — Builds and verifies deterministic SHA-256 checksums for `tools/` via `tools/provenance/lib.js`.
7. **`claim_and_secrets_sweep`** — Runs `scripts/claim-and-secrets-sweep.js` to verify zero banned overclaim markers or secret patterns.
8. **`fuzz_regression_suites`** — Runs all 5 offline differential fuzz & regression suites via `tools/fuzz/run-fuzz.js` (policy JSON corpus, `RT-RECEIPT-v1` verifier mutations, MCP stdio framing corpus, `RT-KEYRING-v1` lifecycle corpus, and `RT-PROVENANCE-MANIFEST-v1` manifest/signature/path-escape corpus) with zero panics and clean-control verification.
9. **`bench_baseline_tolerance_check`** — Compares live `RT-BENCH-v1` throughput metrics and strict determinism `head_hash` against `tools/bench/baseline.json` (which records the pinned CI `runner_profile` beside per-metric hardware tolerances; CLI `--max-regression-pct` overrides every metric).

Each stage emits a canonical `RT-RECEIPT-v1` entry chained by `prev_hash` -> `hash`, writes `receipts.jsonl`, `manifest.json`, and `dogfood-report.json` (plus optional caller-held Ed25519 `signature.json` when `--sign-key <PEM>` is provided), and immediately verifies the bundle using `rathor verify`.

## Unified `rathor` CLI

Top-level subcommand dispatch in `tools/rathor-cli/cli.js`:

- `rathor verify <bundle-dir-or-file> [...]`
- `rathor dogfood [--out <dir>] [--sign-key <PEM>] [--no-rust] [--json]`
- `rathor policy <lint|test|conformance> [...]`
- `rathor innovate-lock ...`
- `rathor sbom [--out <file>] [--check] [--check-vendored-sync] [--strict-extra] [--refresh-vendored-lock [lock.json]]`
- `rathor provenance <keygen|manifest|sign|verify> [...]`
- `rathor bench [--with-rust] [--check-baseline <file>] [--max-regression-pct <N>] [--update-baseline [file] [--from-report <report.json>]] [--out <file>]`
- `rathor fuzz`

## `INNOVATE-LOCK-1` Dogfood Packets & Recycler Ledgers

Each dogfooding wave harvests concrete improvement ideas from `Rathorai`'s own crates, tools, tests, and docs, runs them through `tools/innovate-lock/cli.js`, and commits the deterministic packet and next-wave recycler ledger under `examples/dogfood/`:

- `examples/dogfood/wave-d-base-ideas.json`, `packet.json`, `wave-e-recycled-ideas.json` — Wave D baseline loop
- `examples/dogfood/wave-e-base-ideas.json`, `wave-e-packet.json`, `wave-f-recycled-ideas.json` — Wave E (`RT-KEYRING-v1` fuzzing, workspace `deny.toml` license audit, MCP `dogfood_audit`/`sbom_audit`, bench baseline check)
- `examples/dogfood/wave-f-base-ideas.json`, `wave-f-packet.json`, `wave-g-recycled-ideas.json` — Wave F (9-stage dogfood loop, third-party license audit, per-metric bench tolerances, 9-tool kit README sync, `RT-PROVENANCE-MANIFEST-v1` fuzzing)
- `examples/dogfood/wave-g-base-ideas.json`, `wave-g-packet.json`, `wave-h-recycled-ideas.json` — Wave G (offline checksum-pinned cargo license lock, pinned CI bench `runner_profile`, live `tools/list` README tool-count assertion, 9-stage dogfood doc sync, provenance symlink-dir & URL-encoded path-escape fuzzing)
- `examples/dogfood/wave-h-base-ideas.json`, `wave-h-packet.json`, `wave-i-recycled-ideas.json` — Wave H (strict SBOM vendored-lock drift check, build-time provenance symlink fail-closed, live dogfood doc stage-count gate, `--update-baseline` CLI helper, MCP `sbom_audit` third-party license provenance)
- `examples/dogfood/wave-i-base-ideas.json`, `wave-i-packet.json`, `wave-j-recycled-ideas.json` — Wave I (`--refresh-vendored-lock` CLI helper, build-time provenance symlink fuzzing in `run-fuzz.js`, full wave packet/ledger schema validation, deterministic dogfood SBOM provenance in `engine_record`, live `rathor --help` CLI subcommand parity gate)
- `examples/dogfood/wave-j-base-ideas.json`, `wave-j-packet.json`, `wave-k-recycled-ideas.json` — Wave J (CLI flag parity gate for `sbom`/`bench`, unified `rathor provenance` round-trip test, deterministic fuzz suite totals/categories in dogfood `engine_record`, SBOM `--strict-extra` orphaned-lock guard, unified `rathor bench --check-baseline --json` smoke test)
- `examples/dogfood/wave-k-base-ideas.json`, `wave-k-packet.json`, `wave-l-recycled-ideas.json` — Wave K (full unified CLI flag/subcommand parity, unified `rathor fuzz` smoke test, MCP `sbom_audit` `strictExtra: true`, deterministic `packet_sha256` recomputation across all committed wave packets, and `rathor provenance verify --keyring --as-of` rotation/revocation CLI test)
- `examples/dogfood/wave-l-base-ideas.json`, `wave-l-packet.json`, `wave-m-recycled-ideas.json` — Wave L (negative fail-closed `rathor policy` CLI tests, `rathor verify --keyring --as-of` dogfood bundle rotation/revocation test, MCP `dogfood_audit` fuzz & SBOM provenance exposure, offline `Makefile` target parity gate, and `rathor dogfood --no-rust --json` determinism test)
- `examples/dogfood/wave-m-base-ideas.json`, `wave-m-packet.json`, `wave-n-recycled-ideas.json` — Wave M (strict `make sbom` vendored-sync flags, negative unsigned `rathor verify --require-signature` dogfood test, pinned bench `baseline_runner_profile` & `tolerance_sources` in dogfood receipts, MCP `dogfood_audit` explicit `timestamp_utc` determinism test, and offline CI workflow parity gate)
