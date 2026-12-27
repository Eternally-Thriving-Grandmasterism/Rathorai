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

### How the next-wave recycler ledger is generated

The `innovate-lock --recycler-out` ledger keeps every base idea whose full text does not appear in the Cap-of-3 seed corpus. Seed titles, summaries, and kill tests quote each idea only as an excerpt of at most 80 characters (77 characters plus `...`), so base ideas longer than that never match and the raw recycler output keeps nearly all of them (for Wave N it carries all 8). The committed next-wave ledger `examples/dogfood/wave-<next>-recycled-ideas.json` is therefore derived deterministically from the committed wave base-ideas file:

1. Harvest 8 base ideas into `wave-<wave>-base-ideas.json`: the first 3 summarize the work delivered in that wave, and the last 5 are concrete ideas for the next wave.
2. Run `rathor innovate-lock --project rathorai-wave-<wave>-dogfood --ideas examples/dogfood/wave-<wave>-base-ideas.json --out <dir>` and commit `<dir>/packet.json` as `wave-<wave>-packet.json`.
3. Write `wave-<next>-recycled-ideas.json` as `{ "schema": "INNOVATE-RECYCLER-LEDGER-1", "base_ideas": <entries 4-8 of wave-<wave>-base-ideas.json, verbatim and in order>, "recycled_count": 5 }`.

From Wave G onward, every committed next-wave ledger follows this rule byte-for-byte, and `tests/dogfood-self-audit-1.test.js` asserts it.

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
- `examples/dogfood/wave-n-base-ideas.json`, `wave-n-packet.json`, `wave-o-recycled-ideas.json` — Wave N (strict ISO-8601 UTC `--timestamp` validation for `rathor dogfood` and `rathor sbom`, MCP `dogfood_audit` bench `baseline_runner_profile` & `tolerance_sources` exposure, dogfood `receipts.jsonl` tamper-detection test, `make sbom` vs `rathor sbom` sha256 parity test, and documented deterministic next-wave recycler ledger rule)
- `examples/dogfood/wave-o-base-ideas.json`, `wave-o-packet.json`, `wave-p-recycled-ideas.json` — Wave O (strict ISO-8601 UTC calendar validation for MCP `sbom_audit` `timestamp_utc`, clear invalid-timestamp error from MCP `dogfood_audit`, fail-closed `rathor sbom --timestamp` with a missing value, dogfood `manifest.json` `head_hash` tamper-detection test, and `rathor verify` cross-check of `dogfood-report.json` `ok`, `stages_passed` & `head_hash`)
- `examples/dogfood/wave-p-base-ideas.json`, `wave-p-packet.json`, `wave-q-recycled-ideas.json` — Wave P (`rathor verify` cross-checks of dogfood `manifest.json` `stages_passed` & `stages_total` with or without `dogfood-report.json`, and of `dogfood-report.json` `stages[].passed`, `verify_result.ok` & `signed`, each with tamper tests)
- `examples/dogfood/wave-q-base-ideas.json`, `wave-q-packet.json`, `wave-r-recycled-ideas.json` — Wave Q (`rathor verify` cross-checks of `dogfood-report.json` `schema`, `verify_result.count`, `verify_result.head_hash` & `stages[].reason_codes`, and of dogfood `manifest.json` `sources`, fail-closed on a present report missing `stages`, `verify_result` or `signed`, and a single report of a wrong manifest `stages_passed`, each with tamper tests)
