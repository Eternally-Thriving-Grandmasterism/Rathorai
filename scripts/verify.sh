#!/usr/bin/env bash
# RATHOR.AI™ Full Offline Verification Suite
# © 2026 Autonomicity Games Inc. | Author: Sherif (AlphaProMega) Botros
set -uo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$REPO_ROOT"

TMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/rathor-verify-XXXXXX")"
trap 'rm -rf "$TMP_DIR"' EXIT

RESULTS=()
PASS_COUNT=0
FAIL_COUNT=0

run_check() {
  local label="$1"
  shift
  echo ">>> [VERIFY] $label"
  if "$@"; then
    RESULTS+=("PASS  | $label")
    PASS_COUNT=$((PASS_COUNT + 1))
  else
    RESULTS+=("FAIL  | $label")
    FAIL_COUNT=$((FAIL_COUNT + 1))
  fi
  echo ""
}

echo "========================================================================"
echo "  RATHOR.AI™ — Full Verification Suite (Offline)"
echo "========================================================================"
echo ""

run_check "Rust workspace tests (cargo test --workspace --locked)" \
  cargo test --workspace --locked

run_check "Rust workspace clippy -D warnings (cargo clippy --workspace --all-targets --locked -- -D warnings)" \
  cargo clippy --workspace --all-targets --locked -- -D warnings

run_check "Rust governed tool-call demo + RT-RECEIPT-v1 chain verification" \
  bash -c "cargo run -q -p mercy-demo-harness -- scenario --auto --trail '$TMP_DIR/verify-trail.jsonl' --receipts '$TMP_DIR/verify-trail.receipts.jsonl' && node tools/rathor-cli/cli.js verify '$TMP_DIR/verify-trail.receipts.jsonl'"

run_check "Council simulator + RT-RECEIPT-v1 bundle verification" \
  bash -c "cargo run -q -p council --bin council_simulator -- --bundle '$TMP_DIR/council-bundle' && node tools/rathor-cli/cli.js verify '$TMP_DIR/council-bundle'"

run_check "Wave B unified receipt verifier & INNOVATE-LOCK-1 + FENCA suites" \
  bash -c 'node tests/rathor-verify-receipt-v1.test.js && node tests/innovate-lock-1.test.js'

run_check "Foundry adapter replay & Demo 4 (live Rust trail)" \
  bash -c "node tools/foundry-adapter/cli.js replay && node tools/foundry-adapter/cli.js demo4 --trail '$TMP_DIR/verify-trail.jsonl'"

run_check "Node tool, policy, Ed25519 & Demo 4 test suites" \
  bash -c 'node tests/foundry-adapter-cli-1.test.js && node tests/foundry-adapter-policy-ed25519-1.test.js && node tests/demo4-unified-trail-1.test.js'

run_check "MCP server & drop-in kits test suites" \
  bash -c 'node tools/rathor-mcp/test.js && node tests/rathor-mcp-stdio-1.test.js && node tests/rathor-dropin-kits-1.test.js'

run_check "Undeployed Sandbox API Worker (workers/api/ Vitest)" \
  bash -c 'if [ ! -d workers/api/node_modules ]; then npm --prefix workers/api ci; fi && npm --prefix workers/api test'


run_check "Wave C — Adapter SDK (policy lint/test + 3 offline sample adapters)" \
  node tests/adapter-sdk-1.test.js

run_check "Wave C — Benchmark & N=10 determinism harness" \
  node tests/bench-determinism-1.test.js

run_check "Wave C — Fuzz & mutation regression harness" \
  node tests/fuzz-regression-1.test.js

run_check "Wave C — Offline CycloneDX 1.5 SBOM & lockfile audit" \
  bash -c 'node tools/sbom/generate-sbom.js --check && node tests/sbom-generator-1.test.js'

run_check "Wave C — Signed provenance & caller-held Ed25519 key lifecycle" \
  node tests/provenance-and-key-lifecycle-1.test.js

run_check "Wave D — Dogfood self-governance loop (rathor dogfood + unified CLI tests)" \
  bash -c './scripts/dogfood.sh && node tests/dogfood-self-audit-1.test.js'

run_check "Claim-discipline & secrets sweep + unit tests" \
  bash -c 'node scripts/claim-and-secrets-sweep.js && node tests/claim-and-secrets-sweep-1.test.js'

run_check "Port 1 — Court sign-off check & public claim-lock wording tests" \
  bash -c 'node tests/court-signoff-1.test.js && node tests/public-claim-lock-1.test.js'

run_check "Foundation — Node test runner with quarantine (every tests/*.test.js, tests/QUARANTINE.md)" \
  node tests/run-node-tests.js

run_check "Foundation — Documentation internal-link & TOML integrity (scripts/validate-docs.py)" \
  python3 scripts/validate-docs.py

run_check "Foundation — AHP-EVIDENCE-1 lexical claim-support fixture walk" \
  node tests/ahp-evidence-1.test.js

echo "========================================================================"
echo "  VERIFICATION SUMMARY"
echo "========================================================================"
for r in "${RESULTS[@]}"; do
  echo "  $r"
done
echo "------------------------------------------------------------------------"
echo "  Passed: $PASS_COUNT   Failed: $FAIL_COUNT"
echo "========================================================================"

if [ "$FAIL_COUNT" -ne 0 ]; then
  exit 1
fi
