#!/usr/bin/env bash
# RATHOR.AI™ One-Command Offline Demo Runner (Demos 1-4 + Sandbox Worker)
# © 2026 Autonomicity Games Inc. | Author: Sherif (AlphaProMega) Botros
# Motto: "Right is Live, Left is Noise!"
set -uo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$REPO_ROOT"

TMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/rathor-demo-all-XXXXXX")"
trap 'rm -rf "$TMP_DIR"' EXIT
TRAIL_FILE="$TMP_DIR/mercy-demo-trail.jsonl"

RESULTS=()
PASS_COUNT=0
FAIL_COUNT=0

run_step() {
  local label="$1"
  shift
  echo "------------------------------------------------------------------------"
  echo ">>> $label"
  echo "------------------------------------------------------------------------"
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
echo "  RATHOR.AI™ — One-Command Offline Demo Runner (Demos 1-4 + Sandbox)"
echo "  Honesty Notice: local reference implementation, synthetic data,"
echo "  no live Foundry/AIP connection, workers/api/ is an undeployed sandbox."
echo "  Motto: Right is Live, Left is Noise!"
echo "========================================================================"
echo ""

run_step "Demo 1 — Governance Adapter Replay & Tamper Proof" \
  node tools/foundry-adapter/cli.js replay

run_step "Demo 1b — Synthetic Foundry/AIP Ontology Fixtures Evaluation" \
  bash -c 'node tools/foundry-adapter/cli.js evaluate docs/integrations/foundry-aip-synthetic-fixtures.json > /dev/null && echo "Evaluated 6 synthetic Foundry/AIP-shaped requests cleanly."'

run_step "Demo 2 — Stdio MCP Server & Drop-In Kits (claude/cursor)" \
  bash -c 'node tools/rathor-mcp/test.js && node tests/rathor-mcp-stdio-1.test.js && node tests/rathor-dropin-kits-1.test.js'

run_step "Demo 3 — Rust 12-Step Governed Tool-Call Harness + mercy-admit" \
  bash -c "cargo run -q -p mercy-demo-harness -- scenario --auto --trail '$TRAIL_FILE' > '$TMP_DIR/demo3.log' && \
    echo \"mercy-demo-harness completed 12 steps (trail lines: \$(wc -l < '$TRAIL_FILE'))\" && \
    cargo run -q -p mercy-security --bin mercy-admit -- fixtures/mercy-security/benign/model_card_clean.md > /dev/null && \
    echo 'mercy-admit benign fixture: ADMIT' && \
    if cargo run -q -p mercy-security --bin mercy-admit -- fixtures/mercy-security/blocked/shell_network_combo.txt > /dev/null 2>&1; then \
      echo 'ERROR: blocked fixture unexpectedly admitted'; exit 1; \
    else \
      echo 'mercy-admit blocked fixture: BLOCK (expected)'; \
    fi"

run_step "Demo 4 — Unified Cross-Engine SHA-256 Trail (Live Rust + Adapter + Ed25519)" \
  node tools/foundry-adapter/cli.js demo4 --trail "$TRAIL_FILE"

run_step "Sandbox Bonus — Undeployed API Worker (workers/api/ Vitest)" \
  bash -c 'if [ ! -d workers/api/node_modules ]; then npm --prefix workers/api ci; fi && npm --prefix workers/api test'

echo "========================================================================"
echo "  DEMO SUMMARY"
echo "========================================================================"
for r in "${RESULTS[@]}"; do
  echo "  $r"
done
echo "------------------------------------------------------------------------"
echo "  Passed: $PASS_COUNT   Failed: $FAIL_COUNT"
echo "  Reminder: local reference implementation, synthetic data, no live"
echo "  Foundry/AIP connection, workers/api/ is an undeployed sandbox."
echo "========================================================================"

if [ "$FAIL_COUNT" -ne 0 ]; then
  exit 1
fi
