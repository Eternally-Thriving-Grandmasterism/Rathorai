#!/usr/bin/env bash
# RATHOR.AI™ Self-Governance Dogfood Runner (Standing Rule RATHORAI-DOGFOOD-1)
# © 2026 Autonomicity Games Inc. | Author: Sherif (AlphaProMega) Botros
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$REPO_ROOT"

OUT_DIR="${1:-}"
if [ -n "$OUT_DIR" ]; then
  exec node tools/rathor-cli/cli.js dogfood --out "$OUT_DIR"
else
  TMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/rathor-dogfood-XXXXXX")"
  trap 'rm -rf "$TMP_DIR"' EXIT
  node tools/rathor-cli/cli.js dogfood --out "$TMP_DIR"
fi
