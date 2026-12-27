#!/usr/bin/env bash
# Build a checksummed offline NDA walkthrough bundle (archive + SHA256SUMS.txt).
# © 2026 Autonomicity Games Inc. | Author: Sherif (AlphaProMega) Botros
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
OUT_DIR="${1:-/tmp/rathorai-offline-demo-bundle}"
ARCHIVE_NAME="rathorai-offline-demo-bundle.tar.gz"

mkdir -p "$OUT_DIR"
cd "$REPO_ROOT"

git archive --format=tar.gz --prefix=rathorai-offline-demo/ -o "$OUT_DIR/$ARCHIVE_NAME" HEAD

(
  cd "$OUT_DIR"
  sha256sum "$ARCHIVE_NAME" > SHA256SUMS.txt
)

echo "Built offline demo bundle:"
echo "  Archive:   $OUT_DIR/$ARCHIVE_NAME"
echo "  Checksums: $OUT_DIR/SHA256SUMS.txt"
cat "$OUT_DIR/SHA256SUMS.txt"
