#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

if command -v msp-evidence >/dev/null 2>&1; then
  CLI="msp-evidence"
elif [[ -x "$REPO_ROOT/.venv/bin/msp-evidence" ]]; then
  CLI="$REPO_ROOT/.venv/bin/msp-evidence"
else
  echo "Error: msp-evidence not found in PATH or $REPO_ROOT/.venv/bin/msp-evidence" >&2
  exit 1
fi

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

echo "Running msp-evidence collect into $TMP_DIR..."
"$CLI" collect \
  --client "Acme Corp" \
  --framework cis-v8-ig1 \
  --out-dir "$TMP_DIR"

echo ""
echo "Generated files:"
ls -lh "$TMP_DIR"
echo ""
echo "Preview of gap-roadmap.md:"
head -n 30 "$TMP_DIR/gap-roadmap.md"
