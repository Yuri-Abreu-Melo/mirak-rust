#!/usr/bin/env bash
set -Eeuo pipefail

if (($# != 1)); then
  echo "Usage: $0 <scenario-id>" >&2
  exit 2
fi

SCENARIO="$1"
MIRAK_BIN="${MIRAK_BIN:-/home/vagrant/mirak-app/mirak}"
MIRAK_KEY_FILE="${MIRAK_KEY_FILE:-}"
OUT="/vagrant/validation/results/$SCENARIO/mirak"

mkdir -p "$OUT"
[[ -x "$MIRAK_BIN" ]] || {
  echo "[ERROR] MIRAK executable not found: $MIRAK_BIN" >&2
  exit 1
}

args=()
if [[ -n "$MIRAK_KEY_FILE" ]]; then
  args+=(--key-file "$MIRAK_KEY_FILE")
fi

"$MIRAK_BIN" --version >"$OUT/version.txt" 2>&1 || true
"$MIRAK_BIN" "${args[@]}" >"$OUT/scan.txt" 2>&1

if [[ -f "$HOME/mirak_report.csv" ]]; then
  cp "$HOME/mirak_report.csv" "$OUT/mirak_report.csv"
fi

echo "[OK] MIRAK results: $OUT"
