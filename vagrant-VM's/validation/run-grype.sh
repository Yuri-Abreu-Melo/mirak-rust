#!/usr/bin/env bash
set -Eeuo pipefail

if (($# != 2)); then
  echo "Usage: $0 <filesystem|sbom> <scenario-id>" >&2
  exit 2
fi

MODE="$1"
SCENARIO="$2"
OUT="/vagrant/validation/results/$SCENARIO/grype/$MODE"
mkdir -p "$OUT"

command -v grype >/dev/null || {
  echo "[ERROR] grype not found" >&2
  exit 1
}

grype version >"$OUT/version.txt" 2>&1 || true

case "$MODE" in
  filesystem)
    sudo grype dir:/ -o json >"$OUT/report.json"
    ;;
  sbom)
    SBOM="${SBOM_FILE:-/vagrant/validation/results/$SCENARIO/sbom/host.cdx.json}"
    [[ -s "$SBOM" ]] || {
      echo "[ERROR] SBOM not found: $SBOM" >&2
      exit 1
    }
    sudo grype "sbom:$SBOM" -o json >"$OUT/report.json"
    ;;
  *)
    echo "[ERROR] Mode must be filesystem or sbom" >&2
    exit 2
    ;;
esac

echo "[OK] Grype $MODE results: $OUT/report.json"
