#!/usr/bin/env bash
set -Eeuo pipefail

if (($# != 2)); then
  echo "Usage: $0 <filesystem|sbom> <scenario-id>" >&2
  exit 2
fi

MODE="$1"
SCENARIO="$2"
OUT="/vagrant/validation/results/$SCENARIO/trivy/$MODE"
mkdir -p "$OUT"

command -v trivy >/dev/null || {
  echo "[ERROR] trivy not found" >&2
  exit 1
}

trivy --version >"$OUT/version.txt" 2>&1 || true

case "$MODE" in
  filesystem)
    sudo trivy fs --scanners vuln --exit-code 0 --no-progress \
      --offline-scan --format json --output "$OUT/report.json" /
    ;;
  sbom)
    SBOM="${SBOM_FILE:-/vagrant/validation/results/$SCENARIO/sbom/host.cdx.json}"
    [[ -s "$SBOM" ]] || {
      echo "[ERROR] SBOM not found: $SBOM" >&2
      exit 1
    }
    sudo trivy sbom --scanners vuln --exit-code 0 --no-progress \
      --offline-scan --format json --output "$OUT/report.json" "$SBOM"
    ;;
  *)
    echo "[ERROR] Mode must be filesystem or sbom" >&2
    exit 2
    ;;
esac

echo "[OK] Trivy $MODE results: $OUT/report.json"
