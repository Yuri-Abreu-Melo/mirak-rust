#!/usr/bin/env bash
set -Eeuo pipefail

if (($# != 2)); then
  echo "Usage: $0 <baseline|cpe> <scenario-id>" >&2
  exit 2
fi

MODE="$1"
SCENARIO="$2"
BASE_CONFIG="${VULS_BASE_CONFIG:-/home/vagrant/config.toml}"
CPE_CONFIG="${VULS_CPE_CONFIG:-/vagrant/vuls-config.toml}"
OUT="/vagrant/validation/results/$SCENARIO/vuls/$MODE"
RESULTS="/opt/vuls/results/$SCENARIO/$MODE"

case "$MODE" in
  baseline) CONFIG="$BASE_CONFIG" ;;
  cpe) CONFIG="$CPE_CONFIG" ;;
  *) echo "[ERROR] Mode must be baseline or cpe" >&2; exit 2 ;;
esac

command -v vuls >/dev/null || {
  echo "[ERROR] vuls not found" >&2
  exit 1
}
[[ -r "$CONFIG" ]] || {
  echo "[ERROR] Vuls config not found: $CONFIG" >&2
  exit 1
}

mkdir -p "$OUT"
sudo mkdir -p "$RESULTS"

vuls --version >"$OUT/version.txt" 2>&1 || true
sudo vuls scan "-config=$CONFIG" "-results-dir=$RESULTS" localhost \
  >"$OUT/scan.txt" 2>&1
sudo vuls report "-config=$CONFIG" "-results-dir=$RESULTS" \
  -format-json -format-full-text -to-localfile \
  >"$OUT/report.txt" 2>&1

JSON_SOURCE="$(sudo find "$RESULTS" -type f -name localhost.json -print -quit)"
TEXT_SOURCE="${JSON_SOURCE%.json}_full.txt"
[[ -n "$JSON_SOURCE" ]] || {
  echo "[ERROR] localhost.json was not created" >&2
  exit 1
}
sudo install -m 0644 "$JSON_SOURCE" "$OUT/localhost.json"
if [[ -f "$TEXT_SOURCE" ]]; then
  sudo install -m 0644 "$TEXT_SOURCE" "$OUT/localhost_full.txt"
fi

if [[ "$MODE" == cpe ]]; then
  sudo bash /vagrant/vuls-check.sh "$RESULTS" "$CONFIG" \
    >"$OUT/validator-cves.txt" 2>&1
fi

echo "[OK] Vuls $MODE results: $OUT"
