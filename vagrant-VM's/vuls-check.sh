#!/usr/bin/env bash

set -euo pipefail

# Configuration
RESULTS_DIR="${1:-./results}"
CONFIG_FILE="${2:-./vuls-config.toml}"
TARGET="localhost"
REPORT_LOG="$RESULTS_DIR/vuls-report.log"

# Check dependencies
for cmd in vuls jq find sort grep head cut; do
    if ! command -v "$cmd" >/dev/null 2>&1; then
        echo "Error: $cmd is required but was not found."
        exit 1
    fi
done

if [[ ! -f "$CONFIG_FILE" ]]; then
    echo "Error: Vuls configuration not found: $CONFIG_FILE"
    exit 1
fi

if [[ ! -d "$RESULTS_DIR" ]]; then
    echo "Error: results directory not found: $RESULTS_DIR"
    exit 1
fi

echo "========================================"
echo "          VULS REPORT VALIDATION"
echo "========================================"
echo

# Generate Vuls report and save its terminal output.
echo "=== Generating Vuls Report ==="

if ! vuls report \
    -config="$CONFIG_FILE" \
    -results-dir="$RESULTS_DIR" \
    > "$REPORT_LOG" 2>&1; then

    echo "[ERROR] Vuls report failed."
    echo "Check: $REPORT_LOG"
    exit 1
fi

echo "[OK] Report generated."
echo "Report output: $REPORT_LOG"

echo
echo "=== Locating Latest Result ==="

LATEST=$(
    find "$RESULTS_DIR" -type f -name "${TARGET}.json" \
        -printf '%T@ %p\n' |
        sort -nr |
        head -n1 |
        cut -d' ' -f2-
)

if [[ -z "$LATEST" ]]; then
    echo "Error: no Vuls result file found."
    exit 1
fi

echo "Result: $LATEST"
echo

# Check installed software.
echo "=== Installed Software ==="

if command -v routinator >/dev/null 2>&1; then
    echo "[FOUND] routinator"
else
    echo "[NOT FOUND] routinator"
fi

if command -v fort >/dev/null 2>&1; then
    echo "[FOUND] fort"
else
    echo "[NOT FOUND] fort"
fi

echo

# Read CPEs exclusively from TOML.
echo "=== Reading Configured CPEs ==="

mapfile -t CPES < <(
    grep -oE '"cpe:2\.3:[^"]+"' "$CONFIG_FILE" |
    tr -d '"'
)

if [[ ${#CPES[@]} -eq 0 ]]; then
    echo "[ERROR] No CPEs found in configuration."
    exit 1
fi

# Process CVEs associated with configured products.
echo
echo "=== Vulnerability Report ==="

for cpe in "${CPES[@]}"; do

    IFS=':' read -r _ _ _ vendor product _ <<< "$cpe"

    case "$vendor:$product" in
        nicmx:fort|nicmx:fort-validator|nicmx:fort_validator)
            name="FORT Validator"
            ;;
        nlnetlabs:routinator)
            name="Routinator"
            ;;
        *)
            continue
            ;;
    esac

    echo
    echo "=== $name ==="

    jq -r --arg cpe "$cpe" '
        def vendor_product:
            . as $c |
            ($c | split(":")) as $p |
            if ($c | startswith("cpe:2.3:")) then
                {vendor: $p[3], product: $p[4]}
            elif ($c | startswith("cpe:/")) then
                {vendor: $p[2], product: $p[3]}
            else
                null
            end;

        ($cpe | vendor_product) as $target |

        [
            (.scannedCves // {}) | to_entries[] |
            select(
                any(
                    (.value.cpeURIs // [])[];
                    (vendor_product) == $target
                )
            ) |
            .key
        ] as $cves |

        "Total detected CVEs: \($cves | length)",
        (
            if ($cves | length) > 0 then
                $cves[]
            else
                "No CVEs found."
            end
        )
    ' "$LATEST"

done

echo
echo "========================================"
echo "          VALIDATION COMPLETED"
echo "========================================"
