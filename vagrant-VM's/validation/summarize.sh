#!/usr/bin/env bash
set -Eeuo pipefail

if (($# != 1)); then
  echo "Usage: $0 <scenario-id>" >&2
  exit 2
fi

SCENARIO="$1"
ROOT="${VALIDATION_RESULTS_ROOT:-/vagrant/validation/results}/$SCENARIO"
mkdir -p "$ROOT"

{
  echo "tool,mode,cve_id,product,version"

  if [[ -f "$ROOT/mirak/mirak_report.csv" ]]; then
    tail -n +2 "$ROOT/mirak/mirak_report.csv" |
      awk -F',' '
        NF >= 4 {
          cve = $1
          product = tolower($3)
          version = $4
          gsub(/"/, "", cve)
          gsub(/"/, "", product)
          gsub(/"/, "", version)
          if (product ~ /^(routinator|fort|fort-validator|fort_validator)$/) {
            print "mirak,advisories," cve "," product "," version
          }
        }
      '
  fi

  if [[ -f "$ROOT/trivy/filesystem/report.json" ]]; then
    jq -r '
      .Results[]?.Vulnerabilities[]?
      | select((.PkgName // "" | ascii_downcase)
          | test("^(routinator|fort|fort-validator|fort_validator)$"))
      | ["trivy", "filesystem", .VulnerabilityID, .PkgName, .InstalledVersion]
      | @csv
    ' "$ROOT/trivy/filesystem/report.json"
  fi

  if [[ -f "$ROOT/trivy/sbom/report.json" ]]; then
    jq -r '
      .Results[]?.Vulnerabilities[]?
      | select((.PkgName // "" | ascii_downcase)
          | test("^(routinator|fort|fort-validator|fort_validator)$"))
      | ["trivy", "sbom", .VulnerabilityID, .PkgName, .InstalledVersion]
      | @csv
    ' "$ROOT/trivy/sbom/report.json"
  fi

  if [[ -f "$ROOT/grype/filesystem/report.json" ]]; then
    jq -r '
      .matches[]?
      | select((.artifact.name // "" | ascii_downcase)
          | test("^(routinator|fort|fort-validator|fort_validator)$"))
      | ["grype", "filesystem", .vulnerability.id,
         .artifact.name, .artifact.version]
      | @csv
    ' "$ROOT/grype/filesystem/report.json"
  fi

  if [[ -f "$ROOT/grype/sbom/report.json" ]]; then
    jq -r '
      .matches[]?
      | select((.artifact.name // "" | ascii_downcase)
          | test("^(routinator|fort|fort-validator|fort_validator)$"))
      | ["grype", "sbom", .vulnerability.id,
         .artifact.name, .artifact.version]
      | @csv
    ' "$ROOT/grype/sbom/report.json"
  fi

  if [[ -f "$ROOT/vuls/baseline/localhost.json" ]]; then
    jq -r '
      .scannedCves // {}
      | to_entries[]
      | .key as $cve
      | .value
      | (.affectedPackages // [])[]
      | (.name // "" | ascii_downcase | sub(":.*$"; "")) as $name
      | select($name | test("^(routinator|fort|fort-validator|fort_validator)$"))
      | [$cve, $name, (.version // "-")]
      | ["vuls", "baseline"] + .
      | @csv
    ' "$ROOT/vuls/baseline/localhost.json"
  fi

  if [[ -f "$ROOT/vuls/cpe/localhost.json" ]]; then
    jq -r '
      def cpe_product:
        split(":") as $parts
        | if startswith("cpe:2.3:") and ($parts | length) >= 6 then
            {vendor: $parts[3], product: $parts[4], version: $parts[5]}
          elif startswith("cpe:/") and ($parts | length) >= 5 then
            {vendor: $parts[2], product: $parts[3], version: $parts[4]}
          else
            empty
          end;

      .scannedCves // {}
      | to_entries[]
      | .key as $cve
      | .value
      | (.cpeURIs // [])[]
      | cpe_product
      | if .vendor == "nlnetlabs" and .product == "routinator" then
          ["Routinator", .version]
        elif .vendor == "nicmx"
          and (.product | test("^(fort|fort-validator|fort_validator)$")) then
          ["Fort Validator", .version]
        else
          empty
        end
      | [$cve] + .
      | ["vuls", "cpe"] + .
      | @csv
    ' "$ROOT/vuls/cpe/localhost.json"
  fi
} >"$ROOT/validator-cves.csv"

echo "[OK] Summary: $ROOT/validator-cves.csv"
