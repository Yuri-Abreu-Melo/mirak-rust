#!/usr/bin/env bash
set -Eeuo pipefail

if (($# != 1)); then
  echo "Usage: $0 <scenario-id>" >&2
  exit 2
fi

SCENARIO="$1"
OUT="/vagrant/validation/results/$SCENARIO/sbom"
mkdir -p "$OUT"

command -v syft >/dev/null || {
  echo "[ERROR] syft not found" >&2
  exit 1
}
command -v jq >/dev/null || {
  echo "[ERROR] jq not found" >&2
  exit 1
}

syft version >"$OUT/syft-version.txt" 2>&1 || true
RAW_SBOM="$OUT/host.syft-raw.cdx.json"
HOST_SBOM="$OUT/host.cdx.json"
sudo syft dir:/ -o "cyclonedx-json=$RAW_SBOM"

OS_ID="$(awk -F= '$1 == "ID" { gsub(/"/, "", $2); print $2; exit }' /etc/os-release)"
case "$OS_ID" in
  debian|ubuntu) OS_PURL_PREFIX="pkg:deb/" ;;
  fedora) OS_PURL_PREFIX="pkg:rpm/" ;;
  alpine) OS_PURL_PREFIX="pkg:apk/" ;;
  *)
    echo "[ERROR] Cannot select the host OS package type for '$OS_ID'." >&2
    echo "Set HOST_OS_PURL_PREFIX to the expected package URL prefix." >&2
    exit 1
    ;;
esac
OS_PURL_PREFIX="${HOST_OS_PURL_PREFIX:-$OS_PURL_PREFIX}"

jq --arg os_purl_prefix "$OS_PURL_PREFIX" '
  def is_os_package:
    ((.purl // "") | test("^pkg:(deb|rpm|apk)/"));

  .components |= map(
    select(
      (.purl // "") as $purl
      | ((is_os_package | not) or ($purl | startswith($os_purl_prefix)))
    )
  )
  | ([.components[]? | .["bom-ref"] // empty]) as $component_refs
  | if (.dependencies | type) == "array" then
      .dependencies |= map(
        select(.ref as $ref | ($component_refs | index($ref)) != null)
        | .dependsOn |= (
            (. // [])
            | map(select(. as $ref | ($component_refs | index($ref)) != null))
          )
      )
    else
      .
    end
' "$RAW_SBOM" >"$HOST_SBOM" || {
  echo "[ERROR] Could not create the host-compatible CycloneDX SBOM." >&2
  exit 1
}

jq -e '.bomFormat == "CycloneDX" and (.components | type == "array")' \
  "$HOST_SBOM" >/dev/null || {
  echo "[ERROR] Generated host SBOM is not a valid CycloneDX document." >&2
  exit 1
}

echo "[INFO] Syft raw SBOM: $RAW_SBOM"
echo "[INFO] Filtered to host package type '$OS_PURL_PREFIX'; non-OS components retained."
echo "[OK] Shared Trivy/Grype SBOM: $HOST_SBOM"
