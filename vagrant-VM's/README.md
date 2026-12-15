# Validator vulnerability test

This directory provides a small manual test workflow for comparing MIRAK,
Vuls, Trivy, and Grype on Routinator and Fort. It does not run a full Vagrant
test suite automatically.

## Result directories

Every command receives a scenario ID and writes its output under:

```text
/vagrant/validation/results/<scenario-id>/
```

Example scenario IDs:

```text
debian12-routinator-0.15.3-apt-fort-1.6.2
debian12-routinator-0.15.3-cargo-fort-1.6.2
```

## MIRAK

```sh
MIRAK_BIN=/home/vagrant/mirak-app/mirak \
  bash /vagrant/validation/run-mirak.sh \
  debian12-routinator-0.15.3-apt-fort-1.6.2
```

With an optional NVD key:

```sh
MIRAK_KEY_FILE=/home/vagrant/nvd-key.txt \
MIRAK_BIN=/home/vagrant/mirak-app/mirak \
  bash /vagrant/validation/run-mirak.sh \
  debian12-routinator-0.15.3-apt-fort-1.6.2
```

## Vuls

Baseline scan without manually declared validator CPEs:

```sh
bash /vagrant/validation/run-vuls.sh baseline \
  debian12-routinator-0.15.3-apt-fort-1.6.2
```

Scan with CPEs from `/vagrant/vuls-config.toml`:

```sh
bash /vagrant/validation/run-vuls.sh cpe \
  debian12-routinator-0.15.3-apt-fort-1.6.2
```

Update the Routinator and Fort versions in `vuls-config.toml` before using the
CPE mode.

## Trivy

Filesystem scan:

```sh
bash /vagrant/validation/run-trivy.sh filesystem \
  debian12-routinator-0.15.3-apt-fort-1.6.2
```

SBOM scan:

```sh
bash /vagrant/validation/generate-sbom.sh \
  debian12-routinator-0.15.3-apt-fort-1.6.2
bash /vagrant/validation/run-trivy.sh sbom \
  debian12-routinator-0.15.3-apt-fort-1.6.2
```

The shared CycloneDX SBOM is at
`/vagrant/validation/results/<scenario-id>/sbom/host.cdx.json`. The raw Syft
output is preserved as `host.syft-raw.cdx.json`. Confirm that the shared SBOM
contains Routinator and Fort before treating a missing scan result as a miss;
Syft may not identify Fort built from source.

To use a different SBOM, set `SBOM_FILE` in the second command.

The Trivy runner uses `--offline-scan` so it does not try to resolve
dependencies from remote Maven repositories while scanning the whole
filesystem. Its vulnerability database can still be downloaded or updated.
This avoids unrelated Maven rate limits, but dependency findings that require
remote resolution may be incomplete.

Syft can also discover package databases belonging to nested or cached
filesystems, which can put multiple OS package types in one SBOM. Trivy does
not accept mixed Debian/APK/RPM package sets in a single SBOM. The generator
preserves the raw Syft output, then creates the shared `host.cdx.json` with
only the current host's OS package type and all non-OS components. Trivy and
Grype consume this same normalized SBOM.

## Grype

Filesystem scan:

```sh
bash /vagrant/validation/run-grype.sh filesystem \
  debian12-routinator-0.15.3-apt-fort-1.6.2
```

SBOM scan:

```sh
bash /vagrant/validation/run-grype.sh sbom \
  debian12-routinator-0.15.3-apt-fort-1.6.2
```

## Summary

After running the tools, list validator-related CVE IDs found in each report:

```sh
bash /vagrant/validation/summarize.sh \
  debian12-routinator-0.15.3-apt-fort-1.6.2
```

The summary is written to:

```text
/vagrant/validation/results/<scenario-id>/validator-cves.csv
```

This summary includes only Routinator and Fort findings: Trivy and Grype are
filtered by validator package name, Vuls baseline by affected package name,
Vuls CPE mode by Routinator/Fort CPE vendor and product, and MIRAK by product
name (excluding dependency findings). It is a candidate list for manual
curation, not an automatic verdict: verify the exact product, installed
version, affected-version range, and advisory conditions before deciding
whether each CVE applies or is a false positive. Full unfiltered reports
remain in each tool's directory.
