#!/usr/bin/env bash
# Downloads the two large NIST ACVP SLH-DSA vector files that validate_acvp.py and
# gen_fixtures.py read. They are not committed because together they are about 69 MB.
# The commit is the one recorded in acvp/SOURCE.txt.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
commit="c719d09ba78c58c8a2083f0967c23fafb2e088bc"
base="https://raw.githubusercontent.com/usnistgov/ACVP-Server/${commit}/gen-val/json-files"
for name in SLH-DSA-sigGen-FIPS205 SLH-DSA-sigVer-FIPS205; do
  curl -fsSL "${base}/${name}/internalProjection.json" -o "${here}/acvp/${name}.internalProjection.json"
  echo "fetched ${name}"
done
