#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
binary=$(realpath "${1:?usage: validate_artifact.sh /path/to/rgnix}")
results="${RGNIX_ARTIFACT_RESULTS:-.local/artifact-validation}"
mkdir -p "$results"
sha256sum "$binary" > "$results/SHA256SUMS"
readelf -h -d --version-info "$binary" > "$results/ELF-INFO.txt"
if grep -E 'libssl\.so|libcrypto\.so' "$results/ELF-INFO.txt"; then
  echo "error: unexpected OpenSSL dynamic linkage found in $binary" >&2
  exit 1
fi
pqc_conf=$(mktemp)
trap 'rm -f "$pqc_conf"' EXIT
printf 'events {}\nhttp { server { listen 8080; return 200 ok; } }\n' > "$pqc_conf"
"$binary" check --require-pqc -c "$pqc_conf" > "$results/PQC-CAPABILITIES.txt"
rm -f "$pqc_conf"
trap - EXIT
for engine in hyper; do
  export RGNIX_ENGINE="$engine"
  for suite in integration ingress_recovery otlp_integration log_rotation product_features migration_integration; do
    python3 "scripts/$suite.py" "$binary"
  done
  mkdir -p "$results/$engine"
  for report in acceptance ingress-recovery log-rotation product-features; do
    cp ".local/$report.json" "$results/$engine/"
  done
done
python3 scripts/hyper_integration.py "$binary"
"${RGNIX_PROTOCOL_PYTHON:-python3}" scripts/hyper_protocols.py "$binary" --http3
