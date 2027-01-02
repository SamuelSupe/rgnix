#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
cargo fmt --package rgnix -- --check
cargo test --locked --features "${RGNIX_CARGO_FEATURES:-}" -j "${CARGO_BUILD_JOBS:-2}"
cargo build --locked --features "${RGNIX_CARGO_FEATURES:-}" --bin rgnix -j "${CARGO_BUILD_JOBS:-2}"
python3 scripts/integration.py "${CARGO_TARGET_DIR:-target}/debug/rgnix"
python3 scripts/ingress_recovery.py "${CARGO_TARGET_DIR:-target}/debug/rgnix"
python3 scripts/otlp_integration.py "${CARGO_TARGET_DIR:-target}/debug/rgnix"
python3 scripts/log_rotation.py "${CARGO_TARGET_DIR:-target}/debug/rgnix"
python3 scripts/product_features.py "${CARGO_TARGET_DIR:-target}/debug/rgnix"
python3 scripts/migration_integration.py "${CARGO_TARGET_DIR:-target}/debug/rgnix"
python3 scripts/product_upgrade_v06.py "${CARGO_TARGET_DIR:-target}/debug/rgnix"
python3 scripts/agent_gateway_e2e.py "${CARGO_TARGET_DIR:-target}/debug/rgnix"
