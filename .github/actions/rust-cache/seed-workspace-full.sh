#!/usr/bin/env bash
# Precompiles the `workspace-full` Rust cache profile on `develop`.
#
# Hashed into `shared-key` by `.github/actions/rust-cache/action.yml` so editing
# this script invalidates `workspace-full` without touching `workspace-dev`.
# Keep these commands aligned with `just build contract`, `just build test-node`,
# and `just build tests` in `justfile`.
set -euo pipefail

./build-contract.sh
cargo build -p mpc-node --release --features test-feature,debug-page
cargo build -p integration-tests --tests
