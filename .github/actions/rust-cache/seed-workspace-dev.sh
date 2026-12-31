#!/usr/bin/env bash
# Precompiles the `workspace-dev` Rust cache profile on `develop`.
#
# Hashed into `shared-key` by `.github/actions/rust-cache/action.yml` so editing
# this script invalidates `workspace-dev` without touching `workspace-full`.
# Keep these commands aligned with `just lint` and `just test-unit` in `justfile`.
set -euo pipefail

./build-contract.sh
cargo check --workspace --all-targets --all-features
cargo test --workspace --exclude integration-tests --exclude mpc-stack --no-run
cargo test -p mpc-stack --no-run
cargo test -p mpc-node --lib --features test-feature --no-run
