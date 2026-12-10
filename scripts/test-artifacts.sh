#!/bin/sh
# Cache the integration-test artifacts (release `mpc-node` built with
# test-feature,debug-page + the NEAR contract wasm) keyed by a hash of
# everything that determines them. `just t/tc/to/...` used to re-run
# `just setup` (system-dep probing plus both builds) before every test
# invocation; on a cache hit this is a hash computation and two symlinks.
#
# The cache is per-machine, under
# `${XDG_CACHE_HOME:-~/.cache}/sig-mpc/test-artifacts/<key>/` (override with
# MPC_TEST_ARTIFACT_CACHE_DIR). It is a local optimisation only: a miss
# always falls back to the real `just setup` build, and the harness only
# ever reads the two well-known target/ paths (see
# integration-tests/src/execute.rs and cluster/mod.rs).
set -eu

# Inputs that determine the artifacts. Anything outside these paths (docs,
# comments in unrelated tooling, ...) deliberately does not bust the cache.
PATHSPECS="chain-signatures signet-crypto signet-primitives Cargo.toml Cargo.lock .cargo rust-toolchain rust-toolchain.toml clippy.toml justfile build-contract.sh scripts/test-artifacts.sh"
FEATURES="test-node-features=test-feature,debug-page contract=near-build-non-reproducible-wasm"

[ -f Cargo.toml ] || { echo "test-artifacts: run from the workspace root" >&2; exit 1; }

cache_root() {
    root=${MPC_TEST_ARTIFACT_CACHE_DIR:-${XDG_CACHE_HOME:-$HOME/.cache}/sig-mpc/test-artifacts}
    case "$root" in
        /*) printf '%s\n' "$root" ;;
        *) printf '%s/%s\n' "$PWD" "$root" ;;
    esac
}

# Key = sha256 of: HEAD blob ids for the pathspecs, the working-tree diff
# vs HEAD for them (staged + unstaged tracked changes), the contents of
# untracked files under them, the rustc version, and the build features.
key() {
    git rev-parse HEAD >/dev/null
    {
        git ls-tree -r HEAD -- $PATHSPECS
        git diff HEAD -- $PATHSPECS
        git ls-files --others --exclude-standard -- $PATHSPECS | sort | while IFS= read -r f; do
            sha256sum "$f"
        done
        rustc -vV
        printf '%s\n' "$FEATURES"
    } | sha256sum | cut -d' ' -f1
}

store() {
    k=$1
    dest="$(cache_root)/$k"
    [ -f target/release/mpc-node ] || { echo "test-artifacts: target/release/mpc-node missing; build first" >&2; exit 1; }
    [ -f target/wasm32-unknown-unknown/release/mpc_contract.wasm ] || { echo "test-artifacts: contract wasm missing; build first" >&2; exit 1; }
    if [ -e "$dest/mpc-node" ]; then
        return 0
    fi
    tmp="$dest.tmp.$$"
    rm -rf "$tmp"
    mkdir -p "$tmp" "$(cache_root)"
    cp target/release/mpc-node "$tmp/mpc-node"
    cp target/wasm32-unknown-unknown/release/mpc_contract.wasm "$tmp/mpc_contract.wasm"
    chmod +x "$tmp/mpc-node"
    rm -rf "$dest"
    mv "$tmp" "$dest"
}

restore() {
    k=$1
    src="$(cache_root)/$k"
    [ -f "$src/mpc-node" ] || { echo "test-artifacts: no cached mpc-node for key $k" >&2; exit 1; }
    [ -f "$src/mpc_contract.wasm" ] || { echo "test-artifacts: no cached contract wasm for key $k" >&2; exit 1; }
    mkdir -p target/release target/wasm32-unknown-unknown/release
    ln -sf "$src/mpc-node" target/release/mpc-node
    ln -sf "$src/mpc_contract.wasm" target/wasm32-unknown-unknown/release/mpc_contract.wasm
}

cached() {
    [ -f "$(cache_root)/$1/mpc-node" ] && [ -f "$(cache_root)/$1/mpc_contract.wasm" ]
}

case "${1:-}" in
    key) key ;;
    cache-dir) cache_root ;;
    cached) cached "${2:?missing key}" ;;
    store) store "${2:?missing key}" ;;
    restore) restore "${2:?missing key}" ;;
    *) echo "usage: $0 {key|cache-dir|cached|store|restore} [key]" >&2; exit 2 ;;
esac
