# MPC integration test runner
# Install just: https://just.systems/man/en/packages.html

_home := env_var_or_default('HOME', '')
_caller_path := env_var_or_default('XTASK_CALLER_PATH', env_var_or_default('PATH', ''))
_has_rustup := if _home != "" { path_exists(_home + "/.cargo/bin/rustup") } else { "false" }
_rustup_prefix := if _has_rustup == "true" { _home + "/.cargo/bin:" } else { "" }
_cargo_fallback := if _home != "" { if _has_rustup == "true" { "" } else { ":" + _home + "/.cargo/bin" } } else { "" }
_user_tool_bins := if _home != "" { _cargo_fallback + ":" + _home + "/.foundry/bin:" + _home + "/.local/bin:" + _home + "/.compact/bin:" + _home + "/.dpm/bin:" + _home + "/.local/share/solana/install/active_release/bin" } else { "" }
export XTASK_CALLER_PATH := _caller_path
export PATH := _rustup_prefix + _caller_path + _user_tool_bins

# List available recipes
default:
    @just --list

# Bootstrap native C linker + rustup/cargo on bare machines (install only), then run `cargo xtask`.
# `xtask` is a root workspace member, so a cold Cargo cache resolves workspace manifests on first run.
_xtask $action $scope="" $extra_scope="":
    #!/usr/bin/env sh
    set -eu
    has_cc=0
    if command -v cc >/dev/null 2>&1; then has_cc=1; fi
    has_clang=0
    if command -v clang >/dev/null 2>&1; then has_clang=1; fi
    has_linker=0
    if [ "$has_cc" = 1 ] || [ "$has_clang" = 1 ]; then has_linker=1; fi
    has_cargo=0
    if command -v cargo >/dev/null 2>&1; then has_cargo=1; fi
    if [ "$has_linker" = 0 ] || [ "$has_cargo" = 0 ]; then
        for s in "$scope" "$extra_scope"; do
            case "$s" in
                ""|core|node|midnight|solana|canton|act|all|extended|--extended) ;;
                *) printf 'unknown scope: %s\n' "$s" >&2; exit 2 ;;
            esac
        done
        if [ "$action" = "check" ]; then
            if [ "$has_linker" = 0 ]; then
                printf 'missing - C compiler/linker (cc / clang, needed to build xtask)\n' >&2
                printf '  fix: sudo apt-get install -y build-essential clang (Linux) or xcode-select --install (macOS)\n' >&2
            fi
            if [ "$has_cargo" = 0 ]; then
                printf 'missing - cargo / rustup (needed to run xtask tool checks)\n' >&2
                printf '  fix: run `just setup` or curl --proto '\''=https'\'' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal\n' >&2
            fi
            exit 1
        fi
        if [ "${SETUP_DEPS_SKIP:-0}" = "1" ]; then
            printf 'skipping dependency install (SETUP_DEPS_SKIP=1)\n'
            exit 0
        fi
        if [ "${SETUP_DEPS_FORCE:-0}" != "1" ] && { [ "${GITHUB_ACTIONS:-}" = "true" ] || [ "${CI:-}" = "true" ]; }; then
            printf 'skipping dependency install (CI detected; SETUP_DEPS_FORCE=1 to override)\n'
            exit 0
        fi
        os="$(uname -s)"
        if [ "$os" = "Linux" ]; then
            pkgs=""
            [ "$has_cc" = 0 ] && pkgs="$pkgs build-essential clang"
            if [ "$has_cargo" = 0 ] && ! command -v curl >/dev/null 2>&1; then pkgs="$pkgs curl"; fi
            if [ -n "$pkgs" ]; then
                # shellcheck disable=SC2086
                sudo apt-get update && sudo apt-get install -y $pkgs
            fi
        elif [ "$has_linker" = 0 ]; then
            printf 'missing - C compiler/linker (cc / clang, needed to build xtask)\n' >&2
            printf '  fix: xcode-select --install\n' >&2
            exit 1
        fi
        if [ "$has_cargo" = 0 ]; then
            toolchain="$(sed -n 's/^channel = "\(.*\)"/\1/p' rust-toolchain.toml)"
            curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal --default-toolchain "$toolchain"
        fi
    fi
    set -- xtask "$action"
    [ -n "$scope" ] && set -- "$@" "$scope"
    [ -n "$extra_scope" ] && set -- "$@" "$extra_scope"
    if ! command -v cc >/dev/null 2>&1 && command -v clang >/dev/null 2>&1; then
        exec cargo --config 'target."cfg(all())".linker="clang"' "$@"
    fi
    exec cargo "$@"

# Check system dependencies without installing (Linux/macOS)
# Usage: just setup-check [scope] (core | node | midnight | solana | canton | act | all)
setup-check scope="core": (_xtask "check" scope)
alias sc := setup-check

# Install missing system tools for a scope without building workspace artifacts
tools-core: (_xtask "install" "core")
tools-node: (_xtask "install" "node")
tools-midnight: (_xtask "install" "midnight")
tools-solana: (_xtask "install" "solana")
tools-canton: (_xtask "install" "canton")
tools-act: (_xtask "install" "act")
tools-all: (_xtask "install" "all")

# Install missing system deps (if needed), then build WASM contract + local mpc-node binary
# Usage: just setup [scope] (core | midnight | solana | canton | all | act)
# `just setup act` installs the act CI runner only (no artifact build); `just setup "" <scope>` is kept for compatibility.
# Auto-skips tool install on CI (SETUP_DEPS_FORCE=1 to override) and with SETUP_DEPS_SKIP=1.
setup $scope="core" $_legacy_scope="":
    #!/usr/bin/env sh
    set -eu
    effective="$scope"
    if [ -z "$effective" ] && [ -n "$_legacy_scope" ]; then
        effective="$_legacy_scope"
    elif [ -n "$_legacy_scope" ]; then
        printf 'unexpected second argument to `just setup`: %s\n' "$_legacy_scope" >&2
        exit 2
    fi
    if [ "$effective" = "act" ]; then
        just _xtask install act
        exit 0
    fi
    if [ -z "$effective" ] || [ "$effective" = "core" ] || [ "$effective" = "all" ] || [ "$effective" = "extended" ] || [ "$effective" = "--extended" ]; then
        just _xtask install "$effective"
    else
        just _xtask install core "$effective"
    fi
    just build contract
    just build test-node
alias s := setup

# Run GitHub workflows locally via act (needs Docker; pulls runner images on first run)
# Usage: just run-ci [args] (e.g. just run-ci "-l" to list, just run-ci "-j lint-and-test")
run-ci args="": (setup "act")
    act -P warp-ubuntu-2404-x64-4x=catthehacker/ubuntu:act-24.04-20261122@sha256:ebfc2752875ebb29fbfa360db9dcd2f76bc160147ec6bd1b035bba0ef8b38fbe -P ubuntu-24.04=catthehacker/ubuntu:act-24.04-20261122@sha256:ebfc2752875ebb29fbfa360db9dcd2f76bc160147ec6bd1b035bba0ef8b38fbe {{args}}

# Run all integration tests
# Usage: just t [filter]
test filter="": (setup "")
    cargo nextest run -p integration-tests {{ if filter != "" { "-E 'test(" + filter + ")'" } else { "" } }}
alias t := test

# Run only lightweight fixture tests (no full cluster or Docker beyond Redis).
# Nodes run in-process, so no setup: neither the contract wasm nor the node binary is needed.
# Usage: just tf [filter]
test-fixture filter="":
    cargo nextest run -p integration-tests --profile fixture {{ if filter != "" { "-E 'test(" + filter + ")'" } else { "" } }}
alias tf := test-fixture

# Run only full cluster tests
# Usage: just tc [filter]
test-cluster filter="": (setup "")
    cargo nextest run -p integration-tests --profile cluster {{ if filter != "" { "-E 'test(" + filter + ")'" } else { "" } }}
alias tc := test-cluster

# Run a single test by name, keeping containers alive for inspection
# Usage: just to <name>
test-one name: (setup "")
    TESTCONTAINERS=keep cargo nextest run -p integration-tests -E 'test({{name}})'
alias to := test-one

# Run all tests keeping containers alive
# Usage: just tk [filter]
test-keep filter="": (setup "")
    TESTCONTAINERS=keep cargo nextest run -p integration-tests {{ if filter != "" { "-E 'test(" + filter + ")'" } else { "" } }}
alias tk := test-keep

# Run clippy (mirrors CI). --all-features/--all-targets so dead code behind
# feature gates (bench, test-feature, debug-page, ...) is checked too.
# allow_attributes_without_reason is denied via [workspace.lints], so every
# allow/expect must carry a reason (doc/style.md).
lint:
    cargo clippy --workspace --all-targets --all-features -- -Dclippy::all

# Check formatting without modifying files (mirrors CI)
fmt-check:
    cargo fmt -- --check

# Format code with rustfmt
fmt:
    cargo fmt

# Fast unit tests (mirrors CI: no integration-tests, no Docker). The node
# gates its test-only stores and flags behind test-feature, so its lib tests
# run a second time with the feature on. nextest runs all test binaries in
# parallel but skips doctests, so those run separately.
# Usage: just test-unit [filter]
test-unit filter="":
    cargo nextest run --workspace --exclude integration-tests --exclude mpc-stack --no-tests=warn {{filter}}
    cargo nextest run -p mpc-stack --no-tests=warn {{filter}}
    cargo nextest run -p mpc-node --lib --features test-feature --no-tests=warn {{filter}}
    cargo test --workspace --exclude integration-tests --exclude mpc-stack --doc {{filter}}
alias tu := test-unit

# Full CI gate locally: format check + clippy + unit tests
ci: fmt-check lint test-unit
alias c := ci

# Dependency checks (mirrors CI audit job): advisories, licenses, bans, sources, unused dependencies
audit:
    @if ! command -v cargo-deny >/dev/null; then cargo install cargo-deny --locked; fi
    @if ! command -v cargo-machete >/dev/null; then cargo install cargo-machete --locked; fi
    cargo deny check advisories bans licenses sources -W unmaintained -W unsound --hide-inclusion-graph
    cargo machete

# Run all tests sequentially (single-threaded)
# Usage: just ts [filter]
test-seq filter="": (setup "")
    cargo test -p integration-tests --jobs 1 -- --test-threads 1 {{ if filter != "" { filter } else { "" } }}
alias ts := test-seq

# Build artifacts: `just build` = whole Rust workspace (via setup),
# `just build contract` = NEAR contract wasm,
# `just build test-node` = mpc-node with test-feature, the binary the integration harness spawns (not the release build),
# `just build midnight` = midnight-devtools real-stack fixtures,
# `just build tests` = integration test binaries without running them,
# `just build compat` = latest release node binary for the compat test
# Usage: just build [target] (target="" | contract | test-node | midnight | tests | compat)
build target="":
    @if [ "{{target}}" = "contract" ]; then \
      ./build-contract.sh; \
    elif [ "{{target}}" = "test-node" ]; then \
      cargo build -p mpc-node --release --features test-feature,debug-page; \
    elif [ "{{target}}" = "midnight" ]; then \
      ([ "${SETUP_DEPS_SKIP:-0}" = "1" ] || just setup-check midnight) && cd chain-signatures/midnight-devtools && npm ci && npm run compile:real-stack-caller && npm run compile:real-stack-vault && npm run compile:real-stack-tron-vault && npm run typecheck:real-stack; \
    elif [ "{{target}}" = "tests" ]; then \
      cargo build -p integration-tests --tests; \
    elif [ "{{target}}" = "compat" ]; then \
      ./scripts/build-compat-binaries.sh; \
    elif [ -z "{{target}}" ]; then \
      just setup && cargo build --workspace; \
    else \
      echo "Unknown build target: {{target}} (expected '' | contract | test-node | midnight | tests | compat)" >&2; exit 1; \
    fi

# Build the deployment binary exactly as the Dockerfile does: `--profile prod`
# (fat LTO, stripped) plus x86-64-v3 on x86_64 Linux. Slow to build;
# for measuring or smoke-testing the shipped binary, not the inner loop.
# Usage: just build-prod
build-prod:
    #!/usr/bin/env bash
    set -euo pipefail
    if [ "$(uname -s)-$(uname -m)" = "Linux-x86_64" ]; then
      export RUSTFLAGS="-C target-cpu=x86-64-v3"
    fi
    cargo build -p mpc-node --profile prod --locked

# Anvil-backed EVM tests: real EVM + real contract bytecode (needs anvil)
# Usage: just test-eth [filter]
test-eth filter="":
    cargo test -p mpc-chain-ethereum --features integration --tests {{filter}}
alias te := test-eth

# Clippy for integration-gated EVM code (mirrors CI)
lint-eth:
    cargo clippy -p mpc-chain-ethereum --tests --features integration -- -Dclippy::all

# TRE-backed Tron gate: dockerized java-tron, token deployed via deploycontract
# Usage: just test-tron-tre  (TRE_PORT overrides the host port, default 9090)
tre-port := env_var_or_default('TRE_PORT', '9090')

test-tron-tre:
    #!/usr/bin/env bash
    set -euo pipefail
    trap 'docker rm -f tre >/dev/null 2>&1 || true' EXIT
    docker rm -f tre >/dev/null 2>&1 || true
    docker run -d --name tre -p {{tre-port}}:9090 -e useDefaultPrivateKey=true tronbox/tre:2.0.0@sha256:f4332e11df12a9f360639a4546fd046593909630fda48af00b30410c144342f0 >/dev/null
    # Readiness: account funding is async after healthcheck, and a deploy
    # built against the genesis block fails broadcast.
    ready=0
    for _ in $(seq 1 60); do
        if curl -fsS -m 2 http://127.0.0.1:{{tre-port}}/admin/accounts | grep -q 'Available Accounts'; then ready=1; break; fi
        sleep 1
    done
    [ "$ready" = 1 ] || { echo "TRE did not become ready within 60s" >&2; exit 1; }
    # Serial: both live gates deploy the same token from the one
    # deterministic key; concurrent builds share a TRE block window and
    # produce identical bytes (AlreadyKnown), spread builds do not.
    TRON_ENDPOINT=http://127.0.0.1:{{tre-port}} \
    TRON_NETWORK=tre \
    TRON_PRIVATE_KEY=0000000000000000000000000000000000000000000000000000000000000001 \
    TRON_TOKEN_ARTIFACT=tests/fixtures/tre/gate-token.json \
    TRON_DEADLINE_SECS=60 \
    cargo test -p mpc-chain-tron --test live_gate -- --ignored --nocapture --test-threads 1

_check-midnight-fixtures $test="":
    #!/usr/bin/env sh
    set -eu
    out="$(just setup-check node 2>&1)" || { printf '%s\n' "$out" >&2; exit 1; }
    pkg="chain-signatures/midnight-devtools"
    miss=0
    check_path() {
        if [ ! -e "$1" ]; then
            printf 'missing - %s\n' "$1" >&2
            miss=1
        fi
    }
    check_path "$pkg/node_modules/.bin/tsx"
    check_path "$pkg/node_modules/@sig-net/midnight-responder/dist/managed/keys/respond.prover"
    check_path "$pkg/devtools/real-stack/managed/SignetSigner/contract/index.js"
    contracts="caller erc20-vault"
    # driver.ts loads tron-vault on demand only for the Tron vault test.
    if [ -z "$test" ] || [ "$test" = "midnight_vault_tron_withdraw_with_real_mpc" ]; then
        contracts="$contracts tron-vault"
    fi
    for contract in $contracts; do
        check_path "$pkg/devtools/real-stack/managed/$contract/contract/index.js"
        check_path "$pkg/devtools/real-stack/managed/$contract/keys"
    done
    if [ "$miss" -ne 0 ]; then
        printf 'Midnight fixtures are missing; run `just build midnight` first.\n' >&2
        exit 1
    fi

# Midnight real-stack tests (ignored by default; each starts a Midnight node/indexer/proof-server
# and an MPC cluster, with Anvil or, for the Tron vault test, a TRE chain). Runs one named test
# from cases::midnight_stream, or all of them.
# Usage: just test-midnight [test]
test-midnight test="": (_check-midnight-fixtures test) (setup "")
    cargo nextest run -p integration-tests --test lib --run-ignored only --no-capture -E '{{ if test == "" { "test(/^cases::midnight_stream::/)" } else { "test(=cases::midnight_stream::" + test + ")" } }}'

# Midnight real-stack test of the Tron vault's deposit and withdraw (ignored by default);
# the cluster starts a TRE chain (tronbox/tre:2.0.0) in place of Anvil and points every MPC node at it.
# Usage: just test-midnight-tron
test-midnight-tron: (test-midnight "midnight_vault_tron_withdraw_with_real_mpc")

# Canton tests (default: stream; e2e via `just test-canton cases::canton`)
test-canton filter="canton_stream": (setup "")
    cargo test -p integration-tests --test lib -- {{filter}} --ignored --nocapture --test-threads 1

# Release compatibility test (needs `just build compat` output)
test-compat: (setup "")
    ./scripts/test-prod-compat.sh

# Usage: just bench-redis [args] (e.g. just bench-redis, or just bench-redis "--rounds 2 --items 50" for quick CI)
bench-redis args="":
    cargo run --release -p integration-tests --bin redis-bench -- {{args}}
