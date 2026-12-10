# Integration tests

## Prerequisites

Run `just setup-check` to verify your system (Linux/macOS) without installing
anything, or `just setup` to install missing dependencies automatically
(`just setup-check all` / `just setup "" all` cover extended chain tooling:
Solana/Anchor, Java/dpm, Compact). Manual install notes follow.

1. Install [cargo-nextest](https://nexte.st) for race-free parallelization:

```bash
# Linux
curl -LsSf https://get.nexte.st/0.9.145/linux | tar zxf - -C ~/.cargo/bin
# macOS:
curl -LsSf https://get.nexte.st/0.9.145/mac | tar zxf - -C ~/.cargo/bin
```

2. Install the WebAssembly `wasm32-unknown-unknown` target:

```bash
# rust-toolchain.toml lists the target, so rustup adds it on the first cargo run. To add it ahead:
rustup target add wasm32-unknown-unknown
```

3. Install [just](https://just.systems/man/en/packages.html):

```bash
# Linux/macOS
curl --proto '=https' --tlsv1.2 -sSf https://just.systems/install.sh | bash -s -- --to ~/.cargo/bin

# Cargo
cargo install just
```

## Basic guide

Running integration tests requires a running Docker daemon (`just setup` installs
Docker Desktop on macOS, docker.io on Linux). The `redis:7.4.12` image is pulled
automatically by testcontainers on first run; prefetch it to avoid waiting:

```BASH
docker pull redis:7.4.12@sha256:2e3eb11462c4e3759e6972678dd051d150ff54b1e60714b3c33b701260172a90
```

In case of authorization issues make sure you have logged into docker using your [access token](https://docs.github.com/en/packages/working-with-a-github-packages-registry/working-with-the-container-registry#authenticating-with-a-personal-access-token-classic).

### Running tests

Each `just` test recipe automatically runs setup (WASM contract + node binary compilation) before executing tests. Pass an optional `filter` to run matching tests only. Run `just` with no arguments to list all available recipes.

| Command | Full recipe | Description |
|---|---|---|
| `just s` | `just setup` | Build artifacts |
| `just t [filter]` | `just test` | All integration tests |
| `just tf [filter]` | `just test-fixture` | Fixture tests only (no full cluster) |
| `just tc [filter]` | `just test-cluster` | Full cluster tests only |
| `just ts [filter]` | `just test-seq` | All tests, sequential single-threaded |
| `just to <name>` | `just test-one <name>` | Single test, keeps containers alive |
| `just tk [filter]` | `just test-keep` | All tests, keeps containers alive |

```bash
just t                               # run all tests
just t my_module                     # run matching tests only
just to test_basic_action.           # run specific test
```

The available profiles and their concurrency settings are defined in [`.config/nextest.toml`](../.config/nextest.toml).

### Midnight real-stack tests

The Midnight real-stack tests exercise the complete Midnight → Ethereum → Midnight response lifecycle: API conformance, notifications placed in guaranteed and fallible transcripts, and the example vault's flows. Each starts a real Midnight node, indexer, proof server, Anvil, and MPC cluster, so they are ignored by default and must be selected explicitly.

In addition to the prerequisites above, it requires:

- Docker
- [Node.js](https://nodejs.org/) 22.13 or newer
- [cargo-near](https://github.com/near/cargo-near)
- Compact launcher 0.5.3 with `compactc` 0.36.0 available as `compact`; see the [Midnight CI workflow](../.github/workflows/test-chain-midnight.yml) for the pinned Linux installation

From the repository root, prepare the Midnight devtools and the test caller and vault contracts,
then build the MPC contract and host node and run the ignored tests:

```bash
just build midnight
just setup
just test-midnight                   # all four tests
just test-midnight <test>            # one test from cases::midnight_stream
```

The tests require the host `mpc-node` binary. Midnight node, indexer, proof-server, and fixture-driver logs are written under `target/tmp_*/midnight`.

To run them against a deployed network such as Preview instead of a local node and indexer, set `MPC_MIDNIGHT_E2E_NODE_URL`, `MPC_MIDNIGHT_E2E_INDEXER_URL` and `MPC_MIDNIGHT_E2E_INDEXER_WS_URL` to its node RPC and indexer GraphQL endpoints, and `MPC_MIDNIGHT_E2E_DEPLOYER_SEED`, `MPC_MIDNIGHT_E2E_INVOKER_SEED` and `MPC_MIDNIGHT_E2E_PUBLISHER_SEEDS` (comma-separated, one per MPC node) to wallets there that already hold NIGHT registered for DUST. The proof server stays local, and every run deploys fresh contracts.

## Logging and Tracing

Log level policy, output layers (FMT, OTLP, Stackdriver) and local OTLP setup are documented in
[doc/logging.md](../doc/logging.md).

## Benchmarking

Benchmarks collect metrics from node and represent them in a readable format for CI to pick up.

To run benchmarks, simply run the `bench.sh` script in the root:
```sh
./bench.sh
```

## Release compatibility test

The release compatibility test boots one node from the current code and one
node from the latest release tag, with threshold 2, and signs. It is
informational: a failure means investigate before a rolling deploy.
To run it locally:

1. Build the latest release binary (only needed once per tag):
    ```bash
    just build compat
    ```
    Set `COMPAT_TAG=<tag>` to build another tag and `FORCE_REBUILD=1` to
    rebuild an existing binary.
2. Execute the test (builds the contract and the current node first):
    ```bash
    just test-compat
    ```

The build script generates the binary under `target/compat/<tag>` and points
`target/compat/latest` at it, so the integration test cluster can spawn a
previous-release node without checking artifacts into git.

## FAQ

### I want to run a test, but keep the docker containers from being destroyed

Use `just tk` to keep all containers after a full test run, or `just to <name>` for a single test:

```bash
just tk
just to test_basic_action
```

### There are no logs anymore, how do I debug?

The easiest way is to run one isolated test of your choosing while keeping the containers (see above):

```bash
just to test_basic_action
```

Now, you can do `docker ps` and it should list all of containers related to your test (the most recent ones are always at the top, so lookout for those).

Now, you can inspect each container's logs according to your needs using `docker logs <container-id>`. You might also want to reproduce some components of the test manually by making `curl` requests to the leader node (its web port is exposed on your host machine, use `docker ps` output above as the reference).

### How to see all the logs in terminal
```bash
RUST_BACKTRACE=full RUST_LOG=debug cargo nextest run -p integration-tests -E 'test(test_name)' --no-capture
```

### Re-building Docker image is way too slow, is there a way I can do a faster development feedback loop?

We have a CLI tool (`mpc-stack`) that brings up a complete local MPC stack — the same cluster code path the tests use, with Anvil, a Solana validator, or Midnight included when requested — so you can develop against locally running nodes, inspect their logs/endpoints, or attach a debugger. Try it out now (sets up 2 signer nodes with threshold 2; run `just setup` first so the node binary and contract wasm exist):

```bash
$ export RUST_LOG=info
$ cargo run -p mpc-stack -- up --preset ethereum
```

Presets (`minimal`, `ethereum`, `solana`, `midnight`) start a minimal 2-node/threshold-2 stack on pregenerated keys, skipping the key-generation phase. Explicit `--nodes`/`--threshold` and chain flags refine any preset; combinations without pregenerated keys (supported: 2/2, 3/2, 5/4) require `--full-keygen`. Add `--detach` to run in the background, then use `mpc-stack status` / `mpc-stack down` (state lands in `target/mpc-stack/state.json`). Preset stacks run on publicly known fixture keys — local testing only, never with real funds.

### I'm getting "Error: error trying to connect: No such file or directory (os error 2)"

It's a known issue on MacOS. Try executing the following command:

```bash
sudo ln -s $HOME/.docker/run/docker.sock /var/run/docker.sock
```
