# mpc-stack

A local MPC cluster and chain sandbox launcher for development and tests.
It starts real `mpc-node` processes, the MPC contract in a NEAR sandbox,
Redis, and optionally Anvil (Ethereum), a Solana test validator, or a
local Midnight stack — on the same code path the integration tests use.

This replaces `fakenet` (the single-key TypeScript responder) for
application teams that need a realistic local MPC to develop against.

> **Warning:** the pregenerated fixtures are deterministic, throwaway
> test keys. Never point this stack, or anything funded from it, at real
> assets or a real network.

## Prerequisites

- Docker (for Redis and the chain sandboxes; nodes and the NEAR sandbox
  run as host child processes).
- A release `mpc-node` built with the test feature: `just build test-node`
- The contract WASM: `just build contract`

## Usage

```sh
mpc-stack up --preset minimal           # 2 nodes, threshold 2, no chain
mpc-stack up --preset ethereum          # plus a local Anvil sandbox
mpc-stack up --preset solana            # plus a local Solana validator
mpc-stack up --preset midnight          # plus a local Midnight stack
mpc-stack up --preset minimal --detach  # run in the background
mpc-stack status                        # summary + per-node health
mpc-stack status --json                 # machine-readable state
mpc-stack down                          # stop the stack
```

Explicit flags refine a preset: `--nodes`/`--threshold` choose the cluster
size (presets are 2/2). Combinations with a pregenerated fixture —
2 nodes/threshold 2, 3/2, and 5/4 — start immediately;
`--full-keygen` generates fresh keys instead (slow, and incompatible
with `--midnight`). External chains can be attached instead of spawned:
the `--eth-execution-rpc-http-url` / `--eth-contract-address` /
`--eth-account-sk` trio for Ethereum, and `--sol-program-address` to
watch an already-deployed Solana program.

Configuration can also come from the environment: `MPC_STACK_PRESET`,
`MPC_STACK_NODES`, `MPC_STACK_THRESHOLD`, `MPC_STACK_STATE_FILE`, and
`MPC_STACK_ETH_*` for the external-Ethereum trio. In `--detach` mode the
Ethereum trio is forwarded to the child through the environment, never
through argv.

## State file

`up` writes `target/mpc-stack/state.json` (override with `--state-file`
or `MPC_STACK_STATE_FILE`) with owner-only (`0600`) permissions,
atomically and only after the stack is ready. A provisional placeholder
is claimed first so a second concurrent `up` fails immediately.

The file contains the harness pid and its start time (so `status`/`down`
never signal a reused pid), the root public key, the MPC contract id,
node URLs, and per-chain sections (`ethereum`, `solana`, `midnight`)
when enabled. Endpoint URLs are sanitized before being persisted: the
Ethereum RPC is stored as a bare host, and Solana/Midnight URLs lose
userinfo, query, and fragment (non-loopback hosts keep only their
`scheme://host:port` origin) — full RPC URLs routinely embed API keys.
No secret keys are ever written to the state file.

Schema versioning: `STATE_FILE_VERSION` (currently `1`, see
`src/state.rs`) versions the whole document. Within a version the schema
is additive-only — new fields must be optional so files remain parseable
across binaries. Renames, removals, and type changes bump the version,
and unknown versions are rejected rather than guessed at.

While a detached stack is starting, its output goes to `mpc-stack.log`
next to the state file (also `0600`).

## Stability guarantees

Stable across restarts for a given fixture: the root public key and,
for Solana, the deployed program address (deterministic keypair).
Ephemeral: the NEAR contract id, the Docker network name, and all
ports. Treat anything else in the state file as informational.

## Container image

`ghcr.io/sig-net/mpc-stack` packages the whole stack — `mpc-stack`,
a test-feature `mpc-node`, the contract WASM, the pinned NEAR sandbox,
the Solana validator, `redis-server`, Anvil, and the Midnight devtools
— as one multi-arch (`linux/amd64`, `linux/arm64`) image. On Apple
Silicon, Docker Desktop runs the arm64 image natively. (There is no
macOS-native image; Docker does not run macOS containers. macOS host
development uses the binary directly.)

Tags:

| Tag | Meaning |
|---|---|
| `develop` | Rolling build of `develop` |
| `develop-<commit sha>` | Immutable pin of one `develop` commit |
| `<version>` (for example `1.25.0`) | A release tag build |
| `latest` | The newest release build |

```sh
docker run --rm -it ghcr.io/sig-net/mpc-stack:develop up --preset ethereum
```

Foreground `up` is the entrypoint contract: signals reach the stack,
`Ctrl-C` (or `docker stop`) cleans everything up, and the image
healthcheck runs `mpc-stack status`, so Compose
`depends_on: {condition: service_healthy}` waits until the stack is
ready. The state file lives at
`/opt/mpc-stack/target/mpc-stack/state.json` inside the container;
mount a volume there to keep it, or read it with
`docker exec <container> mpc-stack status --json`.

The `minimal`, `ethereum`, and `solana` presets need no Docker daemon
(Redis and Anvil run as child processes in the image). The `midnight`
preset still spawns the Midnight node, indexer, proof server, and GCS
emulator as sibling containers, so it additionally needs the daemon
socket:

```yaml
services:
  mpc-stack:
    image: ghcr.io/sig-net/mpc-stack:develop
    command: ["up", "--preset", "midnight"]
    volumes:
      - /var/run/docker.sock:/var/run/docker.sock
      - mpc-state:/opt/mpc-stack/target/mpc-stack
```

Treat the socket mount with the same care as host root: anything that
can talk to the daemon owns the host.

Known v1 limitations:

- Endpoint ports are ephemeral and loopback-scoped to the container's
  network namespace. Other containers and the host cannot dial the
  node or chain URLs from the state file yet; reach them via
  `docker exec` for now. Fixed/advertised ports are part of the
  consumer manifest work that follows this image.
- The bundled `mpc-node` is built with `test-feature,debug-page`
  (the harness drives it with test-only flags, exactly like
  `just build test-node`). Never deploy this image as a production
  MPC node.
- The `solana` preset is unavailable in the linux/arm64 image: Agave
  publishes no linux-aarch64 validator build. Use the linux/amd64
  image for `--preset solana` in a container, or the host binary
  (macOS arm64 validators do exist).

## Tests

Unit tests (`cargo test -p mpc-stack`) cover argument parsing, state
file round-trips, and validation. The end-to-end smoke test in
`tests/cli_smoke.rs` (`up --detach` to ready, `status`, `down`) is
`#[ignore]`d because it needs Docker and the release artifacts above;
run it explicitly with `cargo test -p mpc-stack --ignored cli_smoke`.
