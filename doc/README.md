# MPC docs

[Glossary](glossary.md): the terms used across these docs and the code types behind them.

How to write and update these docs: [Documentation conventions](../CONTRIBUTING.md#documentation).

## Code

- [Code style](style.md): readability, low cognitive load, early returns, and idiomatic Rust.
- [Codebase conventions](conventions.md): crate layout, error handling, builders, concurrency, observability, and testing.

## Protocol

- [System model](system-model.md): what the protocol docs assume about nodes, faults, the network and the chains.
- [Protocol properties](protocol-properties.md): safety, liveness and efficiency properties of the coordination layer, and how the code enforces them.
- [Posit state machine](posit-state-machine.md): the per-request signing state machine, rounds and timeouts, as implemented.
- [Bidirectional calls](bidirectional-calls.md): entities, API and guarantees of a call signed for a target chain whose outcome is reported back to the source chain.
- [Bidirectional calls: design](bidirectional-design.md): the library, signet contract and MPC network, why they deliver the guarantees, and the design's limits.
- [Bidirectional calls: wire structures](bidirectional-wire.md): the canonical request, request id and response structures.
- [Bidirectional calls: EVM](bidirectional-evm.md), [Tron](bidirectional-tron.md) and [transparent Zcash](bidirectional-zcash.md): what each target chain adds, from its transaction format to output recovery.
- [Checkpoints](checkpoints.md): the per-chain backlog, how nodes agree on it at fixed heights through governance votes, and how a joining or lagging node catches up from the agreed checkpoint.
- [Mesh](mesh.md): how a node tracks each peer's status (Offline, Inactive, Syncing, Active) and which peers it may propose to.
- [Node specification](node-specification.md): the original design of protocol invocations, artifact lifecycle and participant selection.
- [State sync](state-sync.md): how an artifact's owner and its holders repair the share holder directory after one of them lost data, and why that never deletes a share still in use.

## Keys

- [Account derivation](account-derivation.md): how per-chain accounts and keys are derived from the root key.
- [Delta derivation](delta-derivation.md): requirements for the per-request re-randomization scalar and its inputs, in particular the chain entropy.

## Chains

- [Chain integration capability matrix](chain-integration-capability-matrix.md): current and planned source and target roles, their consumers, and settings ownership by chain integration.
- [Midnight publisher](midnight-publisher.md): how the node builds, proves, pays for and posts its Midnight responses, and which events the reader supports.
- [Midnight API conformance](midnight-api-conformance.md): the pinned Midnight interface the node follows, and the tests that show it for each requirement.

## Operations

- [Response SLI](response-sli.md) explains how each node counts on-time and delayed responses and which decisions survive a restart.
- [Node configuration](node-configuration.md): the principles and rules for the node's parameters: env variables and CLI flags, the contract, feature flags and constants.
- [Secret management](secret-management.md): how secret material is represented, passed around, logged and stored in the node.
- [Logging](logging.md): log level policy, what each level means and how to log retries.
- [Releasing](releasing.md): branches, versioning, the biweekly release flow through testnet to mainnet, and hotfixes.

## Build

- [Dependencies](dependencies.md): how crates, tools, actions and images are added, pinned, checked and updated.
- [CI caching](ci-caching.md): cache policy for the GitHub workflows.
- [Release profiles](release-profiles.md): how the deployed `mpc-node` binary is optimised (`--profile prod`, `x86-64-v3`), and the measurements behind it.

## Benchmarking

- [Benchmarking & behavioral tracking design](bench.md): target architecture for multi-layer harnesses, CI delta tracking, baseline storage, production calibration, and optional LLM-assisted triage.
