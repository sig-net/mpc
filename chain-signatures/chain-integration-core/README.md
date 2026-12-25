# mpc-chain-integration-core

A framework for building MPC chain integrations. **Internal, not
published.** It provides the components every integration is built from:
the traits the node drives, the error classification and retry machinery
all chains share, and the derivation and test utilities each crate
reuses. The `chain-*` crates (`chain-ethereum`, `chain-solana`,
`chain-tron`, ...) are built on them, and [`mpc-node`](../node) drives
the implementations through the same traits.

## Main chain integration traits

The framework's core is four traits, each with two sides. A chain crate
implements the two that do chain work: `ChainIndexer` (read the chain)
and `ChainPublisher` (write to it). The node implements the two that
provide node services: `StateManager` (state the chains read and write)
and the telemetry traits (metrics), and passes them to the chain
implementations. Most interactions between the node and a chain go
through these traits; a chain crate can add its own (Midnight's
`CheckpointStore` is implemented by the node).

| trait | role |
|---|---|
| [`ChainIndexer`] | runs one source chain's catchup and live loop. Emits events in order (catchup events, then `CatchupCompleted`, then live events) on `events_tx`, resuming from the chain's saved progress and its current tip. `cancel` lets the supervisor stop and restart it on regression or watchdog |
| [`ChainPublisher`] / [`ResponseAwaiter`] | publishes one [`PublishAction`] (an indexed sign request, its signature, and the signing participants) to a destination chain in a **single attempt**. Retries and duplicate suppression belong to the caller, while [`ResponseAwaiter`] lets publishers that queue or batch actions internally drop ones already answered on chain. `RecoveringPublisher` connects in the background on transient errors and stops on terminal ones; `GatedPublisher` is a temporary adapter for publishers that do not gate themselves: every attempt waits out the shared cooldown gate (`SharedBackoff`), a throttled error makes everyone sharing the gate wait longer, and a successful publish clears the penalty |
| [`StateManager`] | the node state an indexer or watcher reads and writes: the processed height per chain, the pending bidirectional executions (the authoritative `Executing` set), and the watches derived from them. `MockStateManager` is for tests |
| [`ChainTelemetry`] / [`PublisherTelemetry`] | metric hooks the node records: blocks indexed, finalized and held, checkpoints, request indexing latency, extraction failures, publish metrics, wallet funding events. No-op impls for tests |

## Shared error classification

When an operation fails, its error is classified as `Retryable` or
`Terminal`. `Retryable` marks a node-local failure, such as a transport
error, a rate limit, or a malformed provider response: a later attempt may
succeed, and a peer with a healthy endpoint would. `Terminal` marks a
failure that follows from final facts, on chain or in the request's
schemas: no retry changes the outcome. The crate provides the
classification types, so retry loops and supervisors branch on the
same structured values across integrations, instead of chain-local
error-message matching:

- **`ExtractionFailure`** (output extraction): `Terminal` only when the
  failure follows from on-chain data and the request's own schemas, so
  every node derives it the same way; anything that depends on this
  node's RPC endpoint is `Retryable`.
- **`RpcFailure`** (`utils::retry`): classifies HTTP status and JSON-RPC
  error codes into `Retryable`, `Terminal` or `Throttled`, carries `Retry-After`, and
  feeds `is_retryable` (the retry macros), `is_retryable_typed` (the
  supervisor loops) and `is_provider_throttled` (the cooldown gate).

The chain-specific half of the classification lives in the chain crates:
each maps its own error taxonomy onto these classes, so the verdicts
stay shared while the mapping stays with the chain's own errors (a Solana
`TransactionError`, a Tron `receipt.result`, a provider's JSON-RPC codes).

## Shared utilities

Concrete components the `chain-*` crates reuse instead of reimplementing:

- [`utils::retry`]: retry machinery:
  - `retry_op!`: retries a named operation with timeout and backoff
  - `retry_rpc!`: the RPC form, each attempt also passing through the
    shared cooldown gate so call sites on one endpoint throttle together
  - `RetryConfig`: builds a `backon::ExponentialBuilder`
  - `retry_until_some_or_terminal`: supervisor loops over work items
  - `retry_until_ok_or_terminal`: the unit-shaped form of the same loop
  - `SharedBackoff`: the shared cooldown gate
- [`utils::hashing`]: request-id computation (ABI-encode plus keccak256)
  and payload hashing, used by chains whose contract uses this scheme
  (Ethereum and Midnight derive their ids in their own crates).
- [`utils::payload`]: the signing payload of a bidirectional request, per
  target chain, and the key derivation that binds the request owner
  (`public_key_to_address`, `derive_user_address`).
- [`utils::stream`]: `chain_event_channel()`, the channel every indexer
  emits `ChainEvent`s through.
- [`utils::test`]: fixtures for `chain-*` crate tests: signature and request
  constructors (`make_signature`, `make_indexed`, `make_publish_action`)
  and `ChainIndexerStream`, which runs an indexer and checks its event
  sequence.

[`ChainIndexer`]: src/indexer.rs
[`ChainPublisher`]: src/publish.rs
[`PublishAction`]: src/publish.rs
[`ResponseAwaiter`]: src/publish.rs
[`StateManager`]: src/state.rs
[`ChainTelemetry`]: src/telemetry.rs
[`PublisherTelemetry`]: src/telemetry.rs
[`utils::retry`]: src/utils/retry/mod.rs
[`utils::hashing`]: src/utils/hashing.rs
[`utils::payload`]: src/utils/payload.rs
[`utils::stream`]: src/utils/stream.rs
[`utils::test`]: src/utils/test.rs
