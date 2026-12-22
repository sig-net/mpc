# Codebase Conventions

Repository-wide Rust conventions and patterns used across `chain-signatures/`, `signet-crypto/`, `signet-primitives/`, `integration-tests/`, and `mpc-stack/`.

Related policies:
- General Rust style and readability: [style.md](style.md)
- Parameters, constants, and feature flags: [node-configuration.md](node-configuration.md)
- Secrets and redaction: [secret-management.md](secret-management.md)
- Log levels, formatting, and throttling: [logging.md](logging.md)
- Adding and updating dependencies: [dependencies.md](dependencies.md)

## Crate layout and visibility

- **Private modules, flat crate root (library and chain crates).** Declare internal modules privately (`mod x;`) in `lib.rs` and expose the crate's public API with explicit `pub use` lists (see `chain-signatures/primitives/src/lib.rs` and `chain-signatures/chain-integration-core/src/lib.rs`). Binary and utility crates such as `mpc-node` and `mpc-utils` group submodules under `pub mod` instead (`mpc_utils::task`, `mpc_utils::throttle`).
- **Smallest visibility that works.** Keep items private by default, use `pub(crate)` for cross-module helpers inside a crate (`handle_chain_event`, `RegressionOutcome`), and use `pub` only at crate boundaries.
- **Respect crate boundaries.**
  - Wire and public cryptographic types belong in `signet-primitives` and `signet-crypto`; node-internal extensions live in `chain-signatures/primitives` (`mpc_primitives`) and `chain-signatures/crypto` (`mpc_crypto`), which re-export the public crates.
  - Shared chain traits, retry utilities, and telemetry abstractions live in `chain-signatures/chain-integration-core` (`ChainIndexer`, `ChainPublisher`, `ChainTelemetry`, `PublisherTelemetry`). Chain crates stay decoupled from `mpc-node` and follow `node-configuration B3` ([node-configuration.md](node-configuration.md)).
  - Small, dependency-light runtime utilities (`JoinMap`, `CancellationTokenExt`, `throttle`) live in `chain-signatures/utils` (`mpc_utils`).
- **Workspace dependencies and feature flags.** Follow `dependencies M1` ([dependencies.md](dependencies.md)) for shared dependencies. Gate unfinished behavior behind an `unstable-<name>` feature on `mpc-node`, and keep all feature combinations (`--all-features` and default features) warning-free.

## Error handling

- **Typed errors at boundaries, `anyhow` in orchestration.**
  - Use `thiserror` for structured, matchable errors at library, protocol, storage, and HTTP boundaries (for example `chain-signatures/node/src/web/error.rs`, `ExtractionFailure` in `chain-signatures/chain-integration-core/src/indexer.rs`, and `DeriveError` in `signet-crypto/src/kdf.rs`). Mark public library error enums `#[non_exhaustive]` when callers should not match exhaustively on variants.
  - Use `anyhow::Result` with `.context("...")` or `.with_context(|| ...)` in application loops, CLI wiring, and integration tests so propagated errors carry specific context about the failing step. Avoid `anyhow!("{err}")` or `.map_err(|err| anyhow!("...: {err}"))`, which stringify the error and drop the underlying cause chain.
- **Avoid panics on runtime inputs.** Never call `.unwrap()`, `.expect()`, or `panic!()` on I/O, network data, or user/chain inputs in production code. Reserve `.expect("...")` for proven invariants or startup literals, with a message explaining why it holds. Where mutex poisoning should not cascade panics across callers, recover explicitly with `unwrap_or_else(PoisonError::into_inner)` (as in `chain-signatures/utils/src/throttle.rs`).

## Codebase patterns

- **`bon` builders for multi-argument constructors and functions.** Prefer `#[bon::bon]` / `#[bon::builder]` (`StreamContext::new` in `chain-signatures/node/src/stream/mod.rs`, `spawn_indexers` and `log_startup` in `chain-signatures/node/src/cli/mod.rs`) over long positional parameter lists.
- **`EnumMap<Chain, _>` for total per-chain state.** Use `EnumMap<Chain, T>` (`enum-map`) when every chain has an entry (`chain-signatures/node/src/backlog/mod.rs`, `chain-signatures/node/src/cli/mod.rs`) so adding a chain is compiler-checked; use `HashMap<Chain, T>` only for sparse sets such as runtime-configured chains.
- **Typestate for phased lifecycles.** When operations are only valid after initialization or a state transition, encode the phase in the type (`ProtocolStorage<A, Initializing>` transitioning to `ProtocolStorage<A, Ready>` in `chain-signatures/node/src/storage/protocol_storage.rs`).
- **Strong domain types and environment isolation.** Parse inputs at the boundary into domain types (`Url`, `AccountId`, `Duration`, `SecretString`, `Redacted<T>`), and follow `node-configuration E9` ([node-configuration.md](node-configuration.md)) for environment access.

## Concurrency, tasks, and retries

- **Cooperative cancellation.** Thread `CancellationToken` (`tokio_util`) into background loops and retry loops. Use `CancellationTokenExt::cancelled_within` (`mpc_utils::task`) or `tokio::select!` so waits exit promptly on shutdown.
- **Structured task ownership and cleanup.** Own spawned tasks in a `JoinSet` (`chain-signatures/node/src/cli/mod.rs`) or `JoinMap` (`mpc_utils::task`, used for keyed protocol tasks) rather than spawning detached background tasks. Use `Drop` or `std::mem::DropGuard` (`chain-signatures/node/src/stream/supervisor.rs`) to guarantee state cleanup on every exit path, including panics.
- **Bounded channels and lock hygiene.** Bound `tokio::sync::mpsc` channels with named capacity constants (`MAX_SIGN_COMMANDS` in `chain-signatures/node/src/cli/mod.rs`, `MAX_NEAR_COMMANDS` in `chain-signatures/node/src/types.rs`). Never hold a `std::sync::Mutex` or `RwLock` guard across `.await`.
- **Standardize retries.** Use `chain-integration-core`'s retry primitives (`RetryConfig`, `retry_op!`, `retry_rpc!`, `RpcFailure`, `retry_until_some_or_terminal`) rather than writing ad-hoc retry loops.

## Observability

- **Logging.** Follow [logging.md](logging.md) for log levels, static fields, error chain formatting, rate-limiting (`mpc_utils::throttle::check`), and host-only URL logging (`host_of` in `chain-signatures/node/src/cli/mod.rs`).
- **Metrics and telemetry.** Register Prometheus metrics through the helpers in `chain-signatures/node/src/metrics/mod.rs` (`multichain_` prefix, `as_str()` methods on label enums). Keep chain crates independent of Prometheus by reporting through `ChainTelemetry` and `PublisherTelemetry`.

## Testing

- **Where tests live.**
  - Put unit tests in an inline `#[cfg(test)] mod tests` module, or in a sibling `*_tests.rs` file declared with `#[path = "..."]` when a test suite grows large (as in `chain-signatures/node/src/stream/ops_tests.rs`).
  - Put end-to-end tests in `integration-tests/tests/cases/` using `test_log::test` (`#[test(tokio::test)]`).
- **Mark external prerequisites.** Gate tests that require live networks, extra containers, or credentials with `#[ignore = "reason"]` explaining what the test needs (`chain-signatures/chain-tron/tests/live_gate.rs`, `integration-tests/tests/cases/midnight_stream.rs`).
- **Design for determinism.** Expose clock- or state-injectable helpers for unit tests alongside production entrypoints (`Throttle::check_at` alongside `Throttle::check`), implement trait-based no-op fakes (`NoopChainTelemetry`, `NoopPublisherTelemetry`), and use `mockito` for HTTP client/indexer tests. Document the provenance of golden vectors (`signet-crypto/src/kdf.rs`).
- **Lock public contracts.** Add explicit tests for serialized wire formats (`signet-primitives/src/requests.rs`) and metric label strings (`chain-signatures/primitives/src/requests.rs`) so accidental renames fail tests before reaching production.

## Local checks

Before opening a PR, run `just ci` (with `RUSTFLAGS=-Dwarnings` to match CI) and, when manifests change, `just audit`.
