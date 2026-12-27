//! This crate provides the core traits and types for implementing chain indexers and streams for different blockchains.

mod indexer;
mod publish;
mod state;
mod telemetry;
pub mod utils;

pub use indexer::{ChainIndexer, ExtractionFailure, unexecutable_outcome};
pub use publish::{
    AlwaysAwaited, ChainPublisher, GatedPublisher, PublishAction, RecoveringPublisher,
    ResponseAwaiter,
};
pub use state::{ExecutionWatchIndex, MockStateManager, StateManager, WatchKey, WatchedExecution};
pub use telemetry::{
    ChainTelemetry, ExpiryDeferralKind, ExtractionFailureKind, NoopChainTelemetry,
    NoopPublisherTelemetry, PublisherTelemetry, RestartCause,
};

// Re-export backon because `retry_op!`/`retry_rpc!` use the `Retryable` trait internally
#[doc(hidden)]
pub use ::backon;
