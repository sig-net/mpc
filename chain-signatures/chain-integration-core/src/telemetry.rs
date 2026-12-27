use super::PublishAction;
use mpc_primitives::RequestKind;

/// Interface for the Indexer to report telemetry data.
pub trait ChainTelemetry: Send + Sync + Clone + 'static {
    /// Records that a block was parsed at the live tip
    fn block_indexed(&self, block_number: u64);

    /// Records that a block has reached finality/consensus
    fn block_finalized(&self, block_number: u64);

    /// Records that a checkpoint was created
    fn checkpoint_created(&self, block_number: u64);

    /// Report that a request was indexed at the given block timestamp
    /// (unix seconds) — Ethereum, Solana, and Midnight. The latency
    /// population mixes Ethereum's ~15 min finality with indexing lag
    /// elsewhere: a distribution shift from when it was Ethereum-only.
    fn request_indexed_at(&self, block_timestamp: u64, kind: RequestKind);

    /// Report that a request was indexed without a block timestamp —
    /// Canton and Hydration report no chain time, as does a Solana block
    /// whose `blockTime` estimate is absent.
    fn request_indexed(&self, kind: RequestKind);

    /// Records a failed attempt to extract the output of a bidirectional
    /// execution on this chain. Counts *attempts*: fetch failures once
    /// per polled id, classification failures once per watched request.
    fn bidirectional_extraction_failed(&self, kind: ExtractionFailureKind);

    /// Counts a block the indexer refused to pass, by reason: its RPC served something
    /// that does not verify or that this node cannot read.
    fn block_held(&self, _reason: &'static str) {}

    /// Counts a restart of the chain's indexer, by what ended the run.
    fn indexer_restarted(&self, _cause: RestartCause) {}

    /// Counts a deferred Tron expiry scan, by the deferral's class.
    fn expiry_scan_deferred(&self, _kind: ExpiryDeferralKind) {}
}

/// What made the supervisor restart a chain's indexer, used as a metric label.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RestartCause {
    /// The run ended with an error, a held block included.
    Failed,
    /// No block was finished within the chain's stall timeout.
    Stalled,
    /// The backlog went back to the consensus checkpoint.
    Regressed,
    /// A settlement ended the wait at the checkpoint cap.
    CheckpointCap,
}

impl RestartCause {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Failed => "failed",
            Self::Stalled => "stalled",
            Self::Regressed => "regressed",
            Self::CheckpointCap => "checkpoint_cap",
        }
    }
}

/// Consensus-safety classification of a bidirectional output extraction
/// failure, used as a metric label.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExtractionFailureKind {
    /// Node-local failure (RPC transport, missing trace support, malformed
    /// provider response). Another node may well succeed, so the watcher is
    /// retried rather than resolved.
    Retryable,
    /// Deterministic failure of on-chain data against the request's schemas.
    /// The transaction executed; this cannot authorize a failure attestation.
    Terminal,
}

impl ExtractionFailureKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Retryable => "retryable",
            Self::Terminal => "terminal",
        }
    }
}

/// Names what each kind of deferred Tron expiry scan contains and the
/// repair it calls for; [`Self::help`] is the operator-facing text.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExpiryDeferralKind {
    Provider,
    History,
    Refused,
}

impl ExpiryDeferralKind {
    /// Enumerates the complete closed family that the metric's label admits.
    pub const ALL: [Self; 3] = [Self::Provider, Self::History, Self::Refused];

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Provider => "provider",
            Self::History => "history",
            Self::Refused => "refused",
        }
    }

    /// The metric's help: every producer, its frequency and fix.
    pub fn help(&self) -> &'static str {
        match self {
            Self::Provider => {
                "the provider failed a read and will be asked again: the head fetch (whole scan, once per tick) or a walk or probe block (once per covering id per tick) — 5xx/429 after the ladder, a transport fault, or an undecodable body; wait for the provider to recover"
            }
            Self::History => {
                "the provider answered but lacks a block it should have: a {} solidity head (an empty or starting instance; whole scan, once per tick), a block absent at or below the head (pruned or lagging; once per covering id), or an announced head unserved by number or not yet solidified past the expiration (once per id); persistent climbs point at the provider"
            }
            Self::Refused => {
                "the provider rejected a read: the head fetch (whole scan, once per tick) or a walk or probe block (once per covering id per tick), with a terminal 4xx such as a bad key or path; fix the configuration — waiting will not help"
            }
        }
    }
}

/// No-op implementation for tests
#[derive(Clone, Default)]
pub struct NoopChainTelemetry;

impl ChainTelemetry for NoopChainTelemetry {
    fn block_indexed(&self, _block_number: u64) {}
    fn block_finalized(&self, _block_number: u64) {}
    fn checkpoint_created(&self, _block_number: u64) {}
    fn request_indexed_at(&self, _block_timestamp: u64, _kind: RequestKind) {}
    fn request_indexed(&self, _kind: RequestKind) {}
    fn bidirectional_extraction_failed(&self, _kind: ExtractionFailureKind) {}
}

/// Interface for the chain clients to record telemetry data during publishing signatures to the chain.
pub trait PublisherTelemetry: Send + Sync + 'static {
    /// Records metrics related to publishing a signature to the chain.
    fn record_publish_metrics(&self, action: &PublishAction);

    /// Records the spendable balance, in the chain's fee unit, of the wallet the
    /// publisher pays fees from.
    fn funding_wallet_observed(&self, _balance: f64) {}

    /// Records a request the chain's publisher answered with an error code.
    fn publish_refused(&self, _code: &str) {}

    /// Counts restarts, not drops: only the wallet's own causes report,
    /// even one with no checkpoint held; first-event replays by other
    /// paths do not.
    // TODO: `cause` is a Midnight-only closed family as string literals at five call
    // sites (funding/sync.rs ×3, funding/wallet.rs ×2), restated in the node metric
    // help text; a new cause needs edits in three crates. Replace with a cause enum
    // in core to pin the family at compile time.
    fn funding_wallet_replay_restarted(&self, _cause: &str) {}
}

/// No-op implementation for tests
#[derive(Clone, Default)]
pub struct NoopPublisherTelemetry;

impl PublisherTelemetry for NoopPublisherTelemetry {
    fn record_publish_metrics(&self, _action: &PublishAction) {}
}
