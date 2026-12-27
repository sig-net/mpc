use mpc_chain_integration_core::ExpiryDeferralKind;
use prometheus::{CounterVec, IntGaugeVec};
use std::sync::LazyLock;

use super::{
    try_create_counter_vec_with_node_account_id, try_create_int_gauge_vec_with_node_account_id,
};

/// Possible status options:
///     - "indexed" - latest block number seen by the indexer
///     - "finalized" - latest block number seen as finalized by the indexer
///     - "checkpoint" - latest block number for which a checkpoint was created
pub static LATEST_BLOCK_NUMBER: LazyLock<IntGaugeVec> = LazyLock::new(|| {
    try_create_int_gauge_vec_with_node_account_id(
        "multichain_latest_block_number",
        "Latest block number seen by the node",
        &["chain", "status"],
    )
    .unwrap()
});

/// Failed attempts to extract the output of a bidirectional execution on the
/// target chain, labelled by `kind`:
///     - "retryable" - node-local failure (RPC transport, missing trace support,
///       malformed provider response); the watcher stays pending and is retried
///     - "terminal" - deterministic failure of on-chain data against the
///       request schemas; the execution is resolved as failed
///
/// Counts attempts, not transactions: one retryable transaction increments this
/// once per retry, so a rising "retryable" rate with no matching resolution is
/// the signal that a node's RPC endpoint cannot extract outputs.
pub static BIDIRECTIONAL_EXTRACTION_FAILURES: LazyLock<CounterVec> = LazyLock::new(|| {
    try_create_counter_vec_with_node_account_id(
        "multichain_bidirectional_extraction_failures",
        "Failed bidirectional execution output extraction attempts",
        &["chain", "kind"],
    )
    .unwrap()
});

/// Blocks a chain's indexer refused to pass, by `reason`: its RPC served something that
/// does not verify, or that this node cannot read. The indexer restarts and asks again,
/// so one bad block counts once per attempt.
pub static BLOCKS_HELD: LazyLock<CounterVec> = LazyLock::new(|| {
    try_create_counter_vec_with_node_account_id(
        "multichain_indexer_blocks_held",
        "Attempts to index a block that the indexer refused, by reason",
        &["chain", "reason"],
    )
    .unwrap()
});

/// Restarts of a chain's indexer inside the running process, by `cause`:
///     - "failed" - the run ended with an error; a held block is one, and
///       [`BLOCKS_HELD`] has its reason
///     - "stalled" - no block was finished within the chain's stall timeout
///     - "regressed" - the backlog went back to the consensus checkpoint
///     - "checkpoint_cap" - a settlement ended the wait at the checkpoint cap
///
/// An indexer that is stuck keeps adding "failed" or "stalled", except while its
/// backlog cannot be read from storage: no run starts then.
pub static INDEXER_RESTARTS: LazyLock<CounterVec> = LazyLock::new(|| {
    try_create_counter_vec_with_node_account_id(
        "multichain_indexer_restarts",
        "Restarts of a chain's indexer, by cause",
        &["chain", "cause"],
    )
    .unwrap()
});

/// Records which [`ExpiryDeferralKind`] deferred the Tron expiry scan:
/// "nothing expires" versus a down oracle while `/wallet` still succeeds.
pub static TRON_EXPIRY_SCAN_DEFERRED: LazyLock<CounterVec> = LazyLock::new(|| {
    let help = format!(
        "Tron expiry scans deferred, by kind: {}",
        ExpiryDeferralKind::ALL
            .map(|kind| format!("{} - {}", kind.as_str(), kind.help()))
            .join("; ")
    );
    try_create_counter_vec_with_node_account_id(
        "multichain_tron_expiry_scan_deferred",
        &help,
        &["kind"],
    )
    .unwrap()
});
