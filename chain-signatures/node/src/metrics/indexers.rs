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

/// Counts the request ids whose events a begun Tron expiry scan pass did not get fully accepted.
// TODO: a dropped rate needs a denominator — `multichain_tron_expiry_scan_offered_ids`
// or a pass-duration histogram.
pub static TRON_EXPIRY_SCAN_DROPPED_IDS: LazyLock<CounterVec> = LazyLock::new(|| {
    try_create_counter_vec_with_node_account_id(
        "multichain_tron_expiry_scan_dropped_ids",
        "Tron request ids whose events a begun expiry scan pass did not get fully accepted - a supervisor restart (watchdog stall, regression, or the catch-up after a checkpoint-cap wait) makes the next run re-derive the whole pass; a shutdown drain or a closed receiver (node shutdown) ends the run; a cut during the solidity-head read is counted once the read returns, and only a head read that outlasts the 60 s drain after cancellation (log: did not drain after cancellation; aborting) escapes",
        &[],
    )
    .unwrap()
});
