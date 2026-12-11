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

/// Distinguishes "nothing expires" from "oracle down" when `/wallet`
/// paths stay green, labelled by the deferral's kind:
///     - "provider" - a solidity head or walk block fetch failed upstream;
///       wait for the provider to recover
///     - "history" - the provider lacks a block it should have: absent
///       below the head, or an announced head it cannot serve; persistent
///       climbs point at the provider
// TODO: if a self-operated serving instance ever becomes a supported
// deployment, the history kind also asks for a resync of that instance.
pub static TRON_EXPIRY_SCAN_DEFERRED: LazyLock<CounterVec> = LazyLock::new(|| {
    try_create_counter_vec_with_node_account_id(
        "multichain_tron_expiry_scan_deferred",
        "Tron expiry scans deferred, once per failing group per tick, by kind: provider - a head-fetch failure defers the whole scan once per tick and a walk-read failure defers once per covering id; wait for the provider to recover; history - the provider lacks a block it should have: absent below the head, or an announced head it cannot serve; persistent climbs point at the provider",
        &["kind"],
    )
    .unwrap()
});

/// Counts Tron expiry-pass ids the pass did not deliver — watchdog stall,
/// deploy cancellation, or a closed receiver; they retry next pass. See
/// `watcher::ExpiryPassAccounting::log` for the cut semantics.
pub static TRON_EXPIRY_PASS_DROPPED: LazyLock<CounterVec> = LazyLock::new(|| {
    try_create_counter_vec_with_node_account_id(
        "multichain_tron_expiry_pass_dropped",
        "Tron expiry-pass ids the pass did not deliver - watchdog stall, deploy cancellation, or a closed receiver; they retry next pass",
        &[],
    )
    .unwrap()
});
