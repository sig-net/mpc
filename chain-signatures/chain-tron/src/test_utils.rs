//! Shared fixtures for the watcher and expiry tests: entries with
//! real serialized transactions, a recorded-block ladder, and the
//! mockito stubs that serve them.

use std::sync::Arc;
use std::time::Duration;

use mockito::Matcher;
use mpc_chain_integration_core::utils::retry::RetryConfig;
use mpc_chain_integration_core::{MockStateManager, StateManager};
use mpc_primitives::{
    BidirectionalTx, BidirectionalTxId, Calldata, Chain, CompactMaybe, SignId,
    TronTriggerSmartContractTxParams,
};
use mpc_tron_wire::pb::RawTransaction;
use mpc_tron_wire::{TronAddress, to_unsigned_tron_tx};
use url::Url;

use crate::config::TronConfig;

pub(crate) const RETRY: RetryConfig = RetryConfig {
    min_delay: Duration::from_millis(1),
    max_delay: Duration::from_millis(1),
    max_times: 2,
    jitter: false,
};

pub(crate) fn test_config(endpoint: Url) -> TronConfig {
    TronConfig {
        endpoint,
        poll_interval: Duration::from_millis(10),
        request_timeout: Duration::from_secs(2),
        retry: RETRY,
        ..TronConfig::default()
    }
}

/// A parseable raw, `true` carrying transfer calldata.
fn fixture_raw(calling: bool) -> Vec<u8> {
    let calldata = if calling {
        CompactMaybe {
            is_some: true,
            value: Calldata {
                selector: [0xa9, 0x05, 0x9c, 0xbb],
                no_words: 1,
                words: vec![[0u8; 32]],
            },
        }
    } else {
        CompactMaybe {
            is_some: false,
            value: Calldata {
                selector: [0; 4],
                no_words: 0,
                words: Vec::new(),
            },
        }
    };
    let params = TronTriggerSmartContractTxParams {
        ref_block_bytes: [0x00, 0x03],
        ref_block_hash: [0x03; 8],
        timestamp: ASSEMBLED_AT,
        expiration: ASSEMBLED_AT + 60_000,
        contract_address: {
            let mut address = [0xcd; 21];
            address[0] = 0x41;
            address
        },
        fee_limit: 0,
        call_value: 0,
        calldata,
    };
    to_unsigned_tron_tx(&params, owner_addr()).unwrap()
}

fn owner_addr() -> TronAddress {
    TronAddress::from_evm(alloy::primitives::Address::from_slice(&[0xab; 20]))
}

/// Watcher entry keyed by the seed (txID's first byte); the request id
/// mirrors it, as `to_bidirectional_tx` builds it.
pub(crate) fn watcher_tx(seed: u8) -> (BidirectionalTxId, SignId, Arc<BidirectionalTx>) {
    let mut id = [0u8; 32];
    *id.first_mut().unwrap() = seed;
    let tx = Arc::new(BidirectionalTx {
        id: BidirectionalTxId(id),
        sender: [0u8; 32],
        serialized_transaction: fixture_raw(false),
        source_chain: mpc_primitives::Chain::Midnight,
        target_chain: mpc_primitives::Chain::Tron,
        caip2_id: mpc_primitives::Chain::Tron.caip2_chain_id().to_string(),
        key_version: mpc_primitives::LATEST_MPC_KEY_VERSION,
        deposit: 0,
        path: String::new(),
        algo: "secp256k1".to_string(),
        dest: mpc_primitives::Chain::Tron.caip2_chain_id().to_string(),
        params: String::new(),
        output_deserialization_schema: vec![],
        respond_serialization_schema: vec![],
        request_id: id,
        from_address: [0u8; 20],
        nonce: 0,
    });
    (BidirectionalTxId(id), SignId::new(id), tx)
}

/// The same entry with calldata in its raw and a non-empty output schema.
pub(crate) fn schema_carrying_tx(seed: u8) -> (BidirectionalTxId, SignId, Arc<BidirectionalTx>) {
    let (tx_id, sign_id, tx) = watcher_tx(seed);
    let mut with_schema = (*tx).clone();
    with_schema.serialized_transaction = fixture_raw(true);
    with_schema.output_deserialization_schema = br#"[{"name":"output","type":"bool"}]"#.to_vec();
    (tx_id, sign_id, with_schema.into())
}

/// The same entry with calldata in its raw and empty schemas.
pub(crate) fn calling_tx(seed: u8) -> (BidirectionalTxId, SignId, Arc<BidirectionalTx>) {
    let (tx_id, sign_id, tx) = watcher_tx(seed);
    let mut with_calldata = (*tx).clone();
    with_calldata.serialized_transaction = fixture_raw(true);
    (tx_id, sign_id, with_calldata.into())
}

/// The expiry tests' shared fixture: a server answering the startup
/// mocks plus a fresh state.
pub(crate) async fn expiry_stack() -> (mockito::ServerGuard, TronConfig, MockStateManager) {
    let server = mockito::Server::new_async().await;
    let config = test_config(server.url().parse().unwrap());
    let mut server = server;
    startup_mocks(&mut server);
    (server, config, MockStateManager::new())
}

/// Serves the genesis-identity request with the recorded block 0 fixture.
pub(crate) fn genesis_mock(server: &mut mockito::ServerGuard) -> mockito::Mock {
    server
        .mock("POST", "/wallet/getblockbynum")
        .match_body(Matcher::Json(serde_json::json!({ "num": 0 })))
        .with_header("content-type", "application/json")
        .with_body(include_str!(
            "../tests/fixtures/genesis/mainnet-block-0.json"
        ))
        .create()
}

/// Everything `run` expects at startup: the head for ref-block fields
/// plus the genesis identity read. Returns the genesis mock so a test can
/// pin that the identity is read once per run.
pub(crate) fn startup_mocks(server: &mut mockito::ServerGuard) -> mockito::Mock {
    nowblock_mock(server);
    genesis_mock(server)
}

/// Builds a 32-byte Tron `blockID` encoding `number` in big-endian bytes
/// `0..8` (matching java-tron's `BlockId`) and `fill` across `8..32` (so
/// bytes `8..16` preserve the test's `ref_slice`).
pub(crate) fn synthetic_block_id(number: u64, fill: u8) -> [u8; 32] {
    let mut id = [fill; 32];
    id[..8].copy_from_slice(&number.to_be_bytes());
    id
}

pub(crate) fn nowblock_mock(server: &mut mockito::ServerGuard) {
    server
        .mock("POST", "/wallet/getnowblock")
        .with_header("content-type", "application/json")
        .with_body(format!(
            r#"{{ "blockID": "{}",
             "block_header": {{ "raw_data": {{ "number": 42, "timestamp": 1730000000000 }} }} }}"#,
            hex::encode(synthetic_block_id(42, 0x0a))
        ))
        .create();
}

pub(crate) fn receipt_stub(
    server: &mut mockito::ServerGuard,
    seed: u8,
    body: String,
) -> mockito::Mock {
    receipt_mock(server, &watcher_tx(seed).0, body)
}

/// The un-created receipt mock — callers chain `.create()` or
/// `.expect(n).create()`.
fn receipt_mock(
    server: &mut mockito::ServerGuard,
    id: &BidirectionalTxId,
    body: String,
) -> mockito::Mock {
    server
        .mock("POST", "/walletsolidity/gettransactioninfobyid")
        .match_body(Matcher::PartialJson(serde_json::json!({
            "value": hex::encode(id.0)
        })))
        .with_header("content-type", "application/json")
        .with_body(body)
}

/// Proto3 omits the zero `SUCESS`, so success prints only the nested
/// verdict.
pub(crate) fn success_body(seed: u8) -> String {
    receipt_body(seed, "", "SUCCESS")
}

/// Success whose top call returned `ret` (hex) in `contractResult`.
pub(crate) fn success_body_with_return(seed: u8, ret: &str) -> String {
    let tx_id = watcher_tx(seed).0;
    format!(
        r#"{{ "id": "{}", "blockNumber": 71896097, "fee": 472800, "contractResult": ["{ret}"], "receipt": {{ "result": "SUCCESS" }} }}"#,
        hex::encode(tx_id.0)
    )
}

/// The ABI `false` word — the recorded USDT transfer's return value.
pub(crate) const ABI_FALSE_WORD: &str =
    "0000000000000000000000000000000000000000000000000000000000000000";

/// Failure prints `FAILED` above the specific member.
pub(crate) fn failure_body(seed: u8, member: &str) -> String {
    receipt_body(seed, r#", "result": "FAILED""#, member)
}

/// Synthetic: a real failure always carries the top-level `FAILED`,
/// which would classify; the unknown member must stand alone.
pub(crate) fn unclassifiable_body(seed: u8) -> String {
    receipt_body(seed, "", "WEIRD")
}

pub(crate) fn receipt_body(seed: u8, top_level: &str, nested: &str) -> String {
    let tx_id = watcher_tx(seed).0;
    format!(
        r#"{{ "id": "{}", "blockNumber": 71896097, "fee": 472800{top_level}, "receipt": {{ "result": "{nested}" }} }}"#,
        hex::encode(tx_id.0)
    )
}

/// Solidified-head timestamp the expiry tests pin against; its block
/// number (41) sits behind the live head's 42, so an attestation at 41
/// proves the scan reads solidified state.
/// The fixtures' assembly anchor: 2024-10-03T00:00:00Z, 100 s
/// before [`SOLIDITY_TS`].
pub(crate) const ASSEMBLED_AT: u64 = 1_728_000_000_000;

pub(crate) const SOLIDITY_TS: u64 = 1_728_000_100_000;

pub(crate) fn solidity_nowblock_mock(server: &mut mockito::ServerGuard) {
    solidity_head_at(server, 41);
}

/// The tests' solidified chain: `ts(n) = SOLIDITY_TS − (45 − n)·3 s`,
/// empty blocks. Resident txids stub their number ahead of the
/// ladder — mockito answers the first matching stub.
pub(crate) const LADDER_TOP: u64 = 45;

pub(crate) fn ladder_ts(number: u64) -> i64 {
    SOLIDITY_TS as i64 - (LADDER_TOP as i64 - number as i64) * 3_000
}

/// The heights the boundary descent probes for `expiration` under `head`.
pub(crate) fn search_probes(head: u64, expiration: i64) -> Vec<u64> {
    std::iter::successors(Some((0, head)), |&(lo, hi)| {
        let mid = lo + (hi - lo) / 2;
        Some(if ladder_ts(mid) >= expiration {
            (lo, mid)
        } else {
            (mid + 1, hi)
        })
    })
    .take_while(|&(lo, hi)| lo < hi)
    .map(|(lo, hi)| lo + (hi - lo) / 2)
    .collect()
}

pub(crate) fn solid_block_mock(server: &mut mockito::ServerGuard, number: u64, txids: &[[u8; 32]]) {
    solid_block_mock_at(server, number, ladder_ts(number), txids).create();
}

/// The un-created block mock at an explicit timestamp — callers chain
/// `.create()` or `.expect(n).create()`.
pub(crate) fn solid_block_mock_at(
    server: &mut mockito::ServerGuard,
    number: u64,
    timestamp: i64,
    txids: &[[u8; 32]],
) -> mockito::Mock {
    let transactions: Vec<String> = txids
        .iter()
        .map(|id| format!(r#"{{ "txID": "{}" }}"#, hex::encode(id)))
        .collect();
    let tx_trie_root = if txids.is_empty() {
        [0u8; 32]
    } else {
        [0x11u8; 32]
    };
    server
        .mock("POST", "/walletsolidity/getblockbynum")
        .match_body(Matcher::Json(serde_json::json!({ "num": number })))
        .with_header("content-type", "application/json")
        .with_body(format!(
            r#"{{ "blockID": "{}",
             "block_header": {{ "raw_data": {{ "number": {number}, "timestamp": {timestamp}, "txTrieRoot": "{}" }} }},
             "transactions": [{}] }}"#,
            hex::encode(synthetic_block_id(number, number as u8)),
            hex::encode(tx_trie_root),
            transactions.join(",")
        ))
}

pub(crate) fn solid_block_ladder(server: &mut mockito::ServerGuard, resident: &[(u64, [u8; 32])]) {
    for number in 0..=LADDER_TOP {
        let txids: Vec<_> = resident
            .iter()
            .filter(|(at, _)| *at == number)
            .map(|(_, id)| *id)
            .collect();
        solid_block_mock(server, number, &txids);
    }
}

/// Every `getblockbynum` reads absent.
pub(crate) fn solid_block_absent(server: &mut mockito::ServerGuard) {
    server
        .mock("POST", "/walletsolidity/getblockbynum")
        .with_header("content-type", "application/json")
        .with_body("{}")
        .create();
}

pub(crate) fn solidity_head_at(server: &mut mockito::ServerGuard, number: u64) {
    server
        .mock("POST", "/walletsolidity/getnowblock")
        .with_header("content-type", "application/json")
        .with_body(format!(
            r#"{{ "blockID": "{}",
             "block_header": {{ "raw_data": {{ "number": {number}, "timestamp": {}, "txTrieRoot": "{}" }} }} }}"#,
            hex::encode(synthetic_block_id(number, 0x09)),
            ladder_ts(number),
            hex::encode([0u8; 32])
        ))
        .create();
}

pub(crate) fn success_receipt(id: &BidirectionalTxId) -> String {
    format!(
        r#"{{ "id": "{}", "blockNumber": 71896097, "fee": 472800, "receipt": {{ "result": "SUCCESS" }} }}"#,
        hex::encode(id.0)
    )
}

pub(crate) fn receipt_for(server: &mut mockito::ServerGuard, id: &BidirectionalTxId, body: String) {
    receipt_mock(server, id, body).create();
}

/// [`receipt_for`] asserting exactly one fetch.
pub(crate) fn receipt_for_once(
    server: &mut mockito::ServerGuard,
    id: &BidirectionalTxId,
    body: String,
) -> mockito::Mock {
    receipt_mock(server, id, body).expect(1).create()
}

/// An entry whose serialized bytes carry `expiration`; the id is
/// those bytes' txID, as admission derives it.
pub(crate) fn expiry_tx(
    seed: u8,
    source: Chain,
    expiration: u64,
) -> (BidirectionalTxId, SignId, Arc<BidirectionalTx>) {
    expiry_tx_assembled_at(ASSEMBLED_AT + seed as u64, seed, source, expiration)
}

/// [`expiry_tx`] with an explicit assembly time — a lying one puts
/// the tx's real inclusion below the walkable span.
pub(crate) fn expiry_tx_assembled_at(
    timestamp: u64,
    seed: u8,
    source: Chain,
    expiration: u64,
) -> (BidirectionalTxId, SignId, Arc<BidirectionalTx>) {
    let params = TronTriggerSmartContractTxParams {
        ref_block_bytes: [0x00, 0x03],
        ref_block_hash: [0x03; 8],
        timestamp,
        expiration,
        contract_address: {
            let mut address = [0xcd; 21];
            address[0] = 0x41;
            address
        },
        fee_limit: 0,
        call_value: 0,
        calldata: CompactMaybe {
            is_some: false,
            value: Calldata {
                selector: [0; 4],
                no_words: 0,
                words: Vec::new(),
            },
        },
    };
    let owner = TronAddress::from_evm(alloy::primitives::Address::from_slice(&[0xab; 20]));
    let raw = to_unsigned_tron_tx(&params, owner).unwrap();
    let (_, sign_id, base) = watcher_tx(seed);
    let mut tx = (*base).clone();
    tx.id = BidirectionalTxId(RawTransaction::parse(&raw).unwrap().txid());
    tx.serialized_transaction = raw;
    tx.source_chain = source;
    (tx.id, sign_id, Arc::new(tx))
}

/// Registers an `expiry_tx` as an `Executing` backlog entry.
pub(crate) async fn pending_expiry_entry(
    state: &MockStateManager,
    seed: u8,
    source: Chain,
    expiration: u64,
) -> (BidirectionalTxId, SignId, Arc<BidirectionalTx>) {
    let entry = expiry_tx(seed, source, expiration);
    state.add_pending_execution(Arc::clone(&entry.2)).await;
    entry
}

/// A pending entry that also carries a watch.
pub(crate) async fn watched_expiry_entry(
    state: &MockStateManager,
    seed: u8,
    source: Chain,
    expiration: u64,
) -> (BidirectionalTxId, SignId, Arc<BidirectionalTx>) {
    let entry = pending_expiry_entry(state, seed, source, expiration).await;
    state.watch_execution(Arc::clone(&entry.2)).await;
    entry
}
