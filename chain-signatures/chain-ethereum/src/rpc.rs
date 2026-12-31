use alloy::eips::BlockNumberOrTag;
use alloy::primitives::hex;
use alloy::primitives::{Address, B256, Bytes};
use alloy::rpc::client::{ClientBuilder, RpcClient};
use alloy::rpc::types::{Block, BlockId, Log, Transaction, TransactionReceipt};
use serde_json::json;

use std::ops::Deref;

use anyhow::Context as _;
use mpc_chain_integration_core::utils::retry::RpcFailure;

#[cfg(feature = "bench")]
use crate::bench;
use crate::client::{BlockNumber, MaybeBlock};

// This is more than likely limited by the RPC provider, but alchemy
// supports archive nodes, so we effectively can go as far back as needed.
pub const MAX_CATCHUP_BLOCKS: u64 = u64::MAX;

/// Identifies a specific fetched block `(hash, number)` for EIP-234
/// hash-pinned `eth_getLogs` queries and response validation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct BlockLogsTarget {
    pub block_hash: B256,
    pub block_number: BlockNumber,
}

impl BlockLogsTarget {
    #[cfg(test)]
    pub const fn new(block_hash: B256, block_number: BlockNumber) -> Self {
        Self {
            block_hash,
            block_number,
        }
    }

    pub fn from_block(block: &Block) -> Self {
        Self {
            block_hash: block.header.hash,
            block_number: block.header.number,
        }
    }
}

/// Contract logs for a single block, validated against the block identity and
/// contract address and sorted in canonical `(transaction_index, log_index)`
/// execution order.
#[derive(Debug, Clone, Default)]
pub struct BlockLogs(Vec<Log>);

impl BlockLogs {
    pub(crate) fn validated(
        target: BlockLogsTarget,
        address: Address,
        mut logs: Vec<Log>,
    ) -> anyhow::Result<Self> {
        validate_and_sort_block_logs(target, address, &mut logs)?;
        Ok(Self(logs))
    }
}

impl Deref for BlockLogs {
    type Target = [Log];

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl<'a> IntoIterator for &'a BlockLogs {
    type Item = &'a Log;
    type IntoIter = std::slice::Iter<'a, Log>;

    fn into_iter(self) -> Self::IntoIter {
        self.0.iter()
    }
}

/// Build the EIP-234 `eth_getLogs` filter for a single `address` pinned to
/// `block_hash`.
fn logs_filter(address: Address, block_hash: B256) -> alloy::rpc::types::Filter {
    alloy::rpc::types::Filter::new()
        .address(address)
        .at_block_hash(block_hash)
}

/// JSON-RPC read client over a plain alloy HTTP transport. Retry, timeout,
/// and 429-gating policy live one layer up in [`crate::client::EthereumClient`];
/// this type only frames and executes requests.
#[derive(Clone)]
pub struct RpcEthereumClient {
    client: RpcClient,
}

impl RpcEthereumClient {
    pub fn new(url: url::Url) -> Self {
        Self {
            client: ClientBuilder::default().http(url),
        }
    }

    pub async fn get_block(&self, block_id: BlockId) -> anyhow::Result<Option<Block>> {
        // Bench: distinguish `eth_getBlockByNumber(Finalized)` (used by
        // `wait_for_finalized_block`) from `eth_getBlockByNumber(Number)` (catchup batch / single
        // fetches).
        #[cfg(feature = "bench")]
        bench::rpc_inc(match &block_id {
            BlockId::Number(BlockNumberOrTag::Number(_)) => "eth_getBlockByNumber(Number)",
            BlockId::Number(BlockNumberOrTag::Finalized) => "eth_getBlockByNumber(Finalized)",
            BlockId::Number(_) => "eth_getBlockByNumber(other)", // Latest, Earliest, Safe, Pending (all expected to be zero)
            BlockId::Hash(_) => "eth_getBlockByHash", // Not expected in catchup, keep for completeness
        });

        let result = match block_id {
            BlockId::Number(_) => {
                self.client
                    .request::<_, Option<Block>>("eth_getBlockByNumber", (block_id, false))
                    .await
            }
            BlockId::Hash(hash) => {
                self.client
                    .request::<_, Option<Block>>("eth_getBlockByHash", (hash.block_hash,))
                    .await
            }
        };
        let block = result.context(format!("failed to fetch block {block_id:?}"))?;
        if let Some(ref block) = block {
            validate_fetched_block(block_id, block)
                .context("eth_getBlock returned mismatched block header")?;
        }
        Ok(block)
    }

    pub async fn get_blocks(&self, block_ids: &[BlockId]) -> anyhow::Result<Vec<MaybeBlock>> {
        if block_ids.is_empty() {
            return Ok(Vec::new());
        }

        // Bench: count the number of `eth_getBlockByNumber` vs `eth_getBlockByHash` calls in the batch
        // Catchup should only request by number, keep by hash for completeness
        #[cfg(feature = "bench")]
        {
            let n_number = block_ids
                .iter()
                .filter(|b| matches!(b, BlockId::Number(_)))
                .count() as u64;
            let n_hash = block_ids
                .iter()
                .filter(|b| matches!(b, BlockId::Hash(_)))
                .count() as u64;
            if n_number > 0 {
                bench::rpc_inc_n("eth_getBlockByNumber(batch)", n_number);
            }
            if n_hash > 0 {
                bench::rpc_inc_n("eth_getBlockByHash(batch)", n_hash);
            }
        }

        let mut batch = self.client.new_batch();
        let mut waiters = Vec::with_capacity(block_ids.len());
        for &block_id in block_ids {
            let waiter =
                match block_id {
                    BlockId::Number(_) => batch
                        .add_call::<_, Option<Block>>("eth_getBlockByNumber", &(block_id, false)),
                    BlockId::Hash(hash) => batch
                        .add_call::<_, Option<Block>>("eth_getBlockByHash", &(hash.block_hash,)),
                }
                .context(format!("failed to queue batch block fetch {block_id:?}"))?;
            waiters.push(waiter);
        }

        batch
            .send()
            .await
            .context("eth_getBlock batch failed".to_string())?;

        let mut blocks = Vec::with_capacity(block_ids.len());
        for (waiter, &block_id) in waiters.into_iter().zip(block_ids) {
            let block = waiter
                .await
                .context(format!("eth_getBlock batch member for {block_id:?} failed"))?;
            if let Some(ref block) = block {
                validate_fetched_block(block_id, block)
                    .context("eth_getBlock batch member returned mismatched block header")?;
            }
            blocks.push(match block {
                Some(block) => MaybeBlock::Block(Box::new(block)),
                None => MaybeBlock::Missing(block_id),
            });
        }
        Ok(blocks)
    }

    /// Fetch a single transaction's receipt via `eth_getTransactionReceipt`.
    ///
    /// Returns `None` if the tx is unknown or not yet mined (pending).
    pub async fn get_transaction_receipt(
        &self,
        tx_hash: B256,
    ) -> anyhow::Result<Option<TransactionReceipt>> {
        #[cfg(feature = "bench")]
        bench::rpc_inc("eth_getTransactionReceipt");

        self.client
            .request::<_, Option<TransactionReceipt>>("eth_getTransactionReceipt", (tx_hash,))
            .await
            .context(format!("failed to get receipt for {tx_hash:#x}"))
    }

    /// Fetch all logs emitted by `address` within `target` via a single
    /// EIP-234 hash-pinned `eth_getLogs` call, server-filtered to `address`.
    ///
    /// A block with no logs at `address` returns an empty [`BlockLogs`].
    pub async fn get_logs(
        &self,
        address: Address,
        target: BlockLogsTarget,
    ) -> anyhow::Result<BlockLogs> {
        #[cfg(feature = "bench")]
        bench::rpc_inc("eth_getLogs");

        let logs = self
            .client
            .request::<_, Vec<Log>>("eth_getLogs", (logs_filter(address, target.block_hash),))
            .await
            .context(format!(
                "failed to get logs for {address:#x} at {:#x}",
                target.block_hash
            ))?;
        BlockLogs::validated(target, address, logs)
            .context("eth_getLogs returned inconsistent log metadata")
    }

    /// Fetch `eth_getLogs` for multiple blocks in a single JSON-RPC batch POST,
    /// returning one [`BlockLogs`] per input `target`, in input order.
    ///
    /// All requests share the same `address` and pin to `target.block_hash`
    /// (EIP-234). Every response must be a JSON array whose logs match `target`
    /// and `address` (`null` results are rejected).
    pub async fn get_logs_batch(
        &self,
        address: Address,
        targets: &[BlockLogsTarget],
    ) -> anyhow::Result<Vec<BlockLogs>> {
        if targets.is_empty() {
            return Ok(Vec::new());
        }

        #[cfg(feature = "bench")]
        bench::rpc_inc_n("eth_getLogs(batch)", targets.len() as u64);

        let mut batch = self.client.new_batch();
        let mut waiters = Vec::with_capacity(targets.len());
        for &target in targets {
            let waiter = batch
                .add_call::<_, Vec<Log>>("eth_getLogs", &(logs_filter(address, target.block_hash),))
                .context(format!(
                    "failed to queue batch logs fetch for {:#x}",
                    target.block_hash
                ))?;
            waiters.push(waiter);
        }

        batch
            .send()
            .await
            .context("eth_getLogs batch failed".to_string())?;

        let mut results = Vec::with_capacity(targets.len());
        for (waiter, &target) in waiters.into_iter().zip(targets) {
            let logs = waiter
                .await
                .context("eth_getLogs batch member failed".to_string())?;
            let validated = BlockLogs::validated(target, address, logs)
                .context("eth_getLogs batch member returned inconsistent log metadata")?;
            results.push(validated);
        }
        Ok(results)
    }

    pub async fn get_nonce(&self, address: Address, block_id: BlockId) -> anyhow::Result<u64> {
        #[cfg(feature = "bench")]
        bench::rpc_inc("eth_getTransactionCount");

        let nonce: alloy::primitives::U64 = self
            .client
            .request("eth_getTransactionCount", (address, block_id))
            .await
            .context(format!(
                "failed to get nonce for {address:#x} at {block_id:?}"
            ))?;
        Ok(nonce.to::<u64>())
    }

    pub async fn get_chain_id(&self) -> anyhow::Result<u64> {
        #[cfg(feature = "bench")]
        bench::rpc_inc("eth_chainId");

        let chain_id: alloy::primitives::U64 = self
            .client
            .request_noparams("eth_chainId")
            .await
            .context("failed to get chain id")?;
        Ok(chain_id.to::<u64>())
    }

    pub async fn get_transaction_by_hash(
        &self,
        tx_hash: B256,
    ) -> anyhow::Result<Option<Transaction>> {
        #[cfg(feature = "bench")]
        bench::rpc_inc("eth_getTransactionByHash");

        self.client
            .request::<_, Option<Transaction>>("eth_getTransactionByHash", (tx_hash,))
            .await
            .context(format!("failed to get transaction {tx_hash:#x}"))
    }

    /// Re-execute `tx_hash` via `debug_traceTransaction` (`callTracer`,
    /// `onlyTopCall: true`) and return the top call's return data. The RPC
    /// response is the call frame directly — see `trace_output_to_bytes` for
    /// the field reference and worked examples.
    pub async fn trace_transaction_output(&self, tx_hash: B256) -> anyhow::Result<Option<Bytes>> {
        #[cfg(feature = "bench")]
        bench::rpc_inc("debug_traceTransaction");

        let call_frame: serde_json::Value = self
            .client
            .request(
                "debug_traceTransaction",
                (
                    tx_hash,
                    json!({
                        "tracer": "callTracer",
                        "tracerConfig": {
                            "onlyTopCall": true
                        },
                        "timeout": "5s"
                    }),
                ),
            )
            .await
            .context(format!("debug_traceTransaction failed for {tx_hash:#x}"))?;

        trace_output_to_bytes(tx_hash, &call_frame)
    }
}

fn retryable_validation_err(message: impl Into<String>) -> anyhow::Error {
    anyhow::Error::new(RpcFailure::retryable(message.into()))
}

/// Validates that a fetched block header matches an explicit numeric or hash
/// [`BlockId`]. Tag requests (`Finalized`, `Latest`, etc.) accept any header.
fn validate_fetched_block(block_id: BlockId, block: &Block) -> anyhow::Result<()> {
    match block_id {
        BlockId::Number(BlockNumberOrTag::Number(expected)) => {
            if block.header.number != expected {
                return Err(retryable_validation_err(format!(
                    "eth_getBlockByNumber requested height {expected}, got header height {}",
                    block.header.number,
                )));
            }
        }
        BlockId::Hash(expected) => {
            if block.header.hash != expected.block_hash {
                return Err(retryable_validation_err(format!(
                    "eth_getBlockByHash requested {:#x}, got header hash {:#x}",
                    expected.block_hash, block.header.hash,
                )));
            }
        }
        BlockId::Number(_) => {}
    }
    Ok(())
}

/// Validates that every log in `logs` belongs to `target` and
/// `expected_address`, is not reorg-removed, carries mined position fields,
/// and has strictly consistent `(transaction_index, log_index)` ordering,
/// sorting `logs` in place in canonical intra-block execution order.
fn validate_and_sort_block_logs(
    target: BlockLogsTarget,
    expected_address: Address,
    logs: &mut [Log],
) -> anyhow::Result<()> {
    for log in &*logs {
        if log.removed {
            return Err(retryable_validation_err(format!(
                "eth_getLogs returned a removed log for {:#x}",
                target.block_hash,
            )));
        }
        if log.address() != expected_address {
            return Err(retryable_validation_err(format!(
                "eth_getLogs returned unexpected contract address {:#x}, expected {expected_address:#x}",
                log.address(),
            )));
        }
        if log.block_hash != Some(target.block_hash) {
            return Err(retryable_validation_err(format!(
                "eth_getLogs returned log for block {:?}, expected {:#x}",
                log.block_hash, target.block_hash,
            )));
        }
        if log.block_number != Some(target.block_number) {
            return Err(retryable_validation_err(format!(
                "eth_getLogs returned log for block number {:?}, expected {}",
                log.block_number, target.block_number,
            )));
        }
        if log.transaction_index.is_none() || log.log_index.is_none() {
            return Err(retryable_validation_err(format!(
                "eth_getLogs returned log missing mined position fields for {:#x}",
                target.block_hash,
            )));
        }
    }

    logs.sort_by_key(|log| (log.transaction_index, log.log_index));
    for pair in logs.windows(2) {
        let prev = &pair[0];
        let curr = &pair[1];
        if prev.log_index >= curr.log_index {
            return Err(retryable_validation_err(format!(
                "eth_getLogs returned duplicate or contradictory log positions ({:?}, {:?}) and ({:?}, {:?}) in block {:#x}",
                prev.transaction_index,
                prev.log_index,
                curr.transaction_index,
                curr.log_index,
                target.block_hash,
            )));
        }
    }
    Ok(())
}

/// Parse a `callTracer` (`onlyTopCall: true`) call-frame JSON into the
/// top call's return data. Bails on revert or error, surfacing the decoded
/// Solidity revert reason when present.
///
/// The RPC `result` is the top call frame directly — no wrapper. Fields we
/// care about:
///
/// - `output` (hex): the bytes we extract. For CALL-family this is the
///   function's return data; for CREATE/CREATE2 it's the deployed runtime
///   bytecode.
/// - `error` (string, optional): set when the top call failed (revert, OOG,
///   invalid opcode, etc.).
/// - `revertReason` (string, optional): the decoded `Error(string)` payload,
///   only present for Solidity `revert("...")` aborts.
///
/// Other fields (`type`, `from`, `to`, `value`, `gas`, `gasUsed`, `input`)
/// are part of the response but unused here. `calls` is omitted by
/// `onlyTopCall: true`.
///
/// # Examples
///
/// Successful call returning `bool true`:
/// ```json
/// { "type": "CALL", "output": "0x0000...0001" }
/// ```
///
/// Solidity revert with a decoded reason:
/// ```json
/// {
///   "type": "CALL",
///   "error": "execution reverted",
///   "revertReason": "InsufficientBalance"
/// }
/// ```
fn trace_output_to_bytes(
    tx_hash: alloy::primitives::B256,
    frame: &serde_json::Value,
) -> anyhow::Result<Option<Bytes>> {
    let Some(frame) = frame.as_object() else {
        anyhow::bail!(
            "debug_traceTransaction response for {:#x} is not a call frame: {:?}",
            tx_hash,
            frame
        );
    };

    if !frame.contains_key("type") {
        anyhow::bail!(
            "debug_traceTransaction response for {:#x} has no call frame `type`: {:?}",
            tx_hash,
            frame
        );
    }

    // `callTracer` populates `error` when the top-level call failed (revert,
    // OOG, invalid opcode, etc.). `revertReason` is the decoded `Error(string)`,
    // only present for Solidity `revert("...")` aborts.
    if let Some(error) = frame
        .get("error")
        .and_then(serde_json::Value::as_str)
        .filter(|e| !e.is_empty())
    {
        let revert_reason = frame
            .get("revertReason")
            .and_then(serde_json::Value::as_str)
            .filter(|r| !r.is_empty());
        match revert_reason {
            // tracer-side inconsistency (the receipt succeeded): retryable
            // verdict matching the watcher's never-resolve-from-one policy
            Some(reason) => {
                return Err(anyhow::Error::new(RpcFailure::retryable(format!(
                    "debug_traceTransaction reports transaction {tx_hash:#x} reverted: {error} ({reason})"
                ))));
            }
            None => {
                return Err(anyhow::Error::new(RpcFailure::retryable(format!(
                    "debug_traceTransaction reports transaction {tx_hash:#x} errored: {error}"
                ))));
            }
        }
    }

    let Some(output) = frame.get("output").and_then(serde_json::Value::as_str) else {
        return Ok(None);
    };

    let stripped = output.strip_prefix("0x").unwrap_or(output);
    if stripped.is_empty() {
        return Ok(Some(Bytes::default()));
    }

    Ok(Some(Bytes::from(hex::decode(stripped)?)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy::eips::BlockNumberOrTag;
    use alloy::primitives::B256;
    use alloy::rpc::types::BlockId;
    use mockito::{Matcher, Server};
    use mpc_chain_integration_core::utils::retry::is_retryable;
    use serde_json::json;

    #[tokio::test]
    async fn get_blocks_keeps_request_order_when_rpc_responses_are_reordered() {
        let mut server = Server::new_async().await;
        let client = RpcEthereumClient::new(server.url().parse().unwrap());
        let block_ids = vec![
            BlockId::Number(BlockNumberOrTag::Number(7)),
            BlockId::Number(BlockNumberOrTag::Number(8)),
        ];

        // Responses deliberately out of request order: null (block 8) first,
        // then block 7.
        server
            .mock("POST", "/")
            .match_body(Matcher::Regex("eth_getBlockByNumber".to_string()))
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(
                json!([
                    {
                        "jsonrpc": "2.0",
                        "id": 1,
                        "result": null
                    },
                    {
                        "jsonrpc": "2.0",
                        "id": 0,
                        "result": {
                            "number": "0x7",
                            "hash": format!("0x{:064x}", 7),
                            "parentHash": format!("0x{:064x}", 6),
                            "sha3Uncles": format!("0x{:064x}", 1),
                            "logsBloom": format!("0x{}", "0".repeat(512)),
                            "transactionsRoot": format!("0x{:064x}", 2),
                            "stateRoot": format!("0x{:064x}", 3),
                            "receiptsRoot": format!("0x{:064x}", 4),
                            "miner": format!("0x{:040x}", 5),
                            "difficulty": "0x0",
                            "totalDifficulty": "0x0",
                            "extraData": "0x",
                            "size": "0x1",
                            "gasLimit": "0x1c9c380",
                            "gasUsed": "0x0",
                            "timestamp": "0x1",
                            "uncles": [],
                            "nonce": "0x0000000000000000",
                            "mixHash": format!("0x{:064x}", 9),
                            "baseFeePerGas": "0x1",
                            "transactions": []
                        }
                    }
                ])
                .to_string(),
            )
            .create_async()
            .await;

        let blocks = client
            .get_blocks(&block_ids)
            .await
            .expect("batch fetch should succeed");

        assert!(matches!(&blocks[0], MaybeBlock::Block(block) if block.header.number == 7));
        assert!(matches!(
            &blocks[1],
            MaybeBlock::Missing(BlockId::Number(BlockNumberOrTag::Number(8)))
        ));
    }

    fn target_for(block_number: u64) -> BlockLogsTarget {
        BlockLogsTarget::new(
            alloy::primitives::U256::from(block_number).into(),
            block_number,
        )
    }

    /// Helper: a fully-populated `eth_getLogs` log entry
    fn log_value(addr: Address, block_number: u64, log_index: u64) -> serde_json::Value {
        log_value_at(addr, block_number, 0, log_index)
    }

    fn log_value_at(
        addr: Address,
        block_number: u64,
        tx_index: u64,
        log_index: u64,
    ) -> serde_json::Value {
        let block_hash = format!("0x{:064x}", block_number);
        let tx_hash = format!("0x{:064x}", block_number);
        json!({
            "logIndex": format!("0x{log_index:x}"),
            "blockNumber": format!("0x{block_number:x}"),
            "blockHash": block_hash,
            "transactionHash": tx_hash,
            "transactionIndex": format!("0x{tx_index:x}"),
            "address": format!("{:#x}", addr),
            "topics": [],
            "data": "0x",
        })
    }

    fn filter_response(id: u64, logs: Vec<serde_json::Value>) -> serde_json::Value {
        json!({ "jsonrpc": "2.0", "id": id, "result": logs })
    }

    #[tokio::test]
    async fn get_logs_issues_address_and_block_hash_filtered_eth_getlogs() {
        let mut server = Server::new_async().await;
        let client = RpcEthereumClient::new(server.url().parse().unwrap());
        let addr = Address::with_last_byte(0x42);
        let target = target_for(7);

        let mock = server
            .mock("POST", "/")
            .match_body(Matcher::AllOf(vec![
                Matcher::Regex(r#"eth_getLogs"#.to_string()),
                Matcher::Regex(format!(r#""address"\s*:\s*"{addr:#x}""#)),
                Matcher::Regex(format!(r#""blockHash"\s*:\s*"{:#x}""#, target.block_hash)),
            ]))
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(filter_response(1, vec![log_value(addr, 7, 0)]).to_string())
            .expect(1)
            .create_async()
            .await;

        let logs = client
            .get_logs(addr, target)
            .await
            .expect("get_logs should succeed");

        assert_eq!(logs.len(), 1);
        assert_eq!(logs[0].address(), addr);
        mock.assert_async().await;
    }

    #[tokio::test]
    async fn get_logs_empty_array_maps_to_empty_vec() {
        let mut server = Server::new_async().await;
        let client = RpcEthereumClient::new(server.url().parse().unwrap());
        let addr = Address::with_last_byte(0x07);

        server
            .mock("POST", "/")
            .match_body(Matcher::Regex(r#"eth_getLogs"#.to_string()))
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(filter_response(1, vec![]).to_string())
            .create_async()
            .await;

        let logs = client
            .get_logs(addr, target_for(11215038))
            .await
            .expect("get_logs should succeed");

        assert!(logs.is_empty());
    }

    #[tokio::test]
    async fn get_logs_uses_block_hash_filter_for_hash_block_id() {
        let mut server = Server::new_async().await;
        let client = RpcEthereumClient::new(server.url().parse().unwrap());
        let addr = Address::with_last_byte(0x99);
        let target = target_for(0xab);

        server
            .mock("POST", "/")
            .match_body(Matcher::Regex(r#"eth_getLogs"#.to_string()))
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(
                filter_response(1, vec![log_value(addr, 0xab, 0), log_value(addr, 0xab, 1)])
                    .to_string(),
            )
            .create_async()
            .await;

        let logs = client
            .get_logs(addr, target)
            .await
            .expect("get_logs should succeed");

        assert_eq!(logs.len(), 2);
    }

    #[tokio::test]
    async fn get_logs_batch_preserves_request_order_when_responses_reordered() {
        let mut server = Server::new_async().await;
        let client = RpcEthereumClient::new(server.url().parse().unwrap());
        let addr = Address::with_last_byte(0x42);
        let targets = vec![target_for(10), target_for(11), target_for(12)];

        // Match any eth_getLogs batch POST; respond with results in
        // reversed order: id 2 first, then 0, then 1.
        server
            .mock("POST", "/")
            .match_body(Matcher::Regex(r#"eth_getLogs"#.to_string()))
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(
                json!([
                    filter_response(2, vec![log_value(addr, 12, 0)]),
                    filter_response(0, vec![]), // empty for block 10
                    filter_response(1, vec![log_value(addr, 11, 0), log_value(addr, 11, 1)],),
                ])
                .to_string(),
            )
            .create_async()
            .await;

        let results = client
            .get_logs_batch(addr, &targets)
            .await
            .expect("batch fetch should succeed");

        assert_eq!(results.len(), 3);
        // block 10 -> id 0 -> empty array
        assert!(results[0].is_empty());
        // block 11 -> id 1 -> 2 logs
        assert_eq!(results[1].len(), 2);
        // block 12 -> id 2 -> 1 log
        assert_eq!(results[2].len(), 1);
        assert_eq!(results[2][0].address(), addr);
    }

    #[tokio::test]
    async fn get_logs_batch_rejects_null_result_as_retryable() {
        let mut server = Server::new_async().await;
        let client = RpcEthereumClient::new(server.url().parse().unwrap());
        let addr = Address::with_last_byte(0x42);
        let targets = vec![target_for(10), target_for(11)];

        server
            .mock("POST", "/")
            .match_body(Matcher::Regex(r#"eth_getLogs"#.to_string()))
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(
                json!([
                    filter_response(0, vec![log_value(addr, 10, 0)]),
                    { "jsonrpc": "2.0", "id": 1, "result": null },
                ])
                .to_string(),
            )
            .create_async()
            .await;

        let err = client
            .get_logs_batch(addr, &targets)
            .await
            .expect_err("null result in eth_getLogs batch must fail");
        assert!(
            is_retryable(&err),
            "null eth_getLogs batch member must stay retryable: {err:#}"
        );
    }

    #[tokio::test]
    async fn get_logs_rejects_mismatched_metadata_wrong_address_and_ambiguous_positions() {
        let mut server = Server::new_async().await;
        let client = RpcEthereumClient::new(server.url().parse().unwrap());
        let addr = Address::with_last_byte(0x99);
        let wrong_addr = Address::with_last_byte(0xde);
        let target = target_for(0xab);

        let bad_cases = vec![
            ("mismatched blockHash", {
                let mut bad_hash = log_value(addr, 0xab, 0);
                bad_hash["blockHash"] = json!(format!("0x{:064x}", 0xcdu64));
                vec![bad_hash]
            }),
            ("removed log", {
                let mut removed = log_value(addr, 0xab, 0);
                removed["removed"] = json!(true);
                vec![removed]
            }),
            (
                "wrong contract address",
                vec![log_value(wrong_addr, 0xab, 0)],
            ),
            ("mismatched blockNumber", {
                let mut bad_num = log_value(addr, 0xab, 0);
                bad_num["blockNumber"] = json!("0x400");
                vec![bad_num]
            }),
            ("null transactionIndex", {
                let mut missing_tx_idx = log_value(addr, 0xab, 0);
                missing_tx_idx["transactionIndex"] = serde_json::Value::Null;
                vec![missing_tx_idx]
            }),
            ("omitted transactionIndex", {
                let mut missing_tx_idx = log_value(addr, 0xab, 0);
                missing_tx_idx
                    .as_object_mut()
                    .unwrap()
                    .remove("transactionIndex");
                vec![missing_tx_idx]
            }),
            ("null logIndex", {
                let mut missing_log_idx = log_value(addr, 0xab, 0);
                missing_log_idx["logIndex"] = serde_json::Value::Null;
                vec![missing_log_idx]
            }),
            ("omitted logIndex", {
                let mut missing_log_idx = log_value(addr, 0xab, 0);
                missing_log_idx.as_object_mut().unwrap().remove("logIndex");
                vec![missing_log_idx]
            }),
            (
                "duplicate (transactionIndex, logIndex)",
                vec![
                    log_value_at(addr, 0xab, 0, 1),
                    log_value_at(addr, 0xab, 0, 1),
                ],
            ),
            (
                "duplicate block logIndex across transactions",
                vec![
                    log_value_at(addr, 0xab, 0, 2),
                    log_value_at(addr, 0xab, 1, 2),
                ],
            ),
            (
                "contradictory transactionIndex vs logIndex",
                vec![
                    log_value_at(addr, 0xab, 0, 5),
                    log_value_at(addr, 0xab, 1, 2),
                ],
            ),
        ];

        for (case, logs) in bad_cases {
            let mock = server
                .mock("POST", "/")
                .match_body(Matcher::Regex(r#"eth_getLogs"#.to_string()))
                .with_status(200)
                .with_header("content-type", "application/json")
                .with_body(filter_response(1, logs).to_string())
                .expect(1)
                .create_async()
                .await;

            let err = client
                .get_logs(addr, target)
                .await
                .expect_err(&format!("{case} must fail validation"));
            assert!(is_retryable(&err), "{case} must stay retryable: {err:#}");
            mock.assert_async().await;
        }
    }

    #[tokio::test]
    async fn get_block_and_get_blocks_reject_mismatched_header_height_as_retryable() {
        let mut server = Server::new_async().await;
        let client = RpcEthereumClient::new(server.url().parse().unwrap());

        // Test at height 400 specifically to verify typed retryable carrier
        // never trips the "400".."405" string fallback.
        let single_mock = server
            .mock("POST", "/")
            .match_body(Matcher::PartialJson(json!({
                "method": "eth_getBlockByNumber",
                "params": ["0x190", false]
            })))
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body_from_request(|req| {
                let body: serde_json::Value =
                    serde_json::from_slice(req.body().expect("request body")).unwrap();
                let id = body["id"].as_u64().unwrap();
                crate::test_utils::block_response(id, 401)
                    .to_string()
                    .into_bytes()
            })
            .expect(1)
            .create_async()
            .await;

        let err = client
            .get_block(BlockId::Number(BlockNumberOrTag::Number(400)))
            .await
            .expect_err("wrong block header height must fail");
        assert!(
            is_retryable(&err),
            "mismatched header at 400 must stay retryable: {err:#}"
        );
        assert!(
            err.chain()
                .any(|c| c.downcast_ref::<RpcFailure>().is_some()),
            "header validation must attach a typed RpcFailure: {err:#}"
        );
        assert!(
            format!("{err:#}").contains("requested height 400, got header height 401"),
            "{err:#}"
        );
        single_mock.assert_async().await;

        let batch_mock = server
            .mock("POST", "/")
            .match_body(Matcher::Regex(r#"^\[.*eth_getBlockByNumber"#.to_string()))
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body_from_request(|req| {
                let body: serde_json::Value =
                    serde_json::from_slice(req.body().expect("request body")).unwrap();
                let id = body[0]["id"].as_u64().unwrap();
                json!([crate::test_utils::block_response(id, 101)])
                    .to_string()
                    .into_bytes()
            })
            .expect(1)
            .create_async()
            .await;

        let err = client
            .get_blocks(&[BlockId::Number(BlockNumberOrTag::Number(100))])
            .await
            .expect_err("batch member returning wrong block header height must fail");
        assert!(is_retryable(&err), "{err:#}");
        assert!(
            err.chain()
                .any(|c| c.downcast_ref::<RpcFailure>().is_some()),
            "batch header validation must attach a typed RpcFailure: {err:#}"
        );
        assert!(
            format!("{err:#}").contains("requested height 100, got header height 101"),
            "{err:#}"
        );
        batch_mock.assert_async().await;
    }

    #[tokio::test]
    async fn get_transaction_receipt_returns_receipt_for_mined_tx() {
        let mut server = Server::new_async().await;
        let client = RpcEthereumClient::new(server.url().parse().unwrap());
        let tx_hash = B256::with_last_byte(0x42);

        server
            .mock("POST", "/")
            .match_body(Matcher::Regex(r#"eth_getTransactionReceipt"#.to_string()))
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(
                json!({
                    "jsonrpc": "2.0",
                    "id": 1,
                    "result": crate::test_utils::receipt_value(
                        &format!("{:#x}", tx_hash),
                        7,
                    ),
                })
                .to_string(),
            )
            .create_async()
            .await;

        let receipt = client
            .get_transaction_receipt(tx_hash)
            .await
            .expect("get_transaction_receipt should succeed");

        let receipt = receipt.expect("mined tx should yield Some(receipt)");
        assert_eq!(receipt.transaction_hash, tx_hash);
    }

    #[tokio::test]
    async fn get_transaction_receipt_returns_none_on_null_result() {
        let mut server = Server::new_async().await;
        let client = RpcEthereumClient::new(server.url().parse().unwrap());
        let tx_hash = B256::with_last_byte(0x07);

        server
            .mock("POST", "/")
            .match_body(Matcher::Regex(r#"eth_getTransactionReceipt"#.to_string()))
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(json!({ "jsonrpc": "2.0", "id": 1, "result": null }).to_string())
            .create_async()
            .await;

        let receipt = client
            .get_transaction_receipt(tx_hash)
            .await
            .expect("get_transaction_receipt should succeed");

        assert!(receipt.is_none(), "null result should map to None");
    }

    #[test]
    fn parses_successful_call_output() {
        let frame = json!({
            "type": "CALL",
            "output": "0x0000000000000000000000000000000000000000000000000000000000000001",
        });
        let bytes = trace_output_to_bytes(B256::ZERO, &frame).expect("should parse");
        let bytes = bytes.expect("output should be present");
        assert_eq!(bytes.len(), 32);
        assert_eq!(bytes[31], 1);
    }

    #[test]
    fn bails_on_revert_with_reason() {
        let frame = json!({
            "type": "CALL",
            "error": "execution reverted",
            "revertReason": "InsufficientBalance",
        });
        let err = trace_output_to_bytes(B256::ZERO, &frame).expect_err("should bail");
        let msg = format!("{err}");
        assert!(msg.contains("execution reverted"));
        assert!(msg.contains("InsufficientBalance"));
        // tracer-side inconsistency: retryable by policy
        assert!(
            is_retryable(&err),
            "trace revert must stay retryable: {err:#}"
        );
    }

    #[test]
    fn bails_retryable_on_errored_frame_without_reason() {
        let frame = json!({
            "type": "CALL",
            "error": "out of gas: intrinsic gas too low",
        });
        let err = trace_output_to_bytes(B256::ZERO, &frame).expect_err("should bail");
        let msg = format!("{err}");
        assert!(msg.contains("out of gas"));
        assert!(
            is_retryable(&err),
            "trace error must stay retryable: {err:#}"
        );
    }

    #[test]
    fn returns_none_when_output_missing_and_no_error() {
        let frame = json!({ "type": "CALL" });
        let output = trace_output_to_bytes(B256::ZERO, &frame).expect("should parse");
        assert!(output.is_none());
    }

    #[test]
    fn bails_when_trace_result_is_null() {
        let err = trace_output_to_bytes(B256::ZERO, &serde_json::Value::Null)
            .expect_err("null trace result should fail");
        assert!(format!("{err}").contains("is not a call frame"));
    }

    #[test]
    fn block_logs_validated_sorts_by_transaction_and_log_index() {
        let addr = Address::with_last_byte(0x42);
        let target = target_for(7);
        let raw: Vec<Log> = vec![
            serde_json::from_value(log_value_at(addr, 7, 1, 3)).unwrap(),
            serde_json::from_value(log_value_at(addr, 7, 0, 1)).unwrap(),
            serde_json::from_value(log_value_at(addr, 7, 1, 2)).unwrap(),
            serde_json::from_value(log_value_at(addr, 7, 0, 0)).unwrap(),
        ];

        let logs = BlockLogs::validated(target, addr, raw).expect("valid logs");
        let positions: Vec<_> = (&logs)
            .into_iter()
            .map(|l| (l.transaction_index, l.log_index))
            .collect();
        assert_eq!(
            positions,
            vec![
                (Some(0), Some(0)),
                (Some(0), Some(1)),
                (Some(1), Some(2)),
                (Some(1), Some(3)),
            ]
        );
    }

    #[test]
    fn bails_when_trace_result_has_no_call_type() {
        let frame = json!({});
        let err =
            trace_output_to_bytes(B256::ZERO, &frame).expect_err("empty trace object should fail");
        assert!(format!("{err}").contains("has no call frame `type`"));
    }
}
