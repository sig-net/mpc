use alloy::eips::BlockNumberOrTag;
use alloy::primitives::{Address, B256};
use alloy::rpc::types::{Block, BlockId, Log, TransactionReceipt};
use futures_util::{Stream, StreamExt, stream};

use crate::EthConfig;
use crate::config::RpcConfig;
use crate::rpc::RpcEthereumClient;
#[cfg(test)]
use mpc_chain_integration_core::utils::retry::RetryConfig;
use mpc_chain_integration_core::utils::retry::{SharedBackoff, retry_rpc};

/// Block number alias shared by the client and indexer.
pub type BlockNumber = u64;

/// Result of attempting to fetch a single block
#[derive(Debug, Clone)]
pub enum MaybeBlock {
    Block(Box<Block>),
    Missing(BlockId),
}

/// Returns `true` if the block's logs bloom may contain logs emitted by `address`.
pub fn block_may_contain_logs(block: &Block, address: Address) -> bool {
    block.header.logs_bloom.contains_raw_log(address, &[])
}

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

/// Build the EIP-234 `eth_getLogs` filter for a single `address` pinned to
/// `block_hash`.
pub(crate) fn logs_filter(address: Address, block_hash: B256) -> alloy::rpc::types::Filter {
    alloy::rpc::types::Filter::new()
        .address(address)
        .at_block_hash(block_hash)
}

/// Catchup item yielded by `EthereumClient::catchup_batch_stream` and
/// consumed by [`crate::EthereumIndexer::process_catchup_item`].
#[derive(Debug, Clone)]
pub enum CatchupItem {
    /// A block fetched as part of a catchup batch, plus its validated contract
    /// logs pre-sorted in canonical `(transaction_index, log_index)` order
    /// (`Vec::new()` when the block has no relevant logs).
    BatchBlock { block: Box<Block>, logs: Vec<Log> },
    /// A block that was missing (or whose logs batch failed) during catchup.
    /// `process_catchup_item` refetches both the block and its logs individually.
    Missing(BlockId),
}

/// Intermediate state of a block during catchup batch processing.
enum BlockSlot {
    Missing(BlockId),
    NoLogs(Block),
    PendingLogs(Block, BlockId),
}

/// Fetch one `[batch_start, batch_end)` chunk of the catchup range: blocks in
/// a single batched POST, then logs for bloom-positive blocks in a second
/// batched POST.
async fn fetch_catchup_batch(
    client: &EthereumClient,
    batch_start: BlockNumber,
    batch_end: BlockNumber,
    contract_address: Address,
) -> Vec<CatchupItem> {
    let batch_block_ids: Vec<BlockId> = (batch_start..batch_end)
        .map(|n| BlockId::Number(BlockNumberOrTag::Number(n)))
        .collect();

    #[cfg(feature = "bench")]
    let start = std::time::Instant::now();

    let blocks = client.get_blocks(&batch_block_ids).await;

    // Classify each block: missing, bloom-negative (no logs to fetch), or
    // bloom-positive (needs a slot in the logs batch request).
    let slots: Vec<BlockSlot> = blocks
        .into_iter()
        .zip(&batch_block_ids)
        .map(|(maybe, &block_id)| match maybe {
            MaybeBlock::Missing(_) => BlockSlot::Missing(block_id),
            MaybeBlock::Block(block) => {
                if block_may_contain_logs(&block, contract_address) {
                    BlockSlot::PendingLogs(*block, block_id)
                } else {
                    BlockSlot::NoLogs(*block)
                }
            }
        })
        .collect();

    // Pin each `eth_getLogs` call to the fetched block's `(hash, number)`
    // (EIP-234) so a lagging load-balancer replica answers `-32000 unknown block`
    // rather than HTTP 200 `[]`. `BlockSlot::PendingLogs` retains `block_id`
    // (by number) for the `CatchupItem::Missing` fallback when the batch fails.
    let logs_targets: Vec<BlockLogsTarget> = slots
        .iter()
        .filter_map(|slot| match slot {
            BlockSlot::PendingLogs(block, _) => Some(BlockLogsTarget::from_block(block)),
            _ => None,
        })
        .collect();

    // Fetch logs for bloom-positive blocks. On failure, `logs_iter` is `None`
    // so every `PendingLogs` slot degrades to `CatchupItem::Missing(block_id)`
    // and the caller refetches those blocks individually.
    let mut logs_iter = if logs_targets.is_empty() {
        None
    } else {
        client
            .get_logs_batch(contract_address, &logs_targets)
            .await
            .ok()
            .map(IntoIterator::into_iter)
    };

    let items: Vec<CatchupItem> = slots
        .into_iter()
        .map(|slot| match slot {
            BlockSlot::Missing(block_id) => CatchupItem::Missing(block_id),
            BlockSlot::NoLogs(block) => CatchupItem::BatchBlock {
                block: Box::new(block),
                logs: Vec::new(),
            },
            BlockSlot::PendingLogs(block, block_id) => {
                let Some(logs) = logs_iter.as_mut().and_then(Iterator::next) else {
                    return CatchupItem::Missing(block_id);
                };
                CatchupItem::BatchBlock {
                    block: Box::new(block),
                    logs,
                }
            }
        })
        .collect();

    #[cfg(feature = "bench")]
    crate::bench::record_batch_fetch(start);

    items
}

#[derive(Clone)]
pub struct EthereumClient {
    rpc_client: RpcEthereumClient,
    rpc: RpcConfig,
    /// Global 429 cooldown gate shared by all RPC calls through this client
    shared_backoff: SharedBackoff,
}

impl EthereumClient {
    pub async fn new(
        eth: EthConfig,
        shared_backoff: SharedBackoff,
    ) -> anyhow::Result<EthereumClient> {
        Ok(Self {
            rpc_client: RpcEthereumClient::new(eth.execution_rpc_http_url),
            rpc: eth.rpc.clone(),
            shared_backoff,
        })
    }

    /// Overrides the RPC retry strategy
    #[cfg(test)]
    pub(crate) async fn new_with_strategy(
        eth: EthConfig,
        retry_strategy: RetryConfig,
        shared_backoff: SharedBackoff,
    ) -> anyhow::Result<Self> {
        let mut client = Self::new(eth, shared_backoff).await?;
        client.rpc.retry = retry_strategy;
        Ok(client)
    }

    /// Retrieves a block by its ID. Returns `Ok(Some(Block))` if the block is found,
    /// `Ok(None)` if the block is not found, or an error if the request fails.
    pub async fn get_block(&self, block_id: BlockId) -> anyhow::Result<Option<Block>> {
        let max_attempts = self.rpc.retry.max_times;
        retry_rpc!(
            self.rpc.timeout,
            self.rpc.retry,
            self.shared_backoff,
            "get_block",
            |attempt, err, sleep| {
                tracing::warn!(
                    "get_block failed (attempt {attempt}/{max_attempts}) for {block_id:?}: {err:#}; retrying in {sleep:?}"
                );
            },
            { self.rpc_client.get_block(block_id).await }
        )
    }

    pub async fn get_blocks(&self, block_ids: &[BlockId]) -> Vec<MaybeBlock> {
        if block_ids.is_empty() {
            return Vec::new();
        }

        let max_attempts = self.rpc.retry.max_times;
        let num_blocks = block_ids.len();

        let res = retry_rpc!(
            self.rpc.batch_timeout,
            self.rpc.retry,
            self.shared_backoff,
            "get_blocks",
            |attempt, err, sleep| {
                tracing::warn!(
                    num_blocks,
                    "get_blocks failed (attempt {attempt}/{max_attempts}): {err:#}; retrying in {sleep:?}"
                );
            },
            { self.rpc_client.get_blocks(block_ids).await }
        );

        match res {
            Ok(blocks) => blocks,
            Err(err) => {
                tracing::warn!(num_blocks, "get_blocks failed: {err:#}");
                // `EthereumIndexer::process_range` refetches Missing items and
                // propagates the first terminal refetch error to the supervisor.
                block_ids.iter().copied().map(MaybeBlock::Missing).collect()
            }
        }
    }

    /// Fetch a single transaction's receipt via `eth_getTransactionReceipt`.
    ///
    /// Returns `None` for an unknown or pending (not-yet-mined) tx.
    pub async fn get_transaction_receipt(
        &self,
        tx_hash: B256,
    ) -> anyhow::Result<Option<TransactionReceipt>> {
        retry_rpc!(
            self.rpc.timeout,
            self.rpc.retry,
            self.shared_backoff,
            "get_transaction_receipt",
            { self.rpc_client.get_transaction_receipt(tx_hash).await }
        )
    }

    /// Fetch all logs emitted by `address` within `target` via a single
    /// EIP-234 hash-pinned, server-filtered `eth_getLogs`.
    pub(crate) async fn get_logs(
        &self,
        address: Address,
        target: BlockLogsTarget,
    ) -> anyhow::Result<Vec<Log>> {
        retry_rpc!(
            self.rpc.timeout,
            self.rpc.retry,
            self.shared_backoff,
            "get_logs",
            { self.rpc_client.get_logs(address, target).await }
        )
    }

    /// Fetch `eth_getLogs` for multiple blocks in a single JSON-RPC batch POST,
    /// returning one `Vec<Log>` per input `target`, in input order.
    /// Each request is address-filtered to `address` and hash-pinned.
    pub(crate) async fn get_logs_batch(
        &self,
        address: Address,
        targets: &[BlockLogsTarget],
    ) -> anyhow::Result<Vec<Vec<Log>>> {
        retry_rpc!(
            self.rpc.batch_timeout,
            self.rpc.retry,
            self.shared_backoff,
            "get_logs_batch",
            { self.rpc_client.get_logs_batch(address, targets).await }
        )
    }

    /// Stream [`CatchupItem`]s for `[start_block, end_block)` in block order.
    ///
    /// The range is split into chunks of `self.rpc.catchup.block_batch_size`
    /// blocks; up to `self.rpc.catchup.fetch_concurrency` chunk fetches (each
    /// one batched `get_blocks` POST plus one batched `get_logs` POST for
    /// bloom-positive blocks) are in flight at once. `fetch_concurrency == 1`
    /// reproduces the sequential one-batch-at-a-time behavior.
    pub fn catchup_batch_stream(
        &self,
        start_block: BlockNumber,
        end_block: BlockNumber,
        contract_address: Address,
    ) -> std::pin::Pin<Box<dyn Stream<Item = CatchupItem> + Send + 'static>> {
        let batch_size = self.rpc.catchup.block_batch_size.max(1);
        let concurrency = self.rpc.catchup.fetch_concurrency;
        let n_batches = (end_block.saturating_sub(start_block)).div_ceil(batch_size);

        let client = self.clone();
        let batches =
            (0..n_batches).map(move |i| {
                let client = client.clone();
                let batch_start = start_block + i * batch_size;
                let batch_end = (batch_start + batch_size).min(end_block);
                async move {
                    fetch_catchup_batch(&client, batch_start, batch_end, contract_address).await
                }
            });

        Box::pin(
            stream::iter(batches)
                .buffered(concurrency.max(1))
                .map(stream::iter)
                .flatten(),
        )
    }

    pub async fn get_nonce(&self, address: Address, block_id: BlockId) -> anyhow::Result<u64> {
        retry_rpc!(
            self.rpc.timeout,
            self.rpc.retry,
            self.shared_backoff,
            "get_nonce",
            { self.rpc_client.get_nonce(address, block_id).await }
        )
    }

    pub async fn get_chain_id(&self) -> anyhow::Result<u64> {
        retry_rpc!(
            self.rpc.timeout,
            self.rpc.retry,
            self.shared_backoff,
            "get_chain_id",
            { self.rpc_client.get_chain_id().await }
        )
    }

    pub async fn get_transaction_by_hash(
        &self,
        tx_hash: alloy::primitives::B256,
    ) -> anyhow::Result<Option<alloy::rpc::types::Transaction>> {
        retry_rpc!(
            self.rpc.timeout,
            self.rpc.retry,
            self.shared_backoff,
            "get_transaction_by_hash",
            { self.rpc_client.get_transaction_by_hash(tx_hash).await }
        )
    }

    pub async fn trace_transaction_output(
        &self,
        tx_hash: alloy::primitives::B256,
    ) -> anyhow::Result<Option<alloy::primitives::Bytes>> {
        retry_rpc!(
            self.rpc.trace_timeout,
            self.rpc.retry,
            self.shared_backoff,
            "trace_transaction_output",
            { self.rpc_client.trace_transaction_output(tx_hash).await }
        )
    }

    pub fn clamp_oldest_supported(
        &self,
        requested_start: u64,
        anchor_height: BlockNumber,
    ) -> BlockNumber {
        let max_catchup_blocks = crate::rpc::MAX_CATCHUP_BLOCKS;
        Self::clamp_oldest_supported_with(requested_start, anchor_height, max_catchup_blocks)
    }

    pub fn clamp_oldest_supported_with(
        requested_start: u64,
        anchor_height: BlockNumber,
        max_catchup_blocks: u64,
    ) -> BlockNumber {
        let catchup_end = anchor_height.saturating_sub(1);
        let oldest_supported = catchup_end.saturating_sub(max_catchup_blocks);

        if requested_start < oldest_supported {
            tracing::warn!(
                requested_start,
                anchor_height,
                oldest_supported,
                "ethereum catchup start is older than supported range; clamping"
            );
            oldest_supported
        } else {
            requested_start
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::CatchupFetchConfig;
    use crate::test_utils;
    use alloy::primitives::Bloom;
    use futures_util::StreamExt;
    use mockito::{Matcher, Server};
    use mpc_chain_integration_core::utils::retry::is_retryable;
    use serde_json::json;
    use std::time::Duration;

    #[test]
    fn catchup_start_is_clamped_to_supported_window() {
        let max_catchup_blocks = 8191;
        let anchor_height = 10_000;
        let catchup_end = anchor_height - 1;
        let expected_oldest = catchup_end - max_catchup_blocks;

        assert_eq!(
            EthereumClient::clamp_oldest_supported_with(1, anchor_height, max_catchup_blocks),
            expected_oldest,
        );
    }

    #[test]
    fn catchup_start_inside_supported_window_is_kept() {
        let max_catchup_blocks = 8191;
        let anchor_height = 10_000;
        let oldest_supported = anchor_height - 1 - max_catchup_blocks;
        let clamp = |start| {
            EthereumClient::clamp_oldest_supported_with(start, anchor_height, max_catchup_blocks)
        };

        // Exact boundary passes through unchanged.
        assert_eq!(clamp(oldest_supported), oldest_supported);
        // Anything newer, up to and past the anchor, passes through too.
        assert_eq!(clamp(oldest_supported + 1), oldest_supported + 1);
        assert_eq!(clamp(anchor_height + 5), anchor_height + 5);
        // A window wider than the chain saturates at genesis instead of underflowing.
        assert_eq!(
            EthereumClient::clamp_oldest_supported_with(0, 100, u64::MAX),
            0
        );
        assert_eq!(EthereumClient::clamp_oldest_supported_with(7, 0, 10), 7);
    }

    #[tokio::test]
    async fn shared_backoff_gates_concurrent_calls_on_429() {
        let mut server = Server::new_async().await;
        server
            .mock("POST", "/")
            // 1 initial + max_times(2) retries per op, 2 concurrent ops.
            // Ungated, all 6 would fire within ~25ms of local backoff.
            .expect(6)
            .with_status(429)
            .with_body("Too Many Requests")
            .create_async()
            .await;

        let client = test_utils::create_test_ethereum_client_with_catchup(
            &server.url(),
            Default::default(),
            SharedBackoff::with_cooldowns(Duration::from_millis(50), Duration::from_millis(200)),
        )
        .await;

        let start = std::time::Instant::now();
        let (r1, r2) = tokio::join!(
            client.get_logs(
                Address::ZERO,
                BlockLogsTarget::new(B256::with_last_byte(1), 1)
            ),
            client.get_logs(
                Address::ZERO,
                BlockLogsTarget::new(B256::with_last_byte(2), 2)
            ),
        );

        // Retries exhausted, the 429 lives under the exhaustion context
        assert!(r1.is_err() && r2.is_err());
        assert!(format!("{:#}", r1.unwrap_err()).contains("429"));
        // The gate forces retries into separate >= 50ms cooldown windows.
        assert!(start.elapsed() >= Duration::from_millis(100));
    }

    #[tokio::test]
    async fn typed_client_error_410_fails_fast() {
        let mut server = Server::new_async().await;
        server
            .mock("POST", "/")
            .with_status(410)
            .with_body(
                r#"{"jsonrpc":"2.0","error":{"code":-32000,"message":"network goerli not supported"}}"#,
            )
            .expect(1)
            .create_async()
            .await;

        let client = test_utils::create_test_ethereum_client_with_catchup(
            &server.url(),
            Default::default(),
            SharedBackoff::new(),
        )
        .await;

        let err = client
            .get_logs(
                Address::ZERO,
                BlockLogsTarget::new(B256::with_last_byte(1), 1),
            )
            .await
            .unwrap_err();

        // Exactly one attempt (expect(1) above) and a terminal verdict
        assert!(!is_retryable(&err), "err: {err:#}");
        assert!(format!("{err:#}").contains("410"));
    }

    #[tokio::test]
    async fn exhausted_throttle_survives_the_retry_macro_for_outer_gates() {
        let mut server = Server::new_async().await;
        server
            .mock("POST", "/")
            // provider-style rate limit: 429 with a JSON-RPC error body —
            // the status, not the body text, must drive the verdict
            .with_status(429)
            .with_body(
                r#"{"jsonrpc":"2.0","error":{"code":429,"message":"compute unit capacity exceeded, try again later"}}"#,
            )
            // 1 initial + max_times(2) retries: the throttle exhausts the strategy
            .expect(3)
            .create_async()
            .await;

        let client = test_utils::create_test_ethereum_client_with_catchup(
            &server.url(),
            Default::default(),
            SharedBackoff::new(),
        )
        .await;

        let err = client
            .get_logs(
                Address::ZERO,
                BlockLogsTarget::new(B256::with_last_byte(1), 1),
            )
            .await
            .unwrap_err();

        // Exhaustion note is added as context, not a re-wrap
        assert!(format!("{err:#}").contains("exhausted"));
        // The outer gate should still recognize the throttled error.
        assert!(SharedBackoff::new().engage_if_throttled(&err).is_some());
    }

    #[tokio::test]
    async fn ethereum_client_get_blocks_preserves_request_order() {
        let mut server = Server::new_async().await;

        server
            .mock("POST", "/")
            .match_body(Matcher::Regex("eth_getBlockByNumber".to_string()))
            .expect(1)
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(
                json!([
                    test_utils::block_response(2, 9),
                    test_utils::block_response(0, 7),
                    test_utils::missing_block_response(1),
                ])
                .to_string(),
            )
            .create_async()
            .await;

        let client = test_utils::create_test_ethereum_client(&server.url()).await;
        let block_ids = vec![
            BlockId::Number(BlockNumberOrTag::Number(7)),
            BlockId::Number(BlockNumberOrTag::Number(8)),
            BlockId::Number(BlockNumberOrTag::Number(9)),
        ];

        let blocks = client.get_blocks(&block_ids).await;

        assert_eq!(blocks.len(), 3);
        assert!(matches!(&blocks[0], MaybeBlock::Block(block) if block.header.number == 7));
        assert!(matches!(
            &blocks[1],
            MaybeBlock::Missing(BlockId::Number(BlockNumberOrTag::Number(8)))
        ));
        assert!(matches!(&blocks[2], MaybeBlock::Block(block) if block.header.number == 9));
    }

    #[tokio::test]
    async fn ethereum_client_get_blocks_retries_and_keeps_positions() {
        let mut server = Server::new_async().await;

        server
            .mock("POST", "/")
            .match_body(Matcher::Regex("eth_getBlockByNumber".to_string()))
            .expect(1)
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(json!({ "jsonrpc": "2.0", "result": "invalid-shape" }).to_string())
            .create_async()
            .await;

        server
            .mock("POST", "/")
            .match_body(Matcher::Regex("eth_getBlockByNumber".to_string()))
            .expect(1)
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(
                json!([
                    test_utils::block_response(3, 20),
                    test_utils::missing_block_response(4),
                    test_utils::block_response(5, 22),
                ])
                .to_string(),
            )
            .create_async()
            .await;

        let client = test_utils::create_test_ethereum_client(&server.url()).await;
        let block_ids = vec![
            BlockId::Number(BlockNumberOrTag::Number(20)),
            BlockId::Number(BlockNumberOrTag::Number(21)),
            BlockId::Number(BlockNumberOrTag::Number(22)),
        ];

        let blocks = client.get_blocks(&block_ids).await;

        assert_eq!(blocks.len(), 3);
        assert!(matches!(&blocks[0], MaybeBlock::Block(block) if block.header.number == 20));
        assert!(matches!(
            &blocks[1],
            MaybeBlock::Missing(BlockId::Number(BlockNumberOrTag::Number(21)))
        ));
        assert!(matches!(&blocks[2], MaybeBlock::Block(block) if block.header.number == 22));
    }

    #[tokio::test]
    async fn catchup_stream_fetches_batches_lazily() {
        let mut server = mockito::Server::new_async().await;

        let first_batch = (10..42)
            .enumerate()
            .map(|(index, block_number)| test_utils::block_response(index as u64, block_number))
            .collect::<Vec<_>>();
        let second_batch = vec![test_utils::block_response(32, 42)];

        let second_batch_mock = server
            .mock("POST", "/")
            .match_body(Matcher::Regex(
                r#"eth_getBlockByNumber.*\"0x2a\""#.to_string(),
            ))
            .expect(1)
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(json!(second_batch).to_string())
            .create_async()
            .await;

        let first_batch_mock = server
            .mock("POST", "/")
            .match_body(Matcher::Regex(
                r#"eth_getBlockByNumber.*\"0xa\""#.to_string(),
            ))
            .expect(1)
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(json!(first_batch).to_string())
            .create_async()
            .await;

        let contract_address = Address::with_last_byte(0x42);

        let client = test_utils::create_test_ethereum_client_with_catchup(
            &server.url(),
            CatchupFetchConfig {
                block_batch_size: 32,
                fetch_concurrency: 1,
            },
            SharedBackoff::new(),
        )
        .await;
        let mut stream = client.catchup_batch_stream(10, 43, contract_address);

        for expected_number in 10..42 {
            let next = stream.next().await;
            assert!(
                matches!(
                    &next,
                    Some(CatchupItem::BatchBlock { block, .. }) if block.header.number == expected_number
                ),
                "Expected block {}, got {:?}",
                expected_number,
                next
            );
        }

        assert!(first_batch_mock.matched_async().await);
        assert!(!second_batch_mock.matched_async().await);

        let next = stream.next().await;
        assert!(
            matches!(
                &next,
                Some(CatchupItem::BatchBlock { block, .. }) if block.header.number == 42
            ),
            "Expected block 42, got {:?}",
            next
        );
        assert!(second_batch_mock.matched_async().await);
        assert!(stream.next().await.is_none());
    }

    #[tokio::test]
    async fn catchup_stream_splits_requests_into_32_32_1_batches() {
        let mut server = mockito::Server::new_async().await;

        let first_batch = (0..32)
            .enumerate()
            .map(|(idx, block_number)| test_utils::block_response(idx as u64, block_number))
            .collect::<Vec<_>>();
        let second_batch = (0..32)
            .enumerate()
            .map(|(idx, block_number)| {
                test_utils::block_response((idx + 32) as u64, block_number + 32)
            })
            .collect::<Vec<_>>();
        let third_batch = vec![test_utils::block_response(64, 64)];

        let first_batch_mock = server
            .mock("POST", "/")
            .match_body(Matcher::Regex(
                r#"eth_getBlockByNumber.*\"0x1f\""#.to_string(),
            ))
            .expect(1)
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(json!(first_batch).to_string())
            .create_async()
            .await;

        let second_batch_mock = server
            .mock("POST", "/")
            .match_body(Matcher::Regex(
                r#"eth_getBlockByNumber.*\"0x3f\""#.to_string(),
            ))
            .expect(1)
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(json!(second_batch).to_string())
            .create_async()
            .await;

        let third_batch_mock = server
            .mock("POST", "/")
            .match_body(Matcher::Regex(
                r#"eth_getBlockByNumber.*\"0x40\""#.to_string(),
            ))
            .expect(1)
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(json!(third_batch).to_string())
            .create_async()
            .await;

        let contract_address = Address::with_last_byte(0x42);

        let client = test_utils::create_test_ethereum_client_with_catchup(
            &server.url(),
            CatchupFetchConfig {
                block_batch_size: 32,
                fetch_concurrency: 1,
            },
            SharedBackoff::new(),
        )
        .await;
        let mut stream = client.catchup_batch_stream(0, 65, contract_address);

        for expected_number in 0..65 {
            let next = stream.next().await;
            assert!(
                matches!(
                    &next,
                    Some(CatchupItem::BatchBlock { block, .. }) if block.header.number == expected_number
                ),
                "Expected block {}, got {:?}",
                expected_number,
                next
            );
        }

        assert!(stream.next().await.is_none());
        assert!(first_batch_mock.matched_async().await);
        assert!(second_batch_mock.matched_async().await);
        assert!(third_batch_mock.matched_async().await);
    }

    #[tokio::test]
    async fn catchup_batch_stream_fetches_batches_concurrently() {
        let mut server = Server::new_async().await;

        // Each batch response is held back 250ms server-side. Sequential
        // fetching would need >= 750ms; concurrency=3 overlaps them.
        let delayed_body = |blocks: Vec<serde_json::Value>| {
            let body = json!(blocks).to_string();
            move |w: &mut dyn std::io::Write| {
                std::thread::sleep(Duration::from_millis(250));
                w.write_all(body.as_bytes())
            }
        };

        for (hi_hex, lo) in [("1f", 0u64), ("3f", 32), ("5f", 64)] {
            let blocks: Vec<_> = (lo..lo + 32)
                .enumerate()
                .map(|(i, n)| test_utils::block_response(lo + i as u64, n))
                .collect();
            server
                .mock("POST", "/")
                .match_body(Matcher::Regex(format!(
                    r#"eth_getBlockByNumber.*\"0x{hi_hex}\""#
                )))
                .with_status(200)
                .with_header("content-type", "application/json")
                .with_chunked_body(delayed_body(blocks))
                .expect(1)
                .create_async()
                .await;
        }

        let client = test_utils::create_test_ethereum_client_with_catchup(
            &server.url(),
            CatchupFetchConfig {
                block_batch_size: 32,
                fetch_concurrency: 3,
            },
            SharedBackoff::new(),
        )
        .await;

        let contract_address = Address::with_last_byte(0x42);

        let start = std::time::Instant::now();
        let mut stream = client.catchup_batch_stream(0, 96, contract_address);
        for expected_number in 0..96u64 {
            let next = stream.next().await;
            assert!(
                matches!(
                    &next,
                    Some(CatchupItem::BatchBlock { block, .. }) if block.header.number == expected_number
                ),
                "expected block {expected_number}, got {next:?}"
            );
        }
        assert!(stream.next().await.is_none());
        assert!(
            start.elapsed() < Duration::from_millis(500),
            "concurrent fetch took {:?}, batches were serialized",
            start.elapsed()
        );
    }

    #[tokio::test]
    async fn get_block_returns_block_on_200() {
        let mut server = mockito::Server::new_async().await;
        let _mock = server
            .mock("POST", "/")
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(test_utils::block_response(1, 99).to_string())
            .create_async()
            .await;

        let client = test_utils::create_test_ethereum_client(&server.url()).await;
        let block = client
            .get_block(BlockId::Number(BlockNumberOrTag::Number(99)))
            .await
            .unwrap();

        assert!(block.is_some());
        assert_eq!(block.unwrap().header.number, 99);
    }

    #[tokio::test]
    async fn get_block_returns_none_on_null_result() {
        let mut server = mockito::Server::new_async().await;
        let _mock = server
            .mock("POST", "/")
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(r#"{"jsonrpc":"2.0","id":1,"result":null}"#)
            .create_async()
            .await;

        let client = test_utils::create_test_ethereum_client(&server.url()).await;
        let block = client
            .get_block(BlockId::Number(BlockNumberOrTag::Number(1)))
            .await
            .unwrap();

        assert!(block.is_none());
    }

    #[tokio::test]
    async fn get_block_retries_on_500_then_succeeds() {
        let mut server = mockito::Server::new_async().await;
        // First call → 500, second call → valid block
        let _fail = server
            .mock("POST", "/")
            .with_status(500)
            .with_body("error")
            .expect(1)
            .create_async()
            .await;
        let _ok = server
            .mock("POST", "/")
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(test_utils::block_response(1, 7).to_string())
            .expect(1)
            .create_async()
            .await;

        let client = test_utils::create_test_ethereum_client(&server.url()).await;
        let block = client
            .get_block(BlockId::Number(BlockNumberOrTag::Number(7)))
            .await
            .unwrap();

        assert!(block.is_some());
    }

    #[tokio::test]
    async fn get_block_retries_on_500_then_fails() {
        let mut server = mockito::Server::new_async().await;
        // Always return 500
        let _mock = server
            .mock("POST", "/")
            .with_status(500)
            .with_body("error")
            .expect(5) // should retry 5 times
            .create_async()
            .await;

        let client = test_utils::create_test_ethereum_client(&server.url()).await;
        let block = client
            .get_block(BlockId::Number(BlockNumberOrTag::Number(8)))
            .await;

        assert!(block.is_err());
    }

    #[tokio::test]
    async fn get_block_does_not_retry_on_4xx() {
        let mut server = mockito::Server::new_async().await;
        // Always return 4xx
        let _mock = server
            .mock("POST", "/")
            .with_status(400)
            .with_body("bad request")
            .expect(1) // should not retry
            .create_async()
            .await;

        let client = test_utils::create_test_ethereum_client(&server.url()).await;
        let block = client
            .get_block(BlockId::Number(BlockNumberOrTag::Number(9)))
            .await;

        assert!(block.is_err());
    }

    #[tokio::test]
    async fn catchup_iter_logs_batch_order_preservation() {
        let mut server = mockito::Server::new_async().await;
        let contract_address = Address::with_last_byte(0x42);
        let bloom = test_utils::bloom_containing_address(contract_address);

        // 2 blocks: 10 and 11, both bloom-positive so both enter the logs batch.
        server
            .mock("POST", "/")
            .match_body(Matcher::Regex("eth_getBlockByNumber".to_string()))
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(
                json!([
                    test_utils::block_response_with_bloom(0, 10, &bloom),
                    test_utils::block_response_with_bloom(1, 11, &bloom),
                ])
                .to_string(),
            )
            .create_async()
            .await;

        // Logs batch: request IDs are 2 (block 10) and 3 (block 11). Note
        // IDs start at 0 because the test client issues no RPCs before
        // catchup; update if setup changes. SWAPPED (3 then 2) so pairing
        // by id yields block 10 → 1 log, block 11 → 2 logs
        server
            .mock("POST", "/")
            .match_body(Matcher::Regex("eth_getLogs".to_string()))
            .expect(1)
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(
                test_utils::logs_batch_response(&[
                    (
                        3,
                        vec![
                            test_utils::log_value(contract_address, 11, 0),
                            test_utils::log_value(contract_address, 11, 1),
                        ],
                    ),
                    (2, vec![test_utils::log_value(contract_address, 10, 0)]),
                ])
                .to_string(),
            )
            .create_async()
            .await;

        let client = test_utils::create_test_ethereum_client(&server.url()).await;
        let mut stream = client.catchup_batch_stream(10, 12, contract_address);

        let item1 = stream.next().await.unwrap();
        let item2 = stream.next().await.unwrap();

        if let CatchupItem::BatchBlock { block, logs } = item1 {
            assert_eq!(block.header.number, 10, "first item should be block 10");
            assert_eq!(logs.len(), 1, "block 10 should have 1 log");
            assert_eq!(logs[0].address(), contract_address);
        } else {
            panic!("Expected BatchBlock for block 10, got {:?}", item1);
        }

        if let CatchupItem::BatchBlock { block, logs } = item2 {
            assert_eq!(block.header.number, 11, "second item should be block 11");
            assert_eq!(logs.len(), 2, "block 11 should have 2 logs");
            assert_eq!(logs[0].address(), contract_address);
        } else {
            panic!("Expected BatchBlock for block 11, got {:?}", item2);
        }
    }

    #[tokio::test]
    async fn catchup_iter_bloom_negative_block_skips_logs_fetch() {
        let mut server = mockito::Server::new_async().await;
        let contract_address = Address::with_last_byte(0x42);

        // 2 blocks with empty blooms → both bloom-negative. The eth_getLogs
        // mock is set up to FAIL the test if hit.
        server
            .mock("POST", "/")
            .match_body(Matcher::Regex("eth_getBlockByNumber".to_string()))
            .expect(1)
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(
                json!([
                    test_utils::block_response(0, 10),
                    test_utils::block_response(1, 11),
                ])
                .to_string(),
            )
            .create_async()
            .await;

        server
            .mock("POST", "/")
            .match_body(Matcher::Regex("eth_getLogs".to_string()))
            .expect(0)
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body("[]")
            .create_async()
            .await;

        let client = test_utils::create_test_ethereum_client(&server.url()).await;
        let mut stream = client.catchup_batch_stream(10, 12, contract_address);

        for expected_number in [10u64, 11] {
            let item = stream.next().await.expect("expected item");
            match item {
                CatchupItem::BatchBlock { block, logs } => {
                    assert_eq!(block.header.number, expected_number);
                    assert!(logs.is_empty(), "bloom-negative block must have no logs");
                }
                other => panic!("expected BatchBlock for {expected_number}, got {other:?}"),
            }
        }
        assert!(stream.next().await.is_none());
    }

    /// Build a `Block` with the given `logs_bloom`.
    fn block_with_bloom(bloom: alloy::primitives::Bloom) -> Block {
        let mut block: Block = serde_json::from_value(
            test_utils::block_response(1, 7)
                .get("result")
                .expect("envelope present")
                .clone(),
        )
        .expect("fixture should deserialize");
        block.header.logs_bloom = bloom;
        block
    }

    #[test]
    fn block_may_contain_logs_empty_bloom_returns_false() {
        let block = block_with_bloom(Bloom::default());
        let addr = Address::with_last_byte(0x42);

        assert!(!block_may_contain_logs(&block, addr));
    }

    #[test]
    fn block_may_contain_logs_accrued_address_returns_true() {
        let addr = Address::with_last_byte(0x42);
        let mut bloom = Bloom::default();
        bloom.accrue_raw_log(addr, &[]);

        let block = block_with_bloom(bloom);

        // Bloom accrued with our address → true (no false negative).
        assert!(block_may_contain_logs(&block, addr));
    }

    #[test]
    fn block_may_contain_logs_disjoint_address_returns_false() {
        let addr = Address::with_last_byte(0x42);
        let other = Address::with_last_byte(0x07);

        let mut bloom = Bloom::default();
        bloom.accrue_raw_log(other, &[]);

        let block = block_with_bloom(bloom);

        // Bloom accrued with a different address must NOT report our address → false (no false positive).
        assert!(!block_may_contain_logs(&block, addr));
    }

    #[test]
    fn block_may_contain_logs_saturated_bloom_is_false_positive_tolerated() {
        let addr = Address::with_last_byte(0x42);
        // An all-ones bloom matches every address — false positive, but we tolerate it.
        let block = block_with_bloom(Bloom::from([0xffu8; 256]));

        assert!(block_may_contain_logs(&block, addr));
    }

    #[tokio::test]
    async fn catchup_batch_pins_eth_getlogs_to_block_hash_and_degrades_null_to_missing() {
        let mut server = mockito::Server::new_async().await;
        let contract_address = Address::with_last_byte(0x42);
        let bloom = test_utils::bloom_containing_address(contract_address);
        let expected_hash = format!("0x{:064x}", 10u64);

        server
            .mock("POST", "/")
            .match_body(Matcher::Regex("eth_getBlockByNumber".to_string()))
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(json!([test_utils::block_response_with_bloom(0, 10, &bloom)]).to_string())
            .expect(1)
            .create_async()
            .await;

        // Require EIP-234 `blockHash` (and forbid numeric `fromBlock`/`toBlock`),
        // then simulate a broken/lagging replica returning `result: null` across
        // all batch retry attempts (1 initial + 2 retries = 3).
        let logs_mock = server
            .mock("POST", "/")
            .match_body(Matcher::AllOf(vec![
                Matcher::Regex("eth_getLogs".to_string()),
                Matcher::Regex(format!(r#""blockHash"\s*:\s*"{expected_hash}""#)),
            ]))
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body_from_request(|req| {
                let text = std::str::from_utf8(req.body().expect("request body")).unwrap();
                assert!(
                    !text.contains("fromBlock") && !text.contains("toBlock"),
                    "catchup eth_getLogs must filter by blockHash, got: {text}"
                );
                let body: serde_json::Value = serde_json::from_str(text).unwrap();
                let id = body[0]["id"].as_u64().unwrap();
                json!([{ "jsonrpc": "2.0", "id": id, "result": null }])
                    .to_string()
                    .into_bytes()
            })
            .expect(3)
            .create_async()
            .await;

        let client = test_utils::create_test_ethereum_client(&server.url()).await;
        let mut stream = client.catchup_batch_stream(10, 11, contract_address);

        let item = stream.next().await.expect("expected catchup item");
        assert!(
            matches!(
                item,
                CatchupItem::Missing(BlockId::Number(BlockNumberOrTag::Number(10)))
            ),
            "null eth_getLogs batch response must degrade bloom-positive block to Missing, got {item:?}"
        );
        assert!(stream.next().await.is_none());
        logs_mock.assert_async().await;
    }
}
