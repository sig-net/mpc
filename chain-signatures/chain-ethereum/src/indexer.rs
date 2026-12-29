use crate::EthConfig;
use crate::abi::ChainSignatures;
use crate::client::{BlockLogsTarget, CatchupItem, EthereumClient, block_may_contain_logs};
use crate::event_parsing::{parse_respond_log, sign_request_from_filtered_log};
use crate::execution_watcher::{ExecutionWatcher, WatcherGateState};
use crate::finalized_head::{FinalizedHeadTracker, FinalizedHeadWatcher};
use alloy::eips::BlockNumberOrTag;
use alloy::primitives::Address;
use alloy::rpc::types::{Block, BlockId, Log};
use alloy::sol_types::SolEvent;
use anyhow::Context as _;
use async_trait::async_trait;
use futures_util::{Stream, StreamExt};
use mpc_chain_integration_core::utils::retry::{
    SharedBackoff, retry_until_ok_or_terminal, retry_until_some_or_terminal,
};
use mpc_chain_integration_core::{ChainIndexer, ChainTelemetry, StateManager};
use mpc_primitives::{Chain, ChainEvent};
use std::sync::{Arc, Mutex};
use tokio::sync::mpsc;
use tokio::time::Duration;
use tokio_util::sync::CancellationToken;

struct ParsedBlock {
    block_number: u64,
    contract_events: Vec<ChainEvent>,
    execution_events: Vec<ChainEvent>,
}

impl ParsedBlock {
    fn new(
        block_number: u64,
        contract_events: Vec<ChainEvent>,
        execution_events: Vec<ChainEvent>,
    ) -> Self {
        Self {
            block_number,
            contract_events,
            execution_events,
        }
    }
}

pub struct EthereumIndexer<S: StateManager, T: ChainTelemetry> {
    config: EthConfig,
    state_manager: S,
    telemetry: T,
    client: Arc<EthereumClient>,
    contract_address: Address,
    /// Finalized head tracker and watcher task, used to gate catchup and live tail processing.
    finalized_head: FinalizedHeadTracker,
    /// Watcher nonce-gate scheduling state (first-appearance checks + retries).
    watcher_gate: Mutex<WatcherGateState>,
}

impl<S: StateManager, T: ChainTelemetry> EthereumIndexer<S, T> {
    /// Delay between retries of transient RPC failures
    const RETRY_DELAY: Duration = Duration::from_millis(500);

    pub async fn new(
        eth: EthConfig,
        state_manager: S,
        telemetry: T,
        shared_backoff: SharedBackoff,
    ) -> anyhow::Result<Self> {
        let client = Arc::new(EthereumClient::new(eth.clone(), shared_backoff).await?);
        let contract_address = eth.contract_address;

        let finalized_head = FinalizedHeadTracker::new(&eth);
        Ok(Self {
            config: eth,
            state_manager,
            telemetry,
            client,
            contract_address,
            finalized_head,
            watcher_gate: Mutex::new(WatcherGateState::default()),
        })
    }

    /// Construct an `EthereumIndexer` for tests with a pre-built `EthereumClient`
    /// (so a mockito URL can be injected) and a parsed `contract_address`.
    #[cfg(test)]
    pub(crate) fn new_for_test(
        eth: EthConfig,
        state_manager: S,
        telemetry: T,
        client: Arc<EthereumClient>,
        contract_address: Address,
    ) -> Self {
        let finalized_head = FinalizedHeadTracker::new(&eth);
        Self {
            config: eth,
            state_manager,
            telemetry,
            client,
            contract_address,
            finalized_head,
            watcher_gate: Mutex::new(WatcherGateState::default()),
        }
    }

    /// Spawn the background head watcher (`Finalized` in production, `Latest` in
    /// optimistic dev mode). Returns a guard whose drop aborts the task.
    pub fn spawn_finalized_head_watcher(&self, cancel: CancellationToken) -> FinalizedHeadWatcher {
        self.finalized_head
            .spawn_watcher(self.client.clone(), cancel)
    }

    /// Fetch the contract-relevant logs for a single `block`, gated by its
    /// bloom filter and pinned to `block.header.hash` (EIP-234).
    async fn fetch_block_logs(&self, block: &Block) -> anyhow::Result<Vec<Log>> {
        if !block_may_contain_logs(block, self.contract_address) {
            return Ok(Vec::new());
        }
        self.client
            .get_logs(self.contract_address, BlockLogsTarget::from_block(block))
            .await
    }

    /// Process the block and emit relevant ChainEvents from the block.
    async fn process_block(
        &self,
        events_tx: &mpsc::Sender<ChainEvent>,
        block: &Block,
        relevant_logs: &[Log],
    ) -> anyhow::Result<()> {
        let block_number = block.header.number;

        // Log progress every 10 blocks
        if block_number.is_multiple_of(10) {
            tracing::info!(height = block_number, "processed ethereum block");
        }

        #[cfg(feature = "bench")]
        let start = std::time::Instant::now();

        let parsed = self.parse_block(block, relevant_logs).await?;
        self.emit_block_events(events_tx, parsed).await?;

        // Indexed means emitted: catchup retries a failed block until it succeeds.
        self.telemetry.block_indexed(block_number);

        #[cfg(feature = "bench")]
        {
            crate::bench::add_process_time(start.elapsed());
            if crate::bench::inc_block().is_multiple_of(100) {
                crate::bench::report_metrics("catchup_progress");
            }
        }

        Ok(())
    }

    /// Parse the block and its relevant logs into a `ParsedBlock` payload.
    async fn parse_block(
        &self,
        block: &Block,
        relevant_logs: &[Log],
    ) -> anyhow::Result<ParsedBlock> {
        let block_number = block.header.number;
        let block_hash = block.header.hash;
        let block_timestamp = block.header.timestamp;

        tracing::info!(
            "Processing block number {} with hash {:?}",
            block_number,
            block_hash
        );

        // `RpcEthereumClient` validates and sorts logs in place by
        // `(transaction_index, log_index)` at the RPC boundary so same-block
        // `respond(rid)` followed by a re-issued `sign(rid)` settles before
        // re-admission.
        debug_assert!(
            relevant_logs.is_sorted_by_key(|log| (log.transaction_index, log.log_index)),
            "block logs passed to parse_block must be pre-sorted by (transaction_index, log_index)"
        );

        // Derive request-specific entropy from the finalized containing block hash.
        // Unlike PREVRANDAO, which is known before this block is produced, the block
        // hash includes its final contents. The request ID gives same-block requests
        // different proposer seeds without making entropy requester-predictable.
        let block_hash_bytes: [u8; 32] = block_hash.into();
        let mut contract_events = Vec::new();
        for log in relevant_logs {
            match log.topic0() {
                Some(&ChainSignatures::SignatureRequested::SIGNATURE_HASH) => {
                    match sign_request_from_filtered_log(log, block_hash_bytes) {
                        Some(request) => contract_events.push(ChainEvent::SignRequest {
                            request: Arc::new(request),
                            block_timestamp: Some(block_timestamp),
                        }),
                        None => tracing::warn!("Failed to parse Ethereum log: {:?}", log),
                    }
                }
                Some(&ChainSignatures::SignatureResponded::SIGNATURE_HASH) => {
                    if let Some(respond) = parse_respond_log(log) {
                        contract_events.push(ChainEvent::Respond(respond));
                    }
                }
                _ => {}
            }
        }

        // Collect execution confirmations (if any) and emit ExecutionConfirmed events
        let watcher = ExecutionWatcher::new(
            self.client.as_ref(),
            &self.state_manager,
            &self.config.indexer,
            &self.watcher_gate,
            &self.telemetry,
        );
        let exec_events = watcher.collect(block).await?;

        // Always produce a payload so `ChainEvent::Block` is emitted even when
        // the block has no relevant contract logs.
        Ok(ParsedBlock::new(block_number, contract_events, exec_events))
    }

    /// Emit the parsed block's events in order.
    async fn emit_block_events(
        &self,
        events_tx: &mpsc::Sender<ChainEvent>,
        ParsedBlock {
            block_number,
            contract_events,
            execution_events,
        }: ParsedBlock,
    ) -> anyhow::Result<()> {
        for event in execution_events {
            events_tx
                .send(event)
                .await
                .context("failed to emit ExecutionConfirmed event")?;
        }

        for event in contract_events {
            events_tx
                .send(event)
                .await
                .context("failed to emit Ethereum contract event")?;
        }

        events_tx
            .send(ChainEvent::Block(block_number))
            .await
            .context("failed to emit block event")?;

        Ok(())
    }

    /// Catchup blocks in `[processed + 1, anchor_height)` fetched in batches,
    /// clamped to the RPC's supported historical window.
    pub async fn catchup_blocks(
        &self,
        anchor_height: u64,
    ) -> std::pin::Pin<Box<dyn Stream<Item = CatchupItem> + Send + 'static>> {
        #[cfg(feature = "bench")]
        crate::bench::rpc_reset();

        // TODO: start from genesis block of contract deployment instead of
        // anchor_height so that we can start from the very beginning of
        // the history of the network in case where we do not have a checkpoint.
        // https://github.com/sig-net/mpc/issues/777
        let current_block = self
            .state_manager
            .get_processed_block(Chain::Ethereum)
            .await
            .map(|n| n.saturating_add(1))
            .unwrap_or(anchor_height);
        let catchup_start = self
            .client
            .clamp_oldest_supported(current_block, anchor_height);

        self.client
            .catchup_batch_stream(catchup_start, anchor_height, self.contract_address)
    }

    /// Process a single catchup item (batch block or missing-block refetch)
    /// and emit its events.
    pub async fn process_catchup_item(
        &self,
        events_tx: &mpsc::Sender<ChainEvent>,
        item: &CatchupItem,
    ) -> anyhow::Result<()> {
        match item {
            CatchupItem::BatchBlock { block, logs } => {
                self.process_block(events_tx, block, logs).await
            }
            CatchupItem::Missing(block_id) => {
                tracing::warn!(
                    ?block_id,
                    "ethereum catchup block missing from batch; refetching"
                );

                #[cfg(feature = "bench")]
                let start = std::time::Instant::now();

                let block = self.client.get_block(*block_id).await?.ok_or_else(|| {
                    anyhow::anyhow!(
                        "ethereum catchup block {block_id:?} is still unavailable after refetch"
                    )
                })?;
                let logs = self.fetch_block_logs(&block).await?;

                #[cfg(feature = "bench")]
                crate::bench::add_refetch_time(start.elapsed());

                self.process_block(events_tx, &block, &logs).await
            }
        }
    }

    /// The catchup-live anchor: the first processable head + 1.
    /// Returns `None` on cancellation.
    async fn sample_anchor(&self, cancel: &CancellationToken) -> anyhow::Result<Option<u64>> {
        let tag = if self.config.network.is_optimistic() {
            BlockNumberOrTag::Latest
        } else {
            BlockNumberOrTag::Finalized
        };
        let block = retry_until_some_or_terminal(
            cancel,
            Self::RETRY_DELAY,
            "ethereum startup head sampling",
            || async { self.client.get_block(BlockId::Number(tag)).await },
        )
        .await?;
        Ok(block.map(|block| block.header.number.saturating_add(1)))
    }

    /// The chain id the RPC endpoint serves. Returns `None` on cancellation.
    async fn sample_chain_id(&self, cancel: &CancellationToken) -> anyhow::Result<Option<u64>> {
        retry_until_some_or_terminal(
            cancel,
            Self::RETRY_DELAY,
            "ethereum startup chain id sampling",
            || async { self.client.get_chain_id().await.map(Some) },
        )
        .await
    }

    /// Wait until `next` is processable (the head covers it), returning the
    /// ready upper bound. Returns `None` on cancellation.
    async fn wait_processable_bound(
        &self,
        watcher: &mut FinalizedHeadWatcher,
        next: u64,
        cancel: &CancellationToken,
    ) -> anyhow::Result<Option<u64>> {
        tokio::select! {
            _ = cancel.cancelled() => Ok(None),
            res = watcher.wait_for(next) => {
                match res {
                    Ok(head) => Ok(Some(head)),
                    Err(_err) if cancel.is_cancelled() => Ok(None),
                    Err(err) => Err(anyhow::anyhow!("head watcher exited: {err:?}")),
                }
            }
        }
    }

    /// Batch-fetch `[start, end)` via `CatchupIter` and process each item,
    /// retrying transient failures. Returns early on cancellation.
    async fn process_range(
        &self,
        events_tx: &mpsc::Sender<ChainEvent>,
        start: u64,
        end: u64,
        cancel: &CancellationToken,
    ) -> anyhow::Result<()> {
        let mut stream = self
            .client
            .catchup_batch_stream(start, end, self.contract_address);
        loop {
            let item = tokio::select! {
                _ = cancel.cancelled() => return Ok(()),
                item = stream.next() => item,
            };
            let Some(item) = item else { break };
            retry_until_ok_or_terminal(
                cancel,
                Self::RETRY_DELAY,
                "ethereum block processing",
                || async {
                    self.process_catchup_item(events_tx, &item)
                        .await
                        .with_context(|| match &item {
                            CatchupItem::BatchBlock { block, .. } => {
                                format!("block {}", block.header.number)
                            }
                            CatchupItem::Missing(block_id) => block_id
                                .as_u64()
                                .map_or_else(|| format!("{block_id:?}"), |n| format!("block {n}")),
                        })
                },
            )
            .await?;
        }
        Ok(())
    }
}

#[async_trait]
impl<S: StateManager, T: ChainTelemetry> ChainIndexer for EthereumIndexer<S, T> {
    const CHAIN: Chain = Chain::Ethereum;

    async fn run(
        &self,
        events_tx: mpsc::Sender<ChainEvent>,
        cancel: CancellationToken,
    ) -> anyhow::Result<()> {
        tracing::info!("ethereum indexer started");

        // An endpoint on another network would feed this node that network's
        // requests and receipts, and admission checks transactions against the
        // configured network only.
        let expected = self.config.chain_id();
        let Some(actual) = self.sample_chain_id(&cancel).await? else {
            tracing::debug!("ethereum indexer cancelled before the chain id was sampled");
            return Ok(());
        };
        anyhow::ensure!(
            actual == expected,
            "ethereum RPC serves chain id {actual}, but network {} has chain id {expected}",
            self.config.network
        );

        // Spawn the finalized head watcher.
        let mut finalized_watcher = self
            .finalized_head
            .spawn_watcher(self.client.clone(), cancel.clone());

        // Anchor = tip-at-startup + 1: the catchup-live boundary.
        let Some(anchor) = self.sample_anchor(&cancel).await? else {
            tracing::debug!("ethereum indexer cancelled before the startup tip was sampled");
            return Ok(());
        };

        // Next block to process, starting from the last processed block + 1
        // Or start from the anchor if no blocks have been processed yet.
        let mut next = self
            .state_manager
            .get_processed_block(Chain::Ethereum)
            .await
            .map(|n| n.saturating_add(1))
            .unwrap_or(anchor);
        next = self.client.clamp_oldest_supported(next, anchor);

        if next < anchor {
            tracing::info!(
                start = next,
                tip = anchor.saturating_sub(1),
                blocks = anchor - next,
                "ethereum indexer starting catchup"
            );
        } else {
            tracing::info!(
                height = next,
                "ethereum indexer already caught up; skipping catchup"
            );
        }

        // Catchup: process all blocks up to the anchor, then emit a CatchupCompleted event.
        while next < anchor {
            // Wait for the next block to be processable
            let Some(upper) = self
                .wait_processable_bound(&mut finalized_watcher, next, &cancel)
                .await?
            else {
                return Ok(()); // cancelled while waiting
            };
            // Clamp the upper bound to the anchor so we don't process beyond it.
            let end = upper.min(anchor.saturating_sub(1)) + 1;
            self.process_range(&events_tx, next, end, &cancel).await?;
            next = end;
        }

        if cancel.is_cancelled() {
            tracing::debug!("ethereum indexer cancelled after catchup; skipping CatchupCompleted");
            return Ok(());
        }
        tracing::info!(
            height = next,
            "ethereum catchup complete; entering live tail"
        );
        events_tx
            .send(ChainEvent::CatchupCompleted)
            .await
            .context("failed to send catchup completed event")?;

        // Live tail: process each block as it becomes processable, waiting for the finalized head to reach it.
        loop {
            let Some(upper) = self
                .wait_processable_bound(&mut finalized_watcher, next, &cancel)
                .await?
            else {
                return Ok(()); // cancelled while waiting
            };
            self.process_range(&events_tx, next, upper + 1, &cancel)
                .await?;
            next = upper + 1;
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::abi::ChainSignatures;
    use crate::client::CatchupItem;
    use crate::config::EthNetwork;
    use crate::event_parsing::derive_request_entropy;
    use crate::test_utils;
    use alloy::eips::BlockNumberOrTag;
    use alloy::primitives::{Address, FixedBytes, Log as PrimitiveLog, U256};
    use alloy::rpc::types::BlockId;
    use alloy::sol_types::SolEvent;
    use futures_util::StreamExt;
    use mockito::{Matcher, Server};
    use mpc_chain_integration_core::utils::retry::is_retryable;
    use mpc_chain_integration_core::utils::stream::chain_event_channel;
    use mpc_chain_integration_core::{ChainIndexer, StateManager};
    use mpc_primitives::{Chain, ChainEvent};
    use serde_json::json;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU64, Ordering};
    use tokio::sync::mpsc;
    use tokio::time::Duration;
    use tokio_util::sync::CancellationToken;

    fn requested_log_at(
        block_number: u64,
        tx_index: u64,
        log_index: u64,
        payload_byte: u8,
    ) -> alloy::rpc::types::Log {
        let event = ChainSignatures::SignatureRequested {
            sender: Address::from([0x11; 20]),
            payload: FixedBytes::from([payload_byte; 32]),
            keyVersion: mpc_primitives::LATEST_MPC_KEY_VERSION,
            deposit: U256::from(1000u64),
            chainId: U256::from(31337u64),
            path: "m/44'/60'/0'/0/0".to_string(),
            algo: "ecdsa".to_string(),
            dest: String::new(),
            params: "{}".to_string(),
        };
        alloy::rpc::types::Log {
            inner: PrimitiveLog::new_unchecked(
                Address::ZERO,
                vec![ChainSignatures::SignatureRequested::SIGNATURE_HASH],
                event.encode_data().into(),
            ),
            block_hash: Some(alloy::primitives::B256::from(U256::from(block_number))),
            block_number: Some(block_number),
            transaction_index: Some(tx_index),
            log_index: Some(log_index),
            ..Default::default()
        }
    }

    fn responded_log_at(
        block_number: u64,
        tx_index: u64,
        log_index: u64,
        request_id: [u8; 32],
    ) -> alloy::rpc::types::Log {
        use k256::elliptic_curve::sec1::ToEncodedPoint as _;
        let encoded = k256::AffinePoint::GENERATOR.to_encoded_point(false);
        let event = ChainSignatures::SignatureResponded {
            requestId: request_id.into(),
            responder: Address::from([0x33; 20]),
            signature: ChainSignatures::Signature {
                bigR: ChainSignatures::AffinePoint {
                    x: U256::from_be_slice(encoded.x().unwrap()),
                    y: U256::from_be_slice(encoded.y().unwrap()),
                },
                s: U256::from(12345u64),
                recoveryId: 1,
            },
        };
        alloy::rpc::types::Log {
            inner: PrimitiveLog::new_unchecked(
                Address::ZERO,
                vec![
                    ChainSignatures::SignatureResponded::SIGNATURE_HASH,
                    request_id.into(),
                ],
                event.encode_data().into(),
            ),
            block_hash: Some(alloy::primitives::B256::from(U256::from(block_number))),
            block_number: Some(block_number),
            transaction_index: Some(tx_index),
            log_index: Some(log_index),
            ..Default::default()
        }
    }

    #[tokio::test]
    async fn indexed_request_entropy_uses_its_block_hash_and_request_id() {
        let server = Server::new_async().await;
        let item = test_utils::batch_block(1, vec![requested_log_at(1, 0, 0, 0x22)]);
        let CatchupItem::BatchBlock { block, .. } = &item else {
            unreachable!("batch_block returns a BatchBlock")
        };
        let block_hash: [u8; 32] = block.header.hash.into();
        let indexer = test_utils::TestIndexerBuilder::new(server.url())
            .build()
            .await;
        let (events_tx, mut events_rx) = chain_event_channel();

        indexer
            .process_catchup_item(&events_tx, &item)
            .await
            .expect("request block processes");

        let Some(ChainEvent::SignRequest { request, .. }) = events_rx.recv().await else {
            panic!("expected SignRequest");
        };
        assert_eq!(
            request.args.entropy,
            derive_request_entropy(block_hash, request.id.request_id)
        );
    }

    #[tokio::test]
    async fn sample_anchor_fetches_finalized_head_directly() {
        let mut server = Server::new_async().await;
        let finalized_mock = server
            .mock("POST", "/")
            .match_body(Matcher::PartialJson(json!({
                "method": "eth_getBlockByNumber",
                "params": ["finalized", false]
            })))
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(test_utils::block_response(1, 42).to_string())
            .expect(1)
            .create_async()
            .await;
        let indexer = test_utils::TestIndexerBuilder::new(server.url())
            .build()
            .await;

        assert_eq!(
            indexer
                .sample_anchor(&CancellationToken::new())
                .await
                .unwrap(),
            Some(43)
        );
        finalized_mock.assert_async().await;
    }

    /// An RPC that keeps failing past the client's own retries is retried, not refused.
    /// A persistent 401 fails run() promptly instead of parking in the polls.
    #[tokio::test]
    async fn startup_polls_hand_terminal_errors_to_the_supervisor() {
        let mut server = Server::new_async().await;

        let http = server
            .mock("POST", "/")
            .with_status(401)
            .expect(1)
            .create_async()
            .await;

        let indexer = test_utils::TestIndexerBuilder::new(server.url())
            .build()
            .await;
        let (events_tx, mut events_rx) = chain_event_channel();

        let err = tokio::time::timeout(
            Duration::from_secs(30),
            indexer.run(events_tx, CancellationToken::new()),
        )
        .await
        .expect("run() must fail fast instead of parking in the polls")
        .unwrap_err();
        assert!(!is_retryable(&err), "{err:#}");
        assert!(events_rx.try_recv().is_err(), "no events");
        http.assert_async().await;
    }

    #[tokio::test]
    async fn sample_chain_id_retries_until_the_rpc_answers() {
        // The test client makes 3 attempts per call, so this takes 4 sampling rounds.
        const FAILURES: u64 = 10;
        let mut server = Server::new_async().await;
        let calls = AtomicU64::new(0);
        let chain_id_mock = server
            .mock("POST", "/")
            .match_body(Matcher::PartialJson(json!({"method": "eth_chainId"})))
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body_from_request(move |req| {
                let body: serde_json::Value =
                    serde_json::from_slice(req.body().expect("request body")).expect("json body");
                let id = &body["id"];
                let reply = if calls.fetch_add(1, Ordering::Relaxed) < FAILURES {
                    json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "error": {"code": -32000, "message": "unavailable"}
                    })
                } else {
                    json!({"jsonrpc": "2.0", "id": id, "result": format!("{:#x}", EthNetwork::Sepolia.chain_id())})
                };
                reply.to_string().into_bytes()
            })
            .expect(FAILURES as usize + 1)
            .create_async()
            .await;
        let indexer = test_utils::TestIndexerBuilder::new(server.url())
            .build()
            .await;

        let chain_id = tokio::time::timeout(
            Duration::from_secs(10),
            indexer.sample_chain_id(&CancellationToken::new()),
        )
        .await
        .expect("the chain id should be sampled once the RPC answers")
        .unwrap();

        assert_eq!(chain_id, Some(EthNetwork::Sepolia.chain_id()));
        chain_id_mock.assert_async().await;
    }

    #[tokio::test]
    async fn sample_anchor_fetches_latest_head_in_optimistic_mode() {
        let mut server = Server::new_async().await;
        let latest_mock = server
            .mock("POST", "/")
            .match_body(Matcher::PartialJson(json!({
                "method": "eth_getBlockByNumber",
                "params": ["latest", false]
            })))
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(test_utils::block_response(2, 42).to_string())
            .expect(1)
            .create_async()
            .await;
        let mut builder = test_utils::TestIndexerBuilder::new(server.url());
        builder.eth.network = crate::config::EthNetwork::Anvil;
        let indexer = builder.build().await;

        assert_eq!(
            indexer
                .sample_anchor(&CancellationToken::new())
                .await
                .unwrap(),
            Some(43)
        );
        latest_mock.assert_async().await;
    }

    #[tokio::test]
    async fn read_side_409s_retry_through_process_range() {
        let mut server = Server::new_async().await;

        let conflict = server
            .mock("POST", "/")
            .with_status(409)
            .expect(2)
            .create_async()
            .await;
        let served = server
            .mock("POST", "/")
            .match_body(Matcher::PartialJson(json!({
                "method": "eth_getBlockByNumber",
                "params": ["0xc", false]
            })))
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body_from_request(|req| {
                let body: serde_json::Value =
                    serde_json::from_slice(req.body().expect("request body")).expect("json body");
                let id = body["id"].as_u64().expect("request id");
                test_utils::block_response(id, 12).to_string().into_bytes()
            })
            .expect(1)
            .create_async()
            .await;

        let indexer = test_utils::TestIndexerBuilder::new(server.url())
            .build()
            .await;
        let (events_tx, mut events_rx) = chain_event_channel();

        tokio::time::timeout(
            Duration::from_secs(5),
            indexer.process_range(&events_tx, 12, 13, &CancellationToken::new()),
        )
        .await
        .expect("a read-side 409 must stay in the retry loop, not escalate")
        .unwrap();

        assert!(matches!(
            events_rx.recv().await,
            Some(ChainEvent::Block(12))
        ));
        conflict.assert_async().await;
        served.assert_async().await;
    }

    #[tokio::test]
    async fn missing_catchup_block_is_refetched() {
        let mut server = Server::new_async().await;

        server
            .mock("POST", "/")
            .match_body(Matcher::PartialJson(json!({
                "method": "eth_getBlockByNumber",
                "params": ["0xc", false]
            })))
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(test_utils::block_response(1, 12).to_string())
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

        let indexer = test_utils::TestIndexerBuilder::new(server.url())
            .build()
            .await;
        let (events_tx, mut events_rx) = chain_event_channel();

        indexer
            .process_catchup_item(
                &events_tx,
                &CatchupItem::Missing(BlockId::Number(BlockNumberOrTag::Number(12))),
            )
            .await
            .expect("missing catchup block should be refetched successfully");

        assert!(matches!(
            events_rx.recv().await,
            Some(ChainEvent::Block(12))
        ));
    }

    #[tokio::test]
    async fn catchup_batch_logs_skipped_on_empty_bloom() {
        let mut server = Server::new_async().await;

        // 32-block catchup: blocks have empty blooms so the batch issues exactly
        // 1 eth_getBlockByNumber(batch) and ZERO eth_getLogs (bloom gate skips).
        let blocks: Vec<_> = (0..32)
            .map(|n| test_utils::block_response(n, n + 1))
            .collect();
        let blocks_mock = server
            .mock("POST", "/")
            .match_body(Matcher::Regex("eth_getBlockByNumber".to_string()))
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(json!(blocks).to_string())
            .expect(1)
            .create_async()
            .await;

        let logs_mock = server
            .mock("POST", "/")
            .match_body(Matcher::Regex("eth_getLogs".to_string()))
            .expect(0)
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body("[]")
            .create_async()
            .await;

        let indexer = test_utils::TestIndexerBuilder::new(server.url())
            .build()
            .await;
        let (events_tx, mut events_rx) = chain_event_channel();

        let mut iter = indexer
            .client
            .catchup_batch_stream(1, 33, indexer.contract_address);
        for n in 1..=32 {
            let item = iter.next().await.expect("expected item");
            indexer
                .process_catchup_item(&events_tx, &item)
                .await
                .expect("processing batch block should succeed");

            assert!(matches!(
                events_rx.recv().await,
                Some(ChainEvent::Block(b)) if b == n
            ));
        }

        blocks_mock.assert_async().await;
        logs_mock.assert_async().await;
    }

    #[tokio::test]
    async fn catchup_batch_receipts_preserves_order() {
        let mut server = Server::new_async().await;

        // Mock batch receipt responses deliberately out-of-order by id
        let blocks_mock = server
            .mock("POST", "/")
            .match_body(Matcher::Regex("eth_getBlockByNumber".to_string()))
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(
                json!([
                    test_utils::block_response(0, 10),
                    test_utils::block_response(1, 11)
                ])
                .to_string(),
            )
            .expect(1)
            .create_async()
            .await;

        let logs_mock = server
            .mock("POST", "/")
            .match_body(Matcher::Regex("eth_getLogs".to_string()))
            .expect(0)
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body("[]")
            .create_async()
            .await;

        let indexer = test_utils::TestIndexerBuilder::new(server.url())
            .build()
            .await;
        let (events_tx, mut events_rx) = chain_event_channel();

        let mut iter = indexer
            .client
            .catchup_batch_stream(10, 12, indexer.contract_address);

        let item1 = iter.next().await.unwrap();
        indexer
            .process_catchup_item(&events_tx, &item1)
            .await
            .unwrap();
        assert!(matches!(
            events_rx.recv().await,
            Some(ChainEvent::Block(10))
        ));

        let item2 = iter.next().await.unwrap();
        indexer
            .process_catchup_item(&events_tx, &item2)
            .await
            .unwrap();
        assert!(matches!(
            events_rx.recv().await,
            Some(ChainEvent::Block(11))
        ));

        blocks_mock.assert_async().await;
        logs_mock.assert_async().await;
    }

    #[tokio::test]
    async fn catchup_missing_block_falls_back_to_single_logs_fetch() {
        let mut server = Server::new_async().await;
        let block_number = 12;

        // One Missing item: process_catchup refetches the block once by number.
        let block_mock = server
            .mock("POST", "/")
            .match_body(Matcher::PartialJson(json!({
                "method": "eth_getBlockByNumber",
                "params": [format!("0x{block_number:x}"), false]
            })))
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(test_utils::block_response(1, block_number).to_string())
            .expect(1) // refetched exactly once by the Missing path
            .create_async()
            .await;

        let logs_mock = server
            .mock("POST", "/")
            .match_body(Matcher::Regex("eth_getLogs".to_string()))
            .expect(0)
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body("[]")
            .create_async()
            .await;

        let indexer = test_utils::TestIndexerBuilder::new(server.url())
            .build()
            .await;
        let (events_tx, mut events_rx) = chain_event_channel();

        let item = CatchupItem::Missing(BlockId::Number(BlockNumberOrTag::Number(block_number)));
        indexer
            .process_catchup_item(&events_tx, &item)
            .await
            .expect("processing missing block should succeed with refetch");

        assert!(matches!(
            events_rx.recv().await,
            Some(ChainEvent::Block(n)) if n == block_number
        ));

        block_mock.assert_async().await;
        logs_mock.assert_async().await;
    }

    #[tokio::test]
    async fn catchup_batch_receipts_null_treated_as_empty() {
        let mut server = Server::new_async().await;
        let block_number = 42;

        // A batch receipts response with null
        let blocks_mock = server
            .mock("POST", "/")
            .match_body(Matcher::Regex("eth_getBlockByNumber".to_string()))
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(json!([test_utils::block_response(0, block_number)]).to_string())
            .expect(1)
            .create_async()
            .await;

        let logs_mock = server
            .mock("POST", "/")
            .match_body(Matcher::Regex("eth_getLogs".to_string()))
            .expect(0)
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body("[]")
            .create_async()
            .await;

        let indexer = test_utils::TestIndexerBuilder::new(server.url())
            .build()
            .await;
        let (events_tx, mut events_rx) = chain_event_channel();

        let mut iter = indexer
            .client
            .catchup_batch_stream(42, 43, indexer.contract_address);
        let item = iter.next().await.unwrap();

        indexer
            .process_catchup_item(&events_tx, &item)
            .await
            .expect("processing batch block with null receipts (normalized) should succeed");

        assert!(matches!(
            events_rx.recv().await,
            Some(ChainEvent::Block(n)) if n == block_number
        ));

        blocks_mock.assert_async().await;
        logs_mock.assert_async().await;
    }

    #[tokio::test]
    async fn missing_catchup_block_returns_error_when_refetch_returns_null() {
        let mut server = Server::new_async().await;
        let _mock = server
            .mock("POST", "/")
            .match_body(Matcher::Regex("eth_getBlockByNumber".to_string()))
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(r#"{"jsonrpc":"2.0","id":1,"result":null}"#)
            .create_async()
            .await;

        let indexer = test_utils::TestIndexerBuilder::new(server.url())
            .build()
            .await;
        let (events_tx, mut events_rx) = chain_event_channel();

        let err = indexer
            .process_catchup_item(
                &events_tx,
                &CatchupItem::Missing(BlockId::Number(BlockNumberOrTag::Number(12))),
            )
            .await
            .expect_err("missing catchup block should fail when refetch returns no block");

        assert!(events_rx.try_recv().is_err());
        assert!(err.to_string().contains("still unavailable after refetch"));
    }

    #[tokio::test]
    async fn missing_catchup_block_propagates_error_when_refetch_rpc_fails() {
        let indexer = test_utils::TestIndexerBuilder::new("http://127.0.0.1:1")
            .client_url("http://127.0.0.1:1")
            .build()
            .await;
        let (events_tx, mut events_rx) = chain_event_channel();

        let err = indexer
            .process_catchup_item(
                &events_tx,
                &CatchupItem::Missing(BlockId::Number(BlockNumberOrTag::Number(12))),
            )
            .await
            .expect_err("missing catchup block should fail when refetch RPC fails");

        assert!(events_rx.try_recv().is_err());
        // The underlying RPC error propagates
        assert!(format!("{err:#}").contains("error sending request"));
    }

    #[tokio::test]
    async fn catchup_emits_block_without_refetching() {
        let mut server = Server::new_async().await;

        let item = test_utils::batch_block(42, vec![]);
        let CatchupItem::BatchBlock { block, .. } = &item else {
            unreachable!("test_utils::batch_block returns CatchupItem::BatchBlock")
        };
        let block_number = block.header.number;

        // `process_block` emits directly from the batch-supplied block; it must
        // never re-fetch the same block by number.
        let block_by_number_mock = server
            .mock("POST", "/")
            .match_body(Matcher::PartialJson(json!({
                "method": "eth_getBlockByNumber",
                "params": [format!("0x{block_number:x}"), false]
            })))
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(test_utils::block_response(3, block_number).to_string())
            .expect(0)
            .create_async()
            .await;

        let indexer = test_utils::TestIndexerBuilder::new(server.url())
            .build()
            .await;
        let (events_tx, mut events_rx) = chain_event_channel();

        indexer
            .process_catchup_item(&events_tx, &item)
            .await
            .expect("catchup over a present block should succeed");

        block_by_number_mock.assert_async().await;

        assert!(matches!(
            events_rx.recv().await,
            Some(ChainEvent::Block(n)) if n == block_number
        ));
    }

    /// JSON-RPC response for a single `eth_getBlockByNumber` request, echoing
    /// the request id.
    fn block_reply(req: &mockito::Request, number: u64) -> Vec<u8> {
        let body: serde_json::Value =
            serde_json::from_slice(req.body().expect("request body")).expect("json body");
        let id = body["id"].as_u64().expect("request id");
        test_utils::block_response(id, number)
            .to_string()
            .into_bytes()
    }

    /// Answers `eth_chainId` with `chain_id`, echoing the request id.
    async fn mock_chain_id(server: &mut mockito::ServerGuard, chain_id: u64) -> mockito::Mock {
        server
            .mock("POST", "/")
            .match_body(Matcher::PartialJson(json!({"method": "eth_chainId"})))
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body_from_request(move |req| {
                let body: serde_json::Value =
                    serde_json::from_slice(req.body().expect("request body")).expect("json body");
                json!({"jsonrpc": "2.0", "id": body["id"], "result": format!("{chain_id:#x}")})
                    .to_string()
                    .into_bytes()
            })
            .create_async()
            .await
    }

    /// Fixture for running the indexer in a test with a mock JSON-RPC server.
    /// Holds the mock server, finalized block, and other state for running the indexer in tests.
    struct RunFixture {
        _server: mockito::ServerGuard,
        finalized: Arc<AtomicU64>,
        cancel: CancellationToken,
        run_handle: tokio::task::JoinHandle<anyhow::Result<()>>,
        events_rx: mpsc::Receiver<ChainEvent>,
    }

    impl RunFixture {
        async fn spawn(processed: u64, finalized: u64) -> Self {
            let mut server = Server::new_async().await;
            let finalized = Arc::new(AtomicU64::new(finalized));
            mock_chain_id(&mut server, EthNetwork::Sepolia.chain_id()).await;

            // Anchor sampling + finalized head polling.
            server
                .mock("POST", "/")
                .match_body(Matcher::PartialJson(json!({
                    "method": "eth_getBlockByNumber",
                    "params": ["finalized", false]
                })))
                .with_status(200)
                .with_header("content-type", "application/json")
                .with_body_from_request({
                    let finalized = finalized.clone();
                    move |req| block_reply(req, finalized.load(Ordering::Relaxed))
                })
                .create_async()
                .await;

            // Catchup batches (JSON-RPC array body): derive ids and block
            // numbers from the request.
            server
                .mock("POST", "/")
                .match_body(Matcher::Regex(r"^\[".to_string()))
                .with_status(200)
                .with_header("content-type", "application/json")
                .with_body_from_request(|req| {
                    let body: serde_json::Value =
                        serde_json::from_slice(req.body().expect("request body"))
                            .expect("json body");
                    let items = body
                        .as_array()
                        .expect("batch body")
                        .iter()
                        .map(|r| {
                            let id = r["id"].as_u64().expect("request id");
                            let hex = r["params"][0].as_str().expect("block number param");
                            let number = u64::from_str_radix(hex.trim_start_matches("0x"), 16)
                                .expect("hex block number");
                            test_utils::block_response(id, number)
                        })
                        .collect();
                    serde_json::Value::Array(items).to_string().into_bytes()
                })
                .create_async()
                .await;

            let builder = test_utils::TestIndexerBuilder::new(server.url());
            builder
                .state_manager
                .set_processed_block(Chain::Ethereum, processed)
                .await;
            let indexer = builder.build().await;

            let (events_tx, events_rx) = chain_event_channel();
            let cancel = CancellationToken::new();
            let run_handle = tokio::spawn({
                let cancel = cancel.clone();
                async move { indexer.run(events_tx, cancel).await }
            });

            Self {
                _server: server,
                finalized,
                cancel,
                run_handle,
                events_rx,
            }
        }

        async fn next_event(&mut self) -> ChainEvent {
            tokio::time::timeout(Duration::from_secs(5), self.events_rx.recv())
                .await
                .expect("timed out waiting for chain event")
                .expect("events channel closed")
        }

        async fn cancel_and_join(&mut self) {
            self.cancel.cancel();
            tokio::time::timeout(Duration::from_secs(5), &mut self.run_handle)
                .await
                .expect("run() should stop promptly after cancel")
                .expect("run task panicked")
                .expect("run() should exit Ok on cancel");
        }
    }

    #[tokio::test]
    async fn run_refuses_an_rpc_on_another_network() {
        let mut server = Server::new_async().await;
        let chain_id_mock = mock_chain_id(&mut server, 1).await;
        let blocks_mock = server
            .mock("POST", "/")
            .match_body(Matcher::PartialJson(
                json!({"method": "eth_getBlockByNumber"}),
            ))
            .expect(0)
            .create_async()
            .await;
        let indexer = test_utils::TestIndexerBuilder::new(server.url())
            .build()
            .await;

        let (events_tx, _events_rx) = chain_event_channel();
        let err = tokio::time::timeout(
            Duration::from_secs(5),
            indexer.run(events_tx, CancellationToken::new()),
        )
        .await
        .expect("run() should fail without retrying")
        .expect_err("another network's endpoint should be refused");

        assert!(
            err.to_string()
                .contains("chain id 1, but network sepolia has chain id 11155111"),
            "{err:#}"
        );
        chain_id_mock.assert_async().await;
        blocks_mock.assert_async().await;
    }

    #[tokio::test]
    async fn run_processes_catchup_range_in_order() {
        let mut f = RunFixture::spawn(5, 9).await;

        for n in 6..=9 {
            let event = f.next_event().await;
            assert!(
                matches!(event, ChainEvent::Block(b) if b == n),
                "expected Block({n}), got {event:?}"
            );
        }
        let event = f.next_event().await;
        assert!(
            matches!(event, ChainEvent::CatchupCompleted),
            "expected CatchupCompleted, got {event:?}"
        );

        f.cancel_and_join().await;
    }

    #[tokio::test]
    async fn run_emits_live_blocks_after_catchup_completed() {
        let mut f = RunFixture::spawn(9, 9).await;
        assert!(matches!(f.next_event().await, ChainEvent::CatchupCompleted));

        f.finalized.store(10, Ordering::Relaxed);
        let event = f.next_event().await;
        assert!(
            matches!(event, ChainEvent::Block(10)),
            "expected Block(10), got {event:?}"
        );

        f.cancel_and_join().await;
    }

    /// The live tail hands terminal errors to the supervisor too: after
    /// CatchupCompleted, a 401 exits run() instead of spinning at 500 ms.
    #[tokio::test]
    async fn run_exits_on_a_terminal_live_tail_failure() {
        // catchup consumes the fixture's batch mock first, so the live-tail
        // batch request falls through to the 401 mock below
        let mut f = RunFixture::spawn(9, 11).await;
        assert!(matches!(f.next_event().await, ChainEvent::Block(10)));
        assert!(matches!(f.next_event().await, ChainEvent::Block(11)));
        assert!(matches!(f.next_event().await, ChainEvent::CatchupCompleted));

        // batch 401 degrades block 12 to Missing; the refetch 401s
        let batch = f
            ._server
            .mock("POST", "/")
            .match_body(Matcher::Regex(r"^\[".to_string()))
            .with_status(401)
            .expect(1)
            .create_async()
            .await;
        let refetch = f
            ._server
            .mock("POST", "/")
            .match_body(Matcher::PartialJson(json!({
                "method": "eth_getBlockByNumber",
                "params": ["0xc", false]
            })))
            .with_status(401)
            .expect(1)
            .create_async()
            .await;

        f.finalized.store(12, Ordering::Relaxed);

        let err = tokio::time::timeout(Duration::from_secs(30), &mut f.run_handle)
            .await
            .expect("run() must exit on a terminal live-tail failure")
            .expect("run task panicked")
            .expect_err("a terminal live-tail error must exit run()");
        assert!(!is_retryable(&err), "{err:#}");
        assert!(format!("{err:#}").contains("block 12"), "{err:#}");
        assert!(f.events_rx.try_recv().is_err(), "no events");
        batch.assert_async().await;
        refetch.assert_async().await;
    }

    #[tokio::test]
    async fn run_stops_promptly_on_cancel_while_live() {
        let mut f = RunFixture::spawn(9, 9).await;
        assert!(matches!(f.next_event().await, ChainEvent::CatchupCompleted));
        f.cancel_and_join().await;
    }

    #[tokio::test]
    async fn run_stops_promptly_on_cancel_during_catchup() {
        let mut f = RunFixture::spawn(0, 500).await;
        f.cancel_and_join().await;
    }

    #[tokio::test]
    async fn wait_processable_bound_waits_for_finalized_head() {
        // Non-optimistic mode: wait_processable_bound blocks on the cached finalized
        // head, so no RPC is needed.
        let builder = test_utils::TestIndexerBuilder::new("http://127.0.0.1:1");
        let indexer = builder.build().await;
        let cancel = CancellationToken::new();

        let head = indexer.finalized_head.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(50)).await;
            head.set_head(100);
        });

        let mut watcher = indexer
            .finalized_head
            .spawn_watcher(indexer.client.clone(), cancel.clone());
        let upper = indexer
            .wait_processable_bound(&mut watcher, 50, &cancel)
            .await
            .expect("wait_processable_bound resolves once the head covers next");
        assert_eq!(upper, Some(100));
    }

    #[tokio::test]
    async fn cancel_stops_block_processing_after_catchup() {
        let mut f = RunFixture::spawn(9, 9).await;
        assert!(matches!(f.next_event().await, ChainEvent::CatchupCompleted));

        f.finalized.store(10, Ordering::Relaxed);
        assert!(matches!(f.next_event().await, ChainEvent::Block(10)));

        f.cancel_and_join().await;

        // After cancellation, advancing the tip must not produce any more blocks.
        f.finalized.store(11, Ordering::Relaxed);
        tokio::time::sleep(Duration::from_millis(1200)).await;
        assert!(
            f.events_rx.try_recv().is_err(),
            "block processing continued after run() cancellation"
        );
    }

    #[tokio::test]
    async fn process_block_emits_sign_requests_and_responds_in_intra_block_log_order() {
        let mut server = Server::new_async().await;
        let bloom = test_utils::bloom_containing_address(Address::ZERO);

        let req_1 = requested_log_at(7, 0, 1, 0x22);
        let rid_1 = crate::event_parsing::sign_request_from_filtered_log(&req_1, [0x07; 32])
            .expect("valid request")
            .id
            .request_id;
        let resp_1 = responded_log_at(7, 0, 0, rid_1);
        let resp_2 = responded_log_at(7, 1, 2, [0xaa; 32]);
        let req_3 = requested_log_at(7, 1, 3, 0x33);
        let rid_3 = crate::event_parsing::sign_request_from_filtered_log(&req_3, [0x07; 32])
            .expect("valid request")
            .id
            .request_id;

        // Deliberately serve logs out of order over JSON-RPC (SignRequests ahead
        // of Responds, and tx 1 ahead of tx 0); the RPC boundary must sort in
        // place by (transaction_index, log_index) before parse_block emits.
        let unordered_logs = json!([req_3, req_1, resp_2, resp_1]);
        server
            .mock("POST", "/")
            .match_body(Matcher::PartialJson(json!({
                "method": "eth_getBlockByNumber",
                "params": ["0x7", false]
            })))
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body_from_request(move |req| {
                let body: serde_json::Value =
                    serde_json::from_slice(req.body().expect("request body")).unwrap();
                let id = body["id"].as_u64().unwrap();
                test_utils::block_response_with_bloom(id, 7, &bloom)
                    .to_string()
                    .into_bytes()
            })
            .expect(1)
            .create_async()
            .await;
        server
            .mock("POST", "/")
            .match_body(Matcher::Regex("eth_getLogs".to_string()))
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body_from_request(move |req| {
                let body: serde_json::Value =
                    serde_json::from_slice(req.body().expect("request body")).unwrap();
                let id = body["id"].as_u64().unwrap();
                json!({ "jsonrpc": "2.0", "id": id, "result": unordered_logs })
                    .to_string()
                    .into_bytes()
            })
            .expect(1)
            .create_async()
            .await;

        let indexer = test_utils::TestIndexerBuilder::new(server.url())
            .build()
            .await;
        let (events_tx, mut events_rx) = chain_event_channel();

        indexer
            .process_catchup_item(
                &events_tx,
                &CatchupItem::Missing(BlockId::Number(BlockNumberOrTag::Number(7))),
            )
            .await
            .expect("same-block ordered logs should process");

        assert!(
            matches!(events_rx.try_recv(), Ok(ChainEvent::Respond(r)) if r.request_id == rid_1),
            "logIndex 0 Respond(rid_1) must precede logIndex 1 SignRequest(rid_1)"
        );
        assert!(
            matches!(events_rx.try_recv(), Ok(ChainEvent::SignRequest { request, .. }) if request.id.request_id == rid_1),
            "logIndex 1 SignRequest(rid_1) must follow Respond(rid_1)"
        );
        assert!(
            matches!(events_rx.try_recv(), Ok(ChainEvent::Respond(r)) if r.request_id == [0xaa; 32]),
            "tx 1 logIndex 2 Respond must come third"
        );
        assert!(
            matches!(events_rx.try_recv(), Ok(ChainEvent::SignRequest { request, .. }) if request.id.request_id == rid_3),
            "tx 1 logIndex 3 SignRequest must come fourth"
        );
        assert!(matches!(events_rx.try_recv(), Ok(ChainEvent::Block(7))));
        assert!(events_rx.try_recv().is_err());
    }

    #[tokio::test]
    async fn refetch_pins_eth_getlogs_to_block_hash_and_recovers_from_lagging_replica() {
        let mut server = Server::new_async().await;
        let bloom = test_utils::bloom_containing_address(Address::ZERO);
        let block_number = 12u64;
        let expected_hash = format!("0x{:064x}", block_number);
        let req_log = requested_log_at(block_number, 0, 0, 0x55);
        let expected_rid =
            crate::event_parsing::sign_request_from_filtered_log(&req_log, [0x0c; 32])
                .unwrap()
                .id
                .request_id;
        let log_json = serde_json::to_value(&req_log).unwrap();

        // Catchup block batch returns bloom-positive block 12.
        server
            .mock("POST", "/")
            .match_body(Matcher::Regex(r"^\[.*eth_getBlockByNumber".to_string()))
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(
                json!([test_utils::block_response_with_bloom(
                    0,
                    block_number,
                    &bloom
                )])
                .to_string(),
            )
            .expect(1)
            .create_async()
            .await;

        // First 4 eth_getLogs calls (3 batch attempts + 1 single refetch attempt)
        // hit a lagging load-balancer replica that returns EIP-234 `-32000 unknown block`;
        // the 5th hits a caught-up replica serving the log. Every eth_getLogs call
        // must filter by `blockHash`, never `fromBlock`/`toBlock`.
        let log_calls = AtomicU64::new(0);
        let logs_mock = server
            .mock("POST", "/")
            .match_body(Matcher::AllOf(vec![
                Matcher::Regex("eth_getLogs".to_string()),
                Matcher::Regex(format!(r#""blockHash"\s*:\s*"{expected_hash}""#)),
            ]))
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body_from_request(move |req| {
                let text = std::str::from_utf8(req.body().expect("request body")).unwrap();
                assert!(
                    !text.contains("fromBlock") && !text.contains("toBlock"),
                    "eth_getLogs must filter by blockHash, got: {text}"
                );
                let parsed: serde_json::Value = serde_json::from_str(text).unwrap();
                let attempt = log_calls.fetch_add(1, Ordering::Relaxed);
                if let Some(arr) = parsed.as_array() {
                    let id = arr[0]["id"].as_u64().unwrap();
                    json!([{
                        "jsonrpc": "2.0",
                        "id": id,
                        "error": { "code": -32000, "message": "unknown block" }
                    }])
                    .to_string()
                    .into_bytes()
                } else {
                    let id = parsed["id"].as_u64().unwrap();
                    if attempt < 4 {
                        json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "error": { "code": -32000, "message": "unknown block" }
                        })
                        .to_string()
                        .into_bytes()
                    } else {
                        json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "result": [log_json],
                        })
                        .to_string()
                        .into_bytes()
                    }
                }
            })
            .expect(5)
            .create_async()
            .await;

        // Refetch of block 12 when the catchup logs batch degrades to `Missing(12)`.
        let refetch_block_mock = server
            .mock("POST", "/")
            .match_body(Matcher::PartialJson(json!({
                "method": "eth_getBlockByNumber",
                "params": [format!("0x{block_number:x}"), false]
            })))
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body_from_request(move |req| {
                let body: serde_json::Value =
                    serde_json::from_slice(req.body().expect("request body")).unwrap();
                let id = body["id"].as_u64().unwrap();
                test_utils::block_response_with_bloom(id, block_number, &bloom)
                    .to_string()
                    .into_bytes()
            })
            .expect(1)
            .create_async()
            .await;

        let indexer = test_utils::TestIndexerBuilder::new(server.url())
            .build()
            .await;
        let (events_tx, mut events_rx) = chain_event_channel();

        tokio::time::timeout(
            Duration::from_secs(5),
            indexer.process_range(
                &events_tx,
                block_number,
                block_number + 1,
                &CancellationToken::new(),
            ),
        )
        .await
        .expect("process_range timed out")
        .expect("lagging replica unknown-block errors should retry until logs arrive");

        assert!(
            matches!(events_rx.try_recv(), Ok(ChainEvent::SignRequest { request, .. }) if request.id.request_id == expected_rid)
        );
        assert!(matches!(
            events_rx.try_recv(),
            Ok(ChainEvent::Block(n)) if n == block_number
        ));
        assert!(events_rx.try_recv().is_err());
        logs_mock.assert_async().await;
        refetch_block_mock.assert_async().await;
    }

    #[tokio::test]
    async fn process_range_rejects_wrong_block_header_height_and_refetches() {
        let mut server = Server::new_async().await;
        let bloom = test_utils::bloom_containing_address(Address::ZERO);
        let block_number = 100u64;
        let expected_hash_bytes: [u8; 32] =
            alloy::primitives::B256::from(U256::from(block_number)).into();
        let req_log = requested_log_at(block_number, 0, 0, 0x71);
        let expected_rid =
            crate::event_parsing::sign_request_from_filtered_log(&req_log, expected_hash_bytes)
                .unwrap()
                .id
                .request_id;
        let log_json = serde_json::to_value(&req_log).unwrap();

        // Catchup batch asks for block 100, faulty RPC responds with block 101
        // across all 3 batch attempts -> degrades to CatchupItem::Missing(100).
        let batch_blocks_mock = server
            .mock("POST", "/")
            .match_body(Matcher::Regex(r"^\[.*eth_getBlockByNumber".to_string()))
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body_from_request(|req| {
                let body: serde_json::Value =
                    serde_json::from_slice(req.body().expect("request body")).unwrap();
                let id = body[0]["id"].as_u64().unwrap();
                json!([test_utils::block_response(id, 101)])
                    .to_string()
                    .into_bytes()
            })
            .expect(3)
            .create_async()
            .await;

        // First single refetch attempt also returns header 101; second returns
        // genuine bloom-positive block 100.
        let single_calls = AtomicU64::new(0);
        let single_block_mock = server
            .mock("POST", "/")
            .match_body(Matcher::PartialJson(json!({
                "method": "eth_getBlockByNumber",
                "params": ["0x64", false]
            })))
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body_from_request(move |req| {
                let body: serde_json::Value =
                    serde_json::from_slice(req.body().expect("request body")).unwrap();
                let id = body["id"].as_u64().unwrap();
                if single_calls.fetch_add(1, Ordering::Relaxed) == 0 {
                    test_utils::block_response(id, 101).to_string().into_bytes()
                } else {
                    test_utils::block_response_with_bloom(id, block_number, &bloom)
                        .to_string()
                        .into_bytes()
                }
            })
            .expect(2)
            .create_async()
            .await;

        let expected_hash = format!("0x{:064x}", block_number);
        let logs_mock = server
            .mock("POST", "/")
            .match_body(Matcher::AllOf(vec![
                Matcher::Regex("eth_getLogs".to_string()),
                Matcher::Regex(format!(r#""blockHash"\s*:\s*"{expected_hash}""#)),
            ]))
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body_from_request(move |req| {
                let body: serde_json::Value =
                    serde_json::from_slice(req.body().expect("request body")).unwrap();
                let id = body["id"].as_u64().unwrap();
                json!({ "jsonrpc": "2.0", "id": id, "result": [log_json] })
                    .to_string()
                    .into_bytes()
            })
            .expect(1)
            .create_async()
            .await;

        let indexer = test_utils::TestIndexerBuilder::new(server.url())
            .build()
            .await;
        let (events_tx, mut events_rx) = chain_event_channel();

        tokio::time::timeout(
            Duration::from_secs(5),
            indexer.process_range(
                &events_tx,
                block_number,
                block_number + 1,
                &CancellationToken::new(),
            ),
        )
        .await
        .expect("process_range timed out")
        .expect("wrong block header height must retry and recover");

        assert!(
            matches!(events_rx.try_recv(), Ok(ChainEvent::SignRequest { request, .. }) if request.id.request_id == expected_rid),
            "block 100 request must not be skipped"
        );
        assert!(matches!(events_rx.try_recv(), Ok(ChainEvent::Block(100))));
        assert!(events_rx.try_recv().is_err());
        batch_blocks_mock.assert_async().await;
        single_block_mock.assert_async().await;
        logs_mock.assert_async().await;
    }

    #[tokio::test]
    async fn process_range_rejects_wrong_contract_address_in_logs_and_refetches() {
        let mut server = Server::new_async().await;
        let bloom = test_utils::bloom_containing_address(Address::ZERO);
        let block_number = 25u64;
        let expected_hash = format!("0x{:064x}", block_number);
        let expected_hash_bytes: [u8; 32] =
            alloy::primitives::B256::from(U256::from(block_number)).into();

        let valid_log = requested_log_at(block_number, 0, 0, 0x82);
        let expected_rid =
            crate::event_parsing::sign_request_from_filtered_log(&valid_log, expected_hash_bytes)
                .unwrap()
                .id
                .request_id;
        let valid_log_json = serde_json::to_value(&valid_log).unwrap();

        let mut wrong_addr_log = valid_log.clone();
        wrong_addr_log.inner = PrimitiveLog::new_unchecked(
            Address::with_last_byte(0xfe),
            wrong_addr_log.topics().to_vec(),
            wrong_addr_log.data().data.clone(),
        );
        let wrong_addr_json = serde_json::to_value(&wrong_addr_log).unwrap();

        server
            .mock("POST", "/")
            .match_body(Matcher::Regex(r"^\[.*eth_getBlockByNumber".to_string()))
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(
                json!([test_utils::block_response_with_bloom(
                    0,
                    block_number,
                    &bloom
                )])
                .to_string(),
            )
            .expect(1)
            .create_async()
            .await;

        let refetch_block_mock = server
            .mock("POST", "/")
            .match_body(Matcher::PartialJson(json!({
                "method": "eth_getBlockByNumber",
                "params": [format!("0x{block_number:x}"), false]
            })))
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body_from_request(move |req| {
                let body: serde_json::Value =
                    serde_json::from_slice(req.body().expect("request body")).unwrap();
                let id = body["id"].as_u64().unwrap();
                test_utils::block_response_with_bloom(id, block_number, &bloom)
                    .to_string()
                    .into_bytes()
            })
            .expect(1)
            .create_async()
            .await;

        // All 3 batch eth_getLogs attempts return a log from the wrong contract
        // address (degrading the block to Missing instead of caching a bad
        // BatchBlock or silently discarding logs); the individual refetch serves
        // the genuine contract log.
        let logs_mock = server
            .mock("POST", "/")
            .match_body(Matcher::AllOf(vec![
                Matcher::Regex("eth_getLogs".to_string()),
                Matcher::Regex(format!(r#""blockHash"\s*:\s*"{expected_hash}""#)),
            ]))
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body_from_request(move |req| {
                let parsed: serde_json::Value =
                    serde_json::from_slice(req.body().expect("request body")).unwrap();
                if let Some(arr) = parsed.as_array() {
                    let id = arr[0]["id"].as_u64().unwrap();
                    json!([{ "jsonrpc": "2.0", "id": id, "result": [wrong_addr_json] }])
                        .to_string()
                        .into_bytes()
                } else {
                    let id = parsed["id"].as_u64().unwrap();
                    json!({ "jsonrpc": "2.0", "id": id, "result": [valid_log_json] })
                        .to_string()
                        .into_bytes()
                }
            })
            .expect(4)
            .create_async()
            .await;

        let indexer = test_utils::TestIndexerBuilder::new(server.url())
            .build()
            .await;
        let (events_tx, mut events_rx) = chain_event_channel();

        tokio::time::timeout(
            Duration::from_secs(5),
            indexer.process_range(
                &events_tx,
                block_number,
                block_number + 1,
                &CancellationToken::new(),
            ),
        )
        .await
        .expect("process_range timed out")
        .expect("wrong contract address must trigger retry/refetch and recover");

        assert!(
            matches!(events_rx.try_recv(), Ok(ChainEvent::SignRequest { request, .. }) if request.id.request_id == expected_rid)
        );
        assert!(matches!(events_rx.try_recv(), Ok(ChainEvent::Block(25))));
        assert!(events_rx.try_recv().is_err());
        refetch_block_mock.assert_async().await;
        logs_mock.assert_async().await;
    }

    #[tokio::test]
    async fn process_range_rejects_ambiguous_or_contradictory_log_positions_and_refetches() {
        let mut server = Server::new_async().await;
        let bloom = test_utils::bloom_containing_address(Address::ZERO);
        let block_number = 30u64;
        let expected_hash = format!("0x{:064x}", block_number);
        let expected_hash_bytes: [u8; 32] =
            alloy::primitives::B256::from(U256::from(block_number)).into();

        let dup_a = serde_json::to_value(requested_log_at(block_number, 0, 0, 0x91)).unwrap();
        let dup_b = serde_json::to_value(requested_log_at(block_number, 0, 0, 0x92)).unwrap();
        let contra_a = serde_json::to_value(requested_log_at(block_number, 0, 3, 0x91)).unwrap();
        let contra_b = serde_json::to_value(requested_log_at(block_number, 1, 1, 0x92)).unwrap();

        let clean_first = requested_log_at(block_number, 0, 0, 0x91);
        let clean_second = requested_log_at(block_number, 1, 1, 0x92);
        let rid_first =
            crate::event_parsing::sign_request_from_filtered_log(&clean_first, expected_hash_bytes)
                .unwrap()
                .id
                .request_id;
        let rid_second = crate::event_parsing::sign_request_from_filtered_log(
            &clean_second,
            expected_hash_bytes,
        )
        .unwrap()
        .id
        .request_id;
        let clean_first_json = serde_json::to_value(&clean_first).unwrap();
        let clean_second_json = serde_json::to_value(&clean_second).unwrap();

        server
            .mock("POST", "/")
            .match_body(Matcher::Regex(r"^\[.*eth_getBlockByNumber".to_string()))
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(
                json!([test_utils::block_response_with_bloom(
                    0,
                    block_number,
                    &bloom
                )])
                .to_string(),
            )
            .expect(1)
            .create_async()
            .await;

        // Attempt 0: duplicate (tx 0, log 0); Attempt 1: contradictory
        // (tx 0, log 3) vs (tx 1, log 1); Attempt 2: clean positions.
        let attempts = AtomicU64::new(0);
        let logs_mock = server
            .mock("POST", "/")
            .match_body(Matcher::AllOf(vec![
                Matcher::Regex("eth_getLogs".to_string()),
                Matcher::Regex(format!(r#""blockHash"\s*:\s*"{expected_hash}""#)),
            ]))
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body_from_request(move |req| {
                let parsed: serde_json::Value =
                    serde_json::from_slice(req.body().expect("request body")).unwrap();
                let id = parsed[0]["id"].as_u64().unwrap();
                let logs = match attempts.fetch_add(1, Ordering::Relaxed) {
                    0 => vec![dup_a.clone(), dup_b.clone()],
                    1 => vec![contra_a.clone(), contra_b.clone()],
                    _ => vec![clean_second_json.clone(), clean_first_json.clone()],
                };
                json!([{ "jsonrpc": "2.0", "id": id, "result": logs }])
                    .to_string()
                    .into_bytes()
            })
            .expect(3)
            .create_async()
            .await;

        let indexer = test_utils::TestIndexerBuilder::new(server.url())
            .build()
            .await;
        let (events_tx, mut events_rx) = chain_event_channel();

        tokio::time::timeout(
            Duration::from_secs(5),
            indexer.process_range(
                &events_tx,
                block_number,
                block_number + 1,
                &CancellationToken::new(),
            ),
        )
        .await
        .expect("process_range timed out")
        .expect("ambiguous log positions must retry until consistent");

        assert!(
            matches!(events_rx.try_recv(), Ok(ChainEvent::SignRequest { request, .. }) if request.id.request_id == rid_first)
        );
        assert!(
            matches!(events_rx.try_recv(), Ok(ChainEvent::SignRequest { request, .. }) if request.id.request_id == rid_second)
        );
        assert!(matches!(events_rx.try_recv(), Ok(ChainEvent::Block(30))));
        assert!(events_rx.try_recv().is_err());
        logs_mock.assert_async().await;
    }
}
