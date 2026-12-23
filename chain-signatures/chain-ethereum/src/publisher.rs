use crate::EthConfig;
use crate::abi::ChainSignatures;
use crate::config::{GasConfig, PublisherConfig};
use alloy::contract::Error as ContractError;
use alloy::network::EthereumWallet;
use alloy::primitives::{B256, U256};
use alloy::providers::{
    Provider, ProviderBuilder, RootProvider, WalletProvider,
    fillers::{
        BlobGasFiller, ChainIdFiller, FillProvider, GasFiller, JoinFill, NonceFiller, WalletFiller,
    },
};
use alloy::rpc::types::TransactionReceipt;
use alloy::transports::{
    RpcError as AlloyRpcError, TransportError as AlloyTransportError, TransportErrorKind,
};
use http::StatusCode;
use k256::elliptic_curve::{point::AffineCoordinates, sec1::ToEncodedPoint};
use mpc_chain_integration_core::{
    AlwaysAwaited, ChainPublisher, PublishAction, PublisherTelemetry, ResponseAwaiter,
    utils::retry::{RpcFailure, SharedBackoff, retry_op, retry_rpc, run_gated},
};
use mpc_primitives::{SignId, Signature};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::{mpsc, oneshot};

type EthContractFillProvider = FillProvider<
    JoinFill<
        JoinFill<
            alloy::providers::Identity,
            JoinFill<GasFiller, JoinFill<BlobGasFiller, JoinFill<NonceFiller, ChainIdFiller>>>,
        >,
        WalletFiller<EthereumWallet>,
    >,
    RootProvider,
>;

/// Convert MPC Signature to ChainSignatures::Signature
impl From<&Signature> for ChainSignatures::Signature {
    fn from(mpc_sig: &Signature) -> Self {
        ChainSignatures::Signature {
            bigR: ChainSignatures::AffinePoint {
                x: U256::from_be_slice(&mpc_sig.big_r.x()),
                y: U256::from_be_slice(mpc_sig.big_r.to_encoded_point(false).y().unwrap()),
            },
            s: U256::from_be_slice(&mpc_sig.s.to_bytes()),
            recoveryId: mpc_sig.recovery_id,
        }
    }
}

/// Convert a publish action into its contract `respond` payload.
impl From<&PublishAction> for ChainSignatures::Response {
    fn from(action: &PublishAction) -> Self {
        Self {
            requestId: action.request.id.request_id.into(),
            signature: (&action.signature).into(),
        }
    }
}

/// An Ethereum client that implements the `ChainPublisher` trait for publishing signatures to an Ethereum smart contract.
/// This client is separate from the client used by the indexer (separation of concerns: read vs write).
#[derive(Clone)]
pub struct EthClient {
    /// Channel used to send actions to the background batching task
    batch_tx: mpsc::Sender<QueuedAction>,
}

/// A queued publish action and the channel to report its batch outcome.
struct QueuedAction {
    action: PublishAction,
    done: oneshot::Sender<anyhow::Result<()>>,
}

/// Publishing machinery for the background batching task.
///
/// Kept separate from `EthClient` so the spawned task owns no channel sender —
/// otherwise the channel could never close and the batching loop could never
/// shut down. Once every `EthClient` clone is dropped, the channel closes and
/// the loop flushes any leftover batch and exits.
#[derive(Clone)]
struct BatchPublisher {
    /// The contract instance for interacting with the ChainSignatures contract
    contract: ChainSignatures::ChainSignaturesInstance<EthContractFillProvider>,
    /// Telemetry interface for recording metrics related to publishing signatures
    telemetry: Arc<dyn PublisherTelemetry>,
    /// Gas configuration for estimating and clamping gas limits
    gas: GasConfig,
    /// Publisher configuration for controlling batching and retry behavior
    config: PublisherConfig,
    /// Node-wide 429 cooldown gate shared with the indexer's read client
    shared_backoff: SharedBackoff,
    /// Drops queued actions already answered on chain before spending gas on them
    awaiter: Arc<dyn ResponseAwaiter>,
}

impl EthClient {
    pub fn new(
        eth: &EthConfig,
        telemetry: Arc<dyn PublisherTelemetry>,
        shared_backoff: SharedBackoff,
    ) -> Self {
        Self::new_with_awaiter(eth, telemetry, shared_backoff, Arc::new(AlwaysAwaited))
    }

    pub fn new_with_awaiter(
        eth: &EthConfig,
        telemetry: Arc<dyn PublisherTelemetry>,
        shared_backoff: SharedBackoff,
        awaiter: Arc<dyn ResponseAwaiter>,
    ) -> Self {
        let (batch_tx, batch_rx) = mpsc::channel(eth.publisher.channel_capacity);

        // Spawn the background batching loop; it owns no sender, so it can shut
        // down once every EthClient is dropped.
        let batcher = BatchPublisher::new_with_awaiter(eth, telemetry, shared_backoff, awaiter);
        tokio::spawn(async move {
            batcher.run_batch_respond(batch_rx).await;
        });

        Self { batch_tx }
    }
}

impl BatchPublisher {
    #[cfg(test)]
    fn new(
        eth: &EthConfig,
        telemetry: Arc<dyn PublisherTelemetry>,
        shared_backoff: SharedBackoff,
    ) -> Self {
        Self::new_with_awaiter(eth, telemetry, shared_backoff, Arc::new(AlwaysAwaited))
    }

    fn new_with_awaiter(
        eth: &EthConfig,
        telemetry: Arc<dyn PublisherTelemetry>,
        shared_backoff: SharedBackoff,
        awaiter: Arc<dyn ResponseAwaiter>,
    ) -> Self {
        let wallet = EthereumWallet::from(eth.account_sk.clone());
        let provider = ProviderBuilder::new()
            .wallet(wallet)
            .connect_http(eth.execution_rpc_http_url.clone());

        Self {
            contract: ChainSignatures::new(eth.contract_address, provider),
            telemetry,
            gas: eth.gas.clone(),
            config: eth.publisher.clone(),
            shared_backoff,
            awaiter,
        }
    }

    /// Run the background batching loop that collects publish actions and sends them in batches to the Ethereum contract.
    ///
    /// A batch is flushed once it reaches `max_batch_size`, or `batch_flush_interval` after its
    /// first action was queued. Each flush attempts the batch with a bounded retry budget, then
    /// reports the outcome to the awaiting callers; unbounded liveness retries and duplicate
    /// suppression belong to the node-level publish loop.
    async fn run_batch_respond(self, mut actions_rx: mpsc::Receiver<QueuedAction>) {
        let mut actions_batch: Vec<QueuedAction> = Vec::with_capacity(self.config.max_batch_size);
        // Starts with a sleep of Duration::MAX, which will be reset when the first action is received.
        let flush_timer = tokio::time::sleep(Duration::MAX);
        tokio::pin!(flush_timer);

        loop {
            // Check if the batch is empty before receiving new actions.
            let is_empty = actions_batch.is_empty();

            // Determine the capacity for receiving new actions based on the current batch size and max batch size.
            let capacity = self
                .config
                .max_batch_size
                .saturating_sub(actions_batch.len())
                .max(1);

            tokio::select! {
                // Receive new actions from the channel and add them to the batch.
                received = actions_rx.recv_many(&mut actions_batch, capacity) => {
                    if received == 0 {
                        // All senders dropped: flush what's left and shut down.
                        if !actions_batch.is_empty() {
                            self.execute_batch_publish(self.take_batch(&mut actions_batch))
                                .await;
                        }
                        return;
                    }
                    if is_empty {
                        flush_timer
                            .as_mut()
                            .reset(tokio::time::Instant::now() + self.config.batch_flush_interval);
                    }
                }
                // Flush the batch if the flush timer has elapsed and the batch is not empty.
                _ = &mut flush_timer, if !actions_batch.is_empty() => {
                    self.execute_batch_publish(self.take_batch(&mut actions_batch))
                        .await;
                }
            }

            // Flush the batch if it has reached the maximum batch size.
            if actions_batch.len() >= self.config.max_batch_size {
                self.execute_batch_publish(self.take_batch(&mut actions_batch))
                    .await;
            }
        }
    }

    /// Take the batch for publishing, leaving a fresh right-sized buffer behind.
    fn take_batch(&self, actions: &mut Vec<QueuedAction>) -> Vec<QueuedAction> {
        std::mem::replace(actions, Vec::with_capacity(self.config.max_batch_size))
    }

    /// Drop actions no longer awaited in the backlog, resolving their callers
    /// immediately (`Ok(())` if already answered, `Err` if held), and return
    /// the remaining actions' contract responses and sign IDs.
    async fn retain_awaited(
        &self,
        pending: &Mutex<Vec<QueuedAction>>,
    ) -> (Vec<ChainSignatures::Response>, Vec<SignId>) {
        let candidates = std::mem::take(&mut *pending.lock().unwrap());
        let mut kept = Vec::with_capacity(candidates.len());
        for queued in candidates {
            match self.awaiter.still_awaited(&queued.action).await {
                Ok(true) => kept.push(queued),
                Ok(false) => {
                    tracing::debug!(
                        sign_id = ?queued.action.request.id,
                        "dropping queued ethereum publish already answered on chain"
                    );
                    let _ = queued.done.send(Ok(()));
                }
                Err(err) => {
                    let _ = queued.done.send(Err(err));
                }
            }
        }
        let (responses, sign_ids) = kept
            .iter()
            .map(|queued| ((&queued.action).into(), queued.action.request.id))
            .unzip();
        *pending.lock().unwrap() = kept;
        (responses, sign_ids)
    }

    /// Attempt the batch publish with a bounded retry budget, reporting the final
    /// outcome to every awaiting caller. The budget keeps the batch grouped across
    /// transient failures (one retried tx, not one tx per action); unbounded liveness
    /// retries and duplicate suppression belong to the node-level publish loop.
    async fn execute_batch_publish(&self, actions: Vec<QueuedAction>) {
        let pending = Mutex::new(actions);
        let max_attempts = self.config.batch_publish_retry.max_times;
        let res = retry_op!(
            // Every step inside is individually timeout-bounded (estimate, send, receipt).
            Duration::MAX,
            self.config.batch_publish_retry,
            "batch publish",
            |attempt, err, sleep| {
                let num_requests = pending.lock().unwrap().len();
                tracing::warn!(
                    num_requests,
                    "batch publish failed (attempt {attempt}/{max_attempts}): {err:#}, retrying in {sleep:?}"
                );
            },
            { self.batch_publish_signatures(&pending).await }
        );

        if let Err(err) = &res {
            tracing::error!(error = %format_args!("{err:#}"), "batch publish failed");
        }

        let failure = res.as_ref().err().map(batch_failure);
        for queued in pending.into_inner().unwrap() {
            if res.is_ok() {
                self.telemetry.record_publish_metrics(&queued.action);
            }
            let result = match failure.clone() {
                Some(failure) => Err(batch_publish_error(failure)),
                None => Ok(()),
            };
            let _ = queued.done.send(result);
        }
    }

    /// Wait for transaction receipt with the configured attempts and exponential delay backoff
    async fn wait_for_transaction_receipt(
        &self,
        tx_hash: B256,
        sign_ids: &[SignId],
    ) -> anyhow::Result<TransactionReceipt> {
        retry_rpc!(
            self.config.receipt_timeout,
            self.config.receipt_retry,
            self.shared_backoff,
            "get tx receipt",
            // Log the error and retry attempt
            |attempt, err, sleep| {
                tracing::error!(
                    ?sign_ids,
                    attempt,
                    "failed to get eth signature respond transaction receipt: {err:#}, retrying in {sleep:?}"
                );
            },
            // Try to get the transaction receipt
            {
                match self
                    .contract
                    .provider()
                    .get_transaction_receipt(tx_hash)
                    .await
                {
                    Ok(Some(receipt)) => {
                        tracing::info!(
                            ?sign_ids,
                            "eth signature respond transaction receipt found"
                        );
                        Ok(receipt)
                    }
                    Ok(None) => Err(anyhow::anyhow!("Receipt not ready yet")),
                    Err(e) => Err(receipt_poll_error(e)),
                }
            }
        )
    }

    async fn send_once(
        &self,
        responses: Vec<ChainSignatures::Response>,
        gas: u64,
        sign_ids: &[SignId],
    ) -> anyhow::Result<B256> {
        // TODO: fetching nonce from RPC is slow and expensive, consider better approach (fetch once, increment locally, etc.)
        // Fetch nonce here in the retry loop, otherwise we may get the same nonce on retry
        // TODO: proper tx lifecycle management — pin the batch nonce, track the
        // broadcast tx hash, and unstick it with RBF fee bumps
        let nonce = self
            .contract
            .provider()
            .get_transaction_count(self.contract.provider().default_signer_address())
            .pending()
            .await
            .map_err(|e| anyhow::Error::new(e).context("Failed to fetch nonce"))?;

        tracing::info!(
            nonce,
            "will send eth tx with nonce {nonce} for sign_ids: {:?}",
            sign_ids
        );

        self.contract
            .respond(responses)
            .gas(gas)
            .nonce(nonce)
            .send()
            .await
            .map(|pending| *pending.tx_hash())
            .map_err(send_error)
    }

    /// Re-check the awaiter before every send attempt so responses landed on
    /// chain during backoff are dropped before spending gas on a retry.
    async fn send_batch(
        &self,
        pending: &Mutex<Vec<QueuedAction>>,
    ) -> anyhow::Result<Option<(B256, Vec<SignId>)>> {
        retry_op!(
            // Each RPC step inside is individually timeout-bounded.
            Duration::MAX,
            self.config.send_retry,
            "send tx",
            |attempt, err, sleep| {
                tracing::warn!(
                    attempt,
                    "send eth tx failed: {err:#}, retrying in {sleep:?}"
                );
            },
            {
                let mut estimated = None;
                let (responses, sign_ids, gas) = loop {
                    while !self.shared_backoff.remaining().is_zero() {
                        self.shared_backoff.wait().await;
                    }
                    let (responses, sign_ids) = self.retain_awaited(pending).await;
                    if responses.is_empty() {
                        return Ok(None);
                    }
                    if !self.shared_backoff.remaining().is_zero() {
                        continue;
                    }
                    let len = responses.len();
                    let gas = match estimated {
                        Some((previous_len, gas)) if previous_len == len => gas,
                        _ => self.estimate_batch_gas(&responses, len as u64).await,
                    };
                    if self.shared_backoff.remaining().is_zero() {
                        break (responses, sign_ids, gas);
                    }
                    estimated = Some((len, gas));
                };
                let tx_hash = run_gated(&self.shared_backoff, "send tx", async {
                    tracing::info!(
                        num_requests = responses.len(),
                        "publishing batch of ethereum signatures",
                    );
                    tokio::time::timeout(
                        self.config.send_timeout,
                        self.send_once(responses, gas, &sign_ids),
                    )
                    .await
                    .map_err(|_| {
                        anyhow::anyhow!("Operation timed out after {:?}", self.config.send_timeout)
                    })?
                })
                .await?;
                Ok(Some((tx_hash, sign_ids)))
            }
        )
    }

    /// Estimate the gas limit for a batch of responses.
    ///
    /// Uses the node's `eth_estimateGas` then applies the configured buffer to
    /// absorb variance. On failure or timeout falls back to a conservative
    /// static heuristic based on the batch size.
    async fn estimate_batch_gas(
        &self,
        responses: &[ChainSignatures::Response],
        num_requests: u64,
    ) -> u64 {
        let call = self.contract.respond(responses.to_vec());
        match tokio::time::timeout(self.config.send_timeout, call.estimate_gas()).await {
            Ok(Ok(est)) => self.gas.clamp_estimate(est),
            Ok(Err(e)) => {
                tracing::warn!(
                    error = %format_args!("{e:#}"),
                    num_requests,
                    "dynamic gas estimation failed, falling back to static heuristic"
                );
                self.gas.fallback_gas(num_requests)
            }
            Err(_) => {
                tracing::warn!(
                    timeout = ?self.config.send_timeout,
                    num_requests,
                    "dynamic gas estimation timed out, falling back to static heuristic"
                );
                self.gas.fallback_gas(num_requests)
            }
        }
    }

    async fn batch_publish_signatures(
        &self,
        pending: &Mutex<Vec<QueuedAction>>,
    ) -> anyhow::Result<()> {
        let Some((tx_hash, sign_ids)) = self.send_batch(pending).await? else {
            return Ok(());
        };
        let receipt = self
            .wait_for_transaction_receipt(tx_hash, &sign_ids)
            .await?;

        if !receipt.status() {
            tracing::error!(?sign_ids, ?tx_hash, "ethereum transaction failed");
            // deterministic rejection: the same batch would revert again
            return Err(anyhow::Error::new(RpcFailure::terminal(format!(
                "Ethereum transaction {tx_hash:#x} reverted"
            ))));
        }

        tracing::info!(
            num_requests = sign_ids.len(),
            ?sign_ids,
            ?tx_hash,
            "ethereum transaction published successfully"
        );
        Ok(())
    }
}

/// The batch failure's carrier, built once per batch: `anyhow::Error` can
/// cross only one oneshot, so each waiter gets a clone.
fn batch_failure(err: &anyhow::Error) -> RpcFailure {
    RpcFailure::from_chain(err).unwrap_or_else(|| RpcFailure::retryable(format!("{err:#}")))
}

/// One waiter's copy of the failed batch result.
fn batch_publish_error(failure: RpcFailure) -> anyhow::Error {
    anyhow::Error::new(failure).context("eth batch publish failed")
}

/// JSON-RPC message and HTTP status from an RPC error, regardless of
/// packaging: `ErrorResp` on HTTP 200, or a 4xx envelope (alloy keeps only
/// the raw body string — alloy-transport-http `reqwest_transport`).
fn rpc_error_parts(err: &AlloyTransportError) -> (Option<StatusCode>, String) {
    match err {
        AlloyRpcError::ErrorResp(payload) => (None, payload.message.to_string()),
        AlloyRpcError::Transport(TransportErrorKind::HttpError(http)) => {
            let message = serde_json::from_str::<serde_json::Value>(&http.body)
                .ok()
                .and_then(|body| {
                    body.get("error")?
                        .get("message")?
                        .as_str()
                        .map(str::to_owned)
                })
                .unwrap_or_else(|| http.body.clone());
            (StatusCode::from_u16(http.status).ok(), message)
        }
        _ => (None, err.to_string()),
    }
}

/// Mempool rejections (`nonce too low`, `replacement transaction
/// underpriced`) are recoverable — the retry refetches the nonce — so the
/// payload verdict overrides any 4xx envelope; other errors stay typed.
// TODO: `already known` maps to Ok once the tx lifecycle pins the tx hash.
fn send_error(err: ContractError) -> anyhow::Error {
    if let ContractError::TransportError(rpc) = &err {
        let (status, message) = rpc_error_parts(rpc);
        let lower = message.to_ascii_lowercase();
        if lower.contains("nonce too low") || lower.contains("replacement transaction underpriced")
        {
            return match status {
                Some(status) => {
                    RpcFailure::retryable_with_status(status, format!("RPC Error: {message}"))
                        .into()
                }
                None => RpcFailure::retryable(format!("RPC Error: {message}")).into(),
            };
        }
    }
    anyhow::Error::new(err)
}

/// Receipt polling is a read post-broadcast: non-classic statuses stay
/// retryable so a live tx isn't abandoned to failover; the duplicate-resend
/// risk on long polls belongs to the tx-lifecycle TODO.
fn receipt_poll_error(err: AlloyTransportError) -> anyhow::Error {
    let (status, message) = rpc_error_parts(&err);
    match status {
        Some(status) => RpcFailure::read_status(status, format!("RPC Error: {message}")).into(),
        None => anyhow::Error::new(err),
    }
}

#[async_trait::async_trait]
impl ChainPublisher for EthClient {
    async fn publish_signature(&self, action: &PublishAction) -> anyhow::Result<()> {
        let (done, result) = oneshot::channel();
        self.batch_tx
            .send(QueuedAction {
                action: action.clone(),
                done,
            })
            .await
            .map_err(|e| anyhow::anyhow!("eth: batch channel closed: {e}"))?;
        result
            .await
            .map_err(|_| anyhow::anyhow!("eth: batch task exited before publishing"))?
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::IndexerConfig;
    use alloy::primitives::{Address, B256, U256};
    use k256::{AffinePoint, Scalar};
    use mockito::{Matcher, Mock, Server};
    use mpc_chain_integration_core::NoopPublisherTelemetry;
    use mpc_chain_integration_core::utils::retry::{RetryConfig, is_retryable};
    use mpc_chain_integration_core::utils::test::make_publish_action;
    use mpc_primitives::{Chain, SignKind};
    use serde_json::json;
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn mock_publish_action(id: u8) -> PublishAction {
        make_publish_action(Chain::Ethereum, SignKind::Sign, SignId::new([id; 32]))
    }

    /// Queues a publish action for testing, returning the queued action and the oneshot receiver for the result.
    fn queue(action: PublishAction) -> (QueuedAction, oneshot::Receiver<anyhow::Result<()>>) {
        let (done, result) = oneshot::channel();
        (QueuedAction { action, done }, result)
    }

    /// Mocks the full happy-path publish pipeline: nonce fetch, tx send and a success receipt.
    /// Returns the send mock for hit-count assertions.
    async fn mock_publish_pipeline(
        server: &mut Server,
        tx_hash: B256,
        expected_sends: usize,
    ) -> Mock {
        server
            .mock("POST", "/")
            .match_body(Matcher::PartialJson(
                json!({"method": "eth_getTransactionCount"}),
            ))
            .with_status(200)
            .with_body(json!({"jsonrpc": "2.0", "id": 1, "result": "0x1"}).to_string())
            .expect_at_least(expected_sends)
            .create_async()
            .await;

        let send_mock = server
            .mock("POST", "/")
            .match_body(Matcher::PartialJson(
                json!({"method": "eth_sendRawTransaction"}),
            ))
            .with_status(200)
            .with_body(
                json!({"jsonrpc": "2.0", "id": 1, "result": format!("{tx_hash:#x}")}).to_string(),
            )
            .expect(expected_sends)
            .create_async()
            .await;

        server
            .mock("POST", "/")
            .match_body(Matcher::PartialJson(
                json!({"method": "eth_getTransactionReceipt"}),
            ))
            .with_status(200)
            .with_body(
                json!({
                    "jsonrpc": "2.0", "id": 1,
                    "result": mock_receipt_json(tx_hash, "0x1")
                })
                .to_string(),
            )
            .expect(expected_sends)
            .create_async()
            .await;

        send_mock
    }

    fn create_test_signature() -> mpc_primitives::Signature {
        mpc_primitives::Signature::new(AffinePoint::GENERATOR, Scalar::from(42u64), 1)
    }

    fn mock_config(url: &str) -> EthConfig {
        EthConfig {
            account_sk: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
                .parse()
                .unwrap(),
            execution_rpc_http_url: url.parse().unwrap(),
            contract_address: "1234567890123456789012345678901234567890".parse().unwrap(),
            network: crate::config::EthNetwork::Sepolia,
            rpc: Default::default(),
            gas: Default::default(),
            publisher: Default::default(),
            indexer: IndexerConfig::fast_polling(),
        }
    }

    fn mock_receipt_json(tx_hash: B256, status: &str) -> serde_json::Value {
        json!({
            "transactionHash": format!("{tx_hash:#x}"),
            "status": status,
            "blockHash": format!("{:#x}", B256::repeat_byte(0xbb)),
            "blockNumber": "0x2",
            "transactionIndex": "0x0",
            "from": format!("{:#x}", Address::ZERO),
            "to": format!("{:#x}", Address::ZERO),
            "gasUsed": "0x5208",
            "effectiveGasPrice": "0x3a29f0f8",
            "contractAddress": null,
            "logsBloom": format!("0x{}", "0".repeat(512)),
            "cumulativeGasUsed": "0x5208",
            "type": "0x2",
            "logs": []
        })
    }

    /// Alloy's FillProvider automatically queries the network to estimate gas and fees
    /// before submitting a transaction. We must mock these to prevent mockito from panicking.
    async fn mock_alloy_background_rpcs(server: &mut Server) {
        server
            .mock("POST", "/")
            .match_body(Matcher::PartialJson(json!({"method": "eth_chainId"})))
            .with_status(200)
            .with_body(json!({"jsonrpc": "2.0", "id": 1, "result": "0x1"}).to_string())
            .expect_at_least(0)
            .create_async()
            .await;

        server
            .mock("POST", "/")
            .match_body(Matcher::PartialJson(json!({"method": "eth_feeHistory"})))
            .with_status(200)
            .with_body(
                json!({
                    "jsonrpc": "2.0", "id": 1,
                    "result": {
                        "oldestBlock": "0x1",
                        "reward": [["0x1"]],
                        "baseFeePerGas": ["0x1", "0x1"],
                        "gasUsedRatio": [0.5]
                    }
                })
                .to_string(),
            )
            .expect_at_least(0)
            .create_async()
            .await;

        server
            .mock("POST", "/")
            .match_body(Matcher::PartialJson(
                json!({"method": "eth_getBlockByNumber"}),
            ))
            .with_status(200)
            .with_body(
                json!({
                    "jsonrpc": "2.0", "id": 1,
                    "result": {
                        "number": "0x1",
                        "baseFeePerGas": "0x1",
                        "timestamp": "0x1"
                    }
                })
                .to_string(),
            )
            .expect_at_least(0)
            .create_async()
            .await;

        server
            .mock("POST", "/")
            .match_body(Matcher::PartialJson(json!({"method": "eth_estimateGas"})))
            .with_status(200)
            .with_body(json!({"jsonrpc": "2.0", "id": 1, "result": "0x5208"}).to_string())
            .expect_at_least(0)
            .create_async()
            .await;

        server
            .mock("POST", "/")
            .match_body(Matcher::PartialJson(
                json!({"method": "eth_maxPriorityFeePerGas"}),
            ))
            .with_status(200)
            .with_body(json!({"jsonrpc": "2.0", "id": 1, "result": "0x1"}).to_string())
            .expect_at_least(0)
            .create_async()
            .await;
    }

    fn test_publisher(url: &str) -> BatchPublisher {
        BatchPublisher::new(
            &mock_config(url),
            Arc::new(NoopPublisherTelemetry),
            SharedBackoff::new(),
        )
    }

    fn single_pending(id: u8) -> Mutex<Vec<QueuedAction>> {
        Mutex::new(vec![queue(mock_publish_action(id)).0])
    }

    #[tokio::test]
    async fn publisher_429_engages_shared_backoff_gate() {
        let mut server = Server::new_async().await;
        mock_alloy_background_rpcs(&mut server).await;
        server
            .mock("POST", "/")
            .match_body(Matcher::PartialJson(
                json!({"method": "eth_getTransactionCount"}),
            ))
            // 1 initial + max_times(2) retries per op, 2 concurrent ops.
            // Ungated, all 6 would fire within ~25ms of local backoff.
            .expect(6)
            .with_status(429)
            .with_body("Too Many Requests")
            .create_async()
            .await;

        let mut cfg = mock_config(&server.url());
        cfg.publisher.send_retry = RetryConfig {
            min_delay: Duration::from_millis(1),
            max_delay: Duration::from_millis(5),
            max_times: 2,
            jitter: false,
        };
        let gate =
            SharedBackoff::with_cooldowns(Duration::from_millis(50), Duration::from_millis(200));
        let publisher = BatchPublisher::new(&cfg, Arc::new(NoopPublisherTelemetry), gate);

        let start = std::time::Instant::now();
        let batch1 = single_pending(1);
        let batch2 = single_pending(2);
        let (r1, r2) = tokio::join!(publisher.send_batch(&batch1), publisher.send_batch(&batch2));

        assert!(r1.is_err() && r2.is_err());
        assert!(format!("{:#}", r1.unwrap_err()).contains("429"));
        // The gate forces retries into separate >= 50ms cooldown windows.
        assert!(start.elapsed() >= Duration::from_millis(100));
    }

    #[test]
    fn test_signature_to_abi_conversion() {
        let mpc_sig = create_test_signature();
        let abi_sig: ChainSignatures::Signature = (&mpc_sig).into();

        assert_eq!(abi_sig.recoveryId, 1);
        assert_eq!(abi_sig.s, U256::from(42));
        assert_eq!(abi_sig.bigR.x, U256::from_be_slice(&mpc_sig.big_r.x()));
        assert_eq!(
            abi_sig.bigR.y,
            U256::from_be_slice(mpc_sig.big_r.to_encoded_point(false).y().unwrap())
        );
    }

    #[tokio::test]
    async fn test_wait_for_transaction_receipt_retries_on_null() {
        let mut server = Server::new_async().await;
        let tx_hash = B256::repeat_byte(0xcc);

        // First call returns null (pending in mempool)
        server
            .mock("POST", "/")
            .match_body(Matcher::PartialJson(
                json!({"method": "eth_getTransactionReceipt"}),
            ))
            .with_status(200)
            .with_body(json!({"jsonrpc": "2.0", "id": 1, "result": null}).to_string())
            .expect(1)
            .create_async()
            .await;

        // Second call returns reverted receipt
        server
            .mock("POST", "/")
            .match_body(Matcher::PartialJson(
                json!({"method": "eth_getTransactionReceipt"}),
            ))
            .with_status(200)
            .with_body(
                json!({
                    "jsonrpc": "2.0", "id": 2,
                    "result": mock_receipt_json(tx_hash, "0x0")
                })
                .to_string(),
            )
            .expect(1)
            .create_async()
            .await;

        let publisher = test_publisher(&server.url());
        let receipt = publisher
            .wait_for_transaction_receipt(tx_hash, &[SignId::new([2u8; 32])])
            .await
            .unwrap();

        // Assert it fetched successfully and caught the reverted status
        assert!(!receipt.status());
    }

    #[tokio::test]
    async fn receipt_poll_transient_4xx_is_retried() {
        let mut server = Server::new_async().await;
        let tx_hash = B256::repeat_byte(0xcd);

        // a live tx must survive a transient poll quirk
        server
            .mock("POST", "/")
            .match_body(Matcher::PartialJson(
                json!({"method": "eth_getTransactionReceipt"}),
            ))
            .with_status(409)
            .with_body(
                json!({
                    "jsonrpc": "2.0", "id": 1,
                    "error": {"code": -32000, "message": "conflict"}
                })
                .to_string(),
            )
            .expect(1)
            .create_async()
            .await;
        server
            .mock("POST", "/")
            .match_body(Matcher::PartialJson(
                json!({"method": "eth_getTransactionReceipt"}),
            ))
            .with_status(200)
            .with_body(
                json!({
                    "jsonrpc": "2.0", "id": 1,
                    "result": mock_receipt_json(tx_hash, "0x1")
                })
                .to_string(),
            )
            .expect(1)
            .create_async()
            .await;

        let mut publisher = test_publisher(&server.url());
        publisher.config.receipt_retry = RetryConfig {
            min_delay: Duration::from_millis(1),
            max_delay: Duration::from_millis(5),
            max_times: 2,
            jitter: false,
        };

        let receipt = publisher
            .wait_for_transaction_receipt(tx_hash, &[SignId::new([5u8; 32])])
            .await
            .unwrap_or_else(|err| {
                panic!("transient 409 must not abandon the receipt poll: {err:#}")
            });
        assert!(receipt.status());
    }

    #[tokio::test]
    async fn receipt_poll_404_fails_fast() {
        let mut server = Server::new_async().await;
        let tx_hash = B256::repeat_byte(0xce);

        // the read partition's terminal arm: classic client errors are not
        // poll quirks — the transient arm is pinned above
        let not_found = server
            .mock("POST", "/")
            .match_body(Matcher::PartialJson(
                json!({"method": "eth_getTransactionReceipt"}),
            ))
            .with_status(404)
            .with_body("not found")
            .expect(1)
            .create_async()
            .await;

        let mut publisher = test_publisher(&server.url());
        publisher.config.receipt_retry = RetryConfig {
            min_delay: Duration::from_millis(1),
            max_delay: Duration::from_millis(5),
            max_times: 2,
            jitter: false,
        };

        let err = publisher
            .wait_for_transaction_receipt(tx_hash, &[SignId::new([5u8; 32])])
            .await
            .expect_err("404 must fail the receipt poll");
        assert!(!is_retryable(&err), "{err:#}");
        not_found.assert_async().await;
    }

    #[tokio::test]
    async fn nonce_fetch_409_fails_fast() {
        let mut server = Server::new_async().await;
        mock_alloy_background_rpcs(&mut server).await;

        // pre-broadcast: terminal is intended, failover covers delivery
        server
            .mock("POST", "/")
            .match_body(Matcher::PartialJson(
                json!({"method": "eth_getTransactionCount"}),
            ))
            .with_status(409)
            .with_body("conflict")
            .expect(1)
            .create_async()
            .await;
        server
            .mock("POST", "/")
            .match_body(Matcher::PartialJson(
                json!({"method": "eth_sendRawTransaction"}),
            ))
            .expect(0)
            .create_async()
            .await;

        let mut publisher = test_publisher(&server.url());
        publisher.config.send_retry = RetryConfig {
            min_delay: Duration::from_millis(1),
            max_delay: Duration::from_millis(5),
            max_times: 2,
            jitter: false,
        };

        let err = publisher
            .send_batch(&single_pending(6))
            .await
            .expect_err("nonce fetch must fail");
        assert!(!is_retryable(&err), "{err:#}");
    }

    #[tokio::test]
    async fn test_send_eth_responses_refetches_nonce_on_retry() {
        let mut server = Server::new_async().await;
        mock_alloy_background_rpcs(&mut server).await;

        // Mock the nonce fetch.
        // We use expect_at_least(2) to prove the retry mechanism successfully fires and refetches.
        let nonce_mock = server
            .mock("POST", "/")
            .match_body(Matcher::PartialJson(
                json!({"method": "eth_getTransactionCount"}),
            ))
            .with_status(200)
            .with_body(json!({"jsonrpc": "2.0", "id": 1, "result": "0x1"}).to_string())
            .expect_at_least(2)
            .create_async()
            .await;

        // Mock the transaction send failing every time
        let send_mock = server.mock("POST", "/")
            .match_body(Matcher::PartialJson(json!({"method": "eth_sendRawTransaction"})))
            .with_status(200)
            .with_body(json!({"jsonrpc": "2.0", "id": 1, "error": {"code": -32000, "message": "mock error"}}).to_string())
            .expect_at_least(2)
            .create_async().await;

        let publisher = test_publisher(&server.url());

        // Attempt to send
        let result = publisher.send_batch(&single_pending(3)).await;

        // Verify it failed completely
        assert!(result.is_err());

        // Assert that `eth_getTransactionCount` was called multiple times.
        nonce_mock.assert_async().await;
        send_mock.assert_async().await;
    }

    fn http_wrapped_send_error(status: u16, message: &str) -> anyhow::Error {
        let body = json!({"error": {"code": -32000, "message": message}}).to_string();
        send_error(ContractError::TransportError(AlloyRpcError::Transport(
            TransportErrorKind::HttpError(alloy::transports::HttpError { status, body }),
        )))
    }

    #[test]
    fn mempool_rejections_override_their_4xx_envelope() {
        for status in [400u16, 429] {
            for message in ["nonce too low", "replacement transaction underpriced"] {
                let err = http_wrapped_send_error(status, message);
                assert!(is_retryable(&err), "{message} on {status}: {err:#}");
            }
        }
    }

    #[test]
    fn unrecognized_4xx_send_payloads_stay_terminal() {
        // 400 is in the string fallback's terminal list; the others would
        // silently default to retryable if the typed status were lost
        for status in [400u16, 409, 410, 413, 422] {
            let err = http_wrapped_send_error(status, "invalid sender");
            assert!(!is_retryable(&err), "{status}: {err:#}");
        }
    }

    #[test]
    fn batch_publish_error_preserves_typed_statuses_across_the_oneshot() {
        // A typed 4xx with no `RpcFailure` carrier (e.g. an unrecognized
        // 409 send rejection) must stay terminal after the fan-out — the
        // node's unbounded publish loop reads exactly this error.
        let err = http_wrapped_send_error(409, "conflict").context("exhausted after 1 attempts");
        assert!(
            !is_retryable(&batch_publish_error(batch_failure(&err))),
            "{err:#}"
        );

        // throttles keep engaging the gate through the fan-out
        let err = http_wrapped_send_error(429, "slow down").context("exhausted after 3 attempts");
        let out = batch_publish_error(batch_failure(&err));
        assert!(is_retryable(&out), "{err:#}");
        assert!(SharedBackoff::new().engage_if_throttled(&out).is_some());

        // signal-less errors: explicit retryable verdict — a standalone "429"
        // in an id must not engage the gate
        let err = anyhow::anyhow!("route to upstream node-429 reset")
            .context("exhausted after 3 attempts");
        let out = batch_publish_error(batch_failure(&err));
        assert!(is_retryable(&out), "{err:#}");
        assert!(SharedBackoff::new().engage_if_throttled(&out).is_none());
    }

    #[tokio::test]
    async fn send_retries_nonce_too_low_regardless_of_envelope() {
        // Some providers wrap JSON-RPC errors in a 4xx instead of 200 —
        // the payload decides, not the envelope.
        for (case, status) in [("4xx envelope", 400u16), ("200 error body", 200)] {
            let mut server = Server::new_async().await;
            mock_alloy_background_rpcs(&mut server).await;

            // refetched per send attempt
            server
                .mock("POST", "/")
                .match_body(Matcher::PartialJson(
                    json!({"method": "eth_getTransactionCount"}),
                ))
                .with_status(200)
                .with_body(json!({"jsonrpc": "2.0", "id": 1, "result": "0x1"}).to_string())
                .expect_at_least(2)
                .create_async()
                .await;

            let tx_hash = B256::repeat_byte(0x31);
            // rejection first (mockito prefers the first mock still missing hits)
            server
                .mock("POST", "/")
                .match_body(Matcher::PartialJson(
                    json!({"method": "eth_sendRawTransaction"}),
                ))
                .with_status(status as usize)
                .with_body(
                    json!({
                        "jsonrpc": "2.0", "id": 1,
                        "error": {"code": -32000, "message": "nonce too low"}
                    })
                    .to_string(),
                )
                .expect(1)
                .create_async()
                .await;
            server
                .mock("POST", "/")
                .match_body(Matcher::PartialJson(
                    json!({"method": "eth_sendRawTransaction"}),
                ))
                .with_status(200)
                .with_body(
                    json!({"jsonrpc": "2.0", "id": 1, "result": format!("{tx_hash:#x}")})
                        .to_string(),
                )
                .expect(1)
                .create_async()
                .await;

            let publisher = test_publisher(&server.url());
            let (hash, _) = publisher
                .send_batch(&single_pending(9))
                .await
                .unwrap_or_else(|err| panic!("{case}: {err:#}"))
                .expect("action is still awaited");
            assert_eq!(hash, tx_hash, "{case}");
        }
    }

    #[tokio::test]
    async fn test_execute_publish_fails_on_reverted_tx() {
        let mut server = Server::new_async().await;
        let tx_hash = B256::repeat_byte(0xaa);
        mock_alloy_background_rpcs(&mut server).await;

        server
            .mock("POST", "/")
            .match_body(Matcher::PartialJson(
                json!({"method": "eth_getTransactionCount"}),
            ))
            .with_status(200)
            .with_body(json!({"jsonrpc": "2.0", "id": 1, "result": "0x1"}).to_string())
            .create_async()
            .await;

        // Mock send succeeding
        server
            .mock("POST", "/")
            .match_body(Matcher::PartialJson(
                json!({"method": "eth_sendRawTransaction"}),
            ))
            .with_status(200)
            .with_body(
                json!({"jsonrpc": "2.0", "id": 1, "result": format!("{tx_hash:#x}")}).to_string(),
            )
            .create_async()
            .await;

        // Mock receipt showing a reverted transaction (status: "0x0")
        server
            .mock("POST", "/")
            .match_body(Matcher::PartialJson(
                json!({"method": "eth_getTransactionReceipt"}),
            ))
            .with_status(200)
            .with_body(
                json!({
                    "jsonrpc": "2.0", "id": 1,
                    "result": mock_receipt_json(tx_hash, "0x0")
                })
                .to_string(),
            )
            .create_async()
            .await;

        let publisher = test_publisher(&server.url());

        // Execute the full publish pipeline
        let result = publisher.batch_publish_signatures(&single_pending(4)).await;

        // It should return Err(()) because the receipt status was 0x0
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn reverted_batch_is_terminal_and_not_retried() {
        let mut server = Server::new_async().await;
        let tx_hash = B256::repeat_byte(0x25);
        mock_alloy_background_rpcs(&mut server).await;

        // Nonce, send, and receipt each hit exactly once: the batch retry
        // budget must not re-send a deterministically reverting tx.
        server
            .mock("POST", "/")
            .match_body(Matcher::PartialJson(
                json!({"method": "eth_getTransactionCount"}),
            ))
            .with_status(200)
            .with_body(json!({"jsonrpc": "2.0", "id": 1, "result": "0x1"}).to_string())
            .expect(1)
            .create_async()
            .await;
        let send_mock = server
            .mock("POST", "/")
            .match_body(Matcher::PartialJson(
                json!({"method": "eth_sendRawTransaction"}),
            ))
            .with_status(200)
            .with_body(
                json!({"jsonrpc": "2.0", "id": 1, "result": format!("{tx_hash:#x}")}).to_string(),
            )
            .expect(1)
            .create_async()
            .await;
        server
            .mock("POST", "/")
            .match_body(Matcher::PartialJson(
                json!({"method": "eth_getTransactionReceipt"}),
            ))
            .with_status(200)
            .with_body(
                json!({
                    "jsonrpc": "2.0", "id": 1,
                    "result": mock_receipt_json(tx_hash, "0x0")
                })
                .to_string(),
            )
            .expect(1)
            .create_async()
            .await;

        let mut batcher = test_publisher(&server.url());
        batcher.config.max_batch_size = 1;
        batcher.config.batch_publish_retry = RetryConfig {
            min_delay: Duration::from_millis(1),
            max_delay: Duration::from_millis(5),
            max_times: 2,
            jitter: false,
        };

        let (tx, rx) = mpsc::channel(64);
        tokio::spawn(batcher.run_batch_respond(rx));
        let (queued, result) = queue(mock_publish_action(7));
        tx.send(queued).await.unwrap();

        let err = result.await.unwrap().expect_err("reverted batch must fail");
        // The verdict crosses the oneshot intact, so the node's publish loop
        // stops instead of retrying forever.
        assert!(!is_retryable(&err), "revoked-tx must be terminal: {err:#}");
        assert!(format!("{err:#}").contains("reverted"));
        send_mock.assert_async().await;
    }

    #[tokio::test]
    async fn exhausted_throttle_stays_retryable_at_the_waiter() {
        let mut server = Server::new_async().await;
        mock_alloy_background_rpcs(&mut server).await;

        server
            .mock("POST", "/")
            .match_body(Matcher::PartialJson(
                json!({"method": "eth_getTransactionCount"}),
            ))
            .with_status(200)
            .with_body(json!({"jsonrpc": "2.0", "id": 1, "result": "0x1"}).to_string())
            .expect_at_least(1)
            .create_async()
            .await;
        // persistent 429: the send loop exhausts, the batch budget is spent
        let send_mock = server
            .mock("POST", "/")
            .match_body(Matcher::PartialJson(
                json!({"method": "eth_sendRawTransaction"}),
            ))
            .with_status(429)
            .with_body("Too Many Requests")
            .expect(3)
            .create_async()
            .await;

        let mut cfg = mock_config(&server.url());
        cfg.publisher.send_retry = RetryConfig {
            min_delay: Duration::from_millis(1),
            max_delay: Duration::from_millis(2),
            max_times: 2,
            jitter: false,
        };
        cfg.publisher.batch_publish_retry = RetryConfig {
            min_delay: Duration::from_millis(1),
            max_delay: Duration::from_millis(2),
            max_times: 0,
            jitter: false,
        };
        let gate =
            SharedBackoff::with_cooldowns(Duration::from_millis(50), Duration::from_millis(200));
        let mut batcher = BatchPublisher::new(&cfg, Arc::new(NoopPublisherTelemetry), gate.clone());
        batcher.config.max_batch_size = 1;

        let (tx, rx) = mpsc::channel(64);
        tokio::spawn(batcher.run_batch_respond(rx));
        let (queued, result) = queue(mock_publish_action(8));
        tx.send(queued).await.unwrap();

        let err = result
            .await
            .unwrap()
            .expect_err("throttled batch must fail");
        // liveness at the node loop: an exhausted throttle stays retryable
        assert!(is_retryable(&err), "{err:#}");
        assert!(gate.remaining() > Duration::ZERO, "gate must engage");
        send_mock.assert_async().await;
    }

    #[tokio::test]
    async fn typed_409_send_rejection_is_terminal_through_the_pipeline() {
        let mut server = Server::new_async().await;
        mock_alloy_background_rpcs(&mut server).await;

        server
            .mock("POST", "/")
            .match_body(Matcher::PartialJson(
                json!({"method": "eth_getTransactionCount"}),
            ))
            .with_status(200)
            .with_body(json!({"jsonrpc": "2.0", "id": 1, "result": "0x1"}).to_string())
            .expect_at_least(1)
            .create_async()
            .await;
        // a 4xx with no mempool payload: terminal by status, no carrier
        let send_mock = server
            .mock("POST", "/")
            .match_body(Matcher::PartialJson(
                json!({"method": "eth_sendRawTransaction"}),
            ))
            .with_status(409)
            .with_body(
                json!({
                    "jsonrpc": "2.0", "id": 1,
                    "error": {"code": -32000, "message": "conflict"}
                })
                .to_string(),
            )
            .expect(1)
            .create_async()
            .await;

        // generous budgets: expect(1) pins terminality, not budget exhaustion
        let fast = RetryConfig {
            min_delay: Duration::from_millis(1),
            max_delay: Duration::from_millis(2),
            max_times: 2,
            jitter: false,
        };
        let mut batcher = test_publisher(&server.url());
        batcher.config.max_batch_size = 1;
        batcher.config.send_retry = fast;
        batcher.config.batch_publish_retry = fast;

        let (tx, rx) = mpsc::channel(64);
        tokio::spawn(batcher.run_batch_respond(rx));
        let (queued, result) = queue(mock_publish_action(9));
        tx.send(queued).await.unwrap();

        let err = result
            .await
            .unwrap()
            .expect_err("conflicted batch must fail");
        assert!(!is_retryable(&err), "409 must stay terminal: {err:#}");
        send_mock.assert_async().await;
    }

    #[tokio::test]
    async fn test_execute_publish_success() {
        let mut server = Server::new_async().await;
        let tx_hash = B256::repeat_byte(0x77);
        mock_alloy_background_rpcs(&mut server).await;

        server
            .mock("POST", "/")
            .match_body(Matcher::PartialJson(
                json!({"method": "eth_getTransactionCount"}),
            ))
            .with_status(200)
            .with_body(json!({"jsonrpc": "2.0", "id": 1, "result": "0x1"}).to_string())
            .create_async()
            .await;

        server
            .mock("POST", "/")
            .match_body(Matcher::PartialJson(
                json!({"method": "eth_sendRawTransaction"}),
            ))
            .with_status(200)
            .with_body(
                json!({"jsonrpc": "2.0", "id": 1, "result": format!("{tx_hash:#x}")}).to_string(),
            )
            .create_async()
            .await;

        // Mock the receipt confirming the transaction was mined successfully (status: "0x1")
        server
            .mock("POST", "/")
            .match_body(Matcher::PartialJson(
                json!({"method": "eth_getTransactionReceipt"}),
            ))
            .with_status(200)
            .with_body(
                json!({
                    "jsonrpc": "2.0", "id": 1,
                    "result": mock_receipt_json(tx_hash, "0x1")
                })
                .to_string(),
            )
            .create_async()
            .await;

        let publisher = test_publisher(&server.url());

        let result = publisher.batch_publish_signatures(&single_pending(5)).await;

        // Assert the happy path returns Ok
        assert!(
            result.is_ok(),
            "The happy path should complete successfully"
        );
    }

    #[tokio::test]
    async fn test_estimate_batch_gas_uses_dynamic_estimate_with_buffer() {
        let mut server = Server::new_async().await;
        mock_alloy_background_rpcs(&mut server).await;

        // Node reports 500_000 gas for the `respond` call.
        server
            .mock("POST", "/")
            .match_body(Matcher::PartialJson(json!({"method": "eth_estimateGas"})))
            .with_status(200)
            .with_body(json!({"jsonrpc": "2.0", "id": 1, "result": "0x7a120"}).to_string())
            .expect(1)
            .create_async()
            .await;

        let publisher = test_publisher(&server.url());

        // 500_000 * 12 / 10 == 600_000
        let gas = publisher.estimate_batch_gas(&[], 1).await;
        assert_eq!(gas, 600_000);
    }

    #[tokio::test]
    async fn test_estimate_batch_gas_clamps_to_base_limit() {
        let mut server = Server::new_async().await;
        mock_alloy_background_rpcs(&mut server).await;

        // A suspiciously tiny estimate (well below the configured base gas limit) should be
        // lifted to the base limit so the tx is never under-funded.
        server
            .mock("POST", "/")
            .match_body(Matcher::PartialJson(json!({"method": "eth_estimateGas"})))
            .with_status(200)
            .with_body(json!({"jsonrpc": "2.0", "id": 1, "result": "0x1"}).to_string())
            .expect(1)
            .create_async()
            .await;

        let publisher = test_publisher(&server.url());

        let gas = publisher.estimate_batch_gas(&[], 1).await;
        assert_eq!(gas, GasConfig::default().base_gas_limit);
    }

    #[tokio::test]
    async fn test_estimate_batch_gas_falls_back_on_estimation_error() {
        let mut server = Server::new_async().await;
        mock_alloy_background_rpcs(&mut server).await;

        // Node rejects the estimate (e.g. contract would revert).
        server
            .mock("POST", "/")
            .match_body(Matcher::PartialJson(json!({"method": "eth_estimateGas"})))
            .with_status(200)
            .with_body(
                json!({
                    "jsonrpc": "2.0", "id": 1,
                    "error": {"code": -32000, "message": "execution reverted"}
                })
                .to_string(),
            )
            .expect(1)
            .create_async()
            .await;

        let publisher = test_publisher(&server.url());

        // 3 requests -> static heuristic = max(40_000, 20_000 * 3) = 60_000.
        let gas = publisher.estimate_batch_gas(&[], 3).await;
        assert_eq!(gas, 60_000);
    }

    #[tokio::test]
    async fn test_run_batch_respond_flushes_full_batches_immediately() {
        let mut server = Server::new_async().await;
        let tx_hash = B256::repeat_byte(0x21);
        mock_alloy_background_rpcs(&mut server).await;
        let send_mock = mock_publish_pipeline(&mut server, tx_hash, 2).await;

        let mut batcher = test_publisher(&server.url());
        batcher.config.max_batch_size = 10;
        // Disable the interval so only batch-fullness triggers a flush.
        batcher.config.batch_flush_interval = Duration::from_secs(3600);

        let (tx, rx) = mpsc::channel(64);
        tokio::spawn(batcher.run_batch_respond(rx));

        // 20 actions: two full batches must be published without waiting on the interval.
        let mut results = Vec::with_capacity(20);
        for i in 0u8..20 {
            let (queued, result) = queue(mock_publish_action(i));
            tx.send(queued).await.unwrap();
            results.push(result);
        }

        for result in results {
            result.await.unwrap().expect("batch publish succeeds");
        }
        send_mock.assert_async().await;
    }

    #[tokio::test]
    async fn test_run_batch_respond_flushes_partial_batch_after_interval() {
        let mut server = Server::new_async().await;
        let tx_hash = B256::repeat_byte(0x22);
        mock_alloy_background_rpcs(&mut server).await;
        let send_mock = mock_publish_pipeline(&mut server, tx_hash, 1).await;

        let mut batcher = test_publisher(&server.url());
        batcher.config.max_batch_size = 10;
        batcher.config.batch_flush_interval = Duration::from_millis(200);

        let (tx, rx) = mpsc::channel(64);
        tokio::spawn(batcher.run_batch_respond(rx));

        // Fewer actions than a full batch: must still flush once the interval elapses.
        let mut results = Vec::with_capacity(3);
        for i in 0u8..3 {
            let (queued, result) = queue(mock_publish_action(i));
            tx.send(queued).await.unwrap();
            results.push(result);
        }

        for result in results {
            result.await.unwrap().expect("batch publish succeeds");
        }
        send_mock.assert_async().await;
    }

    #[tokio::test]
    async fn test_run_batch_respond_flushes_on_channel_close() {
        let mut server = Server::new_async().await;
        let tx_hash = B256::repeat_byte(0x23);
        mock_alloy_background_rpcs(&mut server).await;
        let send_mock = mock_publish_pipeline(&mut server, tx_hash, 1).await;

        let mut batcher = test_publisher(&server.url());
        batcher.config.max_batch_size = 10;
        // Interval longer than the test: only the channel close may trigger the flush.
        batcher.config.batch_flush_interval = Duration::from_secs(3600);

        let (tx, rx) = mpsc::channel(64);
        tokio::spawn(batcher.run_batch_respond(rx));

        let (queued, result) = queue(mock_publish_action(1));
        tx.send(queued).await.unwrap();
        // Drop the only sender: the channel closes, so the loop must flush the
        // leftover batch and exit.
        drop(tx);

        result.await.unwrap().expect("final flush succeeds");
        send_mock.assert_async().await;
    }

    #[tokio::test]
    async fn test_run_batch_respond_reports_failure_to_waiters() {
        let mut server = Server::new_async().await;
        mock_alloy_background_rpcs(&mut server).await;

        server
            .mock("POST", "/")
            .match_body(Matcher::PartialJson(
                json!({"method": "eth_getTransactionCount"}),
            ))
            .with_status(200)
            .with_body(json!({"jsonrpc": "2.0", "id": 1, "result": "0x1"}).to_string())
            .expect_at_least(1)
            .create_async()
            .await;

        server
            .mock("POST", "/")
            .match_body(Matcher::PartialJson(
                json!({"method": "eth_sendRawTransaction"}),
            ))
            .with_status(200)
            .with_body(
                json!({"jsonrpc": "2.0", "id": 1, "error": {"code": -32000, "message": "mock error"}})
                    .to_string(),
            )
            .expect_at_least(1)
            .create_async()
            .await;

        let mut batcher = test_publisher(&server.url());
        batcher.config.max_batch_size = 10;
        batcher.config.batch_flush_interval = Duration::from_millis(50);
        batcher.config.send_retry = RetryConfig {
            min_delay: Duration::from_millis(1),
            max_delay: Duration::from_millis(2),
            max_times: 1,
            jitter: false,
        };
        // Isolate waiter reporting: no publisher-side batch retries here.
        batcher.config.batch_publish_retry = RetryConfig {
            min_delay: Duration::from_millis(1),
            max_delay: Duration::from_millis(2),
            max_times: 0,
            jitter: false,
        };

        let (tx, rx) = mpsc::channel(64);
        tokio::spawn(batcher.run_batch_respond(rx));

        let (queued, result) = queue(mock_publish_action(9));
        tx.send(queued).await.unwrap();

        let err = result.await.unwrap().expect_err("batch publish must fail");
        assert!(format!("{err:#}").contains("mock error"), "got: {err:#}");
    }

    #[tokio::test]
    async fn test_failed_batch_retries_as_one_unit() {
        let mut server = Server::new_async().await;
        mock_alloy_background_rpcs(&mut server).await;
        let tx_hash = B256::repeat_byte(0x31);

        server
            .mock("POST", "/")
            .match_body(Matcher::PartialJson(
                json!({"method": "eth_getTransactionCount"}),
            ))
            .with_status(200)
            .with_body(json!({"jsonrpc": "2.0", "id": 1, "result": "0x1"}).to_string())
            .expect_at_least(1)
            .create_async()
            .await;

        // First send fails transiently, the retry succeeds: the whole batch must
        // be retried as ONE tx carrying all responses, not scattered per action.
        let sends = Arc::new(AtomicUsize::new(0));
        let counter = sends.clone();
        server
            .mock("POST", "/")
            .match_body(Matcher::PartialJson(
                json!({"method": "eth_sendRawTransaction"}),
            ))
            .with_status(200)
            .with_body_from_request(move |_| {
                if counter.fetch_add(1, Ordering::SeqCst) == 0 {
                    json!({"jsonrpc": "2.0", "id": 1, "error": {"code": -32000, "message": "transient"}})
                        .to_string()
                        .into_bytes()
                } else {
                    json!({"jsonrpc": "2.0", "id": 1, "result": format!("{tx_hash:#x}")})
                        .to_string()
                        .into_bytes()
                }
            })
            .expect(2)
            .create_async()
            .await;

        server
            .mock("POST", "/")
            .match_body(Matcher::PartialJson(
                json!({"method": "eth_getTransactionReceipt"}),
            ))
            .with_status(200)
            .with_body(
                json!({"jsonrpc": "2.0", "id": 1, "result": mock_receipt_json(tx_hash, "0x1")})
                    .to_string(),
            )
            .expect(1)
            .create_async()
            .await;

        let mut batcher = test_publisher(&server.url());
        batcher.config.max_batch_size = 10;
        batcher.config.batch_flush_interval = Duration::from_millis(50);
        batcher.config.send_retry = RetryConfig {
            min_delay: Duration::from_millis(1),
            max_delay: Duration::from_millis(2),
            max_times: 0,
            jitter: false,
        };
        batcher.config.batch_publish_retry = RetryConfig {
            min_delay: Duration::from_millis(1),
            max_delay: Duration::from_millis(2),
            max_times: 1,
            jitter: false,
        };

        let (tx, rx) = mpsc::channel(64);
        tokio::spawn(batcher.run_batch_respond(rx));

        let mut results = Vec::with_capacity(3);
        for i in 0u8..3 {
            let (queued, result) = queue(mock_publish_action(i));
            tx.send(queued).await.unwrap();
            results.push(result);
        }

        for result in results {
            result.await.unwrap().expect("batch succeeds on retry");
        }
        // 1 failed send + 1 successful send: all 3 responses shared one tx.
        assert_eq!(sends.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn execute_batch_publish_skips_actions_no_longer_awaited() {
        struct NeverAwaited;

        #[async_trait::async_trait]
        impl ResponseAwaiter for NeverAwaited {
            async fn still_awaited(&self, _action: &PublishAction) -> anyhow::Result<bool> {
                Ok(false)
            }
        }

        // Port 1 is unreachable: if execute_batch_publish tried any RPC call it would fail.
        let mut batcher = test_publisher("http://127.0.0.1:1");
        batcher.awaiter = Arc::new(NeverAwaited);

        let (q1, r1) = queue(mock_publish_action(1));
        let (q2, r2) = queue(mock_publish_action(2));
        batcher.execute_batch_publish(vec![q1, q2]).await;

        r1.await
            .unwrap()
            .expect("unawaited action resolves cleanly");
        r2.await
            .unwrap()
            .expect("unawaited action resolves cleanly");
    }

    #[derive(Default)]
    struct RecordingTelemetry {
        published: Mutex<Vec<SignId>>,
    }

    impl PublisherTelemetry for RecordingTelemetry {
        fn record_publish_metrics(&self, action: &PublishAction) {
            self.published.lock().unwrap().push(action.request.id);
        }
    }

    struct ScriptedBatchAwaiter {
        answers:
            Mutex<std::collections::HashMap<u8, std::collections::VecDeque<anyhow::Result<bool>>>>,
    }

    impl ScriptedBatchAwaiter {
        fn new(script: impl IntoIterator<Item = (u8, Vec<anyhow::Result<bool>>)>) -> Self {
            Self {
                answers: Mutex::new(
                    script
                        .into_iter()
                        .map(|(id, seq)| (id, seq.into()))
                        .collect(),
                ),
            }
        }
    }

    #[async_trait::async_trait]
    impl ResponseAwaiter for ScriptedBatchAwaiter {
        async fn still_awaited(&self, action: &PublishAction) -> anyhow::Result<bool> {
            let id = action.request.id.request_id[0];
            self.answers
                .lock()
                .unwrap()
                .get_mut(&id)
                .and_then(|seq| seq.pop_front())
                .unwrap_or_else(|| panic!("unexpected still_awaited call for action {id}"))
        }
    }

    fn fast_retry(max_times: usize) -> RetryConfig {
        RetryConfig {
            min_delay: Duration::from_millis(1),
            max_delay: Duration::from_millis(2),
            max_times,
            jitter: false,
        }
    }

    async fn mock_nonce(server: &mut Server, expected: usize) {
        server
            .mock("POST", "/")
            .match_body(Matcher::PartialJson(
                json!({"method": "eth_getTransactionCount"}),
            ))
            .with_status(200)
            .with_body(json!({"jsonrpc": "2.0", "id": 1, "result": "0x1"}).to_string())
            .expect(expected)
            .create_async()
            .await;
    }

    async fn mock_scripted_sends(
        server: &mut Server,
        replies: Vec<Result<B256, &'static str>>,
    ) -> (mockito::Mock, Arc<Mutex<Vec<String>>>) {
        let expected = replies.len();
        let queue = Mutex::new(std::collections::VecDeque::from(replies));
        let raw_bodies = Arc::new(Mutex::new(Vec::new()));
        let captured = raw_bodies.clone();
        let mock = server
            .mock("POST", "/")
            .match_body(Matcher::PartialJson(
                json!({"method": "eth_sendRawTransaction"}),
            ))
            .with_status(200)
            .with_body_from_request(move |req| {
                captured
                    .lock()
                    .unwrap()
                    .push(String::from_utf8_lossy(req.body().unwrap()).into_owned());
                match queue
                    .lock()
                    .unwrap()
                    .pop_front()
                    .expect("unexpected eth_sendRawTransaction")
                {
                    Ok(hash) => json!({"jsonrpc": "2.0", "id": 1, "result": format!("{hash:#x}")}),
                    Err(msg) => {
                        json!({"jsonrpc": "2.0", "id": 1, "error": {"code": -32000, "message": msg}})
                    }
                }
                .to_string()
                .into_bytes()
            })
            .expect(expected)
            .create_async()
            .await;
        (mock, raw_bodies)
    }

    async fn mock_scripted_receipts(server: &mut Server, receipts: Vec<Option<B256>>) {
        let expected = receipts.len();
        let queue = Mutex::new(std::collections::VecDeque::from(receipts));
        server
            .mock("POST", "/")
            .match_body(Matcher::PartialJson(
                json!({"method": "eth_getTransactionReceipt"}),
            ))
            .with_status(200)
            .with_body_from_request(move |_| {
                let result = queue
                    .lock()
                    .unwrap()
                    .pop_front()
                    .expect("unexpected eth_getTransactionReceipt")
                    .map(|hash| mock_receipt_json(hash, "0x1"));
                json!({"jsonrpc": "2.0", "id": 1, "result": result})
                    .to_string()
                    .into_bytes()
            })
            .expect(expected)
            .create_async()
            .await;
    }

    #[derive(Debug)]
    struct HeldError;

    impl std::fmt::Display for HeldError {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("source chain not caught up")
        }
    }

    impl std::error::Error for HeldError {}

    #[tokio::test]
    async fn execute_batch_publish_filters_mixed_awaiter_verdicts() {
        let mut server = Server::new_async().await;
        mock_alloy_background_rpcs(&mut server).await;
        let tx_hash = B256::repeat_byte(0xcd);
        mock_nonce(&mut server, 1).await;
        let (send_mock, raw_bodies) = mock_scripted_sends(&mut server, vec![Ok(tx_hash)]).await;
        mock_scripted_receipts(&mut server, vec![Some(tx_hash)]).await;

        let telemetry = Arc::new(RecordingTelemetry::default());
        let awaiter = Arc::new(ScriptedBatchAwaiter::new([
            (1, vec![Ok(false)]),
            (2, vec![Err(HeldError.into())]),
            (3, vec![Ok(true)]),
        ]));
        let batcher = BatchPublisher::new_with_awaiter(
            &mock_config(&server.url()),
            telemetry.clone(),
            SharedBackoff::new(),
            awaiter,
        );

        let (q1, r1) = queue(mock_publish_action(1));
        let (q2, r2) = queue(mock_publish_action(2));
        let (q3, r3) = queue(mock_publish_action(3));
        batcher.execute_batch_publish(vec![q1, q2, q3]).await;

        r1.await
            .unwrap()
            .expect("already-answered action resolves Ok");
        let held_err = r2
            .await
            .unwrap()
            .expect_err("awaiter error must propagate to caller");
        assert!(
            held_err.chain().any(|cause| cause.is::<HeldError>()),
            "typed awaiter error must survive channel delivery: {held_err:#}"
        );
        r3.await
            .unwrap()
            .expect("still-awaited action publishes cleanly");

        send_mock.assert_async().await;
        assert_eq!(
            *telemetry.published.lock().unwrap(),
            vec![SignId::new([3u8; 32])],
            "metrics must only record the action actually published"
        );
        let bodies = raw_bodies.lock().unwrap();
        assert_eq!(bodies.len(), 1);
        assert!(bodies[0].contains(&hex::encode([3u8; 32])));
        assert!(!bodies[0].contains(&hex::encode([1u8; 32])));
        assert!(!bodies[0].contains(&hex::encode([2u8; 32])));
    }

    #[tokio::test]
    async fn send_retry_prunes_actions_answered_during_backoff() {
        let mut server = Server::new_async().await;
        mock_alloy_background_rpcs(&mut server).await;
        let tx_hash = B256::repeat_byte(0x41);
        mock_nonce(&mut server, 2).await;
        let (send_mock, raw_bodies) =
            mock_scripted_sends(&mut server, vec![Err("transient"), Ok(tx_hash)]).await;
        mock_scripted_receipts(&mut server, vec![Some(tx_hash)]).await;

        let telemetry = Arc::new(RecordingTelemetry::default());
        let awaiter = Arc::new(ScriptedBatchAwaiter::new([
            (0xaa, vec![Ok(true), Ok(false)]),
            (0xbb, vec![Ok(true), Ok(true)]),
        ]));
        let mut cfg = mock_config(&server.url());
        cfg.publisher.send_retry = fast_retry(2);
        cfg.publisher.batch_publish_retry.max_times = 0;
        let batcher = BatchPublisher::new_with_awaiter(
            &cfg,
            telemetry.clone(),
            SharedBackoff::new(),
            awaiter,
        );

        let (qa, ra) = queue(mock_publish_action(0xaa));
        let (qb, rb) = queue(mock_publish_action(0xbb));
        batcher.execute_batch_publish(vec![qa, qb]).await;

        ra.await
            .unwrap()
            .expect("action answered during backoff resolves Ok");
        rb.await
            .unwrap()
            .expect("remaining action publishes on retry");
        send_mock.assert_async().await;

        let bodies = raw_bodies.lock().unwrap();
        assert_eq!(bodies.len(), 2);
        assert!(bodies[0].contains(&hex::encode([0xaa; 32])));
        assert!(bodies[0].contains(&hex::encode([0xbb; 32])));
        assert!(
            !bodies[1].contains(&hex::encode([0xaa; 32])),
            "retry send must omit already-answered action A"
        );
        assert!(bodies[1].contains(&hex::encode([0xbb; 32])));
        assert_eq!(
            *telemetry.published.lock().unwrap(),
            vec![SignId::new([0xbb; 32])],
            "metrics must only record action B"
        );
    }

    #[tokio::test]
    async fn batch_publish_retry_prunes_actions_answered_after_receipt_timeout() {
        let mut server = Server::new_async().await;
        mock_alloy_background_rpcs(&mut server).await;
        let tx_hash_1 = B256::repeat_byte(0x51);
        let tx_hash_2 = B256::repeat_byte(0x52);
        mock_nonce(&mut server, 2).await;
        let (send_mock, raw_bodies) =
            mock_scripted_sends(&mut server, vec![Ok(tx_hash_1), Ok(tx_hash_2)]).await;
        // First tx receipt stays null (exhausting receipt_retry); second tx lands.
        mock_scripted_receipts(&mut server, vec![None, Some(tx_hash_2)]).await;

        let telemetry = Arc::new(RecordingTelemetry::default());
        let awaiter = Arc::new(ScriptedBatchAwaiter::new([
            (0xaa, vec![Ok(true), Ok(false)]),
            (0xbb, vec![Ok(true), Ok(true)]),
        ]));
        let mut cfg = mock_config(&server.url());
        cfg.publisher.send_retry.max_times = 0;
        cfg.publisher.receipt_retry = fast_retry(0);
        cfg.publisher.batch_publish_retry = fast_retry(1);
        let batcher = BatchPublisher::new_with_awaiter(
            &cfg,
            telemetry.clone(),
            SharedBackoff::new(),
            awaiter,
        );

        let (qa, ra) = queue(mock_publish_action(0xaa));
        let (qb, rb) = queue(mock_publish_action(0xbb));
        batcher.execute_batch_publish(vec![qa, qb]).await;

        ra.await.unwrap().expect("action A resolves Ok");
        rb.await
            .unwrap()
            .expect("action B publishes on outer retry");
        send_mock.assert_async().await;

        let bodies = raw_bodies.lock().unwrap();
        assert_eq!(bodies.len(), 2);
        assert!(bodies[0].contains(&hex::encode([0xaa; 32])));
        assert!(bodies[0].contains(&hex::encode([0xbb; 32])));
        assert!(!bodies[1].contains(&hex::encode([0xaa; 32])));
        assert!(bodies[1].contains(&hex::encode([0xbb; 32])));
        assert_eq!(
            *telemetry.published.lock().unwrap(),
            vec![SignId::new([0xbb; 32])]
        );
    }

    #[tokio::test]
    async fn all_actions_answered_during_429_backoff_skips_retry_and_preserves_gate_penalty() {
        let mut server = Server::new_async().await;
        mock_alloy_background_rpcs(&mut server).await;
        mock_nonce(&mut server, 1).await;

        // First send hits 429, engaging level 0 (20ms); no second send may occur.
        let send_mock = server
            .mock("POST", "/")
            .match_body(Matcher::PartialJson(
                json!({"method": "eth_sendRawTransaction"}),
            ))
            .with_status(429)
            .with_body("Too Many Requests")
            .expect(1)
            .create_async()
            .await;

        let telemetry = Arc::new(RecordingTelemetry::default());
        let awaiter = Arc::new(ScriptedBatchAwaiter::new([
            (0xaa, vec![Ok(true), Ok(false)]),
            (0xbb, vec![Ok(true), Ok(false)]),
        ]));
        let mut cfg = mock_config(&server.url());
        cfg.publisher.send_retry = fast_retry(2);
        let gate =
            SharedBackoff::with_cooldowns(Duration::from_millis(20), Duration::from_millis(200));
        let batcher =
            BatchPublisher::new_with_awaiter(&cfg, telemetry.clone(), gate.clone(), awaiter);

        let (qa, ra) = queue(mock_publish_action(0xaa));
        let (qb, rb) = queue(mock_publish_action(0xbb));
        batcher.execute_batch_publish(vec![qa, qb]).await;

        ra.await.unwrap().expect("action A resolves Ok");
        rb.await.unwrap().expect("action B resolves Ok");
        send_mock.assert_async().await;
        assert!(
            telemetry.published.lock().unwrap().is_empty(),
            "no publish metrics when peers landed every action"
        );
        // Level 0 (20ms) was engaged by the 429; dropping the batch in memory must
        // not call report_success(), so the next throttle steps up to level 1 (40ms).
        assert_eq!(gate.extend_cooldown(), Duration::from_millis(40));
    }

    #[tokio::test]
    async fn send_retry_propagates_awaiter_error_without_failing_sibling() {
        let mut server = Server::new_async().await;
        mock_alloy_background_rpcs(&mut server).await;
        let tx_hash = B256::repeat_byte(0x61);
        mock_nonce(&mut server, 2).await;
        let (send_mock, raw_bodies) =
            mock_scripted_sends(&mut server, vec![Err("transient"), Ok(tx_hash)]).await;
        mock_scripted_receipts(&mut server, vec![Some(tx_hash)]).await;

        let telemetry = Arc::new(RecordingTelemetry::default());
        let awaiter = Arc::new(ScriptedBatchAwaiter::new([
            (0xaa, vec![Ok(true), Err(HeldError.into())]),
            (0xbb, vec![Ok(true), Ok(true)]),
        ]));
        let mut cfg = mock_config(&server.url());
        cfg.publisher.send_retry = fast_retry(2);
        let batcher = BatchPublisher::new_with_awaiter(
            &cfg,
            telemetry.clone(),
            SharedBackoff::new(),
            awaiter,
        );

        let (qa, ra) = queue(mock_publish_action(0xaa));
        let (qb, rb) = queue(mock_publish_action(0xbb));
        batcher.execute_batch_publish(vec![qa, qb]).await;

        let err = ra
            .await
            .unwrap()
            .expect_err("held action must receive error");
        assert!(err.chain().any(|cause| cause.is::<HeldError>()), "{err:#}");
        rb.await
            .unwrap()
            .expect("sibling action must still publish");
        send_mock.assert_async().await;

        let bodies = raw_bodies.lock().unwrap();
        assert_eq!(bodies.len(), 2);
        assert!(!bodies[1].contains(&hex::encode([0xaa; 32])));
        assert!(bodies[1].contains(&hex::encode([0xbb; 32])));
        assert_eq!(
            *telemetry.published.lock().unwrap(),
            vec![SignId::new([0xbb; 32])]
        );
    }

    #[tokio::test]
    async fn cooldown_engaged_during_gas_estimation_waits_and_rechecks_backlog() {
        let mut server = Server::new_async().await;
        let tx_hash = B256::repeat_byte(0x71);
        let gate =
            SharedBackoff::with_cooldowns(Duration::from_millis(80), Duration::from_millis(400));

        // Simulate the indexer hitting a 429 while the first `eth_estimateGas` is in flight;
        // once the batch shrinks from [A, B] to [B], gas is re-estimated for [B].
        let estimate_calls = Arc::new(AtomicUsize::new(0));
        let estimates = estimate_calls.clone();
        let gate_in_estimate = gate.clone();
        let estimate_mock = server
            .mock("POST", "/")
            .match_body(Matcher::PartialJson(json!({"method": "eth_estimateGas"})))
            .with_status(200)
            .with_body_from_request(move |_| {
                if estimates.fetch_add(1, Ordering::SeqCst) == 0 {
                    gate_in_estimate.extend_cooldown();
                }
                json!({"jsonrpc": "2.0", "id": 1, "result": "0x5208"})
                    .to_string()
                    .into_bytes()
            })
            .expect(2)
            .create_async()
            .await;

        mock_alloy_background_rpcs(&mut server).await;
        mock_nonce(&mut server, 1).await;

        let remaining_at_broadcast = Arc::new(Mutex::new(None));
        let recorded_remaining = remaining_at_broadcast.clone();
        let gate_in_send = gate.clone();
        let raw_bodies = Arc::new(Mutex::new(Vec::new()));
        let captured = raw_bodies.clone();
        let send_mock = server
            .mock("POST", "/")
            .match_body(Matcher::PartialJson(
                json!({"method": "eth_sendRawTransaction"}),
            ))
            .with_status(200)
            .with_body_from_request(move |req| {
                *recorded_remaining.lock().unwrap() = Some(gate_in_send.remaining());
                captured
                    .lock()
                    .unwrap()
                    .push(String::from_utf8_lossy(req.body().unwrap()).into_owned());
                json!({"jsonrpc": "2.0", "id": 1, "result": format!("{tx_hash:#x}")})
                    .to_string()
                    .into_bytes()
            })
            .expect(1)
            .create_async()
            .await;
        mock_scripted_receipts(&mut server, vec![Some(tx_hash)]).await;

        let telemetry = Arc::new(RecordingTelemetry::default());
        let awaiter = Arc::new(ScriptedBatchAwaiter::new([
            (0xaa, vec![Ok(true), Ok(false)]),
            (0xbb, vec![Ok(true), Ok(true)]),
        ]));
        let batcher = BatchPublisher::new_with_awaiter(
            &mock_config(&server.url()),
            telemetry.clone(),
            gate,
            awaiter,
        );

        let (qa, ra) = queue(mock_publish_action(0xaa));
        let (qb, rb) = queue(mock_publish_action(0xbb));
        batcher.execute_batch_publish(vec![qa, qb]).await;

        ra.await.unwrap().expect("action A resolves Ok");
        rb.await
            .unwrap()
            .expect("action B publishes after cooldown");
        estimate_mock.assert_async().await;
        send_mock.assert_async().await;

        assert_eq!(
            *remaining_at_broadcast.lock().unwrap(),
            Some(Duration::ZERO),
            "publisher must not broadcast while shared cooldown is still active"
        );
        let bodies = raw_bodies.lock().unwrap();
        assert_eq!(bodies.len(), 1);
        assert!(
            !bodies[0].contains(&hex::encode([0xaa; 32])),
            "backlog must be rechecked after waiting out mid-estimation cooldown"
        );
        assert!(bodies[0].contains(&hex::encode([0xbb; 32])));
        assert_eq!(
            *telemetry.published.lock().unwrap(),
            vec![SignId::new([0xbb; 32])]
        );
    }

    #[tokio::test]
    async fn extended_cooldown_during_sleep_delays_gas_estimation() {
        let mut server = Server::new_async().await;
        let tx_hash = B256::repeat_byte(0x72);
        let gate =
            SharedBackoff::with_cooldowns(Duration::from_millis(60), Duration::from_millis(600));

        let remaining_at_estimate = Arc::new(Mutex::new(None));
        let recorded_remaining = remaining_at_estimate.clone();
        let gate_in_estimate = gate.clone();
        let estimate_mock = server
            .mock("POST", "/")
            .match_body(Matcher::PartialJson(json!({"method": "eth_estimateGas"})))
            .with_status(200)
            .with_body_from_request(move |_| {
                *recorded_remaining.lock().unwrap() = Some(gate_in_estimate.remaining());
                json!({"jsonrpc": "2.0", "id": 1, "result": "0x5208"})
                    .to_string()
                    .into_bytes()
            })
            .expect(1)
            .create_async()
            .await;

        mock_alloy_background_rpcs(&mut server).await;
        mock_nonce(&mut server, 1).await;
        let (send_mock, raw_bodies) = mock_scripted_sends(&mut server, vec![Ok(tx_hash)]).await;
        mock_scripted_receipts(&mut server, vec![Some(tx_hash)]).await;

        let telemetry = Arc::new(RecordingTelemetry::default());
        let awaiter = Arc::new(ScriptedBatchAwaiter::new([
            (0xaa, vec![Ok(false)]),
            (0xbb, vec![Ok(true)]),
        ]));
        let batcher = BatchPublisher::new_with_awaiter(
            &mock_config(&server.url()),
            telemetry.clone(),
            gate.clone(),
            awaiter,
        );

        // Pre-engage a 60ms cooldown (sleep <= 90ms with jitter), park `execute_batch_publish`
        // on that initial sleep, then extend the cooldown to 240ms while it is asleep.
        gate.extend_cooldown();
        let (qa, ra) = queue(mock_publish_action(0xaa));
        let (qb, rb) = queue(mock_publish_action(0xbb));
        let publish_fut = batcher.execute_batch_publish(vec![qa, qb]);
        tokio::pin!(publish_fut);
        tokio::select! {
            biased;
            () = &mut publish_fut => panic!("publish must park on the initial cooldown"),
            () = std::future::ready(()) => {}
        }
        gate.extend_cooldown();
        gate.extend_cooldown();
        publish_fut.await;

        ra.await.unwrap().expect("action A resolves Ok");
        rb.await
            .unwrap()
            .expect("action B publishes after extended cooldown");
        estimate_mock.assert_async().await;
        send_mock.assert_async().await;

        assert_eq!(
            *remaining_at_estimate.lock().unwrap(),
            Some(Duration::ZERO),
            "eth_estimateGas must not run while an extended cooldown is still active"
        );
        let bodies = raw_bodies.lock().unwrap();
        assert_eq!(bodies.len(), 1);
        assert!(!bodies[0].contains(&hex::encode([0xaa; 32])));
        assert!(bodies[0].contains(&hex::encode([0xbb; 32])));
        assert_eq!(
            *telemetry.published.lock().unwrap(),
            vec![SignId::new([0xbb; 32])]
        );
    }
}
