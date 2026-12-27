//! Catch up from the persisted checkpoint, then follow the live finalized chain. For
//! each block, discovery reads the ordered body and decodes the transcript emissions of
//! the singleton (requests) and the responder (responses). The source verifies every
//! block from the operator's trusted one before it returns anything from it (see
//! `proofs`). Only the contract state a request is read from is taken as served.

use crate::checkpoint::CheckpointStore;
use crate::config::MidnightConfig;
use crate::convert::generate_sign_request;
use crate::emissions::{ContractCallEmissions, EmissionKind, TranscriptPhase};
use crate::progress::Progress;
use crate::reader::{
    Resolved, decode_bidirectional_response_payload, decode_notification, decode_response_payload,
    resolve_verified_record, signet_field_node_by_path, unpack_notification_v1,
};
use crate::records::SignBidirectionalEventNotification;
use crate::rpc::reader::BlockRef;
use crate::rpc::reads::{is_oversized_contract_state, read_verdict};
use crate::source::{BlockEmissions, ChainSource, ContractState, LiveSource};
use crate::types::BlockHash;
use crate::types::MidnightAddress;

use std::mem::DropGuard;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use anyhow::Context as _;
use async_trait::async_trait;
use mpc_chain_integration_core::utils::retry::SharedBackoff;
use mpc_chain_integration_core::{ChainIndexer, ChainTelemetry, StateManager};
use mpc_primitives::{
    Chain, ChainEvent, IndexedSignRequest, PublicKey, RespondBidirectionalEvent,
    SignatureRespondedEvent,
};
use mpc_utils::{task::CancellationTokenExt as _, time::current_unix_timestamp};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

const RETRY_DELAY: Duration = Duration::from_millis(500);
/// Per-block processing retry budget before the run fails with the cause.
const RETRY_BUDGET: Duration = Duration::from_secs(30);

#[derive(Debug)]
pub(crate) struct BlockHold {
    pub reason: &'static str,
    pub height: u64,
    pub cause: anyhow::Error,
}

impl BlockHold {
    pub(crate) fn new(reason: &'static str, height: u64, cause: impl Into<anyhow::Error>) -> Self {
        Self {
            reason,
            height,
            cause: cause.into(),
        }
    }
}

impl std::fmt::Display for BlockHold {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            formatter,
            "{} at block {}: {:#}",
            self.reason, self.height, self.cause
        )
    }
}

impl std::error::Error for BlockHold {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(self.cause.as_ref())
    }
}

/// What a run is busy with, for the log line about a run that ends in the middle of it.
#[derive(Clone, Copy, Debug)]
struct Step {
    name: &'static str,
    height: Option<u64>,
    block_hash: Option<BlockHash>,
    since: tokio::time::Instant,
}

/// Midnight indexer: `run()` owns the whole read path.
pub struct MidnightIndexer<S: StateManager, T: ChainTelemetry> {
    config: MidnightConfig,
    state_manager: S,
    telemetry: T,
    root_pk: PublicKey,
    gate: SharedBackoff,
    /// Gate windows armed by fixture and live reads, in milliseconds.
    parked_ms: Arc<AtomicU64>,
    /// What the live source has verified, which every `run()` goes on from.
    progress: Arc<Progress>,
    /// Where a node without a processed block started. Until it has processed one, a
    /// restarted run starts there again instead of skipping what stopped the last run.
    started_at: Mutex<Option<u64>>,
    /// `None` between polls.
    step: Mutex<Option<Step>>,
}

impl<S: StateManager, T: ChainTelemetry> MidnightIndexer<S, T> {
    pub async fn new(
        config: MidnightConfig,
        state_manager: S,
        telemetry: T,
        root_pk: PublicKey,
        gate: SharedBackoff,
    ) -> anyhow::Result<Self> {
        config.validate()?;
        let progress = Arc::new(Progress::new(config.trusted_block_hash, None));
        Ok(Self {
            config,
            progress,
            state_manager,
            telemetry,
            root_pk,
            gate,
            parked_ms: Arc::new(AtomicU64::new(0)),
            started_at: Default::default(),
            step: Default::default(),
        })
    }

    /// Keeps the verified progress in `store` across process restarts.
    pub fn with_checkpoints(mut self, store: Arc<dyn CheckpointStore>) -> Self {
        self.progress = Arc::new(Progress::new(self.config.trusted_block_hash, Some(store)));
        self
    }

    fn step(&self) -> MutexGuard<'_, Option<Step>> {
        self.step.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Says where the run ended if it was in the middle of a step.
    fn log_step(&self) {
        let Some(step) = self.step().take() else {
            return;
        };
        tracing::info!(
            step = step.name,
            height = step.height,
            block_hash = step.block_hash.map(|hash| hash.to_string()),
            elapsed = ?step.since.elapsed(),
            verified_height = self.verified_height(),
            node_host = self.config.node_url.host_str(),
            "midnight indexer stopped in the middle of a step"
        );
    }

    fn verified_height(&self) -> Option<u32> {
        self.progress.chain(|chain| chain.point().number)
    }

    fn begin(&self, name: &'static str, height: Option<u64>, block_hash: Option<BlockHash>) {
        *self.step() = Some(Step {
            name,
            height,
            block_hash,
            since: tokio::time::Instant::now(),
        });
    }

    /// The newest finalized block, as the step `finalized-head`.
    async fn finalized_head<C: ChainSource>(
        &self,
        source: &C,
        cancel: &CancellationToken,
    ) -> anyhow::Result<Option<BlockRef>> {
        self.begin("finalized-head", None, None);
        Self::through_throttle(cancel, || source.finalized_head()).await
    }
}

/// One drop, one WARN, one distinct reason label.
fn drop_entry<T>(
    reason: &'static str,
    height: u64,
    request_id: Option<[u8; 32]>,
    detail: &str,
) -> Option<T> {
    tracing::warn!(
        reason,
        height,
        request_id = request_id.map(hex::encode),
        "midnight entry dropped: {detail}"
    );
    None
}

/// Which protocol contract a call went to. Requests count only when notified to the
/// singleton and responses only when posted to the responder, the one clients read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ProtocolContract {
    Singleton,
    Responder,
}

/// The outcome of fully indexing one block: processed and emitted, or `cancel` fired
/// mid-flight, which every caller answers by returning `Ok(())`.
enum Indexed {
    Done,
    Cancelled,
}

impl<S: StateManager, T: ChainTelemetry> MidnightIndexer<S, T> {
    /// Per-block processing, shared by catchup and live: discover the singleton's and the
    /// responder's transcript emissions from the finalized block body and translate them.
    async fn process_block<C: ChainSource>(
        &self,
        source: &C,
        block: &BlockRef,
    ) -> anyhow::Result<Vec<ChainEvent>> {
        let Some(BlockEmissions {
            block_time_ms,
            candidates,
        }) = self
            .reattempt_throttle(|| {
                source.block_emissions(
                    block,
                    &self.config.central_address,
                    &self.config.responder_address,
                )
            })
            .await?
        else {
            return Ok(Vec::new());
        };
        // The block hash is the chain-chosen entropy for every request in this
        // finalized block.
        let block_entropy = *block.hash.as_bytes();
        let mut events = Vec::new();
        let mut indexed_ts = None;
        for candidate in candidates {
            let mut calls: Vec<_> = candidate
                .singleton_calls
                .into_iter()
                .map(|call| (ProtocolContract::Singleton, call))
                .chain(
                    candidate
                        .responder_calls
                        .into_iter()
                        .map(|call| (ProtocolContract::Responder, call)),
                )
                .collect();
            // Ledger execution order across both contracts: every guaranteed phase,
            // then every fallible one, each by segment and call position.
            calls.sort_by_key(|(_, call)| {
                (
                    call.phase == TranscriptPhase::Fallible,
                    call.physical_segment,
                    call.call_index,
                )
            });
            for (
                contract,
                ContractCallEmissions {
                    call_index,
                    physical_segment,
                    phase,
                    caller,
                    emissions,
                },
            ) in calls
            {
                if emissions.is_empty() {
                    tracing::warn!(
                        reason = "contract-call-silent",
                        ?contract,
                        height = block.number,
                        extrinsic_index = candidate.extrinsic_index,
                        call_index,
                        physical_segment,
                        ?phase,
                        "midnight protocol contract call emitted no decoded events"
                    );
                }
                for emission in emissions {
                    match (contract, emission.kind) {
                        (ProtocolContract::Singleton, EmissionKind::SignBidirectional) => {
                            let notification = decode_notification(&emission.payload);
                            let request_id = hex::encode(notification.request_id);
                            let indexed_ts = *indexed_ts.get_or_insert_with(current_unix_timestamp);
                            let maybe_rolled_back =
                                candidate.partial_success && phase == TranscriptPhase::Fallible;
                            if let Some(request) = self
                                .process_entry(
                                    source,
                                    notification,
                                    caller.map(MidnightAddress::from_bytes),
                                    &block.hash,
                                    block.number,
                                    block_entropy,
                                    maybe_rolled_back.then_some(&block.parent_hash),
                                    indexed_ts,
                                )
                                .await
                                .with_context(|| format!(
                                    "midnight notification tx_hash={} request_id={request_id} height={} extrinsic_index={} call_index={call_index} segment={physical_segment} phase={phase:?}",
                                    candidate.ledger_tx_hash, block.number, candidate.extrinsic_index,
                                ))?
                            {
                                tracing::info!(
                                    request_id,
                                    height = block.number,
                                    block_hash = %block.hash,
                                    extrinsic_index = candidate.extrinsic_index,
                                    call_index,
                                    physical_segment,
                                    ?phase,
                                    tx_hash = %candidate.ledger_tx_hash,
                                    sign_id = ?request.id,
                                    "midnight signature requested"
                                );
                                // Seconds for the event field, which only feeds indexing telemetry.
                                events.push(ChainEvent::SignRequest {
                                    request: Arc::new(request),
                                    block_timestamp: block_time_ms.map(|ms| ms / 1000),
                                });
                            } else {
                                tracing::warn!(
                                    reason = "notification-not-indexed",
                                    tx_hash = %candidate.ledger_tx_hash,
                                    request_id,
                                    height = block.number,
                                    block_hash = %block.hash,
                                    extrinsic_index = candidate.extrinsic_index,
                                    call_index,
                                    physical_segment,
                                    ?phase,
                                    "midnight notification produced no sign request; see request reason"
                                );
                            }
                        }
                        (ProtocolContract::Responder, EmissionKind::SignatureResponded) => {
                            let decoded = decode_response_payload(&emission.payload);
                            match decoded.signature {
                                Ok(signature) => {
                                    events.push(ChainEvent::Respond(SignatureRespondedEvent {
                                        request_id: decoded.request_id,
                                        signature,
                                        chain: Chain::Midnight,
                                    }));
                                }
                                Err(err) => {
                                    drop_entry::<()>(
                                        "response-signature-invalid",
                                        block.number,
                                        Some(decoded.request_id),
                                        &format!("respond: {err:#}"),
                                    );
                                }
                            }
                        }
                        (ProtocolContract::Responder, EmissionKind::RespondBidirectional) => {
                            let decoded = decode_bidirectional_response_payload(&emission.payload);
                            match decoded.response {
                                Ok((attestation, signature)) => events.push(
                                    ChainEvent::RespondBidirectional(RespondBidirectionalEvent {
                                        attestation: Some(attestation),
                                        output: None,
                                        request_id: decoded.request_id,
                                        signature,
                                        chain: Chain::Midnight,
                                    }),
                                ),
                                Err(err) => {
                                    drop_entry::<()>(
                                        "response-signature-invalid",
                                        block.number,
                                        Some(decoded.request_id),
                                        &format!("respondBidirectional: {err:#}"),
                                    );
                                }
                            }
                        }
                        (
                            ProtocolContract::Singleton,
                            kind @ (EmissionKind::SignatureResponded
                            | EmissionKind::RespondBidirectional),
                        ) => {
                            // Clients read responses only from the responder, so one posted
                            // to the singleton answers nobody and must not settle a request.
                            drop_entry::<()>(
                                "response-off-responder",
                                block.number,
                                emission.payload[..32].try_into().ok(),
                                &format!("{kind:?} posted to the singleton"),
                            );
                        }
                        (ProtocolContract::Responder, EmissionKind::SignBidirectional) => {
                            drop_entry::<()>(
                                "notification-off-singleton",
                                block.number,
                                None,
                                "SignBidirectional emitted by the responder",
                            );
                        }
                    }
                }
            }
        }
        Ok(events)
    }

    /// One decoded notification: unpack it, read the caller's ledger at
    /// `at_hash`, gate through `resolve_verified_record`, convert. `rolled_back_parent`
    /// is the parent block's hash when the notification's phase may have rolled back.
    ///
    #[expect(
        clippy::too_many_arguments,
        reason = "notification processing needs each entry field explicitly."
    )]
    async fn process_entry<C: ChainSource>(
        &self,
        source: &C,
        notification: SignBidirectionalEventNotification,
        direct_caller: Option<MidnightAddress>,
        at_hash: &BlockHash,
        height: u64,
        block_entropy: [u8; 32],
        rolled_back_parent: Option<&BlockHash>,
        indexed_ts: u64,
    ) -> anyhow::Result<Option<IndexedSignRequest>> {
        let rid = notification.request_id;
        if notification.version != 1 {
            return Ok(drop_entry(
                "notification-version",
                height,
                Some(rid),
                &format!("unsupported version {}", notification.version),
            ));
        }
        let unpacked = match unpack_notification_v1(&notification) {
            Ok(unpacked) => unpacked,
            // Depth and path are caller-supplied payload bytes, not circuit-enforced.
            Err(err) => {
                return Ok(drop_entry(
                    "notification-payload",
                    height,
                    Some(rid),
                    &format!("{err:#}"),
                ));
            }
        };
        let notified = MidnightAddress::from_bytes(unpacked.caller_address);

        // `caller_address` is producer-supplied, since a Midnight callee cannot see its caller.
        // Bind it to the ledger-recorded direct caller so no contract can notify as another.
        match direct_caller {
            Some(direct) if direct == notified => {}
            Some(direct) => {
                return Ok(drop_entry(
                    "caller-mismatch",
                    height,
                    Some(rid),
                    &format!("notification names {notified}, direct caller is {direct}"),
                ));
            }
            None => {
                return Ok(drop_entry(
                    "caller-absent",
                    height,
                    Some(rid),
                    &format!("notification names {notified}, singleton call has no direct caller"),
                ));
            }
        }

        // Authority: the caller's own ledger at the SAME finalized hash the
        // notification was read at. Unlike the notification, this state is unproven: see
        // `ChainSource::contract_state_tree`.
        let caller_state = self
            .reattempt_throttle(|| source.contract_state_tree(&notified, at_hash))
            .await;
        let caller_tree = match caller_state {
            Ok(ContractState::Tree(tree)) => tree,
            Ok(ContractState::Absent) => {
                return Ok(drop_entry(
                    "caller-contract-absent",
                    height,
                    Some(rid),
                    &notified.to_string(),
                ));
            }
            Ok(ContractState::Undecodable(err)) => {
                return Ok(drop_entry(
                    "caller-state-undecodable",
                    height,
                    Some(rid),
                    &format!("{notified}: {err:#}"),
                ));
            }
            Err(err) if is_oversized_contract_state(&err) => {
                return Ok(drop_entry(
                    "caller-state-too-large",
                    height,
                    Some(rid),
                    &format!("{notified}: {err:#}"),
                ));
            }
            Err(err) => {
                return Err(err.context(format!("failed to read caller state {notified}")));
            }
        };
        let field = match signet_field_node_by_path(&caller_tree, &unpacked.requests_path) {
            Ok(field) => field,
            Err(err) => {
                // Producer-supplied data, so an out-of-range walk is a per-entry
                // drop rather than an abort.
                return Ok(drop_entry(
                    "requests-field-walk",
                    height,
                    Some(rid),
                    &format!("{err:#}"),
                ));
            }
        };
        // The resolver reports nothing and hands back the reason, so this is the only
        // place a resolution is logged.
        let record = match resolve_verified_record(field, rid) {
            Resolved::Found(record) => *record,
            Resolved::Absent => {
                // Not a fault: the id is absent from the caller's own index.
                tracing::warn!(
                    reason = "request-absent",
                    height,
                    request_id = %hex::encode(rid),
                    "midnight entry produced no request: the id is not in the caller's index"
                );
                return Ok(None);
            }
            Resolved::Dropped { reason, detail } => {
                return Ok(drop_entry(reason, height, Some(rid), &detail));
            }
        };
        // A notification whose segment rolled back can still name a record an earlier
        // transaction wrote. Only a record new in this block was written by a committed
        // segment of this block.
        if let Some(parent_hash) = rolled_back_parent {
            let parent_tree = match self
                .reattempt_throttle(|| source.contract_state_tree(&notified, parent_hash))
                .await
            {
                Ok(ContractState::Tree(tree)) => Some(tree),
                Ok(ContractState::Absent) => None,
                Ok(ContractState::Undecodable(err)) => {
                    return Ok(drop_entry(
                        "parent-state-undecodable",
                        height,
                        Some(rid),
                        &format!("{notified}: {err:#}"),
                    ));
                }
                Err(err) if is_oversized_contract_state(&err) => {
                    return Ok(drop_entry(
                        "parent-state-too-large",
                        height,
                        Some(rid),
                        &format!("{notified}: {err:#}"),
                    ));
                }
                Err(err) => {
                    return Err(err.context(format!(
                        "failed to read caller state {notified} at the parent block"
                    )));
                }
            };
            if let Some(tree) = parent_tree {
                let field = match signet_field_node_by_path(&tree, &unpacked.requests_path) {
                    Ok(field) => field,
                    Err(err) => {
                        return Ok(drop_entry(
                            "parent-requests-field-walk",
                            height,
                            Some(rid),
                            &format!("{err:#}"),
                        ));
                    }
                };
                match resolve_verified_record(field, rid) {
                    Resolved::Absent => {}
                    Resolved::Found(_) => {
                        return Ok(drop_entry(
                            "request-preexisting",
                            height,
                            Some(rid),
                            &format!(
                                "{notified} held the record before this block, and this \
                                 fallible notification of a partial success may have rolled back"
                            ),
                        ));
                    }
                    Resolved::Dropped { reason, detail } => {
                        return Ok(drop_entry(
                            reason,
                            height,
                            Some(rid),
                            &format!("at the parent block: {detail}"),
                        ));
                    }
                }
            }
        }
        match generate_sign_request(
            &record,
            &notified,
            rid,
            block_entropy,
            indexed_ts,
            self.root_pk,
        ) {
            Ok(request) => Ok(Some(request)),
            Err(err) => {
                // Every conversion failure is a per-record data property, so drop with
                // the id and reason and continue.
                Ok(drop_entry(
                    "convert-rejected",
                    height,
                    Some(rid),
                    &format!("{err:#}"),
                ))
            }
        }
    }

    /// Processes a block until success, cancellation, BlockHold, or a failure exhausts
    /// [`RETRY_BUDGET`]. Parks never spend it. Live and fixture reads reattempt
    /// throttles below this loop.
    async fn process_block_retrying<C: ChainSource>(
        &self,
        source: &C,
        block: &BlockRef,
        cancel: &CancellationToken,
    ) -> anyhow::Result<Option<Vec<ChainEvent>>> {
        let mut deadline = None;
        loop {
            let result = tokio::select! {
                _ = cancel.cancelled() => return Ok(None),
                result = self.process_block(source, block) => result,
            };
            match result {
                Ok(requests) => return Ok(Some(requests)),
                Err(err) => {
                    if err.downcast_ref::<BlockHold>().is_some() {
                        return Err(err);
                    }
                    let parked = Duration::from_millis(self.parked_ms.swap(0, Ordering::Relaxed));
                    if let Some(set) = deadline.as_mut() {
                        *set += parked;
                    }
                    let now = tokio::time::Instant::now();
                    if now >= *deadline.get_or_insert(now + RETRY_BUDGET) {
                        return Err(err.context(format!(
                            "midnight block {} still failing after {RETRY_BUDGET:?}",
                            block.number
                        )));
                    }
                    tracing::warn!(
                        reason = "retrying",
                        height = block.number,
                        "midnight block processing failed: {err:#}; retrying"
                    );
                    if cancel.cancelled_within(RETRY_DELAY).await {
                        return Ok(None);
                    }
                }
            }
        }
    }

    /// Re-runs fixture reads on throttles and charges `parked_ms`.
    /// Live reads retry inside `retry_read`.
    async fn reattempt_throttle<V, F, Fut>(&self, mut read: F) -> anyhow::Result<V>
    where
        F: FnMut() -> Fut,
        Fut: std::future::Future<Output = anyhow::Result<V>>,
    {
        loop {
            match read().await {
                Err(err) if read_verdict(&err).is_throttled() => {
                    self.parked_ms
                        .fetch_add(self.gate.remaining().as_millis() as u64, Ordering::Relaxed);
                    tokio::task::yield_now().await;
                }
                other => return other,
            }
        }
    }

    /// Returns completed lookups, retrying fixture throttles.
    /// Live reads retry inside `retry_read`. Cancellation returns `Ok(None)`.
    /// The gate owns the only timed throttle park.
    async fn through_throttle<V, L, F>(
        cancel: &CancellationToken,
        mut lookup: L,
    ) -> anyhow::Result<Option<V>>
    where
        L: FnMut() -> F,
        F: std::future::Future<Output = anyhow::Result<V>>,
    {
        loop {
            tokio::select! {
                _ = cancel.cancelled() => return Ok(None),
                result = lookup() => match result {
                    Ok(value) => return Ok(Some(value)),
                    Err(err) if read_verdict(&err).is_throttled() => {
                        tokio::task::yield_now().await;
                    }
                    Err(err) => return Err(err),
                },
            }
        }
    }

    /// One catchup or gap height: resolve the number to its finalized block, then
    /// [`index_block`](Self::index_block).
    async fn index_height<C: ChainSource>(
        &self,
        source: &C,
        events_tx: &mpsc::Sender<ChainEvent>,
        number: u64,
        cancel: &CancellationToken,
    ) -> anyhow::Result<Indexed> {
        self.begin("resolve-block", Some(number), None);
        let Some(block) = Self::through_throttle(cancel, || source.block_at(number))
            .await
            .map_err(|err| err.context(format!("failed to resolve midnight block {number}")))?
        else {
            return Ok(Indexed::Cancelled);
        };
        self.index_block(source, events_tx, &block, cancel).await
    }

    /// Processes and emits one block under the retry policy, surfacing the pruning
    /// signature or a halt as the error that restarts the run.
    async fn index_block<C: ChainSource>(
        &self,
        source: &C,
        events_tx: &mpsc::Sender<ChainEvent>,
        block: &BlockRef,
        cancel: &CancellationToken,
    ) -> anyhow::Result<Indexed> {
        self.begin("process-block", Some(block.number), Some(block.hash));
        let Some(events) = self.process_block_retrying(source, block, cancel).await? else {
            return Ok(Indexed::Cancelled);
        };
        self.begin("emit-block", Some(block.number), Some(block.hash));
        self.emit_block(events_tx, block, events).await?;
        Ok(Indexed::Done)
    }

    /// Emits a block's lifecycle events, then its Block event, then records telemetry.
    ///
    /// The Block event is the whole progress report: the node advances the persisted
    /// height only after CONSUMING it, which is what makes a supervised restart
    /// self-healing. Delivery is therefore at-least-once (blocks past the last
    /// consumed checkpoint re-emit on restart); dedup is by SignId downstream, never
    /// here.
    async fn emit_block(
        &self,
        events_tx: &mpsc::Sender<ChainEvent>,
        block: &BlockRef,
        events: Vec<ChainEvent>,
    ) -> anyhow::Result<()> {
        for event in events {
            events_tx
                .send(event)
                .await
                .context("failed to send a midnight lifecycle event")?;
        }
        events_tx
            .send(ChainEvent::Block(block.number))
            .await
            .context("failed to send a midnight block event")?;
        self.telemetry.block_indexed(block.number);
        Ok(())
    }

    /// `run()` over an explicit [`ChainSource`], the fixture seam.
    pub(crate) async fn run_with_source<C: ChainSource>(
        &self,
        source: &C,
        events_tx: mpsc::Sender<ChainEvent>,
        cancel: CancellationToken,
    ) -> anyhow::Result<()> {
        *self.step() = None;
        // On drop, so that a run the supervisor aborts says it too.
        let _log_step = DropGuard::new(self, |indexer| indexer.log_step());
        let result = self.follow(source, events_tx, cancel).await;
        if let Some(hold) = result
            .as_ref()
            .err()
            .and_then(|err| err.downcast_ref::<BlockHold>())
        {
            // A block can also be held for its parent, whose hash the step does not have.
            let step = self
                .step()
                .take()
                .filter(|step| step.height == Some(hold.height));
            tracing::error!(
                reason = hold.reason,
                height = hold.height,
                block_hash = step.and_then(|step| step.block_hash).map(|hash| hash.to_string()),
                verified_height = self.verified_height(),
                // The host only: the URL may carry a key.
                node_host = self.config.node_url.host_str(),
                error = %format_args!("{:#}", hold.cause),
                "midnight block processing held"
            );
            self.telemetry.block_held(hold.reason);
        }
        result
    }

    /// The height to go on from: the processed one, or else where this node started. A reset
    /// to block 1 leaves height 0 processed; `None` is a fresh start.
    async fn resume_height(&self) -> Option<u64> {
        let processed = self
            .state_manager
            .get_processed_block(Chain::Midnight)
            .await;
        processed.or(*self
            .started_at
            .lock()
            .unwrap_or_else(PoisonError::into_inner))
    }

    /// Catches up to the finalized head, then follows it until `cancel` or an error.
    async fn follow<C: ChainSource>(
        &self,
        source: &C,
        events_tx: mpsc::Sender<ChainEvent>,
        cancel: CancellationToken,
    ) -> anyhow::Result<()> {
        let checkpoint = self.resume_height().await;
        let Some(anchor) = self
            .finalized_head(source, &cancel)
            .await
            .map_err(|err| err.context("failed to sample the midnight anchor"))?
        else {
            return Ok(());
        };

        let mut last_processed = checkpoint.unwrap_or(anchor.number);
        if checkpoint.is_none() {
            // A fresh node has no gap to close, and walking from genesis would
            // reprocess the whole chain, so catchup anchors at the finalized head.
            tracing::info!(
                anchor = anchor.number,
                "midnight fresh start: no checkpoint, anchoring at the finalized head"
            );
            *self
                .started_at
                .lock()
                .unwrap_or_else(PoisonError::into_inner) = Some(anchor.number);
        } else {
            for number in last_processed.saturating_add(1)..anchor.number {
                match self
                    .index_height(source, &events_tx, number, &cancel)
                    .await?
                {
                    Indexed::Done => last_processed = number,
                    Indexed::Cancelled => return Ok(()),
                }
            }
            if anchor.number > last_processed {
                match self
                    .index_block(source, &events_tx, &anchor, &cancel)
                    .await?
                {
                    Indexed::Done => last_processed = anchor.number,
                    Indexed::Cancelled => return Ok(()),
                }
            }
        }
        events_tx
            .send(ChainEvent::CatchupCompleted)
            .await
            .context("failed to send midnight catchup completed event")?;

        loop {
            *self.step() = None;
            if cancel
                .cancelled_within(self.config.indexer.poll_interval)
                .await
            {
                return Ok(());
            }

            let Some(block) = self
                .finalized_head(source, &cancel)
                .await
                .map_err(|err| err.context("failed to poll the midnight finalized head"))?
            else {
                return Ok(());
            };

            if block.number <= last_processed {
                continue;
            }
            for number in last_processed.saturating_add(1)..block.number {
                match self
                    .index_height(source, &events_tx, number, &cancel)
                    .await?
                {
                    Indexed::Done => {}
                    Indexed::Cancelled => return Ok(()),
                }
            }
            match self
                .index_block(source, &events_tx, &block, &cancel)
                .await?
            {
                Indexed::Done => last_processed = block.number,
                Indexed::Cancelled => return Ok(()),
            }
        }
    }
}

#[async_trait]
impl<S: StateManager, T: ChainTelemetry> ChainIndexer for MidnightIndexer<S, T> {
    const CHAIN: Chain = Chain::Midnight;

    async fn run(
        &self,
        events_tx: mpsc::Sender<ChainEvent>,
        cancel: CancellationToken,
    ) -> anyhow::Result<()> {
        let source = LiveSource::new(
            &self.config,
            self.gate.clone(),
            self.parked_ms.clone(),
            self.progress.clone(),
        )?;
        self.run_with_source(&source, events_tx, cancel).await
    }
}

#[cfg(test)]
#[path = "indexer_rpc_tests.rs"]
mod rpc_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::emissions::{DecodedTransaction, Emission, EmissionKind, emissions_in};
    use crate::rpc::reader::MidnightRpc;
    use crate::rpc::support::{http_config, http_status_server, scripted_rpc_node};
    use crate::source::CandidateTransactionEmissions;
    use crate::test_utils::{
        EventRecorder, array_of, ascii_padded, cell_from_record, hex_32, key_of, map_of,
        notification_payload, response_payload, sample_record, test_root_pk,
    };
    use crate::types::LedgerTxHash;
    use jsonrpsee::core::client::Error as JsonrpseeClientError;
    use midnight_onchain_state::state::StateValue;
    use mpc_chain_integration_core::utils::{
        hashing::hash_payload, retry::run_gated, stream::chain_event_channel,
    };
    use mpc_chain_integration_core::{MockStateManager, NoopChainTelemetry};
    use mpc_primitives::SignId;
    use std::collections::{HashMap, HashSet, VecDeque};
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use subxt::ext::subxt_rpcs::Error as RawRpcError;
    use tracing_subscriber::layer::SubscriberExt;

    type TestIndexer = MidnightIndexer<MockStateManager, NoopChainTelemetry>;

    const CALLER: [u8; 32] = [0xab; 32];
    const SINGLETON: [u8; 32] = [0x12; 32];
    const RESPONDER: [u8; 32] = [0x56; 32];
    const LEDGER_TX_HASH: [u8; 32] = [
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e,
        0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d,
        0x1e, 0x1f,
    ];
    const REQUESTS_FIELD: u8 = 4;
    const CAPTURE_HEIGHT: u64 = 156;
    const CAPTURE_BLOCK_HASH: &str =
        "0xdc5fcc9c954d8e65937cdb3c6904809cde15bfce3f11a2a2ab4b4bb379a59a3e";
    const CAPTURE_SINGLETON: &str =
        "b116cd0482b84922e761278a25d1ee2305fd6d630f0d48954d2af6537f8e214e";
    const CAPTURE_CALLER: &str = "e4ae041a1c3f1538902c6a8f5aedb1e791b66cef7a715114153f3bba44a87eb6";
    const CAPTURE_REQUEST_ID: &str =
        "1cd10eb1f4fa5c665084d24a7982b09aa321886dce77d85b5f6feee0687a414b";
    const CAPTURE_NOTIFY_TX: &[u8] = include_bytes!("../fixtures/notify-tx-156.mn");
    const CAPTURE_CALLER_STATE: &[u8] = include_bytes!("../fixtures/caller-post-state-156.mn");

    fn capture_block_hash() -> BlockHash {
        BlockHash::from_0x_hex(CAPTURE_BLOCK_HASH).expect("capture hash is 0x-prefixed 32-byte hex")
    }

    fn test_config() -> MidnightConfig {
        MidnightConfig {
            node_url: "http://127.0.0.1:1".parse().unwrap(),
            trusted_block_hash: hash_of(0),
            central_address: crate::MidnightAddress::from_bytes(SINGLETON),
            responder_address: crate::MidnightAddress::from_bytes(RESPONDER),
            publisher: crate::PublisherConfig {
                funding_seed: "ab".repeat(32).into(),
                indexer_ws_url: "ws://127.0.0.1:1/api/v3/graphql/ws".parse().unwrap(),
                ..Default::default()
            },
            rpc: Default::default(),
            // Under `RunFixture::next_event`'s 5 s wait.
            indexer: crate::IndexerConfig {
                poll_interval: Duration::from_secs(2),
            },
        }
    }

    fn hash_of(number: u64) -> BlockHash {
        BlockHash::from_bytes(hash_bytes(number))
    }

    fn hash_bytes(number: u64) -> [u8; 32] {
        let mut bytes = [0; 32];
        bytes[24..].copy_from_slice(&number.to_be_bytes());
        bytes
    }

    fn block_ref(number: u64) -> BlockRef {
        BlockRef {
            number,
            hash: hash_of(number),
            parent_hash: hash_of(number.saturating_sub(1)),
        }
    }

    fn batch(height: u64, calls: Vec<ContractCallEmissions>) -> BlockEmissions {
        BlockEmissions {
            block_time_ms: Some(fixture_block_ms(height)),
            candidates: vec![CandidateTransactionEmissions {
                ledger_tx_hash: LedgerTxHash::from_bytes(LEDGER_TX_HASH),
                extrinsic_index: 1,
                partial_success: false,
                singleton_calls: calls,
                responder_calls: Vec::new(),
            }],
        }
    }

    fn fixture_block_ms(height: u64) -> u64 {
        1_700_000_000_000 + height * 1_000
    }

    fn one_call(kind: EmissionKind, payload: [u8; 256]) -> Vec<ContractCallEmissions> {
        vec![ContractCallEmissions {
            phase: crate::emissions::TranscriptPhase::Guaranteed,
            physical_segment: 1,
            call_index: 1,
            caller: Some(CALLER),
            emissions: vec![Emission { kind, payload }],
        }]
    }

    fn notification(rid: [u8; 32]) -> [u8; 256] {
        notification_payload(1, rid, CALLER, &[REQUESTS_FIELD])
    }

    fn named_record_and_rid(sequence: u64) -> (crate::records::SignBidirectionalRecord, [u8; 32]) {
        let mut record = sample_record();
        // sample_record's dest is pinned by the Compact golden rid vector
        // (eip155:31337); conversion admits the fixed family id only.
        record.execution_dest = ascii_padded(b"eip155:1");
        record.evm_mut().nonce = sequence;
        let rid = crate::hashing::compute_request_id(&record).unwrap();
        (record, rid)
    }

    fn caller_state(
        record: &crate::records::SignBidirectionalRecord,
        rid: [u8; 32],
    ) -> crate::reader::Node {
        array_of(vec![
            StateValue::Null,
            StateValue::Null,
            StateValue::Null,
            StateValue::Null,
            map_of(vec![(key_of(rid), cell_from_record(record))]),
        ])
    }

    enum HeadSample {
        Block(BlockRef),
        Park,
        Throttled,
    }

    /// Builds the 403 error `read_verdict` calls throttled, in the wire shape
    /// pinned by `rpc::reads::tests::rejected_read` (jsonrpsee transport
    /// `Rejected` under the client/raw-rpc nesting), never a bare string.
    fn throttled_403(context: &'static str) -> anyhow::Error {
        let transport = jsonrpsee::http_client::transport::Error::Rejected { status_code: 403 };
        let client = JsonrpseeClientError::Transport(Box::new(transport));
        let error = anyhow::Error::new(RawRpcError::Client(Box::new(client))).context(context);
        crate::rpc::reads::attach_read_carrier(error)
    }

    #[derive(Clone, Copy)]
    enum EmissionAnswer {
        Transient,
        Throttle,
    }

    #[derive(Default)]
    struct FixtureSource {
        head: u64,
        sampled_heads: Mutex<VecDeque<HeadSample>>,
        successful_head_calls: Arc<AtomicUsize>,
        emissions: HashMap<u64, Option<BlockEmissions>>,
        emission_errors: Mutex<HashMap<u64, (String, usize)>>,
        emission_holds: HashMap<u64, &'static str>,
        /// The holds are for the block below the one that is read.
        holds_the_parent: bool,
        states: HashMap<(MidnightAddress, BlockHash), crate::reader::Node>,
        state_errors: HashMap<(MidnightAddress, BlockHash), String>,
        state_throttle_at_read: Mutex<Option<(AtomicUsize, usize)>>,
        state_reads: AtomicUsize,
        oversized_states: HashSet<(MidnightAddress, BlockHash)>,
        undecodable_states: HashMap<(MidnightAddress, BlockHash), String>,
        transient_head_errors: Mutex<usize>,
        block_errors: HashSet<u64>,
        gate: Option<SharedBackoff>,
        emission_answers: Mutex<HashMap<u64, VecDeque<EmissionAnswer>>>,
        throttled_block_errors: Mutex<HashSet<u64>>,
        emission_throttles: Mutex<HashMap<u64, usize>>,
        live: tokio::sync::Mutex<Option<mpsc::Receiver<BlockRef>>>,
        park_at: Option<u64>,
        reached: Option<mpsc::Sender<String>>,
    }

    impl FixtureSource {
        fn set_emissions(&mut self, height: u64, calls: Vec<ContractCallEmissions>) {
            self.emissions.insert(height, Some(batch(height, calls)));
        }

        fn set_responder_emissions(&mut self, height: u64, calls: Vec<ContractCallEmissions>) {
            let mut emissions = batch(height, Vec::new());
            emissions.candidates[0].responder_calls = calls;
            self.emissions.insert(height, Some(emissions));
        }

        fn set_partial_success_emissions(
            &mut self,
            height: u64,
            calls: Vec<ContractCallEmissions>,
        ) {
            let mut emissions = batch(height, calls);
            emissions.candidates[0].partial_success = true;
            self.emissions.insert(height, Some(emissions));
        }

        fn set_state(&mut self, address: [u8; 32], height: u64, state: crate::reader::Node) {
            self.states.insert(
                (MidnightAddress::from_bytes(address), hash_of(height)),
                state,
            );
        }

        fn set_state_error(&mut self, address: [u8; 32], height: u64, message: &str) {
            self.state_errors.insert(
                (MidnightAddress::from_bytes(address), hash_of(height)),
                message.to_string(),
            );
        }

        fn set_state_throttle_at(&mut self, nth_read: usize) {
            self.state_throttle_at_read = Mutex::new(Some((Default::default(), nth_read)));
        }

        fn set_oversized_state(&mut self, address: [u8; 32], height: u64) {
            self.oversized_states
                .insert((MidnightAddress::from_bytes(address), hash_of(height)));
        }

        fn set_transient_emission_error(&mut self, height: u64, times: usize, message: &str) {
            self.emission_errors
                .lock()
                .expect("emission errors")
                .insert(height, (message.to_string(), times));
        }

        fn set_transient_emission_throttle(&mut self, height: u64, times: usize) {
            self.emission_throttles
                .lock()
                .expect("emission throttles")
                .insert(height, times);
        }

        fn set_emission_answers(&mut self, height: u64, answers: Vec<EmissionAnswer>) {
            self.emission_answers
                .lock()
                .expect("emission answers")
                .insert(height, answers.into());
        }

        async fn answer_block_emissions(
            &self,
            block: &BlockRef,
            singleton: &MidnightAddress,
            responder: &MidnightAddress,
        ) -> anyhow::Result<Option<BlockEmissions>> {
            if let Some(answer) = self
                .emission_answers
                .lock()
                .expect("emission answers")
                .get_mut(&block.number)
                .and_then(VecDeque::pop_front)
            {
                return match answer {
                    EmissionAnswer::Transient => {
                        anyhow::bail!("fixture block read failed: connection reset by peer")
                    }
                    EmissionAnswer::Throttle => {
                        Err(throttled_403("failed to fetch a midnight block"))
                    }
                };
            }
            assert_eq!(
                singleton,
                &MidnightAddress::from_bytes(SINGLETON),
                "configured singleton bytes"
            );
            assert_eq!(
                responder,
                &MidnightAddress::from_bytes(RESPONDER),
                "configured responder bytes"
            );
            if let Some(reason) = self.emission_holds.get(&block.number) {
                return Err(BlockHold::new(
                    reason,
                    block.number - u64::from(self.holds_the_parent),
                    anyhow::anyhow!("fixture scanner rejected the block"),
                )
                .into());
            }
            if let Some((message, remaining)) = self
                .emission_errors
                .lock()
                .expect("emission errors")
                .get_mut(&block.number)
                && *remaining > 0
            {
                *remaining -= 1;
                anyhow::bail!("{message}");
            }
            if let Some(remaining) = self
                .emission_throttles
                .lock()
                .expect("emission throttles")
                .get_mut(&block.number)
                && *remaining > 0
            {
                *remaining -= 1;
                return Err(throttled_403("failed to fetch a midnight block"));
            }
            Ok(self.emissions.get(&block.number).cloned().flatten())
        }

        async fn park(&self, label: String) -> ! {
            if let Some(reached) = &self.reached {
                reached.send(label).await.expect("park signal receiver");
            }
            std::future::pending().await
        }
    }

    #[async_trait]
    impl ChainSource for FixtureSource {
        async fn finalized_head(&self) -> anyhow::Result<BlockRef> {
            {
                let mut owed = self.transient_head_errors.lock().expect("head errors");
                if *owed > 0 {
                    *owed -= 1;
                    anyhow::bail!("finalized head fetch failed: connection reset by peer");
                }
            }
            let sample = self
                .sampled_heads
                .lock()
                .expect("sampled heads")
                .pop_front();
            if matches!(sample, Some(HeadSample::Throttled)) {
                return Err(throttled_403("failed to fetch the midnight finalized head"));
            }
            let successful_call = self
                .successful_head_calls
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            match sample {
                Some(HeadSample::Block(block)) => return Ok(block),
                Some(HeadSample::Park) => self.park("finalized_head".to_string()).await,
                Some(HeadSample::Throttled) => unreachable!(),
                None => {}
            }
            if successful_call > 0
                && let Some(rx) = self.live.lock().await.as_mut()
                && let Ok(block) = rx.try_recv()
            {
                return Ok(block);
            }
            Ok(block_ref(self.head))
        }

        async fn block_at(&self, number: u64) -> anyhow::Result<BlockRef> {
            if self.park_at == Some(number) {
                self.park(format!("block_at:{number}")).await;
            }
            if self
                .throttled_block_errors
                .lock()
                .expect("throttled block errors")
                .remove(&number)
            {
                return Err(throttled_403("failed to fetch a block hash by number"));
            }
            if self.block_errors.contains(&number) {
                anyhow::bail!("fixture block lookup failed: connection reset by peer");
            }
            Ok(block_ref(number))
        }

        async fn block_emissions(
            &self,
            block: &BlockRef,
            singleton: &MidnightAddress,
            responder: &MidnightAddress,
        ) -> anyhow::Result<Option<BlockEmissions>> {
            let Some(gate) = &self.gate else {
                return self
                    .answer_block_emissions(block, singleton, responder)
                    .await;
            };
            run_gated(
                gate,
                "fixture_block",
                self.answer_block_emissions(block, singleton, responder),
            )
            .await
        }

        async fn contract_state_tree(
            &self,
            address: &MidnightAddress,
            at_hash: &BlockHash,
        ) -> anyhow::Result<ContractState> {
            let key = (*address, *at_hash);
            self.state_reads.fetch_add(1, Ordering::SeqCst);
            if let Some((seen, nth)) = self
                .state_throttle_at_read
                .lock()
                .expect("state throttle")
                .as_ref()
                && seen.fetch_add(1, Ordering::SeqCst) + 1 == *nth
            {
                return Err(throttled_403("midnight_contractState failed"));
            }
            if self.oversized_states.contains(&key) {
                return Err(crate::rpc::reads::oversized_contract_state(
                    "fixture oversized contract state",
                ));
            }
            if let Some(message) = self.state_errors.get(&key) {
                anyhow::bail!("{message}");
            }
            if let Some(message) = self.undecodable_states.get(&key) {
                return Ok(ContractState::Undecodable(anyhow::anyhow!("{message}")));
            }
            Ok(self
                .states
                .get(&key)
                .cloned()
                .map_or(ContractState::Absent, ContractState::Tree))
        }
    }

    async fn direct_indexer() -> TestIndexer {
        MidnightIndexer::new(
            test_config(),
            MockStateManager::new(),
            NoopChainTelemetry,
            test_root_pk(),
            SharedBackoff::new(),
        )
        .await
        .expect("indexer constructs")
    }

    struct RunFixture {
        events_rx: mpsc::Receiver<ChainEvent>,
        cancel: CancellationToken,
        handle: tokio::task::JoinHandle<anyhow::Result<()>>,
        state: MockStateManager,
        successful_head_calls: Arc<std::sync::atomic::AtomicUsize>,
    }

    impl RunFixture {
        async fn spawn(source: FixtureSource, checkpoint: impl Into<Option<u64>>) -> Self {
            let state = MockStateManager::new();
            if let Some(checkpoint) = checkpoint.into() {
                state.set_processed_block(Chain::Midnight, checkpoint).await;
            }
            Self::spawn_with_state(source, state).await
        }

        async fn spawn_with_state(source: FixtureSource, state: MockStateManager) -> Self {
            Self::spawn_with_config(source, state, test_config()).await
        }

        async fn spawn_with_config(
            source: FixtureSource,
            state: MockStateManager,
            config: MidnightConfig,
        ) -> Self {
            Self::spawn_with_gate(source, state, config, SharedBackoff::new()).await
        }

        async fn spawn_with_gate(
            source: FixtureSource,
            state: MockStateManager,
            config: MidnightConfig,
            gate: SharedBackoff,
        ) -> Self {
            let successful_head_calls = source.successful_head_calls.clone();
            let indexer = MidnightIndexer::new(
                config,
                state.clone(),
                NoopChainTelemetry,
                test_root_pk(),
                gate,
            )
            .await
            .expect("indexer constructs");
            let (events_tx, events_rx) = chain_event_channel();
            let cancel = CancellationToken::new();
            let handle = tokio::spawn({
                let cancel = cancel.clone();
                async move { indexer.run_with_source(&source, events_tx, cancel).await }
            });
            Self {
                events_rx,
                cancel,
                handle,
                state,
                successful_head_calls,
            }
        }

        fn successful_head_calls(&self) -> usize {
            self.successful_head_calls.load(Ordering::SeqCst)
        }

        async fn next_event(&mut self) -> ChainEvent {
            tokio::time::timeout(Duration::from_secs(5), self.events_rx.recv())
                .await
                .expect("timed out waiting for event")
                .expect("event channel closed")
        }

        async fn cancel_and_join(self) {
            self.cancel.cancel();
            tokio::time::timeout(Duration::from_secs(5), self.handle)
                .await
                .expect("run stops after cancel")
                .expect("run task")
                .expect("cancel returns Ok");
        }
    }

    fn with_live(head: u64) -> (FixtureSource, mpsc::Sender<BlockRef>) {
        let (tx, rx) = mpsc::channel(16);
        (
            FixtureSource {
                head,
                live: tokio::sync::Mutex::new(Some(rx)),
                ..Default::default()
            },
            tx,
        )
    }

    fn assert_block(event: ChainEvent, expected: u64) {
        assert!(
            matches!(event, ChainEvent::Block(number) if number == expected),
            "expected Block({expected}), got {event:?}"
        );
    }

    fn assert_request(event: ChainEvent, rid: [u8; 32], height: u64) {
        let ChainEvent::SignRequest {
            request,
            block_timestamp,
        } = event
        else {
            panic!("expected SignRequest");
        };
        assert_eq!(request.id, SignId::new(rid));
        assert_eq!(block_timestamp, Some(fixture_block_ms(height) / 1000));
    }

    #[tokio::test(start_paused = true)]
    async fn polling_ignores_nonadvancing_samples_then_closes_the_gap_in_order() {
        let mut divergent = block_ref(8);
        divergent.hash = hash_of(800);
        let source = FixtureSource {
            head: 11,
            sampled_heads: Mutex::new(VecDeque::from([
                HeadSample::Block(block_ref(8)),
                HeadSample::Block(divergent),
                HeadSample::Block(block_ref(7)),
                HeadSample::Block(block_ref(11)),
            ])),
            ..Default::default()
        };
        let mut config = test_config();
        config.indexer.poll_interval = Duration::from_secs(1);
        let state = MockStateManager::new();
        state.set_processed_block(Chain::Midnight, 8).await;
        let mut harness = RunFixture::spawn_with_config(source, state, config).await;

        assert!(matches!(
            harness.next_event().await,
            ChainEvent::CatchupCompleted
        ));
        assert!(harness.events_rx.try_recv().is_err());

        tokio::time::advance(Duration::from_secs(1)).await;
        tokio::task::yield_now().await;
        assert!(!harness.handle.is_finished());
        assert!(harness.events_rx.try_recv().is_err());

        tokio::time::advance(Duration::from_secs(1)).await;
        tokio::task::yield_now().await;
        assert!(!harness.handle.is_finished());
        assert!(harness.events_rx.try_recv().is_err());

        tokio::time::advance(Duration::from_secs(1)).await;
        for number in 9..=11 {
            assert_block(harness.next_event().await, number);
        }
        assert!(harness.events_rx.try_recv().is_err());
        harness.cancel_and_join().await;
    }

    #[tokio::test(start_paused = true)]
    async fn cancellation_is_prompt_during_a_finalized_head_read() {
        let (reached_tx, mut reached_rx) = mpsc::channel(1);
        let source = FixtureSource {
            head: 8,
            sampled_heads: Mutex::new(VecDeque::from([
                HeadSample::Block(block_ref(8)),
                HeadSample::Park,
            ])),
            reached: Some(reached_tx),
            ..Default::default()
        };
        let mut config = test_config();
        config.indexer.poll_interval = Duration::from_secs(1);
        let mut harness =
            RunFixture::spawn_with_config(source, MockStateManager::new(), config).await;
        assert!(matches!(
            harness.next_event().await,
            ChainEvent::CatchupCompleted
        ));

        tokio::time::advance(Duration::from_secs(1)).await;
        assert_eq!(reached_rx.recv().await.as_deref(), Some("finalized_head"));
        harness.cancel_and_join().await;
    }

    #[tokio::test]
    async fn process_block_emits_one_request_per_notify_emission() {
        let (record, rid) = named_record_and_rid(7);
        let mut source = FixtureSource::default();
        source.set_emissions(
            9,
            vec![ContractCallEmissions {
                phase: crate::emissions::TranscriptPhase::Guaranteed,
                physical_segment: 1,
                call_index: 1,
                caller: Some(CALLER),
                emissions: vec![
                    Emission {
                        kind: EmissionKind::SignBidirectional,
                        payload: notification(rid),
                    },
                    Emission {
                        kind: EmissionKind::SignBidirectional,
                        payload: notification(rid),
                    },
                ],
            }],
        );
        source.set_state(CALLER, 9, caller_state(&record, rid));

        let events = direct_indexer()
            .await
            .process_block(&source, &block_ref(9))
            .await
            .expect("block processes");

        assert_eq!(events.len(), 2);
        for event in events {
            let ChainEvent::SignRequest { request, .. } = event else {
                panic!("expected SignRequest");
            };
            assert_eq!(request.id, SignId::new(rid));
            assert_eq!(
                request.args.entropy,
                hash_payload(&[hash_bytes(9), rid].concat())
            );
        }
    }

    #[tokio::test]
    async fn a_throttled_state_read_reattempts_in_place_without_rereading_the_block_prefix() {
        let (record, rid) = named_record_and_rid(7);
        let mut source = FixtureSource::default();
        source.set_emissions(
            9,
            vec![ContractCallEmissions {
                phase: crate::emissions::TranscriptPhase::Guaranteed,
                physical_segment: 1,
                call_index: 1,
                caller: Some(CALLER),
                emissions: vec![
                    Emission {
                        kind: EmissionKind::SignBidirectional,
                        payload: notification(rid),
                    },
                    Emission {
                        kind: EmissionKind::SignBidirectional,
                        payload: notification(rid),
                    },
                    Emission {
                        kind: EmissionKind::SignBidirectional,
                        payload: notification(rid),
                    },
                ],
            }],
        );
        source.set_state(CALLER, 9, caller_state(&record, rid));
        source.set_state_throttle_at(3);

        let events = direct_indexer()
            .await
            .process_block_retrying(&source, &block_ref(9), &CancellationToken::new())
            .await
            .expect("the block processes through the throttle")
            .expect("not cancelled");

        assert_eq!(events.len(), 3, "every entry signs: {events:?}");
        // Four reads, not six: entry 3's throttle costs one re-read of that entry,
        // never a replay of the two reads before it.
        assert_eq!(
            source.state_reads.load(Ordering::SeqCst),
            4,
            "a throttle must not re-read the block prefix"
        );
    }

    #[tokio::test]
    async fn process_block_carries_the_block_time_in_seconds() {
        let (record, rid) = named_record_and_rid(7);
        let mut source = FixtureSource::default();
        source.set_emissions(
            9,
            one_call(EmissionKind::SignBidirectional, notification(rid)),
        );
        source.set_state(CALLER, 9, caller_state(&record, rid));

        let events = direct_indexer()
            .await
            .process_block(&source, &block_ref(9))
            .await
            .expect("block processes");

        let ChainEvent::SignRequest {
            block_timestamp, ..
        } = events[0].clone()
        else {
            panic!("expected SignRequest");
        };
        assert_eq!(block_timestamp, Some(fixture_block_ms(9) / 1000));
    }

    #[tokio::test]
    async fn a_notification_not_from_its_named_caller_is_dropped() {
        let (record, rid) = named_record_and_rid(7);
        for caller in [Some([0x99; 32]), None] {
            let mut source = FixtureSource::default();
            let mut calls = one_call(EmissionKind::SignBidirectional, notification(rid));
            calls[0].caller = caller;
            source.set_emissions(9, calls);
            source.set_state(CALLER, 9, caller_state(&record, rid));

            let events = direct_indexer()
                .await
                .process_block(&source, &block_ref(9))
                .await
                .expect("a caller mismatch is a per-entry drop, not a block failure");

            assert!(
                events.is_empty(),
                "a record {CALLER:?} filed must not be signed when the direct caller is {caller:?}"
            );
        }
    }

    /// Defense in depth: every row is sent by the contract it names, so the caller check
    /// passes and exactly one later gate stands between the pointed-at ledger entry and a
    /// signature. Removing any one gate must fail its row.
    #[tokio::test(flavor = "current_thread")]
    async fn each_gate_after_the_caller_check_drops_what_it_guards() {
        const IMPOSTOR: [u8; 32] = [0xbb; 32];
        const NOT_A_REQUEST_FIELD: u8 = 5;
        const MISFILED_FIELD: u8 = 6;
        const FOREIGN_SENDER_FIELD: u8 = 7;
        const MISFILED_KEY: [u8; 32] = [0x66; 32];

        let record_from = |sender: [u8; 32], nonce: u64| {
            let mut record = sample_record();
            record.sender = MidnightAddress::from_bytes(sender);
            record.execution_dest = ascii_padded(b"eip155:1");
            record.evm_mut().nonce = nonce;
            let rid = crate::hashing::compute_request_id(&record).unwrap();
            (record, rid)
        };
        let (genuine, genuine_rid) = record_from(CALLER, 1);
        let (misfiled, _) = record_from(CALLER, 2);
        let (foreign, foreign_rid) = record_from(IMPOSTOR, 3);
        let (claims_caller, claims_caller_rid) = record_from(CALLER, 4);
        let caller_ledger = array_of(vec![
            StateValue::Null,
            StateValue::Null,
            StateValue::Null,
            StateValue::Null,
            map_of(vec![(key_of(genuine_rid), cell_from_record(&genuine))]),
            // A Bytes<8> field keyed by a genuine id: the id alone must not make a request.
            map_of(vec![(
                key_of(genuine_rid),
                crate::test_utils::cell_from_atoms(&[vec![7]], &[8]),
            )]),
            map_of(vec![(key_of(MISFILED_KEY), cell_from_record(&misfiled))]),
            map_of(vec![(key_of(foreign_rid), cell_from_record(&foreign))]),
        ]);
        // The impostor's own request map holds a record that claims CALLER as sender.
        let impostor_ledger = array_of(vec![
            StateValue::Null,
            StateValue::Null,
            StateValue::Null,
            StateValue::Null,
            map_of(vec![(
                key_of(claims_caller_rid),
                cell_from_record(&claims_caller),
            )]),
        ]);

        let process = async |sender: [u8; 32], field: u8, rid: [u8; 32]| {
            let mut source = FixtureSource::default();
            source.set_emissions(
                9,
                vec![ContractCallEmissions {
                    phase: crate::emissions::TranscriptPhase::Guaranteed,
                    physical_segment: 1,
                    call_index: 1,
                    caller: Some(sender),
                    emissions: vec![Emission {
                        kind: EmissionKind::SignBidirectional,
                        payload: notification_payload(1, rid, sender, &[field]),
                    }],
                }],
            );
            source.set_state(CALLER, 9, caller_ledger.clone());
            source.set_state(IMPOSTOR, 9, impostor_ledger.clone());
            let recorder = EventRecorder::default();
            let _registration_guard =
                tracing::subscriber::set_default(tracing_subscriber::registry());
            let subscriber = tracing_subscriber::registry().with(recorder.clone());
            let _subscriber_guard = tracing::subscriber::set_default(subscriber);
            let events = direct_indexer()
                .await
                .process_block(&source, &block_ref(9))
                .await
                .expect("a gate drop is per entry, not a block failure");
            (events, recorder.snapshot())
        };

        // Control: the genuine request signs under the key derived from its caller.
        let (events, _) = process(CALLER, REQUESTS_FIELD, genuine_rid).await;
        let [ChainEvent::SignRequest { request, .. }] = events.as_slice() else {
            panic!("the genuine request must be signed, got {events:?}");
        };
        assert_eq!(request.id, SignId::new(genuine_rid));
        assert_eq!(
            request.args.epsilon,
            signet_crypto::derive_epsilon(
                mpc_primitives::LATEST_MPC_KEY_VERSION,
                Chain::Midnight,
                signet_crypto::KeyPurpose::Bidirectional {
                    sender: &hex::encode(CALLER),
                    path: &hex::encode(genuine.path),
                },
            )
            .unwrap(),
            "the signing key derives from the contract the record was read from"
        );

        for (name, sender, field, rid, reason, detail) in [
            (
                "a non-request field keyed by a genuine id",
                CALLER,
                NOT_A_REQUEST_FIELD,
                genuine_rid,
                "record-undecodable",
                "",
            ),
            (
                "a request-shaped record filed under a key that is not its id",
                CALLER,
                MISFILED_FIELD,
                MISFILED_KEY,
                "rid-mismatch",
                "",
            ),
            (
                "a record in the caller's ledger naming another contract as sender",
                CALLER,
                FOREIGN_SENDER_FIELD,
                foreign_rid,
                "convert-rejected",
                "does not match the address it was read from",
            ),
            (
                "an impostor's own record claiming the victim as sender",
                IMPOSTOR,
                REQUESTS_FIELD,
                claims_caller_rid,
                "convert-rejected",
                "does not match the address it was read from",
            ),
        ] {
            let (events, recorded) = process(sender, field, rid).await;
            assert!(
                events.is_empty(),
                "{name}: must not be signed, got {events:?}"
            );
            let expected_reason = format!("{reason:?}");
            let drop = recorded
                .iter()
                .find(|fields| fields.get("reason") == Some(&expected_reason))
                .unwrap_or_else(|| panic!("{name}: no {reason} drop in {recorded:?}"));
            let message = drop.get("message").map(String::as_str).unwrap_or_default();
            assert!(message.contains(detail), "{name}: drop message {message}");
        }
    }

    #[tokio::test(flavor = "current_thread")]
    async fn successful_request_logs_ledger_hash_and_sign_id_together() {
        let (record, rid) = named_record_and_rid(7);
        let absent_rid = [0x91; 32];
        let mut unsupported = notification(rid);
        unsupported[0] = 2;
        let mut source = FixtureSource::default();
        source.set_emissions(
            9,
            vec![ContractCallEmissions {
                phase: crate::emissions::TranscriptPhase::Guaranteed,
                physical_segment: 1,
                call_index: 1,
                caller: Some(CALLER),
                emissions: vec![
                    Emission {
                        kind: EmissionKind::SignBidirectional,
                        payload: notification(absent_rid),
                    },
                    Emission {
                        kind: EmissionKind::SignBidirectional,
                        payload: unsupported,
                    },
                    Emission {
                        kind: EmissionKind::SignBidirectional,
                        payload: notification(rid),
                    },
                    Emission {
                        kind: EmissionKind::SignBidirectional,
                        payload: notification(rid),
                    },
                ],
            }],
        );
        source.set_state(CALLER, 9, caller_state(&record, rid));

        let recorder = EventRecorder::default();
        // Keep a second scoped dispatch registered so callsites first reached by a
        // parallel test register against the live dispatches, not that thread's default.
        let _registration_guard = tracing::subscriber::set_default(tracing_subscriber::registry());
        let subscriber = tracing_subscriber::registry().with(recorder.clone());
        let _subscriber_guard = tracing::subscriber::set_default(subscriber);
        let events = direct_indexer()
            .await
            .process_block(&source, &block_ref(9))
            .await
            .expect("block processes");

        assert_eq!(events.len(), 2);
        for event in events {
            assert_request(event, rid, 9);
        }

        let recorded = recorder.snapshot();
        let correlations = recorded
            .iter()
            .filter(|fields| fields.contains_key("sign_id"))
            .collect::<Vec<_>>();
        assert_eq!(correlations.len(), 2);
        let expected_tx_hash = hex::encode(LEDGER_TX_HASH);
        let expected_sign_id = format!("{:?}", SignId::new(rid));
        for fields in correlations {
            assert_eq!(
                fields.get("message").map(String::as_str),
                Some("midnight signature requested")
            );
            assert_eq!(fields.get("tx_hash"), Some(&expected_tx_hash));
            assert_eq!(fields.get("sign_id"), Some(&expected_sign_id));
            assert_eq!(
                fields.get("request_id"),
                Some(&format!("{:?}", hex::encode(rid)))
            );
            assert_eq!(fields.get("height").map(String::as_str), Some("9"));
            assert_eq!(fields.get("phase").map(String::as_str), Some("Guaranteed"));
        }
        let skipped = recorded
            .iter()
            .filter(|fields| {
                fields.get("reason").map(String::as_str) == Some("\"notification-not-indexed\"")
            })
            .collect::<Vec<_>>();
        assert_eq!(skipped.len(), 2);
        for (fields, request_id) in skipped.into_iter().zip([absent_rid, rid]) {
            assert_eq!(fields.get("tx_hash"), Some(&expected_tx_hash));
            assert_eq!(
                fields.get("request_id"),
                Some(&format!("{:?}", hex::encode(request_id)))
            );
            assert_eq!(fields.get("height").map(String::as_str), Some("9"));
            assert_eq!(fields.get("call_index").map(String::as_str), Some("1"));
            assert_eq!(fields.get("phase").map(String::as_str), Some("Guaranteed"));
        }
    }

    #[tokio::test]
    async fn captured_legacy_request_remains_rejected_even_after_rehashing() {
        let tx: DecodedTransaction =
            midnight_serialize::tagged_deserialize(&mut &CAPTURE_NOTIFY_TX[..])
                .expect("captured notify transaction decodes");
        let calls = emissions_in(&tx, &hex_32(CAPTURE_SINGLETON))
            .expect("captured singleton emission decodes");
        let [call] = calls.as_slice() else {
            panic!("expected one captured singleton call, got {calls:?}");
        };
        let [emission] = call.emissions.as_slice() else {
            panic!(
                "expected one captured singleton emission, got {:?}",
                call.emissions
            );
        };
        assert_eq!(emission.kind, EmissionKind::SignBidirectional);
        assert_eq!(
            call.caller,
            Some(hex_32(CAPTURE_CALLER)),
            "the captured integrator is the ledger-recorded direct caller of the singleton"
        );
        let mut notification = decode_notification(&emission.payload);

        let caller_tree = crate::state::decode_contract_state(CAPTURE_CALLER_STATE)
            .expect("captured caller state decodes");
        let caller = hex_32(CAPTURE_CALLER);
        let mut source = FixtureSource::default();
        source.states.insert(
            (MidnightAddress::from_bytes(caller), capture_block_hash()),
            caller_tree,
        );

        let legacy_request = direct_indexer()
            .await
            .process_entry(
                &source,
                notification.clone(),
                call.caller.map(MidnightAddress::from_bytes),
                &capture_block_hash(),
                CAPTURE_HEIGHT,
                [0x55; 32],
                None,
                0,
            )
            .await
            .expect("captured entry processing does not hold");
        assert!(
            legacy_request.is_none(),
            "the old nonce-bearing record must not bypass the request decoder"
        );

        let captured_tree = source
            .states
            .get(&(MidnightAddress::from_bytes(caller), capture_block_hash()))
            .expect("captured caller state is installed");
        let requests_path = unpack_notification_v1(&notification)
            .expect("captured notification unpacks")
            .requests_path;
        let StateValue::Map(entries) = signet_field_node_by_path(captured_tree, &requests_path)
            .expect("captured requests field resolves")
        else {
            panic!("captured requests field is not a map");
        };
        let entry = entries
            .get(&key_of(hex_32(CAPTURE_REQUEST_ID)))
            .expect("captured request entry exists");
        let StateValue::Cell(cell) = &*entry else {
            panic!("captured request entry is not a cell");
        };
        // Reproduce a positional rehash without validating the legacy layout:
        // changing the map key must not let an undecodable record reach signing.
        use midnight_transient_crypto::fab::AlignedValueExt as _;
        use midnight_transient_crypto::hash::{transient_hash, upgrade_from_transient};
        let mut identity = (**cell).clone();
        let identity_atoms = identity.value.0.len() - 2;
        identity.value.0.truncate(identity_atoms);
        identity.alignment.0.truncate(identity_atoms);
        identity.value.0.drain(4..6);
        identity.alignment.0.drain(4..6);
        let mut preimage = Vec::new();
        identity.value_only_field_repr(&mut preimage);
        let request_id = upgrade_from_transient(transient_hash(&preimage)).0;
        notification.request_id = request_id;
        source.states.insert(
            (MidnightAddress::from_bytes(caller), capture_block_hash()),
            array_of(vec![
                StateValue::Null,
                StateValue::Null,
                StateValue::Null,
                StateValue::Null,
                map_of(vec![(key_of(request_id), (*entry).clone())]),
            ]),
        );

        let request = direct_indexer()
            .await
            .process_entry(
                &source,
                notification,
                call.caller.map(MidnightAddress::from_bytes),
                &capture_block_hash(),
                CAPTURE_HEIGHT,
                [0x55; 32],
                None,
                0,
            )
            .await
            .expect("legacy entry processing does not hold");
        assert!(
            request.is_none(),
            "rehashing cannot migrate a legacy record"
        );
    }

    #[tokio::test]
    async fn respond_emissions_emit_both_lifecycle_events_in_locator_order() {
        use k256::elliptic_curve::sec1::ToEncodedPoint as _;

        let encoded = k256::AffinePoint::GENERATOR.to_encoded_point(false);
        let mut x = [0u8; 32];
        x.copy_from_slice(encoded.x().expect("x"));
        let mut y = [0u8; 32];
        y.copy_from_slice(encoded.y().expect("y"));
        let respond_rid = [0x31; 32];
        let bidirectional_rid = [0x32; 32];
        let s1: [u8; 32] = k256::Scalar::from(9u64).to_bytes().into();
        let s2: [u8; 32] = k256::Scalar::from(10u64).to_bytes().into();
        let mut source = FixtureSource::default();
        source.set_responder_emissions(
            9,
            vec![ContractCallEmissions {
                phase: crate::emissions::TranscriptPhase::Guaranteed,
                physical_segment: 1,
                call_index: 4,
                caller: Some(CALLER),
                emissions: vec![
                    Emission {
                        kind: EmissionKind::SignatureResponded,
                        payload: response_payload(respond_rid, x, y, s1, 0),
                    },
                    Emission {
                        kind: EmissionKind::RespondBidirectional,
                        payload: crate::test_utils::bidirectional_response_payload(
                            bidirectional_rid,
                            mpc_primitives::PublishedAttestation {
                                block_height: 0x0102030405060708,
                                outcome_kind: mpc_primitives::AttestationOutcomeKind::Executed,
                                serialized_output_length: 32,
                                output_hash: [0x53; 32],
                                digest: [0x54; 32],
                            },
                            x,
                            y,
                            s2,
                            1,
                        ),
                    },
                ],
            }],
        );

        let events = direct_indexer()
            .await
            .process_block(&source, &block_ref(9))
            .await
            .expect("responses process");
        assert_eq!(events.len(), 2);
        let ChainEvent::Respond(respond) = &events[0] else {
            panic!("first locator must be Respond: {events:?}");
        };
        assert_eq!(respond.request_id, respond_rid);
        assert_eq!(respond.signature.s, k256::Scalar::from(9u64));
        let ChainEvent::RespondBidirectional(respond) = &events[1] else {
            panic!("second locator must be RespondBidirectional: {events:?}");
        };
        assert_eq!(respond.request_id, bidirectional_rid);
        assert_eq!(respond.signature.s, k256::Scalar::from(10u64));
        let attestation = respond
            .attestation
            .as_ref()
            .expect("Midnight response metadata");
        assert_eq!(attestation.block_height, 0x0102030405060708);
        assert_eq!(
            attestation.outcome_kind,
            mpc_primitives::AttestationOutcomeKind::Executed
        );
        assert_eq!(attestation.serialized_output_length, 32);
        assert_eq!(attestation.output_hash, [0x53; 32]);
        assert_eq!(attestation.digest, [0x54; 32]);
    }

    #[tokio::test]
    async fn an_invalid_response_is_dropped_without_hiding_the_next_emission() {
        use k256::elliptic_curve::sec1::ToEncodedPoint as _;

        let encoded = k256::AffinePoint::GENERATOR.to_encoded_point(false);
        let mut x = [0u8; 32];
        x.copy_from_slice(encoded.x().expect("x"));
        let mut y = [0u8; 32];
        y.copy_from_slice(encoded.y().expect("y"));
        let rid = [0x44; 32];
        let s: [u8; 32] = k256::Scalar::from(9u64).to_bytes().into();
        let mut source = FixtureSource::default();
        source.set_responder_emissions(
            9,
            vec![ContractCallEmissions {
                phase: crate::emissions::TranscriptPhase::Guaranteed,
                physical_segment: 1,
                call_index: 1,
                caller: Some(CALLER),
                emissions: vec![
                    Emission {
                        kind: EmissionKind::SignatureResponded,
                        payload: response_payload([0x43; 32], [0xff; 32], [0xff; 32], s, 0),
                    },
                    Emission {
                        kind: EmissionKind::RespondBidirectional,
                        payload: crate::test_utils::bidirectional_response_payload(
                            [0x45; 32],
                            mpc_primitives::PublishedAttestation {
                                block_height: 42,
                                outcome_kind: mpc_primitives::AttestationOutcomeKind::Executed,
                                serialized_output_length: 32,
                                output_hash: [0x53; 32],
                                digest: [0x54; 32],
                            },
                            x,
                            y,
                            s,
                            2,
                        ),
                    },
                    Emission {
                        kind: EmissionKind::SignatureResponded,
                        payload: response_payload(rid, x, y, s, 0),
                    },
                ],
            }],
        );

        let events = direct_indexer()
            .await
            .process_block(&source, &block_ref(9))
            .await
            .expect("invalid signature is a per-emission drop");
        assert_eq!(events.len(), 1);
        assert!(matches!(&events[0], ChainEvent::Respond(event) if event.request_id == rid));
    }

    #[tokio::test]
    async fn responses_count_only_from_the_responder_and_requests_only_from_the_singleton() {
        use k256::elliptic_curve::sec1::ToEncodedPoint as _;

        let encoded = k256::AffinePoint::GENERATOR.to_encoded_point(false);
        let mut x = [0u8; 32];
        x.copy_from_slice(encoded.x().expect("x"));
        let mut y = [0u8; 32];
        y.copy_from_slice(encoded.y().expect("y"));
        let s: [u8; 32] = k256::Scalar::from(9u64).to_bytes().into();
        let attestation = mpc_primitives::PublishedAttestation {
            block_height: 42,
            outcome_kind: mpc_primitives::AttestationOutcomeKind::Executed,
            serialized_output_length: 32,
            output_hash: [0x53; 32],
            digest: [0x54; 32],
        };
        let responses = |respond_rid, bidirectional_rid| ContractCallEmissions {
            phase: crate::emissions::TranscriptPhase::Guaranteed,
            physical_segment: 1,
            call_index: 0,
            caller: None,
            emissions: vec![
                Emission {
                    kind: EmissionKind::SignatureResponded,
                    payload: response_payload(respond_rid, x, y, s, 0),
                },
                Emission {
                    kind: EmissionKind::RespondBidirectional,
                    payload: crate::test_utils::bidirectional_response_payload(
                        bidirectional_rid,
                        attestation,
                        x,
                        y,
                        s,
                        0,
                    ),
                },
            ],
        };
        // A notification the singleton would sign: its caller holds the record.
        let (record, rid) = named_record_and_rid(7);
        let mut batch = batch(9, vec![responses([0x61; 32], [0x62; 32])]);
        batch.candidates[0].responder_calls = vec![
            responses([0x63; 32], [0x64; 32]),
            one_call(EmissionKind::SignBidirectional, notification(rid)).remove(0),
        ];
        let mut source = FixtureSource::default();
        source.emissions.insert(9, Some(batch));
        source.set_state(CALLER, 9, caller_state(&record, rid));

        let events = direct_indexer()
            .await
            .process_block(&source, &block_ref(9))
            .await
            .expect("misplaced emissions are per-emission drops");
        let request_ids: Vec<_> = events
            .iter()
            .map(|event| match event {
                ChainEvent::Respond(event) => event.request_id,
                ChainEvent::RespondBidirectional(event) => event.request_id,
                other => panic!("only the responder's responses may surface: {other:?}"),
            })
            .collect();
        assert_eq!(request_ids, vec![[0x63; 32], [0x64; 32]]);
    }

    #[tokio::test]
    async fn both_contracts_calls_are_processed_in_ledger_execution_order() {
        use crate::emissions::TranscriptPhase::{Fallible, Guaranteed};
        use k256::elliptic_curve::sec1::ToEncodedPoint as _;

        let encoded = k256::AffinePoint::GENERATOR.to_encoded_point(false);
        let mut x = [0u8; 32];
        x.copy_from_slice(encoded.x().expect("x"));
        let mut y = [0u8; 32];
        y.copy_from_slice(encoded.y().expect("y"));
        let s: [u8; 32] = k256::Scalar::from(9u64).to_bytes().into();
        let (record, rid) = named_record_and_rid(7);
        // In each case the singleton's notification comes first in the transaction and
        // the responder's response second, yet the ledger applies the response first:
        // every guaranteed phase precedes every fallible one, and within a phase the
        // segments run in order whatever position the calls hold.
        let cases = [
            ("phase", (Fallible, 1), (Guaranteed, 2)),
            ("segment", (Guaranteed, 2), (Guaranteed, 1)),
        ];
        for (
            case,
            (notification_phase, notification_segment),
            (response_phase, response_segment),
        ) in cases
        {
            let mut batch = batch(
                9,
                vec![ContractCallEmissions {
                    phase: notification_phase,
                    physical_segment: notification_segment,
                    call_index: 0,
                    ..one_call(EmissionKind::SignBidirectional, notification(rid)).remove(0)
                }],
            );
            batch.candidates[0].responder_calls = vec![ContractCallEmissions {
                phase: response_phase,
                physical_segment: response_segment,
                call_index: 1,
                ..one_call(
                    EmissionKind::SignatureResponded,
                    response_payload([0x66; 32], x, y, s, 0),
                )
                .remove(0)
            }];
            let mut source = FixtureSource::default();
            source.emissions.insert(9, Some(batch));
            source.set_state(CALLER, 9, caller_state(&record, rid));

            let events = direct_indexer()
                .await
                .process_block(&source, &block_ref(9))
                .await
                .expect("block processes");
            assert!(
                matches!(
                    events.as_slice(),
                    [ChainEvent::Respond(_), ChainEvent::SignRequest { .. }]
                ),
                "{case}: the response precedes the notification: {events:?}"
            );
        }
    }

    #[tokio::test]
    async fn a_block_hold_from_the_block_reader_halts_without_events() {
        let mut source = FixtureSource::default();
        source.emission_holds.insert(9, "contract-tx-undecodable");
        let indexer = direct_indexer().await;
        let (events_tx, mut events_rx) = chain_event_channel();
        let result = tokio::time::timeout(
            Duration::from_secs(1),
            indexer.index_block(
                &source,
                &events_tx,
                &block_ref(9),
                &CancellationToken::new(),
            ),
        )
        .await
        .expect("a BlockHold surfaces without retrying");
        let result = match result {
            Ok(_) => panic!("held block must fail"),
            Err(err) => err,
        };
        let block_hold = result
            .downcast_ref::<BlockHold>()
            .expect("typed BlockHold preserved");
        assert_eq!(block_hold.reason, "contract-tx-undecodable");
        assert!(events_rx.try_recv().is_err());
    }

    #[tokio::test]
    async fn a_caller_read_error_holds_the_block() {
        let (_record, rid) = named_record_and_rid(7);
        let mut source = FixtureSource::default();
        source.set_emissions(
            9,
            one_call(EmissionKind::SignBidirectional, notification(rid)),
        );
        source.set_state_error(CALLER, 9, "state is unavailable at the requested block");

        let err = direct_indexer()
            .await
            .process_block(&source, &block_ref(9))
            .await
            .expect_err("an unreadable caller state holds the block");
        assert!(
            format!("{err:#}").contains("state is unavailable at the requested block"),
            "{err:#}"
        );
    }

    #[tokio::test]
    async fn caller_data_failures_drop_only_the_affected_notification() {
        let (good, good_rid) = named_record_and_rid(7);
        let (_absent, absent_rid) = named_record_and_rid(8);
        let mut source = FixtureSource {
            head: 9,
            ..Default::default()
        };
        source.set_emissions(
            9,
            vec![ContractCallEmissions {
                phase: crate::emissions::TranscriptPhase::Guaranteed,
                physical_segment: 1,
                call_index: 1,
                caller: Some(CALLER),
                emissions: vec![
                    Emission {
                        kind: EmissionKind::SignBidirectional,
                        payload: notification_payload(2, [0x01; 32], CALLER, &[REQUESTS_FIELD]),
                    },
                    Emission {
                        kind: EmissionKind::SignBidirectional,
                        payload: notification_payload(1, [0x02; 32], CALLER, &[]),
                    },
                    Emission {
                        kind: EmissionKind::SignBidirectional,
                        payload: notification(absent_rid),
                    },
                    Emission {
                        kind: EmissionKind::SignBidirectional,
                        payload: notification(good_rid),
                    },
                ],
            }],
        );
        source.set_state(CALLER, 9, caller_state(&good, good_rid));

        let events = direct_indexer()
            .await
            .process_block(&source, &block_ref(9))
            .await
            .expect("caller data failures do not hold");
        assert_eq!(events.len(), 1);
        assert_request(
            events.into_iter().next().expect("good request"),
            good_rid,
            9,
        );
    }

    #[tokio::test]
    async fn caller_state_too_large_and_undecodable_are_per_entry_drops() {
        let (_record, rid) = named_record_and_rid(7);
        for failure in ["too-large", "undecodable"] {
            let mut source = FixtureSource::default();
            source.set_emissions(
                9,
                one_call(EmissionKind::SignBidirectional, notification(rid)),
            );
            if failure == "too-large" {
                source.set_oversized_state(CALLER, 9);
            } else {
                source.undecodable_states.insert(
                    (MidnightAddress::from_bytes(CALLER), hash_of(9)),
                    "unexpected state tag".to_string(),
                );
            }
            assert!(
                direct_indexer()
                    .await
                    .process_block(&source, &block_ref(9))
                    .await
                    .expect("entry is dropped")
                    .is_empty(),
                "{failure}"
            );
        }
    }

    #[tokio::test]
    async fn a_silent_singleton_call_only_warns_and_the_block_advances() {
        let mut source = FixtureSource::default();
        source.set_emissions(
            9,
            vec![ContractCallEmissions {
                phase: crate::emissions::TranscriptPhase::Guaranteed,
                physical_segment: 1,
                call_index: 6,
                caller: Some(CALLER),
                emissions: Vec::new(),
            }],
        );
        let indexer = direct_indexer().await;
        let (events_tx, mut events_rx) = chain_event_channel();
        indexer
            .index_block(
                &source,
                &events_tx,
                &block_ref(9),
                &CancellationToken::new(),
            )
            .await
            .expect("silent call is not a hold");
        assert_block(events_rx.recv().await.expect("Block event"), 9);
    }

    #[tokio::test]
    async fn run_emits_catchup_before_completed_and_live_blocks() {
        let (record, rid) = named_record_and_rid(7);
        let (mut source, live_tx) = with_live(8);
        source.set_emissions(
            7,
            one_call(EmissionKind::SignBidirectional, notification(rid)),
        );
        source.set_state(CALLER, 7, caller_state(&record, rid));
        live_tx.send(block_ref(9)).await.expect("queue live block");
        let mut harness = RunFixture::spawn(source, 5).await;
        assert_block(harness.next_event().await, 6);
        assert_request(harness.next_event().await, rid, 7);
        assert_block(harness.next_event().await, 7);
        assert_block(harness.next_event().await, 8);
        assert!(matches!(
            harness.next_event().await,
            ChainEvent::CatchupCompleted
        ));
        assert_block(harness.next_event().await, 9);
        harness.cancel_and_join().await;
    }

    #[tokio::test]
    async fn catchup_retries_a_transient_block_emission_read() {
        let (record, rid) = named_record_and_rid(7);
        let (mut source, live_tx) = with_live(8);
        source.set_emissions(
            7,
            one_call(EmissionKind::SignBidirectional, notification(rid)),
        );
        source.set_state(CALLER, 7, caller_state(&record, rid));
        source.set_transient_emission_error(7, 1, "connection reset by peer");

        let mut harness = RunFixture::spawn(source, 6).await;
        assert_request(harness.next_event().await, rid, 7);
        assert_block(harness.next_event().await, 7);
        assert_block(harness.next_event().await, 8);
        assert!(matches!(
            harness.next_event().await,
            ChainEvent::CatchupCompleted
        ));
        harness.cancel_and_join().await;
        drop(live_tx);
    }

    #[tokio::test]
    async fn run_returns_ok_on_cancel_mid_catchup() {
        let (reached_tx, mut reached_rx) = mpsc::channel(1);
        let (live_tx, live_rx) = mpsc::channel(8);
        let source = FixtureSource {
            head: 600,
            park_at: Some(103),
            reached: Some(reached_tx),
            live: tokio::sync::Mutex::new(Some(live_rx)),
            ..Default::default()
        };
        let mut harness = RunFixture::spawn(source, 100).await;
        assert_block(harness.next_event().await, 101);
        assert_block(harness.next_event().await, 102);
        assert_eq!(
            reached_rx.recv().await.expect("park reached"),
            "block_at:103"
        );
        assert!(harness.events_rx.try_recv().is_err());
        harness.cancel_and_join().await;
        drop(live_tx);
    }

    /// A run that ends in the middle of a step says which one, where and for how long, and a
    /// held block its hash. The node's URL may carry a key, so only its host is logged.
    #[tokio::test(start_paused = true)]
    async fn a_run_that_ends_mid_step_logs_the_step() {
        const HELD: &str = "midnight block processing held";
        const STOPPED: &str = "midnight indexer stopped in the middle of a step";
        #[derive(Clone, Copy, PartialEq)]
        enum End {
            Alone,
            /// Alone too: nobody takes its events.
            Unheard,
            Cancelled,
            Aborted,
        }

        let (reached_tx, mut reached_rx) = mpsc::channel(1);
        let parked_block = FixtureSource {
            head: 103,
            park_at: Some(102),
            reached: Some(reached_tx.clone()),
            ..Default::default()
        };
        let aborted_block = FixtureSource {
            head: 103,
            park_at: Some(102),
            reached: Some(reached_tx.clone()),
            ..Default::default()
        };
        let parked_head = FixtureSource {
            sampled_heads: Mutex::new([HeadSample::Park].into()),
            reached: Some(reached_tx),
            ..Default::default()
        };
        let failed_block = FixtureSource {
            head: 103,
            block_errors: [102].into(),
            ..Default::default()
        };
        let mut held_block = FixtureSource {
            head: 103,
            ..Default::default()
        };
        held_block.emission_holds.insert(102, "body-mismatch");
        let mut held_parent = FixtureSource {
            head: 103,
            holds_the_parent: true,
            ..Default::default()
        };
        held_parent.emission_holds.insert(102, "header-mismatch");
        let unheard_block = FixtureSource {
            head: 101,
            ..Default::default()
        };
        let idle = FixtureSource {
            head: 100,
            ..Default::default()
        };

        let quoted = |text: &str| format!("{text:?}");
        let block = quoted(&hash_of(102).to_string());
        let first = quoted(&hash_of(101).to_string());
        let cases = [
            (
                parked_block,
                End::Cancelled,
                Some((STOPPED, "resolve-block", Some("102"), None)),
            ),
            (
                parked_head,
                End::Cancelled,
                Some((STOPPED, "finalized-head", None, None)),
            ),
            (
                failed_block,
                End::Alone,
                Some((STOPPED, "resolve-block", Some("102"), None)),
            ),
            (
                aborted_block,
                End::Aborted,
                Some((STOPPED, "resolve-block", Some("102"), None)),
            ),
            (
                held_block,
                End::Alone,
                Some((HELD, "", Some("102"), Some(&block))),
            ),
            // Not the hash of 102: the held block is another one.
            (held_parent, End::Alone, Some((HELD, "", Some("101"), None))),
            (
                unheard_block,
                End::Unheard,
                Some((STOPPED, "emit-block", Some("101"), Some(&first))),
            ),
            (idle, End::Cancelled, None),
        ];
        for (source, end, expected) in cases {
            let parks = source.reached.is_some();
            let recorder = EventRecorder::default();
            // Keep a second scoped dispatch registered so callsites first reached by a
            // parallel test register against the live dispatches, not that thread's default.
            let _registration_guard =
                tracing::subscriber::set_default(tracing_subscriber::registry());
            let subscriber = tracing_subscriber::registry().with(recorder.clone());
            let _subscriber_guard = tracing::subscriber::set_default(subscriber);

            let state = MockStateManager::new();
            state.set_processed_block(Chain::Midnight, 100).await;
            let mut config = test_config();
            config.node_url = "https://user:hunter2@node.example/v0/hunter2?key=hunter2"
                .parse()
                .unwrap();
            let mut harness = RunFixture::spawn_with_config(source, state, config).await;
            if end == End::Unheard {
                harness.events_rx = mpsc::channel(1).1;
            }
            if parks {
                reached_rx.recv().await.expect("park reached");
                tokio::time::advance(Duration::from_secs(90)).await;
            } else {
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
            match end {
                End::Alone | End::Unheard => {
                    assert!(harness.handle.await.expect("the run ends").is_err())
                }
                End::Cancelled => harness.cancel_and_join().await,
                End::Aborted => {
                    harness.handle.abort();
                    assert!(harness.handle.await.unwrap_err().is_cancelled());
                }
            }

            let recorded = recorder.snapshot();
            let ends: Vec<_> = recorded
                .iter()
                .filter(|fields| {
                    fields
                        .get("message")
                        .is_some_and(|message| [HELD, STOPPED].contains(&message.as_str()))
                })
                .collect();
            let Some((message, step, height, block_hash)) = expected else {
                assert!(ends.is_empty(), "an idle run has no step: {ends:?}");
                continue;
            };
            let [line] = ends[..] else {
                panic!("expected one line, got {ends:?}");
            };
            let field = |name: &str| line.get(name).map(String::as_str);
            assert_eq!(field("message"), Some(message));
            assert_eq!(field("height"), height, "{line:?}");
            assert_eq!(field("block_hash"), block_hash.map(String::as_str));
            assert_eq!(field("node_host"), Some("\"node.example\""));
            assert!(!format!("{line:?}").contains("hunter2"), "{line:?}");
            if message == STOPPED {
                assert_eq!(field("step"), Some(quoted(step).as_str()));
                let elapsed = if parks { "90" } else { "0" };
                assert!(field("elapsed").unwrap().starts_with(elapsed), "{line:?}");
            }
        }
    }

    #[tokio::test]
    async fn run_leaves_the_persisted_checkpoint_to_the_block_consumer() {
        let (source, live_tx) = with_live(9);
        let mut harness = RunFixture::spawn(source, 5).await;
        for number in 6..=9 {
            assert_block(harness.next_event().await, number);
        }
        assert!(matches!(
            harness.next_event().await,
            ChainEvent::CatchupCompleted
        ));
        assert_eq!(
            harness.state.get_processed_block(Chain::Midnight).await,
            Some(5)
        );
        harness.cancel_and_join().await;
        drop(live_tx);
    }

    #[tokio::test]
    async fn run_anchors_at_head_without_catchup_and_skips_replayed_live_blocks() {
        let (source, live_tx) = with_live(8);
        let mut harness = RunFixture::spawn(source, None).await;
        assert!(matches!(
            harness.next_event().await,
            ChainEvent::CatchupCompleted
        ));
        live_tx.send(block_ref(8)).await.expect("replay anchor");
        live_tx.send(block_ref(9)).await.expect("new live block");
        assert_block(harness.next_event().await, 9);
        assert!(harness.events_rx.try_recv().is_err());
        harness.cancel_and_join().await;
    }

    #[tokio::test]
    async fn run_catches_up_from_block_one_on_a_zero_checkpoint_and_skips_without_one() {
        let (record, rid) = named_record_and_rid(7);
        let make_source = || {
            let (mut source, live_tx) = with_live(3);
            source.set_emissions(
                1,
                one_call(EmissionKind::SignBidirectional, notification(rid)),
            );
            source.set_state(CALLER, 1, caller_state(&record, rid));
            (source, live_tx)
        };

        let (source, live_tx) = make_source();
        let mut reset_to_one = RunFixture::spawn(source, Some(0)).await;
        assert_request(reset_to_one.next_event().await, rid, 1);
        assert_block(reset_to_one.next_event().await, 1);
        assert_block(reset_to_one.next_event().await, 2);
        assert_block(reset_to_one.next_event().await, 3);
        assert!(matches!(
            reset_to_one.next_event().await,
            ChainEvent::CatchupCompleted
        ));
        assert!(reset_to_one.events_rx.try_recv().is_err());
        reset_to_one.cancel_and_join().await;
        drop(live_tx);

        let (source, live_tx) = make_source();
        let mut fresh = RunFixture::spawn(source, None).await;
        assert!(matches!(
            fresh.next_event().await,
            ChainEvent::CatchupCompleted
        ));
        live_tx.send(block_ref(4)).await.expect("new live block");
        assert_block(fresh.next_event().await, 4);
        assert!(fresh.events_rx.try_recv().is_err());
        fresh.cancel_and_join().await;
    }

    #[tokio::test]
    async fn a_transient_anchor_error_fails_the_run() {
        let source = FixtureSource {
            head: 8,
            transient_head_errors: Mutex::new(1),
            ..Default::default()
        };
        let harness = RunFixture::spawn(source, 8).await;
        let err = harness
            .handle
            .await
            .expect("run task")
            .expect_err("anchor read errors fail the run for a supervised restart");
        assert!(err.to_string().contains("anchor"), "{err:#}");
    }

    #[tokio::test]
    async fn a_block_lookup_error_fails_the_run() {
        let source = FixtureSource {
            head: 10,
            block_errors: HashSet::from([9]),
            ..Default::default()
        };
        let harness = RunFixture::spawn(source, 8).await;
        let err = harness
            .handle
            .await
            .expect("run task")
            .expect_err("block lookup errors fail the run for a supervised restart");
        assert!(err.to_string().contains("block 9"), "{err:#}");
    }

    // Poll interval above `RunFixture::next_event`'s 5 s timeout, so a timed
    // sleep in a throttle arm fails the test before the event arrives.
    fn wide_poll_config() -> MidnightConfig {
        let mut config = test_config();
        config.indexer.poll_interval = Duration::from_secs(6);
        config
    }

    #[tokio::test(start_paused = true)]
    async fn throttled_anchor_and_poll_reads_keep_the_run_alive_and_catch_up_once() {
        let source = FixtureSource {
            sampled_heads: Mutex::new(VecDeque::from([
                HeadSample::Throttled,
                HeadSample::Block(block_ref(7)),
                HeadSample::Throttled,
                HeadSample::Block(block_ref(8)),
            ])),
            ..Default::default()
        };
        let state = MockStateManager::new();
        state.set_processed_block(Chain::Midnight, 6).await;
        let mut harness = RunFixture::spawn_with_config(source, state, wide_poll_config()).await;
        assert_block(harness.next_event().await, 7);
        assert!(matches!(
            harness.next_event().await,
            ChainEvent::CatchupCompleted
        ));
        tokio::time::advance(Duration::from_secs(6)).await;
        assert_block(harness.next_event().await, 8);
        assert_eq!(harness.successful_head_calls(), 2);
        assert!(harness.events_rx.try_recv().is_err());
        assert!(!harness.handle.is_finished(), "the run must stay alive");
        harness.cancel_and_join().await;
    }

    #[tokio::test(start_paused = true)]
    async fn a_one_shot_throttled_block_lookup_catches_up_without_a_second_park() {
        let source = FixtureSource {
            head: 10,
            throttled_block_errors: Mutex::new(HashSet::from([9])),
            ..Default::default()
        };
        let state = MockStateManager::new();
        state.set_processed_block(Chain::Midnight, 8).await;
        let mut harness = RunFixture::spawn_with_config(source, state, wide_poll_config()).await;
        assert_block(harness.next_event().await, 9);
        assert_block(harness.next_event().await, 10);
        assert!(matches!(
            harness.next_event().await,
            ChainEvent::CatchupCompleted
        ));
        assert!(harness.events_rx.try_recv().is_err());
        assert!(!harness.handle.is_finished(), "the run must stay alive");
        harness.cancel_and_join().await;
    }

    #[tokio::test(start_paused = true)]
    async fn a_throttled_block_emission_read_recovers_inside_the_run() {
        let (record, rid) = named_record_and_rid(7);
        let (mut source, live_tx) = with_live(8);
        source.set_emissions(
            7,
            one_call(EmissionKind::SignBidirectional, notification(rid)),
        );
        source.set_state(CALLER, 7, caller_state(&record, rid));
        source.set_transient_emission_throttle(7, 1);

        let state = MockStateManager::new();
        state.set_processed_block(Chain::Midnight, 6).await;
        let mut harness = RunFixture::spawn_with_config(source, state, wide_poll_config()).await;
        assert_request(harness.next_event().await, rid, 7);
        assert_block(harness.next_event().await, 7);
        assert_block(harness.next_event().await, 8);
        assert!(matches!(
            harness.next_event().await,
            ChainEvent::CatchupCompleted
        ));
        harness.cancel_and_join().await;
        drop(live_tx);
    }

    #[tokio::test]
    async fn live_retries_a_transient_block_emission_read() {
        let (record, rid) = named_record_and_rid(7);
        let (mut source, live_tx) = with_live(8);
        source.set_emissions(
            9,
            one_call(EmissionKind::SignBidirectional, notification(rid)),
        );
        source.set_state(CALLER, 9, caller_state(&record, rid));
        source.set_transient_emission_error(9, 1, "connection reset by peer");

        let mut harness = RunFixture::spawn(source, 8).await;
        assert!(matches!(
            harness.next_event().await,
            ChainEvent::CatchupCompleted
        ));
        live_tx.send(block_ref(9)).await.expect("send live block");
        assert_request(harness.next_event().await, rid, 9);
        assert_block(harness.next_event().await, 9);
        harness.cancel_and_join().await;
    }

    #[tokio::test(start_paused = true)]
    async fn a_persistent_block_error_fails_the_run_after_the_retry_budget() {
        let (_record, rid) = named_record_and_rid(7);
        let (mut source, live_tx) = with_live(8);
        source.set_emissions(
            9,
            one_call(EmissionKind::SignBidirectional, notification(rid)),
        );
        source.set_state_error(CALLER, 9, "connection reset by peer");

        let mut harness = RunFixture::spawn(source, 8).await;
        assert!(matches!(
            harness.next_event().await,
            ChainEvent::CatchupCompleted
        ));
        live_tx.send(block_ref(9)).await.expect("send live block");
        let err = harness
            .handle
            .await
            .expect("run task")
            .expect_err("persistent block errors exhaust the retry budget");
        let rendered = format!("{err:#}");
        assert!(rendered.contains("still failing after"), "{rendered}");
        assert!(rendered.contains("connection reset by peer"), "{rendered}");
        drop(live_tx);
    }

    /// The pre-engaged window exceeds the budget, so an entry-time deadline fails on
    /// the first post-park failure.
    #[tokio::test(start_paused = true)]
    async fn a_gate_park_does_not_spend_the_block_retry_budget() {
        let (mut source, live_tx) = with_live(8);
        let gate = SharedBackoff::with_cooldowns(
            RETRY_BUDGET + Duration::from_secs(5),
            Duration::from_secs(60),
        );
        gate.extend_cooldown();
        source.gate = Some(gate.clone());
        source.set_emission_answers(9, vec![EmissionAnswer::Transient]);
        let state = MockStateManager::new();
        state.set_processed_block(Chain::Midnight, 8).await;
        let mut harness = RunFixture::spawn_with_gate(source, state, test_config(), gate).await;
        assert!(matches!(
            harness.next_event().await,
            ChainEvent::CatchupCompleted
        ));
        live_tx.send(block_ref(9)).await.expect("send live block");

        // Above every parked window: the parked attempt, not the timeout, must end the wait.
        let event = tokio::time::timeout(Duration::from_secs(200), harness.events_rx.recv())
            .await
            .expect("block 9 lands after the parks")
            .expect("the budget must start after the park, not at entry");
        assert_block(event, 9);
        assert!(!harness.handle.is_finished(), "the run must stay alive");
        harness.cancel_and_join().await;
        drop(live_tx);
    }

    /// `start_paused` walks the parks; the `SystemTime` window never lapses, so every
    /// gated read parks again.
    #[tokio::test(start_paused = true)]
    async fn a_gate_park_between_two_failures_does_not_spend_the_block_retry_budget() {
        let (mut source, live_tx) = with_live(8);
        let gate = SharedBackoff::with_cooldowns(
            RETRY_BUDGET + Duration::from_secs(5),
            Duration::from_secs(60),
        );
        source.gate = Some(gate.clone());
        source.set_emission_answers(
            9,
            vec![
                EmissionAnswer::Transient,
                EmissionAnswer::Throttle,
                EmissionAnswer::Transient,
            ],
        );
        let state = MockStateManager::new();
        state.set_processed_block(Chain::Midnight, 8).await;
        let mut harness = RunFixture::spawn_with_gate(source, state, test_config(), gate).await;
        assert!(matches!(
            harness.next_event().await,
            ChainEvent::CatchupCompleted
        ));
        live_tx.send(block_ref(9)).await.expect("send live block");

        // Above every parked window: the parked attempt, not the timeout, must end the wait.
        let event = tokio::time::timeout(Duration::from_secs(200), harness.events_rx.recv())
            .await
            .expect("block 9 lands after the parks")
            .expect("the run must stay alive through the park");
        assert_block(event, 9);
        assert!(!harness.handle.is_finished(), "the run must stay alive");
        harness.cancel_and_join().await;
        drop(live_tx);
    }

    async fn await_reads(
        calls: &AtomicUsize,
        count: usize,
        handle: &tokio::task::JoinHandle<anyhow::Result<()>>,
    ) -> std::time::Instant {
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        while calls.load(Ordering::SeqCst) < count {
            assert!(
                std::time::Instant::now() < deadline,
                "the run never reached {count} reads"
            );
            assert!(
                !handle.is_finished(),
                "a throttled read must not fail the run into a restart"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        std::time::Instant::now()
    }

    #[tokio::test]
    async fn a_throttled_first_read_keeps_the_run_alive_until_cancelled() {
        let (address, calls, server) = http_status_server(403, "Forbidden").await;
        let mut config = test_config();
        config.node_url = format!("http://{address}").parse().unwrap();
        // Two windows over 500 ms: the park between the third and fourth reads
        // is observable, the whole sequence stays near two seconds.
        let gate =
            SharedBackoff::with_cooldowns(Duration::from_millis(300), Duration::from_millis(600));
        let indexer = MidnightIndexer::new(
            config,
            MockStateManager::new(),
            NoopChainTelemetry,
            test_root_pk(),
            gate.clone(),
        )
        .await
        .expect("indexer constructs");

        let (events_tx, _events_rx) = chain_event_channel();
        let cancel = CancellationToken::new();

        let handle = tokio::spawn({
            let cancel = cancel.clone();
            async move { indexer.run(events_tx, cancel).await }
        });

        let third = await_reads(&calls, 3, &handle).await;
        let fourth = await_reads(&calls, 4, &handle).await;
        assert!(
            fourth - third >= Duration::from_millis(500),
            "the run's gate must park the next attempt, waited {:?}",
            fourth - third
        );

        cancel.cancel();
        tokio::time::timeout(Duration::from_secs(5), handle)
            .await
            .expect("cancel lands during the read's gate park")
            .expect("run task")
            .expect("cancel returns Ok");
        server.abort();
        let _ = server.await;
    }

    #[tokio::test]
    async fn a_cancel_cuts_a_live_read_parked_by_a_standing_throttle() {
        let node = scripted_rpc_node(&[("chain_getHeader", vec![Err(403)])]).await;
        let parked_ms = Arc::new(AtomicU64::new(0));
        let rpc = MidnightRpc::new(
            &http_config(node.address),
            SharedBackoff::with_cooldowns(Duration::from_secs(5), Duration::from_secs(60)),
            parked_ms.clone(),
            Arc::new(Progress::new(hash_of(0), None)),
        )
        .expect("a client sends nothing");

        let cancel = CancellationToken::new();
        let handle = tokio::spawn({
            let cancel = cancel.clone();
            async move { TestIndexer::through_throttle(&cancel, || rpc.finalized_block_ref()).await }
        });

        // Wait until retry_read has charged the gate park.
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while node.calls("chain_getHeader") == 0 {
            assert!(
                std::time::Instant::now() < deadline,
                "the read never reached the node"
            );
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        tokio::time::sleep(Duration::from_millis(150)).await;
        assert!(
            parked_ms.load(Ordering::SeqCst) > 0,
            "the refused read must have charged its park before the cancel"
        );

        let started = std::time::Instant::now();
        cancel.cancel();
        let outcome = tokio::time::timeout(Duration::from_secs(2), handle)
            .await
            .expect("cancel must cut the parked read promptly")
            .expect("the wrapper task joins")
            .expect("the wrapper succeeds");
        assert!(
            outcome.is_none(),
            "cancellation returns the wrapper's Ok(None): {outcome:?}"
        );
        assert!(
            started.elapsed() < Duration::from_secs(4),
            "cancel must cut the 5 s park, took {:?}",
            started.elapsed()
        );
        assert_eq!(
            node.calls("chain_getHeader"),
            1,
            "the node must see exactly the refused call, not uncontrolled reattempts"
        );
    }

    #[tokio::test]
    async fn run_recatches_from_the_persisted_checkpoint_after_restart() {
        let (source, live_tx) = with_live(9);
        let mut first = RunFixture::spawn(source, 5).await;
        for number in 6..=9 {
            assert_block(first.next_event().await, number);
        }
        assert!(matches!(
            first.next_event().await,
            ChainEvent::CatchupCompleted
        ));
        let state = first.state.clone();
        first.cancel_and_join().await;
        drop(live_tx);
        state.set_processed_block(Chain::Midnight, 9).await;

        let (source, live_tx) = with_live(12);
        let mut second = RunFixture::spawn_with_state(source, state).await;
        for number in 10..=12 {
            assert_block(second.next_event().await, number);
        }
        assert!(matches!(
            second.next_event().await,
            ChainEvent::CatchupCompleted
        ));
        second.cancel_and_join().await;
        drop(live_tx);
    }

    fn fallible_notification(rid: [u8; 32]) -> Vec<ContractCallEmissions> {
        let mut calls = one_call(EmissionKind::SignBidirectional, notification(rid));
        calls[0].phase = crate::emissions::TranscriptPhase::Fallible;
        calls
    }

    #[tokio::test]
    async fn a_partial_success_signs_a_fallible_notification_only_for_a_new_record() {
        let (record, rid) = named_record_and_rid(7);
        let (other, other_rid) = named_record_and_rid(8);
        for (case, parent, signed) in [
            ("caller not yet deployed", None, true),
            (
                "record written in this block",
                Some(caller_state(&other, other_rid)),
                true,
            ),
            (
                "record already there",
                Some(caller_state(&record, rid)),
                false,
            ),
        ] {
            let mut source = FixtureSource::default();
            source.set_partial_success_emissions(9, fallible_notification(rid));
            source.set_state(CALLER, 9, caller_state(&record, rid));
            if let Some(parent) = parent {
                source.set_state(CALLER, 8, parent);
            }

            let events = direct_indexer()
                .await
                .process_block(&source, &block_ref(9))
                .await
                .expect("block processes");

            assert_eq!(events.len(), usize::from(signed), "{case}");
            for event in events {
                assert_request(event, rid, 9);
            }
        }
    }

    #[tokio::test]
    async fn a_parent_state_without_a_new_record_drops_with_its_own_reason() {
        let (record, rid) = named_record_and_rid(7);
        let (other, _) = named_record_and_rid(8);
        let wrong_id = array_of(vec![
            StateValue::Null,
            StateValue::Null,
            StateValue::Null,
            StateValue::Null,
            map_of(vec![(key_of(rid), cell_from_record(&other))]),
        ]);
        for (case, reason) in [
            ("undecodable", "parent-state-undecodable"),
            ("oversized", "parent-state-too-large"),
            ("requests field missing", "parent-requests-field-walk"),
            ("wrong id", "rid-mismatch"),
            ("already there", "request-preexisting"),
        ] {
            let mut source = FixtureSource::default();
            source.set_partial_success_emissions(9, fallible_notification(rid));
            source.set_state(CALLER, 9, caller_state(&record, rid));
            match case {
                "undecodable" => {
                    source.undecodable_states.insert(
                        (MidnightAddress::from_bytes(CALLER), hash_of(8)),
                        "unexpected state tag".to_string(),
                    );
                }
                "oversized" => source.set_oversized_state(CALLER, 8),
                "requests field missing" => {
                    source.set_state(CALLER, 8, array_of(vec![StateValue::Null]))
                }
                "wrong id" => source.set_state(CALLER, 8, wrong_id.clone()),
                _ => source.set_state(CALLER, 8, caller_state(&record, rid)),
            }

            let recorder = EventRecorder::default();
            // Keep a second scoped dispatch registered so callsites first reached by a
            // parallel test register against the live dispatches, not that thread's default.
            let _registration_guard =
                tracing::subscriber::set_default(tracing_subscriber::registry());
            let subscriber = tracing_subscriber::registry().with(recorder.clone());
            let _subscriber_guard = tracing::subscriber::set_default(subscriber);
            let events = direct_indexer()
                .await
                .process_block(&source, &block_ref(9))
                .await
                .expect("a parent state without a new record is a per-entry drop");

            assert!(events.is_empty(), "{case}");
            let reasons = recorder
                .snapshot()
                .into_iter()
                .filter_map(|fields| fields.get("reason").cloned())
                .collect::<Vec<_>>();
            assert!(
                reasons.contains(&format!("{reason:?}")),
                "{case}: expected {reason}, got {reasons:?}"
            );
        }
    }

    #[tokio::test]
    async fn only_a_partial_success_fallible_notification_needs_a_new_record() {
        let (record, rid) = named_record_and_rid(7);
        let guaranteed = one_call(EmissionKind::SignBidirectional, notification(rid));
        for (case, partial_success, calls) in [
            ("partial success, guaranteed", true, guaranteed.clone()),
            ("applied, guaranteed", false, guaranteed),
            ("applied, fallible", false, fallible_notification(rid)),
        ] {
            let mut source = FixtureSource::default();
            if partial_success {
                source.set_partial_success_emissions(9, calls);
            } else {
                source.set_emissions(9, calls);
            }
            source.set_state(CALLER, 9, caller_state(&record, rid));
            source.set_state_error(CALLER, 8, "the parent block must not be read");

            let events = direct_indexer()
                .await
                .process_block(&source, &block_ref(9))
                .await
                .expect("block processes");

            assert_eq!(events.len(), 1, "{case}");
            assert_request(events.into_iter().next().unwrap(), rid, 9);
        }
    }

    #[tokio::test]
    async fn an_unreadable_parent_state_holds_a_partial_success() {
        let (record, rid) = named_record_and_rid(7);
        let mut source = FixtureSource::default();
        source.set_partial_success_emissions(9, fallible_notification(rid));
        source.set_state(CALLER, 9, caller_state(&record, rid));
        source.set_state_error(CALLER, 8, "state is unavailable at the parent block");

        let err = direct_indexer()
            .await
            .process_block(&source, &block_ref(9))
            .await
            .expect_err("an unreadable parent state holds the block");
        assert!(
            format!("{err:#}").contains("state is unavailable at the parent block"),
            "{err:#}"
        );
    }

    #[tokio::test]
    async fn caller_contract_absent_is_a_per_entry_drop() {
        let (_record, rid) = named_record_and_rid(7);
        let mut source = FixtureSource {
            head: 9,
            ..Default::default()
        };
        source.set_emissions(
            9,
            one_call(EmissionKind::SignBidirectional, notification(rid)),
        );
        let events = direct_indexer()
            .await
            .process_block(&source, &block_ref(9))
            .await
            .expect("an absent caller contract is not a read failure");
        assert!(events.is_empty());
    }

    #[tokio::test]
    async fn path_walk_and_conversion_failures_drop_only_the_affected_entry() {
        let (good_record, good_rid) = named_record_and_rid(7);
        let mut bad_record = sample_record();
        bad_record.evm_mut().nonce = 8;
        bad_record.algo = crate::records::MpcSignatureAlgorithm::Reserved;
        let bad_rid = crate::hashing::compute_request_id(&bad_record).unwrap();
        let mut source = FixtureSource::default();
        source.set_emissions(
            9,
            vec![ContractCallEmissions {
                phase: crate::emissions::TranscriptPhase::Guaranteed,
                physical_segment: 1,
                call_index: 1,
                caller: Some(CALLER),
                emissions: vec![
                    Emission {
                        kind: EmissionKind::SignBidirectional,
                        payload: notification_payload(1, [0x81; 32], CALLER, &[9]),
                    },
                    Emission {
                        kind: EmissionKind::SignBidirectional,
                        payload: notification(bad_rid),
                    },
                    Emission {
                        kind: EmissionKind::SignBidirectional,
                        payload: notification(good_rid),
                    },
                ],
            }],
        );
        source.set_state(
            CALLER,
            9,
            array_of(vec![
                StateValue::Null,
                StateValue::Null,
                StateValue::Null,
                StateValue::Null,
                map_of(vec![
                    (key_of(bad_rid), cell_from_record(&bad_record)),
                    (key_of(good_rid), cell_from_record(&good_record)),
                ]),
            ]),
        );

        let events = direct_indexer()
            .await
            .process_block(&source, &block_ref(9))
            .await
            .expect("per-entry failures do not hold the block");
        assert_eq!(events.len(), 1);
        assert_request(
            events.into_iter().next().expect("good request"),
            good_rid,
            9,
        );
    }

    #[tokio::test]
    async fn emit_block_does_not_double_count_requests() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};

        #[derive(Clone, Default)]
        struct CountingTelemetry(Arc<AtomicUsize>);

        impl ChainTelemetry for CountingTelemetry {
            fn block_indexed(&self, _block_number: u64) {}
            fn block_finalized(&self, _block_number: u64) {}
            fn checkpoint_created(&self, _block_number: u64) {}
            fn request_indexed_at(
                &self,
                _block_timestamp: u64,
                _kind: mpc_primitives::RequestKind,
            ) {
                self.0.fetch_add(1, Ordering::Relaxed);
            }
            fn request_indexed(&self, _kind: mpc_primitives::RequestKind) {
                self.0.fetch_add(1, Ordering::Relaxed);
            }
            fn bidirectional_extraction_failed(
                &self,
                _kind: mpc_chain_integration_core::ExtractionFailureKind,
            ) {
            }
        }

        let (record, rid) = named_record_and_rid(7);
        let (mut source, live_tx) = with_live(9);
        source.set_emissions(
            9,
            one_call(EmissionKind::SignBidirectional, notification(rid)),
        );
        source.set_state(CALLER, 9, caller_state(&record, rid));
        let state = MockStateManager::new();
        state.set_processed_block(Chain::Midnight, 8).await;
        let counted = CountingTelemetry::default();
        let indexer = MidnightIndexer::new(
            test_config(),
            state,
            counted.clone(),
            test_root_pk(),
            SharedBackoff::new(),
        )
        .await
        .expect("indexer constructs");
        let (events_tx, mut events_rx) = chain_event_channel();
        let cancel = CancellationToken::new();
        let handle = tokio::spawn({
            let cancel = cancel.clone();
            async move { indexer.run_with_source(&source, events_tx, cancel).await }
        });
        loop {
            if matches!(events_rx.recv().await.expect("event"), ChainEvent::Block(9)) {
                break;
            }
        }
        assert_eq!(counted.0.load(Ordering::Relaxed), 0);
        cancel.cancel();
        handle.await.expect("run task").expect("cancel returns Ok");
        drop(live_tx);
    }

    #[tokio::test]
    async fn midnight_indexer_new_rejects_zero_poll_interval() {
        let mut config = test_config();
        config.indexer.poll_interval = std::time::Duration::ZERO;
        let err = match MidnightIndexer::new(
            config,
            MockStateManager::new(),
            NoopChainTelemetry,
            test_root_pk(),
            SharedBackoff::new(),
        )
        .await
        {
            Ok(_) => panic!("invalid config must fail"),
            Err(err) => err,
        };
        assert!(err.to_string().contains("poll_interval"));
    }
}
