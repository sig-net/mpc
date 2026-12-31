use std::collections::BTreeSet;
use std::pin::Pin;
use std::str::FromStr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::Context;
use async_trait::async_trait;
use futures_util::Stream;
use futures_util::stream::{self, StreamExt};
use mpc_chain_integration_core::{
    ChainIndexer, ChainTelemetry, NoopPublisherTelemetry, StateManager,
    utils::retry::{SharedBackoff, is_retryable_typed, retry_until_ok_or_terminal},
};
use mpc_primitives::{Chain, ChainConfig as _, ChainEvent};
use solana_sdk::{hash::Hash, pubkey::Pubkey, signature::Signature};
use solana_transaction_status_client_types::{EncodedTransactionWithStatusMeta, UiConfirmedBlock};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use crate::client::{CATCHUP_PAGE_SIZE, SolanaCatchupBlock, skipped_code};
use crate::config::SolIndexerConfig;
use crate::events::chain_events;
use crate::{SolConfig, SolanaClient};

/// Per-run state for the indexer poll loop.
/// Seeded once from persisted state (resume point), then advanced by drained ticks.
#[derive(Clone, Copy)]
struct PollState {
    /// Slot the next tick starts draining from
    // TODO: https://github.com/sig-net/mpc/issues/777
    next_start: u64,
    /// Highest anchor slot observed this run; `None` until the first tick.
    last_observed_slot: Option<u64>,
    /// When `last_observed_slot` last advanced.
    slot_last_advanced_at: Instant,
    /// Whether [`ChainEvent::CatchupCompleted`] has been emitted
    caught_up: bool,
}

impl PollState {
    /// Initialize from persisted state (resume point) or the current anchor slot if none exists.
    async fn resumed<S: StateManager>(state_manager: &S, seed_anchor: u64) -> Self {
        // The persisted watermark is the last fully drained slot, so the next tick starts at the next slot.
        let next_start = state_manager
            .get_processed_block(Chain::Solana)
            .await
            .map(|n| n.saturating_add(1))
            .unwrap_or(seed_anchor);

        Self {
            next_start,
            last_observed_slot: None,
            slot_last_advanced_at: Instant::now(),
            caught_up: false,
        }
    }

    /// Slot-stall watchdog: only a strictly greater anchor counts as progress
    /// Warns at half the budget, bails at the full budget so the supervisor
    /// restarts and surfaces the frozen node (dense markers cover only
    /// drained slots, so a frozen anchor stops `Block` flow; this trips
    /// sooner than the supervisor's block-event timeout)
    fn observe_anchor(self, anchor: u64, timeout: Duration) -> anyhow::Result<Self> {
        // Only a strictly greater anchor counts as progress
        match self.last_observed_slot {
            Some(prev) if anchor > prev => Ok(Self {
                last_observed_slot: Some(anchor),
                slot_last_advanced_at: Instant::now(),
                ..self
            }),
            // If the anchor has not advanced, check how long it has been stalled for
            Some(prev) => {
                let stalled_for = self.slot_last_advanced_at.elapsed();
                if stalled_for >= timeout {
                    anyhow::bail!(
                        "solana observed slot frozen at {prev} for {stalled_for:?}; \
                         bailing so the supervisor restarts and surfaces it"
                    );
                }
                if stalled_for >= timeout / 2 {
                    tracing::warn!(
                        last_slot = prev,
                        ?stalled_for,
                        "solana observed slot has not advanced; RPC node may be frozen"
                    );
                }
                Ok(self)
            }
            // If this is the first tick, seed the last observed slot so the watchdog has a baseline
            None => Ok(Self {
                last_observed_slot: Some(anchor),
                slot_last_advanced_at: Instant::now(),
                ..self
            }),
        }
    }

    /// Advance past a drained tick. The next tick starts at the anchor, and `CatchupCompleted` is emitted.
    fn drained(self, anchor: u64) -> Self {
        Self {
            next_start: self.next_start.max(anchor),
            caught_up: true,
            ..self
        }
    }
}

pub struct SolanaIndexer<S: StateManager, T: ChainTelemetry> {
    program_id: Pubkey,
    client: SolanaClient,
    config: SolIndexerConfig,
    /// Frozen-anchor budget from `feed_stall_timeout_secs`; tests override.
    slot_stall_timeout: Duration,
    state_manager: S,
    telemetry: T,
}

type CatchupBlockItem = (u64, SolanaCatchupBlock);

impl<S: StateManager, T: ChainTelemetry> SolanaIndexer<S, T> {
    /// Delay between retries of transient RPC failures
    const RETRY_DELAY: Duration = Duration::from_millis(500);

    /// Current finalized anchor slot, or `None` on cancellation.
    async fn next_anchor(&self, cancel: &CancellationToken) -> Option<anyhow::Result<u64>> {
        tokio::select! {
            _ = cancel.cancelled() => None,
            slot = self.client.get_slot_finalized() => Some(
                slot.context("solana failed to fetch anchor slot")
            ),
        }
    }

    pub fn new(
        config: SolConfig,
        state_manager: S,
        telemetry: T,
        shared_backoff: SharedBackoff,
    ) -> anyhow::Result<Self> {
        let client = SolanaClient::for_indexer(
            config.rpc_http_url.clone(),
            config.program_address,
            Arc::new(NoopPublisherTelemetry), // Indexer does not publish
            shared_backoff,
        );

        Ok(Self {
            program_id: config.program_address,
            client,
            config: config.indexer,
            slot_stall_timeout: Duration::from_secs(Chain::Solana.feed_stall_timeout_secs()),
            state_manager,
            telemetry,
        })
    }

    /// Catchup items in `[start_slot, anchor)` fetched in chunks.
    /// `fetch_slots` failures are propagated so the supervisor can restart.
    pub async fn catchup_blocks(
        &self,
        anchor_height: u64,
        start_slot: u64,
    ) -> anyhow::Result<
        Pin<Box<dyn Stream<Item = anyhow::Result<CatchupBlockItem>> + Send + 'static>>,
    > {
        #[cfg(feature = "bench")]
        crate::bench::rpc_reset();

        let end_slot = anchor_height.saturating_sub(1);
        if start_slot > end_slot {
            tracing::info!(anchor_slot = anchor_height, "solana catchup not required");
            return Ok(Box::pin(stream::empty()));
        }

        tracing::info!(
            anchor_slot = anchor_height,
            start_slot,
            end_slot,
            "solana catchup started"
        );

        let newest_first_pages =
            Self::paginate_slots(self.client.clone(), self.program_id, start_slot, end_slot);
        let ordered_pages = Self::order_and_chunk_pages(
            newest_first_pages,
            start_slot,
            end_slot,
            CATCHUP_PAGE_SIZE,
        );

        Ok(Self::fetch_blocks_for_pages(
            self.client.clone(),
            ordered_pages,
        ))
    }

    /// Collect newest-first signature pages and emit globally ascending,
    /// deduplicated slot chunks. Keeping this as a lazy stream lets the caller
    /// cancel catchup while signature pagination is still in progress.
    fn order_and_chunk_pages(
        pages: impl Stream<Item = anyhow::Result<BTreeSet<u64>>> + Send + 'static,
        start_slot: u64,
        end_slot: u64,
        chunk_size: usize,
    ) -> impl Stream<Item = anyhow::Result<BTreeSet<u64>>> + Send + 'static {
        stream::once(async move {
            futures_util::pin_mut!(pages);

            let started_at = Instant::now();
            let mut signature_pages = 0usize;
            let mut ordered_slots = BTreeSet::new();
            while let Some(page) = pages.next().await {
                signature_pages += 1;
                ordered_slots.extend(page?);
            }

            tracing::info!(
                start_slot,
                end_slot,
                signature_pages,
                unique_slots = ordered_slots.len(),
                elapsed = ?started_at.elapsed(),
                "solana catchup signature pagination complete"
            );

            #[cfg(feature = "bench")]
            crate::bench::add_sig_fetch_time(started_at.elapsed());

            Ok::<_, anyhow::Error>(Self::chunk_slots(ordered_slots, chunk_size))
        })
        .flat_map(|result| {
            let chunks: Vec<anyhow::Result<BTreeSet<u64>>> = match result {
                Ok(chunks) => chunks.into_iter().map(Ok).collect(),
                Err(err) => vec![Err(err)],
            };
            stream::iter(chunks)
        })
    }

    /// Split globally ordered slots into bounded, ascending chunks. Collecting
    /// all slot numbers first is necessary because Solana signature pages are
    /// returned newest-to-oldest, while request lifecycle events must be
    /// replayed oldest-to-newest.
    fn chunk_slots(slots: BTreeSet<u64>, chunk_size: usize) -> Vec<BTreeSet<u64>> {
        debug_assert!(chunk_size > 0, "catchup slot chunk size must be positive");

        slots.into_iter().fold(Vec::new(), |mut chunks, slot| {
            match chunks.last_mut() {
                Some(chunk) if chunk.len() < chunk_size => {
                    chunk.insert(slot);
                }
                _ => chunks.push(BTreeSet::from([slot])),
            }
            chunks
        })
    }

    /// Paginate `getSignaturesForAddress` backwards from the anchor, yielding
    /// pages of slots within `[start_slot, end_slot]`. Stops once the cursor
    /// walks past `start_slot` or the RPC runs dry.
    fn paginate_slots(
        client: SolanaClient,
        program_id: Pubkey,
        start_slot: u64,
        end_slot: u64,
    ) -> impl Stream<Item = anyhow::Result<BTreeSet<u64>>> {
        struct PageState {
            client: SolanaClient,
            program_id: Pubkey,
            start_slot: u64,
            end_slot: u64,
            cursor: Option<Signature>,
            finished: bool,
        }

        stream::unfold(
            PageState {
                client,
                program_id,
                start_slot,
                end_slot,
                cursor: None,
                finished: false,
            },
            |mut state| async move {
                if state.finished {
                    return None;
                }

                let batch = match state
                    .client
                    .fetch_signatures_from_latest(&state.program_id, state.cursor)
                    .await
                {
                    Ok(b) if b.is_empty() => return None,
                    Ok(b) => b,
                    Err(e) => {
                        state.finished = true;
                        return Some((Err(e), state));
                    }
                };

                state.cursor = batch
                    .last()
                    .and_then(|s| Signature::from_str(&s.signature).ok());
                if state.cursor.is_none() {
                    state.finished = true;
                }

                let mut slots = BTreeSet::new();
                for sig in batch {
                    if sig.slot < state.start_slot {
                        state.finished = true;
                    } else if sig.slot <= state.end_slot {
                        slots.insert(sig.slot);
                    }
                }

                Some((Ok(slots), state))
            },
        )
    }

    /// Fetch blocks for each page of slots and flatten into a stream of `(slot, block)` items.
    fn fetch_blocks_for_pages(
        client: SolanaClient,
        pages: impl Stream<Item = anyhow::Result<BTreeSet<u64>>> + Send + 'static,
    ) -> Pin<Box<dyn Stream<Item = anyhow::Result<CatchupBlockItem>> + Send + 'static>> {
        let stream = pages
            .filter_map(|res| async move {
                match res {
                    Ok(slots) if slots.is_empty() => None,
                    Ok(slots) => Some(Ok(slots)),
                    Err(e) => Some(Err(e)),
                }
            })
            // This must remain sequential and order-preserving: lifecycle
            // events in older slots must reach the backlog before newer ones.
            // Using buffer_unordered here would undo global slot ordering.
            .then(move |res| {
                let client = client.clone();
                async move {
                    let slots = res?;
                    let mut blocks = client.fetch_blocks_for_slots(slots.clone()).await?;
                    let items: Vec<CatchupBlockItem> = slots
                        .into_iter()
                        .map(|s| {
                            let block = blocks.remove(&s).unwrap_or(SolanaCatchupBlock::Missing);
                            (s, block)
                        })
                        .collect();
                    Ok::<_, anyhow::Error>(items)
                }
            })
            .map(|res| match res {
                Ok(items) => {
                    let stream_items: Vec<anyhow::Result<CatchupBlockItem>> =
                        items.into_iter().map(Ok).collect();
                    stream::iter(stream_items)
                }
                Err(e) => stream::iter(vec![Err(e)]),
            })
            .flatten();

        Box::pin(stream)
    }

    pub async fn process_catchup_item(
        &self,
        events_tx: &mpsc::Sender<ChainEvent>,
        slot: u64,
        block: &SolanaCatchupBlock,
    ) -> anyhow::Result<()> {
        match block {
            SolanaCatchupBlock::Block(block) => self.process_block(events_tx, slot, block).await,
            SolanaCatchupBlock::Missing => {
                #[cfg(feature = "bench")]
                let started_at = Instant::now();
                let block = match self.client.get_block(slot).await {
                    Ok(block) => block,
                    Err(err) => {
                        let Some(code) = skipped_code(&err) else {
                            return Err(err);
                        };
                        // Slot-unavailable on this backend: consumed as
                        // least-loss (false advance loses one slot, a
                        // false stall loses everything after it).
                        tracing::warn!(
                            slot,
                            code,
                            "signature walk claimed activity but this backend reports the slot skipped or missing; advancing as least-loss"
                        );
                        events_tx
                            .send(ChainEvent::Block(slot))
                            .await
                            .context("failed to send solana block marker event")?;
                        self.telemetry.block_indexed(slot);
                        #[cfg(feature = "bench")]
                        crate::bench::inc_marker();
                        return Ok(());
                    }
                };
                #[cfg(feature = "bench")]
                crate::bench::add_refetch_time(started_at.elapsed());
                self.process_block(events_tx, slot, &block).await
            }
        }
    }

    /// Retries `process_catchup_item` at fixed `RETRY_DELAY` intervals until it
    /// succeeds, `cancel` fires, or a terminal error is returned to the caller.
    async fn process_catchup_retrying(
        &self,
        events_tx: &mpsc::Sender<ChainEvent>,
        slot: u64,
        block: &SolanaCatchupBlock,
        cancel: &CancellationToken,
    ) -> anyhow::Result<()> {
        // The first attempt uses the captured block; retries re-fetch live data
        // (a transient fault like an undecodable served transaction may heal).
        match self.process_catchup_item(events_tx, slot, block).await {
            Ok(()) => return Ok(()),
            Err(err) if !is_retryable_typed(&err) => {
                return Err(err.context(format!("slot {slot}")));
            }
            Err(_) => {}
        }
        retry_until_ok_or_terminal(
            cancel,
            Self::RETRY_DELAY,
            "solana catchup block processing",
            || async {
                self.process_catchup_item(events_tx, slot, &SolanaCatchupBlock::Missing)
                    .await
                    .with_context(|| format!("slot {slot}"))
            },
        )
        .await
    }

    /// Drain `[start_slot, anchor)`: process active slots in order and emit a
    /// `Block` marker for every inactive slot, so each drained slot produces
    /// exactly one marker, in order.
    //
    // TODO: the anchor (`getSlot`) and the signature walk
    // (`getSignaturesForAddress`) may be served by different RPC backends
    // behind a load balancer. A lagging signatures backend reports the top
    // of the range empty, so markers advance the watermark past slots the
    // walk never actually verified — silent loss. Consider discounting the
    // anchor by a requery margin before draining, so both the drain range
    // and the emitted markers stay behind the verified head.
    pub async fn drain_range(
        &self,
        events_tx: &mpsc::Sender<ChainEvent>,
        anchor: u64,
        start_slot: u64,
        cancel: &CancellationToken,
    ) -> anyhow::Result<()> {
        let mut catchup_iter = self.catchup_blocks(anchor, start_slot).await?;
        let mut next_marker = start_slot;
        loop {
            let item = tokio::select! {
                _ = cancel.cancelled() => return Ok(()),
                item = catchup_iter.next() => item,
            };
            // Stream end is a landmark at the anchor: it flushes the
            // trailing inactive slots, then exits the drain.
            let (landmark, block) = match item {
                Some(res) => {
                    // Propagate RPC page errors so supervisor restarts cleanly
                    let (slot, block) = res?;
                    (slot, Some(block))
                }
                None => (anchor, None),
            };
            #[cfg(feature = "bench")]
            let marker_started_at = Instant::now();
            self.emit_block_markers_for_drained_inactive_slots(
                events_tx,
                next_marker..landmark,
                cancel,
            )
            .await?;
            #[cfg(feature = "bench")]
            crate::bench::add_marker_time(marker_started_at.elapsed());
            let Some(block) = block else { break };
            self.process_catchup_retrying(events_tx, landmark, &block, cancel)
                .await?;
            next_marker = landmark + 1;
        }
        Ok(())
    }

    /// Emit a `Block` marker for each drained slot that had no
    /// program activity (active slots emit their own marker via
    /// `process_block`).
    async fn emit_block_markers_for_drained_inactive_slots(
        &self,
        events_tx: &mpsc::Sender<ChainEvent>,
        slots: std::ops::Range<u64>,
        cancel: &CancellationToken,
    ) -> anyhow::Result<()> {
        for slot in slots {
            tokio::select! {
                _ = cancel.cancelled() => return Ok(()),
                res = events_tx.send(ChainEvent::Block(slot)) => {
                    res.context("failed to send solana block marker event")?;
                    self.telemetry.block_indexed(slot);
                    #[cfg(feature = "bench")]
                    crate::bench::inc_marker();
                }
            }
        }
        Ok(())
    }

    async fn process_block(
        &self,
        events_tx: &mpsc::Sender<ChainEvent>,
        height: u64,
        block: &UiConfirmedBlock,
    ) -> anyhow::Result<()> {
        #[cfg(feature = "bench")]
        let started_at = Instant::now();

        // Collected first: a block that fails part-way is retried whole, so it
        // must not have emitted anything.
        let mut events = Vec::new();
        if let Some(transactions) = &block.transactions {
            // The containing finalized block supplies entropy shared by every node.
            let block_entropy = Hash::from_str(&block.blockhash)
                .with_context(|| format!("invalid blockhash for finalized Solana slot {height}"))?
                .to_bytes();
            let block_time = block.block_time.and_then(|t| u64::try_from(t).ok());
            for tx in transactions {
                events.extend(transaction_events(
                    &self.program_id,
                    block_time,
                    block_entropy,
                    tx,
                )?);
            }
        }
        events.push(ChainEvent::Block(height));
        for event in events {
            events_tx.send(event).await?;
        }

        // Indexed means emitted: catchup retries a failed block until it succeeds.
        self.telemetry.block_indexed(height);

        #[cfg(feature = "bench")]
        {
            crate::bench::add_process_time(started_at.elapsed());
            if crate::bench::inc_slot().is_multiple_of(100) {
                crate::bench::report_metrics("catchup_progress");
            }
        }

        Ok(())
    }
}

/// The events of a single transaction from a fetched block. Failed transactions
/// never produce durable state on chain, so their events must not be indexed.
fn transaction_events(
    program_id: &Pubkey,
    block_time: Option<u64>,
    block_entropy: [u8; 32],
    tx: &EncodedTransactionWithStatusMeta,
) -> anyhow::Result<Vec<ChainEvent>> {
    match tx.meta.as_ref() {
        Some(meta) if meta.err.is_none() => chain_events(program_id, block_time, block_entropy, tx),
        _ => Ok(Vec::new()),
    }
}

#[async_trait]
impl<S: StateManager, T: ChainTelemetry> ChainIndexer for SolanaIndexer<S, T> {
    const CHAIN: Chain = Chain::Solana;

    async fn run(
        &self,
        events_tx: mpsc::Sender<ChainEvent>,
        cancel: CancellationToken,
    ) -> anyhow::Result<()> {
        // Seed the resume point before entering the loop
        let Some(seed) = self.next_anchor(&cancel).await else {
            return Ok(());
        };
        let mut state = PollState::resumed(&self.state_manager, seed?).await;

        loop {
            let Some(res) = self.next_anchor(&cancel).await else {
                return Ok(());
            };
            let anchor = res?;
            state = state.observe_anchor(anchor, self.slot_stall_timeout)?;

            let tick_started_at = Instant::now();
            self.drain_range(&events_tx, anchor, state.next_start, &cancel)
                .await?;

            let was_caught_up = state.caught_up;
            state = state.drained(anchor);

            if !was_caught_up {
                tracing::info!(
                    anchor_slot = anchor,
                    elapsed = ?tick_started_at.elapsed(),
                    "solana catchup complete"
                );
                events_tx
                    .send(ChainEvent::CatchupCompleted)
                    .await
                    .context("failed to send catchup completed event")?;
            } else {
                tracing::debug!(
                    anchor_slot = anchor,
                    elapsed = ?tick_started_at.elapsed(),
                    "solana poll iteration complete"
                );
            }

            tokio::select! {
                _ = cancel.cancelled() => return Ok(()),
                _ = tokio::time::sleep(self.config.poll_interval) => {}
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, VecDeque};

    use crate::test_utils::{signatures_response, unique_signature_entry as signature_entry};

    use super::*;
    use crate::events::SolanaSignEvent;
    use crate::solana_signet_program::events::{SignatureRequestedEvent, SignatureRespondedEvent};
    use crate::test_utils::sign_bidirectional_ix_data;
    use anchor_lang::{AnchorSerialize, Discriminator};
    use base64::{Engine as _, prelude::BASE64_STANDARD};
    use mpc_chain_integration_core::{
        MockStateManager, NoopChainTelemetry,
        utils::{
            hashing::hash_payload,
            retry::{SharedBackoff, is_retryable},
        },
    };
    use mpc_primitives::SignId;
    use solana_commitment_config::CommitmentLevel;
    use solana_rpc_client_api::custom_error::{
        JSON_RPC_SERVER_ERROR_BLOCK_NOT_AVAILABLE,
        JSON_RPC_SERVER_ERROR_LONG_TERM_STORAGE_SLOT_SKIPPED, JSON_RPC_SERVER_ERROR_SLOT_SKIPPED,
    };
    use solana_sdk::instruction::Instruction;
    use solana_sdk::message::compiled_instruction::CompiledInstruction;
    use solana_sdk::message::v0::{self, MessageAddressTableLookup};
    use solana_sdk::message::{Message, MessageHeader, VersionedMessage, v1};
    use solana_sdk::pubkey::Pubkey;
    use solana_sdk::transaction::VersionedTransaction;
    use solana_transaction_status_client_types::{
        TransactionDetails, UiTransactionEncoding, UiTransactionStatusMeta,
    };

    /// Create a test indexer with a mock state manager and a given RPC URL.
    fn test_indexer(
        url: &str,
        state_manager: MockStateManager,
    ) -> SolanaIndexer<MockStateManager, NoopChainTelemetry> {
        test_indexer_with_telemetry(url, state_manager, NoopChainTelemetry)
    }

    fn test_indexer_with_telemetry<T: ChainTelemetry>(
        url: &str,
        state_manager: MockStateManager,
        telemetry: T,
    ) -> SolanaIndexer<MockStateManager, T> {
        let program_id = Pubkey::new_unique();
        let client = SolanaClient::for_indexer(
            url.parse().unwrap(),
            program_id,
            Arc::new(NoopPublisherTelemetry),
            SharedBackoff::new(),
        )
        .with_fast_retry();
        SolanaIndexer {
            program_id,
            client,
            config: SolIndexerConfig::default(),
            slot_stall_timeout: Duration::from_secs(30),
            state_manager,
            telemetry,
        }
    }

    #[derive(Clone, Default)]
    struct RecordingTelemetry {
        indexed: Arc<std::sync::Mutex<Vec<u64>>>,
    }

    impl ChainTelemetry for RecordingTelemetry {
        fn block_indexed(&self, block_number: u64) {
            self.indexed.lock().unwrap().push(block_number);
        }
        fn block_finalized(&self, _block_number: u64) {}
        fn checkpoint_created(&self, _block_number: u64) {}
        fn request_indexed_at(&self, _block_timestamp: u64, _kind: mpc_primitives::RequestKind) {}
        fn request_indexed(&self, _kind: mpc_primitives::RequestKind) {}
        fn bidirectional_extraction_failed(
            &self,
            _kind: mpc_chain_integration_core::ExtractionFailureKind,
        ) {
        }
    }

    /// Create a mock JSON-RPC response for a block at a given slot.
    fn block_response(id: usize, slot: u64) -> serde_json::Value {
        serde_json::json!({
            "id": id,
            "result": {
                "blockHeight": slot,
                "blockTime": null,
                "blockhash": "11111111111111111111111111111111",
                "parentSlot": slot.saturating_sub(1),
                "previousBlockhash": "11111111111111111111111111111111",
                "transactions": [],
                "rewards": []
            }
        })
    }

    fn cpi_event_instruction<T: AnchorSerialize + Discriminator>(event: &T) -> String {
        let mut data = anchor_lang::event::EVENT_IX_TAG_LE.to_vec();
        data.extend_from_slice(T::DISCRIMINATOR);
        event.serialize(&mut data).unwrap();
        solana_sdk::bs58::encode(data).into_string()
    }

    /// A base64 `getBlock` transaction: a legacy message with the program at account
    /// index 1 and one inner instruction of the program carrying `event_data`.
    fn event_transaction(
        program_id: Pubkey,
        signature: Signature,
        event_data: String,
    ) -> serde_json::Value {
        let instruction = Instruction::new_with_bytes(program_id, &[], vec![]);
        let message = Message::new(&[instruction], Some(&Pubkey::new_unique()));
        encoded_transaction(
            VersionedTransaction {
                signatures: vec![signature],
                message: VersionedMessage::Legacy(message),
            },
            1,
            event_data,
            serde_json::json!({ "readonly": [], "writable": [] }),
            serde_json::json!("legacy"),
        )
    }

    /// `transaction` as `getBlock` serves it in base64, with one inner instruction
    /// that names its program by `program_id_index`.
    fn encoded_transaction(
        transaction: VersionedTransaction,
        program_id_index: u8,
        event_data: String,
        loaded_addresses: serde_json::Value,
        version: serde_json::Value,
    ) -> serde_json::Value {
        let bytes = wincode::serialize(&transaction).unwrap();
        serde_json::json!({
            "meta": {
                "err": null,
                "status": { "Ok": null },
                "fee": 5_000,
                "preBalances": [],
                "postBalances": [],
                "innerInstructions": [{
                    "index": 0,
                    "instructions": [{
                        "accounts": [],
                        "data": event_data,
                        "programIdIndex": program_id_index,
                        "stackHeight": 2
                    }]
                }],
                "preTokenBalances": [],
                "postTokenBalances": [],
                "rewards": null,
                "loadedAddresses": loaded_addresses,
                "computeUnitsConsumed": 0
            },
            "transaction": [BASE64_STANDARD.encode(bytes), "base64"],
            "version": version
        })
    }

    /// A `SignatureRespondedEvent` with a valid curve point (the secp256k1 generator).
    fn responded_event(request_id: [u8; 32]) -> SignatureRespondedEvent {
        SignatureRespondedEvent {
            request_id,
            responder: Pubkey::new_unique(),
            signature: crate::solana_signet_program::types::Signature {
                big_r: crate::solana_signet_program::types::AffinePoint {
                    x: hex::decode(
                        "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
                    )
                    .unwrap()
                    .try_into()
                    .unwrap(),
                    y: hex::decode(
                        "483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8",
                    )
                    .unwrap()
                    .try_into()
                    .unwrap(),
                },
                s: [1; 32],
                recovery_id: 0,
            },
        }
    }

    fn event_block_response(
        id: usize,
        slot: u64,
        transaction: serde_json::Value,
    ) -> serde_json::Value {
        let mut response = block_response(id, slot);
        response["result"]["transactions"] = serde_json::json!([transaction]);
        response
    }

    /// Match a JSON-RPC block batch whose first `getBlock` request is for `slot`.
    fn block_batch_starting_at(slot: u64) -> mockito::Matcher {
        mockito::Matcher::Regex(format!(r#""params"\s*:\s*\[\s*{slot}\s*,"#))
    }

    /// Fixture for driving `run()` against a mockito RPC server. Owns the
    /// mock server, indexer, event channel and run task; tests only script
    /// RPC responses and assert on the event sequence.
    struct RunFixture {
        _server: mockito::ServerGuard,
        cancel: CancellationToken,
        run: tokio::task::JoinHandle<anyhow::Result<()>>,
        events_rx: mpsc::Receiver<ChainEvent>,
    }

    /// JSON-RPC reply body for `getSlot` returning `slot`.
    fn getslot_body(slot: u64) -> String {
        format!(r#"{{"jsonrpc":"2.0","id":1,"result":{slot}}}"#)
    }

    impl RunFixture {
        /// Spawn `run()` with a getSlot mock serving `slots` in order (the
        /// last repeats forever), an optional persisted watermark, an optional
        /// `SolIndexerConfig` (default: fast poll), and the anchor-stall
        /// budget for the spawned run.
        async fn spawn(
            slots: &[u64],
            processed: Option<u64>,
            config: impl Into<Option<SolIndexerConfig>>,
            slot_stall_timeout: Duration,
        ) -> Self {
            let server = mockito::Server::new_async().await;
            Self::spawn_with_server(
                server,
                slots,
                processed,
                config,
                slot_stall_timeout,
                Pubkey::new_unique(),
            )
            .await
        }

        /// Variant taking a pre-built mockito server; the indexer watches
        /// `program_id`.
        async fn spawn_with_server(
            mut server: mockito::ServerGuard,
            slots: &[u64],
            processed: Option<u64>,
            config: impl Into<Option<SolIndexerConfig>>,
            slot_stall_timeout: Duration,
            program_id: Pubkey,
        ) -> Self {
            // Serve the slots in order, repeating the last one forever
            let bodies = Arc::new(std::sync::Mutex::new(
                slots
                    .iter()
                    .map(|s| getslot_body(*s))
                    .collect::<VecDeque<_>>(),
            ));
            server
                .mock("POST", "/")
                .match_body(mockito::Matcher::Regex("getSlot".to_string()))
                .with_status(200)
                .with_header("content-type", "application/json")
                .with_body_from_request({
                    let bodies = bodies.clone();
                    move |_req| {
                        let mut script = bodies.lock().expect("script lock");
                        let body = if script.len() > 1 {
                            script.pop_front().expect("script body")
                        } else {
                            script.front().cloned().expect("script body")
                        };
                        body.into_bytes()
                    }
                })
                .create_async()
                .await;

            let state_manager = MockStateManager::new();
            if let Some(height) = processed {
                state_manager
                    .set_processed_block(Chain::Solana, height)
                    .await;
            }
            let mut indexer = test_indexer(&server.url(), state_manager);
            // Test bodies embed CPI instructions under this program; the
            // client's only feeds request URLs the mocks ignore.
            indexer.program_id = program_id;
            indexer.config = config.into().unwrap_or(SolIndexerConfig {
                poll_interval: Duration::from_millis(5),
            });
            indexer.slot_stall_timeout = slot_stall_timeout;

            let (events_tx, events_rx) = mpsc::channel(64);
            let cancel = CancellationToken::new();
            let run = {
                let cancel = cancel.clone();
                tokio::spawn(async move { indexer.run(events_tx, cancel).await })
            };

            Self {
                _server: server,
                cancel,
                run,
                events_rx,
            }
        }

        async fn next_event(&mut self) -> Option<ChainEvent> {
            tokio::time::timeout(Duration::from_secs(5), self.events_rx.recv())
                .await
                .expect("timed out waiting for chain event")
        }

        async fn cancel_and_join(&mut self) {
            self.cancel.cancel();
            tokio::time::timeout(Duration::from_secs(5), &mut self.run)
                .await
                .expect("run should stop promptly on cancel")
                .expect("run task should not panic")
                .expect("run should return Ok on cancel");
        }

        /// Await the run task to completion without cancelling it.
        async fn await_result(self) -> anyhow::Result<()> {
            tokio::time::timeout(Duration::from_secs(5), self.run)
                .await
                .expect("run should finish within timeout")
                .expect("run task should not panic")
        }
    }

    #[test]
    fn block_fetch_config_sets_max_supported_transaction_version() {
        let config = SolanaClient::block_fetch_config();

        assert_eq!(config.max_supported_transaction_version, Some(1));
        assert_eq!(config.transaction_details, Some(TransactionDetails::Full));
        assert_eq!(config.encoding, Some(UiTransactionEncoding::Base64));
        assert_eq!(config.rewards, Some(false));
        assert_eq!(
            config.commitment.map(|commitment| commitment.commitment),
            Some(CommitmentLevel::Finalized)
        );
    }

    #[test]
    fn btree_extend_preserves_slot_order_for_catchup() {
        let mut from_signatures = BTreeMap::new();
        from_signatures.insert(10_u64, SolanaCatchupBlock::Missing);
        from_signatures.insert(12_u64, SolanaCatchupBlock::Missing);

        let mut from_sparse = BTreeMap::new();
        from_sparse.insert(8_u64, SolanaCatchupBlock::Missing);
        from_sparse.insert(9_u64, SolanaCatchupBlock::Missing);

        from_signatures.extend(from_sparse);

        let slots: Vec<_> = from_signatures.into_keys().collect();
        assert_eq!(slots, vec![8, 9, 10, 12]);
    }

    #[test]
    fn globally_ordered_slots_are_split_into_bounded_chunks() {
        let chunks = SolanaIndexer::<MockStateManager, NoopChainTelemetry>::chunk_slots(
            BTreeSet::from([5, 1, 4, 2, 3]),
            2,
        );

        assert_eq!(
            chunks,
            vec![
                BTreeSet::from([1, 2]),
                BTreeSet::from([3, 4]),
                BTreeSet::from([5]),
            ]
        );
    }

    /// The pre-4.0 RPC error shape (`{"BorshIoError": "Reason for the error"}`)
    /// is no longer parseable by the solana 3.x crate line: `BorshIoError` became
    /// a plain unit variant. Agave 4.0+ RPC nodes serialize the unit shape for
    /// all transactions (including historical ones), so this is fine as long as
    /// we only talk to 4.0-era RPC endpoints.
    /// See: https://github.com/anza-xyz/solana-sdk/pull/410
    /// and https://github.com/anza-xyz/solana-sdk/issues/394
    #[test]
    fn transaction_error_borsh_io_error_object_deserialization() {
        // Exact error shape returned _before_ Solana 4.0 RPC for a failed transaction.
        let json = r#"{"InstructionError": [0, { "BorshIoError": "Reason for the error" }]}"#;
        let result: std::result::Result<solana_sdk::transaction::TransactionError, _> =
            serde_json::from_str(json);
        assert!(
            result.is_err(),
            "pre-4.0 RPC error shape unexpectedly parsed; \
             if dual-format support returned to the SDK, restore the old compatibility test"
        );
    }

    /// Check we can parse the new format for failed transactions.
    ///
    /// Note that there are some SDK versions that can parse the new format but
    /// not the new, and other versions that have the opposite problem.
    /// See: https://github.com/anza-xyz/solana-sdk/pull/410
    /// and https://github.com/anza-xyz/solana-sdk/issues/394
    ///
    /// We want a version that can parse both.
    #[test]
    fn transaction_error_borsh_io_error_unit_variant_deserialization() {
        // Exact error shape returned by Solana 4.0 RPC for a failed transaction.
        let json = r#"{"InstructionError": [0, "BorshIoError"]}"#;
        let result: std::result::Result<solana_sdk::transaction::TransactionError, _> =
            serde_json::from_str(json);
        assert!(
            result.is_ok(),
            "BorshIoError unit-variant deserialization failed: {:?}",
            result.err()
        );
    }

    /// Regression test for being able to deserialize devnet slot 466737912 (TX
    /// index 32).
    ///
    /// This is the exact UiTransactionStatusMeta captured from the devnet slot.
    /// It got the SOL indexer stuck as reported in
    /// https://github.com/sig-net/mpc/issues/844.
    #[test]
    fn ui_transaction_meta_with_borsh_io_error_deserializes() {
        let meta_json = r#"{
            "err": {"InstructionError": [0, "BorshIoError"]},
            "status": {"Err": {"InstructionError": [0, "BorshIoError"]}},
            "fee": 5000,
            "preBalances":  [1130764920,0,0,1,1461600,1003361680,1141440,0,1009200,12051573357],
            "postBalances": [1130759920,0,0,1,1461600,1003361680,1141440,0,1009200,12051573357],
            "innerInstructions": [],
            "logMessages": [
                "Program 3kjK4HA6A4K86NgNB93gGhSt257wtN4QAqXMNPQ4fVTm invoke [1]",
                "Program log: Instruction 12: WithdrawFromFeeAccount",
                "Program 3kjK4HA6A4K86NgNB93gGhSt257wtN4QAqXMNPQ4fVTm consumed 5299 of 200000 compute units",
                "Program 3kjK4HA6A4K86NgNB93gGhSt257wtN4QAqXMNPQ4fVTm failed: Failed to serialize or deserialize account data"
            ],
            "preTokenBalances": [],
            "postTokenBalances": [],
            "rewards": null,
            "loadedAddresses": {"readonly": [], "writable": []},
            "computeUnitsConsumed": 5299
        }"#;

        let result: std::result::Result<UiTransactionStatusMeta, _> =
            serde_json::from_str(meta_json);
        assert!(
            result.is_ok(),
            "UiTransactionStatusMeta with BorshIoError failed to deserialize: {:?}",
            result.err()
        );
        let meta = result.unwrap();
        assert!(meta.err.is_some(), "expected err to be set");
    }

    #[tokio::test]
    async fn catchup_blocks_empty_when_up_to_date() {
        let server = mockito::Server::new_async().await;
        let indexer = test_indexer(&server.url(), MockStateManager::new());
        const ANCHOR_SLOT: u64 = 10;

        // No processed block persisted: start == anchor, so no catchup and no RPC calls.
        let mut stream = indexer
            .catchup_blocks(ANCHOR_SLOT, ANCHOR_SLOT)
            .await
            .unwrap();
        assert!(stream.next().await.is_none());
    }

    #[tokio::test]
    async fn catchup_blocks_propagates_fetch_slots_error() {
        let mut server = mockito::Server::new_async().await;
        let _mock = server
            .mock("POST", "/")
            .with_status(500)
            .expect(3) // 1 attempt + 2 retries (fast retry config)
            .create_async()
            .await;

        let state_manager = MockStateManager::new();
        state_manager.set_processed_block(Chain::Solana, 5).await;
        let indexer = test_indexer(&server.url(), state_manager);
        const ANCHOR_SLOT: u64 = 10;

        let mut stream = indexer.catchup_blocks(ANCHOR_SLOT, 6).await.unwrap();
        let first = stream.next().await;
        assert!(first.is_some() && first.unwrap().is_err());
    }

    #[tokio::test]
    async fn single_page_catchup_processes_slots_in_order() {
        let mut server = mockito::Server::new_async().await;

        // Signatures walk back from the anchor: slots 9..=6 are in range,
        // slot 5 (< start_slot 6) terminates the walk.
        let entries: Vec<_> = [9, 8, 7, 6, 5].into_iter().map(signature_entry).collect();
        let _signatures = server
            .mock("POST", "/")
            .match_body(mockito::Matcher::Regex(
                "getSignaturesForAddress".to_string(),
            ))
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(signatures_response(&entries))
            .create_async()
            .await;

        let blocks = serde_json::json!([
            block_response(0, 6),
            block_response(1, 7),
            block_response(2, 8),
            block_response(3, 9),
        ])
        .to_string();
        let _blocks = server
            .mock("POST", "/")
            .match_body(mockito::Matcher::Regex("getBlock".to_string()))
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(blocks)
            .create_async()
            .await;

        let state_manager = MockStateManager::new();
        state_manager.set_processed_block(Chain::Solana, 5).await;
        let indexer = test_indexer(&server.url(), state_manager);

        let (events_tx, mut events_rx) = mpsc::channel(16);
        let cancel = CancellationToken::new();
        const ANCHOR_SLOT: u64 = 10;

        let mut stream = indexer.catchup_blocks(ANCHOR_SLOT, 6).await.unwrap();

        while let Some(res) = stream.next().await {
            let (slot, block) = res.unwrap();
            indexer
                .process_catchup_retrying(&events_tx, slot, &block, &cancel)
                .await
                .unwrap();
        }

        // Verify that the events were emitted in order
        for expected in 6..=9 {
            let event = events_rx.recv().await.unwrap();
            assert!(
                matches!(event, ChainEvent::Block(slot) if slot == expected),
                "expected Block({expected}), got {event:?}"
            );
        }
    }

    #[tokio::test]
    async fn catchup_parses_request_and_response_cpi_events() {
        let mut server = mockito::Server::new_async().await;
        let state_manager = MockStateManager::new();
        state_manager.set_processed_block(Chain::Solana, 5).await;
        let indexer = test_indexer(&server.url(), state_manager);

        let request = SignatureRequestedEvent {
            sender: Pubkey::new_unique(),
            payload: [1; 32],
            key_version: mpc_primitives::LATEST_MPC_KEY_VERSION,
            deposit: 1,
            chain_id: "solana".to_string(),
            path: "test".to_string(),
            algo: "secp256k1".to_string(),
            dest: "test".to_string(),
            params: String::new(),
            fee_payer: None,
        };
        let request_id = SolanaSignEvent::SignatureRequested(request.clone()).generate_request_id();
        let response = responded_event(request_id);

        let entries: Vec<_> = [8, 7, 5].into_iter().map(signature_entry).collect();
        let _signatures = server
            .mock("POST", "/")
            .match_body(mockito::Matcher::Regex(
                "getSignaturesForAddress".to_string(),
            ))
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(signatures_response(&entries))
            .expect(1)
            .create_async()
            .await;

        let blocks = serde_json::json!([
            event_block_response(
                0,
                7,
                event_transaction(
                    indexer.program_id,
                    Signature::new_unique(),
                    cpi_event_instruction(&request),
                ),
            ),
            event_block_response(
                1,
                8,
                event_transaction(
                    indexer.program_id,
                    Signature::new_unique(),
                    cpi_event_instruction(&response),
                ),
            ),
        ]);
        let _blocks = server
            .mock("POST", "/")
            .match_body(mockito::Matcher::Regex(
                r#""method":"getBlock".*"encoding":"base64""#.to_string(),
            ))
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(blocks.to_string())
            .expect(1)
            .create_async()
            .await;

        let (events_tx, mut events_rx) = mpsc::channel(8);
        let mut catchup = indexer.catchup_blocks(9, 6).await.unwrap();
        while let Some(item) = catchup.next().await {
            let (slot, block) = item.unwrap();
            indexer
                .process_catchup_item(&events_tx, slot, &block)
                .await
                .unwrap();
        }

        assert!(matches!(
            events_rx.recv().await,
            Some(ChainEvent::SignRequest { request, .. }) if request.id == SignId::new(request_id)
        ));
        assert!(matches!(events_rx.recv().await, Some(ChainEvent::Block(7))));
        assert!(matches!(
            events_rx.recv().await,
            Some(ChainEvent::Respond(event)) if event.request_id == request_id
        ));
        assert!(matches!(events_rx.recv().await, Some(ChainEvent::Block(8))));
    }

    fn plain_request() -> SignatureRequestedEvent {
        SignatureRequestedEvent {
            sender: Pubkey::new_unique(),
            payload: [1; 32],
            key_version: mpc_primitives::LATEST_MPC_KEY_VERSION,
            deposit: 1,
            chain_id: "solana".to_string(),
            path: "test".to_string(),
            algo: "secp256k1".to_string(),
            dest: "test".to_string(),
            params: String::new(),
            fee_payer: None,
        }
    }

    /// The events `process_block` emits for a block holding only `transaction`.
    async fn block_events<S: StateManager, T: ChainTelemetry>(
        indexer: &SolanaIndexer<S, T>,
        transaction: serde_json::Value,
    ) -> anyhow::Result<Vec<ChainEvent>> {
        let (result, events) = block_events_of(indexer, vec![transaction]).await;
        result.map(|()| events)
    }

    /// The result of `process_block` on a block of `transactions`, with what it emitted.
    async fn block_events_of<S: StateManager, T: ChainTelemetry>(
        indexer: &SolanaIndexer<S, T>,
        transactions: Vec<serde_json::Value>,
    ) -> (anyhow::Result<()>, Vec<ChainEvent>) {
        let mut response = block_response(0, 7);
        response["result"]["transactions"] = transactions.into();
        let block: UiConfirmedBlock = serde_json::from_value(response["result"].clone()).unwrap();
        let (events_tx, mut events_rx) = mpsc::channel(8);
        let result = indexer.process_block(&events_tx, 7, &block).await;
        let mut events = Vec::new();
        while let Ok(event) = events_rx.try_recv() {
            events.push(event);
        }
        (result, events)
    }

    /// A version 0 transaction whose only static keys are the payer and an outer program.
    fn v0_transaction(lookups: Vec<MessageAddressTableLookup>) -> VersionedTransaction {
        let message = v0::Message {
            header: MessageHeader {
                num_required_signatures: 1,
                num_readonly_signed_accounts: 0,
                num_readonly_unsigned_accounts: 1,
            },
            account_keys: vec![Pubkey::new_unique(), Pubkey::new_unique()],
            recent_blockhash: Default::default(),
            instructions: vec![CompiledInstruction::new_from_raw_parts(1, vec![], vec![])],
            address_table_lookups: lookups,
        };
        VersionedTransaction {
            signatures: vec![Signature::new_unique()],
            message: VersionedMessage::V0(message),
        }
    }

    #[tokio::test]
    async fn parses_events_of_a_program_loaded_from_a_lookup_table() {
        let indexer = test_indexer("http://localhost:1", MockStateManager::new());
        let request = plain_request();
        let request_id = SolanaSignEvent::SignatureRequested(request.clone()).generate_request_id();
        let transaction =
            lookup_table_transaction(indexer.program_id, 4, cpi_event_instruction(&request));

        let events = block_events(&indexer, transaction).await.unwrap();

        assert!(matches!(
            &events[..],
            [ChainEvent::SignRequest { request, .. }, ChainEvent::Block(7)]
                if request.id == SignId::new(request_id)
        ));
    }

    /// A version 0 transaction with one loaded writable key (index 2) and two loaded
    /// readonly keys (3 and 4, the last being the program), as `getBlock` serves it.
    fn lookup_table_transaction(
        program_id: Pubkey,
        program_id_index: u8,
        event_data: String,
    ) -> serde_json::Value {
        let transaction = v0_transaction(vec![MessageAddressTableLookup {
            account_key: Pubkey::new_unique(),
            writable_indexes: vec![0],
            readonly_indexes: vec![1, 2],
        }]);
        let loaded = serde_json::json!({
            "writable": [Pubkey::new_unique().to_string()],
            "readonly": [Pubkey::new_unique().to_string(), program_id.to_string()],
        });
        encoded_transaction(
            transaction,
            program_id_index,
            event_data,
            loaded,
            serde_json::json!(0),
        )
    }

    #[tokio::test]
    async fn ignores_event_data_from_another_loaded_program() {
        let indexer = test_indexer("http://localhost:1", MockStateManager::new());
        let transaction = lookup_table_transaction(
            indexer.program_id,
            3,
            cpi_event_instruction(&plain_request()),
        );

        let events = block_events(&indexer, transaction).await.unwrap();

        assert!(matches!(&events[..], [ChainEvent::Block(7)]));
    }

    #[tokio::test]
    async fn holds_a_block_missing_loaded_addresses() {
        let indexer = test_indexer("http://localhost:1", MockStateManager::new());
        let mut transaction = lookup_table_transaction(
            indexer.program_id,
            4,
            cpi_event_instruction(&plain_request()),
        );
        transaction["meta"]
            .as_object_mut()
            .unwrap()
            .remove("loadedAddresses");

        let err = block_events(&indexer, transaction).await.unwrap_err();

        assert!(format!("{err:#}").contains("missing a loaded address"));
    }

    /// Like `lookup_table_transaction`, with the program as the first readonly key (index 3).
    fn program_first_lookup_table_transaction(
        program_id: Pubkey,
        event_data: String,
    ) -> serde_json::Value {
        let transaction = v0_transaction(vec![MessageAddressTableLookup {
            account_key: Pubkey::new_unique(),
            writable_indexes: vec![0],
            readonly_indexes: vec![1, 2],
        }]);
        let loaded = serde_json::json!({
            "writable": [Pubkey::new_unique().to_string()],
            "readonly": [program_id.to_string(), Pubkey::new_unique().to_string()],
        });
        encoded_transaction(transaction, 3, event_data, loaded, serde_json::json!(0))
    }

    #[tokio::test]
    async fn holds_a_block_missing_one_loaded_address() {
        let indexer = test_indexer("http://localhost:1", MockStateManager::new());
        let request = plain_request();
        let request_id = SolanaSignEvent::SignatureRequested(request.clone()).generate_request_id();
        let complete = program_first_lookup_table_transaction(
            indexer.program_id,
            cpi_event_instruction(&request),
        );
        let mut truncated = complete.clone();
        // Without the writable key index 3 still resolves, to the other readonly key.
        truncated["meta"]["loadedAddresses"]["writable"] = serde_json::json!([]);

        let events = block_events(&indexer, complete).await.unwrap();
        assert!(matches!(
            &events[..],
            [ChainEvent::SignRequest { request, .. }, ChainEvent::Block(7)]
                if request.id == SignId::new(request_id)
        ));

        let (result, events) = block_events_of(&indexer, vec![truncated]).await;
        assert!(format!("{:#}", result.unwrap_err()).contains("missing a loaded address"));
        assert!(events.is_empty());
    }

    #[tokio::test]
    async fn a_held_block_emits_nothing() {
        let indexer = test_indexer("http://localhost:1", MockStateManager::new());
        let request = event_transaction(
            indexer.program_id,
            Signature::new_unique(),
            cpi_event_instruction(&plain_request()),
        );
        let mut undecodable = request.clone();
        undecodable["transaction"][0] = "not a transaction".into();

        let (result, events) = block_events_of(&indexer, vec![request, undecodable]).await;

        assert!(result.is_err());
        assert!(events.is_empty());
    }

    #[tokio::test]
    async fn parses_events_of_a_version_1_transaction() {
        let indexer = test_indexer("http://localhost:1", MockStateManager::new());
        let request = plain_request();
        let request_id = SolanaSignEvent::SignatureRequested(request.clone()).generate_request_id();
        let instruction = Instruction::new_with_bytes(indexer.program_id, &[], vec![]);
        let message = v1::Message::try_compile_with_config(
            &Pubkey::new_unique(),
            &[instruction],
            Default::default(),
            Default::default(),
        )
        .unwrap();
        let transaction = VersionedTransaction {
            signatures: vec![Signature::new_unique()],
            message: VersionedMessage::V1(message),
        };
        let transaction = encoded_transaction(
            transaction,
            1,
            cpi_event_instruction(&request),
            serde_json::json!({ "readonly": [], "writable": [] }),
            serde_json::json!(1),
        );

        let events = block_events(&indexer, transaction).await.unwrap();

        assert!(matches!(
            &events[..],
            [ChainEvent::SignRequest { request, .. }, ChainEvent::Block(7)]
                if request.id == SignId::new(request_id)
        ));
    }

    #[tokio::test]
    async fn ignores_event_data_from_another_program() {
        let indexer = test_indexer("http://localhost:1", MockStateManager::new());
        // The program is at index 1; the inner instruction names the payer at index 0.
        let mut transaction = event_transaction(
            indexer.program_id,
            Signature::new_unique(),
            cpi_event_instruction(&plain_request()),
        );
        transaction["meta"]["innerInstructions"][0]["instructions"][0]["programIdIndex"] = 0.into();

        let events = block_events(&indexer, transaction).await.unwrap();

        assert!(matches!(&events[..], [ChainEvent::Block(7)]));
    }

    #[tokio::test]
    async fn holds_a_block_with_an_undecodable_transaction() {
        let indexer = test_indexer("http://localhost:1", MockStateManager::new());
        let mut transaction = event_transaction(
            indexer.program_id,
            Signature::new_unique(),
            cpi_event_instruction(&plain_request()),
        );
        transaction["transaction"][0] = "not a transaction".into();

        let err = block_events(&indexer, transaction).await.unwrap_err();

        assert!(format!("{err:#}").contains("not a decodable binary transaction"));
    }

    #[tokio::test]
    async fn catchup_skips_failed_transactions_like_live() {
        let indexer = test_indexer("http://localhost:1", MockStateManager::new());
        let request = SignatureRequestedEvent {
            sender: Pubkey::new_unique(),
            payload: [1; 32],
            key_version: mpc_primitives::LATEST_MPC_KEY_VERSION,
            deposit: 1,
            chain_id: "solana".to_string(),
            path: "test".to_string(),
            algo: "secp256k1".to_string(),
            dest: "test".to_string(),
            params: String::new(),
            fee_payer: None,
        };
        let mut transaction = event_transaction(
            indexer.program_id,
            Signature::new_unique(),
            cpi_event_instruction(&request),
        );
        let error = serde_json::json!({ "InstructionError": [0, { "Custom": 1 }] });
        transaction["meta"]["err"] = error.clone();
        transaction["meta"]["status"] = serde_json::json!({ "Err": error });

        let response = event_block_response(0, 7, transaction);
        let block: UiConfirmedBlock = serde_json::from_value(response["result"].clone()).unwrap();
        let (events_tx, mut events_rx) = mpsc::channel(8);

        indexer.process_block(&events_tx, 7, &block).await.unwrap();

        assert!(matches!(events_rx.recv().await, Some(ChainEvent::Block(7))));
        assert!(events_rx.try_recv().is_err());
    }

    #[tokio::test]
    async fn emits_every_cpi_event_in_a_transaction() {
        let indexer = test_indexer("http://localhost:1", MockStateManager::new());
        let request = SignatureRequestedEvent {
            sender: Pubkey::new_unique(),
            payload: [1; 32],
            key_version: mpc_primitives::LATEST_MPC_KEY_VERSION,
            deposit: 1,
            chain_id: "solana".to_string(),
            path: "test".to_string(),
            algo: "secp256k1".to_string(),
            dest: "test".to_string(),
            params: String::new(),
            fee_payer: None,
        };
        let request_id = SolanaSignEvent::SignatureRequested(request.clone()).generate_request_id();
        let mut transaction = event_transaction(
            indexer.program_id,
            Signature::new_unique(),
            cpi_event_instruction(&request),
        );
        let instructions = &mut transaction["meta"]["innerInstructions"][0]["instructions"];
        let mut respond_ix = instructions[0].clone();
        respond_ix["data"] = cpi_event_instruction(&responded_event(request_id)).into();
        instructions.as_array_mut().unwrap().push(respond_ix);

        let response = event_block_response(0, 7, transaction);
        let block: UiConfirmedBlock = serde_json::from_value(response["result"].clone()).unwrap();
        let (events_tx, mut events_rx) = mpsc::channel(8);
        indexer.process_block(&events_tx, 7, &block).await.unwrap();

        assert!(matches!(
            events_rx.recv().await,
            Some(ChainEvent::SignRequest { request, block_timestamp: None, .. })
                if request.id == SignId::new(request_id)
        ));
        assert!(matches!(
            events_rx.recv().await,
            Some(ChainEvent::Respond(event)) if event.request_id == request_id
        ));
        assert!(matches!(events_rx.recv().await, Some(ChainEvent::Block(7))));
    }

    #[tokio::test]
    async fn request_entropy_uses_finalized_blockhash_and_request_id() {
        let indexer = test_indexer("http://localhost:1", MockStateManager::new());
        let request = SignatureRequestedEvent {
            sender: Pubkey::new_unique(),
            payload: [1; 32],
            key_version: mpc_primitives::LATEST_MPC_KEY_VERSION,
            deposit: 1,
            chain_id: "solana".to_string(),
            path: "test".to_string(),
            algo: "secp256k1".to_string(),
            dest: "test".to_string(),
            params: String::new(),
            fee_payer: None,
        };
        let transaction = event_transaction(
            indexer.program_id,
            Signature::new_unique(),
            cpi_event_instruction(&request),
        );
        let mut second_request = request.clone();
        second_request.payload = [2; 32];
        let second_transaction = event_transaction(
            indexer.program_id,
            Signature::new_unique(),
            cpi_event_instruction(&second_request),
        );
        let blockhash = Hash::new_from_array([0x42; 32]);
        let mut response = event_block_response(0, 7, transaction);
        response["result"]["transactions"]
            .as_array_mut()
            .unwrap()
            .push(second_transaction);
        response["result"]["blockhash"] = serde_json::json!(blockhash.to_string());
        let block: UiConfirmedBlock = serde_json::from_value(response["result"].clone()).unwrap();
        let (events_tx, mut events_rx) = mpsc::channel(8);

        indexer.process_block(&events_tx, 7, &block).await.unwrap();

        let Some(ChainEvent::SignRequest { request: first, .. }) = events_rx.recv().await else {
            panic!("expected first sign request event");
        };
        let Some(ChainEvent::SignRequest {
            request: second, ..
        }) = events_rx.recv().await
        else {
            panic!("expected second sign request event");
        };

        assert_ne!(first.id.request_id, second.id.request_id);
        assert_eq!(
            first.args.entropy,
            hash_payload(&[blockhash.to_bytes(), first.id.request_id].concat())
        );
        assert_eq!(
            second.args.entropy,
            hash_payload(&[blockhash.to_bytes(), second.id.request_id].concat())
        );
        assert_ne!(first.args.entropy, second.args.entropy);
    }

    #[tokio::test]
    async fn invalid_finalized_blockhash_fails_request_processing() {
        let indexer = test_indexer("http://localhost:1", MockStateManager::new());
        let request = SignatureRequestedEvent {
            sender: Pubkey::new_unique(),
            payload: [1; 32],
            key_version: mpc_primitives::LATEST_MPC_KEY_VERSION,
            deposit: 1,
            chain_id: "solana".to_string(),
            path: "test".to_string(),
            algo: "secp256k1".to_string(),
            dest: "test".to_string(),
            params: String::new(),
            fee_payer: None,
        };
        let transaction = event_transaction(
            indexer.program_id,
            Signature::new_unique(),
            cpi_event_instruction(&request),
        );
        let mut response = event_block_response(0, 7, transaction);
        response["result"]["blockhash"] = serde_json::json!("invalid");
        let block: UiConfirmedBlock = serde_json::from_value(response["result"].clone()).unwrap();
        let (events_tx, mut events_rx) = mpsc::channel(8);

        let err = indexer
            .process_block(&events_tx, 7, &block)
            .await
            .unwrap_err();

        assert!(format!("{err:#}").contains("invalid blockhash for finalized Solana slot 7"));
        assert!(events_rx.try_recv().is_err());
    }

    #[tokio::test]
    async fn emits_block_time_with_a_bidirectional_request() {
        let indexer = test_indexer("http://localhost:1", MockStateManager::new());
        let transaction = event_transaction(
            indexer.program_id,
            Signature::new_unique(),
            sign_bidirectional_ix_data("eip155:1"),
        );
        let mut response = event_block_response(0, 7, transaction);
        response["result"]["blockTime"] = serde_json::json!(1_700_000_000);
        let block: UiConfirmedBlock = serde_json::from_value(response["result"].clone()).unwrap();
        let (events_tx, mut events_rx) = mpsc::channel(8);

        indexer.process_block(&events_tx, 7, &block).await.unwrap();

        assert!(matches!(
            events_rx.recv().await,
            Some(ChainEvent::SignRequest {
                block_timestamp: Some(1_700_000_000),
                ..
            })
        ));
        assert!(matches!(events_rx.recv().await, Some(ChainEvent::Block(7))));
    }

    #[tokio::test]
    async fn a_bidirectional_block_without_block_time_passes_through() {
        let indexer = test_indexer("http://localhost:1", MockStateManager::new());
        let transaction = event_transaction(
            indexer.program_id,
            Signature::new_unique(),
            sign_bidirectional_ix_data("eip155:1"),
        );
        let (events_tx, mut events_rx) = mpsc::channel(8);

        for block_time in [serde_json::json!(null), serde_json::json!(-1)] {
            let mut response = event_block_response(0, 7, transaction.clone());
            response["result"]["blockTime"] = block_time;
            let block: UiConfirmedBlock =
                serde_json::from_value(response["result"].clone()).unwrap();

            indexer.process_block(&events_tx, 7, &block).await.unwrap();

            let event = events_rx.try_recv().unwrap();
            assert!(
                matches!(
                    event,
                    ChainEvent::SignRequest {
                        block_timestamp: None,
                        ..
                    }
                ),
                "admission reads no clock: {event:?}"
            );
            events_rx.try_recv().unwrap();
        }
    }

    /// One `RespondBidirectional` Anchor CPI event under the generator key.
    fn respond_bidirectional_ix_data() -> String {
        use k256::elliptic_curve::sec1::ToEncodedPoint as _;
        fn coord(bytes: Option<&k256::FieldBytes>) -> [u8; 32] {
            let mut out = [0u8; 32];
            out.copy_from_slice(bytes.expect("the generator has both coordinates"));
            out
        }
        let generator = k256::ProjectivePoint::GENERATOR
            .to_affine()
            .to_encoded_point(false);
        let event = crate::solana_signet_program::events::RespondBidirectionalEvent {
            request_id: [0x31; 32],
            responder: Pubkey::new_from_array([0x32; 32]),
            serialized_output: vec![1, 2, 3],
            signature: crate::solana_signet_program::types::Signature {
                big_r: crate::solana_signet_program::types::AffinePoint {
                    x: coord(generator.x()),
                    y: coord(generator.y()),
                },
                s: [0x33; 32],
                recovery_id: 0,
            },
        };
        cpi_event_instruction(&event)
    }

    #[tokio::test]
    async fn respond_bidirectional_events_do_not_hold_a_time_less_block() {
        let indexer = test_indexer("http://localhost:1", MockStateManager::new());
        let transaction = event_transaction(
            indexer.program_id,
            Signature::new_unique(),
            respond_bidirectional_ix_data(),
        );
        let response = event_block_response(0, 7, transaction);
        let block: UiConfirmedBlock = serde_json::from_value(response["result"].clone()).unwrap();
        let (events_tx, mut events_rx) = mpsc::channel(8);

        indexer.process_block(&events_tx, 7, &block).await.unwrap();

        assert!(matches!(
            events_rx.recv().await,
            Some(ChainEvent::RespondBidirectional(_))
        ));
        assert!(matches!(events_rx.recv().await, Some(ChainEvent::Block(7))));
    }

    #[tokio::test]
    async fn reports_block_time_for_plain_sign_requests() {
        let indexer = test_indexer("http://localhost:1", MockStateManager::new());
        let request = SignatureRequestedEvent {
            sender: Pubkey::new_unique(),
            payload: [1; 32],
            key_version: mpc_primitives::LATEST_MPC_KEY_VERSION,
            deposit: 1,
            chain_id: "solana".to_string(),
            path: "test".to_string(),
            algo: "secp256k1".to_string(),
            dest: "test".to_string(),
            params: String::new(),
            fee_payer: None,
        };
        let transaction = event_transaction(
            indexer.program_id,
            Signature::new_unique(),
            cpi_event_instruction(&request),
        );
        let mut response = event_block_response(0, 7, transaction);
        response["result"]["blockTime"] = serde_json::json!(1_700_000_000);
        let block: UiConfirmedBlock = serde_json::from_value(response["result"].clone()).unwrap();
        let (events_tx, mut events_rx) = mpsc::channel(8);

        indexer.process_block(&events_tx, 7, &block).await.unwrap();

        assert!(matches!(
            events_rx.recv().await,
            Some(ChainEvent::SignRequest {
                block_timestamp: Some(1_700_000_000),
                ..
            })
        ));
    }

    #[tokio::test]
    async fn multi_transaction_slot_emits_single_block_after_all_events() {
        let mut server = mockito::Server::new_async().await;
        let state_manager = MockStateManager::new();
        state_manager.set_processed_block(Chain::Solana, 5).await;
        let indexer = test_indexer(&server.url(), state_manager);

        // Two requests in the same slot, with different payloads. The
        // indexer must emit both of them, then exactly one Block(7).
        let req_a = SignatureRequestedEvent {
            sender: Pubkey::new_unique(),
            payload: [1; 32],
            key_version: mpc_primitives::LATEST_MPC_KEY_VERSION,
            deposit: 1,
            chain_id: "solana".to_string(),
            path: "test".to_string(),
            algo: "secp256k1".to_string(),
            dest: "test".to_string(),
            params: String::new(),
            fee_payer: None,
        };
        let req_b = SignatureRequestedEvent {
            payload: [2; 32],
            ..req_a.clone()
        };

        let entries: Vec<_> = [7, 5].into_iter().map(signature_entry).collect();
        let _signatures = server
            .mock("POST", "/")
            .match_body(mockito::Matcher::Regex(
                "getSignaturesForAddress".to_string(),
            ))
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(signatures_response(&entries))
            .expect(1)
            .create_async()
            .await;

        // Construct the block containing both transactions.
        let mut block = event_block_response(
            0,
            7,
            event_transaction(
                indexer.program_id,
                Signature::new_unique(),
                cpi_event_instruction(&req_a),
            ),
        );

        block["result"]["transactions"]
            .as_array_mut()
            .unwrap()
            .push(event_transaction(
                indexer.program_id,
                Signature::new_unique(),
                cpi_event_instruction(&req_b),
            ));

        let _blocks = server
            .mock("POST", "/")
            .match_body(mockito::Matcher::Regex(
                r#""method":"getBlock".*"encoding":"base64""#.to_string(),
            ))
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(serde_json::json!([block]).to_string())
            .expect(1)
            .create_async()
            .await;

        // Verify that the indexer emits both requests, then exactly one Block(7).
        let (events_tx, mut events_rx) = mpsc::channel(8);
        let mut catchup = indexer.catchup_blocks(8, 6).await.unwrap();
        while let Some(item) = catchup.next().await {
            let (slot, block_item) = item.unwrap();
            indexer
                .process_catchup_item(&events_tx, slot, &block_item)
                .await
                .unwrap();
        }

        assert!(matches!(
            events_rx.recv().await,
            Some(ChainEvent::SignRequest { .. })
        ));

        assert!(matches!(
            events_rx.recv().await,
            Some(ChainEvent::SignRequest { .. })
        ));

        assert!(matches!(events_rx.recv().await, Some(ChainEvent::Block(7))));
        assert!(
            events_rx.try_recv().is_err(),
            "Block(7) must be emitted exactly once for the multi-transaction slot"
        );
    }

    #[tokio::test]
    async fn block_fetch_pages_preserve_slot_order() {
        let mut server = mockito::Server::new_async().await;

        // Delay the older page. Sequential fetching must still emit it before
        // the immediately available newer page.
        let _older_blocks = server
            .mock("POST", "/")
            .match_body(block_batch_starting_at(1))
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_chunked_body(|writer| {
                std::thread::sleep(Duration::from_millis(100));
                writer.write_all(b"[]")
            })
            .expect(1)
            .create_async()
            .await;
        let _newer_blocks = server
            .mock("POST", "/")
            .match_body(block_batch_starting_at(3))
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body("[]")
            .expect(1)
            .create_async()
            .await;

        let indexer = test_indexer(&server.url(), MockStateManager::new());
        let pages = stream::iter([Ok(BTreeSet::from([1, 2])), Ok(BTreeSet::from([3, 4]))]);
        let mut blocks =
            SolanaIndexer::<MockStateManager, NoopChainTelemetry>::fetch_blocks_for_pages(
                indexer.client,
                pages,
            );

        let mut slots = Vec::new();
        while let Some(item) = blocks.next().await {
            slots.push(item.unwrap().0);
        }

        assert_eq!(slots, vec![1, 2, 3, 4]);
    }

    #[tokio::test]
    async fn multipage_catchup_does_not_lose_response_before_older_request() {
        let mut server = mockito::Server::new_async().await;
        let state_manager = MockStateManager::new();
        state_manager.set_processed_block(Chain::Solana, 5).await;
        let indexer = test_indexer(&server.url(), state_manager);

        // getSignaturesForAddress paginates newest-to-oldest. The response is
        // in the first (newer) page, while its request is in the second (older)
        // page. Slot 5 is below the catchup start and terminates pagination.
        let newest_page: Vec<_> = [9, 8].into_iter().map(signature_entry).collect();
        // Slot 8 appears on both pages to verify global deduplication at a page
        // boundary. Fetching its block once still discovers every transaction
        // in that slot.
        let older_page: Vec<_> = [8, 7, 6, 5].into_iter().map(signature_entry).collect();
        let before_cursor = newest_page
            .last()
            .and_then(|entry| entry["signature"].as_str())
            .expect("newest page should have a cursor signature");

        let _newest_page = server
            .mock("POST", "/")
            .match_body(mockito::Matcher::PartialJson(serde_json::json!({
                "method": "getSignaturesForAddress",
                "params": [indexer.program_id.to_string(), { "before": null }],
            })))
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(signatures_response(&newest_page))
            .expect(1)
            .create_async()
            .await;
        let _older_page = server
            .mock("POST", "/")
            .match_body(mockito::Matcher::PartialJson(serde_json::json!({
                "method": "getSignaturesForAddress",
                "params": [indexer.program_id.to_string(), { "before": before_cursor }],
            })))
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(signatures_response(&older_page))
            .expect(1)
            .create_async()
            .await;

        let ordered_blocks = serde_json::json!([
            block_response(0, 6),
            block_response(1, 7),
            block_response(2, 8),
            block_response(3, 9),
        ])
        .to_string();

        let _ordered_blocks = server
            .mock("POST", "/")
            .match_body(mockito::Matcher::Regex("getBlock".to_string()))
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(ordered_blocks)
            .expect(1)
            .create_async()
            .await;

        let mut catchup = indexer.catchup_blocks(10, 6).await.unwrap();

        let mut replayed_slots = Vec::new();
        let mut request_pending = false;
        let mut response_applied = false;

        while let Some(item) = catchup.next().await {
            let (slot, _block) = item.unwrap();
            replayed_slots.push(slot);
            match slot {
                // The request is created in the older block.
                7 => request_pending = true,
                // This mirrors process_respond_event: if the request is not
                // in the backlog yet, the response is skipped permanently.
                8 if request_pending => {
                    request_pending = false;
                    response_applied = true;
                }
                _ => {}
            }
        }

        assert_eq!(replayed_slots, vec![6, 7, 8, 9]);
        assert!(
            response_applied && !request_pending,
            "catchup replayed slots as {replayed_slots:?}; the response was processed before its request and lost"
        );
    }

    #[tokio::test]
    async fn poll_state_resumes_after_persisted_watermark_or_seeds_from_anchor() {
        // Persisted watermark: resume from the slot after it.
        let sm = MockStateManager::new();
        sm.set_processed_block(Chain::Solana, 41).await;
        let state = PollState::resumed(&sm, 100).await;
        assert_eq!(state.next_start, 42);
        assert_eq!(state.last_observed_slot, None);
        assert!(!state.caught_up);

        // Fresh deployment: nothing persisted, start live from the seed anchor.
        let fresh = PollState::resumed(&MockStateManager::new(), 100).await;
        assert_eq!(fresh.next_start, 100);
    }

    #[tokio::test]
    async fn poll_state_advance_requires_strictly_greater_anchor() {
        let timeout = Duration::from_secs(60);
        let sm = MockStateManager::new();
        let state = PollState::resumed(&sm, 10).await;

        // First observation initializes the high-water slot.
        let state = state
            .observe_anchor(10, timeout)
            .expect("first observation should succeed");
        assert_eq!(state.last_observed_slot, Some(10));

        // A lower anchor (lagging replica behind an LB) is not progress: the
        // high-water slot must not regress.
        let state = state
            .observe_anchor(7, timeout)
            .expect("regressed anchor is tolerated (no bail this fast)");
        assert_eq!(state.last_observed_slot, Some(10));

        // A strictly greater anchor advances and resets the stall timer.
        let state = state
            .observe_anchor(20, timeout)
            .expect("advancing anchor should succeed");
        assert_eq!(state.last_observed_slot, Some(20));
    }

    #[tokio::test]
    async fn poll_state_drained_advances_next_start_monotonically() {
        let sm = MockStateManager::new();
        let state = PollState::resumed(&sm, 10).await;

        // anchor 10 drains `[next_start, 10)`: the next tick starts at 10
        // and the catchup gate flips.
        let state = state.drained(10);
        assert_eq!(state.next_start, 10);
        assert!(state.caught_up);

        let state = state.drained(30);
        assert_eq!(state.next_start, 30);

        // A regressing anchor (lagging replica behind an LB) cannot rewind
        // the next drain range.
        let state = state.drained(5);
        assert_eq!(state.next_start, 30);
    }

    #[tokio::test]
    async fn run_emits_single_catchup_completed_when_anchor_frozen() {
        // Frozen anchor: the range [10, 10) covers no new slots, so the only
        // event is exactly one CatchupCompleted — no Block markers.
        let mut f = RunFixture::spawn(&[10], Some(9), None, Duration::from_secs(30)).await;

        assert!(matches!(
            f.next_event().await,
            Some(ChainEvent::CatchupCompleted)
        ));
        assert!(
            f.events_rx.try_recv().is_err(),
            "a frozen anchor covers no new slots, so no Block markers may be emitted"
        );

        f.cancel_and_join().await;
    }

    #[tokio::test]
    async fn run_bails_when_observed_slot_frozen() {
        // A frozen RPC node: getSlot keeps returning the same slot forever.
        // Dense markers cover only drained slots, so a frozen anchor stops
        // Block flow; the indexer-side stall watchdog trips first.
        let f = RunFixture::spawn(&[10], Some(9), None, Duration::from_millis(100)).await;

        let err = f
            .await_result()
            .await
            .expect_err("run should bail on a frozen observed slot");
        assert!(err.to_string().contains("frozen"));
    }

    #[tokio::test]
    async fn run_drains_new_range_once_when_anchor_advances() {
        let mut server = mockito::Server::new_async().await;

        // One signature page: slots 11, 10 in range; slot 9 (< start 10)
        // terminates pagination. Exactly one pagination pass covers the whole
        // advance — a regression to a stale watermark would re-fetch and fail
        // the `.expect(1)` on drop.
        let entries: Vec<_> = [11, 10, 9].into_iter().map(signature_entry).collect();
        let _signatures = server
            .mock("POST", "/")
            .match_body(mockito::Matcher::Regex(
                "getSignaturesForAddress".to_string(),
            ))
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(signatures_response(&entries))
            .expect(1)
            .create_async()
            .await;

        let blocks = serde_json::json!([block_response(0, 10), block_response(1, 11),]).to_string();
        let _blocks = server
            .mock("POST", "/")
            .match_body(mockito::Matcher::Regex("getBlock".to_string()))
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(blocks)
            .expect(1)
            .create_async()
            .await;

        // getSlot script: seed 10, tick 1 at 10 (empty range), tick 2 at 12
        // (drains [10, 12)), tick 3 at 12 again (empty, proves no re-drain).
        let mut f = RunFixture::spawn_with_server(
            server,
            &[10, 10, 12],
            Some(9),
            None,
            Duration::from_secs(30),
            Pubkey::new_unique(),
        )
        .await;

        // Tick 1: empty range — caught up at once, no markers.
        assert!(matches!(
            f.next_event().await,
            Some(ChainEvent::CatchupCompleted)
        ));

        // Tick 2: drain [10, 12) — exactly one Block event per slot, and no
        // duplicate marker at the tip.
        assert!(matches!(f.next_event().await, Some(ChainEvent::Block(10))));
        assert!(matches!(f.next_event().await, Some(ChainEvent::Block(11))));

        // Tick 3: anchor unchanged — no re-drain, no markers.
        assert!(
            f.events_rx.try_recv().is_err(),
            "an unchanged anchor covers no new slots, so no events may be emitted"
        );

        f.cancel_and_join().await;
    }

    /// A captured undecodable transaction fails the block; the retry re-fetches,
    /// and once the provider serves it decodable the drain advances.
    #[tokio::test]
    async fn drain_range_refetches_until_a_decodable_block_is_served() {
        let mut server = mockito::Server::new_async().await;

        // Program activity at 10 and 11; slot 9 (< start 10) ends pagination.
        let entries: Vec<_> = [11, 10, 9].into_iter().map(signature_entry).collect();
        let _signatures = server
            .mock("POST", "/")
            .match_body(mockito::Matcher::Regex(
                "getSignaturesForAddress".to_string(),
            ))
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(signatures_response(&entries))
            .create_async()
            .await;

        let indexer = test_indexer(&server.url(), MockStateManager::new());
        let transaction = event_transaction(
            indexer.program_id,
            Signature::new_unique(),
            sign_bidirectional_ix_data("eip155:1"),
        );
        let mut undecodable = event_block_response(0, 10, transaction.clone());
        undecodable["result"]["transactions"][0]["transaction"] =
            serde_json::json!(["not-base64", "base64"]);
        let _batch = server
            .mock("POST", "/")
            .match_body(mockito::Matcher::Regex(r#"^\["#.to_string()))
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(serde_json::json!([undecodable, block_response(1, 11)]).to_string())
            .expect(1)
            .create_async()
            .await;
        let mut served = event_block_response(0, 10, transaction);
        served["result"]["blockTime"] = serde_json::json!(1_700_000_000);
        let refetch = serde_json::json!({
            "jsonrpc": "2.0",
            "id": 1,
            "result": served["result"],
        })
        .to_string();
        let _refetch = server
            .mock("POST", "/")
            .match_body(mockito::Matcher::Regex(r#"^\{.*getBlock"#.to_string()))
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(refetch)
            .expect(1)
            .create_async()
            .await;

        let (events_tx, mut events_rx) = mpsc::channel(16);
        indexer
            .drain_range(&events_tx, 12, 10, &CancellationToken::new())
            .await
            .unwrap();

        assert!(matches!(
            events_rx.recv().await,
            Some(ChainEvent::SignRequest {
                block_timestamp: Some(_),
                ..
            })
        ));
        assert!(matches!(
            events_rx.recv().await,
            Some(ChainEvent::Block(10))
        ));
        assert!(matches!(
            events_rx.recv().await,
            Some(ChainEvent::Block(11))
        ));
        assert!(events_rx.try_recv().is_err());
        // `.expect(1)` pins one batch fetch and one re-fetch.
    }

    /// The undecodable block fixture at slot 401: the `slot 401` context
    /// must read as retryable, not as HTTP 401.
    #[tokio::test]
    async fn drain_range_retries_an_undecodable_block_at_slot_401() {
        let mut server = mockito::Server::new_async().await;

        let entries: Vec<_> = [401, 400].into_iter().map(signature_entry).collect();
        let _signatures = server
            .mock("POST", "/")
            .match_body(mockito::Matcher::Regex(
                "getSignaturesForAddress".to_string(),
            ))
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(signatures_response(&entries))
            .create_async()
            .await;

        let indexer = test_indexer(&server.url(), MockStateManager::new());
        let transaction = event_transaction(
            indexer.program_id,
            Signature::new_unique(),
            sign_bidirectional_ix_data("eip155:1"),
        );
        let mut undecodable = event_block_response(0, 401, transaction.clone());
        undecodable["result"]["transactions"][0]["transaction"] =
            serde_json::json!(["not-base64", "base64"]);
        let _batch = server
            .mock("POST", "/")
            .match_body(mockito::Matcher::Regex(r#"^\["#.to_string()))
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(serde_json::json!([undecodable.clone()]).to_string())
            .create_async()
            .await;
        let undecodable_envelope = serde_json::json!({
            "jsonrpc": "2.0",
            "id": 1,
            "result": undecodable["result"],
        })
        .to_string();
        let _refetch_undecodable = server
            .mock("POST", "/")
            .match_body(mockito::Matcher::Regex(r#"^\{.*getBlock"#.to_string()))
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(undecodable_envelope)
            .expect(1)
            .create_async()
            .await;
        let mut served = event_block_response(0, 401, transaction);
        served["result"]["blockTime"] = serde_json::json!(1_700_000_000);
        let refetch = serde_json::json!({
            "jsonrpc": "2.0",
            "id": 1,
            "result": served["result"],
        })
        .to_string();
        let _refetch = server
            .mock("POST", "/")
            .match_body(mockito::Matcher::Regex(r#"^\{.*getBlock"#.to_string()))
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(refetch)
            .expect(1)
            .create_async()
            .await;

        let (events_tx, mut events_rx) = mpsc::channel(16);
        indexer
            .drain_range(&events_tx, 402, 401, &CancellationToken::new())
            .await
            .unwrap();

        assert!(matches!(
            events_rx.recv().await,
            Some(ChainEvent::SignRequest {
                block_timestamp: Some(_),
                ..
            })
        ));
        assert!(matches!(
            events_rx.recv().await,
            Some(ChainEvent::Block(401))
        ));
        assert!(events_rx.try_recv().is_err());
    }

    #[tokio::test]
    async fn drain_range_emits_gapless_markers_for_inactive_slots() {
        let mut server = mockito::Server::new_async().await;

        // Program activity only at slots 11 and 13; slot 9 (< start 10)
        // terminates pagination.
        let entries: Vec<_> = [13, 11, 9].into_iter().map(signature_entry).collect();
        let _signatures = server
            .mock("POST", "/")
            .match_body(mockito::Matcher::Regex(
                "getSignaturesForAddress".to_string(),
            ))
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(signatures_response(&entries))
            .expect(1)
            .create_async()
            .await;

        let blocks = serde_json::json!([block_response(0, 11), block_response(1, 13)]).to_string();
        let _blocks = server
            .mock("POST", "/")
            .match_body(mockito::Matcher::Regex("getBlock".to_string()))
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(blocks)
            .expect(1)
            .create_async()
            .await;

        let indexer = test_indexer(&server.url(), MockStateManager::new());
        let (events_tx, mut events_rx) = mpsc::channel(16);
        let cancel = CancellationToken::new();

        indexer
            .drain_range(&events_tx, 15, 10, &cancel)
            .await
            .unwrap();

        // Every slot in [10, 15) produces exactly one Block marker, in order:
        // active slots (11, 13) via process_block, inactive slots via markers.
        for expected in 10..15 {
            let event = events_rx.recv().await.unwrap();
            assert!(
                matches!(event, ChainEvent::Block(slot) if slot == expected),
                "expected Block({expected}), got {event:?}"
            );
        }
        assert!(events_rx.try_recv().is_err());
    }

    #[tokio::test]
    async fn drain_range_marks_each_slot_once_across_gap_skip_and_block() {
        let mut server = mockito::Server::new_async().await;

        // Program activity at 10 and 12; slot 9 (< start 10) ends pagination
        let entries: Vec<_> = [12, 10, 9].into_iter().map(signature_entry).collect();
        let _signatures = server
            .mock("POST", "/")
            .match_body(mockito::Matcher::Regex(
                "getSignaturesForAddress".to_string(),
            ))
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(signatures_response(&entries))
            .expect(1)
            .create_async()
            .await;

        // the batch serves neither slot (legal null results → Missing)
        let _batch = server
            .mock("POST", "/")
            .match_body(mockito::Matcher::Regex(r"^\[\{.*getBlock".to_string()))
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(
                serde_json::json!([
                    { "id": 0, "result": null },
                    { "id": 1, "result": null }
                ])
                .to_string(),
            )
            .expect(1)
            .create_async()
            .await;

        // refetch: slot 10 skipped on this backend, slot 12 served
        let _skipped = server
            .mock("POST", "/")
            .match_body(mockito::Matcher::Regex(
                r#"^\{.*"params":\[10,"#.to_string(),
            ))
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(
                serde_json::json!({
                    "jsonrpc": "2.0", "id": 1,
                    "error": {
                        "code": JSON_RPC_SERVER_ERROR_SLOT_SKIPPED,
                        "message": "Slot was skipped"
                    }
                })
                .to_string(),
            )
            .expect(1)
            .create_async()
            .await;
        let _served = server
            .mock("POST", "/")
            .match_body(mockito::Matcher::Regex(
                r#"^\{.*"params":\[12,"#.to_string(),
            ))
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(
                serde_json::json!({
                    "jsonrpc": "2.0", "id": 1,
                    "result": block_response(0, 12)["result"]
                })
                .to_string(),
            )
            .expect(1)
            .create_async()
            .await;

        let indexer = test_indexer(&server.url(), MockStateManager::new());
        let (events_tx, mut events_rx) = mpsc::channel(16);
        let cancel = CancellationToken::new();

        tokio::time::timeout(
            Duration::from_secs(30),
            indexer.drain_range(&events_tx, 13, 10, &cancel),
        )
        .await
        .expect("drain must finish")
        .unwrap();

        _batch.assert_async().await;
        _skipped.assert_async().await;
        _served.assert_async().await;

        // exactly one marker per slot in [10, 12]: 10 consumed-skip, 11 gap,
        // 12 block — pins the next_marker bookkeeping across all emitters
        let mut seen = Vec::new();
        loop {
            match tokio::time::timeout(Duration::from_secs(2), events_rx.recv()).await {
                Ok(Some(ChainEvent::Block(slot))) => seen.push(slot),
                Ok(Some(other)) => panic!("expected a Block marker, got {other:?}"),
                Ok(None) | Err(_) => break,
            }
        }
        assert_eq!(
            seen,
            vec![10, 11, 12],
            "markers must be exactly-once, in order"
        );
        assert!(events_rx.try_recv().is_err());
    }

    #[tokio::test]
    async fn terminal_batch_failures_hand_the_drain_to_the_supervisor() {
        let mut server = mockito::Server::new_async().await;

        // walk claims slot 10; slot 9 ends pagination
        let entries: Vec<_> = [10, 9].into_iter().map(signature_entry).collect();
        let _signatures = server
            .mock("POST", "/")
            .match_body(mockito::Matcher::Regex(
                "getSignaturesForAddress".to_string(),
            ))
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(signatures_response(&entries))
            .expect(1)
            .create_async()
            .await;

        let batch = server
            .mock("POST", "/")
            .match_body(mockito::Matcher::Regex(r"^\[\{.*getBlock".to_string()))
            .with_status(401)
            // terminal aborts after the first attempt
            .expect(1)
            .create_async()
            .await;

        let indexer = test_indexer(&server.url(), MockStateManager::new());
        let (events_tx, mut events_rx) = mpsc::channel(16);
        let cancel = CancellationToken::new();

        let err = tokio::time::timeout(
            Duration::from_secs(30),
            indexer.drain_range(&events_tx, 11, 10, &cancel),
        )
        .await
        .expect("drain must fail fast")
        .unwrap_err();
        assert!(!is_retryable(&err), "{err:#}");
        // nothing emitted: the supervisor restart decides what happens next
        assert!(events_rx.try_recv().is_err());
        batch.assert_async().await;
    }

    #[tokio::test]
    async fn terminal_refetch_errors_hand_the_drain_to_the_supervisor() {
        let mut server = mockito::Server::new_async().await;

        // walk claims slot 10; slot 9 ends pagination
        let entries: Vec<_> = [10, 9].into_iter().map(signature_entry).collect();
        let _signatures = server
            .mock("POST", "/")
            .match_body(mockito::Matcher::Regex(
                "getSignaturesForAddress".to_string(),
            ))
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(signatures_response(&entries))
            .expect(1)
            .create_async()
            .await;

        // the batch serves slot 10 as a legal null → Missing → single-slot refetch
        let _batch = server
            .mock("POST", "/")
            .match_body(mockito::Matcher::Regex(r"^\[\{.*getBlock".to_string()))
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(serde_json::json!([{ "id": 0, "result": null }]).to_string())
            .expect(1)
            .create_async()
            .await;

        // 401 refetch: terminal after one attempt, must not spin the outer loop
        let refetch = server
            .mock("POST", "/")
            .match_body(mockito::Matcher::Regex(
                r#"^\{.*"params":\[10,"#.to_string(),
            ))
            .with_status(401)
            .expect(1)
            .create_async()
            .await;

        let indexer = test_indexer(&server.url(), MockStateManager::new());
        let (events_tx, mut events_rx) = mpsc::channel(16);
        let cancel = CancellationToken::new();

        let err = tokio::time::timeout(
            Duration::from_secs(30),
            indexer.drain_range(&events_tx, 11, 10, &cancel),
        )
        .await
        .expect("drain must fail fast instead of retrying at fixed pace")
        .unwrap_err();
        assert!(!is_retryable(&err), "{err:#}");
        assert!(format!("{err:#}").contains("slot 10"), "{err:#}");
        assert!(events_rx.try_recv().is_err(), "no marker for slot 10");
        refetch.assert_async().await;
    }

    /// Retry-arm terminal exit: retryable first attempt, terminal refetch.
    #[tokio::test]
    async fn a_terminal_refetch_on_the_retry_arm_hands_the_drain_to_the_supervisor() {
        let mut server = mockito::Server::new_async().await;

        let entries: Vec<_> = [10, 9].into_iter().map(signature_entry).collect();
        let _signatures = server
            .mock("POST", "/")
            .match_body(mockito::Matcher::Regex(
                "getSignaturesForAddress".to_string(),
            ))
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(signatures_response(&entries))
            .expect(1)
            .create_async()
            .await;

        let indexer = test_indexer(&server.url(), MockStateManager::new());
        let transaction = event_transaction(
            indexer.program_id,
            Signature::new_unique(),
            sign_bidirectional_ix_data("eip155:1"),
        );
        let mut undecodable = event_block_response(0, 10, transaction);
        undecodable["result"]["transactions"][0]["transaction"] =
            serde_json::json!(["not-base64", "base64"]);
        let _batch = server
            .mock("POST", "/")
            .match_body(mockito::Matcher::Regex(r"^\[\{.*getBlock".to_string()))
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(serde_json::json!([undecodable]).to_string())
            .expect(1)
            .create_async()
            .await;

        let refetch = server
            .mock("POST", "/")
            .match_body(mockito::Matcher::Regex(
                r#"^\{.*"params":\[10,"#.to_string(),
            ))
            .with_status(401)
            .expect(1)
            .create_async()
            .await;

        let (events_tx, mut events_rx) = mpsc::channel(16);
        let cancel = CancellationToken::new();

        let err = tokio::time::timeout(
            Duration::from_secs(30),
            indexer.drain_range(&events_tx, 11, 10, &cancel),
        )
        .await
        .expect("drain must fail fast instead of retrying at fixed pace")
        .unwrap_err();
        assert!(!is_retryable(&err), "{err:#}");
        assert!(format!("{err:#}").contains("slot 10"), "{err:#}");
        assert!(events_rx.try_recv().is_err(), "no events");
        refetch.assert_async().await;
    }

    #[tokio::test]
    async fn run_block_sequence_is_poll_phase_invariant() {
        // Identical chain content drained under different tick phases must
        // emit identical Block heights. Activity at 10 and 12 leaves an
        // inactive slot between them, so the markers (11) are covered too.
        async fn block_heights(slots: &[u64]) -> Vec<u64> {
            let mut server = mockito::Server::new_async().await;
            let entries: Vec<_> = [12, 10, 9].into_iter().map(signature_entry).collect();
            let _signatures = server
                .mock("POST", "/")
                .match_body(mockito::Matcher::Regex(
                    "getSignaturesForAddress".to_string(),
                ))
                .with_status(200)
                .with_header("content-type", "application/json")
                .with_body(signatures_response(&entries))
                .create_async()
                .await;
            let _blocks = server
                .mock("POST", "/")
                .match_body(mockito::Matcher::Regex("getBlock".to_string()))
                .with_status(200)
                .with_header("content-type", "application/json")
                .with_body(
                    serde_json::json!([block_response(0, 10), block_response(1, 12)]).to_string(),
                )
                .create_async()
                .await;

            let mut f = RunFixture::spawn_with_server(
                server,
                slots,
                Some(9),
                None,
                Duration::from_secs(30),
                Pubkey::new_unique(),
            )
            .await;
            let mut heights = Vec::new();
            while heights.len() < 3 {
                if let Some(ChainEvent::Block(height)) = f.next_event().await {
                    heights.push(height);
                }
            }
            f.cancel_and_join().await;
            heights
        }

        assert_eq!(block_heights(&[13, 13]).await, [10, 11, 12]);
        assert_eq!(block_heights(&[10, 10, 13]).await, [10, 11, 12]);
    }

    #[tokio::test]
    async fn skipped_missing_slots_emit_a_marker_and_advance() {
        for (code, message) in [
            (JSON_RPC_SERVER_ERROR_SLOT_SKIPPED, "Slot was skipped"),
            (
                JSON_RPC_SERVER_ERROR_LONG_TERM_STORAGE_SLOT_SKIPPED,
                "Slot was skipped because it is in long-term storage",
            ),
        ] {
            let mut server = mockito::Server::new_async().await;
            let mock = server
                .mock("POST", "/")
                .with_status(200)
                .with_header("content-type", "application/json")
                .with_body(
                    serde_json::json!({
                        "jsonrpc": "2.0", "id": 1,
                        "error": {"code": code, "message": message}
                    })
                    .to_string(),
                )
                // the skipped verdict is consumed, not retried
                .expect(1)
                .create_async()
                .await;

            let indexer = test_indexer(&server.url(), MockStateManager::new());
            let (events_tx, mut events_rx) = mpsc::channel(16);

            indexer
                .process_catchup_item(&events_tx, 7, &SolanaCatchupBlock::Missing)
                .await
                .unwrap();

            assert!(
                matches!(events_rx.recv().await, Some(ChainEvent::Block(slot)) if slot == 7),
                "code {code} must consume into a marker"
            );
            mock.assert_async().await;
        }
    }

    #[tokio::test]
    async fn skipped_slots_advance_the_indexed_gauge_with_the_marker() {
        let mut server = mockito::Server::new_async().await;
        let mock = server
            .mock("POST", "/")
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(
                serde_json::json!({
                    "jsonrpc": "2.0", "id": 1,
                    "error": {"code": JSON_RPC_SERVER_ERROR_SLOT_SKIPPED, "message": "Slot was skipped"}
                })
                .to_string(),
            )
            .create_async()
            .await;

        let telemetry = RecordingTelemetry::default();
        let indexer =
            test_indexer_with_telemetry(&server.url(), MockStateManager::new(), telemetry.clone());
        let (events_tx, _events_rx) = mpsc::channel(16);

        indexer
            .process_catchup_item(&events_tx, 7, &SolanaCatchupBlock::Missing)
            .await
            .unwrap();

        // The consume pairs the marker with telemetry, like every other emitter.
        assert_eq!(*telemetry.indexed.lock().unwrap(), vec![7]);
        mock.assert_async().await;
    }

    #[tokio::test]
    async fn node_local_missing_slots_propagate_for_retry() {
        let mut server = mockito::Server::new_async().await;
        let mock = server
            .mock("POST", "/")
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(
                serde_json::json!({
                    "jsonrpc": "2.0", "id": 1,
                    "error": {
                        "code": JSON_RPC_SERVER_ERROR_BLOCK_NOT_AVAILABLE,
                        "message": "Block not available for slot 7"
                    }
                })
                .to_string(),
            )
            // production retries node-local absence inside get_block
            // (usize::MAX); the finite budget here pins only the exhausted
            // handoff — still retryable for the catchup loop
            .expect(3)
            .create_async()
            .await;

        let indexer = test_indexer(&server.url(), MockStateManager::new());
        let (events_tx, mut events_rx) = mpsc::channel(16);

        let err = indexer
            .process_catchup_item(&events_tx, 7, &SolanaCatchupBlock::Missing)
            .await
            .unwrap_err();

        assert!(is_retryable(&err), "{err:#}");
        assert!(
            events_rx.try_recv().is_err(),
            "no marker for a retryable slot"
        );
        mock.assert_async().await;
    }

    #[tokio::test]
    async fn process_catchup_retrying_stops_on_cancel() {
        // No mock: any RPC attempt fails after fast retries; cancel must
        // interrupt the retry loop without waiting for it.
        let indexer = test_indexer("http://localhost:1", MockStateManager::new());
        let (events_tx, _events_rx) = mpsc::channel(16);
        let cancel = CancellationToken::new();
        cancel.cancel();

        tokio::time::timeout(
            Duration::from_secs(5),
            indexer.process_catchup_retrying(&events_tx, 7, &SolanaCatchupBlock::Missing, &cancel),
        )
        .await
        .expect("process_catchup_retrying should stop promptly on cancel")
        .unwrap();
    }
}
