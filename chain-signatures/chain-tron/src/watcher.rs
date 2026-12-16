//! Watches Tron-targeted transactions by polling solidified receipts by
//! txID, and resolves M6 expiry over the `Executing` backlog.
//! Target-only, so [`ChainIndexer`](mpc_chain_integration_core::ChainIndexer)
//! is the supervision vehicle alone: no block scanning, no catchup — restart
//! rebuilds the map from the backlog.
use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use alloy::primitives::B256;
use anyhow::Context;
use futures_util::stream::{Stream, StreamExt, iter};
use mpc_chain_integration_core::{
    ChainIndexer, ChainTelemetry, ExtractionFailure, StateManager, WatchedExecution,
};
use mpc_primitives::{BidirectionalTxId, Chain, ChainEvent, ExecutionOutcome};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use crate::client::TronHttp;
use crate::config::TronConfig;
use crate::expiry::{
    Deferral, ExpiryVerdict, Group, MAX_CONCURRENT_PROVIDER_REQUESTS, SolidityCache, SolidityView,
    TxWindow, closed_groups, expired_event,
};
use crate::types::{SolidifiedBlock, TronReceipt};

pub struct TronWatcher<S: StateManager, T: ChainTelemetry> {
    client: TronHttp,
    cache: SolidityCache,
    config: TronConfig,
    state_manager: S,
    telemetry: T,
}

/// One verdict's class; the pass tallies it once the channel accepts
/// its events.
#[derive(Clone, Copy, Debug)]
enum TallyArm {
    Included,
    Absent,
    Deferred,
}

impl TallyArm {
    fn of(verdict: &Result<ExpiryVerdict, Deferral>) -> Self {
        match verdict {
            Ok(ExpiryVerdict::Included) => Self::Included,
            Ok(ExpiryVerdict::Absent { .. }) => Self::Absent,
            Err(_) => Self::Deferred,
        }
    }
}

/// An id's verdict and events, tallied only once the channel has
/// accepted the last event.
#[derive(Debug)]
struct SettledId {
    id: BidirectionalTxId,
    events: Vec<ChainEvent>,
    arm: TallyArm,
}

/// Caps how many pending ids are listed; `dropped` carries the exact total.
const MAX_UN_TALLIED: usize = 8;

/// Balances the ids a pass offered against the ones the channel accepted: an id
/// is tallied once its last event is accepted, or at once when it has none.
struct ExpiryPassAccounting {
    included: usize,
    absented: usize,
    deferred: usize,
    pending: HashSet<BidirectionalTxId>,
}

/// How a forwarding pass ended.
enum PassEnd {
    /// Every offered id is tallied, deferrals included.
    Drained,
    /// Stops the current pass when cancelled; a restart re-derives the whole pass.
    Cut,
    /// The receiver was dropped; under the supervisor that is only node shutdown
    /// (`abort_all` in `node/src/cli/mod.rs`).
    ReceiverClosed,
}

/// Why a send stopped.
enum SendEnd {
    /// Cancelled while the send waited.
    Cut,
    /// The receiver was dropped before the send completed.
    ReceiverClosed,
}

impl From<SendEnd> for PassEnd {
    fn from(end: SendEnd) -> Self {
        match end {
            SendEnd::Cut => Self::Cut,
            SendEnd::ReceiverClosed => Self::ReceiverClosed,
        }
    }
}

/// A send outside a select cannot see cancellation: a stalled consumer
/// would turn the watchdog's cut into an abort with no accounting.
async fn send_event(
    events_tx: &mpsc::Sender<ChainEvent>,
    event: ChainEvent,
    cancel: &CancellationToken,
) -> Result<(), SendEnd> {
    // Biased so a set cancel decides instead of racing the arm order; a
    // receiver the consumer closed keeps its own verdict over the cut.
    tokio::select! {
        biased;
        _ = cancel.cancelled() => if events_tx.is_closed() {
            Err(SendEnd::ReceiverClosed)
        } else {
            Err(SendEnd::Cut)
        },
        sent = events_tx.send(event) => sent.map_err(|_| SendEnd::ReceiverClosed),
    }
}

impl ExpiryPassAccounting {
    fn new(ids: Vec<BidirectionalTxId>) -> Self {
        Self {
            included: 0,
            absented: 0,
            deferred: 0,
            pending: ids.into_iter().collect(),
        }
    }

    fn offered(&self) -> usize {
        self.included + self.absented + self.deferred + self.pending.len()
    }

    fn slot(&mut self, arm: TallyArm) -> &mut usize {
        match arm {
            TallyArm::Included => &mut self.included,
            TallyArm::Absent => &mut self.absented,
            TallyArm::Deferred => &mut self.deferred,
        }
    }

    fn tally(&mut self, id: BidirectionalTxId, arm: TallyArm) {
        debug_assert!(self.pending.remove(&id), "each offered id settles once");
        *self.slot(arm) += 1;
    }

    fn dropped(&self) -> usize {
        self.pending.len()
    }

    fn un_tallied(&self) -> impl Iterator<Item = &BidirectionalTxId> {
        self.pending.iter().take(MAX_UN_TALLIED)
    }

    fn log(&self, end: &PassEnd) {
        let (offered, included, absented, deferred) =
            (self.offered(), self.included, self.absented, self.deferred);
        let dropped = self.dropped();
        if offered == 0 {
            return;
        }
        match end {
            PassEnd::Cut if dropped > 0 => tracing::warn!(
                offered,
                included,
                absented,
                deferred,
                dropped,
                truncated = dropped > MAX_UN_TALLIED,
                un_tallied = ?self.un_tallied().collect::<Vec<_>>(),
                "expiry pass cut; a restart re-derives the whole pass"
            ),
            PassEnd::Cut => tracing::debug!(
                offered,
                included,
                absented,
                deferred,
                dropped,
                "expiry pass cut after every offered id was accepted; a restart re-derives the whole pass"
            ),
            PassEnd::Drained => tracing::debug!(
                offered,
                included,
                absented,
                deferred,
                dropped,
                "expiry pass reached a verdict for every offered id"
            ),
            PassEnd::ReceiverClosed => tracing::info!(
                offered,
                included,
                absented,
                deferred,
                dropped,
                "expiry pass ended by the closed events channel; unaccepted ids count as dropped"
            ),
        }
    }
}

impl<S: StateManager, T: ChainTelemetry> TronWatcher<S, T> {
    pub fn new(config: TronConfig, state_manager: S, telemetry: T) -> anyhow::Result<Self> {
        Ok(Self {
            client: TronHttp::new(&config)?,
            cache: SolidityCache::default(),
            config,
            state_manager,
            telemetry,
        })
    }

    async fn forward_events<St: Stream<Item = ChainEvent> + Unpin>(
        &self,
        mut events: St,
        events_tx: &mpsc::Sender<ChainEvent>,
        cancel: &CancellationToken,
    ) -> PassEnd {
        loop {
            let event = tokio::select! {
                _ = cancel.cancelled() => return PassEnd::Cut,
                event = events.next() => match event {
                    Some(event) => event,
                    None => return PassEnd::Drained,
                },
            };
            if let Err(end) = send_event(events_tx, event, cancel).await {
                return end.into();
            }
        }
    }

    async fn forward_ids<St: Stream<Item = SettledId> + Unpin>(
        &self,
        mut ids: St,
        events_tx: &mpsc::Sender<ChainEvent>,
        cancel: &CancellationToken,
        accounting: &mut ExpiryPassAccounting,
    ) -> PassEnd {
        loop {
            let settled = tokio::select! {
                _ = cancel.cancelled() => return PassEnd::Cut,
                settled = ids.next() => match settled {
                    Some(settled) => settled,
                    None => return PassEnd::Drained,
                },
            };
            let SettledId { id, events, arm } = settled;
            for event in events {
                if let Err(end) = send_event(events_tx, event, cancel).await {
                    return end.into();
                }
            }
            accounting.tally(id, arm);
        }
    }

    /// Yields per resolved receipt, in resolution order; pending, failed
    /// fetch, and unclassifiable receipts yield nothing and retry next
    /// tick. Resolution order is load-bearing: immediate sends keep a
    /// pass that outlasts the stall timeout from losing confirmations.
    /// One fetch per flat id, one classification per member.
    async fn poll_watchers(&self) -> impl Stream<Item = ChainEvent> + Unpin + '_ {
        let watchers = self.state_manager.get_execution_watchers(Chain::Tron).await;
        tracing::debug!(flat_ids = watchers.len(), "polling tron execution watchers");

        iter(watchers)
            .map(|(tx_id, members)| self.resolve_watched_id(tx_id, members))
            .buffer_unordered(MAX_CONCURRENT_PROVIDER_REQUESTS)
            .map(iter)
            .flatten()
    }

    /// An empty vec defers the id to the next tick.
    async fn resolve_watched_id(
        &self,
        tx_id: BidirectionalTxId,
        members: Vec<WatchedExecution>,
    ) -> Vec<ChainEvent> {
        let member_count = members.len();
        let receipt = match self
            .client
            .get_transaction_info_solidity(&B256::from(tx_id.0))
            .await
        {
            Ok(receipt) => receipt,
            Err(err) => {
                let failure = ExtractionFailure::from(err);
                self.telemetry
                    .bidirectional_extraction_failed(failure.kind());
                tracing::warn!(
                    ?tx_id,
                    members = member_count,
                    "receipt poll failed: {failure:#}"
                );
                return Vec::new();
            }
        };
        let Some(receipt) = receipt else {
            return Vec::new();
        };

        members
            .into_iter()
            .filter_map(|member| self.member_event(member, &receipt))
            .collect()
    }

    /// `None` — unclassifiable under this member's schema; retries next
    /// tick.
    fn member_event(&self, member: WatchedExecution, receipt: &TronReceipt) -> Option<ChainEvent> {
        let WatchedExecution { sign_id, tx } = member;
        let tx_id = tx.id;
        let result = match receipt.execution_outcome(&tx) {
            Ok(result) => result,
            Err(failure) => {
                self.telemetry
                    .bidirectional_extraction_failed(failure.kind());
                match failure {
                    ExtractionFailure::Retryable(err) => {
                        tracing::warn!(?tx_id, ?sign_id, "{err:#}");
                        return None;
                    }
                    ExtractionFailure::Terminal(err) => {
                        tracing::error!(
                            ?tx_id,
                            ?sign_id,
                            "output extraction failed; parking: {err:#}"
                        );
                        ExecutionOutcome::ExtractionFailed
                    }
                }
            }
        };

        Some(ChainEvent::ExecutionConfirmed {
            tx_id,
            sign_id,
            source_chain: tx.source_chain,
            block_height: receipt.block_number,
            result,
        })
    }

    /// M6 attestations per flat id, each at the boundary every node
    /// derives identically. One multi-target pass drives the scan —
    /// each group rejoins its id's streamed verdict — and a pass
    /// outlasting the stall budget loses only the unsent tail.
    async fn expiry_scan(
        &self,
    ) -> (
        futures_util::stream::BoxStream<'_, SettledId>,
        ExpiryPassAccounting,
    ) {
        let Some((head, groups)) = self.closed_window_groups().await else {
            return (
                futures_util::stream::empty().boxed(),
                ExpiryPassAccounting::new(Vec::new()),
            );
        };
        let targets: Vec<(BidirectionalTxId, TxWindow)> = groups
            .iter()
            .map(|group| (group[0].1.id, group[0].2))
            .collect();
        let ids: Vec<_> = targets.iter().map(|(tx_id, _)| *tx_id).collect();
        self.cache.prune(head.number, &ids).await;
        let view = SolidityView::new(&self.client, head.number, self.cache.clone());
        let mut by_id: HashMap<_, _> = groups
            .into_iter()
            .map(|group| (group[0].1.id, group))
            .collect();
        let accounting = ExpiryPassAccounting::new(ids);

        let scans = view
            .verdicts(targets)
            .then(move |(tx_id, verdict)| {
                let arm = TallyArm::of(&verdict);
                let group = by_id.remove(&tx_id);
                async move {
                    let events = match group {
                        Some(group) => self.resolve_group(group, verdict).await,
                        None => {
                            tracing::warn!(?tx_id, "verdict for unknown or duplicate id; skipped");
                            Vec::new()
                        }
                    };
                    SettledId {
                        id: tx_id,
                        events,
                        arm,
                    }
                }
            })
            .boxed();
        (scans, accounting)
    }

    /// The head and its window-closed groups; `None` defers the
    /// pass: empty backlog (head unread), head failure, nothing
    /// closed yet.
    async fn closed_window_groups(&self) -> Option<(SolidifiedBlock, Vec<Group>)> {
        let pending = self.state_manager.get_pending_executions(Chain::Tron).await;
        if pending.is_empty() {
            return None;
        }
        let head = self
            .solidified_head()
            .await
            .inspect_err(|err| {
                self.telemetry.expiry_scan_deferred(err.kind());
                tracing::warn!(
                    kind = err.kind().as_str(),
                    ?err,
                    "expiry scan deferred: {err}"
                );
            })
            .ok()?;
        let groups = closed_groups(pending, &head);
        (!groups.is_empty()).then_some((head, groups))
    }

    /// Fetches the solidity head that gates the expiry scan — never an
    /// attestation height.
    async fn solidified_head(&self) -> Result<SolidifiedBlock, Deferral> {
        match self.client.get_now_block_solidity().await {
            Ok(Some(head)) => Ok(head),
            Ok(None) => Err(Deferral::HeadUnserved),
            Err(cause) => Err(Deferral::HeadReadFailed { cause }),
        }
    }

    /// Settles one flat id's group against its already-derived
    /// verdict: `Included` re-registers every member for the receipt
    /// arm, `Absent` attests unexecutable at the boundary, an error
    /// defers the whole group to the next tick.
    async fn resolve_group(
        &self,
        group: Group,
        verdict: Result<ExpiryVerdict, Deferral>,
    ) -> Vec<ChainEvent> {
        let (sign_id, tx, _) = &group[0];
        match verdict {
            Ok(ExpiryVerdict::Included) => {
                for (sign_id, tx, _) in &group {
                    tracing::info!(?sign_id, ?tx.id,
                        "expired window with inclusion; re-registered for the receipt arm");
                    self.state_manager.watch_execution(Arc::clone(tx)).await;
                }
                Vec::new()
            }
            Ok(ExpiryVerdict::Absent { boundary, start }) => group
                .into_iter()
                .map(|(sign_id, tx, _)| {
                    tracing::info!(?sign_id, ?tx.id, source = ?tx.source_chain,
                        start, boundary,
                        "validity window closed without inclusion; attesting unexecutable");
                    expired_event(sign_id, &tx, boundary)
                })
                .collect(),
            Err(err) => {
                self.telemetry.expiry_scan_deferred(err.kind());
                tracing::warn!(
                    ?tx.id,
                    ?sign_id,
                    kind = err.kind().as_str(),
                    ?err,
                    "expiry walk failed; deferring: {err}"
                );
                Vec::new()
            }
        }
    }
}

#[async_trait::async_trait]
impl<S: StateManager, T: ChainTelemetry> ChainIndexer for TronWatcher<S, T> {
    const CHAIN: Chain = Chain::Tron;

    async fn run(
        &self,
        events_tx: mpsc::Sender<ChainEvent>,
        cancel: CancellationToken,
    ) -> anyhow::Result<()> {
        tracing::info!("tron execution watcher started");
        // No catchup — txID lookups need none; recovery rebuilds the map.
        // The respond leg gates on the source chain's flag, so this event
        // only satisfies the indexer contract.
        if send_event(&events_tx, ChainEvent::CatchupCompleted, &cancel)
            .await
            .is_err()
        {
            return Ok(());
        }
        loop {
            let head = tokio::select! {
                _ = cancel.cancelled() => return Ok(()),
                head = self.client.get_now_block() => {
                    head.context("fetching the tron head block")?.number
                }
            };
            // Block last: it certifies the tick; a pass outlasting the
            // stall timeout (`run_supervised_with_watchdog`) restarts
            // with the map already shrunk. Polls drain first so a
            // receipt found by either arm wins over the closed window.
            let polls = self.poll_watchers().await;

            // Forward the results of the polling watchers to the event channel.
            if !matches!(
                self.forward_events(polls, &events_tx, &cancel).await,
                PassEnd::Drained
            ) {
                return Ok(());
            }

            // TODO: a cancel during the head fetch inside `expiry_scan` is not noticed
            // until the read completes — select it against `cancel.cancelled()` like `run`'s loop-head select.
            let (scans, mut accounting) = self.expiry_scan().await;
            let end = self
                .forward_ids(scans, &events_tx, &cancel, &mut accounting)
                .await;
            accounting.log(&end);

            if let PassEnd::Cut | PassEnd::ReceiverClosed = end {
                self.telemetry.expiry_scan_dropped_ids(accounting.dropped());
                return Ok(());
            }

            // Provider head as a liveness gauge; Tron indexes no blocks.
            self.telemetry.block_indexed(head);
            if send_event(&events_tx, ChainEvent::Block(head), &cancel)
                .await
                .is_err()
            {
                return Ok(());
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
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    use mockito::Matcher;
    use mpc_chain_integration_core::utils::retry::RetryConfig;
    use mpc_chain_integration_core::{
        ExpiryDeferralKind, ExtractionFailureKind, MockStateManager, NoopChainTelemetry,
        StateManager, WatchKey,
    };
    use mpc_primitives::{
        BidirectionalTx, BidirectionalTxId, ExecutionOutcome, RequestKind, SignId,
    };

    use super::*;
    use crate::test_utils::*;

    /// Counts `bidirectional_extraction_failed` and `expiry_scan_deferred` calls (the
    /// latter by kind), sums `expiry_scan_dropped_ids`, and counts `block_indexed`.
    #[derive(Clone, Default)]
    struct CountingTelemetry {
        retryable: Arc<AtomicUsize>,
        terminal: Arc<AtomicUsize>,
        provider_deferrals: Arc<AtomicUsize>,
        history_deferrals: Arc<AtomicUsize>,
        refused_deferrals: Arc<AtomicUsize>,
        dropped: Arc<AtomicUsize>,
        blocks_indexed: Arc<AtomicUsize>,
    }

    impl CountingTelemetry {
        fn retryable_failures(&self) -> usize {
            self.retryable.load(Ordering::Relaxed)
        }
        fn terminal_failures(&self) -> usize {
            self.terminal.load(Ordering::Relaxed)
        }
        fn deferral_slot(&self, kind: ExpiryDeferralKind) -> &AtomicUsize {
            match kind {
                ExpiryDeferralKind::Provider => &self.provider_deferrals,
                ExpiryDeferralKind::History => &self.history_deferrals,
                ExpiryDeferralKind::Refused => &self.refused_deferrals,
            }
        }
        fn deferred_scans(&self, kind: ExpiryDeferralKind) -> usize {
            self.deferral_slot(kind).load(Ordering::Relaxed)
        }
        fn all_deferrals(&self) -> usize {
            ExpiryDeferralKind::ALL
                .into_iter()
                .map(|kind| self.deferred_scans(kind))
                .sum()
        }
        fn dropped_ids(&self) -> usize {
            self.dropped.load(Ordering::Relaxed)
        }
        fn blocks_indexed(&self) -> usize {
            self.blocks_indexed.load(Ordering::Relaxed)
        }
    }

    impl ChainTelemetry for CountingTelemetry {
        fn block_indexed(&self, _: u64) {
            self.blocks_indexed.fetch_add(1, Ordering::Relaxed);
        }
        fn block_finalized(&self, _: u64) {}
        fn checkpoint_created(&self, _: u64) {}
        fn request_indexed_at(&self, _: u64, _: RequestKind) {}
        fn request_indexed(&self, _: RequestKind) {}
        fn bidirectional_extraction_failed(&self, kind: ExtractionFailureKind) {
            match kind {
                ExtractionFailureKind::Retryable => &self.retryable,
                ExtractionFailureKind::Terminal => &self.terminal,
            }
            .fetch_add(1, Ordering::Relaxed);
        }
        fn expiry_scan_deferred(&self, kind: ExpiryDeferralKind) {
            self.deferral_slot(kind).fetch_add(1, Ordering::Relaxed);
        }
        fn expiry_scan_dropped_ids(&self, dropped: usize) {
            self.dropped.fetch_add(dropped, Ordering::Relaxed);
        }
    }

    #[derive(Clone, Default)]
    struct LogWriter(Arc<std::sync::Mutex<Vec<u8>>>);

    impl std::io::Write for LogWriter {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    // TODO: share one captured-logs helper with chain-midnight's LogWriter/EventRecorder tests.
    /// Captures DEBUG logs from this thread; the guards must drop in field order.
    struct CapturedLogs {
        sink: LogWriter,
        _subscriber: tracing::subscriber::DefaultGuard,
        _registration: tracing::subscriber::DefaultGuard,
    }

    impl CapturedLogs {
        fn install() -> Self {
            // A bare registry stays installed underneath, so log callsites first reached
            // by a parallel test register against a live dispatch (as in
            // chain-midnight/src/funding/tests.rs).
            let registration = tracing::subscriber::set_default(tracing_subscriber::registry());
            let sink = LogWriter::default();
            let writer = sink.clone();
            let subscriber = tracing_subscriber::fmt()
                .without_time()
                .with_ansi(false)
                .with_max_level(tracing::Level::DEBUG)
                .with_writer(move || writer.clone())
                .finish();
            Self {
                sink,
                _subscriber: tracing::subscriber::set_default(subscriber),
                _registration: registration,
            }
        }

        fn text(&self) -> String {
            String::from_utf8(self.sink.0.lock().unwrap().clone()).unwrap()
        }

        fn line(&self, needle: &str) -> String {
            self.text()
                .lines()
                .find(|line| line.contains(needle))
                .map(str::to_owned)
                .unwrap_or_else(|| panic!("no {needle:?} line in {}", self.text()))
        }

        fn contains(&self, needle: &str) -> bool {
            self.text().contains(needle)
        }
    }

    struct WatcherRun {
        cancel: CancellationToken,
        events: mpsc::Receiver<ChainEvent>,
        done: tokio::task::JoinHandle<anyhow::Result<()>>,
    }

    impl WatcherRun {
        async fn stop(self) {
            self.cancel.cancel();
            self.done.await.unwrap().unwrap();
        }
    }

    fn spawn_watcher(
        config: TronConfig,
        state: MockStateManager,
        telemetry: impl ChainTelemetry + 'static,
    ) -> WatcherRun {
        spawn_watcher_on(Arc::new(
            TronWatcher::new(config, state, telemetry).expect("tron watcher"),
        ))
    }

    fn spawn_watcher_on(
        watcher: Arc<TronWatcher<MockStateManager, impl ChainTelemetry + 'static>>,
    ) -> WatcherRun {
        spawn_watcher_with_capacity(watcher, 64)
    }

    /// A capacity smaller than the pass's event count leaves a send waiting mid-pass, which some pins need.
    fn spawn_watcher_with_capacity(
        watcher: Arc<TronWatcher<MockStateManager, impl ChainTelemetry + 'static>>,
        capacity: usize,
    ) -> WatcherRun {
        let (events_tx, events_rx) = mpsc::channel(capacity);
        let cancel = CancellationToken::new();
        let run_cancel = cancel.clone();
        let done = tokio::spawn(async move { watcher.run(events_tx, run_cancel).await });
        WatcherRun {
            cancel,
            events: events_rx,
            done,
        }
    }

    /// Waits until `cond` is true; counters and stub hits change only while the test yields.
    async fn until_true(what: &str, cond: impl Fn() -> bool) {
        tokio::time::timeout(Duration::from_secs(5), async {
            while !cond() {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .unwrap_or_else(|_| panic!("{what} never held within the deadline"));
    }

    /// Waits for `seed`'s `ExecutionConfirmed`, returning it with the
    /// events seen first.
    async fn until_confirmed(
        run: &mut WatcherRun,
        seed: u8,
    ) -> (Vec<ChainEvent>, ExecutionOutcome) {
        let deadline = Duration::from_secs(5);
        tokio::time::timeout(deadline, async {
            let mut seen = Vec::new();
            loop {
                let event = run.events.recv().await.expect("watcher channel open");
                match event {
                    ChainEvent::ExecutionConfirmed { tx_id, result, .. } if tx_id.0[0] == seed => {
                        return (seen, result);
                    }
                    other => seen.push(other),
                }
            }
        })
        .await
        .unwrap_or_else(|_| panic!("no ExecutionConfirmed for seed {seed} within {deadline:?}"))
    }

    async fn first_is_catchup_completed(run: &mut WatcherRun) {
        let event = tokio::time::timeout(Duration::from_secs(5), run.events.recv())
            .await
            .expect("first event within deadline");
        assert!(
            matches!(event, Some(ChainEvent::CatchupCompleted)),
            "first event must be CatchupCompleted, got {event:?}"
        );
    }

    fn events(
        stream: impl futures_util::Stream<Item = SettledId> + Unpin,
    ) -> impl futures_util::Stream<Item = ChainEvent> + Unpin {
        stream.flat_map(|settled| futures_util::stream::iter(settled.events))
    }

    async fn scan_events(
        stream: impl futures_util::Stream<Item = SettledId> + Unpin,
    ) -> Vec<ChainEvent> {
        events(stream).collect().await
    }

    #[tokio::test]
    async fn success_receipt_resolves_execution_confirmed() {
        let server = mockito::Server::new_async().await;
        let config = test_config(server.url().parse().unwrap());
        let mut server = server;
        nowblock_mock(&mut server);
        receipt_stub(&mut server, 1, success_body(1))
            .expect(1)
            .create();
        receipt_stub(&mut server, 2, success_body(2))
            .expect(1)
            .create();

        let state = MockStateManager::new();
        state.watch_execution(watcher_tx(1).2).await;
        state.watch_execution(watcher_tx(2).2).await;

        let mut run = spawn_watcher(config, state, NoopChainTelemetry);
        first_is_catchup_completed(&mut run).await;

        let (seen1, result1) = until_confirmed(&mut run, 1).await;
        let (seen2, result2) = until_confirmed(&mut run, 2).await;
        assert!(
            matches!(result1, ExecutionOutcome::Success { output } if output.is_empty()),
            "seen before seed 1: {seen1:?}"
        );
        assert!(
            matches!(result2, ExecutionOutcome::Success { output } if output.is_empty()),
            "seen before seed 2: {seen2:?}"
        );

        run.stop().await;
    }

    #[tokio::test]
    async fn revert_receipt_resolves_failed() {
        let server = mockito::Server::new_async().await;
        let config = test_config(server.url().parse().unwrap());
        let mut server = server;
        nowblock_mock(&mut server);
        receipt_stub(&mut server, 1, failure_body(1, "REVERT"))
            .expect(1)
            .create();

        let state = MockStateManager::new();
        state.watch_execution(watcher_tx(1).2).await;

        let mut run = spawn_watcher(config, state, NoopChainTelemetry);
        first_is_catchup_completed(&mut run).await;
        let (_, result) = until_confirmed(&mut run, 1).await;
        assert!(matches!(result, ExecutionOutcome::Failed));

        run.stop().await;
    }

    #[tokio::test]
    async fn pending_receipt_polls_again() {
        let server = mockito::Server::new_async().await;
        let config = test_config(server.url().parse().unwrap());
        let mut server = server;
        nowblock_mock(&mut server);
        // Mockito answers the first stub whose expectation is still unmet:
        // the pending `{}` stub hands the first poll, the receipt the next.
        receipt_stub(&mut server, 1, "{}".to_string())
            .expect(1)
            .create();
        receipt_stub(&mut server, 1, success_body(1)).create();

        let state = MockStateManager::new();
        state.watch_execution(watcher_tx(1).2).await;

        let mut run = spawn_watcher(config, state, NoopChainTelemetry);
        first_is_catchup_completed(&mut run).await;
        let (_, result) = until_confirmed(&mut run, 1).await;
        assert!(matches!(result, ExecutionOutcome::Success { output } if output.is_empty()));

        run.stop().await;
    }

    /// Immutable receipts: an unclassifiable result can never change, so
    /// attesting a guess is forbidden — poll on, counting one retryable
    /// extraction failure per watcher per tick.
    #[tokio::test]
    async fn unclassifiable_receipt_resolves_nothing() {
        let server = mockito::Server::new_async().await;
        let config = test_config(server.url().parse().unwrap());
        let mut server = server;
        nowblock_mock(&mut server);
        receipt_stub(&mut server, 1, unclassifiable_body(1)).create();
        let resultless = format!(
            r#"{{ "id": "{}", "blockNumber": 1 }}"#,
            hex::encode(watcher_tx(2).0.0)
        );
        receipt_stub(&mut server, 2, resultless).create();

        let state = MockStateManager::new();
        state.watch_execution(watcher_tx(1).2).await;
        state.watch_execution(watcher_tx(2).2).await;

        let telemetry = CountingTelemetry::default();
        let mut run = spawn_watcher(config, state, telemetry.clone());
        first_is_catchup_completed(&mut run).await;
        // Several ticks' worth of Block events without any confirmation.
        for _ in 0..10 {
            match run.events.recv().await.expect("watcher channel open") {
                ChainEvent::Block(_) => {}
                other => panic!("unexpected event: {other:?}"),
            }
        }
        // Two unresolved watchers per tick, and each received Block
        // certifies a completed tick — so ten blocks guarantee twenty
        // counted failures (the next tick may add more while we assert).
        assert!(
            telemetry.retryable_failures() >= 20,
            "each unclassifiable receipt must count per tick"
        );
        run.stop().await;
    }

    /// A successful receipt yields the request's output:
    /// `contractResult[0]` decoded and re-serialized (Fab `bool` →
    /// one byte).
    #[tokio::test]
    async fn schema_carrying_success_extracts() {
        let server = mockito::Server::new_async().await;
        let config = test_config(server.url().parse().unwrap());
        let mut server = server;
        nowblock_mock(&mut server);
        receipt_stub(&mut server, 1, success_body_with_return(1, ABI_FALSE_WORD))
            .expect(1)
            .create();

        let state = MockStateManager::new();
        state.watch_execution(schema_carrying_tx(1).2).await;

        let telemetry = CountingTelemetry::default();
        let mut run = spawn_watcher(config, state, telemetry.clone());
        first_is_catchup_completed(&mut run).await;
        let (_, result) = until_confirmed(&mut run, 1).await;
        assert!(matches!(&result,
            ExecutionOutcome::Success { output } if *output == vec![0]));
        assert_eq!(telemetry.terminal_failures(), 0);
        assert_eq!(telemetry.retryable_failures(), 0);

        run.stop().await;
    }

    /// Receipt and entry are immutable, so a table refusal is
    /// deterministic — park with terminal telemetry, never retry.
    #[tokio::test]
    async fn undecodable_return_data_parks() {
        let server = mockito::Server::new_async().await;
        let config = test_config(server.url().parse().unwrap());
        let mut server = server;
        nowblock_mock(&mut server);
        receipt_stub(&mut server, 1, success_body_with_return(1, "00"))
            .expect(1)
            .create();

        let state = MockStateManager::new();
        state.watch_execution(schema_carrying_tx(1).2).await;

        let telemetry = CountingTelemetry::default();
        let mut run = spawn_watcher(config, state, telemetry.clone());
        first_is_catchup_completed(&mut run).await;
        let (_, result) = until_confirmed(&mut run, 1).await;
        assert!(matches!(result, ExecutionOutcome::ExtractionFailed));
        assert!(telemetry.terminal_failures() >= 1);
        assert_eq!(telemetry.retryable_failures(), 0);

        run.stop().await;
    }

    /// A schema-carrying call whose receipt carries no return data
    /// parks — same arm, different table row.
    #[tokio::test]
    async fn schema_without_return_data_parks() {
        let server = mockito::Server::new_async().await;
        let config = test_config(server.url().parse().unwrap());
        let mut server = server;
        nowblock_mock(&mut server);
        receipt_stub(&mut server, 1, success_body(1))
            .expect(1)
            .create();

        let state = MockStateManager::new();
        state.watch_execution(schema_carrying_tx(1).2).await;

        let telemetry = CountingTelemetry::default();
        let mut run = spawn_watcher(config, state, telemetry.clone());
        first_is_catchup_completed(&mut run).await;
        let (_, result) = until_confirmed(&mut run, 1).await;
        assert!(matches!(result, ExecutionOutcome::ExtractionFailed));
        assert!(telemetry.terminal_failures() >= 1);

        run.stop().await;
    }

    /// Return data with an empty output schema parks under EVM parity
    /// — the recorded USDT shape the placeholder used to attest empty.
    #[tokio::test]
    async fn return_data_with_empty_schema_parks() {
        let server = mockito::Server::new_async().await;
        let config = test_config(server.url().parse().unwrap());
        let mut server = server;
        nowblock_mock(&mut server);
        receipt_stub(&mut server, 1, success_body_with_return(1, ABI_FALSE_WORD))
            .expect(1)
            .create();

        let state = MockStateManager::new();
        state.watch_execution(calling_tx(1).2).await;

        let telemetry = CountingTelemetry::default();
        let mut run = spawn_watcher(config, state, telemetry.clone());
        first_is_catchup_completed(&mut run).await;
        let (_, result) = until_confirmed(&mut run, 1).await;
        assert!(matches!(result, ExecutionOutcome::ExtractionFailed));
        assert!(telemetry.terminal_failures() >= 1);

        run.stop().await;
    }

    /// Counted per tick, never resolved — no verdict off an unreadable body.
    #[tokio::test]
    async fn malformed_receipt_counts_retryable_and_resolves_nothing() {
        let server = mockito::Server::new_async().await;
        let config = test_config(server.url().parse().unwrap());
        let mut server = server;
        nowblock_mock(&mut server);
        let malformed = format!(
            r#"{{ "id": "{}", "blockNumber": 1, "contractResult": ["zz"],
                 "receipt": {{ "result": "SUCCESS" }} }}"#,
            hex::encode(watcher_tx(3).0.0)
        );
        receipt_stub(&mut server, 3, malformed).create();

        let state = MockStateManager::new();
        state.watch_execution(watcher_tx(3).2).await;

        let telemetry = CountingTelemetry::default();
        let mut run = spawn_watcher(config, state, telemetry.clone());
        first_is_catchup_completed(&mut run).await;
        for _ in 0..5 {
            match run.events.recv().await.expect("watcher channel open") {
                ChainEvent::Block(_) => {}
                other => panic!("unexpected event: {other:?}"),
            }
        }
        assert!(
            telemetry.retryable_failures() >= 5,
            "one malformed-receipt count per tick"
        );
        assert_eq!(telemetry.terminal_failures(), 0);

        run.stop().await;
    }

    /// A receipt must confirm while a slower poll is in flight: a batched
    /// pass outlasting the stall timeout would discard it on restart.
    #[tokio::test]
    async fn confirms_stream_while_a_slow_poll_is_in_flight() {
        let server = mockito::Server::new_async().await;
        // Seed 2 retries a 429 on a 300ms cadence — in flight well past
        // the assert window below.
        let config = TronConfig {
            retry: RetryConfig {
                min_delay: Duration::from_millis(300),
                max_delay: Duration::from_millis(300),
                max_times: 5,
                jitter: false,
            },
            ..test_config(server.url().parse().unwrap())
        };
        let mut server = server;
        nowblock_mock(&mut server);
        receipt_stub(&mut server, 1, success_body(1))
            .expect(1)
            .create();
        let tx2 = watcher_tx(2).0;
        server
            .mock("POST", "/walletsolidity/gettransactioninfobyid")
            .match_body(Matcher::PartialJson(serde_json::json!({
                "value": hex::encode(tx2.0)
            })))
            .with_status(429)
            .expect_at_least(1)
            .create();

        let state = MockStateManager::new();
        state.watch_execution(watcher_tx(1).2).await;
        state.watch_execution(watcher_tx(2).2).await;

        let mut run = spawn_watcher(config, state, NoopChainTelemetry);
        first_is_catchup_completed(&mut run).await;

        let (seen, result) =
            tokio::time::timeout(Duration::from_millis(600), until_confirmed(&mut run, 1))
                .await
                .expect("seed 1 must confirm while seed 2's poll is still in flight");
        assert!(
            matches!(result, ExecutionOutcome::Success { output } if output.is_empty()),
            "seen before seed 1: {seen:?}"
        );
        // Block certifies a completed pass — seed 2 is still retrying.
        assert!(
            !seen
                .iter()
                .any(|event| matches!(event, ChainEvent::Block(_))),
            "Block must not precede the pass's end: {seen:?}"
        );

        run.stop().await;
    }

    #[tokio::test]
    async fn receipt_poll_failure_spares_other_watchers() {
        let server = mockito::Server::new_async().await;
        let config = test_config(server.url().parse().unwrap());
        let mut server = server;
        nowblock_mock(&mut server);
        receipt_stub(&mut server, 1, "{}".to_string())
            .with_status(500)
            .create();
        receipt_stub(&mut server, 2, success_body(2)).create();

        let state = MockStateManager::new();
        state.watch_execution(watcher_tx(1).2).await;
        state.watch_execution(watcher_tx(2).2).await;

        let telemetry = CountingTelemetry::default();
        let mut run = spawn_watcher(config, state, telemetry.clone());
        first_is_catchup_completed(&mut run).await;
        let (seen, result) = until_confirmed(&mut run, 2).await;
        assert!(matches!(result, ExecutionOutcome::Success { output } if output.is_empty()));
        assert!(
            !seen.iter().any(|e| matches!(
                e,
                ChainEvent::ExecutionConfirmed { tx_id, .. } if tx_id.0[0] == 1
            )),
            "the failing watcher must not resolve: {seen:?}"
        );
        // A Block certifies the completed pass — seed 1's retries drain
        // within it.
        loop {
            if let ChainEvent::Block(_) = run.events.recv().await.expect("watcher channel open") {
                break;
            }
        }
        // Counted, as on Ethereum's post-retry fetch failures.
        assert!(telemetry.retryable_failures() >= 1);
        assert_eq!(telemetry.terminal_failures(), 0);

        run.stop().await;
    }

    /// A dead endpoint fails `run` itself — the supervisor's restart
    /// contract, not a warn-and-spin.
    #[tokio::test]
    async fn head_fetch_failure_fails_the_run() {
        let server = mockito::Server::new_async().await;
        let config = test_config(server.url().parse().unwrap());
        let mut server = server;
        server
            .mock("POST", "/wallet/getnowblock")
            .with_status(500)
            .create();

        let run = spawn_watcher(config, MockStateManager::new(), NoopChainTelemetry);
        let result = run.done.await.unwrap().unwrap_err();
        let rendered = format!("{result:#}");
        assert!(
            rendered.contains("getnowblock"),
            "unexpected error: {rendered}"
        );
    }

    /// Solidity-only outage: no resolution, no shutdown, one ladder and
    /// one deferral per tick.
    #[tokio::test]
    async fn solidity_head_failure_defers_the_scan_and_keeps_the_run_alive() {
        let server = mockito::Server::new_async().await;
        let config = test_config(server.url().parse().unwrap());
        let mut server = server;
        nowblock_mock(&mut server);
        let failing = server
            .mock("POST", "/walletsolidity/getnowblock")
            .with_status(500)
            .expect(2 * (1 + RETRY.max_times))
            .create();

        let state = MockStateManager::new();
        pending_expiry_entry(&state, 7, Chain::Midnight, SOLIDITY_TS - 40_000).await;
        let telemetry = CountingTelemetry::default();
        let counting = telemetry.clone();

        let mut run = spawn_watcher(config, state, telemetry);
        first_is_catchup_completed(&mut run).await;
        let events = until_blocks(&mut run, 2).await;
        assert_eq!(
            counting.deferred_scans(ExpiryDeferralKind::Provider),
            2,
            "events: {events:?}"
        );
        assert_eq!(counting.deferred_scans(ExpiryDeferralKind::History), 0);
        assert!(
            events
                .iter()
                .all(|event| matches!(event, ChainEvent::Block(_))),
            "a deferred scan resolves nothing: {events:?}"
        );
        failing.assert_async().await;

        run.stop().await;
    }

    /// An unserved solidified head defers the scan as history, once
    /// per tick, without a retry ladder.
    #[tokio::test]
    async fn an_unserved_solidity_head_defers_as_history() {
        let server = mockito::Server::new_async().await;
        let config = test_config(server.url().parse().unwrap());
        let mut server = server;
        nowblock_mock(&mut server);
        let unserved = server
            .mock("POST", "/walletsolidity/getnowblock")
            .with_header("content-type", "application/json")
            .with_body("{}")
            .expect(2)
            .create();

        let state = MockStateManager::new();
        pending_expiry_entry(&state, 7, Chain::Midnight, SOLIDITY_TS - 40_000).await;
        let telemetry = CountingTelemetry::default();
        let counting = telemetry.clone();

        let mut run = spawn_watcher(config, state, telemetry);
        first_is_catchup_completed(&mut run).await;
        let events = until_blocks(&mut run, 2).await;
        assert!(
            events
                .iter()
                .all(|event| matches!(event, ChainEvent::Block(_))),
            "an unserved head defers, resolving nothing: {events:?}"
        );
        assert_eq!(
            counting.deferred_scans(ExpiryDeferralKind::History),
            2,
            "one unserved-head deferral per tick; events: {events:?}"
        );
        assert_eq!(counting.deferred_scans(ExpiryDeferralKind::Provider), 0);
        assert_eq!(counting.all_deferrals(), 2);
        unserved.assert_async().await;

        run.stop().await;
    }

    #[tokio::test]
    async fn a_refused_solidity_head_defers_as_refused_without_a_ladder() {
        let server = mockito::Server::new_async().await;
        let config = test_config(server.url().parse().unwrap());
        let mut server = server;
        nowblock_mock(&mut server);
        let refused = server
            .mock("POST", "/walletsolidity/getnowblock")
            .with_status(401)
            .expect(2)
            .create();

        let state = MockStateManager::new();
        pending_expiry_entry(&state, 7, Chain::Midnight, SOLIDITY_TS - 40_000).await;
        let telemetry = CountingTelemetry::default();
        let counting = telemetry.clone();

        let mut run = spawn_watcher(config, state, telemetry);
        first_is_catchup_completed(&mut run).await;
        let events = until_blocks(&mut run, 2).await;

        assert_eq!(
            counting.deferred_scans(ExpiryDeferralKind::Refused),
            2,
            "one refused-head deferral per tick; events: {events:?}"
        );
        assert_eq!(counting.deferred_scans(ExpiryDeferralKind::Provider), 0);
        assert_eq!(counting.deferred_scans(ExpiryDeferralKind::History), 0);
        assert_eq!(counting.all_deferrals(), 2);

        refused.assert_async().await;

        run.stop().await;
    }

    /// Waits for `id`'s confirmation, returning its height, source, outcome.
    async fn until_tx_confirmed(
        run: &mut WatcherRun,
        id: &BidirectionalTxId,
    ) -> (u64, Chain, ExecutionOutcome) {
        let deadline = Duration::from_secs(5);
        tokio::time::timeout(deadline, async {
            loop {
                let event = run.events.recv().await.expect("watcher channel open");
                if let ChainEvent::ExecutionConfirmed {
                    tx_id,
                    source_chain,
                    block_height,
                    result,
                    ..
                } = event
                    && tx_id == *id
                {
                    return (block_height, source_chain, result);
                }
            }
        })
        .await
        .unwrap_or_else(|_| panic!("no ExecutionConfirmed for {id:?} within {deadline:?}"))
    }

    /// Collects until `n` `Block` events pass, returning every event seen.
    async fn until_blocks(run: &mut WatcherRun, n: usize) -> Vec<ChainEvent> {
        let deadline = Duration::from_secs(5);
        tokio::time::timeout(deadline, async {
            let mut seen = Vec::new();
            let mut blocks = 0;
            while blocks < n {
                let event = run.events.recv().await.expect("watcher channel open");
                if matches!(event, ChainEvent::Block(_)) {
                    blocks += 1;
                }
                seen.push(event);
            }
            seen
        })
        .await
        .unwrap_or_else(|_| panic!("fewer than {n} blocks within {deadline:?}"))
    }

    /// Waits until the stub is hit once; mockito's asserts do not wait.
    async fn until_mock_hit(mock: &mockito::Mock) {
        tokio::time::timeout(Duration::from_secs(5), async {
            while !mock.matched() {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .expect("no hit on the stalling stub");
    }

    /// A 500 stub for one block read. `expect` sets the hits it owes: mockito serves the
    /// first-created matching stub that still owes hits, else the last matching one.
    fn stalling_block(
        server: &mut mockito::ServerGuard,
        num: u64,
        expect: impl FnOnce(mockito::Mock) -> mockito::Mock,
    ) -> mockito::Mock {
        expect(
            server
                .mock("POST", "/walletsolidity/getblockbynum")
                .match_body(Matcher::Json(serde_json::json!({ "num": num })))
                .with_status(500)
                .with_header("content-type", "application/json")
                .with_body("upstream unavailable"),
        )
        .create()
    }

    /// Two closed ids; the later one gets stuck retrying block 33. `expect` decides for how long.
    async fn stalling_pass<T: ChainTelemetry>(
        telemetry: T,
        expect: impl FnOnce(mockito::Mock) -> mockito::Mock,
    ) -> (
        mockito::ServerGuard,
        TronWatcher<MockStateManager, T>,
        BidirectionalTxId,
        BidirectionalTxId,
        mockito::Mock,
    ) {
        let (mut server, mut config, state) = expiry_stack().await;
        config.retry = RetryConfig {
            min_delay: Duration::from_millis(300),
            max_delay: Duration::from_millis(300),
            max_times: 2,
            jitter: false,
        };
        solidity_nowblock_mock(&mut server);
        let (early, _, _) =
            pending_expiry_entry(&state, 1, Chain::Midnight, ladder_ts(31) as u64).await;
        let (late, _, _) =
            pending_expiry_entry(&state, 2, Chain::Midnight, ladder_ts(36) as u64).await;
        // Block 33 is read only by the late walk: the boundary probes for
        // `ladder_ts(36)` never reach it.
        let stalling = stalling_block(&mut server, 33, expect);
        solid_block_ladder(&mut server, &[]);
        let watcher = TronWatcher::new(config, state, telemetry).unwrap();
        (server, watcher, early, late, stalling)
    }

    /// M6 with the watch displaced by a duplicate id and the window
    /// closed.
    #[tokio::test]
    async fn expired_displaced_entry_attests_unviable() {
        let (mut server, config, state) = expiry_stack().await;
        solidity_nowblock_mock(&mut server);
        solid_block_ladder(&mut server, &[]);
        let (id, _, _) =
            pending_expiry_entry(&state, 1, Chain::Midnight, SOLIDITY_TS - 40_000).await;

        let mut run = spawn_watcher(config, state, NoopChainTelemetry);
        first_is_catchup_completed(&mut run).await;
        let (height, source, result) = until_tx_confirmed(&mut run, &id).await;
        assert_eq!(height, 32);
        assert_eq!(source, Chain::Midnight);
        assert!(matches!(result, ExecutionOutcome::Unviable));

        run.stop().await;
    }

    /// A watched entry expires too: the receipt poll finds nothing, and the
    /// scan answers at the solidified head.
    #[tokio::test]
    async fn expired_watched_entry_resolves_through_the_scan() {
        let (mut server, config, state) = expiry_stack().await;
        solidity_nowblock_mock(&mut server);
        solid_block_ladder(&mut server, &[]);
        let (id, _, _) =
            watched_expiry_entry(&state, 3, Chain::Midnight, SOLIDITY_TS - 40_000).await;
        receipt_for(&mut server, &id, "{}".to_string());

        let mut run = spawn_watcher(config, state, NoopChainTelemetry);
        first_is_catchup_completed(&mut run).await;
        let (height, _, result) = until_tx_confirmed(&mut run, &id).await;
        assert_eq!(height, 32);
        assert!(matches!(result, ExecutionOutcome::Unviable));

        run.stop().await;
    }

    /// M6's premise fails — a solidified receipt exists — so the arm
    /// re-registers rather than attests.
    #[tokio::test]
    async fn expired_but_executed_re_registers_for_receipt_resolution() {
        let (mut server, config, state) = expiry_stack().await;
        solidity_nowblock_mock(&mut server);
        let (id, _, _) =
            pending_expiry_entry(&state, 4, Chain::Midnight, SOLIDITY_TS - 40_000).await;
        solid_block_ladder(&mut server, &[(20, id.0)]);
        receipt_for(&mut server, &id, success_receipt(&id));

        let mut run = spawn_watcher(config, state, NoopChainTelemetry);
        first_is_catchup_completed(&mut run).await;
        let (height, _, result) = until_tx_confirmed(&mut run, &id).await;
        assert_eq!(height, 71896097);
        assert!(matches!(result, ExecutionOutcome::Success { .. }));

        run.stop().await;
    }

    /// Watched, window closed, receipt present: both arms see the
    /// entry, and the receipt arm must win with no Unviable. The tick
    /// drains fully before retirement so the scan pass is observable.
    #[tokio::test]
    async fn expired_and_included_watched_entry_resolves_once_through_the_receipt() {
        let (mut server, config, state) = expiry_stack().await;
        solidity_nowblock_mock(&mut server);
        let (id, sign_id, _) =
            watched_expiry_entry(&state, 6, Chain::Midnight, SOLIDITY_TS - 40_000).await;
        receipt_for(&mut server, &id, success_receipt(&id));
        solid_block_ladder(&mut server, &[(20, id.0)]);

        let mut run = spawn_watcher(config, state.clone(), NoopChainTelemetry);
        first_is_catchup_completed(&mut run).await;
        let tick = until_blocks(&mut run, 1).await;
        let confirmed = tick
            .iter()
            .filter(|event| {
                matches!(
                    event,
                    ChainEvent::ExecutionConfirmed { tx_id, .. } if *tx_id == id
                )
            })
            .count();
        assert_eq!(confirmed, 1, "events: {tick:?}");
        assert!(
            tick.iter().any(|event| matches!(
                event,
                ChainEvent::ExecutionConfirmed {
                    tx_id, block_height, result: ExecutionOutcome::Success { output },
                    ..
                } if *tx_id == id && *block_height == 71896097 && output.is_empty()
            )),
            "events: {tick:?}"
        );
        assert!(
            !tick.iter().any(|event| matches!(
                event,
                ChainEvent::ExecutionConfirmed {
                    result: ExecutionOutcome::Unviable | ExecutionOutcome::Failed,
                    ..
                }
            )),
            "the closed window must not attest: {tick:?}"
        );

        state
            .remove_pending_execution(Chain::Midnight, sign_id)
            .await;
        state
            .remove_execution_watch(WatchKey {
                flat_id: id,
                source: Chain::Midnight,
                sign_id,
                target: Chain::Tron,
            })
            .await;
        let next_tick = until_blocks(&mut run, 1).await;
        assert!(
            next_tick
                .iter()
                .all(|event| matches!(event, ChainEvent::Block(_))),
            "retired entry re-fired: {next_tick:?}"
        );

        run.stop().await;
    }

    /// Two requests share the flat txID; both must resolve through the
    /// one receipt — fetched once per id, not once per entry.
    #[tokio::test]
    async fn duplicate_flat_id_entries_both_resolve_through_the_receipt_arm() {
        let (mut server, config, state) = expiry_stack().await;
        solidity_nowblock_mock(&mut server);
        let (id, displacing, tx) =
            pending_expiry_entry(&state, 5, Chain::Midnight, SOLIDITY_TS - 40_000).await;
        // Both entries hold their own watch under the flat id; the walk
        // ladder stays for members the poll arm has not reached yet.
        solid_block_ladder(&mut server, &[(20, id.0)]);
        let mut displaced_tx = (*tx).clone();
        displaced_tx.request_id = [0x7f; 32];
        let displaced = displaced_tx.sign_id();
        let displaced_tx: Arc<BidirectionalTx> = displaced_tx.into();
        state.add_pending_execution(Arc::clone(&displaced_tx)).await;
        state.watch_execution(tx).await;
        state.watch_execution(displaced_tx).await;
        receipt_for(&mut server, &id, success_receipt(&id));

        let confirmed_state = state.clone();
        let mut run = spawn_watcher(config, state, NoopChainTelemetry);
        first_is_catchup_completed(&mut run).await;
        let confirmations = tokio::time::timeout(Duration::from_secs(5), async {
            let mut seen: Vec<(SignId, u64, ExecutionOutcome)> = Vec::new();
            loop {
                let event = run.events.recv().await.expect("watcher channel open");
                if let ChainEvent::ExecutionConfirmed {
                    tx_id,
                    sign_id,
                    source_chain,
                    block_height,
                    result,
                    ..
                } = event
                    && tx_id == id
                {
                    confirmed_state
                        .remove_pending_execution(source_chain, sign_id)
                        .await;
                    if !seen.iter().any(|(sign, ..)| *sign == sign_id) {
                        seen.push((sign_id, block_height, result));
                        if seen.len() == 2 {
                            return seen;
                        }
                    }
                }
            }
        })
        .await
        .unwrap_or_else(|_| panic!("both flat-id entries must confirm"));

        for (sign, height, result) in confirmations {
            assert!(sign == displacing || sign == displaced, "unknown sign id");
            assert_eq!(height, 71896097);
            assert!(matches!(result, ExecutionOutcome::Success { .. }));
        }

        run.stop().await;
    }

    /// One receipt fetch per flat id: a single request confirms every
    /// entry registered under the id in the same pass.
    #[tokio::test]
    async fn one_receipt_fetch_confirms_every_flat_id_entry() {
        let (mut server, config, state) = expiry_stack().await;
        let (id, first, tx) =
            watched_expiry_entry(&state, 5, Chain::Midnight, SOLIDITY_TS - 40_000).await;
        let mut twin = (*tx).clone();
        twin.request_id = [0x7f; 32];
        let second = twin.sign_id();
        state.watch_execution(Arc::new(twin)).await;
        let receipt = receipt_for_once(&mut server, &id, success_receipt(&id));

        let watcher = TronWatcher::new(config, state, NoopChainTelemetry).unwrap();
        let confirmed: Vec<SignId> = watcher
            .poll_watchers()
            .await
            .map(|event| match event {
                ChainEvent::ExecutionConfirmed { sign_id, .. } => sign_id,
                _ => unreachable!("the poll arm emits confirmations only"),
            })
            .collect()
            .await;

        assert_eq!(confirmed.len(), 2, "both members confirm in one pass");
        assert!(confirmed.contains(&first) && confirmed.contains(&second));
        receipt.assert_async().await;
    }

    /// Schemas are not in the rid, so twins may differ: one receipt
    /// settles each member under its own schema.
    #[tokio::test]
    async fn divergent_twin_schemas_settle_independently_from_one_fetch() {
        let (mut server, config, state) = expiry_stack().await;
        let (id, plain, tx) =
            watched_expiry_entry(&state, 5, Chain::Midnight, SOLIDITY_TS - 40_000).await;
        let mut twin = (*tx).clone();
        twin.request_id = [0x7f; 32];
        let parked = twin.sign_id();
        twin.output_deserialization_schema =
            br#"[{\"name\":\"output\",\"type\":\"bool\"}]"#.to_vec();
        state.watch_execution(twin.into()).await;
        let receipt = receipt_for_once(&mut server, &id, success_receipt(&id));

        let telemetry = CountingTelemetry::default();
        let watcher = TronWatcher::new(config, state, telemetry.clone()).unwrap();
        let outcomes: Vec<(SignId, ExecutionOutcome)> = watcher
            .poll_watchers()
            .await
            .map(|event| match event {
                ChainEvent::ExecutionConfirmed {
                    sign_id, result, ..
                } => (sign_id, result),
                _ => unreachable!("the poll arm emits confirmations only"),
            })
            .collect()
            .await;

        assert_eq!(outcomes.len(), 2, "both members settle in one pass");
        let outcome_of = |sign_id: &SignId| {
            outcomes
                .iter()
                .find(|(id, _)| id == sign_id)
                .map(|(_, result)| result)
                .expect("each member settles exactly once")
        };
        assert!(matches!(
            outcome_of(&plain),
            ExecutionOutcome::Success { .. }
        ));
        assert!(matches!(
            outcome_of(&parked),
            ExecutionOutcome::ExtractionFailed
        ));
        assert_eq!(telemetry.terminal_failures(), 1);
        assert_eq!(telemetry.retryable_failures(), 0);
        receipt.assert_async().await;
    }

    /// Two nodes at different solidified heads attest the same height:
    /// the boundary — the digest binds the height, so a head a poll
    /// interval apart must not diverge the message.
    #[tokio::test]
    async fn expiry_attests_the_same_boundary_whatever_the_head() {
        let mut heights = Vec::new();
        for head in [41u64, LADDER_TOP] {
            let (mut server, config, state) = expiry_stack().await;
            solidity_head_at(&mut server, head);
            solid_block_ladder(&mut server, &[]);
            let (id, _, _) =
                pending_expiry_entry(&state, 1, Chain::Midnight, SOLIDITY_TS - 40_000).await;

            let mut run = spawn_watcher(config, state, NoopChainTelemetry);
            first_is_catchup_completed(&mut run).await;
            let (height, _, result) = until_tx_confirmed(&mut run, &id).await;
            heights.push(height);
            assert!(matches!(result, ExecutionOutcome::Unviable));
            run.stop().await;
        }
        assert_eq!(heights, [32, 32]);
    }

    /// No `Executing` entries: the solidified head is never fetched.
    #[tokio::test]
    async fn empty_backlog_skips_the_solidity_head() {
        let server = mockito::Server::new_async().await;
        let config = test_config(server.url().parse().unwrap());
        let mut server = server;
        nowblock_mock(&mut server);
        let solidity = server
            .mock("POST", "/walletsolidity/getnowblock")
            .expect(0)
            .create();

        let mut run = spawn_watcher(config, MockStateManager::new(), NoopChainTelemetry);
        first_is_catchup_completed(&mut run).await;
        until_blocks(&mut run, 3).await;
        solidity.assert_async().await;

        run.stop().await;
    }

    /// A probe below the head reading absent must defer, not attest at a
    /// boundary it cannot prove is the first past the window — the
    /// pruned-history shape. The head serves by number; mockito answers
    /// the first matching stub, so the exact stub precedes the catch-all.
    #[tokio::test]
    async fn absent_probe_below_the_head_defers_rather_than_attesting() {
        let (mut server, config, state) = expiry_stack().await;
        solidity_head_at(&mut server, 41);
        solid_block_mock(&mut server, 41, &[]);
        solid_block_absent(&mut server);
        pending_expiry_entry(&state, 1, Chain::Midnight, SOLIDITY_TS - 40_000).await;

        let telemetry = CountingTelemetry::default();
        let mut run = spawn_watcher(config, state, telemetry.clone());
        first_is_catchup_completed(&mut run).await;
        let events = until_blocks(&mut run, 2).await;
        assert!(
            events
                .iter()
                .all(|event| matches!(event, ChainEvent::Block(_))),
            "an absent probe must defer, not attest: {events:?}"
        );
        assert_eq!(
            telemetry.deferred_scans(ExpiryDeferralKind::History),
            2,
            "one absent-probe deferral per tick"
        );
        assert_eq!(telemetry.deferred_scans(ExpiryDeferralKind::Provider), 0);
        assert_eq!(telemetry.all_deferrals(), 2);

        run.stop().await;
    }

    /// One retry cycle of read failures during the walk defers the
    /// pass, counted like a head-failure deferral.
    #[tokio::test]
    async fn walk_read_failure_defers_then_attests_on_recovery() {
        let (mut server, config, state) = expiry_stack().await;
        solidity_nowblock_mock(&mut server);
        let failures = server
            .mock("POST", "/walletsolidity/getblockbynum")
            .with_status(500)
            .expect(3)
            .create();
        solid_block_ladder(&mut server, &[]);
        let (id, _, _) =
            pending_expiry_entry(&state, 1, Chain::Midnight, SOLIDITY_TS - 40_000).await;

        let telemetry = CountingTelemetry::default();
        let mut run = spawn_watcher(config, state, telemetry.clone());
        first_is_catchup_completed(&mut run).await;
        let (height, _, result) = until_tx_confirmed(&mut run, &id).await;
        assert_eq!(height, 32);
        assert!(matches!(result, ExecutionOutcome::Unviable));
        assert_eq!(
            telemetry.deferred_scans(ExpiryDeferralKind::Provider),
            1,
            "one failing group surfaces one deferral"
        );

        failures.assert_async().await;
        run.stop().await;
    }

    /// Skips attesting the late id when cancellation occurs; a restart re-derives it.
    #[tokio::test]
    async fn a_mid_pass_cut_drops_the_unresolved_tail() {
        let telemetry = CountingTelemetry::default();
        let (_server, watcher, early, late, stalling) =
            stalling_pass(telemetry.clone(), |mock| mock.expect_at_least(1)).await;
        let logs = CapturedLogs::install();
        let mut run = spawn_watcher_on(Arc::new(watcher));
        first_is_catchup_completed(&mut run).await;
        let (height, _, result) = until_tx_confirmed(&mut run, &early).await;
        assert_eq!(height, 31);
        assert!(matches!(result, ExecutionOutcome::Unviable));
        until_mock_hit(&stalling).await;
        run.stop().await;
        assert_eq!(
            telemetry.dropped_ids(),
            1,
            "the cut tail is re-derived by the next run"
        );
        assert_eq!(telemetry.all_deferrals(), 0, "the cut tail never resolved");
        let warn_line = logs.line("expiry pass cut");
        assert!(
            warn_line.contains("WARN")
                && warn_line.contains("dropped=1")
                && warn_line.contains("truncated=false"),
            "{warn_line}"
        );
        assert!(
            warn_line.contains("a restart re-derives the whole pass"),
            "{warn_line}"
        );
        assert!(
            warn_line.contains(&format!("{late:?}")) && !warn_line.contains(&format!("{early:?}")),
            "{warn_line}"
        );
    }

    /// A cancel during the head read is counted once the read returns: the pass is
    /// offered in full, then cut before any verdict.
    #[tokio::test]
    async fn a_cut_during_the_head_read_is_counted_once_the_read_returns() {
        let (mut server, mut config, state) = expiry_stack().await;
        config.retry = RetryConfig {
            min_delay: Duration::from_millis(300),
            max_delay: Duration::from_millis(300),
            max_times: 2,
            jitter: false,
        };
        // mockito serves the first-created matching stub that still owes hits (an
        // unlimited one owes one), so the 500 stub goes first: attempt 1 gets the 500,
        // the retry the real head.
        let head_stub = server
            .mock("POST", "/walletsolidity/getnowblock")
            .with_status(500)
            .expect(1)
            .create();
        solidity_nowblock_mock(&mut server);
        pending_expiry_entry(&state, 1, Chain::Midnight, SOLIDITY_TS - 40_000).await;
        solid_block_ladder(&mut server, &[]);
        let telemetry = CountingTelemetry::default();
        let logs = CapturedLogs::install();
        let mut run = spawn_watcher(config, state, telemetry.clone());
        first_is_catchup_completed(&mut run).await;
        until_mock_hit(&head_stub).await;
        tokio::time::timeout(Duration::from_secs(5), run.stop())
            .await
            .expect("the read returns within the drain");
        assert_eq!(
            telemetry.dropped_ids(),
            1,
            "the offered id counts although no walk ran"
        );
        let warn_line = logs.line("expiry pass cut");
        assert!(
            warn_line.contains("WARN") && warn_line.contains("dropped=1"),
            "{warn_line}"
        );
    }

    /// A restart calls `run()` again on the same watcher: the cut id is offered again
    /// and resolves once the 500 stub runs out.
    #[tokio::test]
    async fn a_cut_pass_retries_its_tail_on_the_next_run() {
        let telemetry = CountingTelemetry::default();
        let (_server, watcher, early, late, stalling) =
            stalling_pass(telemetry.clone(), |mock| mock.expect(2)).await;
        let watcher = Arc::new(watcher);

        let mut run = spawn_watcher_on(watcher.clone());
        first_is_catchup_completed(&mut run).await;
        until_tx_confirmed(&mut run, &early).await;
        run.stop().await;
        assert_eq!(telemetry.dropped_ids(), 1, "the cut tail is counted");

        let mut run = spawn_watcher_on(watcher.clone());
        first_is_catchup_completed(&mut run).await;
        until_tx_confirmed(&mut run, &early).await;
        until_tx_confirmed(&mut run, &late).await;
        run.stop().await;
        assert_eq!(telemetry.dropped_ids(), 1, "run 2 dropped nothing");
        assert_eq!(telemetry.all_deferrals(), 0, "no walk ever deferred");
        stalling.assert_async().await;
    }

    /// The drained log line shows every tally. Two absent ids make the counts differ,
    /// so any single id in the wrong arm changes the line.
    #[tokio::test]
    async fn a_drained_pass_tallies_each_arm() {
        let (mut server, mut config, state) = expiry_stack().await;
        config.retry = RetryConfig {
            min_delay: Duration::from_millis(10),
            max_delay: Duration::from_millis(10),
            max_times: 1,
            jitter: false,
        };
        solidity_nowblock_mock(&mut server);
        let (included, _, _) =
            pending_expiry_entry(&state, 1, Chain::Midnight, ladder_ts(31) as u64).await;
        let (absented, _, _) =
            pending_expiry_entry(&state, 2, Chain::Midnight, SOLIDITY_TS - 40_000).await;
        let (absented_twice, _, _) =
            pending_expiry_entry(&state, 4, Chain::Midnight, ladder_ts(29) as u64).await;
        // Only this id's walk reads block 37 (its boundary, 41, is past every other span).
        let (_deferred, _, _) =
            pending_expiry_entry(&state, 3, Chain::Midnight, ladder_ts(41) as u64).await;
        // Both attempts must get the 500: the stub is created before the ladder and,
        // with `expect_at_least(2)`, still owes hits on attempt 2.
        stalling_block(&mut server, 37, |mock| mock.expect_at_least(2));
        solid_block_ladder(&mut server, &[(20, included.0)]);

        let logs = CapturedLogs::install();
        let mut run = spawn_watcher(config, state, NoopChainTelemetry);
        first_is_catchup_completed(&mut run).await;
        let tick = until_blocks(&mut run, 1).await;
        run.stop().await;
        let attested: HashSet<BidirectionalTxId> = tick
            .iter()
            .filter_map(|event| match event {
                ChainEvent::ExecutionConfirmed { tx_id, .. } => Some(*tx_id),
                _ => None,
            })
            .collect();
        assert_eq!(
            attested,
            HashSet::from([absented, absented_twice]),
            "only the two absent ids attest: {tick:?}"
        );
        assert_eq!(tick.len(), 3, "two attestations plus the Block marker");
        let drained_line = logs.line("reached a verdict for every offered id");
        assert!(
            drained_line.contains("offered=4 included=1 absented=2 deferred=1 dropped=0"),
            "{drained_line}"
        );
    }

    /// With many ids, a pass that finishes still attests every id exactly once.
    #[tokio::test]
    async fn a_large_drained_pass_settles_every_id() {
        let (mut server, config, state) = expiry_stack().await;
        solidity_nowblock_mock(&mut server);
        let mut offered = HashSet::new();
        for seed in 1..=u8::MAX {
            let (id, _, _) =
                pending_expiry_entry(&state, seed, Chain::Midnight, SOLIDITY_TS - 40_000).await;
            offered.insert(id);
        }
        solid_block_ladder(&mut server, &[]);
        let logs = CapturedLogs::install();
        let mut run = spawn_watcher(config, state, NoopChainTelemetry);
        first_is_catchup_completed(&mut run).await;
        let tick = until_blocks(&mut run, 1).await;
        run.stop().await;
        let attested: HashSet<BidirectionalTxId> = tick
            .iter()
            .filter_map(|event| match event {
                ChainEvent::ExecutionConfirmed { tx_id, .. } => Some(*tx_id),
                _ => None,
            })
            .collect();
        assert_eq!(
            attested,
            offered,
            "every seed attests once: {} events in the tick",
            tick.len()
        );
        assert_eq!(
            tick.len(),
            256,
            "one attestation per id plus the Block marker"
        );
        let drained_line = logs.line("reached a verdict for every offered id");
        assert!(
            drained_line.contains("offered=255 included=0 absented=255 deferred=0 dropped=0"),
            "{drained_line}"
        );
        assert!(!logs.contains("WARN"), "{}", logs.text());
    }

    /// Builds a watcher whose single closed id resolves to two events.
    async fn two_event_pass<T: ChainTelemetry>(
        telemetry: T,
    ) -> (
        mockito::ServerGuard,
        TronWatcher<MockStateManager, T>,
        BidirectionalTxId,
    ) {
        let (mut server, config, state) = expiry_stack().await;
        solidity_nowblock_mock(&mut server);
        let (id, _, tx) =
            pending_expiry_entry(&state, 1, Chain::Midnight, SOLIDITY_TS - 40_000).await;
        // Two members under one flat id: `Absent` yields two events.
        let mut twin = (*tx).clone();
        twin.request_id = [0x7f; 32];
        state.add_pending_execution(twin.into()).await;
        solid_block_ladder(&mut server, &[]);
        let watcher = TronWatcher::new(config, state, telemetry).unwrap();
        (server, watcher, id)
    }

    /// The second send fails, so the id is never tallied and counts as dropped. When
    /// the cancel and the closed channel are both seen, the closed channel wins. Holds
    /// on the current-thread runtime: `close()` runs before the parked send is polled again.
    #[tokio::test]
    async fn a_set_cancel_keeps_the_closed_receivers_verdict() {
        let telemetry = CountingTelemetry::default();
        let (_server, watcher, id) = two_event_pass(telemetry.clone()).await;
        let logs = CapturedLogs::install();
        // With one slot, the second event waits until the first is read; the channel is
        // closed right after.
        let mut run = spawn_watcher_with_capacity(Arc::new(watcher), 1);
        first_is_catchup_completed(&mut run).await;
        until_tx_confirmed(&mut run, &id).await;
        run.events.close();
        run.stop().await;
        assert_eq!(telemetry.dropped_ids(), 1, "the id was never tallied");
        let info_line = logs.line("closed events channel");
        assert!(
            info_line.contains("INFO") && info_line.contains("dropped=1"),
            "{info_line}"
        );
    }

    /// Node shutdown's shape: the consumer closes the channel without a cancel, the
    /// waiting send fails by itself, and the pass still counts the id as dropped. Holds
    /// on the current-thread runtime: `close()` runs before the parked send is polled again.
    #[tokio::test]
    async fn a_closed_receiver_ends_the_pass_without_a_cancel() {
        let telemetry = CountingTelemetry::default();
        let (_server, watcher, id) = two_event_pass(telemetry.clone()).await;
        let logs = CapturedLogs::install();
        let mut run = spawn_watcher_with_capacity(Arc::new(watcher), 1);
        first_is_catchup_completed(&mut run).await;
        until_tx_confirmed(&mut run, &id).await;
        run.events.close();
        tokio::time::timeout(Duration::from_secs(5), run.done)
            .await
            .expect("the run ends once the closed receiver is noticed")
            .expect("the watcher task did not panic")
            .expect("the run does not fail the supervisor");
        assert_eq!(telemetry.dropped_ids(), 1, "the untallied id is counted");
        let info_line = logs.line("closed events channel");
        assert!(
            info_line.contains("INFO") && info_line.contains("dropped=1"),
            "{info_line}"
        );
        assert!(!logs.contains("WARN"), "{}", logs.text());
    }

    /// Pins `send_event`'s cancel-first precedence: a cancel granted a free slot
    /// still ends the run with the id pending.
    #[tokio::test]
    async fn a_blocked_send_observes_cancellation() {
        let (_server, config, state) = expiry_stack().await;
        let (id, _, _) =
            pending_expiry_entry(&state, 1, Chain::Midnight, SOLIDITY_TS - 40_000).await;
        let watcher = TronWatcher::new(config, state, NoopChainTelemetry).unwrap();
        let mut accounting = ExpiryPassAccounting::new(vec![id]);
        let stream = futures_util::stream::iter([SettledId {
            id,
            events: vec![ChainEvent::CatchupCompleted, ChainEvent::Block(1)],
            arm: TallyArm::Absent,
        }])
        .chain(futures_util::stream::pending::<SettledId>());
        let (events_tx, mut rx) = mpsc::channel(1);
        let cancel = CancellationToken::new();
        let mut first = None;
        let end = tokio::time::timeout(Duration::from_secs(5), async {
            tokio::select! {
                end = watcher.forward_ids(stream, &events_tx, &cancel, &mut accounting) => end,
                _ = async {
                    // `capacity()` reaches 0 only after the first event is buffered and the
                    // second is waiting.
                    while events_tx.capacity() > 0 {
                        tokio::time::sleep(Duration::from_millis(1)).await;
                    }
                    // Free the slot, then cancel before the parked send is polled again: with
                    // its permit granted, only a cancel-first select keeps the id pending.
                    first = rx.recv().await;
                    cancel.cancel();
                    std::future::pending::<()>().await
                } => unreachable!("the control branch never completes"),
            }
        })
        .await
        .expect("a parked send must observe the cancel");
        assert!(matches!(end, PassEnd::Cut));
        assert_eq!(
            accounting.dropped(),
            1,
            "the partially sent id stays pending"
        );
        assert!(
            matches!(first, Some(ChainEvent::CatchupCompleted)),
            "the first event was accepted"
        );
        assert_eq!(
            events_tx.capacity(),
            1,
            "the dropped send returned its permit"
        );
        assert!(
            matches!(rx.try_recv(), Err(mpsc::error::TryRecvError::Empty)),
            "the second event was never sent"
        );
    }

    /// With one slot already holding the unread attestation, the Block event waits.
    /// The cancel must still end `run()` quickly.
    #[tokio::test]
    async fn a_cut_on_the_block_send_is_prompt() {
        let (mut server, config, state) = expiry_stack().await;
        solidity_nowblock_mock(&mut server);
        pending_expiry_entry(&state, 1, Chain::Midnight, SOLIDITY_TS - 40_000).await;
        solid_block_ladder(&mut server, &[]);
        let telemetry = CountingTelemetry::default();
        let logs = CapturedLogs::install();
        let mut run = spawn_watcher_with_capacity(
            Arc::new(TronWatcher::new(config, state, telemetry.clone()).unwrap()),
            1,
        );
        first_is_catchup_completed(&mut run).await;
        until_true("blocks_indexed == 1", || telemetry.blocks_indexed() == 1).await;
        tokio::time::timeout(Duration::from_secs(5), run.stop())
            .await
            .expect("the parked Block send must observe the cut promptly");
        assert_eq!(
            telemetry.dropped_ids(),
            0,
            "the pass drained before the cut"
        );
        logs.line("reached a verdict for every offered id");
    }

    /// A cut logs WARN only when ids were dropped; otherwise DEBUG. Drives `forward_ids`
    /// directly: through `run()` a lossless cut is a coin-flip against `Drained`.
    #[tokio::test]
    async fn a_cut_after_every_offered_id_was_accepted_logs_debug() {
        let (_server, config, state) = expiry_stack().await;
        let (id, _, _) =
            pending_expiry_entry(&state, 1, Chain::Midnight, SOLIDITY_TS - 40_000).await;

        let logs = CapturedLogs::install();

        let watcher = TronWatcher::new(config, state, NoopChainTelemetry).unwrap();
        let mut accounting = ExpiryPassAccounting::new(vec![id]);
        let stream = futures_util::stream::iter([SettledId {
            id,
            events: vec![ChainEvent::CatchupCompleted],
            arm: TallyArm::Absent,
        }])
        .chain(futures_util::stream::pending::<SettledId>());
        let (events_tx, mut rx) = mpsc::channel(4);
        let cancel = CancellationToken::new();
        let control = {
            let cancel = cancel.clone();
            tokio::spawn(async move {
                let event = rx.recv().await.expect("the offered verdict is accepted");
                assert!(matches!(event, ChainEvent::CatchupCompleted), "{event:?}");
                cancel.cancel();
            })
        };
        let end = watcher
            .forward_ids(stream, &events_tx, &cancel, &mut accounting)
            .await;
        control.await.unwrap();
        accounting.log(&end);
        assert!(matches!(end, PassEnd::Cut));
        assert_eq!(accounting.dropped(), 0, "the offered id was tallied");

        let cut_line = logs.line("cut after every offered id was accepted");
        assert!(cut_line.contains("DEBUG"), "{cut_line}");
        assert!(cut_line.contains("dropped=0"), "{cut_line}");
        assert!(!logs.contains("WARN"), "{}", logs.text());
    }

    /// Pins both halves of [`MAX_UN_TALLIED`]: the count cap and the `truncated`
    /// WARN marker that distinguishes a truncated listing from a natural drain.
    #[test]
    fn un_tallied_is_capped_at_eight_and_says_so() {
        let ids: Vec<BidirectionalTxId> = (0..10u8)
            .map(|seed| BidirectionalTxId([seed; 32]))
            .collect();
        let accounting = ExpiryPassAccounting::new(ids);
        assert_eq!(accounting.un_tallied().count(), 8);
        assert_eq!(accounting.dropped(), 10);
        let logs = CapturedLogs::install();
        accounting.log(&PassEnd::Cut);
        let warn_line = logs.line("expiry pass cut");
        assert!(
            warn_line.contains("WARN")
                && warn_line.contains("dropped=10")
                && warn_line.contains("truncated=true"),
            "{warn_line}"
        );
    }

    /// The pass order is load-bearing: polls drain before the scan, so
    /// a receipt the walk cannot see still resolves first.
    #[tokio::test]
    async fn polls_drain_before_the_expiry_scan() {
        let (mut server, config, state) = expiry_stack().await;
        solidity_nowblock_mock(&mut server);
        let (id, _, tx) =
            expiry_tx_assembled_at(1_728_000_050_000, 9, Chain::Midnight, SOLIDITY_TS - 40_000);
        state.add_pending_execution(Arc::clone(&tx)).await;
        state.watch_execution(Arc::clone(&tx)).await;
        receipt_for(&mut server, &id, success_receipt(&id));
        solid_block_ladder(&mut server, &[(1, id.0)]);

        let mut run = spawn_watcher(config, state, NoopChainTelemetry);
        first_is_catchup_completed(&mut run).await;
        let tick = until_blocks(&mut run, 1).await;
        let receipt_at = tick.iter().position(|event| {
            matches!(
                event,
                ChainEvent::ExecutionConfirmed {
                    tx_id,
                    result: ExecutionOutcome::Success { .. },
                    ..
                } if *tx_id == id
            )
        });
        let scan_at = tick.iter().position(|event| {
            matches!(
                event,
                ChainEvent::ExecutionConfirmed {
                    tx_id,
                    result: ExecutionOutcome::Unviable,
                    ..
                } if *tx_id == id
            )
        });
        assert!(
            receipt_at.is_some(),
            "the receipt must resolve in the same tick: {tick:?}"
        );
        assert!(
            scan_at.is_some(),
            "the closed window still attests: {tick:?}"
        );
        assert!(
            receipt_at < scan_at,
            "polls must drain before the scan: {tick:?}"
        );

        run.stop().await;
    }

    /// TaPoS bounds the walk below: an inclusion between the reference
    /// block and a lying assembly time still vetoes Unviable.
    #[tokio::test]
    async fn inclusion_below_a_lying_timestamp_still_wins() {
        let (mut server, config, state) = expiry_stack().await;
        solidity_nowblock_mock(&mut server);
        let (id, _, tx) =
            expiry_tx_assembled_at(1_728_000_050_000, 9, Chain::Midnight, SOLIDITY_TS - 40_000);
        state.add_pending_execution(Arc::clone(&tx)).await;
        receipt_for(&mut server, &id, success_receipt(&id));
        solid_block_ladder(&mut server, &[(10, id.0)]);

        let mut run = spawn_watcher(config, state, NoopChainTelemetry);
        first_is_catchup_completed(&mut run).await;
        let (height, _, result) = until_tx_confirmed(&mut run, &id).await;
        assert_eq!(height, 71896097);
        assert!(matches!(result, ExecutionOutcome::Success { .. }));

        run.stop().await;
    }

    /// A span block answering `{}` must defer — reading it as empty
    /// would attest over a block the walk never saw. The absent stub
    /// for block 10 precedes the ladder's, so mockito serves it first.
    #[tokio::test]
    async fn absent_span_block_defers_instead_of_reading_empty() {
        let (mut server, config, state) = expiry_stack().await;
        solidity_nowblock_mock(&mut server);
        let (id, _, _) =
            pending_expiry_entry(&state, 1, Chain::Midnight, SOLIDITY_TS - 40_000).await;
        let absent_block10 = server
            .mock("POST", "/walletsolidity/getblockbynum")
            .match_body(Matcher::Json(serde_json::json!({ "num": 10 })))
            .with_header("content-type", "application/json")
            .with_body("{}")
            .expect(2)
            .create();
        solid_block_ladder(&mut server, &[(10, id.0)]);

        let telemetry = CountingTelemetry::default();
        let mut run = spawn_watcher(config, state, telemetry.clone());
        first_is_catchup_completed(&mut run).await;
        let events = until_blocks(&mut run, 2).await;
        assert!(
            events
                .iter()
                .all(|event| matches!(event, ChainEvent::Block(_))),
            "an absent span block must defer, not attest: {events:?}"
        );
        assert_eq!(
            telemetry.deferred_scans(ExpiryDeferralKind::History),
            2,
            "one absent-block deferral per tick"
        );
        assert_eq!(telemetry.deferred_scans(ExpiryDeferralKind::Provider), 0);
        absent_block10.assert_async().await;

        run.stop().await;
    }

    /// An announced head the provider cannot serve defers as `History`, not `Provider`.
    #[tokio::test]
    async fn an_unservable_announced_head_defers_as_history() {
        let (mut server, config, state) = expiry_stack().await;
        solidity_nowblock_mock(&mut server);
        pending_expiry_entry(&state, 1, Chain::Midnight, ladder_ts(41) as u64).await;
        let unserved = server
            .mock("POST", "/walletsolidity/getblockbynum")
            .match_body(Matcher::Json(serde_json::json!({ "num": 41 })))
            .with_header("content-type", "application/json")
            .with_body("{}")
            .expect(1)
            .create();
        solid_block_ladder(&mut server, &[]);
        let telemetry = CountingTelemetry::default();
        let watcher = TronWatcher::new(config, state, telemetry.clone()).unwrap();

        let events: Vec<ChainEvent> = scan_events(watcher.expiry_scan().await.0).await;
        assert!(events.is_empty(), "{events:?}");
        assert_eq!(
            telemetry.deferred_scans(ExpiryDeferralKind::History),
            1,
            "the announced-but-unserved head defers as history"
        );
        assert_eq!(
            telemetry.deferred_scans(ExpiryDeferralKind::Provider),
            0,
            "the unserved head is not a provider fetch failure"
        );
        assert_eq!(telemetry.all_deferrals(), 1);
        unserved.assert_async().await;
    }

    #[tokio::test]
    async fn walk_progress_survives_across_passes() {
        let (mut server, config, state) = expiry_stack().await;
        // Head 41 floors the prune at 0: this pins membership only — the span memo (SolidityCache::spans) is unexercised.
        solidity_nowblock_mock(&mut server);
        let boundary_once = server
            .mock("POST", "/walletsolidity/getblockbynum")
            .match_body(Matcher::Json(serde_json::json!({ "num": 32 })))
            .with_header("content-type", "application/json")
            .with_body(format!(
                r#"{{ "blockID": "{:0>64}",
                     "block_header": {{ "raw_data": {{ "number": 32, "timestamp": {} }} }},
                     "transactions": [] }}"#,
                format!("{:x}", 32),
                ladder_ts(32)
            ))
            .expect(2)
            .create();
        // The header and membership fetches each read block 32 once
        // in the first pass; the second pass must hit only the cache.
        solid_block_ladder(&mut server, &[]);
        pending_expiry_entry(&state, 1, Chain::Midnight, SOLIDITY_TS - 40_000).await;
        let watcher = TronWatcher::new(config, state, NoopChainTelemetry).unwrap();

        for pass in 0..2 {
            let events: Vec<ChainEvent> = scan_events(watcher.expiry_scan().await.0).await;
            let [event] = events.as_slice() else {
                panic!("pass {pass} must attest once: {events:?}")
            };
            assert!(
                matches!(
                    event,
                    ChainEvent::ExecutionConfirmed {
                        block_height: 32,
                        result: ExecutionOutcome::Unviable,
                        ..
                    }
                ),
                "pass {pass}: {event:?}"
            );
        }
        boundary_once.assert_async().await;
    }

    /// The candidate-header failure defers without caching a span:
    /// pass 2 re-derives the TaPoS start and attests over the
    /// shortened span, never the provisional floor.
    #[tokio::test]
    async fn candidate_header_failure_defers_without_caching_the_span() {
        let (mut server, config, state) = expiry_stack().await;
        solidity_nowblock_mock(&mut server);
        let absent_candidate = server
            .mock("POST", "/walletsolidity/getblockbynum")
            .match_body(Matcher::Json(serde_json::json!({ "num": 3 })))
            .with_header("content-type", "application/json")
            .with_body("{}")
            .expect(1)
            .create();
        solid_block_ladder(&mut server, &[]);
        let (id, _, _) =
            pending_expiry_entry(&state, 1, Chain::Midnight, SOLIDITY_TS - 40_000).await;
        let telemetry = CountingTelemetry::default();
        let watcher = TronWatcher::new(config, state, telemetry.clone()).unwrap();

        let deferred: Vec<ChainEvent> = scan_events(watcher.expiry_scan().await.0).await;
        assert!(
            deferred.is_empty(),
            "the candidate read fails, so nothing attests: {deferred:?}"
        );
        assert_eq!(
            telemetry.deferred_scans(ExpiryDeferralKind::History),
            1,
            "the failed candidate read defers as history"
        );
        assert_eq!(telemetry.deferred_scans(ExpiryDeferralKind::Provider), 0);

        // Mockito falls through to the ladder's block-3 stub once the
        // absent stub's expectation is met.
        let events: Vec<ChainEvent> = scan_events(watcher.expiry_scan().await.0).await;
        let [event] = events.as_slice() else {
            panic!("pass 2 attests once: {events:?}")
        };
        assert!(
            matches!(
                event,
                ChainEvent::ExecutionConfirmed {
                    block_height: 32,
                    result: ExecutionOutcome::Unviable,
                    ..
                }
            ),
            "{event:?}"
        );
        assert_eq!(
            telemetry.all_deferrals(),
            1,
            "the attesting pass adds no deferral"
        );
        absent_candidate.assert_async().await;
        assert_eq!(
            watcher.cache.min_membership_block(id).await,
            Some(3),
            "a provisional floor-span would have written keys below the candidate"
        );
    }

    /// Overlapping spans share block reads within and across passes,
    /// attesting at their own boundaries.
    #[tokio::test]
    async fn overlapping_absent_walks_fetch_shared_blocks_once() {
        let (mut server, config, state) = expiry_stack().await;
        solidity_nowblock_mock(&mut server);
        const SHARED: [u64; 3] = [4, 10, 17];
        let shared_once: Vec<mockito::Mock> = SHARED
            .iter()
            .map(|&number| {
                solid_block_mock_at(&mut server, number, ladder_ts(number), &[[0xeeu8; 32]])
                    .expect(1)
                    .create()
            })
            .collect();
        let id1_boundary_reads = solid_block_mock_at(&mut server, 32, ladder_ts(32), &[])
            .expect(2)
            .create();
        for number in 0..=LADDER_TOP {
            if SHARED.contains(&number) || number == 32 {
                continue;
            }
            solid_block_mock(&mut server, number, &[]);
        }
        // One slot apart: id1's span is 3..=32, id2's 3..=31.
        let (id1, _, _) =
            pending_expiry_entry(&state, 1, Chain::Midnight, SOLIDITY_TS - 40_000).await;
        let (id2, _, _) =
            pending_expiry_entry(&state, 2, Chain::Midnight, SOLIDITY_TS - 43_000).await;

        let watcher = TronWatcher::new(config, state, NoopChainTelemetry).unwrap();
        for pass in 0..2 {
            let events: Vec<ChainEvent> = scan_events(watcher.expiry_scan().await.0).await;
            let [event2, event1] = events.as_slice() else {
                panic!("pass {pass}, two attestations: {events:?}")
            };
            // Walks stream earliest boundary first: id2 at 31, then id1 at 32.
            for (event, (id, height)) in [(event2, (&id2, 31)), (event1, (&id1, 32))] {
                let ChainEvent::ExecutionConfirmed {
                    tx_id,
                    block_height,
                    result: ExecutionOutcome::Unviable,
                    ..
                } = event
                else {
                    panic!("pass {pass}, expected an Unviable: {event:?}")
                };
                assert_eq!(tx_id, id, "pass {pass}: {event:?}");
                assert_eq!(*block_height, height, "pass {pass}: {event:?}");
            }
        }
        for block in shared_once {
            block.assert_async().await;
        }
        id1_boundary_reads.assert_async().await;
    }

    /// A shared inclusion re-registers both ids.
    #[tokio::test]
    async fn shared_inclusion_fans_true_bits_to_both_watchers() {
        let (mut server, config, state) = expiry_stack().await;
        solidity_nowblock_mock(&mut server);
        let (id1, _, _) =
            pending_expiry_entry(&state, 1, Chain::Midnight, SOLIDITY_TS - 40_000).await;
        let (id2, _, _) =
            pending_expiry_entry(&state, 2, Chain::Midnight, SOLIDITY_TS - 43_000).await;
        let shared = solid_block_mock_at(&mut server, 10, ladder_ts(10), &[id1.0, id2.0])
            .expect(1)
            .create();
        for number in 0..=LADDER_TOP {
            if number == 10 {
                continue;
            }
            solid_block_mock(&mut server, number, &[]);
        }

        let watcher = TronWatcher::new(config, state, NoopChainTelemetry).unwrap();
        let events: Vec<ChainEvent> = scan_events(watcher.expiry_scan().await.0).await;
        assert!(
            events.is_empty(),
            "shared inclusion re-registers, it never attests: {events:?}"
        );
        let watchers = watcher
            .state_manager
            .get_execution_watchers(Chain::Tron)
            .await;
        for id in [&id1, &id2] {
            assert!(
                watchers.contains_key(id),
                "the inclusion must re-register {id:?}: {:?}",
                watchers.keys().collect::<Vec<_>>()
            );
        }
        shared.assert_async().await;
    }

    /// A failed shared block defers its covering walks but not other spans.
    #[tokio::test]
    async fn a_failed_shared_block_costs_one_request_per_covering_walk() {
        let (mut server, config, state) = expiry_stack().await;
        let config = TronConfig {
            retry: RetryConfig {
                max_times: 0,
                ..RETRY
            },
            ..config
        };
        solidity_nowblock_mock(&mut server);
        // Both walks cover 15; id3's walk stops at 9.
        const FAILED: u64 = 15;
        let failed_block = server
            .mock("POST", "/walletsolidity/getblockbynum")
            .match_body(Matcher::Json(serde_json::json!({ "num": FAILED })))
            .with_header("content-type", "application/json")
            .with_status(500)
            .with_body("upstream error")
            .expect(2)
            .create();
        for number in 0..=LADDER_TOP {
            if number == FAILED {
                continue;
            }
            solid_block_mock(&mut server, number, &[]);
        }
        pending_expiry_entry(&state, 1, Chain::Midnight, SOLIDITY_TS - 40_000).await;
        pending_expiry_entry(&state, 2, Chain::Midnight, SOLIDITY_TS - 43_000).await;
        let (id3, _, _) =
            pending_expiry_entry(&state, 3, Chain::Midnight, SOLIDITY_TS - 110_000).await;

        let telemetry = CountingTelemetry::default();
        let watcher = TronWatcher::new(config, state, telemetry.clone()).unwrap();
        let events: Vec<ChainEvent> = scan_events(watcher.expiry_scan().await.0).await;
        let [event] = events.as_slice() else {
            panic!("only the id below the failed block attests: {events:?}")
        };
        assert!(
            matches!(
                event,
                ChainEvent::ExecutionConfirmed {
                    tx_id,
                    block_height: 9,
                    result: ExecutionOutcome::Unviable,
                    ..
                } if *tx_id == id3
            ),
            "{event:?}"
        );
        assert_eq!(
            telemetry.deferred_scans(ExpiryDeferralKind::Provider),
            2,
            "one deferral per covering walk"
        );
        failed_block.assert_async().await;
        assert_eq!(
            watcher.cache.membership_blocks(id3).await,
            (3..=9).collect::<Vec<_>>(),
            "id3's walk stops at 9, so covering reads above it write nothing"
        );
    }

    /// An early verdict streams while a later walk is stalled.
    #[tokio::test]
    async fn an_early_boundary_streams_while_a_later_walk_is_stalled() {
        let (mut server, config, state) = expiry_stack().await;
        // Fixed retries keep the later walk stalled past both timeouts.
        let config = TronConfig {
            retry: RetryConfig {
                min_delay: Duration::from_millis(300),
                max_delay: Duration::from_millis(300),
                max_times: 5,
                jitter: false,
            },
            ..config
        };
        solidity_nowblock_mock(&mut server);
        // Only the later span covers block 15.
        const STALLED: u64 = 15;
        let stalled_block = server
            .mock("POST", "/walletsolidity/getblockbynum")
            .match_body(Matcher::Json(serde_json::json!({ "num": STALLED })))
            .with_status(429)
            .expect_at_least(1)
            .create();
        for number in 0..=LADDER_TOP {
            if number == STALLED {
                continue;
            }
            solid_block_mock(&mut server, number, &[]);
        }
        let (id_early, _, _) =
            pending_expiry_entry(&state, 3, Chain::Midnight, SOLIDITY_TS - 110_000).await;
        pending_expiry_entry(&state, 1, Chain::Midnight, SOLIDITY_TS - 40_000).await;

        let watcher = TronWatcher::new(config, state, NoopChainTelemetry).unwrap();
        let mut scan = events(watcher.expiry_scan().await.0);
        let first = tokio::time::timeout(Duration::from_millis(600), scan.next())
            .await
            .expect("the early boundary streams before the stalled walk finishes");
        assert!(
            matches!(
                &first,
                Some(ChainEvent::ExecutionConfirmed {
                    tx_id,
                    block_height: 9,
                    result: ExecutionOutcome::Unviable,
                    ..
                }) if *tx_id == id_early
            ),
            "{first:?}"
        );
        let stalled = tokio::time::timeout(Duration::from_millis(400), scan.next()).await;
        assert!(
            stalled.is_err(),
            "the stalled walk must not resolve: {stalled:?}"
        );
        drop(scan);
        stalled_block.assert_async().await;
    }

    /// A failed span derivation defers only its own id.
    #[tokio::test]
    async fn a_derivation_failure_defers_only_its_own_id() {
        let (mut server, config, state) = expiry_stack().await;
        let config = TronConfig {
            retry: RetryConfig {
                max_times: 0,
                ..RETRY
            },
            ..config
        };
        solidity_nowblock_mock(&mut server);
        const FAILED: u64 = 36;
        let failed_block = server
            .mock("POST", "/walletsolidity/getblockbynum")
            .match_body(Matcher::Json(serde_json::json!({ "num": FAILED })))
            .with_header("content-type", "application/json")
            .with_status(500)
            .with_body("internal service error")
            .expect(1)
            .create();
        for number in 0..=LADDER_TOP {
            if number == FAILED {
                continue;
            }
            solid_block_mock(&mut server, number, &[]);
        }
        pending_expiry_entry(&state, 1, Chain::Midnight, SOLIDITY_TS - 40_000).await;
        let (id2, _, _) =
            pending_expiry_entry(&state, 2, Chain::Midnight, SOLIDITY_TS - 43_000).await;

        let telemetry = CountingTelemetry::default();
        let watcher = TronWatcher::new(config, state, telemetry.clone()).unwrap();
        let events: Vec<ChainEvent> = scan_events(watcher.expiry_scan().await.0).await;
        let [event] = events.as_slice() else {
            panic!("the failed derivation must not defer its sibling: {events:?}")
        };
        assert!(
            matches!(
                event,
                ChainEvent::ExecutionConfirmed {
                    tx_id,
                    block_height: 31,
                    result: ExecutionOutcome::Unviable,
                    ..
                } if *tx_id == id2
            ),
            "{event:?}"
        );
        assert_eq!(telemetry.deferred_scans(ExpiryDeferralKind::Provider), 1);
        failed_block.assert_async().await;
    }

    /// Every walk waits for the slowest span derivation.
    #[tokio::test]
    async fn a_stalled_derivation_withholds_every_verdict() {
        let (mut server, config, state) = expiry_stack().await;
        let config = TronConfig {
            retry: RetryConfig {
                min_delay: Duration::from_millis(300),
                max_delay: Duration::from_millis(300),
                max_times: 5,
                jitter: false,
            },
            ..config
        };
        solidity_nowblock_mock(&mut server);
        const STALLED: u64 = 36;
        let stalled_block = server
            .mock("POST", "/walletsolidity/getblockbynum")
            .match_body(Matcher::Json(serde_json::json!({ "num": STALLED })))
            .with_status(429)
            .expect_at_least(1)
            .create();
        for number in 0..=LADDER_TOP {
            if number == STALLED {
                continue;
            }
            solid_block_mock(&mut server, number, &[]);
        }
        pending_expiry_entry(&state, 1, Chain::Midnight, SOLIDITY_TS - 40_000).await;
        pending_expiry_entry(&state, 2, Chain::Midnight, SOLIDITY_TS - 43_000).await;

        let watcher = TronWatcher::new(config, state, NoopChainTelemetry).unwrap();
        let mut scan = watcher.expiry_scan().await.0;
        let withheld = tokio::time::timeout(Duration::from_millis(400), scan.next()).await;
        assert!(
            withheld.is_err(),
            "id2's ready verdict waits for id1's stalled derivation: {withheld:?}"
        );
        drop(scan);
        stalled_block.assert_async().await;
    }

    #[tokio::test]
    async fn an_ancient_walk_resumes_from_cached_membership() {
        const ANCIENT_HEAD: u64 = 40_000;
        let (mut server, config, state) = expiry_stack().await;
        solidity_head_at(&mut server, ANCIENT_HEAD);
        let expiration = (SOLIDITY_TS - 40_000) as i64;
        let probes = search_probes(ANCIENT_HEAD, expiration);
        let (id, _, _) =
            pending_expiry_entry(&state, 1, Chain::Midnight, SOLIDITY_TS - 40_000).await;
        let mut budgeted = Vec::new();
        for number in 3..=32u64 {
            let mut fetches = probes.iter().filter(|&&probe| probe == number).count();
            // 3: candidate header; 32: the boundary's membership read.
            fetches += (number == 3) as usize + (number == 32) as usize;
            budgeted.push(
                solid_block_mock_at(&mut server, number, ladder_ts(number), &[])
                    .expect(fetches)
                    .create(),
            );
        }
        // The remaining probes; nothing else answers block reads.
        for &mid in probes.iter().filter(|&&mid| !(3..=32).contains(&mid)) {
            solid_block_mock_at(&mut server, mid, ladder_ts(mid), &[]).create();
        }

        let watcher = TronWatcher::new(config, state, NoopChainTelemetry).unwrap();
        watcher
            .cache
            .seed_membership(id, (3..32).map(|number| (number, false)).collect())
            .await;

        // pass-2 reads nothing: SolidityCache::spans memoizes the span across the prune.
        for pass in 0..2 {
            let events: Vec<ChainEvent> = scan_events(watcher.expiry_scan().await.0).await;
            let [event] = events.as_slice() else {
                panic!("pass {pass}: one attestation: {events:?}")
            };
            assert!(
                matches!(
                    event,
                    ChainEvent::ExecutionConfirmed {
                        block_height: 32,
                        result: ExecutionOutcome::Unviable,
                        ..
                    }
                ),
                "pass {pass}: {event:?}"
            );
        }
        for mock in budgeted {
            mock.assert_async().await;
        }
    }
}
