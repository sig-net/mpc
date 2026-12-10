//! Watches Tron-targeted transactions by polling solidified receipts by
//! txID, and resolves M6 expiry over the `Executing` backlog.
//! Target-only, so [`ChainIndexer`](mpc_chain_integration_core::ChainIndexer)
//! is the supervision vehicle alone: no block scanning, no catchup — restart
//! rebuilds the map from the backlog.
use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use alloy::primitives::B256;
use anyhow::Context;
use futures_util::stream::{Stream, StreamExt, iter};
use mpc_chain_integration_core::{
    ChainIndexer, ChainTelemetry, ExpiryDeferralKind, ExtractionFailure, StateManager,
    WatchedExecution,
};
use mpc_primitives::{BidirectionalTxId, Chain, ChainEvent, ExecutionOutcome};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use crate::client::TronHttp;
use crate::config::TronConfig;
use crate::expiry::{
    ExpiryVerdict, Group, MAX_CONCURRENT_PROVIDER_REQUESTS, SolidityCache, SolidityView,
    closed_groups, deferral_kind, expired_event,
};
use crate::types::{SolidifiedBlock, TronReceipt};

pub struct TronWatcher<S: StateManager, T: ChainTelemetry> {
    client: TronHttp,
    cache: SolidityCache,
    config: TronConfig,
    state_manager: S,
    telemetry: T,
}

/// One verdict's tally outcome, classified before `resolve` consumes it.
#[derive(Clone, Copy)]
enum TallyArm {
    Included,
    Absent,
    Deferred,
}

impl TallyArm {
    fn of(result: &anyhow::Result<ExpiryVerdict>) -> Self {
        match result {
            Ok(ExpiryVerdict::Included) => Self::Included,
            Ok(ExpiryVerdict::Absent(_)) => Self::Absent,
            Err(_) => Self::Deferred,
        }
    }
}

/// An event to deliver, or the marker that a verdict's events were accepted.
enum Forwarded {
    Event(Box<ChainEvent>),
    Tally(TallyArm),
}

/// Per-pass expiry accounting: ids offered vs ids delivered. A watchdog
/// drop bypasses resolution; the pass logs it and
/// [`ChainTelemetry::expiry_pass_dropped`] counts it.
struct ExpiryPassAccounting {
    offered: usize,
    included: AtomicUsize,
    absented: AtomicUsize,
    deferred: AtomicUsize,
}

impl ExpiryPassAccounting {
    fn new(offered: usize) -> Self {
        Self {
            offered,
            included: AtomicUsize::new(0),
            absented: AtomicUsize::new(0),
            deferred: AtomicUsize::new(0),
        }
    }

    fn tally(&self, arm: TallyArm) {
        match arm {
            TallyArm::Included => {
                self.included.fetch_add(1, Ordering::Relaxed);
            }
            TallyArm::Absent => {
                self.absented.fetch_add(1, Ordering::Relaxed);
            }
            TallyArm::Deferred => {
                self.deferred.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    fn resolved(&self) -> usize {
        self.included.load(Ordering::Relaxed)
            + self.absented.load(Ordering::Relaxed)
            + self.deferred.load(Ordering::Relaxed)
    }

    fn dropped(&self) -> usize {
        self.offered - self.resolved()
    }

    /// `cut` — the unsent tail retries next pass; an empty pass logs
    /// nothing. `cut` is any non-drain exit — cancel (stall or deploy)
    /// and channel-close warn alike.
    fn log(&self, cut: bool) {
        if self.offered == 0 {
            return;
        }
        let (included, absented, deferred) = (
            self.included.load(Ordering::Relaxed),
            self.absented.load(Ordering::Relaxed),
            self.deferred.load(Ordering::Relaxed),
        );
        let dropped = self.dropped();
        if cut {
            tracing::warn!(
                offered = self.offered,
                included,
                absented,
                deferred,
                dropped,
                "expiry pass cut; unresolved ids retry next pass"
            );
        } else {
            tracing::debug!(
                offered = self.offered,
                included,
                absented,
                deferred,
                dropped,
                "expiry pass resolved every offered id"
            );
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

    /// Forwards events to the channel and tally markers to the
    /// accounting; a marker fires only after its events were delivered.
    /// `true` ends the run (cancelled, channel closed, or an undelivered
    /// event), `false` when it drained.
    async fn forward_pass<St: futures_util::Stream<Item = Forwarded> + Unpin>(
        &self,
        mut events: St,
        events_tx: &mpsc::Sender<ChainEvent>,
        cancel: &CancellationToken,
        accounting: Option<&ExpiryPassAccounting>,
    ) -> bool {
        loop {
            let item = tokio::select! {
                _ = cancel.cancelled() => return true,
                item = events.next() => match item {
                    Some(item) => item,
                    None => return false,
                },
            };
            match item {
                Forwarded::Event(event) => {
                    if events_tx.send(*event).await.is_err() {
                        return true;
                    }
                }
                Forwarded::Tally(arm) => {
                    if let Some(accounting) = accounting {
                        accounting.tally(arm);
                    }
                }
            }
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

    /// One union walk per pass attests every closed id at the boundary
    /// every node derives identically. Events stream as the walk ascends;
    /// the accounting makes a stall-budget cut's unsent tail measurable.
    async fn expiry_scan(
        &self,
    ) -> (
        futures_util::stream::BoxStream<'_, Forwarded>,
        Arc<ExpiryPassAccounting>,
    ) {
        let Some((head, groups)) = self.closed_window_groups().await else {
            return (
                futures_util::stream::empty().boxed(),
                Arc::new(ExpiryPassAccounting::new(0)),
            );
        };
        let ids: Vec<_> = groups.iter().map(|group| group[0].1.id).collect();
        self.cache.prune(head.number, &ids).await;
        let view = SolidityView::new(&self.client, head.number, self.cache.clone());
        let targets: Vec<_> = groups
            .iter()
            .map(|group| (group[0].1.id, group[0].2.clone()))
            .collect();
        let groups = Arc::new(
            groups
                .into_iter()
                .map(|group| (group[0].1.id, group))
                .collect::<HashMap<BidirectionalTxId, Group>>(),
        );
        let accounting = Arc::new(ExpiryPassAccounting::new(targets.len()));
        let stream = view
            .verdicts(targets)
            .then(move |(tx_id, result)| {
                let groups = Arc::clone(&groups);
                // The tally marker rides behind the events: it fires
                // only if the boundary accepted them all.
                let arm = TallyArm::of(&result);
                async move {
                    let group = groups.get(&tx_id).expect("verdicts yields only target ids");
                    let events = self.resolve(group, result).await;
                    (events, arm)
                }
            })
            .flat_map(|(events, arm)| {
                iter(
                    events
                        .into_iter()
                        .map(|event| Forwarded::Event(Box::new(event))),
                )
                .chain(iter([Forwarded::Tally(arm)]))
            })
            .boxed();
        (stream, Arc::clone(&accounting))
    }

    /// The head and its window-closed groups; `None` defers the
    /// pass: empty backlog (head unread), head failure, nothing
    /// closed yet.
    async fn closed_window_groups(&self) -> Option<(SolidifiedBlock, Vec<Group>)> {
        let pending = self.state_manager.get_pending_executions(Chain::Tron).await;
        if pending.is_empty() {
            return None;
        }
        let head = self.solidified_head().await?;
        let groups = closed_groups(pending, &head);
        (!groups.is_empty()).then_some((head, groups))
    }

    /// The scan head — a gate only, never part of an attestation.
    /// Failure defers, counted through `expiry_scan_deferred`.
    async fn solidified_head(&self) -> Option<SolidifiedBlock> {
        self.client
            .get_now_block_solidity()
            .await
            .map_err(|err| {
                tracing::warn!(?err, "solidity head fetch failed; expiry scan deferred");
                self.telemetry
                    .expiry_scan_deferred(ExpiryDeferralKind::Provider);
            })
            .ok()
    }

    /// A deferral counts per id, not per pass — one failed block can defer many.
    async fn resolve(
        &self,
        group: &Group,
        result: anyhow::Result<ExpiryVerdict>,
    ) -> Vec<ChainEvent> {
        let (sign_id, tx, _) = &group[0];
        match result {
            Ok(ExpiryVerdict::Included) => {
                for (sign_id, tx, _) in group {
                    tracing::info!(?sign_id, ?tx.id,
                        "expired window with inclusion; re-registered for the receipt arm");
                    self.state_manager.watch_execution(Arc::clone(tx)).await;
                }
                Vec::new()
            }
            Ok(ExpiryVerdict::Absent(span)) => group
                .iter()
                .map(|(sign_id, tx, _)| {
                    tracing::info!(?sign_id, ?tx.id, source = ?tx.source_chain,
                        start = span.start, boundary = span.boundary,
                        "validity window closed without inclusion; attesting unexecutable");
                    expired_event(*sign_id, tx, span.boundary)
                })
                .collect(),
            Err(err) => {
                tracing::debug!(?tx.id, ?sign_id, "expiry walk failed; deferring: {err:#}");
                self.telemetry.expiry_scan_deferred(deferral_kind(&err));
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
        if events_tx.send(ChainEvent::CatchupCompleted).await.is_err() {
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
            if self
                .forward_pass(
                    polls.map(|event| Forwarded::Event(Box::new(event))),
                    &events_tx,
                    &cancel,
                    None,
                )
                .await
            {
                return Ok(());
            }

            let (scans, accounting) = self.expiry_scan().await;
            let cut = self
                .forward_pass(scans, &events_tx, &cancel, Some(&accounting))
                .await;
            accounting.log(cut);
            if cut {
                self.telemetry.expiry_pass_dropped(accounting.dropped());
                return Ok(());
            }

            // Provider head as a liveness gauge; Tron indexes no blocks.
            self.telemetry.block_indexed(head);
            if events_tx.send(ChainEvent::Block(head)).await.is_err() {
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
    use crate::expiry::Span;
    use crate::test_utils::*;

    /// Test telemetry recording extraction failures, per-kind deferrals,
    /// and dropped expiry passes.
    #[derive(Clone, Default)]
    struct CountingTelemetry {
        retryable: Arc<AtomicUsize>,
        terminal: Arc<AtomicUsize>,
        provider_deferrals: Arc<AtomicUsize>,
        history_deferrals: Arc<AtomicUsize>,
        lag_deferrals: Arc<AtomicUsize>,
        dropped: Arc<AtomicUsize>,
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
                ExpiryDeferralKind::Lag => &self.lag_deferrals,
            }
        }
        fn deferred_scans(&self, kind: ExpiryDeferralKind) -> usize {
            self.deferral_slot(kind).load(Ordering::Relaxed)
        }
        fn all_deferrals(&self) -> usize {
            self.deferred_scans(ExpiryDeferralKind::Provider)
                + self.deferred_scans(ExpiryDeferralKind::History)
                + self.deferred_scans(ExpiryDeferralKind::Lag)
        }
        fn dropped_ids(&self) -> usize {
            self.dropped.load(Ordering::Relaxed)
        }
    }

    impl ChainTelemetry for CountingTelemetry {
        fn block_indexed(&self, _: u64) {}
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
        fn expiry_pass_dropped(&self, dropped: usize) {
            self.dropped.fetch_add(dropped, Ordering::Relaxed);
        }
    }

    /// In-memory log sink for later substring assertions.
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

    /// Parks `watch_execution` forever after signaling, so a cancel can
    /// land while `resolve` is suspended.
    #[derive(Clone)]
    struct GatedWatchManager {
        inner: MockStateManager,
        entered: tokio::sync::watch::Sender<bool>,
    }

    #[async_trait::async_trait]
    impl StateManager for GatedWatchManager {
        async fn get_processed_block(&self, chain: Chain) -> Option<u64> {
            self.inner.get_processed_block(chain).await
        }

        async fn get_execution_watchers(
            &self,
            chain: Chain,
        ) -> HashMap<BidirectionalTxId, Vec<WatchedExecution>> {
            self.inner.get_execution_watchers(chain).await
        }

        async fn get_pending_executions(&self, chain: Chain) -> Vec<WatchedExecution> {
            self.inner.get_pending_executions(chain).await
        }

        async fn watch_execution(&self, _tx: Arc<BidirectionalTx>) {
            self.entered.send_replace(true);
            futures_util::future::pending::<()>().await
        }

        async fn set_processed_block(&self, chain: Chain, height: u64) {
            self.inner.set_processed_block(chain, height).await
        }
    }

    /// Drops the tally markers from a scan stream.
    async fn scan_events(
        stream: impl futures_util::Stream<Item = Forwarded> + Unpin,
    ) -> Vec<ChainEvent> {
        stream
            .filter_map(|item| async move {
                match item {
                    Forwarded::Event(event) => Some(*event),
                    Forwarded::Tally(_) => None,
                }
            })
            .collect()
            .await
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
        let (events_tx, events_rx) = mpsc::channel(64);
        let cancel = CancellationToken::new();
        let run_cancel = cancel.clone();
        let done = tokio::spawn(async move {
            let watcher = TronWatcher::new(config, state, telemetry)?;
            watcher.run(events_tx, run_cancel).await
        });
        WatcherRun {
            cancel,
            events: events_rx,
            done,
        }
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

    /// Solidity-only outage: no resolution, no shutdown, one deferral
    /// per tick.
    #[tokio::test]
    async fn solidity_head_failure_defers_the_scan_and_keeps_the_run_alive() {
        let server = mockito::Server::new_async().await;
        let config = test_config(server.url().parse().unwrap());
        let mut server = server;
        nowblock_mock(&mut server);
        server
            .mock("POST", "/walletsolidity/getnowblock")
            .with_status(500)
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
        assert_eq!(
            counting.deferred_scans(ExpiryDeferralKind::History),
            0,
            "the head gate is a provider failure, not history"
        );
        assert_eq!(counting.all_deferrals(), 2, "no other kind fired");
        assert!(
            events
                .iter()
                .all(|event| matches!(event, ChainEvent::Block(_))),
            "a deferred scan resolves nothing: {events:?}"
        );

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
    /// re-registers rather than attests. One receipt hit, then the arm
    /// goes silent: the next pass resumes the walk's own `Included` from
    /// the banked bit at 20 — zero reads, no attestation.
    #[tokio::test]
    async fn expired_but_executed_re_registers_for_receipt_resolution() {
        let (mut server, config, state) = expiry_stack().await;
        solidity_nowblock_mock(&mut server);
        let (id, _, _) =
            pending_expiry_entry(&state, 4, Chain::Midnight, SOLIDITY_TS - 40_000).await;
        solid_block_ladder(&mut server, &[(20, id.0)]);
        receipt_for_once(&mut server, &id, success_receipt(&id));
        receipt_for(&mut server, &id, "{}".to_string());

        let mut run = spawn_watcher(config, state.clone(), NoopChainTelemetry);
        first_is_catchup_completed(&mut run).await;
        let (height, _, result) = until_tx_confirmed(&mut run, &id).await;
        assert_eq!(height, 71896097);
        assert!(matches!(result, ExecutionOutcome::Success { .. }));
        // Drain the resolving tick; the pinned pass is the next one.
        until_blocks(&mut run, 1).await;

        let covered = (3..=32)
            .map(|number| {
                solid_block_mock_at(&mut server, number, ladder_ts(number), &[])
                    .expect(0)
                    .create()
            })
            .collect::<Vec<_>>();
        let tick = until_blocks(&mut run, 1).await;
        assert!(
            !tick.iter().any(|event| matches!(
                event,
                ChainEvent::ExecutionConfirmed { tx_id, .. } if *tx_id == id
            )),
            "the resumed pass re-answers Included, attesting nothing: {tick:?}"
        );
        let watched = state.get_execution_watchers(Chain::Tron).await;
        assert!(
            watched.contains_key(&id),
            "the resumed Included keeps the receipt watch: {watched:?}"
        );
        for mock in covered {
            mock.assert_async().await;
        }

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
        server
            .mock("POST", "/walletsolidity/getblockbynum")
            .match_body(Matcher::PartialJson(serde_json::json!({ "num": 10 })))
            .with_header("content-type", "application/json")
            .with_body("{}")
            .create();
        solid_block_ladder(&mut server, &[(10, id.0)]);

        let mut run = spawn_watcher(config, state, NoopChainTelemetry);
        first_is_catchup_completed(&mut run).await;
        let events = until_blocks(&mut run, 2).await;
        assert!(
            events
                .iter()
                .all(|event| matches!(event, ChainEvent::Block(_))),
            "an absent span block must defer, not attest: {events:?}"
        );

        run.stop().await;
    }

    #[tokio::test]
    async fn walk_progress_survives_across_passes() {
        let (mut server, config, state) = expiry_stack().await;
        // Head 41 floors the prune at 0: this pins membership only — the span memo (SolidityCache::spans) is unexercised.
        solidity_nowblock_mock(&mut server);
        let boundary_once = server
            .mock("POST", "/walletsolidity/getblockbynum")
            .match_body(Matcher::PartialJson(serde_json::json!({ "num": 32 })))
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
            .match_body(Matcher::PartialJson(serde_json::json!({ "num": 3 })))
            .with_header("content-type", "application/json")
            .with_body("{}")
            .expect(1)
            .create();
        solid_block_ladder(&mut server, &[]);
        let (id, _, _) =
            pending_expiry_entry(&state, 1, Chain::Midnight, SOLIDITY_TS - 40_000).await;
        let watcher = TronWatcher::new(config, state, NoopChainTelemetry).unwrap();

        let deferred: Vec<ChainEvent> = scan_events(watcher.expiry_scan().await.0).await;
        assert!(
            deferred.is_empty(),
            "the candidate read fails, so nothing attests: {deferred:?}"
        );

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
        absent_candidate.assert_async().await;
        assert_eq!(
            watcher.cache.min_membership_block(id).await,
            Some(3),
            "a provisional floor-span would have written keys below the candidate"
        );
    }

    #[tokio::test]
    async fn an_ancient_walk_resumes_from_cached_membership() {
        const ANCIENT_HEAD: u64 = 40_000;
        let (mut server, config, state) = expiry_stack().await;
        solidity_head_at(&mut server, ANCIENT_HEAD);
        let expiration = (SOLIDITY_TS - 40_000) as i64;
        let probes = search_probes(ANCIENT_HEAD, expiration).await;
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

    /// Overlapping spans are scanned by a single union walk so shared blocks are fetched once.
    async fn overlapping_pair(state: &MockStateManager) -> (BidirectionalTxId, BidirectionalTxId) {
        let (a, _, _) = pending_expiry_entry(state, 1, Chain::Midnight, SOLIDITY_TS - 40_000).await;
        let (b, _, _) = pending_expiry_entry(state, 2, Chain::Midnight, SOLIDITY_TS - 40_000).await;
        (a, b)
    }

    /// One mock hit is the ceiling; extra coverage must reuse it.
    fn shared_block_once(server: &mut mockito::ServerGuard, number: u64) -> mockito::Mock {
        solid_block_mock_at(server, number, ladder_ts(number), &[])
            .expect(1)
            .create()
    }

    /// The `(id, height)` behind every `Unviable` attestation in `events`.
    fn attested(events: &[ChainEvent]) -> Vec<(BidirectionalTxId, u64)> {
        events
            .iter()
            .filter_map(|event| match event {
                ChainEvent::ExecutionConfirmed {
                    tx_id,
                    block_height,
                    result: ExecutionOutcome::Unviable,
                    ..
                } => Some((*tx_id, *block_height)),
                _ => None,
            })
            .collect()
    }

    /// Per-id walks would read a block both ids cover twice.
    #[tokio::test]
    async fn overlapping_windows_fetch_each_shared_block_once() {
        let (mut server, config, state) = expiry_stack().await;
        solidity_nowblock_mock(&mut server);
        let (a, b) = overlapping_pair(&state).await;
        // Neither is a boundary-search probe for this window.
        let ten = shared_block_once(&mut server, 10);
        let twenty_five = shared_block_once(&mut server, 25);
        solid_block_ladder(&mut server, &[]);
        let watcher = TronWatcher::new(config, state, NoopChainTelemetry).unwrap();

        let events: Vec<ChainEvent> = scan_events(watcher.expiry_scan().await.0).await;

        let attestations = attested(&events);
        assert_eq!(attestations.len(), 2, "one Unviable per id: {events:?}");
        assert!(
            attestations.iter().all(|(_, height)| *height == 32),
            "{attestations:?}"
        );
        let ids: Vec<_> = attestations.into_iter().map(|(id, _)| id).collect();
        assert!(ids.contains(&a) && ids.contains(&b), "{ids:?}");
        ten.assert_async().await;
        twenty_five.assert_async().await;
    }

    /// Contract: ids resolve as the walk passes their boundary, not when the walk ends.
    #[tokio::test]
    async fn a_partially_overlapping_window_reads_its_tail_once_and_resolves_after() {
        let (mut server, config, state) = expiry_stack().await;
        solidity_nowblock_mock(&mut server);
        let (a, _, _) =
            pending_expiry_entry(&state, 1, Chain::Midnight, SOLIDITY_TS - 40_000).await;
        let (b, _, _) =
            pending_expiry_entry(&state, 2, Chain::Midnight, ladder_ts(35) as u64).await;
        let ten = shared_block_once(&mut server, 10);
        // Only b covers 35: its boundary-search header, then its body.
        let thirty_five = solid_block_mock_at(&mut server, 35, ladder_ts(35), &[])
            .expect(2)
            .create();
        solid_block_ladder(&mut server, &[]);
        let watcher = TronWatcher::new(config, state, NoopChainTelemetry).unwrap();

        let events: Vec<ChainEvent> = scan_events(watcher.expiry_scan().await.0).await;

        assert_eq!(
            attested(&events),
            [(a, 32), (b, 35)],
            "ascending by block: {events:?}"
        );
        ten.assert_async().await;
        thirty_five.assert_async().await;
    }

    /// Contract: settling one id leaves the others' reads and verdicts untouched.
    #[tokio::test]
    async fn one_ids_inclusion_does_not_cancel_the_other_ids_reads() {
        let (mut server, config, state) = expiry_stack().await;
        solidity_nowblock_mock(&mut server);
        let (a, b) = overlapping_pair(&state).await;
        let fifteen = shared_block_once(&mut server, 15);
        solid_block_ladder(&mut server, &[(10, a.0)]);
        let watcher = TronWatcher::new(config, state.clone(), NoopChainTelemetry).unwrap();

        let events: Vec<ChainEvent> = scan_events(watcher.expiry_scan().await.0).await;

        assert_eq!(attested(&events), [(b, 32)], "only b attests: {events:?}");
        fifteen.assert_async().await;
        let watched = state.get_execution_watchers(Chain::Tron).await;
        assert!(
            watched.contains_key(&a) && !watched.contains_key(&b),
            "a is back on the receipt arm: {watched:?}"
        );
    }

    /// Inclusion of both ids at one shared block re-registers both; nothing attests.
    #[tokio::test]
    async fn both_ids_included_at_a_shared_block_re_register_both() {
        let (mut server, config, state) = expiry_stack().await;
        solidity_nowblock_mock(&mut server);
        let (a, b) = overlapping_pair(&state).await;
        solid_block_ladder(&mut server, &[(10, a.0), (10, b.0)]);
        let watcher = TronWatcher::new(config, state.clone(), NoopChainTelemetry).unwrap();

        let events: Vec<ChainEvent> = scan_events(watcher.expiry_scan().await.0).await;

        assert!(events.is_empty(), "{events:?}");
        let watched = state.get_execution_watchers(Chain::Tron).await;
        assert!(
            watched.contains_key(&a) && watched.contains_key(&b),
            "{watched:?}"
        );
    }

    /// Contract: an unreadable shared block defers exactly the ids covering
    /// it, each counted; ids whose span starts past it still attest.
    async fn assert_unreadable_shared_block_defers_covering_ids_only(
        fail: impl FnOnce(&mut mockito::ServerGuard) -> mockito::Mock,
        kind: ExpiryDeferralKind,
    ) {
        let (mut server, config, state) = expiry_stack().await;
        solidity_nowblock_mock(&mut server);
        overlapping_pair(&state).await;
        let (_, _, past) = expiry_tx(3, Chain::Midnight, SOLIDITY_TS - 40_000);
        let past = retapos(&past, [0x00, 0x20], [0x20; 8]);
        state.add_pending_execution(Arc::clone(&past)).await;
        let failed = fail(&mut server);
        solid_block_ladder(&mut server, &[]);
        let telemetry = CountingTelemetry::default();
        let watcher = TronWatcher::new(config, state, telemetry.clone()).unwrap();

        let events: Vec<ChainEvent> = scan_events(watcher.expiry_scan().await.0).await;

        assert_eq!(
            attested(&events),
            [(past.id, 32)],
            "only the id past the block attests: {events:?}"
        );
        assert_eq!(
            telemetry.deferred_scans(kind),
            2,
            "one deferral per covering id"
        );
        assert_eq!(telemetry.all_deferrals(), 2, "no other kind fired");
        failed.assert_async().await;
    }

    /// An absent block at a search mid defers as `History` — the search
    /// never treats it as absence evidence.
    #[tokio::test]
    async fn an_absent_search_probe_defers_as_history() {
        let (mut server, config, state) = expiry_stack().await;
        solidity_head_at(&mut server, 50);
        let mid = search_probes(50, SOLIDITY_TS as i64 - 40_000).await[0];
        let (id, _, tx) =
            pending_expiry_entry(&state, 1, Chain::Midnight, SOLIDITY_TS - 40_000).await;
        // Two hits: one per drive below.
        let unserved = server
            .mock("POST", "/walletsolidity/getblockbynum")
            .match_body(Matcher::Json(serde_json::json!({ "num": mid })))
            .with_header("content-type", "application/json")
            .with_body("{}")
            .expect(2)
            .create();
        solid_block_ladder(&mut server, &[]);
        let client = TronHttp::new(&config).unwrap();
        let telemetry = CountingTelemetry::default();
        let watcher = TronWatcher::new(config, state, telemetry.clone()).unwrap();

        let events: Vec<ChainEvent> = scan_events(watcher.expiry_scan().await.0).await;
        assert!(events.is_empty(), "{events:?}");
        assert_eq!(telemetry.deferred_scans(ExpiryDeferralKind::History), 1);
        assert_eq!(telemetry.all_deferrals(), 1);

        // The same scenario through the raw verdict stream: the typed
        // read and the full-chain render name the probed mid.
        let view = SolidityView::new(&client, 50, SolidityCache::default());
        let results: Vec<_> = view
            .verdicts(vec![(id, crate::expiry::tx_window(&tx).unwrap())])
            .collect()
            .await;
        let [(_, result)] = results.as_slice() else {
            panic!("one target yields one verdict: {results:?}")
        };
        let err = result.as_ref().unwrap_err();
        assert_eq!(deferral_kind(err), ExpiryDeferralKind::History);
        assert!(
            format!("{err:#}").contains(&format!(
                "solidified block {mid} below the scan head 50 is absent"
            )),
            "{err:#}"
        );
        unserved.assert_async().await;
    }

    /// A closed receiver rejects the attestation: the id counts dropped.
    #[tokio::test]
    async fn a_closed_receiver_counts_the_absent_id_dropped() {
        let (mut server, config, state) = expiry_stack().await;
        solidity_nowblock_mock(&mut server);
        pending_expiry_entry(&state, 1, Chain::Midnight, SOLIDITY_TS - 40_000).await;
        solid_block_ladder(&mut server, &[]);
        let watcher = TronWatcher::new(config, state, NoopChainTelemetry).unwrap();

        let (tx, rx) = mpsc::channel(64);
        drop(rx);
        let (scans, accounting) = watcher.expiry_scan().await;
        let cut = watcher
            .forward_pass(scans, &tx, &CancellationToken::new(), Some(&accounting))
            .await;
        assert!(cut, "the closed receiver ends the pass");
        assert_eq!(
            accounting.dropped(),
            1,
            "the attestation was never accepted"
        );
        assert_eq!(accounting.resolved(), 0);
    }

    /// The provider announces the head but cannot serve it: the walk
    /// defers as `Lag`.
    #[tokio::test]
    async fn an_unservable_announced_head_defers_as_lag() {
        let (mut server, config, state) = expiry_stack().await;
        solidity_nowblock_mock(&mut server);
        pending_expiry_entry(&state, 1, Chain::Midnight, ladder_ts(41) as u64).await;
        // Before the ladder: block 41 is fetched once, at the converged probe.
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
            telemetry.deferred_scans(ExpiryDeferralKind::Lag),
            1,
            "the announced-but-unserved head defers as lag"
        );
        assert_eq!(
            telemetry.deferred_scans(ExpiryDeferralKind::History),
            0,
            "the absent head is not a pruned-history deferral"
        );
        assert_eq!(telemetry.all_deferrals(), 1);
        unserved.assert_async().await;
    }

    #[tokio::test]
    async fn an_absent_shared_block_defers_every_covering_id_only() {
        assert_unreadable_shared_block_defers_covering_ids_only(
            |server| {
                server
                    .mock("POST", "/walletsolidity/getblockbynum")
                    .match_body(Matcher::Json(serde_json::json!({ "num": 10 })))
                    .with_header("content-type", "application/json")
                    .with_body("{}")
                    .expect(1)
                    .create()
            },
            ExpiryDeferralKind::History,
        )
        .await;
    }

    #[tokio::test]
    async fn a_failed_shared_block_defers_every_covering_id_only() {
        assert_unreadable_shared_block_defers_covering_ids_only(
            |server| {
                server
                    .mock("POST", "/walletsolidity/getblockbynum")
                    .match_body(Matcher::Json(serde_json::json!({ "num": 10 })))
                    .with_status(500)
                    .with_header("content-type", "application/json")
                    .with_body("upstream unavailable")
                    // Every attempt must fail, or the retry lands on the ladder's 200.
                    .expect_at_least(RETRY.max_times + 1)
                    .create()
            },
            ExpiryDeferralKind::Provider,
        )
        .await;
    }

    /// Contract: results are consumed in block order, so an id whose early
    /// block fails is never attested `Absent` on the strength of later ones.
    #[tokio::test]
    async fn a_slow_failure_on_an_early_block_cannot_be_overtaken() {
        let (mut server, mut config, state) = expiry_stack().await;
        // The fixed spacing keeps block 10 retrying while the later reads
        // complete; the assertions hold by the ordered `buffered(..).then(..)`
        // apply order, not arrival timing.
        config.retry = RetryConfig {
            min_delay: Duration::from_millis(300),
            max_delay: Duration::from_millis(300),
            max_times: 2,
            jitter: false,
        };
        solidity_nowblock_mock(&mut server);
        pending_expiry_entry(&state, 1, Chain::Midnight, SOLIDITY_TS - 40_000).await;
        server
            .mock("POST", "/walletsolidity/getblockbynum")
            .match_body(Matcher::Json(serde_json::json!({ "num": 10 })))
            .with_status(500)
            .with_header("content-type", "application/json")
            .with_body("upstream unavailable")
            .expect_at_least(3)
            .create();
        solid_block_ladder(&mut server, &[]);
        let telemetry = CountingTelemetry::default();
        let watcher = TronWatcher::new(config, state, telemetry.clone()).unwrap();

        let events: Vec<ChainEvent> = scan_events(watcher.expiry_scan().await.0).await;

        assert!(
            events.is_empty(),
            "a deferred walk attests nothing: {events:?}"
        );
        assert_eq!(
            telemetry.deferred_scans(ExpiryDeferralKind::Provider),
            1,
            "a provider blip is the only kind a slow failure can surface"
        );
    }

    /// A read captured before an earlier block deferred the id never
    /// resurrects it: no `Included` verdict, no receipt-arm registration.
    /// The stale read still banks its true bit, so pass 2 resumes the id
    /// as `Included` — zero reads, and the receipt watch is back.
    #[tokio::test]
    async fn a_stale_serve_cannot_resurrect_a_deferred_id() {
        let (mut server, mut config, state) = expiry_stack().await;
        // The fixed spacing keeps block 10 retrying while the later reads
        // complete; the assertions hold by the ordered `buffered(..).then(..)`
        // apply order, not arrival timing.
        config.retry = RetryConfig {
            min_delay: Duration::from_millis(300),
            max_delay: Duration::from_millis(300),
            max_times: 2,
            jitter: false,
        };
        solidity_nowblock_mock(&mut server);
        let (id, _, _) =
            pending_expiry_entry(&state, 1, Chain::Midnight, SOLIDITY_TS - 40_000).await;
        server
            .mock("POST", "/walletsolidity/getblockbynum")
            .match_body(Matcher::Json(serde_json::json!({ "num": 10 })))
            .with_status(500)
            .with_header("content-type", "application/json")
            .with_body("upstream unavailable")
            .expect_at_least(3)
            .create();
        // Resident at 15: the read is already in flight when block 10 fails.
        solid_block_ladder(&mut server, &[(15, id.0)]);
        let telemetry = CountingTelemetry::default();
        let watcher = TronWatcher::new(config, state.clone(), telemetry.clone()).unwrap();

        let events: Vec<ChainEvent> = scan_events(watcher.expiry_scan().await.0).await;

        assert!(
            events.is_empty(),
            "a deferred walk attests nothing: {events:?}"
        );
        assert_eq!(telemetry.deferred_scans(ExpiryDeferralKind::Provider), 1);
        let watched = state.get_execution_watchers(Chain::Tron).await;
        assert!(
            !watched.contains_key(&id),
            "a deferred id is never re-registered: {watched:?}"
        );

        // Pass 2 must answer from the banked bits alone.
        let covered = (3..=32)
            .map(|number| {
                solid_block_mock_at(&mut server, number, ladder_ts(number), &[])
                    .expect(0)
                    .create()
            })
            .collect::<Vec<_>>();
        let events: Vec<ChainEvent> = scan_events(watcher.expiry_scan().await.0).await;
        assert!(
            events.is_empty(),
            "the resumed pass attests nothing: {events:?}"
        );
        let watched = state.get_execution_watchers(Chain::Tron).await;
        assert!(
            watched.contains_key(&id),
            "the resumed Included re-registers the receipt watch: {watched:?}"
        );
        for mock in covered {
            mock.assert_async().await;
        }
    }

    /// Contract: a resumed pass reads nothing and attests again.
    #[tokio::test]
    async fn pass_two_reads_nothing_for_two_ids() {
        let (mut server, config, state) = expiry_stack().await;
        solidity_nowblock_mock(&mut server);
        overlapping_pair(&state).await;
        // Span derivations race on shared probes and the candidate; only the rest is pinned.
        let probes = [3, 20, 31, 32, 33, 34, 36];
        let mut pinned = Vec::new();
        for number in (4..=32).filter(|number| !probes.contains(number)) {
            pinned.push(shared_block_once(&mut server, number));
        }
        solid_block_ladder(&mut server, &[]);
        let watcher = TronWatcher::new(config, state, NoopChainTelemetry).unwrap();

        for pass in 0..2 {
            let events: Vec<ChainEvent> = scan_events(watcher.expiry_scan().await.0).await;
            assert_eq!(
                attested(&events).len(),
                2,
                "pass {pass}: both ids attest at 32: {events:?}"
            );
        }
        for mock in pinned {
            mock.assert_async().await;
        }
    }

    /// A pending id with a cached true bit reruns as `Included`: no
    /// reads, no attestation, still on the receipt arm.
    #[tokio::test]
    async fn a_cached_true_bit_resumes_as_included() {
        let (mut server, config, state) = expiry_stack().await;
        solidity_nowblock_mock(&mut server);
        let (id, _, _) =
            pending_expiry_entry(&state, 1, Chain::Midnight, SOLIDITY_TS - 40_000).await;
        let watcher = TronWatcher::new(config, state.clone(), NoopChainTelemetry).unwrap();
        seed_cut_pass(&watcher.cache, id).await;
        let covered = (3..=32)
            .map(|number| {
                solid_block_mock_at(&mut server, number, ladder_ts(number), &[])
                    .expect(0)
                    .create()
            })
            .collect::<Vec<_>>();

        let events: Vec<ChainEvent> = scan_events(watcher.expiry_scan().await.0).await;
        assert!(
            events.is_empty(),
            "a resumed id re-registers only, attesting nothing: {events:?}"
        );
        let watched = state.get_execution_watchers(Chain::Tron).await;
        assert!(
            watched.contains_key(&id),
            "Included re-registers the receipt watch: {watched:?}"
        );
        for mock in covered {
            mock.assert_async().await;
        }
    }

    // Walk::new filters resumed ids (walk.rs): the seeded id reads nothing and
    // cannot attest, leaving the accounting one Included plus one Absent.
    #[tokio::test]
    async fn a_resumed_id_shares_the_pass_with_a_walking_id() {
        let (mut server, config, state) = expiry_stack().await;
        solidity_nowblock_mock(&mut server);
        let (resumed, _, _) =
            pending_expiry_entry(&state, 1, Chain::Midnight, SOLIDITY_TS - 40_000).await;
        let (walking, _, _) =
            pending_expiry_entry(&state, 2, Chain::Midnight, SOLIDITY_TS - 40_000).await;
        let watcher = TronWatcher::new(config, state.clone(), NoopChainTelemetry).unwrap();
        seed_cut_pass(&watcher.cache, resumed).await;
        // Extra hits come from SolidityView::span: derivation probes plus the TaPoS candidate.
        let mut budgeted = Vec::new();
        for number in 3..=32u64 {
            let mut fetches = 1;
            fetches += u64::from(matches!(number, 3 | 20 | 31 | 32));
            budgeted.push(
                solid_block_mock_at(&mut server, number, ladder_ts(number), &[])
                    .expect(fetches as usize)
                    .create(),
            );
        }
        for number in [33, 34, 36] {
            budgeted.push(
                solid_block_mock_at(&mut server, number, ladder_ts(number), &[])
                    .expect(1)
                    .create(),
            );
        }

        let (scans, accounting) = watcher.expiry_scan().await;
        assert_eq!(accounting.offered, 2);

        let (events_tx, mut rx) = mpsc::channel(64);
        let cut = watcher
            .forward_pass(
                scans,
                &events_tx,
                &CancellationToken::new(),
                Some(&accounting),
            )
            .await;
        assert!(!cut, "the pass drained");

        let events: Vec<ChainEvent> = std::iter::from_fn(|| rx.try_recv().ok()).collect();
        assert_eq!(
            attested(&events),
            [(walking, 32)],
            "only the walking id attests: {events:?}"
        );
        assert_eq!(accounting.included.load(Ordering::Relaxed), 1);
        assert_eq!(accounting.absented.load(Ordering::Relaxed), 1);
        assert_eq!(accounting.dropped(), 0);
        let watched = state.get_execution_watchers(Chain::Tron).await;
        assert!(
            watched.contains_key(&resumed) && !watched.contains_key(&walking),
            "the resumed id re-registers, the attested one is gone: {watched:?}"
        );
        for mock in budgeted {
            mock.assert_async().await;
        }
    }

    /// Offered matches the closed ids; a drained pass resolves all of them.
    #[tokio::test]
    async fn the_expiry_pass_accounts_offered_vs_resolved() {
        let (mut server, config, state) = expiry_stack().await;
        solidity_nowblock_mock(&mut server);
        overlapping_pair(&state).await;
        solid_block_ladder(&mut server, &[]);
        let watcher = TronWatcher::new(config, state, NoopChainTelemetry).unwrap();

        let (scans, accounting) = watcher.expiry_scan().await;
        assert_eq!(accounting.offered, 2);

        let (events_tx, mut rx) = mpsc::channel(64);
        let cut = watcher
            .forward_pass(
                scans,
                &events_tx,
                &CancellationToken::new(),
                Some(&accounting),
            )
            .await;
        assert!(!cut, "the pass drained");

        let events: Vec<ChainEvent> = std::iter::from_fn(|| rx.try_recv().ok()).collect();
        assert_eq!(attested(&events).len(), 2);
        assert_eq!(accounting.resolved(), 2, "every offered id resolved");
        assert_eq!(accounting.dropped(), 0);
    }

    /// Verifies mid-pass cancellation defers the unsent tail to the
    /// next pass without resolving it.
    #[tokio::test]
    async fn a_cancelled_pass_counts_the_dropped_tail() {
        let (mut server, mut config, state) = expiry_stack().await;
        // Pins delays so the retry window spans the block-10 failure,
        // keeping the cut deterministic.
        config.retry = RetryConfig {
            min_delay: Duration::from_millis(300),
            max_delay: Duration::from_millis(300),
            max_times: 2,
            jitter: false,
        };
        solidity_nowblock_mock(&mut server);
        pending_expiry_entry(&state, 1, Chain::Midnight, SOLIDITY_TS - 40_000).await;
        server
            .mock("POST", "/walletsolidity/getblockbynum")
            .match_body(Matcher::Json(serde_json::json!({ "num": 10 })))
            .with_status(500)
            .with_header("content-type", "application/json")
            .with_body("upstream unavailable")
            .expect_at_least(3)
            .create();
        solid_block_ladder(&mut server, &[]);

        let logs = LogWriter::default();
        let _registration_guard = tracing::subscriber::set_default(tracing_subscriber::registry());
        let writer = logs.clone();
        let subscriber = tracing_subscriber::fmt()
            .without_time()
            .with_ansi(false)
            .with_writer(move || writer.clone())
            .finish();
        let _subscriber_guard = tracing::subscriber::set_default(subscriber);

        let telemetry = CountingTelemetry::default();
        let mut run = spawn_watcher(config, state, telemetry.clone());
        first_is_catchup_completed(&mut run).await;
        tokio::time::sleep(Duration::from_millis(50)).await;
        run.stop().await;

        assert_eq!(telemetry.dropped_ids(), 1, "the cut tail retries next pass");
        assert_eq!(telemetry.all_deferrals(), 0, "the cut tail never resolved");
        let recorded = String::from_utf8(logs.0.lock().unwrap().clone()).unwrap();
        let cut_line = recorded
            .lines()
            .find(|line| line.contains("expiry pass cut"))
            .unwrap_or_else(|| panic!("no cut line in {recorded}"));
        assert!(cut_line.contains("WARN"), "{cut_line}");
        assert!(cut_line.contains("dropped=1"), "{cut_line}");
    }

    /// The pass streams: a mid-drain cancel delivers the resolved
    /// prefix and drops exactly the unsent tail; the next pass
    /// re-attests the whole span, and both log arms fire.
    #[tokio::test]
    async fn a_mid_pass_cut_delivers_its_prefix_and_retries_the_tail() {
        let (mut server, mut config, state) = expiry_stack().await;
        // Block 33: `first_at_or_after`'s `lower_bound` probes never reach
        // it, so its retries hold only the walk's tail open past the cancel.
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
        server
            .mock("POST", "/walletsolidity/getblockbynum")
            .match_body(Matcher::Json(serde_json::json!({ "num": 33 })))
            .with_status(500)
            .with_header("content-type", "application/json")
            .with_body("upstream unavailable")
            // A satisfied stub falls to the last matching mock: the next pass reads the ladder.
            .expect_at_least(RETRY.max_times + 1)
            .create();
        solid_block_ladder(&mut server, &[]);
        let watcher = Arc::new(TronWatcher::new(config, state, NoopChainTelemetry).unwrap());

        let logs = LogWriter::default();
        // Two-step registration as in chain-midnight/src/funding/tests.rs:
        // parallel tests reach callsites against a live dispatch.
        let _registration_guard = tracing::subscriber::set_default(tracing_subscriber::registry());
        let writer = logs.clone();
        let subscriber = tracing_subscriber::fmt()
            .without_time()
            .with_ansi(false)
            // The fmt default tops out at INFO; the drained arm logs DEBUG.
            .with_max_level(tracing::Level::DEBUG)
            .with_writer(move || writer.clone())
            .finish();
        let _subscriber_guard = tracing::subscriber::set_default(subscriber);

        let cancel = CancellationToken::new();
        let (tx, mut rx) = mpsc::channel(64);
        let driver = Arc::clone(&watcher);
        let cut_token = cancel.clone();
        let pass = tokio::spawn(async move {
            let (scans, accounting) = driver.expiry_scan().await;
            let cut = driver
                .forward_pass(scans, &tx, &cut_token, Some(&accounting))
                .await;
            (cut, accounting)
        });
        let first = rx.recv().await.expect("the prefix is delivered");
        assert!(
            matches!(
                &first,
                ChainEvent::ExecutionConfirmed {
                    tx_id,
                    block_height: 31,
                    result: ExecutionOutcome::Unviable,
                    ..
                } if *tx_id == early
            ),
            "the early boundary attests first: {first:?}"
        );
        cancel.cancel();
        let (cut, accounting) = pass.await.unwrap();
        assert!(cut, "the cancel ends the pass");
        assert_eq!(accounting.resolved(), 1, "the delivered prefix");
        assert_eq!(accounting.dropped(), 1, "the unsent tail");
        assert!(rx.try_recv().is_err(), "the tail was never sent");
        accounting.log(cut);

        let (tx2, mut rx2) = mpsc::channel(64);
        let (scans2, accounting2) = watcher.expiry_scan().await;
        let cut2 = watcher
            .forward_pass(scans2, &tx2, &CancellationToken::new(), Some(&accounting2))
            .await;
        assert!(!cut2, "the pass drained");
        let second = rx2
            .recv()
            .await
            .expect("pass 2 re-attests the early boundary");
        let third = rx2
            .recv()
            .await
            .expect("pass 2 re-attests the late boundary");
        assert!(
            matches!(
                &second,
                ChainEvent::ExecutionConfirmed {
                    tx_id,
                    block_height: 31,
                    result: ExecutionOutcome::Unviable,
                    ..
                } if *tx_id == early
            ),
            "{second:?}"
        );
        assert!(
            matches!(
                &third,
                ChainEvent::ExecutionConfirmed {
                    tx_id,
                    block_height: 36,
                    result: ExecutionOutcome::Unviable,
                    ..
                } if *tx_id == late
            ),
            "{third:?}"
        );
        accounting2.log(cut2);

        let recorded = String::from_utf8(logs.0.lock().unwrap().clone()).unwrap();
        let cut_line = recorded
            .lines()
            .find(|line| line.contains("expiry pass cut"))
            .unwrap_or_else(|| panic!("no cut line in {recorded}"));
        assert!(cut_line.contains("WARN"), "{cut_line}");
        assert!(cut_line.contains("dropped=1"), "{cut_line}");
        let drained_line = recorded
            .lines()
            .find(|line| line.contains("resolved every offered id"))
            .unwrap_or_else(|| panic!("no drained line in {recorded}"));
        assert!(drained_line.contains("DEBUG"), "{drained_line}");
        assert!(drained_line.contains("dropped=0"), "{drained_line}");
    }

    /// Parks `watch_execution` so the cancel lands mid-`resolve`: the id
    /// counts as dropped — untallied, re-offered next pass.
    #[tokio::test]
    async fn a_cut_mid_resolve_counts_the_id_dropped() {
        let (mut server, config, state) = expiry_stack().await;
        solidity_nowblock_mock(&mut server);
        let (id, _, _) =
            pending_expiry_entry(&state, 1, Chain::Midnight, SOLIDITY_TS - 40_000).await;
        solid_block_ladder(&mut server, &[(20, id.0)]);
        let (entered_tx, mut entered_rx) = tokio::sync::watch::channel(false);
        let watcher = Arc::new(
            TronWatcher::new(
                config,
                GatedWatchManager {
                    inner: state,
                    entered: entered_tx,
                },
                NoopChainTelemetry,
            )
            .unwrap(),
        );

        let cancel = CancellationToken::new();
        let (tx, _rx) = mpsc::channel(64);
        let driver = Arc::clone(&watcher);
        let cut_token = cancel.clone();
        let pass = tokio::spawn(async move {
            let (scans, accounting) = driver.expiry_scan().await;
            let cut = driver
                .forward_pass(scans, &tx, &cut_token, Some(&accounting))
                .await;
            (cut, accounting)
        });
        // The Included resolve is parked inside `watch_execution`.
        while !*entered_rx.borrow_and_update() {
            entered_rx.changed().await.expect("resolve started");
        }
        cancel.cancel();
        let (cut, accounting) = pass.await.unwrap();
        assert!(cut, "the cancel ends the pass");
        assert_eq!(
            accounting.resolved(),
            0,
            "the mid-resolve cut never tallied"
        );
        assert_eq!(accounting.dropped(), 1, "the id counts dropped");
    }

    // The cut arm is intentionally covered by `a_cancelled_pass_counts_the_dropped_tail`.
    #[test]
    fn the_pass_accounting_tallies_each_arm_and_dropped_is_the_subtraction() {
        let accounting = ExpiryPassAccounting::new(4);
        let included: anyhow::Result<ExpiryVerdict> = Ok(ExpiryVerdict::Included);
        accounting.tally(TallyArm::of(&included));
        let absent = Ok(ExpiryVerdict::Absent(Span {
            start: 3,
            boundary: 32,
        }));
        accounting.tally(TallyArm::of(&absent));
        let deferred: anyhow::Result<ExpiryVerdict> =
            Err(anyhow::anyhow!("span derivation deferred"));
        accounting.tally(TallyArm::of(&deferred));
        assert_eq!(accounting.included.load(Ordering::Relaxed), 1);
        assert_eq!(accounting.absented.load(Ordering::Relaxed), 1);
        assert_eq!(accounting.deferred.load(Ordering::Relaxed), 1);
        assert_eq!(accounting.resolved(), 3);
        assert_eq!(accounting.dropped(), 1, "the untallied headroom");
    }
}
