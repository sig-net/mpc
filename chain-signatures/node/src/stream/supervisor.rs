use super::{StreamContext, handle_chain_event};

use crate::backlog::{consensus, retry_storage};
use crate::types::SignCommand;
use mpc_chain_integration_core::utils::stream::chain_event_channel;
use mpc_chain_integration_core::{ChainIndexer, ChainTelemetry};
use mpc_primitives::{Chain, ChainConfig as _, ChainEvent, CheckpointDigest};
use std::mem::DropGuard;
use std::sync::Arc;
use tokio::time::{Duration, Instant};
use tokio_util::sync::CancellationToken;

/// Base delay before a restart; doubles up to `MAX_RESTART_DELAY` while
/// restarts recur without a new highest block (replays don't count).
const ERROR_RESTART_DELAY: Duration = Duration::from_secs(1);
/// Upper bound of the exponential restart backoff.
const MAX_RESTART_DELAY: Duration = Duration::from_secs(30);
/// How long to wait before asking peers for a settled checkpoint again.
const PEER_RETRY_DELAY: Duration = Duration::from_secs(3);
/// How long a cancelled `run()` gets to drain before it is aborted.
const RUN_DRAIN_TIMEOUT: Duration = Duration::from_secs(60);

/// Re-emits votes for the checkpoints pending in durable storage.
///
/// Vote tasks live only in memory, and after a process restart the indexer
/// resumes past the pending checkpoints, so nothing else votes them again.
/// Runs as part of startup recovery only; the dispatcher drops votes consensus
/// has already settled.
async fn resubmit_pending_checkpoint_votes(
    chain: Chain,
    ctx: &StreamContext,
) -> anyhow::Result<()> {
    let checkpoints = ctx.backlog.checkpoints();
    let pending = retry_storage(chain, || checkpoints.load_pending(chain)).await;
    if pending.is_empty() {
        return Ok(());
    }

    tracing::info!(
        %chain,
        count = pending.len(),
        "resubmitting votes for pending checkpoints recovered at startup"
    );
    for checkpoint in &pending {
        ctx.rpc
            .vote_checkpoint(CheckpointDigest::from(checkpoint), ctx.votes.clone())
            .await?;
    }
    Ok(())
}

/// Supervised indexer loop: rebase onto the settled checkpoint, then spawn the chain's `run()`
/// loop and dispatch its events. A settled checkpoint the backlog does not descend from, the
/// checkpoint cap and a watchdog stall cancel `run()` and start over.
/// Restarts back off exponentially, resetting only when a run dispatches a
/// new highest block — replayed catchup blocks keep the watchdog fed but do
/// not reset the backoff.
pub async fn run_supervised<I: ChainIndexer, T: ChainTelemetry>(
    indexer: I,
    ctx: StreamContext,
    telemetry: T,
) -> anyhow::Result<()> {
    run_supervised_with_watchdog(
        indexer,
        ctx,
        telemetry,
        Duration::from_secs(I::CHAIN.stall_timeout_secs()),
    )
    .await
}

async fn run_supervised_with_watchdog<I: ChainIndexer, T: ChainTelemetry>(
    indexer: I,
    mut ctx: StreamContext,
    telemetry: T,
    watchdog_timeout: Duration,
) -> anyhow::Result<()> {
    let chain = I::CHAIN;
    tracing::info!(%chain, "starting supervised chain indexer");
    // Clears `chain`'s caught-up flag however the supervisor ends, a panic included.
    let _clear_caught_up = DropGuard::new((ctx.backlog.clone(), chain), |(backlog, chain)| {
        backlog.set_caught_up(chain, false)
    });

    let my_account_id = ctx.contract_watcher.account_id().clone();
    let root_pk = ctx.contract_watcher.wait_public_key().await?;
    let indexer = Arc::new(indexer);

    enum Exit {
        /// A settled checkpoint to rebase onto, or the cap: start over without a backoff, since
        /// the pass that follows waits for what it needs.
        Settle,
        Restart,
        Shutdown,
    }

    retry_storage(chain, || ctx.backlog.hydrate(chain, root_pk)).await;
    let mut resubmit_votes = true;
    let mut restart_delay = ERROR_RESTART_DELAY;
    // Highest block dispatched this supervisor instance. A run that keeps
    // failing at one height resumes below it on every restart and dispatches
    // the same blocks again; only a new high-water mark is real progress.
    let mut highest_block: u64 = 0;
    loop {
        // Cleared before recovery, not after: publish failover and sign-request
        // enqueue must not act on a backlog being recovered or replayed into.
        ctx.caught_up = false;
        // Without its records the node would sign again.
        let storage = ctx.backlog.checkpoints().storage();
        ctx.local_records = retry_storage(chain, || storage.load_local(chain)).await;

        let settled = *ctx.checkpoints_rx.borrow_and_update();
        if let Some(wanted) = ctx.backlog.settle(settled).await {
            stop_acting(&ctx, chain).await;
            let obtained =
                consensus::fetch_settled(wanted, &ctx.mesh_state, &ctx.node_client, &my_account_id)
                    .await;
            if let Some(checkpoint) = obtained {
                ctx.backlog.rebase(&checkpoint, root_pk).await;
                // Every node rebasing brings back old stamps, so count again.
                ctx.failover_floor = None;
                std::mem::take(&mut ctx.votes).cancel();
            } else {
                tracing::warn!(%chain, "no peer has the settled checkpoint; retrying");
                let changed = ctx.checkpoints_rx.changed();
                if let Ok(Err(_)) = tokio::time::timeout(PEER_RETRY_DELAY, changed).await {
                    return Ok(());
                }
            }
            continue;
        }
        // Not before the rebase, which drops the checkpoints of a diverged backlog.
        if resubmit_votes {
            resubmit_pending_checkpoint_votes(chain, &ctx).await?;
            resubmit_votes = false;
        }
        if !ctx.backlog.checkpoints().has_slot(chain) {
            tracing::warn!(%chain, "at the checkpoint cap; waiting for a settlement");
            if ctx.checkpoints_rx.changed().await.is_err() {
                return Ok(());
            }
            continue;
        }

        let (events_tx, mut events_rx) = chain_event_channel();
        let cancel = CancellationToken::new();
        let mut run_handle = tokio::spawn({
            let indexer = indexer.clone();
            let cancel = cancel.clone();
            async move { indexer.run(events_tx, cancel).await }
        });

        let mut last_block_event = Instant::now();
        let mut run_finished = false;

        let exit = loop {
            // No event is handled at the cap (doc/checkpoints.md, Section 4).
            if !ctx.backlog.checkpoints().has_slot(chain) {
                break Exit::Settle;
            }
            tokio::select! {
                // A new settlement comes before the next event.
                biased;
                changed = ctx.checkpoints_rx.changed() => {
                    if changed.is_err() {
                        break Exit::Shutdown;
                    }
                    let settled = *ctx.checkpoints_rx.borrow_and_update();
                    if ctx.backlog.settle(settled).await.is_some() {
                        // Before the run drains, which can take a while.
                        stop_acting(&ctx, chain).await;
                        break Exit::Settle;
                    }
                }
                event = events_rx.recv() => {
                    let Some(event) = event else {
                        run_finished = true;
                        // `run()` exited on its own: Ok shuts the chain down; an anyhow
                        // error or JoinError::Panic is a crash — either can hot-loop,
                        // so the restart backoff applies.
                        let result = match (&mut run_handle).await {
                            Ok(r) => r,
                            Err(e) => Err(anyhow::Error::from(e)),
                        };
                        break match result {
                            Ok(()) => Exit::Shutdown,
                            Err(e) => {
                                tracing::warn!(
                                    error = %format_args!("{e:#}"),
                                    %chain,
                                    "chain run() failed; restarting"
                                );
                                Exit::Restart
                            }
                        };
                    };
                    if let ChainEvent::Block(number) = event {
                        // Update the highest observed block and reset the restart delay if this block is newer than any seen before.
                        if number > highest_block {
                            highest_block = number;
                            restart_delay = ERROR_RESTART_DELAY;
                        }
                        last_block_event = Instant::now();
                    }
                    if let Err(err) =
                        handle_chain_event(event, &mut ctx, &telemetry, root_pk, chain).await
                    {
                        tracing::error!(error = %format_args!("{err:#}"), %chain, "failed to process chain event");
                    }
                }
                // Watchdog: restart when no `ChainEvent::Block` was observed within
                // the per-chain timeout (other event kinds do not count).
                _ = tokio::time::sleep_until(last_block_event + watchdog_timeout) => {
                    tracing::warn!(
                        %chain, ?watchdog_timeout,
                        "no block event within watchdog timeout; restarting chain indexer"
                    );
                    break Exit::Restart;
                }
            }
        };
        // Other streams and publishes read it: clear it before draining and backoff,
        // which can take minutes, and before a shutdown.
        ctx.backlog.set_caught_up(chain, false);

        if !run_finished {
            cancel.cancel();
            if tokio::time::timeout(RUN_DRAIN_TIMEOUT, &mut run_handle)
                .await
                .is_err()
            {
                tracing::warn!(%chain, "run() did not drain after cancellation; aborting");
                run_handle.abort();
            }
        }

        if matches!(exit, Exit::Restart) {
            tracing::info!(
                %chain,
                ?restart_delay,
                "backing off before restarting chain indexer"
            );
            tokio::time::sleep(restart_delay).await;
            restart_delay = (restart_delay * 2).min(MAX_RESTART_DELAY);
        }

        if matches!(exit, Exit::Shutdown) {
            tracing::warn!(%chain, "supervised chain indexer shutting down");
            return Ok(());
        }
    }
}

/// Stops acting on a backlog the node leaves. Watches resume once the next one has caught up.
async fn stop_acting(ctx: &StreamContext, chain: Chain) {
    ctx.backlog.set_caught_up(chain, false);
    ctx.delay_monitor.suspend_chain(chain);
    if let Err(err) = ctx.sign_tx.send(SignCommand::AbortChain(chain)).await {
        tracing::error!(?err, %chain, "failed to abort sign tasks before a rebase");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backlog::mock::mock_sign_request;
    use crate::backlog::{Backlog, MAX_PENDING_CHECKPOINTS};
    use crate::mesh::MeshState;
    use crate::rpc::RpcAction;
    use crate::storage::checkpoint_storage::CheckpointStorage;
    use crate::stream::test_utils::make_test_stream_context;
    use crate::types::SignCommand;
    use mpc_primitives::SignId;

    use k256::ProjectivePoint;
    use mpc_chain_integration_core::{NoopChainTelemetry, StateManager};
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::sync::{Notify, mpsc, watch};

    /// Creates a test `StreamContext` along with channels for checkpoint and mesh state updates.
    fn test_ctx(
        backlog: Backlog,
        sign_tx: mpsc::Sender<SignCommand>,
    ) -> (
        StreamContext,
        watch::Sender<Option<CheckpointDigest>>,
        watch::Sender<MeshState>,
        mpsc::Receiver<RpcAction>,
    ) {
        // Threshold 0 for the test contract watcher.
        make_test_stream_context(
            backlog,
            sign_tx,
            false,
            ProjectivePoint::GENERATOR.to_affine(),
            0,
        )
    }

    /// Emits CatchupCompleted + Block(100), then exits Ok.
    struct EventsThenExitIndexer;

    #[async_trait::async_trait]
    impl ChainIndexer for EventsThenExitIndexer {
        const CHAIN: Chain = Chain::Ethereum;

        async fn run(
            &self,
            events_tx: mpsc::Sender<ChainEvent>,
            _cancel: CancellationToken,
        ) -> anyhow::Result<()> {
            events_tx.send(ChainEvent::CatchupCompleted).await.unwrap();
            events_tx.send(ChainEvent::Block(100)).await.unwrap();
            Ok(())
        }
    }

    /// First `run()` stalls until cancelled; subsequent runs exit Ok.
    struct StalledRunIndexer {
        attempts: Arc<AtomicUsize>,
        first_cancel: Arc<Notify>,
    }

    #[async_trait::async_trait]
    impl ChainIndexer for StalledRunIndexer {
        const CHAIN: Chain = Chain::Ethereum;

        async fn run(
            &self,
            _events_tx: mpsc::Sender<ChainEvent>,
            cancel: CancellationToken,
        ) -> anyhow::Result<()> {
            if self.attempts.fetch_add(1, Ordering::SeqCst) == 0 {
                cancel.cancelled().await;
                self.first_cancel.notify_one();
            }
            Ok(())
        }
    }

    #[tokio::test]
    async fn startup_resubmits_pending_checkpoint_votes_once() {
        let chain = Chain::Ethereum;
        let backlog = Backlog::new();
        let mut expected = Vec::new();
        for height in [100, 200] {
            let checkpoint = backlog.set_processed_block(chain, height).await.unwrap();
            expected.push(CheckpointDigest {
                chain,
                height,
                digest: checkpoint.digest(),
            });
        }

        // The first run stalls until the watchdog restarts it; the in-process
        // restart must not resubmit what startup already resubmitted.
        let attempts = Arc::new(AtomicUsize::new(0));
        let indexer = StalledRunIndexer {
            attempts: attempts.clone(),
            first_cancel: Arc::new(Notify::new()),
        };
        let (sign_tx, _sign_rx) = mpsc::channel(8);
        let (ctx, _cp_tx, _mesh_tx, mut rpc_rx) = test_ctx(backlog, sign_tx);

        tokio::time::timeout(
            Duration::from_secs(5),
            run_supervised_with_watchdog(
                indexer,
                ctx,
                NoopChainTelemetry,
                Duration::from_millis(50),
            ),
        )
        .await
        .expect("supervisor should shut down after the restarted run() exits")
        .expect("supervisor should exit cleanly");
        assert!(attempts.load(Ordering::SeqCst) >= 2, "run() was restarted");

        let mut voted = Vec::new();
        while let Ok(Some(action)) =
            tokio::time::timeout(Duration::from_millis(200), rpc_rx.recv()).await
        {
            if let RpcAction::VoteCheckpoint { checkpoint, .. } = action {
                voted.push(checkpoint);
            }
        }
        voted.sort_by_key(|checkpoint| checkpoint.height);
        assert_eq!(voted, expected);
    }

    #[tokio::test]
    async fn a_start_does_not_vote_for_what_a_rebase_drops() {
        let chain = Chain::Ethereum;
        let backlog = Backlog::new();
        for height in [100, 200] {
            backlog.set_processed_block(chain, height).await.unwrap();
        }
        let (sign_tx, _sign_rx) = mpsc::channel(8);
        let (ctx, cp_tx, _mesh_tx, mut rpc_rx) = test_ctx(backlog, sign_tx);
        let digest = mpc_primitives::reset_checkpoint_digest(chain, 150);
        let settled = CheckpointDigest::new(chain, 150, digest);
        cp_tx.send(Some(settled)).unwrap();

        let indexer = StalledRunIndexer {
            attempts: Arc::new(AtomicUsize::new(1)),
            first_cancel: Arc::new(Notify::new()),
        };
        let run = run_supervised(indexer, ctx, NoopChainTelemetry);
        let run = tokio::time::timeout(Duration::from_secs(5), run).await;
        run.unwrap().unwrap();
        assert!(rpc_rx.try_recv().is_err());
    }

    #[tokio::test]
    async fn startup_retries_resubmission_after_a_storage_error() {
        /// Records that `run()` started, then exits Ok.
        struct ExitIndexer {
            attempts: Arc<AtomicUsize>,
        }

        #[async_trait::async_trait]
        impl ChainIndexer for ExitIndexer {
            const CHAIN: Chain = Chain::Ethereum;

            async fn run(
                &self,
                _events_tx: mpsc::Sender<ChainEvent>,
                _cancel: CancellationToken,
            ) -> anyhow::Result<()> {
                self.attempts.fetch_add(1, Ordering::SeqCst);
                Ok(())
            }
        }

        let chain = Chain::Ethereum;
        let storage = CheckpointStorage::in_memory();
        let backlog = Backlog::persisted(storage.clone());
        let checkpoint = backlog.set_processed_block(chain, 100).await.unwrap();
        let expected = CheckpointDigest {
            chain,
            height: 100,
            digest: checkpoint.digest(),
        };
        storage.fail_next_load_pending(1);

        let attempts = Arc::new(AtomicUsize::new(0));
        let indexer = ExitIndexer {
            attempts: attempts.clone(),
        };
        let (sign_tx, _sign_rx) = mpsc::channel(8);
        let (ctx, _cp_tx, _mesh_tx, mut rpc_rx) = test_ctx(backlog, sign_tx);

        tokio::time::timeout(
            Duration::from_secs(5),
            run_supervised_with_watchdog(indexer, ctx, NoopChainTelemetry, Duration::from_secs(60)),
        )
        .await
        .expect("supervisor should shut down after run() exits")
        .expect("supervisor should exit cleanly");
        assert_eq!(
            attempts.load(Ordering::SeqCst),
            1,
            "run() starts only once startup recovery, including resubmission, succeeds"
        );

        let mut voted = Vec::new();
        while let Ok(Some(action)) =
            tokio::time::timeout(Duration::from_millis(200), rpc_rx.recv()).await
        {
            if let RpcAction::VoteCheckpoint { checkpoint, .. } = action {
                voted.push(checkpoint);
            }
        }
        assert_eq!(voted, vec![expected]);
    }

    #[tokio::test]
    async fn dispatches_events_and_shuts_down_when_run_exits() {
        let backlog = Backlog::new();
        let (sign_tx, _sign_rx) = mpsc::channel(8);
        let (ctx, _cp_tx, _mesh_tx, _rpc_rx) = test_ctx(backlog.clone(), sign_tx);

        tokio::time::timeout(
            Duration::from_secs(5),
            run_supervised_with_watchdog(
                EventsThenExitIndexer,
                ctx,
                NoopChainTelemetry,
                Duration::from_secs(60),
            ),
        )
        .await
        .expect("supervisor should shut down after run() exits")
        .expect("supervisor should exit cleanly");

        assert_eq!(
            backlog.get_processed_block(Chain::Ethereum).await,
            Some(100)
        );
    }

    #[tokio::test]
    async fn watchdog_cancels_and_restarts_stalled_run() {
        let attempts = Arc::new(AtomicUsize::new(0));
        let first_cancel = Arc::new(Notify::new());
        let indexer = StalledRunIndexer {
            attempts: attempts.clone(),
            first_cancel: first_cancel.clone(),
        };
        let (sign_tx, _sign_rx) = mpsc::channel(8);
        let (ctx, _cp_tx, _mesh_tx, _rpc_rx) = test_ctx(Backlog::new(), sign_tx);

        tokio::time::timeout(
            Duration::from_secs(5),
            run_supervised_with_watchdog(
                indexer,
                ctx,
                NoopChainTelemetry,
                Duration::from_millis(50),
            ),
        )
        .await
        .expect("supervisor should shut down after second run() exits")
        .expect("supervisor should exit cleanly");

        first_cancel.notified().await;
        assert_eq!(attempts.load(Ordering::SeqCst), 2);
    }

    /// Other streams and publishes read the shared caught-up flag, so a restart
    /// must clear it until the rerun catches up again, and so must a shutdown.
    #[tokio::test]
    async fn restart_and_shutdown_clear_the_shared_caught_up_flag() {
        /// First run catches up, then stalls until the watchdog cancels it. The
        /// rerun records the flag before catching up, then exits.
        struct CatchupThenStallIndexer {
            backlog: Backlog,
            attempts: Arc<AtomicUsize>,
            rerun_saw_caught_up: Arc<Mutex<Option<bool>>>,
        }

        #[async_trait::async_trait]
        impl ChainIndexer for CatchupThenStallIndexer {
            const CHAIN: Chain = Chain::Ethereum;

            async fn run(
                &self,
                events_tx: mpsc::Sender<ChainEvent>,
                cancel: CancellationToken,
            ) -> anyhow::Result<()> {
                if self.attempts.fetch_add(1, Ordering::SeqCst) == 0 {
                    events_tx.send(ChainEvent::CatchupCompleted).await.unwrap();
                    while !self.backlog.is_caught_up(Self::CHAIN) {
                        tokio::time::sleep(Duration::from_millis(5)).await;
                    }
                    cancel.cancelled().await;
                } else {
                    *self.rerun_saw_caught_up.lock().unwrap() =
                        Some(self.backlog.is_caught_up(Self::CHAIN));
                }
                Ok(())
            }
        }

        let backlog = Backlog::new();
        let attempts = Arc::new(AtomicUsize::new(0));
        let rerun_saw_caught_up = Arc::new(Mutex::new(None));
        let indexer = CatchupThenStallIndexer {
            backlog: backlog.clone(),
            attempts: attempts.clone(),
            rerun_saw_caught_up: rerun_saw_caught_up.clone(),
        };
        let (sign_tx, _sign_rx) = mpsc::channel(8);
        let (ctx, _cp_tx, _mesh_tx, _rpc_rx) = test_ctx(backlog.clone(), sign_tx);

        tokio::time::timeout(
            Duration::from_secs(5),
            run_supervised_with_watchdog(
                indexer,
                ctx,
                NoopChainTelemetry,
                Duration::from_millis(200),
            ),
        )
        .await
        .expect("supervisor should shut down after the rerun exits")
        .expect("supervisor should exit cleanly");

        assert_eq!(attempts.load(Ordering::SeqCst), 2, "run() was restarted");
        assert_eq!(
            *rerun_saw_caught_up.lock().unwrap(),
            Some(false),
            "a restart must clear the flag before the rerun catches up"
        );
        assert!(
            !backlog.is_caught_up(Chain::Ethereum),
            "a shutdown must clear the flag"
        );
    }

    /// A watchdog restart keeps watches active unless recovery rebases the source.
    #[tokio::test]
    async fn recovery_suspends_watches_only_on_rebase() {
        /// First run catches up, indexes a request and stalls until cancelled; the rerun exits.
        struct IndexThenStallIndexer {
            attempts: Arc<AtomicUsize>,
            cancelled: Arc<Notify>,
        }

        #[async_trait::async_trait]
        impl ChainIndexer for IndexThenStallIndexer {
            const CHAIN: Chain = Chain::Ethereum;

            async fn run(
                &self,
                events_tx: mpsc::Sender<ChainEvent>,
                cancel: CancellationToken,
            ) -> anyhow::Result<()> {
                if self.attempts.fetch_add(1, Ordering::SeqCst) == 0 {
                    events_tx.send(ChainEvent::CatchupCompleted).await.unwrap();
                    let mut request =
                        (*mock_sign_request(SignId::new([91; 32]), Self::CHAIN)).clone();
                    request.unix_timestamp_indexed =
                        Some(mpc_utils::time::current_unix_timestamp());
                    events_tx
                        .send(ChainEvent::SignRequest {
                            request: Arc::new(request),
                            block_timestamp: None,
                        })
                        .await
                        .unwrap();
                    cancel.cancelled().await;
                    self.cancelled.notify_one();
                }
                Ok(())
            }
        }

        let chain = Chain::Ethereum;
        for rebase in [true, false] {
            let cancelled = Arc::new(Notify::new());
            let indexer = IndexThenStallIndexer {
                attempts: Arc::new(AtomicUsize::new(0)),
                cancelled: cancelled.clone(),
            };
            let (sign_tx, _sign_rx) = mpsc::channel(8);
            let (ctx, cp_tx, _mesh_tx, _rpc_rx) = test_ctx(Backlog::new(), sign_tx);
            let cp_tx = Arc::new(cp_tx);
            let monitor = ctx.delay_monitor.clone();
            let watching = monitor.clone();
            let reset = rebase.then(|| Arc::clone(&cp_tx));
            let (watched_tx, watched_rx) = tokio::sync::oneshot::channel();
            // A reset arriving during the restart backoff makes recovery find the rebase.
            tokio::spawn(async move {
                cancelled.notified().await;
                watched_tx.send(watching.watched_legs(chain)).unwrap();
                if let Some(reset) = reset {
                    reset
                        .send(Some(CheckpointDigest {
                            chain,
                            height: 42,
                            digest: mpc_primitives::reset_checkpoint_digest(chain, 42),
                        }))
                        .unwrap();
                }
            });

            tokio::time::timeout(
                Duration::from_secs(5),
                run_supervised_with_watchdog(
                    indexer,
                    ctx,
                    NoopChainTelemetry,
                    Duration::from_millis(50),
                ),
            )
            .await
            .expect("supervisor should shut down after the rerun exits")
            .expect("supervisor should exit cleanly");

            let case = format!("rebase: {rebase}");
            assert_eq!(watched_rx.await.unwrap(), 1, "{case}");
            assert_eq!(monitor.watched_legs(chain), usize::from(!rebase), "{case}");
            assert_eq!(monitor.suspended_legs(chain), usize::from(rebase), "{case}");
        }
    }

    #[tokio::test]
    async fn a_supervisor_that_dies_clears_the_caught_up_flag() {
        /// Catches up, then runs until cancelled.
        struct CatchupIndexer;

        #[async_trait::async_trait]
        impl ChainIndexer for CatchupIndexer {
            const CHAIN: Chain = Chain::Ethereum;

            async fn run(
                &self,
                events_tx: mpsc::Sender<ChainEvent>,
                cancel: CancellationToken,
            ) -> anyhow::Result<()> {
                events_tx.send(ChainEvent::CatchupCompleted).await.unwrap();
                cancel.cancelled().await;
                Ok(())
            }
        }

        let backlog = Backlog::new();
        let (sign_tx, _sign_rx) = mpsc::channel(8);
        let (ctx, _cp_tx, _mesh_tx, _rpc_rx) = test_ctx(backlog.clone(), sign_tx);
        let task = tokio::spawn(run_supervised_with_watchdog(
            CatchupIndexer,
            ctx,
            NoopChainTelemetry,
            Duration::from_secs(60),
        ));
        tokio::time::timeout(Duration::from_secs(5), async {
            while !backlog.is_caught_up(Chain::Ethereum) {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("the supervisor should catch up");

        // Dropping the task unwinds it as a panic would.
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
        assert!(!backlog.is_caught_up(Chain::Ethereum));
    }

    #[tokio::test]
    async fn an_unknown_settled_checkpoint_stops_the_run_until_it_is_found() {
        let chain = Chain::Ethereum;
        let backlog = Backlog::new();
        backlog.set_processed_block(chain, 100).await.unwrap();
        backlog.checkpoint(chain).await.unwrap();

        let attempts = Arc::new(AtomicUsize::new(0));
        let first_cancel = Arc::new(Notify::new());
        let indexer = StalledRunIndexer {
            attempts: attempts.clone(),
            first_cancel: first_cancel.clone(),
        };
        let (sign_tx, mut sign_rx) = mpsc::channel(8);
        let (ctx, cp_tx, _mesh_tx, _rpc_rx) = test_ctx(backlog, sign_tx);
        let monitor = ctx.delay_monitor.clone();
        let mut request = (*mock_sign_request(SignId::new([92; 32]), chain)).clone();
        request.unix_timestamp_indexed = Some(mpc_utils::time::current_unix_timestamp());
        monitor.watch(&request);
        assert_eq!(monitor.watched_legs(chain), 1);

        let task = tokio::spawn(run_supervised_with_watchdog(
            indexer,
            ctx,
            NoopChainTelemetry,
            Duration::from_secs(60),
        ));

        while attempts.load(Ordering::SeqCst) == 0 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        cp_tx
            .send(Some(CheckpointDigest {
                chain,
                height: 200,
                digest: [0xab; 32],
            }))
            .unwrap();
        assert!(matches!(
            tokio::time::timeout(Duration::from_secs(1), sign_rx.recv())
                .await
                .expect("it should abort sign tasks"),
            Some(SignCommand::AbortChain(Chain::Ethereum))
        ));
        // It suspends the chain's pending watches.
        assert_eq!(monitor.watched_legs(chain), 0);
        first_cancel.notified().await;
        // No peer serves the digest, so take it back.
        cp_tx.send(None).unwrap();

        tokio::time::timeout(Duration::from_secs(10), task)
            .await
            .expect("supervisor should shut down after second run() exits")
            .expect("supervisor task should not panic")
            .expect("supervisor should exit cleanly");
        assert_eq!(attempts.load(Ordering::SeqCst), 2);
    }

    /// End to end: a reset settled while the indexer is running must abort
    /// in-flight work, move the cursor with no peer reachable, and then
    /// settle rather than restarting on every pass.
    #[tokio::test]
    async fn reset_cancels_restarts_and_settles_without_peers() {
        let chain = Chain::Ethereum;
        let backlog = Backlog::new();
        backlog.set_processed_block(chain, 100).await.unwrap();

        let attempts = Arc::new(AtomicUsize::new(0));
        let first_cancel = Arc::new(Notify::new());
        let indexer = StalledRunIndexer {
            attempts: attempts.clone(),
            first_cancel: first_cancel.clone(),
        };
        let (sign_tx, mut sign_rx) = mpsc::channel(8);
        let (ctx, cp_tx, _mesh_tx, _rpc_rx) = test_ctx(backlog.clone(), sign_tx);

        let votes = ctx.votes.clone();
        let task = tokio::spawn(run_supervised_with_watchdog(
            indexer,
            ctx,
            NoopChainTelemetry,
            Duration::from_secs(60),
        ));

        while attempts.load(Ordering::SeqCst) == 0 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        cp_tx
            .send(Some(CheckpointDigest {
                chain,
                height: 142,
                digest: mpc_primitives::reset_checkpoint_digest(chain, 142),
            }))
            .unwrap();

        assert!(matches!(
            tokio::time::timeout(Duration::from_secs(1), sign_rx.recv())
                .await
                .expect("reset should abort sign tasks"),
            Some(SignCommand::AbortChain(Chain::Ethereum))
        ));
        first_cancel.notified().await;

        // Deliberately nothing is sent to unblock the restart, unlike the
        // peer-served rebase above: the reset checkpoint is rebuilt
        // locally, so recovery completes with the same digest still settled
        // and no peer reachable.
        tokio::time::timeout(Duration::from_secs(10), task)
            .await
            .expect("recovery must not wait on peers for a reset")
            .expect("supervisor task should not panic")
            .expect("supervisor should exit cleanly");
        assert!(votes.is_cancelled());

        assert_eq!(
            backlog.get_processed_block(chain).await,
            Some(142),
            "recovery must re-anchor the cursor at the reset height"
        );
        let reset = mpc_primitives::reset_checkpoint_digest(chain, 142);
        assert!(
            backlog.checkpoints().find(chain, reset).await.is_some(),
            "the node should hold the reset checkpoint"
        );
        // Exactly two runs: the stalled original and the post-reset rerun. A
        // third would mean the unchanged settled digest keeps restarting.
        assert_eq!(attempts.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn block_events_reset_watchdog() {
        /// Emits 5 block events, then exits Ok.
        struct TrickleIndexer {
            attempts: Arc<AtomicUsize>,
        }

        #[async_trait::async_trait]
        impl ChainIndexer for TrickleIndexer {
            const CHAIN: Chain = Chain::Ethereum;

            async fn run(
                &self,
                events_tx: mpsc::Sender<ChainEvent>,
                _cancel: CancellationToken,
            ) -> anyhow::Result<()> {
                self.attempts.fetch_add(1, Ordering::SeqCst);
                for _ in 0..5 {
                    events_tx.send(ChainEvent::Block(1)).await.unwrap();
                    tokio::time::sleep(Duration::from_millis(30)).await;
                }
                Ok(())
            }
        }

        let attempts = Arc::new(AtomicUsize::new(0));
        let indexer = TrickleIndexer {
            attempts: attempts.clone(),
        };
        let (sign_tx, _sign_rx) = mpsc::channel(8);
        let (ctx, _cp_tx, _mesh_tx, _rpc_rx) = test_ctx(Backlog::new(), sign_tx);

        tokio::time::timeout(
            Duration::from_secs(5),
            run_supervised_with_watchdog(
                indexer,
                ctx,
                NoopChainTelemetry,
                Duration::from_millis(100),
            ),
        )
        .await
        .expect("supervisor should shut down after run() exits")
        .expect("supervisor should exit cleanly");

        assert_eq!(attempts.load(Ordering::SeqCst), 1);
    }

    /// Catches up and runs into the cap, then keeps producing blocks until a restart.
    struct RunIntoCapIndexer {
        attempts: Arc<AtomicUsize>,
    }

    const TEST_BLOCK_TIME: Duration = Duration::from_secs(10);

    #[async_trait::async_trait]
    impl ChainIndexer for RunIntoCapIndexer {
        const CHAIN: Chain = Chain::Ethereum;

        async fn run(
            &self,
            events_tx: mpsc::Sender<ChainEvent>,
            cancel: CancellationToken,
        ) -> anyhow::Result<()> {
            let restarted = self.attempts.fetch_add(1, Ordering::SeqCst) > 0;
            events_tx.send(ChainEvent::CatchupCompleted).await?;
            let interval = crate::backlog::checkpoint_interval(Self::CHAIN).unwrap();
            let last = MAX_PENDING_CHECKPOINTS as u64 + 1;
            if restarted {
                // A restart resumes after the processed height.
                events_tx.send(ChainEvent::Block(last * interval)).await?;
                cancel.cancelled().await;
                return Ok(());
            }
            for i in 1.. {
                if i == last + 1 {
                    let request = mock_sign_request(SignId::new([9; 32]), Self::CHAIN);
                    let block_timestamp = None;
                    events_tx
                        .send(ChainEvent::SignRequest {
                            request,
                            block_timestamp,
                        })
                        .await?;
                }
                events_tx.send(ChainEvent::Block(i * interval)).await?;
                if i >= last {
                    tokio::select! {
                        _ = cancel.cancelled() => return Ok(()),
                        _ = tokio::time::sleep(TEST_BLOCK_TIME) => {}
                    }
                }
            }
            Ok(())
        }
    }

    const TEST_WATCHDOG: Duration = Duration::from_secs(60);

    #[tokio::test(start_paused = true)]
    async fn a_wait_at_the_cap_ends_in_one_catch_up() {
        let chain = Chain::Ethereum;
        let backlog = Backlog::new();
        let attempts = Arc::new(AtomicUsize::new(0));
        let indexer = RunIntoCapIndexer {
            attempts: attempts.clone(),
        };
        let (sign_tx, sign_rx) = mpsc::channel(8);
        let (ctx, cp_tx, mesh_tx, mut rpc_rx) = test_ctx(backlog.clone(), sign_tx);
        tokio::spawn(async move {
            let _channels_stay_open = (sign_rx, mesh_tx);
            while rpc_rx.recv().await.is_some() {}
        });
        let task = tokio::spawn(run_supervised_with_watchdog(
            indexer,
            ctx,
            NoopChainTelemetry,
            TEST_WATCHDOG,
        ));
        while backlog.checkpoints().has_slot(chain) {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }

        tokio::time::sleep(TEST_WATCHDOG * 4).await;
        assert_eq!(attempts.load(Ordering::SeqCst), 1, "no run at the cap");
        assert!(!backlog.is_caught_up(chain), "behind at the cap");
        let interval = crate::backlog::checkpoint_interval(chain).unwrap();
        assert_eq!(
            backlog.get_processed_block(chain).await,
            Some(MAX_PENDING_CHECKPOINTS as u64 * interval),
            "no progress at the cap"
        );
        let indexed_at_cap = backlog.get(chain, &SignId::new([9; 32])).await;
        assert!(indexed_at_cap.is_none(), "discards events at the cap");

        let newest = backlog.checkpoints().latest(chain).await.unwrap().unwrap();
        cp_tx.send_replace(Some(CheckpointDigest::new(
            chain,
            newest.block_height,
            newest.digest(),
        )));
        tokio::time::sleep(TEST_BLOCK_TIME).await;

        assert_eq!(
            attempts.load(Ordering::SeqCst),
            2,
            "one restart ends the wait"
        );
        assert_eq!(
            backlog.get_processed_block(chain).await,
            Some((MAX_PENDING_CHECKPOINTS as u64 + 1) * interval)
        );
        assert!(backlog.is_caught_up(chain));
        task.abort();
    }

    /// Advances virtual time (auto-advance fills the gaps between the 50ms
    /// ticks) until enough `run()` starts are recorded, failing after `budget`
    /// of virtual time.
    async fn wait_for_runs(started: &Mutex<Vec<Instant>>, target: usize, budget: Duration) {
        let deadline = Instant::now() + budget;
        while started.lock().expect("run timestamps").len() < target {
            assert!(
                Instant::now() < deadline,
                "only {} runs started within {budget:?}",
                started.lock().expect("run timestamps").len()
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    #[tokio::test(start_paused = true)]
    async fn failing_runs_back_off_exponentially() {
        struct FailIndexer {
            started: Arc<Mutex<Vec<Instant>>>,
        }

        #[async_trait::async_trait]
        impl ChainIndexer for FailIndexer {
            const CHAIN: Chain = Chain::Ethereum;

            async fn run(
                &self,
                _events_tx: mpsc::Sender<ChainEvent>,
                _cancel: CancellationToken,
            ) -> anyhow::Result<()> {
                self.started
                    .lock()
                    .expect("run timestamps")
                    .push(Instant::now());
                anyhow::bail!("boom")
            }
        }

        let started = Arc::new(Mutex::new(Vec::new()));
        let indexer = FailIndexer {
            started: started.clone(),
        };
        let (sign_tx, _sign_rx) = mpsc::channel(8);
        let (ctx, _cp_tx, _mesh_tx, _rpc_rx) = test_ctx(Backlog::new(), sign_tx);

        let task = tokio::spawn(run_supervised_with_watchdog(
            indexer,
            ctx,
            NoopChainTelemetry,
            Duration::from_secs(3600),
        ));

        // Restarts space out 1s → 2s → 4s between consecutive runs.
        wait_for_runs(&started, 4, Duration::from_secs(30)).await;
        let started = started.lock().expect("run timestamps").clone();
        for (i, gap) in started.windows(2).map(|w| w[1] - w[0]).enumerate() {
            let expected = Duration::from_secs(1 << i);
            assert!(
                gap >= expected && gap < expected + Duration::from_millis(100),
                "restart gap {i} was {gap:?}, expected ~{expected:?}"
            );
        }
        task.abort();
    }

    #[tokio::test(start_paused = true)]
    async fn block_events_reset_the_restart_backoff() {
        struct BlockThenFailIndexer {
            started: Arc<Mutex<Vec<Instant>>>,
        }

        #[async_trait::async_trait]
        impl ChainIndexer for BlockThenFailIndexer {
            const CHAIN: Chain = Chain::Ethereum;

            async fn run(
                &self,
                events_tx: mpsc::Sender<ChainEvent>,
                _cancel: CancellationToken,
            ) -> anyhow::Result<()> {
                let height = {
                    let mut started = self.started.lock().expect("run timestamps");
                    started.push(Instant::now());
                    started.len() as u64
                };
                events_tx.send(ChainEvent::Block(height)).await.unwrap();
                anyhow::bail!("boom")
            }
        }

        let started = Arc::new(Mutex::new(Vec::new()));
        let indexer = BlockThenFailIndexer {
            started: started.clone(),
        };
        let (sign_tx, _sign_rx) = mpsc::channel(8);
        let (ctx, _cp_tx, _mesh_tx, _rpc_rx) = test_ctx(Backlog::new(), sign_tx);

        let task = tokio::spawn(run_supervised_with_watchdog(
            indexer,
            ctx,
            NoopChainTelemetry,
            Duration::from_secs(3600),
        ));

        // Every run advances past the previous highest block before failing,
        // so each restart waits out only the 1s base.
        wait_for_runs(&started, 3, Duration::from_secs(30)).await;
        let started = started.lock().expect("run timestamps").clone();
        for (i, gap) in started.windows(2).map(|w| w[1] - w[0]).enumerate() {
            assert!(
                gap >= Duration::from_secs(1) && gap < Duration::from_secs(2),
                "progressed run {i} backed off {gap:?}; new highest blocks must reset to the 1s base"
            );
        }
        task.abort();
    }

    #[tokio::test(start_paused = true)]
    async fn replayed_blocks_do_not_reset_the_restart_backoff() {
        // A persistent failure at one height (e.g. a Midnight BlockHold)
        // replays the same catchup blocks on every restart; the replays must
        // not reset the backoff, or the loop hammers at the 1s base forever.
        struct ReplayThenFailIndexer {
            started: Arc<Mutex<Vec<Instant>>>,
        }

        #[async_trait::async_trait]
        impl ChainIndexer for ReplayThenFailIndexer {
            const CHAIN: Chain = Chain::Ethereum;

            async fn run(
                &self,
                events_tx: mpsc::Sender<ChainEvent>,
                _cancel: CancellationToken,
            ) -> anyhow::Result<()> {
                self.started
                    .lock()
                    .expect("run timestamps")
                    .push(Instant::now());
                events_tx.send(ChainEvent::Block(1)).await.unwrap();
                anyhow::bail!("boom")
            }
        }

        let started = Arc::new(Mutex::new(Vec::new()));
        let indexer = ReplayThenFailIndexer {
            started: started.clone(),
        };
        let (sign_tx, _sign_rx) = mpsc::channel(8);
        let (ctx, _cp_tx, _mesh_tx, _rpc_rx) = test_ctx(Backlog::new(), sign_tx);

        let task = tokio::spawn(run_supervised_with_watchdog(
            indexer,
            ctx,
            NoopChainTelemetry,
            Duration::from_secs(3600),
        ));

        // Same height every run: backoff doubles 1s → 2s.
        wait_for_runs(&started, 3, Duration::from_secs(30)).await;
        let started = started.lock().expect("run timestamps").clone();
        for (i, gap) in started.windows(2).map(|w| w[1] - w[0]).enumerate() {
            let expected = Duration::from_secs(1 << i);
            assert!(
                gap >= expected && gap < expected + Duration::from_millis(100),
                "replay-only run {i} backed off {gap:?}, expected ~{expected:?}"
            );
        }
        task.abort();
    }
}
