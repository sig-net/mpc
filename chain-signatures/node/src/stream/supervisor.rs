// Supervised indexer loop: node-side recovery, then spawn the chain's
// `run()` and dispatch its events. Regression or a watchdog stall cancels
// `run()` and restarts it, re-running light recovery first.
use super::recovery::recover_backlog;
use super::{StreamContext, handle_chain_event};

use crate::backlog::{Backlog, Checkpoint};
use crate::types::CheckpointWatcher;
use crate::types::SignCommand;
use mpc_chain_integration_core::utils::retry::SharedBackoff;
use mpc_chain_integration_core::utils::stream::chain_event_channel;
use mpc_chain_integration_core::{ChainIndexer, ChainTelemetry, RestartCause};
use mpc_primitives::{Chain, ChainConfig as _, ChainEvent, CheckpointDigest};
use std::mem::DropGuard;
use std::sync::Arc;
use tokio::time::{Duration, Instant};
use tokio_util::sync::CancellationToken;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RegressionOutcome {
    /// Consensus digest mismatches local backlog — transition to Recovery.
    Recovery,
    /// Local backlog is aligned with consensus, continue current state.
    Aligned,
    /// Consensus checkpoint feed shut down — pipeline should stop.
    Shutdown,
}

/// Waits for a consensus checkpoint digest change, then checks for regression.
pub(crate) async fn wait_detected_regression(
    checkpoints_rx: &mut CheckpointWatcher,
    backlog: &Backlog,
    chain: Chain,
) -> RegressionOutcome {
    if detect_regression(chain, backlog, checkpoints_rx).await {
        return RegressionOutcome::Recovery;
    }
    if checkpoints_rx.changed().await.is_err() {
        return RegressionOutcome::Shutdown;
    }
    if detect_regression(chain, backlog, checkpoints_rx).await {
        return RegressionOutcome::Recovery;
    }
    RegressionOutcome::Aligned
}

/// Returns `true` if a regression is detected. When the consensus digest matches
/// a local checkpoint (latest or historical), the checkpoint is confirmed via
/// `confirm`. A transient storage error is treated as aligned so it is
/// retried on the next checkpoint change. Returns `false` when the backlog is
/// aligned (no regression).
async fn detect_regression(
    chain: Chain,
    backlog: &Backlog,
    checkpoints_rx: &mut CheckpointWatcher,
) -> bool {
    let Some(checkpoint_digest) = checkpoints_rx.borrow_and_update().as_ref().cloned() else {
        return false;
    };

    // A node holding no checkpoint still has to re-anchor its cursor on a
    // reset. Any other digest is unmatchable without one to compare against.
    let is_reset =
        Checkpoint::reset(chain, checkpoint_digest.height).digest() == checkpoint_digest.digest;
    if !is_reset {
        match backlog.checkpoints().has_checkpoint(chain).await {
            Ok(false) => {
                tracing::info!(?chain, "no local checkpoint; skipping regression check");
                return false;
            }
            Err(err) => {
                tracing::warn!(
                    ?chain,
                    %err,
                    "transient storage error checking for a local checkpoint; retrying on next change"
                );
                return false;
            }
            Ok(true) => {}
        }
    }

    // A consensus digest can match either the latest checkpoint or a retained
    // pending checkpoint while this node is ahead of consensus.
    match backlog
        .checkpoints()
        .confirm(chain, checkpoint_digest.digest)
        .await
    {
        Ok(found) => {
            if found {
                return false;
            }
        }
        Err(err) => {
            tracing::warn!(
                ?chain,
                %err,
                "transient storage error confirming checkpoint; retrying on next change"
            );
            return false;
        }
    }

    // No match → regression detected.
    true
}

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
    let pending = ctx.backlog.checkpoints().load_pending(chain).await?;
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
            .vote_checkpoint(CheckpointDigest::from(checkpoint))
            .await?;
    }
    Ok(())
}

/// Base delay before a restart; doubles up to `MAX_RESTART_DELAY` while
/// restarts recur without a new highest block (replays don't count).
const ERROR_RESTART_DELAY: Duration = Duration::from_secs(1);
/// Upper bound of the exponential restart backoff.
const MAX_RESTART_DELAY: Duration = Duration::from_secs(30);
/// Maximum delay between consecutive backlog recovery retry attempts during storage outages.
const MAX_RECOVERY_RETRY_DELAY: Duration = Duration::from_secs(30);
/// How long a cancelled `run()` gets to drain before it is aborted.
const RUN_DRAIN_TIMEOUT: Duration = Duration::from_secs(60);

/// Supervised indexer loop: node-side recovery, then spawn the chain's `run()`
/// loop and dispatch its events. Regression or a watchdog stall cancels `run()`
/// and restarts it, re-running light recovery (`load_local: false`) first.
/// Restarts back off exponentially, resetting only when a run dispatches a
/// new highest block — replayed catchup blocks keep the watchdog fed but do
/// not reset the backoff.
pub async fn run_supervised<I: ChainIndexer, T: ChainTelemetry>(
    indexer: I,
    ctx: StreamContext,
    telemetry: T,
    gate: SharedBackoff,
) -> anyhow::Result<()> {
    run_supervised_with_watchdog(
        indexer,
        ctx,
        telemetry,
        Duration::from_secs(I::CHAIN.stall_timeout_secs()),
        gate,
    )
    .await
}

async fn run_supervised_with_watchdog<I: ChainIndexer, T: ChainTelemetry>(
    indexer: I,
    mut ctx: StreamContext,
    telemetry: T,
    watchdog_timeout: Duration,
    gate: SharedBackoff,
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
        Restart(RestartCause),
        Shutdown,
    }

    let mut load_local = true;
    // Startup recovery is complete only once the recovered pending checkpoints'
    // votes have been resubmitted.
    let mut resubmit_votes = true;
    let mut recovery_retry_delay = ERROR_RESTART_DELAY;
    let mut restart_delay = ERROR_RESTART_DELAY;
    // Highest block dispatched this supervisor instance. A run that keeps
    // failing at one height resumes below it on every restart and dispatches
    // the same blocks again; only a new high-water mark is real progress.
    let mut highest_block: u64 = 0;
    // When the highest block came, and the failed and stalled runs since.
    let mut progressed_at = Instant::now();
    let mut stuck_restarts: u32 = 0;
    loop {
        // Cleared before recovery, not after: publish failover and sign-request
        // enqueue must not act on a backlog being recovered or replayed into.
        ctx.caught_up = false;
        let recovered = async {
            let rebased = recover_backlog(
                chain,
                load_local,
                &ctx.backlog,
                &mut ctx.checkpoints_rx,
                &mut ctx.mesh_state,
                &ctx.node_client,
                &my_account_id,
                root_pk,
            )
            .await?;
            load_local = false;
            if rebased {
                // Every node rebasing brings back old stamps, so count again.
                ctx.failover_floor = None;
                // Wait for the replacement backlog to catch up before resuming watches.
                ctx.delay_monitor.suspend_chain(chain);
            }
            // Failing here retries: without its records the node would sign again.
            ctx.local_records = ctx
                .backlog
                .checkpoints()
                .storage()
                .load_local(chain)
                .await?;

            if resubmit_votes {
                resubmit_pending_checkpoint_votes(chain, &ctx).await?;
                resubmit_votes = false;
            }
            Ok::<(), anyhow::Error>(())
        }
        .await;
        if let Err(err) = recovered {
            tracing::error!(
                %chain,
                error = %format_args!("{err:#}"),
                ?recovery_retry_delay,
                "failed to recover backlog; retrying"
            );
            tokio::time::sleep(recovery_retry_delay).await;
            recovery_retry_delay = (recovery_retry_delay * 2).min(MAX_RECOVERY_RETRY_DELAY);
            continue;
        }
        recovery_retry_delay = ERROR_RESTART_DELAY;

        let (events_tx, mut events_rx) = chain_event_channel();
        let cancel = CancellationToken::new();
        let mut run_handle = tokio::spawn({
            let indexer = indexer.clone();
            let cancel = cancel.clone();
            async move { indexer.run(events_tx, cancel).await }
        });

        let mut last_block_event = Instant::now();
        let mut gate_deferral_used = false;
        let mut run_finished = false;

        let mut cap_wait_since = None;
        let exit = loop {
            // At the cap the node is not caught up and discards events until a settlement
            // (doc/checkpoints.md, Section 4); the restart after the wait reads them again.
            // Watched legs keep their deadlines through the wait, so a response read after it
            // is in time only if the wait left room.
            let at_cap = !ctx.backlog.checkpoints().has_slot(chain);
            match (at_cap, cap_wait_since) {
                (true, None) => {
                    tracing::warn!(%chain, "at the checkpoint cap; waiting for a settlement");
                    cap_wait_since = Some(Instant::now());
                    ctx.caught_up = false;
                    ctx.backlog.set_caught_up(chain, false);
                }
                (false, Some(since)) => {
                    // One restart reads the blocks published during the wait, as a catch-up.
                    tracing::info!(%chain, waited = ?since.elapsed(), "a settlement ended the wait at the checkpoint cap; catching up");
                    restart_delay = ERROR_RESTART_DELAY;
                    break Exit::Restart(RestartCause::CheckpointCap);
                }
                _ => {}
            }
            tokio::select! {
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
                                    highest_block = (highest_block > 0).then_some(highest_block),
                                    "chain run() failed; restarting"
                                );
                                Exit::Restart(RestartCause::Failed)
                            }
                        };
                    };
                    if let ChainEvent::Block(number) = event {
                        // Update the highest observed block and reset the restart delay if this block is newer than any seen before.
                        if number > highest_block {
                            highest_block = number;
                            restart_delay = ERROR_RESTART_DELAY;
                            if stuck_restarts > 0 {
                                tracing::info!(
                                    %chain,
                                    height = number,
                                    restarts = stuck_restarts,
                                    stuck_for = ?progressed_at.elapsed(),
                                    "chain indexer recovered"
                                );
                                stuck_restarts = 0;
                            }
                            progressed_at = Instant::now();
                        }
                        last_block_event = Instant::now();
                        gate_deferral_used = false;
                    }
                    if cap_wait_since.is_some() {
                        continue;
                    }
                    if let Err(err) =
                        handle_chain_event(event, &mut ctx, &telemetry, root_pk, chain).await
                    {
                        tracing::error!(error = %format_args!("{err:#}"), %chain, "failed to process chain event");
                    }
                }
                result = wait_detected_regression(&mut ctx.checkpoints_rx, &ctx.backlog, chain) => {
                    match result {
                        RegressionOutcome::Recovery => {
                            // Clear the flag before suspending watches and aborting work.
                            // A second leg sent just before the clear still waits for
                            // source catch-up at publish time.
                            ctx.backlog.set_caught_up(chain, false);
                            ctx.delay_monitor.suspend_chain(chain);
                            ctx.rpc.abort_checkpoints(chain).await;
                            if let Err(err) =
                                ctx.sign_tx.send(SignCommand::AbortChain(chain)).await
                            {
                                tracing::error!(?err, %chain, "failed to abort sign tasks on regression");
                            }
                            break Exit::Restart(RestartCause::Regressed);
                        }
                        RegressionOutcome::Aligned => {}
                        RegressionOutcome::Shutdown => break Exit::Shutdown,
                    }
                }
                // An engaged shared gate defers the restart once per stall window;
                // only a Block re-arms the deferral, so a hang outside the gate
                // cannot be held forever by other legs extending the window.
                _ = tokio::time::sleep_until(last_block_event + watchdog_timeout) => {
                    let remaining = gate.remaining();
                    if !remaining.is_zero() && !gate_deferral_used {
                        tracing::warn!(
                            %chain,
                            ?remaining,
                            "shared throttle window engaged; holding the watchdog once"
                        );
                        gate_deferral_used = true;
                        last_block_event = Instant::now();
                        continue;
                    }
                    tracing::warn!(
                        %chain, ?watchdog_timeout,
                        highest_block = (highest_block > 0).then_some(highest_block),
                        "no block event within watchdog timeout; restarting chain indexer"
                    );
                    break Exit::Restart(RestartCause::Stalled);
                }
            }
        };
        // Other streams and publishes read it: clear it before draining and backoff,
        // which can take minutes, and before a shutdown.
        ctx.backlog.set_caught_up(chain, false);
        if let Exit::Restart(cause) = exit {
            telemetry.indexer_restarted(cause);
            if matches!(cause, RestartCause::Failed | RestartCause::Stalled) {
                stuck_restarts += 1;
            }
        }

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

        if let Exit::Restart(cause) = exit {
            tracing::info!(
                %chain,
                cause = cause.as_str(),
                restarts = stuck_restarts,
                since_progress = ?progressed_at.elapsed(),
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backlog::Backlog;
    use crate::backlog::MAX_PENDING_CHECKPOINTS;
    use crate::backlog::mock::mock_sign_request;
    use crate::mesh::MeshState;
    use crate::rpc::RpcAction;
    use crate::storage::checkpoint_storage::CheckpointStorage;
    use crate::stream::test_utils::make_test_stream_context;
    use crate::types::SignCommand;
    use mpc_primitives::SignId;

    use k256::ProjectivePoint;
    use mpc_chain_integration_core::{NoopChainTelemetry, StateManager};
    use mpc_primitives::{Chain, CheckpointDigest};
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::sync::{Notify, mpsc, watch};

    /// The log lines of this thread.
    #[derive(Clone, Default)]
    struct Lines(Arc<Mutex<Vec<u8>>>);

    impl std::io::Write for Lines {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().expect("lines").extend_from_slice(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl Lines {
        /// Captures until the guards are dropped, which an array does in order.
        fn capture() -> (Self, [tracing::subscriber::DefaultGuard; 2]) {
            let lines = Self::default();
            // Keep a second scoped dispatch registered so callsites first reached by a
            // parallel test register against the live dispatches, not that thread's default.
            let registration = tracing::subscriber::set_default(tracing_subscriber::registry());
            let writer = lines.clone();
            let subscriber = tracing_subscriber::fmt()
                .with_ansi(false)
                .with_writer(move || writer.clone())
                .finish();
            let capture = tracing::subscriber::set_default(subscriber);
            (lines, [capture, registration])
        }

        fn with(&self, message: &str) -> Vec<String> {
            String::from_utf8_lossy(&self.0.lock().expect("lines"))
                .lines()
                .filter(|line| line.contains(message))
                .map(str::to_owned)
                .collect()
        }
    }

    /// Keeps the causes of the restarts it is told of.
    #[derive(Clone, Default)]
    struct RecordedRestarts(Arc<Mutex<Vec<RestartCause>>>);

    impl RecordedRestarts {
        fn causes(&self) -> Vec<RestartCause> {
            self.0.lock().expect("restart causes").clone()
        }
    }

    impl ChainTelemetry for RecordedRestarts {
        fn block_indexed(&self, _: u64) {}
        fn block_finalized(&self, _: u64) {}
        fn checkpoint_created(&self, _: u64) {}
        fn request_indexed_at(&self, _: u64, _: mpc_primitives::RequestKind) {}
        fn request_indexed(&self, _: mpc_primitives::RequestKind) {}
        fn bidirectional_extraction_failed(
            &self,
            _: mpc_chain_integration_core::ExtractionFailureKind,
        ) {
        }
        fn indexer_restarted(&self, cause: RestartCause) {
            self.0.lock().expect("restart causes").push(cause);
        }
    }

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

    fn make_digest(
        chain: Chain,
        height: u64,
        digest: [u8; 32],
    ) -> (
        watch::Sender<Option<CheckpointDigest>>,
        watch::Receiver<Option<CheckpointDigest>>,
    ) {
        watch::channel(Some(CheckpointDigest {
            chain,
            height,
            digest,
        }))
    }

    #[tokio::test]
    async fn recovery_reports_whether_it_rebased() {
        let chain = Chain::Ethereum;
        let backlog = Backlog::new();
        let digest = mpc_primitives::reset_checkpoint_digest(chain, 42);
        let (_digest_tx, mut digest_rx) = make_digest(chain, 42, digest);
        let (_mesh_tx, mut mesh) = watch::channel(MeshState::default());
        let client = crate::node_client::NodeClient::new();
        let me = "test.near".parse().unwrap();

        for expected in [true, false] {
            let rebased = recover_backlog(
                chain,
                false,
                &backlog,
                &mut digest_rx,
                &mut mesh,
                &client,
                &me,
                ProjectivePoint::GENERATOR.to_affine(),
            )
            .await
            .unwrap();
            assert_eq!(rebased, expected);
        }
    }

    #[tokio::test]
    async fn test_empty_digest_returns_false() {
        let backlog = Backlog::new();
        let chain = Chain::Ethereum;
        let (_tx, mut rx) = watch::channel(None);

        let result = detect_regression(chain, &backlog, &mut rx).await;
        assert!(!result, "empty digest should not trigger regression");
    }

    #[tokio::test]
    async fn test_matching_consensus_confirms_and_returns_false() {
        let backlog = Backlog::new();
        let chain = Chain::Ethereum;

        backlog.set_processed_block(chain, 100).await.unwrap();
        let cp = backlog.checkpoint(chain).await.unwrap();
        let digest = cp.digest();

        let (_tx, mut rx) = make_digest(chain, 100, digest);

        let result = detect_regression(chain, &backlog, &mut rx).await;
        assert!(!result, "matching digest should not trigger regression");

        let persisted = backlog
            .checkpoints()
            .storage()
            .load_latest(chain)
            .await
            .unwrap();
        assert!(
            persisted.is_some(),
            "matching checkpoint should be persisted"
        );
        assert_eq!(persisted.unwrap().block_height, 100);
    }

    #[tokio::test]
    async fn test_ahead_with_pending_match_confirms() {
        let backlog = Backlog::new();
        let chain = Chain::Ethereum;

        backlog.set_processed_block(chain, 100).await.unwrap();
        let cp1 = backlog.checkpoint(chain).await.unwrap();
        backlog.set_processed_block(chain, 200).await.unwrap();
        backlog.checkpoint(chain).await.unwrap();

        let digest1 = cp1.digest();
        let (_tx, mut rx) = make_digest(chain, 100, digest1);

        let result = detect_regression(chain, &backlog, &mut rx).await;
        assert!(!result, "ahead with match should not trigger regression");

        let persisted = backlog
            .checkpoints()
            .storage()
            .load_latest(chain)
            .await
            .unwrap();
        assert!(persisted.is_some());
        assert_eq!(persisted.unwrap().block_height, 100);
    }

    #[tokio::test]
    async fn test_mismatch_triggers_regression() {
        let backlog = Backlog::new();
        let chain = Chain::Ethereum;

        backlog.set_processed_block(chain, 100).await.unwrap();
        backlog.checkpoint(chain).await.unwrap();

        let different_digest = [0xabu8; 32];
        let (_tx, mut rx) = make_digest(chain, 200, different_digest);

        let result = detect_regression(chain, &backlog, &mut rx).await;
        assert!(result, "mismatched digest should trigger regression");
    }

    #[tokio::test]
    async fn test_no_local_returns_false() {
        let backlog = Backlog::new();
        let chain = Chain::Ethereum;

        let digest = [0x42u8; 32];
        let (_tx, mut rx) = make_digest(chain, 100, digest);

        let result = detect_regression(chain, &backlog, &mut rx).await;
        assert!(!result, "no local checkpoint should not trigger regression");
    }

    #[tokio::test]
    async fn test_reset_detected_without_a_local_checkpoint() {
        let backlog = Backlog::new();
        let chain = Chain::Ethereum;

        // "I hold no checkpoint" is not evidence there is nothing to do.
        let (_tx, mut rx) = make_digest(
            chain,
            42,
            mpc_primitives::reset_checkpoint_digest(chain, 42),
        );

        assert!(
            detect_regression(chain, &backlog, &mut rx).await,
            "a reset must be applied even with no local checkpoint"
        );
    }

    #[tokio::test]
    async fn test_applied_reset_is_not_a_regression() {
        let backlog = Backlog::new();
        let chain = Chain::Ethereum;

        // The state a node is left in once it has applied the reset: an empty
        // backlog confirmed at the reset height.
        backlog.set_processed_block(chain, 42).await;
        let applied = backlog.checkpoint(chain).await.unwrap();
        assert_eq!(
            applied.digest(),
            mpc_primitives::reset_checkpoint_digest(chain, 42)
        );
        assert!(
            backlog
                .checkpoints()
                .confirm(chain, applied.digest())
                .await
                .unwrap()
        );

        let (_tx, mut rx) = make_digest(
            chain,
            42,
            mpc_primitives::reset_checkpoint_digest(chain, 42),
        );

        assert!(
            !detect_regression(chain, &backlog, &mut rx).await,
            "an already-applied reset must not keep restarting the indexer"
        );
    }

    #[tokio::test]
    async fn test_wait_detects_regression_after_consumed() {
        let backlog = Backlog::new();
        let chain = Chain::Ethereum;

        backlog.set_processed_block(chain, 100).await.unwrap();
        backlog.checkpoint(chain).await.unwrap();

        let (mut _tx, mut rx) = make_digest(chain, 200, [0xabu8; 32]);
        let _ = rx.borrow_and_update();

        let result = tokio::time::timeout(
            Duration::from_millis(500),
            wait_detected_regression(&mut rx, &backlog, chain),
        )
        .await
        .expect("should not hang — upfront check catches mismatch");
        assert_eq!(
            result,
            RegressionOutcome::Recovery,
            "should detect regression even when receiver state was consumed"
        );
    }

    #[tokio::test]
    async fn test_wait_detects_regression_after_change() {
        let backlog = Backlog::new();
        let chain = Chain::Ethereum;

        backlog.set_processed_block(chain, 100).await.unwrap();
        let cp = backlog.checkpoint(chain).await.unwrap();
        let matching_digest = cp.digest();

        let (tx, mut rx) = make_digest(chain, 100, matching_digest);

        let handle =
            tokio::spawn(async move { wait_detected_regression(&mut rx, &backlog, chain).await });

        tx.send(Some(CheckpointDigest {
            chain,
            height: 200,
            digest: [0xabu8; 32],
        }))
        .unwrap();

        let result = tokio::time::timeout(Duration::from_secs(1), handle)
            .await
            .expect("timeout")
            .expect("task should not panic");

        assert_eq!(
            result,
            RegressionOutcome::Recovery,
            "should detect regression after new mismatched value"
        );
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
                SharedBackoff::new(),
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
            run_supervised_with_watchdog(
                indexer,
                ctx,
                NoopChainTelemetry,
                Duration::from_secs(60),
                SharedBackoff::new(),
            ),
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
                SharedBackoff::new(),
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
                SharedBackoff::new(),
            ),
        )
        .await
        .expect("supervisor should shut down after second run() exits")
        .expect("supervisor should exit cleanly");

        first_cancel.notified().await;
        assert_eq!(attempts.load(Ordering::SeqCst), 2);
    }

    /// Parks until cancelled, then exits Ok so the supervisor shuts down.
    struct ParkedRunIndexer {
        attempts: Arc<AtomicUsize>,
        first_cancelled_at: Arc<Mutex<Option<std::time::Instant>>>,
    }

    #[async_trait::async_trait]
    impl ChainIndexer for ParkedRunIndexer {
        const CHAIN: Chain = Chain::Ethereum;

        async fn run(
            &self,
            _events_tx: mpsc::Sender<ChainEvent>,
            cancel: CancellationToken,
        ) -> anyhow::Result<()> {
            if self.attempts.fetch_add(1, Ordering::SeqCst) == 0 {
                cancel.cancelled().await;
                *self.first_cancelled_at.lock().expect("cancel timestamp") =
                    Some(std::time::Instant::now());
            }
            Ok(())
        }
    }

    /// An engaged throttle window defers the watchdog once per stall window, then
    /// the restart proceeds even while the window is still open. Real time —
    /// `SharedBackoff` reads `SystemTime`.
    #[tokio::test]
    async fn an_engaged_gate_defers_the_watchdog_once_then_restarts() {
        let attempts = Arc::new(AtomicUsize::new(0));
        let first_cancelled_at = Arc::new(Mutex::new(None));
        let indexer = ParkedRunIndexer {
            attempts: attempts.clone(),
            first_cancelled_at: first_cancelled_at.clone(),
        };
        let (sign_tx, _sign_rx) = mpsc::channel(8);
        let (ctx, _cp_tx, _mesh_tx, _rpc_rx) = test_ctx(Backlog::new(), sign_tx);

        // Far longer than the watchdog: without the hold the cancel lands at the
        // first deadline; with an unbounded hold only after the window expires.
        let gate = SharedBackoff::with_cooldowns(Duration::from_secs(1), Duration::from_secs(1));
        gate.extend_cooldown();
        let started_at = std::time::Instant::now();

        tokio::time::timeout(
            Duration::from_secs(5),
            run_supervised_with_watchdog(
                indexer,
                ctx,
                NoopChainTelemetry,
                Duration::from_millis(50),
                gate.clone(),
            ),
        )
        .await
        .expect("supervisor should shut down after the parked run is restarted")
        .expect("supervisor should exit cleanly");

        assert_eq!(attempts.load(Ordering::SeqCst), 2, "run() was restarted");
        let cancelled_at = first_cancelled_at
            .lock()
            .expect("cancel timestamp")
            .expect("the first run was cancelled")
            .duration_since(started_at);
        // Two watchdog windows: the first deadline was deferred once.
        assert!(
            cancelled_at >= Duration::from_millis(100),
            "the watchdog cancelled a parked run at the first deadline, before the gate could defer it, after {cancelled_at:?}"
        );
        // Inside the open 1s window: the restart did not wait for its expiry.
        assert!(
            cancelled_at < Duration::from_millis(800),
            "the restart waited for the throttle window's expiry instead of one deferral, after {cancelled_at:?}"
        );
    }

    /// The watchdog's deferral is bounded: a run hung outside the gate restarts
    /// even while the shared window is extended forever from elsewhere.
    #[tokio::test]
    async fn a_non_gate_hang_under_repeated_external_extension_still_restarts() {
        /// Hangs outside the gate on its first attempt; the rerun exits Ok so
        /// the supervisor shuts down.
        struct HangIndexer {
            attempts: Arc<AtomicUsize>,
        }

        #[async_trait::async_trait]
        impl ChainIndexer for HangIndexer {
            const CHAIN: Chain = Chain::Ethereum;

            async fn run(
                &self,
                _events_tx: mpsc::Sender<ChainEvent>,
                cancel: CancellationToken,
            ) -> anyhow::Result<()> {
                if self.attempts.fetch_add(1, Ordering::SeqCst) == 0 {
                    cancel.cancelled().await;
                }
                Ok(())
            }
        }

        let attempts = Arc::new(AtomicUsize::new(0));
        let (sign_tx, _sign_rx) = mpsc::channel(8);
        let (ctx, _cp_tx, _mesh_tx, _rpc_rx) = test_ctx(Backlog::new(), sign_tx);

        let gate =
            SharedBackoff::with_cooldowns(Duration::from_millis(200), Duration::from_millis(200));
        gate.extend_cooldown();
        // Extends the window forever from the background, wider apart than the
        // watchdog: every deadline fires with the gate still engaged.
        let stop_extending = CancellationToken::new();
        let extender = tokio::spawn({
            let gate = gate.clone();
            let stop_extending = stop_extending.clone();
            async move {
                loop {
                    tokio::select! {
                        _ = stop_extending.cancelled() => break,
                        _ = tokio::time::sleep(Duration::from_millis(150)) => {
                            gate.extend_cooldown();
                        }
                    }
                }
            }
        });
        let started_at = std::time::Instant::now();

        tokio::time::timeout(
            Duration::from_secs(10),
            run_supervised_with_watchdog(
                HangIndexer {
                    attempts: attempts.clone(),
                },
                ctx,
                NoopChainTelemetry,
                Duration::from_millis(50),
                gate.clone(),
            ),
        )
        .await
        .expect("the hung run must restart despite the ever-extended gate")
        .expect("supervisor should exit cleanly");
        stop_extending.cancel();
        extender.abort();

        assert!(
            attempts.load(Ordering::SeqCst) >= 2,
            "the hung run was restarted"
        );
        let elapsed = started_at.elapsed();
        assert!(
            elapsed < Duration::from_secs(5),
            "restarting the hung run took {elapsed:?}"
        );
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
                SharedBackoff::new(),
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
                    SharedBackoff::new(),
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
            SharedBackoff::new(),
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
    async fn regression_cancels_and_restarts_run() {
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
        let (ctx, cp_tx, _mesh_tx, mut rpc_rx) = test_ctx(backlog, sign_tx);
        let monitor = ctx.delay_monitor.clone();
        let mut request = (*mock_sign_request(SignId::new([92; 32]), chain)).clone();
        request.unix_timestamp_indexed = Some(mpc_utils::time::current_unix_timestamp());
        monitor.watch(&request);
        assert_eq!(monitor.watched_legs(chain), 1);

        let restarts = RecordedRestarts::default();
        let task = tokio::spawn(run_supervised_with_watchdog(
            indexer,
            ctx,
            restarts.clone(),
            Duration::from_secs(60),
            SharedBackoff::new(),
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
        // Startup also resubmits the seeded pending checkpoint's vote, which may
        // be delivered on either side of the abort.
        let abort = tokio::time::timeout(Duration::from_secs(1), async {
            loop {
                match rpc_rx.recv().await {
                    Some(RpcAction::VoteCheckpoint { .. }) => continue,
                    other => break other,
                }
            }
        })
        .await
        .expect("regression should abort RPC work immediately");
        assert!(matches!(
            abort,
            Some(RpcAction::AbortCheckpoints(Chain::Ethereum))
        ));
        assert!(matches!(
            tokio::time::timeout(Duration::from_secs(1), sign_rx.recv())
                .await
                .expect("regression should abort sign tasks immediately"),
            Some(SignCommand::AbortChain(Chain::Ethereum))
        ));
        // The regression suspends the chain's pending watches.
        assert_eq!(monitor.watched_legs(chain), 0);
        first_cancel.notified().await;
        // Unblock the restart's consensus alignment (no peers serve the digest).
        cp_tx.send(None).unwrap();

        tokio::time::timeout(Duration::from_secs(10), task)
            .await
            .expect("supervisor should shut down after second run() exits")
            .expect("supervisor task should not panic")
            .expect("supervisor should exit cleanly");
        assert_eq!(attempts.load(Ordering::SeqCst), 2);
        assert_eq!(restarts.causes(), [RestartCause::Regressed]);
    }

    /// End to end: a reset settled while the indexer is running must abort
    /// in-flight work, re-anchor the cursor during recovery with no peer
    /// reachable, and then settle rather than restarting on every pass.
    #[tokio::test]
    async fn reset_cancels_restarts_and_settles_without_peers() {
        let chain = Chain::Ethereum;
        let backlog = Backlog::new();
        backlog.set_processed_block(chain, 100).await.unwrap();
        let stale = backlog.checkpoint(chain).await.unwrap();
        assert!(
            backlog
                .checkpoints()
                .confirm(chain, stale.digest())
                .await
                .unwrap()
        );

        let attempts = Arc::new(AtomicUsize::new(0));
        let first_cancel = Arc::new(Notify::new());
        let indexer = StalledRunIndexer {
            attempts: attempts.clone(),
            first_cancel: first_cancel.clone(),
        };
        let (sign_tx, mut sign_rx) = mpsc::channel(8);
        let (ctx, cp_tx, _mesh_tx, mut rpc_rx) = test_ctx(backlog.clone(), sign_tx);

        let task = tokio::spawn(run_supervised_with_watchdog(
            indexer,
            ctx,
            NoopChainTelemetry,
            Duration::from_secs(60),
            SharedBackoff::new(),
        ));

        while attempts.load(Ordering::SeqCst) == 0 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        cp_tx
            .send(Some(CheckpointDigest {
                chain,
                height: 42,
                digest: mpc_primitives::reset_checkpoint_digest(chain, 42),
            }))
            .unwrap();

        assert!(matches!(
            tokio::time::timeout(Duration::from_secs(1), rpc_rx.recv())
                .await
                .expect("reset should abort RPC work immediately"),
            Some(RpcAction::AbortCheckpoints(Chain::Ethereum))
        ));
        assert!(matches!(
            tokio::time::timeout(Duration::from_secs(1), sign_rx.recv())
                .await
                .expect("reset should abort sign tasks immediately"),
            Some(SignCommand::AbortChain(Chain::Ethereum))
        ));
        first_cancel.notified().await;

        // Deliberately nothing is sent to unblock the restart, unlike the
        // peer-served regression above: the reset checkpoint is rebuilt
        // locally, so recovery completes with the same digest still settled
        // and no peer reachable.
        tokio::time::timeout(Duration::from_secs(10), task)
            .await
            .expect("recovery must not wait on peers for a reset")
            .expect("supervisor task should not panic")
            .expect("supervisor should exit cleanly");

        assert_eq!(
            backlog.get_processed_block(chain).await,
            Some(42),
            "recovery must re-anchor the cursor at the reset height"
        );
        assert_eq!(
            backlog.checkpoints().latest(chain).await.unwrap(),
            Some(Checkpoint::reset(chain, 42)),
            "local state must be the canonical reset checkpoint"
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
                SharedBackoff::new(),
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
            let _channels_stay_open = (sign_rx, cp_tx, mesh_tx);
            while rpc_rx.recv().await.is_some() {}
        });
        let restarts = RecordedRestarts::default();
        let (lines, _capture) = Lines::capture();
        let task = tokio::spawn(run_supervised_with_watchdog(
            indexer,
            ctx,
            restarts.clone(),
            TEST_WATCHDOG,
            SharedBackoff::new(),
        ));
        while backlog.checkpoints().has_slot(chain) {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }

        tokio::time::sleep(TEST_WATCHDOG * 4).await;
        assert_eq!(
            attempts.load(Ordering::SeqCst),
            1,
            "blocks keep the watchdog quiet"
        );
        assert!(!backlog.is_caught_up(chain), "behind at the cap");
        let interval = crate::backlog::checkpoint_interval(chain).unwrap();
        assert_eq!(
            backlog.get_processed_block(chain).await,
            Some(MAX_PENDING_CHECKPOINTS as u64 * interval),
            "no progress at the cap"
        );
        let indexed_at_cap = backlog.get(chain, &SignId::new([9; 32])).await;
        assert!(indexed_at_cap.is_none(), "discards events at the cap");

        // Frees the slot without a settlement notice; a block ends the wait.
        let newest = backlog.checkpoints().latest(chain).await.unwrap().unwrap();
        assert!(
            backlog
                .checkpoints()
                .confirm(chain, newest.digest())
                .await
                .unwrap()
        );
        tokio::time::sleep(TEST_BLOCK_TIME * 2 + ERROR_RESTART_DELAY).await;

        assert_eq!(
            attempts.load(Ordering::SeqCst),
            2,
            "one restart ends the wait"
        );
        assert_eq!(restarts.causes(), [RestartCause::CheckpointCap]);
        assert_eq!(lines.with("backing off before restarting").len(), 1);
        assert!(
            lines.with("chain indexer recovered").is_empty(),
            "a wait at the cap is not a stuck indexer"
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
            SharedBackoff::new(),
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
            SharedBackoff::new(),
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
            SharedBackoff::new(),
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

    /// A run that fails or stalls starts a streak, which only a new block ends: then one
    /// line says how many restarts it took and for how long nothing new came.
    #[tokio::test(start_paused = true)]
    async fn a_new_block_ends_a_streak_of_failed_and_stalled_runs() {
        enum End {
            Fail,
            Stall,
            Shutdown,
        }

        struct ScriptedIndexer(Mutex<std::collections::VecDeque<(Vec<u64>, End)>>);

        #[async_trait::async_trait]
        impl ChainIndexer for ScriptedIndexer {
            const CHAIN: Chain = Chain::Ethereum;

            async fn run(
                &self,
                events_tx: mpsc::Sender<ChainEvent>,
                cancel: CancellationToken,
            ) -> anyhow::Result<()> {
                let run = self.0.lock().expect("runs").pop_front();
                let (blocks, end) = run.expect("a run more than scripted");
                for block in blocks {
                    events_tx.send(ChainEvent::Block(block)).await.unwrap();
                }
                match end {
                    End::Fail => anyhow::bail!("boom"),
                    End::Stall => cancel.cancelled().await,
                    End::Shutdown => {}
                }
                Ok(())
            }
        }

        let (lines, _capture) = Lines::capture();

        let indexer = ScriptedIndexer(Mutex::new(
            [
                (vec![1, 2], End::Fail),
                (vec![], End::Stall),
                // Block 2 again is no recovery, block 3 is.
                (vec![2], End::Fail),
                (vec![2, 3], End::Fail),
                (vec![4], End::Shutdown),
            ]
            .into(),
        ));
        let (sign_tx, _sign_rx) = mpsc::channel(8);
        let (ctx, _cp_tx, _mesh_tx, _rpc_rx) = test_ctx(Backlog::new(), sign_tx);
        let restarts = RecordedRestarts::default();
        // Engaged throughout, so the stalled run gets a second minute.
        let gate = SharedBackoff::with_cooldowns(TEST_WATCHDOG * 60, TEST_WATCHDOG * 60);
        gate.extend_cooldown();
        run_supervised_with_watchdog(indexer, ctx, restarts.clone(), TEST_WATCHDOG, gate)
            .await
            .expect("supervisor should exit cleanly");

        assert_eq!(
            restarts.causes(),
            [
                RestartCause::Failed,
                RestartCause::Stalled,
                RestartCause::Failed,
                RestartCause::Failed
            ]
        );
        let recovered = lines.with("chain indexer recovered");
        let [first, second] = &recovered[..] else {
            panic!("expected two recoveries: {recovered:#?}");
        };
        // Backoffs of 1, 2 and 4 seconds, and the stalled run's two minutes.
        for field in ["height=3", "restarts=3", "stuck_for=127"] {
            assert!(first.contains(field), "{field}: {first}");
        }
        for field in ["height=4", "restarts=1", "stuck_for=1"] {
            assert!(second.contains(field), "{field}: {second}");
        }
        let stalled = lines.with("no block event within watchdog timeout");
        assert!(stalled[0].contains("highest_block=2"), "{stalled:?}");
        let backoffs = lines.with("backing off before restarting");
        assert_eq!(backoffs.len(), 4);
        for (line, tries) in backoffs.iter().zip([1, 2, 3, 1]) {
            assert!(line.contains(&format!("restarts={tries} ")), "{line}");
        }
    }
}
