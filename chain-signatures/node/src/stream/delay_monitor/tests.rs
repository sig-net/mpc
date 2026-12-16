use super::persistence::{MAX_CHANGED_LEGS, MonitorWriter};
use super::*;
use crate::metrics::requests::{delayed_count, request_latency_count};
use crate::storage::checkpoint_storage::CheckpointStorage;

impl DelayMonitor {
    pub(crate) fn watched_legs(&self, chain: Chain) -> usize {
        let state = self.state.lock().unwrap();
        state.watched.keys().filter(|leg| leg.0 == chain).count()
    }

    pub(crate) fn suspended_legs(&self, chain: Chain) -> usize {
        self.state.lock().unwrap().suspended[chain].len()
    }

    pub(crate) fn deadline_of(
        &self,
        chain: Chain,
        id: SignId,
        kind: RequestKind,
    ) -> Option<Instant> {
        let state = self.state.lock().unwrap();
        state
            .watched
            .get(&(chain, id, kind))
            .map(|watch| watch.deadline)
    }

    pub(crate) fn is_watched(&self, chain: Chain, id: SignId, kind: RequestKind) -> bool {
        let state = self.state.lock().unwrap();
        state.watched.contains_key(&(chain, id, kind))
    }

    /// How many legs of `chain` this monitor remembers.
    pub(crate) fn remembered_legs(&self, chain: Chain) -> usize {
        self.state.lock().unwrap().remembered[chain].len()
    }

    pub(crate) fn remembered(
        &self,
        chain: Chain,
        id: SignId,
        kind: RequestKind,
    ) -> Option<Remembered> {
        let state = self.state.lock().unwrap();
        state.remembered[chain].get(&(id, kind)).copied()
    }

    pub(crate) fn is_late(&self, chain: Chain, id: SignId, kind: RequestKind) -> bool {
        matches!(
            self.remembered(chain, id, kind),
            Some(Remembered::Delayed { .. })
        )
    }

    /// The outcomes this monitor recorded for the leg, in order.
    pub(crate) fn outcomes(&self, chain: Chain, id: SignId, kind: RequestKind) -> Vec<Outcome> {
        let state = self.state.lock().unwrap();
        let leg = (chain, id, kind);
        state
            .outcomes
            .iter()
            .filter_map(|&(l, outcome)| (l == leg).then_some(outcome))
            .collect()
    }

    /// How many legs of `chain` this monitor recorded with `outcome`.
    pub(crate) fn recorded(&self, chain: Chain, outcome: Outcome) -> usize {
        let state = self.state.lock().unwrap();
        let outcomes = state.outcomes.iter();
        outcomes
            .filter(|((c, _, _), o)| *c == chain && *o == outcome)
            .count()
    }

    fn watch_until(
        &self,
        id: SignId,
        kind: RequestKind,
        chain: Chain,
        indexed: u64,
        deadline: Instant,
    ) {
        self.register((chain, id, kind), indexed, Some(deadline), || true);
    }
}

#[tokio::test(start_paused = true)]
async fn failed_read_does_not_block_startup_or_shutdown() {
    let (monitor, writer) = recover(CheckpointStorage::failing()).await;
    let chain = Chain::Solana;
    monitor.watch_until(sign_id(1), RequestKind::Sign, chain, 0, after(10));
    settle(125_000).await;
    assert!(!monitor.ready());
    assert_eq!(monitor.watched_legs(chain), 0);
    assert_eq!(monitor.recorded(chain, Outcome::Delayed), 0);
    writer.shutdown().await;
}

async fn recover(storage: CheckpointStorage) -> (DelayMonitor, MonitorWriter) {
    DelayMonitor::recover(Backlog::persisted(storage), EnumMap::from_fn(|_| true)).await
}

fn sign_id(byte: u8) -> SignId {
    SignId::new([byte; 32])
}

fn total(chain: Chain, kind: RequestKind, status: &str) -> u64 {
    request_latency_count(chain, SignRequestStep::Total, status, kind)
}

fn after(millis: u64) -> Instant {
    Instant::now() + Duration::from_millis(millis)
}

async fn settle(millis: u64) {
    tokio::time::sleep(Duration::from_millis(millis)).await;
}

// Lifecycle tests assert this monitor's own outcomes: the metrics are process-wide, and
// tests running in parallel share them. Only `outcomes_reach_the_metrics` reads them.

/// No other test counts a NEAR `respond_bidirectional` leg, so these counts are this test's.
#[tokio::test(start_paused = true)]
async fn outcomes_reach_the_metrics() {
    let (chain, kind) = (Chain::NEAR, RequestKind::RespondBidirectional);
    let counts = || {
        (
            delayed_count(chain, kind),
            total(chain, kind, "in_time"),
            total(chain, kind, "expired"),
        )
    };
    let before = counts();
    let monitor = DelayMonitor::spawn();

    monitor.watch_until(sign_id(40), kind, chain, 0, after(20));
    monitor.watch_until(sign_id(41), kind, chain, 0, after(20));
    settle(5).await;
    monitor.responded(chain, sign_id(40), kind);
    settle(30).await;
    monitor.responded(chain, sign_id(41), kind);

    let after = counts();
    assert_eq!(
        (after.0 - before.0, after.1 - before.1, after.2 - before.2),
        (1, 1, 1)
    );
}

#[tokio::test(start_paused = true)]
async fn a_leg_past_its_deadline_counts_as_delayed_once() {
    let (chain, kind) = (Chain::Ethereum, RequestKind::Sign);
    let monitor = DelayMonitor::spawn();

    monitor.watch_until(sign_id(1), kind, chain, 0, after(20));
    settle(10).await;
    assert!(monitor.outcomes(chain, sign_id(1), kind).is_empty());
    settle(20).await;
    assert_eq!(
        monitor.outcomes(chain, sign_id(1), kind),
        [Outcome::Delayed]
    );

    // Re-admission, e.g. after a rebase, does not count it again.
    monitor.watch_until(sign_id(1), kind, chain, 0, after(0));
    settle(10).await;
    assert_eq!(
        monitor.outcomes(chain, sign_id(1), kind),
        [Outcome::Delayed]
    );
}

#[tokio::test(start_paused = true)]
async fn a_response_before_the_deadline_counts_as_in_time() {
    let (chain, kind) = (Chain::Solana, RequestKind::Sign);
    let monitor = DelayMonitor::spawn();

    monitor.watch_until(sign_id(2), kind, chain, 0, after(20));
    settle(5).await;
    monitor.responded(chain, sign_id(2), kind);
    settle(30).await;
    assert_eq!(monitor.outcomes(chain, sign_id(2), kind), [Outcome::InTime]);

    // A replayed response does not count again.
    monitor.responded(chain, sign_id(2), kind);
    settle(5).await;
    assert_eq!(monitor.outcomes(chain, sign_id(2), kind), [Outcome::InTime]);
}

#[tokio::test(start_paused = true)]
async fn a_late_response_records_its_latency_as_expired() {
    let (chain, kind) = (Chain::Canton, RequestKind::Sign);
    let monitor = DelayMonitor::spawn();

    monitor.watch_until(sign_id(3), kind, chain, 0, after(10));
    settle(20).await;
    monitor.responded(chain, sign_id(3), kind);
    monitor.responded(chain, sign_id(3), kind);
    settle(5).await;

    assert_eq!(
        monitor.outcomes(chain, sign_id(3), kind),
        [Outcome::Delayed, Outcome::Expired]
    );
}

#[tokio::test(start_paused = true)]
async fn an_answered_leg_is_forgotten() {
    let (chain, kind) = (Chain::Canton, RequestKind::SignBidirectional);
    let monitor = DelayMonitor::spawn();

    monitor.watch_until(sign_id(9), kind, chain, 0, after(10));
    settle(20).await;
    monitor.responded(chain, sign_id(9), kind);
    settle(1).await;
    assert_eq!(
        monitor.outcomes(chain, sign_id(9), kind),
        [Outcome::Delayed, Outcome::Expired]
    );

    // An answered request is never requeued, so nothing is kept to stop a recount.
    monitor.watch_until(sign_id(9), kind, chain, 0, after(0));
    settle(1).await;
    assert_eq!(
        monitor.outcomes(chain, sign_id(9), kind),
        [Outcome::Delayed, Outcome::Expired, Outcome::Delayed]
    );
}

#[tokio::test(start_paused = true)]
async fn a_leg_admitted_after_its_deadline_counts_at_once() {
    let (chain, kind) = (Chain::Hydration, RequestKind::RespondBidirectional);
    let monitor = DelayMonitor::spawn();
    settle(50).await;

    // Its deadline passed while the node was running.
    monitor.watch_until(
        sign_id(4),
        kind,
        chain,
        0,
        Instant::now() - Duration::from_millis(10),
    );
    settle(1).await;
    assert_eq!(
        monitor.outcomes(chain, sign_id(4), kind),
        [Outcome::Delayed]
    );
}

#[tokio::test(start_paused = true)]
async fn a_deadline_before_the_node_started_is_not_counted() {
    let (chain, kind) = (Chain::Midnight, RequestKind::RespondBidirectional);
    let deadline = Instant::now();
    settle(10).await;
    let monitor = DelayMonitor::spawn();

    monitor.watch_until(sign_id(5), kind, chain, 0, deadline);
    settle(10).await;
    assert!(monitor.outcomes(chain, sign_id(5), kind).is_empty());
}

#[tokio::test(start_paused = true)]
async fn each_leg_is_counted_separately() {
    let chain = Chain::Midnight;
    let (leg1, leg2) = (RequestKind::SignBidirectional, RequestKind::Sign);
    let monitor = DelayMonitor::spawn();

    monitor.watch_until(sign_id(6), leg1, chain, 0, after(20));
    monitor.watch_until(sign_id(6), leg2, chain, 0, after(20));
    monitor.responded(chain, sign_id(6), leg2);
    settle(30).await;

    assert_eq!(
        monitor.outcomes(chain, sign_id(6), leg1),
        [Outcome::Delayed]
    );
    assert_eq!(monitor.outcomes(chain, sign_id(6), leg2), [Outcome::InTime]);
}

/// A request with no indexing time, like one adopted from a peer's checkpoint, is watched
/// from now.
#[tokio::test(start_paused = true)]
async fn a_request_without_an_indexing_time_is_watched_from_now() {
    let chain = Chain::Ethereum;
    let monitor = DelayMonitor::spawn();
    let mut request = (*crate::backlog::mock::mock_sign_request(sign_id(15), chain)).clone();
    request.unix_timestamp_indexed = None;

    monitor.watch(&request);
    let deadline = monitor.deadline_of(chain, request.id, RequestKind::Sign);
    let left = deadline.expect("watched") - Instant::now();
    // Whole-second timestamps can put the deadline up to a second early.
    let budget = Duration::from_secs(chain.sli_response_budget_secs());
    assert!(
        left <= budget && left + Duration::from_secs(1) >= budget,
        "{left:?}"
    );
}

#[tokio::test(start_paused = true)]
async fn rebase_suspends_only_the_affected_chain() {
    let kind = RequestKind::SignBidirectional;
    let (rebased, kept) = (Chain::Solana, Chain::Ethereum);
    let monitor = DelayMonitor::spawn();

    monitor.watch_until(sign_id(7), kind, rebased, 0, after(20));
    monitor.watch_until(sign_id(7), kind, kept, 0, after(20));
    monitor.suspend_chain(rebased);
    settle(30).await;

    assert!(monitor.outcomes(rebased, sign_id(7), kind).is_empty());
    assert_eq!(monitor.outcomes(kept, sign_id(7), kind), [Outcome::Delayed]);

    // Re-admission resumes the saved watch, whose original deadline has passed.
    monitor.watch_until(sign_id(7), kind, rebased, 0, after(0));
    settle(1).await;
    assert_eq!(
        monitor.outcomes(rebased, sign_id(7), kind),
        [Outcome::Delayed]
    );
}

#[tokio::test(start_paused = true)]
async fn a_late_leg_is_not_recounted_after_rebase() {
    let (chain, kind) = (Chain::Ethereum, RequestKind::RespondBidirectional);
    let monitor = DelayMonitor::spawn();

    monitor.watch_until(sign_id(11), kind, chain, 0, after(10));
    settle(20).await;
    monitor.suspend_chain(chain);
    monitor.watch_until(sign_id(11), kind, chain, 0, after(0));
    settle(10).await;

    assert_eq!(
        monitor.outcomes(chain, sign_id(11), kind),
        [Outcome::Delayed]
    );
}

#[tokio::test(start_paused = true)]
async fn responses_during_rebase_use_the_original_deadline() {
    let monitor = DelayMonitor::spawn();
    let (chain, kind) = (Chain::Solana, RequestKind::Sign);
    let (on_time, late) = (sign_id(12), sign_id(13));
    monitor.watch_until(on_time, kind, chain, 0, after(100));
    monitor.watch_until(late, kind, chain, 0, after(100));
    monitor.suspend_chain(chain);

    monitor.responded(chain, on_time, kind);
    settle(200).await;
    monitor.responded(chain, late, kind);
    monitor.responded(chain, late, kind);

    assert_eq!(monitor.outcomes(chain, on_time, kind), [Outcome::InTime]);
    assert_eq!(
        monitor.outcomes(chain, late, kind),
        [Outcome::DelayedAnswered]
    );
    assert_eq!(monitor.suspended_legs(chain), 0);
    assert_eq!(monitor.remembered_legs(chain), 0);
}

#[tokio::test(start_paused = true)]
async fn a_duplicate_watch_keeps_the_first_deadline() {
    let (chain, kind) = (Chain::Solana, RequestKind::RespondBidirectional);
    let monitor = DelayMonitor::spawn();

    monitor.watch_until(sign_id(12), kind, chain, 0, after(20));
    monitor.watch_until(sign_id(12), kind, chain, 0, after(100));
    settle(30).await;

    assert_eq!(
        monitor.outcomes(chain, sign_id(12), kind),
        [Outcome::Delayed]
    );
}

/// Without the deadline task, the response itself decides at the deadline.
#[tokio::test(start_paused = true)]
async fn response_at_deadline_before_timer_runs_counts_as_late() {
    let (chain, kind) = (Chain::Tron, RequestKind::RespondBidirectional);
    let (monitor, _changed) = DelayMonitor::new();
    let id = sign_id(13);
    monitor.watch_until(id, kind, chain, 0, after(20));
    assert!(monitor.outcomes(chain, id, kind).is_empty());

    tokio::time::advance(Duration::from_millis(20)).await;
    monitor.responded(chain, id, kind);
    assert_eq!(
        monitor.outcomes(chain, id, kind),
        [Outcome::DelayedAnswered]
    );
}

fn burst_id(index: u32) -> SignId {
    let mut id = [0; 32];
    id[..4].copy_from_slice(&index.to_be_bytes());
    SignId::new(id)
}

/// More late legs than the old 8192-entry cap: two catch-ups recount none, and the oldest
/// keeps its indexing time for its eventual response.
#[tokio::test(start_paused = true)]
async fn a_late_burst_past_the_old_cap_is_not_recounted_on_catch_up() {
    const BURST: u32 = 8_193;
    let (chain, kind) = (Chain::Hydration, RequestKind::Sign);
    let monitor = DelayMonitor::spawn();
    for index in 0..BURST {
        monitor.watch_until(burst_id(index), kind, chain, 0, after(10));
    }
    settle(20).await;
    assert_eq!(monitor.recorded(chain, Outcome::Delayed), BURST as usize);

    for _ in 0..2 {
        monitor.prune_remembered(chain, &|_| true);
        for index in 0..BURST {
            monitor.watch_until(burst_id(index), kind, chain, 0, after(0));
        }
        settle(1).await;
    }
    monitor.responded(chain, burst_id(0), kind);

    assert_eq!(monitor.recorded(chain, Outcome::Delayed), BURST as usize);
    assert_eq!(monitor.recorded(chain, Outcome::Expired), 1);
    assert_eq!(
        monitor.outcomes(chain, burst_id(0), kind),
        [Outcome::Delayed, Outcome::Expired]
    );
    assert_eq!(monitor.remembered_legs(chain), BURST as usize - 1);
}

#[tokio::test(start_paused = true)]
async fn pruning_one_chain_keeps_the_late_legs_of_another() {
    let kind = RequestKind::RespondBidirectional;
    let (pruned, kept) = (Chain::Canton, Chain::Tron);
    let monitor = DelayMonitor::spawn();
    for chain in [pruned, kept] {
        monitor.watch_until(sign_id(30), kind, chain, 0, after(10));
    }
    settle(20).await;

    monitor.prune_remembered(pruned, &|_| false);
    assert_eq!(
        (
            monitor.remembered_legs(pruned),
            monitor.remembered_legs(kept)
        ),
        (0, 1)
    );

    // Watched again, only the pruned leg counts a second time.
    for chain in [pruned, kept] {
        monitor.watch_until(sign_id(30), kind, chain, 0, after(0));
    }
    let delayed = |chain| monitor.outcomes(chain, sign_id(30), kind);
    assert_eq!(delayed(pruned), [Outcome::Delayed, Outcome::Delayed]);
    assert_eq!(delayed(kept), [Outcome::Delayed]);
}

/// A rebase can rebuild a pending request at another leg, so its late leg two stays recorded
/// while the request is pending, whatever leg catch-up finds it at.
#[tokio::test(start_paused = true)]
async fn a_pending_request_keeps_its_late_leg_across_a_rebase() {
    let (chain, kind) = (Chain::Midnight, RequestKind::RespondBidirectional);
    let monitor = DelayMonitor::spawn();
    monitor.watch_until(sign_id(31), kind, chain, 0, after(10));
    settle(20).await;

    monitor.suspend_chain(chain);
    monitor.prune_remembered(chain, &|id| *id == sign_id(31));
    // The rebuilt leg two.
    monitor.watch_until(sign_id(31), kind, chain, 0, after(10));
    settle(20).await;
    monitor.responded(chain, sign_id(31), kind);

    assert_eq!(
        monitor.outcomes(chain, sign_id(31), kind),
        [Outcome::Delayed, Outcome::Expired]
    );
    assert_eq!(monitor.remembered_legs(chain), 0);
}

/// A final response before its first leg's deadline: the first leg still counts at its
/// deadline, and is not kept, as nothing will answer or watch it again.
#[tokio::test(start_paused = true)]
async fn a_first_leg_open_at_final_settlement_counts_once_and_is_not_kept() {
    let chain = Chain::Solana;
    let first = RequestKind::SignBidirectional;
    let monitor = DelayMonitor::spawn();
    monitor.watch_until(sign_id(32), first, chain, 0, after(60_000));
    settle(5_000).await;

    // Leg two was never watched here.
    monitor.responded(chain, sign_id(32), RequestKind::RespondBidirectional);
    assert!(monitor.outcomes(chain, sign_id(32), first).is_empty());
    settle(56_000).await;

    assert_eq!(
        monitor.outcomes(chain, sign_id(32), first),
        [Outcome::Delayed]
    );
    assert_eq!(monitor.remembered_legs(chain), 0);
}

/// A final settlement or a quarantine after the deadline already counted a leg drops its late
/// record without counting it again.
#[tokio::test(start_paused = true)]
async fn leaving_the_backlog_after_the_deadline_drops_the_remembered_legs() {
    let chain = Chain::Bitcoin;
    let (first, second) = (
        RequestKind::SignBidirectional,
        RequestKind::RespondBidirectional,
    );
    let monitor = DelayMonitor::spawn();
    monitor.watch_until(sign_id(33), first, chain, 0, after(10));
    for kind in [first, second] {
        monitor.watch_until(sign_id(34), kind, chain, 0, after(10));
    }
    settle(20).await;
    assert_eq!(monitor.remembered_legs(chain), 3);

    // Settled by its final response, which this node never watched.
    monitor.responded(chain, sign_id(33), second);
    // Quarantined.
    monitor.departed(chain, sign_id(34));
    settle(1).await;

    assert_eq!(monitor.remembered_legs(chain), 0);
    assert_eq!(
        monitor.outcomes(chain, sign_id(33), first),
        [Outcome::Delayed]
    );
    for kind in [first, second] {
        assert_eq!(
            monitor.outcomes(chain, sign_id(34), kind),
            [Outcome::Delayed]
        );
    }
}

#[tokio::test(start_paused = true)]
async fn a_leg_open_at_a_quarantine_counts_at_its_deadline_and_is_not_kept() {
    let (chain, kind) = (Chain::NEAR, RequestKind::SignBidirectional);
    let monitor = DelayMonitor::spawn();
    monitor.watch_until(sign_id(35), kind, chain, 0, after(20));
    settle(5).await;
    monitor.departed(chain, sign_id(35));
    settle(30).await;

    assert_eq!(
        monitor.outcomes(chain, sign_id(35), kind),
        [Outcome::Delayed]
    );
    assert_eq!(monitor.remembered_legs(chain), 0);
}

#[tokio::test(start_paused = true)]
async fn a_superseded_leg_is_not_counted() {
    let (chain, kind) = (Chain::Tron, RequestKind::SignBidirectional);
    let monitor = DelayMonitor::spawn();

    monitor.watch_until(sign_id(16), kind, chain, 0, after(20));
    settle(5).await;
    monitor.superseded(chain, sign_id(16), None);
    settle(30).await;

    assert_eq!(
        monitor.outcomes(chain, sign_id(16), kind),
        [Outcome::Superseded]
    );
    // The deadline task survived the superseded deadline: it still counts a later leg.
    monitor.watch_until(sign_id(18), kind, chain, 0, after(10));
    settle(20).await;
    assert_eq!(
        monitor.outcomes(chain, sign_id(18), kind),
        [Outcome::Delayed]
    );
}

/// Without the deadline task, superseding at the deadline still counts the leg.
#[tokio::test(start_paused = true)]
async fn superseding_at_deadline_before_timer_runs_counts_as_delayed() {
    let (chain, kind) = (Chain::Bitcoin, RequestKind::SignBidirectional);
    let (monitor, _changed) = DelayMonitor::new();
    let id = sign_id(17);
    monitor.watch_until(id, kind, chain, 0, after(20));

    tokio::time::advance(Duration::from_millis(20)).await;
    monitor.superseded(chain, id, None);
    // Counted once: the leg is no longer watched.
    monitor.superseded(chain, id, None);
    // Remembered as superseded: a catch-up does not recount it, and a signature that lands
    // later records no latency.
    monitor.watch_until(id, kind, chain, 0, after(0));
    monitor.responded(chain, id, kind);

    assert_eq!(monitor.outcomes(chain, id, kind), [Outcome::Delayed]);
    assert_eq!(
        monitor.remembered(chain, id, kind),
        Some(Remembered::Superseded { unwatched_at: None })
    );
}

/// Superseded before any watch, as when the nonce is taken between a catch-up's snapshot
/// and its registration: the stale registration does not watch it.
#[tokio::test(start_paused = true)]
async fn a_leg_superseded_before_it_is_watched_is_not_watched_later() {
    let (chain, kind) = (Chain::Hydration, RequestKind::SignBidirectional);
    let monitor = DelayMonitor::spawn();

    monitor.superseded(chain, sign_id(20), None);
    monitor.watch_until(sign_id(20), kind, chain, 0, after(10));
    settle(20).await;

    assert!(!monitor.is_watched(chain, sign_id(20), kind));
    assert!(monitor.outcomes(chain, sign_id(20), kind).is_empty());
}

/// Superseded before any watch, then registered with a deadline that had passed by the
/// supersession: it counts delayed once, as a watched leg would. One still in time when
/// superseded counts nothing, even if registered after its deadline.
#[tokio::test(start_paused = true)]
async fn a_leg_overdue_when_superseded_before_its_watch_counts_once() {
    let (chain, kind) = (Chain::Midnight, RequestKind::SignBidirectional);
    let monitor = DelayMonitor::spawn();
    settle(50).await;

    let overdue = Instant::now() - Duration::from_millis(10);
    monitor.superseded(chain, sign_id(22), None);
    monitor.watch_until(sign_id(22), kind, chain, 0, overdue);
    monitor.watch_until(sign_id(22), kind, chain, 0, overdue);
    monitor.superseded(chain, sign_id(22), None);
    monitor.responded(chain, sign_id(22), kind);
    assert_eq!(
        monitor.outcomes(chain, sign_id(22), kind),
        [Outcome::Delayed]
    );

    let in_time_then = after(10);
    monitor.superseded(chain, sign_id(23), None);
    settle(20).await;
    monitor.watch_until(sign_id(23), kind, chain, 0, in_time_then);
    assert!(!monitor.is_watched(chain, sign_id(23), kind));
    assert!(monitor.outcomes(chain, sign_id(23), kind).is_empty());
}

/// An unwatched leg superseded with its indexing time counts delayed at once if overdue, and
/// no registration counts it again. One whose deadline passed before this process started,
/// or that is still in time, is not counted.
#[tokio::test(start_paused = true)]
async fn an_unwatched_leg_superseded_with_its_indexing_time_counts_if_overdue() {
    let (chain, kind) = (Chain::Canton, RequestKind::SignBidirectional);
    let monitor = DelayMonitor::spawn();
    // Deadlines fall after this monitor started.
    settle(3_000).await;
    let budget = chain.sli_response_budget_secs();
    let now = current_unix_timestamp();

    monitor.superseded(chain, sign_id(24), Some(now - (budget + 1)));
    monitor.superseded(chain, sign_id(24), Some(now - (budget + 1)));
    monitor.watch_until(
        sign_id(24),
        kind,
        chain,
        0,
        Instant::now() - Duration::from_secs(1),
    );
    assert_eq!(
        monitor.outcomes(chain, sign_id(24), kind),
        [Outcome::Delayed]
    );

    // Before this process: the previous one was responsible for it.
    monitor.superseded(chain, sign_id(25), Some(now - (budget + 3_600)));
    // Still in time.
    monitor.superseded(chain, sign_id(26), Some(now));
    for id in [25, 26] {
        assert!(
            monitor.outcomes(chain, sign_id(id), kind).is_empty(),
            "{id}"
        );
    }
}

/// A leg the deadline task already counted, then superseded: its later signature records no
/// latency, and its request leaving forgets it.
#[tokio::test(start_paused = true)]
async fn a_delayed_leg_superseded_later_records_no_latency() {
    let (chain, kind) = (Chain::Ethereum, RequestKind::SignBidirectional);
    let monitor = DelayMonitor::spawn();
    monitor.watch_until(sign_id(21), kind, chain, 0, after(10));
    settle(20).await;

    monitor.superseded(chain, sign_id(21), None);
    monitor.watch_until(sign_id(21), kind, chain, 0, after(0));
    monitor.responded(chain, sign_id(21), kind);
    assert_eq!(
        monitor.outcomes(chain, sign_id(21), kind),
        [Outcome::Delayed]
    );

    monitor.responded(chain, sign_id(21), RequestKind::RespondBidirectional);
    assert_eq!(monitor.remembered_legs(chain), 0);
}

/// A late leg superseded after its request left the backlog counts once and is not kept.
#[tokio::test(start_paused = true)]
async fn superseding_a_released_leg_at_its_deadline_does_not_keep_it() {
    let (chain, kind) = (Chain::Canton, RequestKind::SignBidirectional);
    let (monitor, _changed) = DelayMonitor::new();
    let id = sign_id(19);
    monitor.watch_until(id, kind, chain, 0, after(20));
    monitor.departed(chain, id);

    tokio::time::advance(Duration::from_millis(20)).await;
    monitor.superseded(chain, id, None);

    assert_eq!(monitor.outcomes(chain, id, kind), [Outcome::Delayed]);
    assert_eq!(monitor.remembered_legs(chain), 0);
}

#[tokio::test(start_paused = true)]
async fn dropping_the_last_handle_releases_pending_watches() {
    let monitor = DelayMonitor::spawn();
    let state = Arc::downgrade(&monitor.state);
    monitor.watch_until(
        sign_id(14),
        RequestKind::Sign,
        Chain::Ethereum,
        0,
        after(60_000),
    );
    tokio::task::yield_now().await;
    drop(monitor);
    tokio::task::yield_now().await;
    assert!(state.upgrade().is_none());
}

#[tokio::test(start_paused = true)]
async fn rebases_prune_superseded_legs_while_decision_reads_fail() {
    let chain = Chain::Solana;
    let storage = CheckpointStorage::in_memory();
    let backlog = Backlog::persisted(storage.clone());
    let held = storage.hold_delay_decisions().await;
    let (monitor, writer) =
        DelayMonitor::recover(backlog.clone(), EnumMap::from_fn(|_| true)).await;
    for n in 0..10 {
        backlog.set_caught_up(chain, true);
        for k in 0..100 {
            let id = burst_id(100 * n + k);
            backlog
                .insert(crate::backlog::mock::mock_bidi_request(id, chain))
                .await;
            monitor.superseded(chain, id, Some(current_unix_timestamp()));
        }
        backlog.set_caught_up(chain, false);
        monitor.suspend_chain(chain);
        backlog
            .recover_by_checkpoint(&crate::backlog::Checkpoint::empty(chain))
            .await;
        backlog.set_caught_up(chain, true);
        monitor.reconcile_chain(&backlog, chain).await;
        assert!(backlog.is_empty());
    }
    let stale = monitor.remembered_legs(chain);
    drop(held);
    settle(6_000).await;
    let after = monitor.remembered_legs(chain);
    writer.shutdown().await;
    assert_eq!((stale, after), (0, 0));
}

#[tokio::test(start_paused = true)]
async fn repeated_shutdown_releases_all_timers_and_monitor_state() {
    for _ in 0..20 {
        let storage = CheckpointStorage::in_memory();
        let (monitor, writer) = recover(storage.clone()).await;
        let state = Arc::downgrade(&monitor.state);
        for k in 0..1000 {
            let id = burst_id(k);
            let chain = Chain::Solana;
            monitor.watch_until(
                id,
                RequestKind::SignBidirectional,
                chain,
                current_unix_timestamp(),
                after(2_000),
            );
            match k % 4 {
                0 => monitor.responded(chain, id, RequestKind::SignBidirectional),
                1 => monitor.departed(chain, id),
                2 => {
                    monitor.superseded(chain, id, None);
                    monitor.responded(chain, id, RequestKind::RespondBidirectional);
                }
                _ => monitor.responded(chain, id, RequestKind::RespondBidirectional),
            }
        }
        settle(3_000).await;
        assert_eq!(monitor.remembered_legs(Chain::Solana), 0);
        assert_eq!(monitor.watched_legs(Chain::Solana), 0);
        assert!(monitor.state.lock().unwrap().deadlines.is_empty());
        drop(monitor);
        writer.shutdown().await;
        assert!(state.upgrade().is_none());
    }
}

#[tokio::test(start_paused = true)]
async fn late_read_reconciles_only_pending_legs() {
    let storage = CheckpointStorage::in_memory();
    let backlog = Backlog::persisted(storage.clone());
    let (chain, kind) = (Chain::Solana, RequestKind::Sign);
    let second = RequestKind::RespondBidirectional;
    let (old, new, gone, delayed) = (sign_id(1), sign_id(2), sign_id(3), sign_id(4));
    let indexed = current_unix_timestamp() - 120;
    for leg in [
        (chain, old, second),
        (chain, delayed, kind),
        (chain, gone, second),
    ] {
        store(&storage, leg, Remembered::Delayed { indexed }).await;
    }
    let held = storage.hold_delay_decisions().await;
    let (monitor, writer) =
        DelayMonitor::recover(backlog.clone(), EnumMap::from_fn(|_| true)).await;
    backlog
        .insert(crate::backlog::mock::mock_bidi_request(old, chain))
        .await;
    backlog.set_caught_up(chain, true);
    settle(80_000).await;
    let overdue = sign_id(5);
    // Paused Tokio time does not advance the wall clock. Model both a fresh
    // request and one indexed early enough in the outage to be overdue.
    let now = current_unix_timestamp();
    for (id, at) in [
        (new, now),
        (delayed, now),
        (overdue, now - chain.sli_response_budget_secs() - 1),
    ] {
        let mut request = crate::backlog::mock::mock_sign_request(id, chain);
        Arc::make_mut(&mut request).unix_timestamp_indexed = Some(at);
        backlog.insert(request.clone()).await;
        monitor.watch(&request);
    }
    assert!(!monitor.ready());
    assert_eq!(monitor.watched_legs(chain), 0);
    assert_eq!(monitor.recorded(chain, Outcome::Delayed), 0);
    assert_eq!(storage.delay_writes(), 3);
    drop(held);
    settle(11_000).await;
    assert!(monitor.ready());
    assert!(monitor.is_late(chain, old, second));
    assert!(monitor.outcomes(chain, old, second).is_empty());
    assert!(!monitor.is_late(chain, gone, second));
    assert!(monitor.outcomes(chain, gone, second).is_empty());
    assert!(monitor.is_watched(chain, new, kind));
    assert_eq!(monitor.outcomes(chain, overdue, kind), [Outcome::Delayed]);
    monitor.responded(chain, delayed, kind);
    assert_eq!(monitor.outcomes(chain, delayed, kind), [Outcome::Expired]);
    writer.shutdown().await;
}

fn encoded(value: &impl serde::Serialize) -> Vec<u8> {
    let mut bytes = Vec::new();
    ciborium::into_writer(value, &mut bytes).unwrap();
    bytes
}

async fn store(storage: &CheckpointStorage, leg: Leg, decision: Remembered) {
    storage
        .update_delay_decisions(&[(encoded(&leg), Some(encoded(&decision)))])
        .await
        .unwrap();
}

async fn saved(storage: &CheckpointStorage) -> HashMap<Leg, Remembered> {
    storage
        .load_delay_decisions()
        .await
        .unwrap()
        .into_iter()
        .map(|(field, value)| {
            (
                ciborium::from_reader(field.as_slice()).unwrap(),
                ciborium::from_reader(value.as_slice()).unwrap(),
            )
        })
        .collect()
}

#[tokio::test(start_paused = true)]
async fn successful_active_and_departed_watches_never_write() {
    let storage = CheckpointStorage::in_memory();
    let (monitor, writer) = recover(storage.clone()).await;
    let (chain, kind) = (Chain::Solana, RequestKind::Sign);
    for n in 1..=3 {
        monitor.watch_until(sign_id(n), kind, chain, 17, after(60_000));
    }
    settle(10_000).await;
    monitor.responded(chain, sign_id(1), kind);
    monitor.departed(chain, sign_id(2));
    settle(10_000).await;
    writer.shutdown().await;
    assert_eq!(storage.delay_writes(), 0);
    let (next, writer) = recover(storage.clone()).await;
    settle(70_000).await;
    assert_eq!(next.recorded(chain, Outcome::Delayed), 0);
    assert_eq!(storage.delay_writes(), 0);
    writer.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn saved_delay_survives_reindexing_until_a_live_response() {
    let storage = CheckpointStorage::in_memory();
    let (monitor, writer) = recover(storage.clone()).await;
    let (chain, id, kind) = (Chain::Solana, sign_id(1), RequestKind::Sign);
    monitor.watch_until(id, kind, chain, 17, after(1));
    settle(5).await;
    assert_eq!(monitor.outcomes(chain, id, kind), [Outcome::Delayed]);
    assert_eq!(storage.delay_writes(), 1);
    settle(30_000).await;
    writer.shutdown().await;
    assert_eq!(storage.delay_writes(), 1);

    let backlog = Backlog::persisted(storage.clone());
    let (next, writer) = DelayMonitor::recover(backlog.clone(), EnumMap::from_fn(|_| true)).await;
    let mut request = crate::backlog::mock::mock_sign_request(id, chain);
    Arc::make_mut(&mut request).unix_timestamp_indexed = Some(current_unix_timestamp());
    backlog.insert(request).await;
    backlog.set_caught_up(chain, true);
    next.reconcile_chain(&backlog, chain).await;
    assert_eq!(
        next.remembered(chain, id, kind),
        Some(Remembered::Delayed { indexed: 17 })
    );
    assert!(!next.is_watched(chain, id, kind));
    settle(120_000).await;
    next.responded(chain, id, kind);
    writer.shutdown().await;
    assert_eq!(next.outcomes(chain, id, kind), [Outcome::Expired]);
    assert!(saved(&storage).await.is_empty());
    assert_eq!(storage.delay_writes(), 2);
}

#[tokio::test(start_paused = true)]
async fn replay_consumes_saved_delay_without_recording_latency() {
    let storage = CheckpointStorage::in_memory();
    let leg = (Chain::Solana, sign_id(1), RequestKind::Sign);
    let other = (Chain::Ethereum, sign_id(1), RequestKind::Sign);
    let delayed = Remembered::Delayed { indexed: 17 };
    for key in [leg, other] {
        store(&storage, key, delayed).await;
    }
    let (monitor, writer) = recover(storage.clone()).await;
    monitor.responded(leg.0, leg.1, leg.2);
    assert!(monitor.outcomes(leg.0, leg.1, leg.2).is_empty());
    writer.shutdown().await;
    assert_eq!(saved(&storage).await, HashMap::from([(other, delayed)]));
}

#[tokio::test(start_paused = true)]
async fn an_unconfigured_chains_decision_survives_restart_and_rescan() {
    let storage = CheckpointStorage::in_memory();
    let leg @ (chain, id, kind) = (Chain::Solana, sign_id(1), RequestKind::Sign);
    let delayed = Remembered::Delayed { indexed: 17 };
    for force_rescan in [false, true] {
        store(&storage, leg, delayed).await;
        if force_rescan {
            // A corrupt field forces the full rescan and must still be removed.
            storage
                .update_delay_decisions(&[(vec![], Some(vec![]))])
                .await
                .unwrap();
        }
        let (monitor, writer) = DelayMonitor::recover(
            Backlog::persisted(storage.clone()),
            EnumMap::from_fn(|candidate| candidate != chain),
        )
        .await;
        assert_eq!(monitor.remembered(chain, id, kind), None);
        writer.shutdown().await;
        assert_eq!(saved(&storage).await, HashMap::from([(leg, delayed)]));

        let (monitor, writer) = recover(storage.clone()).await;
        assert_eq!(monitor.remembered(chain, id, kind), Some(delayed));
        monitor.watch_until(id, kind, chain, 17, after(0));
        assert!(!monitor.is_watched(chain, id, kind));
        writer.shutdown().await;
    }
}

#[tokio::test(start_paused = true)]
async fn a_new_supersession_overrides_a_saved_delay_even_during_an_outage() {
    let storage = CheckpointStorage::in_memory();
    let leg @ (chain, id, kind) = (Chain::Solana, sign_id(1), RequestKind::SignBidirectional);
    store(&storage, leg, Remembered::Delayed { indexed: 17 }).await;
    let held = storage.hold_delay_decisions().await;
    let (monitor, writer) = recover(storage.clone()).await;
    monitor.superseded(chain, id, Some(current_unix_timestamp()));
    assert!(!monitor.ready());
    drop(held);
    settle(6_000).await;
    writer.shutdown().await;
    assert_eq!(
        saved(&storage).await,
        HashMap::from([(leg, Remembered::Superseded { unwatched_at: None })])
    );
    let (next, writer) = recover(storage.clone()).await;
    next.watch_until(id, kind, chain, 17, after(0));
    next.responded(chain, id, kind);
    assert!(next.outcomes(chain, id, kind).is_empty());
    next.responded(chain, id, RequestKind::RespondBidirectional);
    writer.shutdown().await;
    assert!(saved(&storage).await.is_empty());
}

#[tokio::test(start_paused = true)]
async fn corruption_is_isolated_to_the_bad_fields() {
    let storage = CheckpointStorage::in_memory();
    let leg = (Chain::Solana, sign_id(1), RequestKind::Sign);
    let delayed = Remembered::Delayed { indexed: 17 };
    store(&storage, leg, delayed).await;
    store(
        &storage,
        (leg.0, sign_id(2), leg.2),
        Remembered::Superseded { unwatched_at: None },
    )
    .await;
    let mut malformed = encoded(&leg);
    malformed.push(0);
    storage
        .update_delay_decisions(&[
            (malformed, Some(encoded(&delayed))),
            (encoded(&(leg.0, sign_id(3), leg.2)), Some(vec![0])),
        ])
        .await
        .unwrap();
    let (monitor, writer) = recover(storage.clone()).await;
    assert!(monitor.ready());
    assert!(monitor.is_late(leg.0, leg.1, leg.2));
    writer.shutdown().await;
    assert_eq!(saved(&storage).await, HashMap::from([(leg, delayed)]));
}

#[tokio::test(start_paused = true)]
async fn a_response_during_an_in_flight_write_removes_only_its_decision() {
    let storage = CheckpointStorage::in_memory();
    let (monitor, writer) = recover(storage.clone()).await;
    let held = storage.hold_delay_decisions().await;
    let (chain, kind) = (Chain::Solana, RequestKind::Sign);
    monitor.prune_remembered(chain, &|_| true);
    for n in 1..=2 {
        monitor.watch_until(sign_id(n), kind, chain, 17, after(0));
    }
    settle(10).await;
    assert_eq!(storage.delay_writes(), 1);
    monitor.responded(chain, sign_id(1), kind);
    drop(held);
    writer.shutdown().await;
    assert_eq!(storage.delay_writes(), 2);
    assert_eq!(
        saved(&storage).await,
        HashMap::from([(
            (chain, sign_id(2), kind),
            Remembered::Delayed { indexed: 17 }
        )])
    );
}

#[tokio::test(start_paused = true)]
async fn write_timeout_reconciles_an_unknown_outcome_with_the_latest_decisions() {
    let storage = CheckpointStorage::in_memory();
    let (monitor, writer) = recover(storage.clone()).await;
    let mut held = storage.hold_delay_decisions().await;
    let leg @ (chain, id, kind) = (Chain::Solana, sign_id(1), RequestKind::Sign);
    monitor.watch_until(id, kind, chain, 17, after(0));
    settle(6_000).await;
    assert_eq!(storage.delay_writes(), 1);
    // Model Redis having applied the command before the reply timed out.
    held.insert(encoded(&leg), encoded(&Remembered::Delayed { indexed: 17 }));
    monitor.departed(chain, id);
    monitor.watch_until(sign_id(2), kind, chain, 23, after(0));
    drop(held);
    settle(5_000).await;
    assert_eq!(
        saved(&storage).await,
        HashMap::from([(
            (chain, sign_id(2), kind),
            Remembered::Delayed { indexed: 23 }
        )])
    );
    writer.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn overflow_reconciles_deletions_without_losing_pending_decisions() {
    let storage = CheckpointStorage::in_memory();
    let chain = Chain::Solana;
    let old = (chain, sign_id(1), RequestKind::Sign);
    store(&storage, old, Remembered::Delayed { indexed: 17 }).await;
    let (monitor, writer) = recover(storage.clone()).await;
    monitor.departed(chain, old.1);
    for i in 0..=MAX_CHANGED_LEGS as u32 {
        monitor.superseded(chain, burst_id(i), None);
        monitor.departed(chain, burst_id(i));
    }
    let leg @ (_, id, kind) = (chain, sign_id(2), RequestKind::Sign);
    monitor.watch_until(id, kind, chain, 23, after(0));
    writer.shutdown().await;
    assert_eq!(
        saved(&storage).await,
        HashMap::from([(leg, Remembered::Delayed { indexed: 23 })])
    );
}

#[tokio::test(start_paused = true)]
async fn shutdown_waits_for_the_writer_then_freezes_deadlines_for_the_final_flush() {
    let storage = CheckpointStorage::in_memory();
    let (monitor, writer) = recover(storage.clone()).await;
    let held = storage.hold_delay_decisions().await;
    let (chain, kind) = (Chain::Solana, RequestKind::Sign);
    monitor.watch_until(sign_id(1), kind, chain, 17, after(0));
    settle(10).await;
    assert_eq!(storage.delay_writes(), 1);
    // The second deadline fires during the stalled write. The third would
    // fire during the final flush if the deadline task were still running.
    monitor.watch_until(sign_id(2), kind, chain, 18, after(1_000));
    monitor.watch_until(sign_id(3), kind, chain, 19, after(8_000));
    let shutdown = tokio::spawn(writer.shutdown());
    settle(8_500).await;
    assert!(!shutdown.is_finished());
    assert_eq!(monitor.recorded(chain, Outcome::Delayed), 2);
    drop(held);
    shutdown.await.unwrap();
    let decisions = saved(&storage).await;
    assert_eq!(decisions.len(), 2);
    assert_eq!(
        decisions[&(chain, sign_id(2), kind)],
        Remembered::Delayed { indexed: 18 }
    );
}

#[tokio::test(start_paused = true)]
async fn shutdown_during_failed_reads_leaves_decisions_intact() {
    let storage = CheckpointStorage::in_memory();
    let leg = (Chain::Solana, sign_id(1), RequestKind::SignBidirectional);
    let decision = Remembered::Delayed { indexed: 17 };
    store(&storage, leg, decision).await;
    let held = storage.hold_delay_decisions().await;
    let (monitor, writer) = recover(storage.clone()).await;
    monitor.superseded(leg.0, leg.1, None);
    settle(6_000).await;
    writer.shutdown().await;
    assert!(!monitor.ready());
    drop(held);
    assert_eq!(storage.delay_writes(), 1);
    assert_eq!(saved(&storage).await, HashMap::from([(leg, decision)]));
}

#[tokio::test(start_paused = true)]
async fn shutdown_can_interrupt_a_rescan_blocked_on_the_backlog() {
    let storage = CheckpointStorage::in_memory();
    let leg = (Chain::Solana, sign_id(1), RequestKind::Sign);
    let decision = Remembered::Delayed { indexed: 17 };
    store(&storage, leg, decision).await;
    let backlog = Backlog::persisted(storage.clone());
    let held = storage.hold_delay_decisions().await;
    let (monitor, writer) =
        DelayMonitor::recover(backlog.clone(), EnumMap::from_fn(|_| true)).await;
    backlog.set_caught_up(leg.0, true);
    let locked = backlog.pending(&leg.0).write().await;
    drop(held);
    settle(6_000).await;
    assert_eq!(
        monitor.state.lock().unwrap().recovery,
        Recovery::Reconciling
    );
    let other = (Chain::Ethereum, sign_id(2), RequestKind::Sign);
    monitor.watch_until(other.1, other.2, other.0, 17, after(0));
    tokio::time::timeout(Duration::from_secs(10), writer.shutdown())
        .await
        .expect("shutdown waited for a backlog lock");
    drop(locked);
    assert_eq!(
        saved(&storage).await,
        HashMap::from([(leg, decision), (other, decision)])
    );
}
