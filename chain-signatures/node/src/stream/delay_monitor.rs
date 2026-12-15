//! Counts a leg from indexing until this node observes its response or its deadline passes.

use std::collections::{BTreeSet, HashMap};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use enum_map::EnumMap;
use mpc_primitives::{Chain, ChainConfig as _, IndexedSignRequest, RequestKind, SignId};
use mpc_utils::time::{current_unix_timestamp, unix_elapsed};
use tokio::sync::watch;
use tokio::time::{Instant, sleep_until};

use crate::metrics::requests::{
    SIGN_REQUEST_DELAYED, SignRequestStep, record_request_latency_since,
};

type Leg = (Chain, SignId, RequestKind);
/// A leg within its chain's remembered legs.
type ChainLeg = (SignId, RequestKind);

/// Every leg a request can have, for releasing all of a departed request's legs.
const LEG_KINDS: [RequestKind; 3] = [
    RequestKind::Sign,
    RequestKind::SignBidirectional,
    RequestKind::RespondBidirectional,
];

#[derive(Debug)]
struct Watched {
    deadline: Instant,
    indexed: u64,
    /// Whether to remember the leg once it counts delayed. Cleared when its request leaves the
    /// backlog: it still counts at its deadline, but nothing will watch it again.
    retain_if_late: bool,
}

/// A leg no longer watched, remembered while its request is pending so that a catch-up or a
/// rebuilt leg does not watch it again.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Remembered {
    /// Counted delayed and not yet answered: its response records `expired` from this time.
    Delayed { indexed: u64 },
    /// Its nonce was taken before any signature of it was recorded, so it is owed no response,
    /// and a later response counts nothing.
    Superseded {
        /// When it was superseded, if this monitor had not yet watched or counted it: the first
        /// registration afterwards counts it delayed, once, if its deadline had passed by then.
        unwatched_at: Option<Instant>,
    },
}

/// How a watched leg ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Outcome {
    /// Answered before its deadline.
    InTime,
    /// Its deadline passed with no response.
    Delayed,
    /// Answered at or after its deadline, before the deadline task counted it.
    DelayedAnswered,
    /// Answered after it was counted as delayed.
    Expired,
    /// Superseded before its deadline: counted nowhere.
    Superseded,
}

#[derive(Debug)]
struct State {
    watched: HashMap<Leg, Watched>,
    deadlines: BTreeSet<(Instant, Leg)>,
    /// Legs no longer watched, by chain, kept while their request is pending.
    remembered: EnumMap<Chain, HashMap<ChainLeg, Remembered>>,
    #[cfg(test)]
    outcomes: Vec<(Leg, Outcome)>,
}

impl State {
    fn remember(&mut self, (chain, id, kind): Leg, remembered: Remembered) {
        self.remembered[chain].insert((id, kind), remembered);
    }

    fn forget(&mut self, (chain, id, kind): &Leg) -> Option<Remembered> {
        self.remembered[*chain].remove(&(*id, *kind))
    }

    /// The leg's request left the backlog: forget it if remembered, or let it count at its
    /// deadline without remembering it afterwards.
    fn release(&mut self, leg: &Leg) {
        self.forget(leg);
        if let Some(watch) = self.watched.get_mut(leg) {
            watch.retain_if_late = false;
        }
    }
}

/// The deadline of a request indexed at `unix_timestamp_indexed`, `None` if it
/// lies before the earliest representable instant.
fn deadline(unix_timestamp_indexed: u64, expected: Duration) -> Option<Instant> {
    let now = Instant::now();
    let elapsed = unix_elapsed(unix_timestamp_indexed);
    match expected.checked_sub(elapsed) {
        Some(left) => Some(now + left),
        None => now.checked_sub(elapsed - expected),
    }
}

/// Shared by this node's streams. The last sender dropping stops the deadline task.
#[derive(Clone, Debug)]
pub struct DelayMonitor {
    started: Instant,
    state: Arc<Mutex<State>>,
    earlier_deadline: watch::Sender<()>,
}

impl DelayMonitor {
    pub fn spawn() -> Self {
        let (monitor, changed) = Self::new();
        tokio::spawn(Self::run(Arc::clone(&monitor.state), changed));
        monitor
    }

    /// The monitor and the receiver its deadline task listens on.
    fn new() -> (Self, watch::Receiver<()>) {
        let (earlier_deadline, changed) = watch::channel(());
        let state = Arc::new(Mutex::new(State {
            watched: HashMap::new(),
            deadlines: BTreeSet::new(),
            remembered: EnumMap::default(),
            #[cfg(test)]
            outcomes: Vec::new(),
        }));
        let monitor = Self {
            started: Instant::now(),
            state,
            earlier_deadline,
        };
        (monitor, changed)
    }

    pub(crate) fn watch(&self, request: &IndexedSignRequest) {
        self.watch_if(request, || true);
    }

    /// A request adopted from a peer's checkpoint facts carries no indexing time, so its deadline
    /// counts from when catch-up watches it. An old-format body taken whole keeps the peer's.
    pub(crate) fn watch_if(&self, request: &IndexedSignRequest, enabled: impl FnOnce() -> bool) {
        let indexed = request
            .unix_timestamp_indexed
            .unwrap_or_else(current_unix_timestamp);
        let expected = Duration::from_secs(request.chain.expected_response_time_secs());
        if let Some(deadline) = deadline(indexed, expected) {
            self.register(
                (request.chain, request.id, request.request_kind()),
                indexed,
                deadline,
                enabled,
            );
        }
    }

    #[cfg(test)]
    pub(crate) fn watched_legs(&self, chain: Chain) -> usize {
        let state = self.state.lock().unwrap();
        state.watched.keys().filter(|leg| leg.0 == chain).count()
    }

    #[cfg(test)]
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

    #[cfg(test)]
    pub(crate) fn is_watched(&self, chain: Chain, id: SignId, kind: RequestKind) -> bool {
        let state = self.state.lock().unwrap();
        state.watched.contains_key(&(chain, id, kind))
    }

    /// How many legs of `chain` this monitor remembers.
    #[cfg(test)]
    pub(crate) fn remembered_legs(&self, chain: Chain) -> usize {
        self.state.lock().unwrap().remembered[chain].len()
    }

    #[cfg(test)]
    pub(crate) fn remembered(
        &self,
        chain: Chain,
        id: SignId,
        kind: RequestKind,
    ) -> Option<Remembered> {
        let state = self.state.lock().unwrap();
        state.remembered[chain].get(&(id, kind)).copied()
    }

    #[cfg(test)]
    pub(crate) fn is_late(&self, chain: Chain, id: SignId, kind: RequestKind) -> bool {
        matches!(
            self.remembered(chain, id, kind),
            Some(Remembered::Delayed { .. })
        )
    }

    /// The outcomes this monitor recorded for the leg, in order.
    #[cfg(test)]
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
    #[cfg(test)]
    pub(crate) fn recorded(&self, chain: Chain, outcome: Outcome) -> usize {
        let state = self.state.lock().unwrap();
        let outcomes = state.outcomes.iter();
        outcomes
            .filter(|((c, _, _), o)| *c == chain && *o == outcome)
            .count()
    }

    #[cfg(test)]
    fn watch_until(
        &self,
        id: SignId,
        kind: RequestKind,
        chain: Chain,
        indexed: u64,
        deadline: Instant,
    ) {
        self.register((chain, id, kind), indexed, deadline, || true);
    }

    // Check the source catch-up flag under the same lock as abort_chain: a racing
    // second leg is either registered before the abort or skipped after the flag clears.
    fn register(&self, leg: Leg, indexed: u64, deadline: Instant, enabled: impl FnOnce() -> bool) {
        let mut state = self.state.lock().unwrap();
        if !enabled() || deadline < self.started || state.watched.contains_key(&leg) {
            return;
        }
        if let Some(remembered) = state.remembered[leg.0].get_mut(&(leg.1, leg.2)) {
            // Superseded before any watch: overdue by then, it counts delayed, once.
            if let Remembered::Superseded { unwatched_at } = remembered
                && let Some(at) = unwatched_at.take()
                && deadline <= at
            {
                return finish(state, leg, indexed, Outcome::Delayed);
            }
            return;
        }
        if deadline <= Instant::now() {
            state.remember(leg, Remembered::Delayed { indexed });
            return finish(state, leg, indexed, Outcome::Delayed);
        }
        let wake = state
            .deadlines
            .first()
            .is_none_or(|(first, _)| deadline < *first);
        state.watched.insert(
            leg,
            Watched {
                deadline,
                indexed,
                retain_if_late: true,
            },
        );
        state.deadlines.insert((deadline, leg));
        if wake {
            self.earlier_deadline.send_replace(());
        }
    }

    pub(crate) fn responded(&self, chain: Chain, id: SignId, kind: RequestKind) {
        let leg = (chain, id, kind);
        let mut state = self.state.lock().unwrap();
        if kind == RequestKind::RespondBidirectional {
            // The final response removed the request, so its first leg gets no response now.
            state.release(&(chain, id, RequestKind::SignBidirectional));
        }
        let (indexed, outcome) = if let Some(watch) = state.watched.remove(&leg) {
            state.deadlines.remove(&(watch.deadline, leg));
            if Instant::now() < watch.deadline {
                (watch.indexed, Outcome::InTime)
            } else {
                (watch.indexed, Outcome::DelayedAnswered)
            }
        } else if let Some(&Remembered::Delayed { indexed }) =
            state.remembered[chain].get(&(id, kind))
        {
            state.forget(&leg);
            (indexed, Outcome::Expired)
        } else {
            // Not watched, or superseded: the response counts nothing.
            return;
        };
        finish(state, leg, indexed, outcome);
    }

    /// The request left the backlog without a response to its open legs, as a quarantine does.
    /// An open leg still counts at its deadline; none is kept once late.
    pub(crate) fn departed(&self, chain: Chain, id: SignId) {
        let mut state = self.state.lock().unwrap();
        for kind in LEG_KINDS {
            state.release(&(chain, id, kind));
        }
    }

    /// Forget the remembered legs of `chain` whose request is no longer pending, whatever its
    /// leg: a rebuilt leg of a pending request is the one already counted or superseded. Call it
    /// with the chain's backlog held, so no request arrives or leaves meanwhile.
    pub(crate) fn prune_remembered(&self, chain: Chain, is_pending: &dyn Fn(&SignId) -> bool) {
        let mut state = self.state.lock().unwrap();
        state.remembered[chain].retain(|(id, _), _| is_pending(id));
    }

    /// The first leg's nonce was taken before any signature of it was recorded, so it gets no
    /// response. Remembered, so a registration from an older view of the backlog does not
    /// watch it again. A leg whose deadline passed before supersession counts delayed once,
    /// without a latency; a later response counts nothing. An unwatched leg is judged by
    /// `indexed`, its indexing time when its source is caught up and so would have watched it,
    /// or else by the first registration that follows. Call it with the chain's backlog held,
    /// having checked the request is pending and unsigned: a departed request must not be
    /// remembered.
    pub(crate) fn superseded(&self, chain: Chain, id: SignId, indexed: Option<u64>) {
        let kind = RequestKind::SignBidirectional;
        let leg = (chain, id, kind);
        let mut state = self.state.lock().unwrap();
        let Some(watch) = state.watched.remove(&leg) else {
            match state.remembered[chain].get(&(id, kind)).copied() {
                Some(Remembered::Superseded { .. }) => return,
                // Already counted delayed: neither its response nor a registration counts now.
                Some(Remembered::Delayed { .. }) => {
                    return state.remember(leg, Remembered::Superseded { unwatched_at: None });
                }
                None => {}
            }
            let now = Instant::now();
            let expected = Duration::from_secs(chain.expected_response_time_secs());
            // Overdue already, as a watch would have counted it, unless before this process.
            let overdue = indexed.filter(|&indexed| {
                deadline(indexed, expected)
                    .is_some_and(|deadline| self.started <= deadline && deadline <= now)
            });
            if let Some(indexed) = overdue {
                state.remember(leg, Remembered::Superseded { unwatched_at: None });
                return finish(state, leg, indexed, Outcome::Delayed);
            }
            let unwatched_at = Some(now);
            return state.remember(leg, Remembered::Superseded { unwatched_at });
        };
        state.deadlines.remove(&(watch.deadline, leg));
        if watch.retain_if_late {
            state.remember(leg, Remembered::Superseded { unwatched_at: None });
        }
        let outcome = if watch.deadline <= Instant::now() {
            Outcome::Delayed
        } else {
            Outcome::Superseded
        };
        finish(state, leg, watch.indexed, outcome);
    }

    pub(crate) fn abort_chain(&self, chain: Chain) {
        let mut state = self.state.lock().unwrap();
        let State {
            watched, deadlines, ..
        } = &mut *state;
        watched.retain(|leg, watch| {
            if leg.0 != chain {
                return true;
            }
            deadlines.remove(&(watch.deadline, *leg));
            false
        });
    }

    async fn run(state: Arc<Mutex<State>>, mut changed: watch::Receiver<()>) {
        loop {
            // A catch-up burst can leave many deadlines ready in the same scheduler turn.
            tokio::task::consume_budget().await;
            let next = {
                let mut state = state.lock().unwrap();
                let next = state.deadlines.first().copied();
                if let Some((deadline, leg)) = next
                    && deadline <= Instant::now()
                {
                    state.deadlines.pop_first();
                    let watched = state
                        .watched
                        .remove(&leg)
                        .expect("queued deadline has a watch");
                    if watched.retain_if_late {
                        state.remember(
                            leg,
                            Remembered::Delayed {
                                indexed: watched.indexed,
                            },
                        );
                    }
                    finish(state, leg, watched.indexed, Outcome::Delayed);
                    continue;
                }
                next
            };
            if let Some((deadline, _)) = next {
                tokio::select! {
                    _ = sleep_until(deadline) => continue,
                    changed = changed.changed() => if changed.is_err() { break; }
                }
            } else if changed.changed().await.is_err() {
                break;
            }
        }
    }
}

/// Release the lock, then count the leg's outcome.
fn finish(state: MutexGuard<'_, State>, leg: Leg, indexed: u64, outcome: Outcome) {
    #[cfg(test)]
    let state = {
        let mut state = state;
        state.outcomes.push((leg, outcome));
        state
    };
    drop(state);

    let (chain, sign_id, kind) = leg;
    if matches!(outcome, Outcome::Delayed | Outcome::DelayedAnswered) {
        tracing::warn!(
            ?sign_id,
            ?chain,
            kind = kind.as_str(),
            elapsed_secs = unix_elapsed(indexed).as_secs(),
            "signature request delayed beyond expected response time"
        );
        SIGN_REQUEST_DELAYED
            .with_label_values(&[chain.as_str(), kind.as_str()])
            .inc();
    }
    let status = match outcome {
        Outcome::InTime => "in_time",
        Outcome::DelayedAnswered | Outcome::Expired => "expired",
        Outcome::Delayed | Outcome::Superseded => return,
    };
    record_request_latency_since(chain, SignRequestStep::Total, status, kind, indexed);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::metrics::requests::{delayed_count, request_latency_count};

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
        let budget = Duration::from_secs(chain.expected_response_time_secs());
        assert!(
            left <= budget && left + Duration::from_secs(1) >= budget,
            "{left:?}"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn aborting_a_chain_drops_its_watches_uncounted() {
        let kind = RequestKind::SignBidirectional;
        let (aborted, kept) = (Chain::Solana, Chain::Ethereum);
        let monitor = DelayMonitor::spawn();

        monitor.watch_until(sign_id(7), kind, aborted, 0, after(20));
        monitor.watch_until(sign_id(7), kind, kept, 0, after(20));
        monitor.abort_chain(aborted);
        settle(30).await;

        assert!(monitor.outcomes(aborted, sign_id(7), kind).is_empty());
        assert_eq!(monitor.outcomes(kept, sign_id(7), kind), [Outcome::Delayed]);

        // Re-admitted after the rebase, it is watched again.
        monitor.watch_until(sign_id(7), kind, aborted, 0, after(0));
        settle(1).await;
        assert_eq!(
            monitor.outcomes(aborted, sign_id(7), kind),
            [Outcome::Delayed]
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_late_leg_is_not_recounted_after_its_chain_is_aborted() {
        let (chain, kind) = (Chain::Ethereum, RequestKind::RespondBidirectional);
        let monitor = DelayMonitor::spawn();

        monitor.watch_until(sign_id(11), kind, chain, 0, after(10));
        settle(20).await;
        monitor.abort_chain(chain);
        monitor.watch_until(sign_id(11), kind, chain, 0, after(0));
        settle(10).await;

        assert_eq!(
            monitor.outcomes(chain, sign_id(11), kind),
            [Outcome::Delayed]
        );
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

        monitor.abort_chain(chain);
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
        let budget = chain.expected_response_time_secs();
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
}
