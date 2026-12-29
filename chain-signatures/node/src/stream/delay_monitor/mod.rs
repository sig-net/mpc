//! Counts each response leg from indexing to a verified response or its deadline.
//! Timers live in this process. Only delayed and superseded legs survive a restart.
//! Until those decisions load, signing continues and the monitor skips observations.

mod persistence;
#[cfg(test)]
mod tests;

use std::collections::{BTreeSet, HashMap};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use enum_map::EnumMap;
use mpc_primitives::{Chain, ChainConfig as _, IndexedSignRequest, RequestKind, SignId};
use mpc_utils::time::{current_unix_timestamp, unix_elapsed};
use tokio::sync::watch;
use tokio::time::{Instant, sleep_until};

use crate::backlog::Backlog;
use crate::metrics::requests::{
    SIGN_REQUEST_DELAYED, SignRequestStep, record_request_latency_since,
};

use persistence::Changes;

type Leg = (Chain, SignId, RequestKind);
/// A leg within its chain's remembered legs.
type ChainLeg = (SignId, RequestKind);

/// Every leg a request can have, for releasing all of a departed request's legs.
const LEG_KINDS: [RequestKind; 3] = [
    RequestKind::Sign,
    RequestKind::SignBidirectional,
    RequestKind::RespondBidirectional,
];

#[derive(Debug, Clone, Copy)]
struct Watched {
    deadline: Instant,
    indexed: u64,
    /// Whether to remember the leg once it counts delayed. Cleared when its request leaves the
    /// backlog. It still counts at its deadline, but nothing will watch it again.
    retain_if_late: bool,
}

/// A leg no longer watched, remembered while its request is pending so that a catch-up or a
/// rebuilt leg does not watch it again.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub(crate) enum Remembered {
    /// A later response records `expired` from the original indexing time.
    Delayed { indexed: u64 },
    /// Its nonce was taken before any signature of it was recorded, so it is owed no response,
    /// and a later response counts nothing.
    Superseded {
        /// A supersession can race registration. Compare the deadline with
        /// this process-local instant once, when the watch arrives.
        #[serde(skip)]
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
    /// Superseded before its deadline and excluded from the SLI.
    Superseded,
}

#[derive(Debug, PartialEq, Eq)]
enum Recovery {
    WaitingForDecisions,
    Reconciling,
    Ready,
}

#[derive(Debug)]
struct State {
    recovery: Recovery,
    changes: Changes,
    /// A response replayed before initial catch-up consumes a saved delay silently.
    replaying: EnumMap<Chain, bool>,
    /// An in-process rebase can keep the exact monotonic deadline.
    suspended: EnumMap<Chain, HashMap<ChainLeg, Watched>>,
    watched: HashMap<Leg, Watched>,
    deadlines: BTreeSet<(Instant, Leg)>,
    /// Legs no longer watched, by chain, kept while their request is pending.
    remembered: EnumMap<Chain, HashMap<ChainLeg, Remembered>>,
    #[cfg(test)]
    outcomes: Vec<(Leg, Outcome)>,
}

impl State {
    fn remember(&mut self, leg @ (chain, id, kind): Leg, remembered: Remembered) {
        self.remembered[chain].insert((id, kind), remembered);
        self.changes.mark(leg);
    }

    fn forget(&mut self, leg @ (chain, id, kind): Leg) {
        if self.remembered[chain].remove(&(id, kind)).is_some() {
            self.changes.mark(leg);
        }
    }

    fn remove_watch(&mut self, leg: &Leg) -> Option<Watched> {
        let watch = self.watched.remove(leg)?;
        self.deadlines.remove(&(watch.deadline, *leg));
        Some(watch)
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
            recovery: Recovery::Ready,
            changes: Changes::default(),
            replaying: EnumMap::default(),
            suspended: EnumMap::default(),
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

    /// A peer checkpoint can lack an indexing time. Start that watch at catch-up.
    pub(crate) fn watch_if(&self, request: &IndexedSignRequest, enabled: impl FnOnce() -> bool) {
        let indexed = request
            .unix_timestamp_indexed
            .unwrap_or_else(current_unix_timestamp);
        let expected = Duration::from_secs(request.chain.sli_response_budget_secs());
        self.register(
            (request.chain, request.id, request.request_kind()),
            indexed,
            deadline(indexed, expected),
            enabled,
        );
    }

    // Check the source flag under the same lock as suspend_chain so a racing
    // second leg is either suspended with the others or skipped after the flag clears.
    fn register(
        &self,
        leg: Leg,
        indexed: u64,
        due: Option<Instant>,
        enabled: impl FnOnce() -> bool,
    ) {
        let mut state = self.state.lock().unwrap();
        if state.recovery == Recovery::WaitingForDecisions
            || !enabled()
            || state.watched.contains_key(&leg)
        {
            return;
        }
        let (indexed, deadline) = match state.suspended[leg.0].remove(&(leg.1, leg.2)) {
            Some(watch) => (watch.indexed, watch.deadline),
            None => {
                let Some(deadline) = due.filter(|&deadline| deadline >= self.started) else {
                    return;
                };
                (indexed, deadline)
            }
        };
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
            finish(state, leg, indexed, Outcome::Delayed);
        } else {
            self.schedule(
                &mut state,
                leg,
                Watched {
                    indexed,
                    deadline,
                    retain_if_late: true,
                },
            );
        }
    }

    fn schedule(&self, state: &mut State, leg: Leg, watch: Watched) {
        let deadline = watch.deadline;
        let wake = state
            .deadlines
            .first()
            .is_none_or(|(first, _)| deadline < *first);
        state.watched.insert(leg, watch);
        state.deadlines.insert((deadline, leg));
        if wake {
            self.earlier_deadline.send_replace(());
        }
    }

    /// Recovery includes the rescan of sources that already caught up.
    pub(crate) fn ready(&self) -> bool {
        self.state.lock().unwrap().recovery == Recovery::Ready
    }

    /// Whichever finishes last, decision load or source catch-up, registers
    /// the pending batch. Hold the backlog read guard so a completed leg
    /// cannot be reinstalled from a stale view.
    pub(crate) async fn reconcile_chain(&self, backlog: &Backlog, chain: Chain) {
        if !backlog.is_caught_up(chain) {
            return;
        }
        let pending = backlog.pending(&chain).read().await;
        let live = || backlog.is_caught_up(chain);
        if !live() {
            return;
        }
        // Rebases can remove superseded requests even during a Redis outage.
        if !self.prune_remembered(chain, &|id| pending.contains(id)) {
            return;
        }
        for request in pending.unanswered_legs().filter(|r| super::ops::signs(r)) {
            self.watch_if(request, live);
        }
        // Only an in-process rebase has suspended watches. A second leg can
        // still be absent until the target chain replays its execution.
        let mut state = self.state.lock().unwrap();
        if live() {
            for ((id, kind), watch) in std::mem::take(&mut state.suspended[chain]) {
                if kind == RequestKind::RespondBidirectional {
                    self.schedule(&mut state, (chain, id, kind), watch);
                }
            }
        }
    }

    /// Keep an unanswered timer until its deadline or process exit.
    fn release(&self, state: &mut State, leg: Leg) {
        state.forget(leg);
        if let Some(mut watch) = state.suspended[leg.0].remove(&(leg.1, leg.2)) {
            watch.retain_if_late = false;
            self.schedule(state, leg, watch);
        } else if let Some(watch) = state.watched.get_mut(&leg) {
            watch.retain_if_late = false;
        }
    }

    pub(crate) fn responded(&self, chain: Chain, id: SignId, kind: RequestKind) {
        let leg = (chain, id, kind);
        let mut state = self.state.lock().unwrap();
        if kind == RequestKind::RespondBidirectional {
            // The final response removed the request, so its first leg gets no response now.
            self.release(&mut state, (chain, id, RequestKind::SignBidirectional));
        }
        let watch = state
            .remove_watch(&leg)
            .or_else(|| state.suspended[chain].remove(&(id, kind)));
        let (indexed, outcome) = if let Some(watch) = watch {
            if Instant::now() < watch.deadline {
                (watch.indexed, Outcome::InTime)
            } else {
                (watch.indexed, Outcome::DelayedAnswered)
            }
        } else if let Some(&Remembered::Delayed { indexed }) =
            state.remembered[chain].get(&(id, kind))
        {
            state.forget(leg);
            if state.replaying[chain] {
                return;
            }
            (indexed, Outcome::Expired)
        } else {
            return;
        };
        finish(state, leg, indexed, outcome);
    }

    /// The request left the backlog without a response to its open legs, as a quarantine does.
    /// Known watches expire at their deadlines and are then discarded.
    pub(crate) fn departed(&self, chain: Chain, id: SignId) {
        let mut state = self.state.lock().unwrap();
        for kind in LEG_KINDS {
            self.release(&mut state, (chain, id, kind));
        }
    }

    /// With the backlog held, prune by request ID so a pending request can rebuild a leg.
    fn prune_remembered(&self, chain: Chain, is_pending: &dyn Fn(&SignId) -> bool) -> bool {
        let mut state = self.state.lock().unwrap();
        let State {
            remembered,
            changes,
            ..
        } = &mut *state;
        remembered[chain].retain(|&(id, kind), _| {
            if is_pending(&id) {
                return true;
            }
            changes.mark((chain, id, kind));
            false
        });
        state.suspended[chain].retain(|(id, _), _| is_pending(id));
        state.replaying[chain] = false;
        state.recovery != Recovery::WaitingForDecisions
    }

    /// A nonce taken before signing ends the first leg. Count it only if it
    /// was already overdue. A live source supplies its indexing time.
    /// Replay makes no observation.
    /// The caller holds the backlog read guard and checks the leg is unsigned.
    pub(crate) fn superseded(&self, chain: Chain, id: SignId, indexed: Option<u64>) {
        let kind = RequestKind::SignBidirectional;
        let leg = (chain, id, kind);
        let mut state = self.state.lock().unwrap();
        let superseded = Remembered::Superseded { unwatched_at: None };
        if matches!(
            state.remembered[chain].get(&(id, kind)),
            Some(Remembered::Superseded { .. })
        ) {
            return;
        }
        // While paused, record the decision without guessing at the deadline.
        // A previously counted delay also needs no further observation.
        if state.recovery == Recovery::WaitingForDecisions
            || state.remembered[chain].contains_key(&(id, kind))
        {
            return state.remember(leg, superseded);
        }
        let Some(watch) = state.remove_watch(&leg) else {
            if let Some(watch) = state.suspended[chain].remove(&(id, kind)) {
                state.remember(leg, superseded);
                if indexed.is_some() && watch.deadline <= Instant::now() {
                    finish(state, leg, watch.indexed, Outcome::Delayed);
                }
                return;
            }
            let now = Instant::now();
            let expected = Duration::from_secs(chain.sli_response_budget_secs());
            // Overdue already, as a watch would have counted it, unless before this process.
            let overdue = indexed.filter(|&indexed| {
                deadline(indexed, expected)
                    .is_some_and(|deadline| self.started <= deadline && deadline <= now)
            });
            if let Some(indexed) = overdue {
                state.remember(leg, superseded);
                return finish(state, leg, indexed, Outcome::Delayed);
            }
            let unwatched_at = Some(now);
            return state.remember(leg, Remembered::Superseded { unwatched_at });
        };
        if watch.retain_if_late {
            state.remember(leg, superseded);
        }
        let outcome = if watch.deadline <= Instant::now() {
            Outcome::Delayed
        } else {
            Outcome::Superseded
        };
        finish(state, leg, watch.indexed, outcome);
    }

    pub(crate) fn suspend_chain(&self, chain: Chain) {
        let mut state = self.state.lock().unwrap();
        // Suspend active watches until the replacement backlog catches up.
        let State {
            watched,
            deadlines,
            suspended,
            ..
        } = &mut *state;
        watched.retain(|leg, watch| {
            if leg.0 != chain || !watch.retain_if_late {
                return true;
            }
            deadlines.remove(&(watch.deadline, *leg));
            suspended[chain].insert((leg.1, leg.2), *watch);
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
                    let watched = state
                        .remove_watch(&leg)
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
    emit(leg, indexed, outcome);
}

fn emit(leg: Leg, indexed: u64, outcome: Outcome) {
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
