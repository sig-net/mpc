use cait_sith::protocol::Participant;
use serde::{Deserialize, Serialize};

use std::collections::hash_map::Entry;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt;
use std::hash::Hash;
use std::time::{Duration, Instant};

pub type ProposerId = Participant;

/// How long a triple or presignature proposer gathers accepts before it starts
/// with whoever accepted, or gives up below threshold.
pub const POSIT_TIMEOUT: Duration = Duration::from_secs(10);

/// Extra time a deliberator waits on top of [`POSIT_TIMEOUT`] for the
/// proposer's Start. See [`Posits::expire_and_start`].
pub const POSIT_DELIBERATOR_EXTRA_TIME: Duration = Duration::from_secs(2);

/// How often triple and presignature generators expire posits.
pub const POSIT_EXPIRATION_INTERVAL: Duration = Duration::from_secs(1);

/// How often triple and presignature generators try to top up their stock.
pub const STOCKPILE_INTERVAL: Duration = Duration::from_millis(100);

/// Shortest gap between two "not enough active participants" warnings.
pub const INACTIVE_WARN_INTERVAL: Duration = Duration::from_secs(60);

#[derive(Debug)]
pub enum Positor<T> {
    Proposer(ProposerId, T),
    Deliberator(ProposerId),
}

impl<T> Positor<T> {
    pub fn is_proposer(&self) -> bool {
        matches!(self, Positor::Proposer(_, _))
    }

    pub fn id(&self) -> ProposerId {
        match self {
            Positor::Proposer(id, _) => *id,
            Positor::Deliberator(id) => *id,
        }
    }
}

impl<S> Positor<PositCounter<S>> {
    #[cfg(feature = "debug-page")]
    pub fn render_debug(&self, threshold: usize) -> maud::Markup {
        match self {
            Positor::Proposer(_id, counter) => {
                let display = format!(
                    "Proposer accepted={}/{}, rejected={}",
                    counter.accepts.len(),
                    threshold,
                    counter.rejects.len()
                );
                maud::html!((display))
            }
            Positor::Deliberator(_id) => maud::html!("Deliberator"),
        }
    }
}

/// All actions that can be taken when a new posit is introduced for a protocol.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum PositAction {
    Propose,
    Start(Vec<Participant>),
    Accept,
    RejectWithReason(PositRejectReason),
}

#[derive(Debug, PartialEq, Serialize, Deserialize, Clone, Copy, Hash)]
pub enum PositRejectReason {
    /// The node is already participating in a generation, or has already
    /// finished generation.
    AlreadyGenerating,
    /// The node cannot participate because it doesn't have the required
    /// artifact.
    MissingArtifact,
    /// The posit message is invalid, usually because of bad timing leading to
    /// round / proposer mismatches.
    InvalidRequest,
    /// The message's round is behind the rejector's current round, which is
    /// carried in the payload so the sender can catch up in one bump.
    StaleRound(usize),
    /// The pool holds more of this artifact than the network's floors need.
    Overstocked,
    /// The deliberator runs or has accepted more generations than the
    /// network's cap allows.
    Saturated,
}

impl PositAction {
    pub fn is_accept(&self) -> bool {
        matches!(self, PositAction::Accept)
    }
}

#[derive(Debug)]
pub enum PositInternalAction<S> {
    StartProtocol(Vec<Participant>, Positor<S>),
    Reply(PositAction),
    Abort,
    None,
}

/// A counter for a posit. This is used to track the participants that have
/// accepted or rejected the posit alongside storing an intermediary state for
/// the protocol that the proposer needs to keep track of.
pub struct PositCounter<S> {
    participants: HashSet<Participant>,
    accepts: HashSet<Participant>,
    /// Who rejected and why; kept ordered so logs render deterministically.
    rejects: BTreeMap<Participant, PositRejectReason>,
    store: S,
}

impl<S> PositCounter<S> {
    /// Count votes for a posit `me` proposes to `participants`. `me` counts
    /// as accepted.
    pub fn new(me: Participant, participants: &[Participant], store: S) -> Self {
        let mut accepts = HashSet::new();
        accepts.insert(me);
        Self {
            participants: participants.iter().copied().collect(),
            accepts,
            rejects: BTreeMap::new(),
            store,
        }
    }

    pub fn accepts(&self) -> &HashSet<Participant> {
        &self.accepts
    }

    pub fn rejects(&self) -> &BTreeMap<Participant, PositRejectReason> {
        &self.rejects
    }

    pub fn into_accepts(self) -> Vec<Participant> {
        self.accepts.into_iter().collect()
    }

    pub fn enough_accepts(&self, threshold: usize) -> bool {
        self.accepts.len() >= threshold
    }

    pub fn enough_rejects(&self, threshold: usize) -> bool {
        self.rejects.len() > self.participants.len() - threshold
    }

    pub fn meets_totality(&self) -> bool {
        self.accepts.len() + self.rejects.len() == self.participants.len()
    }

    /// Peers whose reject says they never stored the artifact, which is proof
    /// our holder list for it is stale. Ordered by participant.
    pub fn missing_artifact_rejectors(&self) -> impl Iterator<Item = Participant> + '_ {
        self.rejects
            .iter()
            .filter(|(_, reason)| matches!(reason, PositRejectReason::MissingArtifact))
            .map(|(peer, _)| *peer)
    }

    /// Record `from`'s vote, where a REJECT overrides any ACCEPT. `None` when `from`
    /// is not a participant or the action is not a vote; otherwise whether it counted.
    pub fn process_action(&mut self, from: Participant, action: &PositAction) -> Option<bool> {
        if !self.participants.contains(&from) {
            return None;
        }
        match action {
            PositAction::Accept => {
                Some(!self.rejects.contains_key(&from) && self.accepts.insert(from))
            }
            PositAction::RejectWithReason(reason) => {
                self.accepts.remove(&from);
                Some(self.rejects.insert(from, *reason).is_none())
            }
            _ => None,
        }
    }
}

/// A collection of posits that are being proposed. This is used to track
/// the posits that are being proposed and the participants that have
/// accepted them.
pub struct Posits<Id, S> {
    me: Participant,

    /// The posits that either our node proposed or that we are a part of.
    posits: HashMap<Id, (Positor<PositCounter<S>>, Instant)>,
}

impl<Id: Copy + Hash + Eq + fmt::Debug, S> Posits<Id, S> {
    pub fn new(me: Participant) -> Self {
        Self {
            me,
            posits: HashMap::new(),
        }
    }

    /// Returns false if there was already an ongoing proposal.
    ///
    /// The return value is only for tests.
    pub fn propose(&mut self, id: Id, store: S, participants: &[Participant]) -> bool {
        let entry = match self.posits.entry(id) {
            Entry::Vacant(entry) => entry,
            Entry::Occupied(_) => {
                tracing::warn!(?id, "PROPOSE protocol already in progress");
                return false;
            }
        };

        let positor = Positor::Proposer(self.me, PositCounter::new(self.me, participants, store));
        let timestamp = Instant::now();
        entry.insert((positor, timestamp));
        true
    }

    /// Act on the posit action. This will map the action received to a corresponding
    /// action to be sent back to the proposer. This will return a series of internal
    /// actions the node should take.
    pub fn act(
        &mut self,
        id: Id,
        from: Participant,
        threshold: usize,
        action: &PositAction,
    ) -> PositInternalAction<S> {
        // Callers check storage only before answering a PROPOSE. A START finds an entry only
        // if its PROPOSE passed, and generation start refuses a running or stored id. ACCEPT
        // and REJECT are never answered to prevent ping-pong between nodes.

        match action {
            PositAction::Propose => {
                // We have no information about this posit, so we can just accept it.
                let Some((positor, timestamp)) = self.posits.get_mut(&id) else {
                    self.posits
                        .insert(id, (Positor::Deliberator(from), Instant::now()));
                    return PositInternalAction::Reply(PositAction::Accept);
                };

                // Checks:
                // 1. We are not the proposer.
                // 2. Somebody else hasn't also proposed the protocol.
                let proposer = positor.id();
                if positor.is_proposer() {
                    tracing::warn!(?id, ?from, "received INIT on protocol we already proposed");
                    PositInternalAction::Reply(PositAction::RejectWithReason(
                        PositRejectReason::InvalidRequest,
                    ))
                } else if proposer != from {
                    tracing::warn!(
                        ?id,
                        ?from,
                        ?proposer,
                        "received INIT on conflicting proposer"
                    );
                    PositInternalAction::Reply(PositAction::RejectWithReason(
                        PositRejectReason::InvalidRequest,
                    ))
                } else {
                    // A repeated PROPOSE is a new attempt by the same proposer, whose
                    // START can come up to a full posit timeout from now.
                    *timestamp = Instant::now();
                    PositInternalAction::Reply(PositAction::Accept)
                }
            }
            PositAction::Start(participants) => {
                // Checks:
                // 1. We are a participant in the protocol.
                // 2. We are not the proposer.
                // 3. The proposer is the one that started the protocol.

                if !participants.contains(&self.me) {
                    tracing::warn!(
                        ?id,
                        ?from,
                        "received START on protocol we are not a part of"
                    );
                    return PositInternalAction::Reply(PositAction::RejectWithReason(
                        PositRejectReason::InvalidRequest,
                    ));
                }

                if let Some((positor, timestamp)) = self.posits.remove(&id) {
                    let proposer = positor.id();
                    if positor.is_proposer() {
                        tracing::warn!(
                            ?id,
                            ?from,
                            "received START on protocol we already proposed"
                        );
                        self.posits.insert(id, (positor, timestamp));
                        return PositInternalAction::Reply(PositAction::RejectWithReason(
                            PositRejectReason::InvalidRequest,
                        ));
                    } else if proposer != from {
                        tracing::warn!(
                            ?id,
                            ?from,
                            ?proposer,
                            "received START on conflicting proposer"
                        );
                        self.posits.insert(id, (positor, timestamp));
                        return PositInternalAction::Reply(PositAction::RejectWithReason(
                            PositRejectReason::InvalidRequest,
                        ));
                    }
                } else {
                    tracing::warn!(?id, ?from, "received START on protocol we have no info for");
                    return PositInternalAction::Reply(PositAction::RejectWithReason(
                        PositRejectReason::InvalidRequest,
                    ));
                }

                PositInternalAction::StartProtocol(
                    participants.to_vec(),
                    Positor::Deliberator(from),
                )
            }
            PositAction::Accept | PositAction::RejectWithReason(_) => {
                let mut entry = match self.posits.entry(id) {
                    Entry::Occupied(entry) => entry,
                    Entry::Vacant(_) => {
                        tracing::warn!(
                            ?id,
                            ?from,
                            ?action,
                            "received ACCEPT/REJECT on protocol we have no info for",
                        );
                        return PositInternalAction::None;
                    }
                };

                let (Positor::Proposer(_, counter), _) = entry.get_mut() else {
                    tracing::warn!(
                        ?id,
                        ?from,
                        ?action,
                        "received ACCEPT/REJECT on protocol we are not proposer for",
                    );
                    return PositInternalAction::None;
                };

                let was_out_of_reach = counter.enough_rejects(threshold);
                match counter.process_action(from, action) {
                    None => {
                        tracing::warn!(
                            ?id,
                            ?from,
                            ?action,
                            "received ACCEPT/REJECT from participant not in protocol",
                        );
                        return PositInternalAction::None;
                    }
                    Some(true) => tracing::info!(?id, ?from, ?action, "posit vote processed"),
                    Some(false) => {
                        tracing::warn!(?id, ?from, ?action, "posit vote duplicate ignored")
                    }
                }

                // Out of reach: keep the posit until it expires, so its slot keeps
                // bounding how often the owner proposes.
                if counter.enough_rejects(threshold) {
                    if !was_out_of_reach {
                        tracing::warn!(
                            ?id,
                            ?counter.accepts,
                            ?counter.rejects,
                            "posit out of reach, holding until expiry",
                        );
                    }
                    return PositInternalAction::None;
                }

                if !counter.meets_totality() {
                    return PositInternalAction::None;
                }

                tracing::info!(?id, ?counter.accepts, ?counter.rejects, "received enough ACCEPTs, starting protocol");
                let (Positor::Proposer(_, counter), _) = entry.remove() else {
                    unreachable!("we already checked that we are the proposer");
                };
                let participants = counter.accepts.into_iter().collect();
                PositInternalAction::StartProtocol(
                    participants,
                    Positor::Proposer(self.me, counter.store),
                )
            }
        }
    }

    #[cfg(feature = "debug-page")]
    pub fn render_debug(&self, threshold: usize) -> maud::Markup {
        let posits = self
            .posits
            .iter()
            .map(|(id, (positor, _))| (format!("{id:?}"), positor.render_debug(threshold)));

        maud::html! {
            .posits {
                @for (id, posit) in posits {
                    .id {
                        (id)
                    }
                    .posit {
                        (posit)
                    }
                }
            }
        }
    }

    pub fn len(&self) -> usize {
        self.posits.len()
    }

    /// Whether `id` has an open posit, proposed by us or accepted from a peer.
    pub fn contains(&self, id: &Id) -> bool {
        self.posits.contains_key(id)
    }

    pub fn len_proposed(&self) -> usize {
        self.posits
            .values()
            .filter(|(positor, _)| positor.is_proposer())
            .count()
    }

    pub fn is_empty(&self) -> bool {
        self.posits.is_empty()
    }

    pub fn remove(&mut self, id: &Id) -> bool {
        self.posits.remove(id).is_some()
    }

    /// Expire and start protocols on enough accepted votes. Abort protocols action will be returned
    /// if the posit has expired.
    ///
    /// Note on `deliberator_extra_time`:
    ///   Deliberators need to wait longer than the proposer, otherwise
    ///   they have a high chance of aborting just when the proposer
    ///   decides to move forward.
    ///   Once Ts and Ps are generated with a single task, the same way
    ///   signatures are handled, this should be replaced with a round-based
    ///   message buffer.
    pub fn expire_and_start(
        &mut self,
        threshold: usize,
        timeout: Duration,
        deliberator_extra_time: Duration,
    ) -> Vec<(Id, PositInternalAction<S>)> {
        let mut expired = Vec::new();
        for (id, (positor, timestamp)) in &self.posits {
            let final_timeout = if positor.is_proposer() {
                timeout
            } else {
                timeout + deliberator_extra_time
            };
            if timestamp.elapsed() > final_timeout {
                expired.push(*id);
            }
        }

        let mut expired_proposers = Vec::new();
        let mut expired_deliberators = Vec::new();
        let mut expired_and_accepted = Vec::new();
        let mut actions = Vec::new();
        for id in &expired {
            let Some((positor, _)) = self.posits.remove(id) else {
                continue;
            };
            let Positor::Proposer(_, counter) = positor else {
                expired_deliberators.push(*id);
                continue;
            };
            if counter.enough_accepts(threshold) {
                expired_and_accepted.push(*id);
                actions.push((
                    *id,
                    PositInternalAction::StartProtocol(
                        counter.accepts.into_iter().collect(),
                        Positor::Proposer(self.me, counter.store),
                    ),
                ));
            } else {
                expired_proposers.push(*id);
                actions.push((*id, PositInternalAction::Abort));
            }
        }

        if expired_proposers.len() + expired_deliberators.len() + expired_and_accepted.len() > 0 {
            tracing::info!(
                ?expired_deliberators,
                ?expired_proposers,
                ?expired_and_accepted,
                total_expired = expired_proposers.len()
                    + expired_deliberators.len()
                    + expired_and_accepted.len(),
                "expiring posits"
            );
        }
        actions
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cait_sith::protocol::Participant;

    type Id = u64;

    #[test]
    fn test_posits_non_proposer() {
        let threshold = 2;
        let participants = vec![
            Participant::from(0),
            Participant::from(1),
            Participant::from(2),
        ];
        let mut posits0 = Posits::<Id, ()>::new(Participant::from(0));
        let mut posits1 = Posits::<Id, ()>::new(Participant::from(1));
        let mut posits3 = Posits::<Id, ()>::new(Participant::from(3));

        // Node0 propose a new posit 101
        let id = 101;
        let correct_proposer = Participant::from(0);
        let incorrect_proposer = Participant::from(1);
        let ok = posits0.propose(id, (), &participants);
        assert!(ok);

        // propose: act on posit with correct proposer should be accepted
        let action = posits1.act(id, correct_proposer, threshold, &PositAction::Propose);
        assert!(matches!(
            action,
            PositInternalAction::Reply(PositAction::Accept)
        ));
        // propose(conflict): a second node claims this posit, but only the first is accepted. reject this one
        let action = posits1.act(id, incorrect_proposer, threshold, &PositAction::Propose);
        assert!(matches!(
            action,
            PositInternalAction::Reply(PositAction::RejectWithReason(
                PositRejectReason::InvalidRequest,
            ))
        ));
        // propose: act on posit again should be idempotent
        let action = posits1.act(id, correct_proposer, threshold, &PositAction::Propose);
        assert!(matches!(
            action,
            PositInternalAction::Reply(PositAction::Accept)
        ));

        // propose(conflict): proposing a posit that is already in progress should be rejected
        let ok = posits1.propose(id, (), &participants);
        assert!(!ok);

        // start: incorrect proposer should reject
        let start = PositAction::Start(participants);
        let action = posits1.act(id, incorrect_proposer, threshold, &start);
        assert!(matches!(
            action,
            PositInternalAction::Reply(PositAction::RejectWithReason(
                PositRejectReason::InvalidRequest,
            ))
        ));
        // start: correct proposer should start the protocol
        let action = posits1.act(id, correct_proposer, threshold, &start);
        assert!(matches!(
            action,
            PositInternalAction::StartProtocol(_, Positor::Deliberator(_))
        ));

        // start: the node is not a part of the participants so reject
        let proposer = Participant::from(0);
        let action = posits3.act(id, proposer, threshold, &start);
        assert!(matches!(
            action,
            PositInternalAction::Reply(PositAction::RejectWithReason(
                PositRejectReason::InvalidRequest,
            ))
        ));
    }

    #[test]
    fn test_posits_proposer() {
        let threshold = 2;
        let participants = vec![
            Participant::from(0),
            Participant::from(1),
            Participant::from(2),
        ];
        let mut posits0 = Posits::<Id, ()>::new(Participant::from(0));

        let id = 101;

        // start: on all accept, start the protocol
        posits0.propose(id, (), &participants);
        let action = posits0.act(id, Participant::from(1), threshold, &PositAction::Accept);
        assert!(matches!(action, PositInternalAction::None));
        // receiving an accept from the same participant will do nothing
        let action = posits0.act(id, Participant::from(1), threshold, &PositAction::Accept);
        assert!(matches!(action, PositInternalAction::None));
        // everyone has voted, so we can start the protocol
        let action = posits0.act(id, Participant::from(2), threshold, &PositAction::Accept);
        assert!(matches!(action, PositInternalAction::StartProtocol(_, _)));
        // receiving an accept after the protocol has started will do nothing
        let action = posits0.act(id, Participant::from(1), threshold, &PositAction::Accept);
        assert!(matches!(action, PositInternalAction::None));

        // start: on threshold amount accept, start the protocol
        posits0.propose(id, (), &participants);
        let action = posits0.act(id, Participant::from(1), threshold, &PositAction::Accept);
        assert!(matches!(action, PositInternalAction::None));
        let action = posits0.act(
            id,
            Participant::from(2),
            threshold,
            &PositAction::RejectWithReason(PositRejectReason::InvalidRequest),
        );
        assert!(matches!(action, PositInternalAction::StartProtocol(_, _)));

        // start: on threshold amount reject, hold the posit until it expires
        posits0.propose(id, (), &participants);
        let action = posits0.act(
            id,
            Participant::from(1),
            threshold,
            &PositAction::RejectWithReason(PositRejectReason::InvalidRequest),
        );
        assert!(matches!(action, PositInternalAction::None));
        let action = posits0.act(
            id,
            Participant::from(2),
            threshold,
            &PositAction::RejectWithReason(PositRejectReason::InvalidRequest),
        );
        assert!(matches!(action, PositInternalAction::None));
        assert_eq!(posits0.len_proposed(), 1);
        let actions = posits0.expire_and_start(threshold, Duration::ZERO, Duration::ZERO);
        assert!(matches!(actions[..], [(_, PositInternalAction::Abort)]));
    }

    #[test]
    fn test_posits_reject_overrides_accept() {
        let threshold = 3;
        let participants: Vec<_> = (0..4).map(Participant::from).collect();
        let mut posits0 = Posits::<Id, ()>::new(Participant::from(0));
        let saturated = PositAction::RejectWithReason(PositRejectReason::Saturated);

        // Node 1 votes both ways (a late ACCEPT from an earlier attempt on the
        // same id, then a REJECT); node 3 has not replied yet.
        let id = 101;
        posits0.propose(id, (), &participants);
        posits0.act(id, Participant::from(1), threshold, &PositAction::Accept);
        posits0.act(id, Participant::from(1), threshold, &saturated);
        let action = posits0.act(id, Participant::from(2), threshold, &PositAction::Accept);
        assert!(matches!(action, PositInternalAction::None));

        let action = posits0.act(id, Participant::from(3), threshold, &PositAction::Accept);
        let PositInternalAction::StartProtocol(mut started, _) = action else {
            panic!("expected start once every participant replied, got {action:?}");
        };
        started.sort();
        let expected: Vec<_> = [0, 2, 3].into_iter().map(Participant::from).collect();
        assert_eq!(started, expected);

        // An ACCEPT after the REJECT does not bring node 1 back.
        let id = 202;
        posits0.propose(id, (), &participants);
        posits0.act(id, Participant::from(1), threshold, &saturated);
        posits0.act(id, Participant::from(1), threshold, &PositAction::Accept);
        let action = posits0.act(id, Participant::from(2), threshold, &PositAction::Accept);
        assert!(matches!(action, PositInternalAction::None));
    }

    #[test]
    fn test_posits_expiration() {
        let threshold = 2;
        let participants = vec![
            Participant::from(0),
            Participant::from(1),
            Participant::from(2),
            Participant::from(3),
        ];
        let mut posits0 = Posits::<Id, ()>::new(Participant::from(0));

        // have proposer accept and participants 1 and 2 accept. participant 3 will neither accept or reject.
        let id101 = 101;
        posits0.propose(id101, (), &participants);
        for from in &participants[1..=2] {
            posits0.act(id101, *from, threshold, &PositAction::Accept);
        }

        // have proposer accept, and everyone else not reply at all.
        let id202 = 202;
        posits0.propose(id202, (), &participants);
        // expire the posit. Only the posit for id101 should return to start the protocol.
        let base_delay = Duration::from_secs(1);
        let deliberator_extra_delay = Duration::from_millis(200);
        std::thread::sleep(base_delay + deliberator_extra_delay + Duration::from_millis(100));
        // add a posit that will not expire yet
        posits0.propose(303, (), &participants);
        let mut actions = posits0.expire_and_start(threshold, base_delay, deliberator_extra_delay);
        actions.sort_by_key(|(id, _)| *id);
        assert_eq!(posits0.len(), 1);
        assert_eq!(actions.len(), 2);
        println!("actions: {actions:?}");
        assert!(matches!(
            actions[0],
            (
                101,
                PositInternalAction::StartProtocol(_, Positor::Proposer(_, _))
            ),
        ));
        assert!(matches!(actions[1], (202, PositInternalAction::Abort)));

        // the posit for id101 should have expired after not receiving a start action.
        let mut posits1 = Posits::<Id, ()>::new(Participant::from(1));
        posits1.act(
            id101,
            Participant::from(0),
            threshold,
            &PositAction::Propose,
        );

        std::thread::sleep(base_delay + deliberator_extra_delay + Duration::from_millis(100));
        let actions = posits1.expire_and_start(threshold, base_delay, deliberator_extra_delay);
        assert_eq!(actions.len(), 0);
        assert_eq!(posits1.len(), 0);
    }

    #[test]
    fn test_posits_repeated_propose_refreshes_expiration() {
        let threshold = 2;
        let proposer = Participant::from(0);
        let mut posits1 = Posits::<Id, ()>::new(Participant::from(1));
        let base_delay = Duration::from_secs(1);
        let deliberator_extra_delay = Duration::from_millis(200);

        let id = 101;
        posits1.act(id, proposer, threshold, &PositAction::Propose);
        std::thread::sleep(Duration::from_millis(700));
        posits1.act(id, proposer, threshold, &PositAction::Propose);
        std::thread::sleep(Duration::from_millis(700));

        // 1.4 s after the first PROPOSE but 0.7 s after the second: still open.
        posits1.expire_and_start(threshold, base_delay, deliberator_extra_delay);
        assert_eq!(posits1.len(), 1);

        let action = posits1.act(
            id,
            proposer,
            threshold,
            &PositAction::Start(vec![proposer, Participant::from(1)]),
        );
        assert!(matches!(
            action,
            PositInternalAction::StartProtocol(_, Positor::Deliberator(_))
        ));
    }
}
