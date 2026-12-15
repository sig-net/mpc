use crate::backlog::{self, Generating};
use crate::config::Config;
use crate::mesh::MeshState;
use crate::metrics::requests::{
    SIGN_REQUEST_LOOPS, SignRequestStep, record_request_latency, record_request_latency_since,
};
use crate::protocol::Chain;
use crate::protocol::contract::primitives::intersect_vec;
use crate::protocol::message::{MessageChannel, PositMessage, PositProtocolId};
use crate::protocol::posit::{PositAction, PositCounter, PositRejectReason};
use crate::protocol::presignature::PresignatureId;
use crate::protocol::signature::{GenerateCtx, SignError, SignGenerator};
use crate::protocol::sync::{SyncKind, SyncReportSender};
use crate::respond_bidirectional::claims_attestation_key;
use crate::rpc::{ContractStateWatcher, GovernanceInfo, RpcChannel};
use crate::storage::presignature_storage::{PresignatureReservation, PresignatureTaken};
use crate::storage::{Initializing, PresignatureStorage};
use crate::types::SignCommand;

use mpc_utils::{
    task::JoinMap,
    time::{TimeoutBudget, unix_elapsed},
};

use cait_sith::protocol::Participant;
use enum_map::EnumMap;
use lru::LruCache;
use mpc_primitives::{ChainConfig as _, IndexedSignRequest, RequestKind, SignId};
use std::collections::{BTreeSet, HashMap};
use std::num::NonZeroUsize;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc, watch};
use tokio::task::JoinHandle;

mod delay_monitor;
mod limiter;
mod mailbox;
mod metrics;
mod organize;
mod posit;
mod state;
mod task;

use delay_monitor::DelayMonitor;
use limiter::SignLimiter;
use task::SignTask;

pub(crate) use mailbox::{PositMailbox, SignPositMessage};

/// Max number of concurrent proposers, with unlimited deliberators.
const MAX_CONCURRENT_PROPOSERS: usize = 4;

/// Timeout budget for the organizing and posit phases of round 0 (shorter under
/// test for speed). Later rounds follow [`round_timeout`], which may exceed this.
const ORGANIZE_POSIT_TIMEOUT: Duration = Duration::from_secs(if cfg!(feature = "test-feature") {
    5
} else {
    20
});

/// A proposer tries to include all eligible deliberators but will go ahead with
/// a subset after this timeout, if above the minimum threshold.
const ACCEPT_POSIT_TIMEOUT: Duration = Duration::from_millis(500);

/// Shortest a round may be. A round has to fit a Propose broadcast plus accept
/// gathering, and an accepted deliberator keeps waiting twice
/// [`ACCEPT_POSIT_TIMEOUT`] no matter what the budget says. Below that, a round
/// cannot complete and rotating through it is pure churn.
const ROUND_TIMEOUT_FLOOR: Duration = ACCEPT_POSIT_TIMEOUT
    .saturating_mul(2)
    .saturating_add(Duration::from_secs(1));

/// Per-round growth factor of 1.15 (=23/20).
///
/// Nodes that index a request at different times enter the same round at
/// different moments, and can only transact while both are inside it.
/// Thus, a round length has to exceed that skew before the request
/// can be processed.
/// Any factor above 1 eventually crosses the skew, so the value is chosen
/// for what it costs the other case: rotating past inactive proposers
/// benefits from short rounds. At 1.15 the round length doubles after five rounds.
const ROUND_TIMEOUT_GROWTH_NUM: u32 = 23;
const ROUND_TIMEOUT_GROWTH_DEN: u32 = 20;

/// Longest a round may be. High enough that any plausible indexing skew is
/// crossed, low enough that a wedged request keeps rotating visibly instead of
/// disappearing into a multi-hour round.
/// tolerable skew < ROUND_TIMEOUT_CEILING - ROUND_TIMEOUT_FLOOR
const ROUND_TIMEOUT_CEILING: Duration = Duration::from_secs(if cfg!(feature = "test-feature") {
    30
} else {
    600
});

/// Timeout for round `r`: round 0 gets [`ORGANIZE_POSIT_TIMEOUT`], later rounds
/// start at [`ROUND_TIMEOUT_FLOOR`] and grow geometrically to
/// [`ROUND_TIMEOUT_CEILING`]. Depends only on `r`, so peers that agree on the
/// round agree on the deadline.
fn round_timeout(round: usize) -> Duration {
    if round == 0 {
        return ORGANIZE_POSIT_TIMEOUT;
    }
    // Saturates at the ceiling within ~41 iterations, which bounds the loop:
    // `round` derives from `highest_seen_round`, so a peer can make it huge.
    let mut timeout = ROUND_TIMEOUT_FLOOR;
    for _ in 1..round {
        if timeout >= ROUND_TIMEOUT_CEILING {
            return ROUND_TIMEOUT_CEILING;
        }
        timeout = timeout * ROUND_TIMEOUT_GROWTH_NUM / ROUND_TIMEOUT_GROWTH_DEN;
    }
    timeout.min(ROUND_TIMEOUT_CEILING)
}

/// Upper bound on the number of recently-completed/aborted sign IDs we remember
/// so that late-arriving peer Proposes are dropped instead of kept as early Proposes.
const MAX_DEAD_IDS: usize = 4096;

/// Generous flood cap per sender: a dropped Propose costs at most that round. When full,
/// the sender's oldest goes, most likely for an ended round, so it only pushes out its own.
const EARLY_PROPOSES_PER_SENDER: usize = 4096;

type SignTaskKey = (SignId, RequestKind);

/// A Propose kept until its request has a running task.
struct EarlyPropose {
    msg: SignPositMessage,
    received: tokio::time::Instant,
}

impl EarlyPropose {
    fn new(msg: SignPositMessage) -> Self {
        Self {
            msg,
            received: tokio::time::Instant::now(),
        }
    }

    /// No round outlives [`ROUND_TIMEOUT_CEILING`], so a Propose this old is for an ended round.
    fn is_expired(&self) -> bool {
        self.received.elapsed() > ROUND_TIMEOUT_CEILING
    }
}
type SignTaskExit = Result<(SignTaskKey, Result<(), SignError>), SignTaskKey>;

/// Compact bitmask of request kinds considered dead for a given [`SignId`].
/// Enables a completed or refused request to mark all kinds dead using a single
/// entry in the [`SignatureSpawner::dead_ids`] LRU cache, while still allowing
/// leg 1 retirement to mark only [`RequestKind::SignBidirectional`] dead.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
struct DeadKinds(u8);

impl DeadKinds {
    const SIGN: u8 = 1 << 0;
    const SIGN_BIDI: u8 = 1 << 1;
    const RESPOND_BIDI: u8 = 1 << 2;
    const ALL: u8 = Self::SIGN | Self::SIGN_BIDI | Self::RESPOND_BIDI;

    fn all() -> Self {
        Self(Self::ALL)
    }

    fn from_kind(kind: RequestKind) -> Self {
        let bit = match kind {
            RequestKind::Sign => Self::SIGN,
            RequestKind::SignBidirectional => Self::SIGN_BIDI,
            RequestKind::RespondBidirectional => Self::RESPOND_BIDI,
        };
        Self(bit)
    }

    fn insert(&mut self, kind: RequestKind) {
        self.0 |= Self::from_kind(kind).0;
    }

    fn remove(&mut self, kind: RequestKind) {
        self.0 &= !Self::from_kind(kind).0;
    }

    fn is_empty(&self) -> bool {
        self.0 == 0
    }

    fn contains(&self, kind: RequestKind) -> bool {
        (self.0 & Self::from_kind(kind).0) != 0
    }
}

/// A retained in-flight request. `is_proposer` is shared with the current
/// task incarnation and read by the deadline watcher; `round` carries the
/// posit round across respawns.
struct SignEntry {
    entry: backlog::SignEntry<Generating>,
    is_proposer: Arc<AtomicBool>,
    round: Arc<AtomicUsize>,
}

/// Router and lifecycle owner for all in-flight sign tasks: one task per
/// `sign_id`, plus the posit mailboxes, delayed-response watchers, and dedup state
/// that outlive individual tasks. (TODO: needs refactoring)
pub struct SignatureSpawner {
    contract: ContractStateWatcher,
    /// Presignature storage that maintains all presignatures.
    presignatures: PresignatureStorage<Initializing>,
    /// Consolidated signature tasks - one per (sign_id, kind), each task is an async task handling complete lifecycle
    tasks: JoinMap<SignTaskKey, Result<(), SignError>>,
    /// Per-(sign, kind) posit mailboxes of tracked requests. Segregating by RequestKind
    /// prevents second leg posits from entering first leg mailboxes.
    posit_mailboxes: HashMap<SignTaskKey, Arc<PositMailbox>>,
    /// Per sender, its latest Propose for each request without a running task (untracked
    /// or held for governance), capped at [`EARLY_PROPOSES_PER_SENDER`].
    early_proposes: HashMap<Participant, LruCache<SignTaskKey, EarlyPropose>>,
    /// Monitor alerting when signature requests exceed their expected response time.
    delay_monitor: DelayMonitor,
    /// In-flight requests: enables chain-scoped abort and respawning.
    requests: HashMap<SignId, SignEntry>,
    /// Recently completed/aborted sign IDs and leg kinds; late peer Proposes for them are dropped.
    dead_ids: LruCache<SignId, DeadKinds>,
    mesh_state: watch::Receiver<MeshState>,
    /// Caps concurrent sign-task progress per chain so requests don't flood the system's compute.
    limiters: EnumMap<Chain, SignLimiter>,

    msg: MessageChannel,
    rpc: RpcChannel,
    node_account_id: near_account_id::AccountId,
    /// Reports a peer as out-of-sync to the mesh, so state sync runs against it
    /// before we use it again. Cloned into each spawned sign task.
    sync_report_tx: SyncReportSender,
}

#[bon::bon]
impl SignatureSpawner {
    #[builder]
    pub fn new(
        node_account_id: near_account_id::AccountId,
        contract: ContractStateWatcher,
        presignatures: PresignatureStorage<Initializing>,
        mesh_state: watch::Receiver<MeshState>,
        msg: MessageChannel,
        rpc: RpcChannel,
        sync_report_tx: SyncReportSender,
    ) -> Self {
        Self {
            contract,
            presignatures,
            tasks: JoinMap::new(),
            posit_mailboxes: HashMap::new(),
            early_proposes: HashMap::new(),
            delay_monitor: DelayMonitor::spawn(),
            requests: HashMap::new(),
            dead_ids: LruCache::new(NonZeroUsize::new(MAX_DEAD_IDS).unwrap()),
            mesh_state,
            limiters: EnumMap::from_fn(|_| SignLimiter::new(MAX_CONCURRENT_PROPOSERS)),
            msg,
            rpc,
            node_account_id,
            sync_report_tx,
        }
    }

    fn observe_queue_size(&self) {
        crate::metrics::requests::SIGN_QUEUE_SIZE.set(self.tasks.len() as i64);
    }

    /// Admit a request: retain it, start its deadline watcher, and spawn its
    /// task (held until `spawn_tasks` when governance is not running).
    fn add_request(
        &mut self,
        governance: &GovernanceInfo,
        entry: backlog::SignEntry<Generating>,
        signature_timeout: Duration,
    ) {
        let sign_id = entry.sign_id();
        let kind = entry.request().request_kind();
        // Ensure we don't retain the dead tag from a prior incarnation of this
        // sign ID (e.g. after regression recovery re-queues a completed request).
        self.unmark_dead(sign_id, kind);
        let is_proposer = Arc::new(AtomicBool::new(false));
        let chain = entry.chain();
        let request = Arc::clone(entry.request());
        self.requests.insert(
            sign_id,
            SignEntry {
                entry,
                is_proposer: Arc::clone(&is_proposer),
                round: Arc::new(AtomicUsize::new(0)),
            },
        );

        // Watcher that increments the delayed metric if not completed within the expected response time.
        // An adopted request has no indexing time, so its budget starts here.
        let unix_timestamp_indexed = request
            .unix_timestamp_indexed
            .unwrap_or_else(mpc_utils::time::current_unix_timestamp);
        let expected_response_time_secs = chain.expected_response_time_secs();
        let already_elapsed = unix_elapsed(unix_timestamp_indexed);
        let remaining_time =
            Duration::from_secs(expected_response_time_secs).saturating_sub(already_elapsed);
        self.delay_monitor.watch(
            sign_id,
            chain,
            request.request_kind(),
            unix_timestamp_indexed,
            remaining_time,
            Arc::clone(&is_proposer),
        );

        if !governance.is_running {
            tracing::info!(?sign_id, "holding sign request until governance is running");
            return;
        }
        self.spawn_task(governance, request, signature_timeout);
    }

    /// Spawn a task incarnation for an already-admitted request.
    fn spawn_task(
        &mut self,
        governance: &GovernanceInfo,
        request: Arc<IndexedSignRequest>,
        signature_timeout: Duration,
    ) {
        let sign_id = request.id;
        tracing::info!(?sign_id, "spawning signature task");

        let (is_proposer, round, entry) = self
            .requests
            .get(&sign_id)
            .map(|q| {
                (
                    Arc::clone(&q.is_proposer),
                    Arc::clone(&q.round),
                    q.entry.clone(),
                )
            })
            .expect("sign request entry must exist when spawning its task");

        let kind = request.request_kind();

        // Take (or create) the posit mailbox, adding the Proposes that arrived
        // before this request was tracked.
        let key = (sign_id, kind);
        let mailbox = Arc::clone(
            self.posit_mailboxes
                .entry(key)
                .or_insert_with(PositMailbox::new),
        );
        for proposes in self.early_proposes.values_mut() {
            if let Some(early) = proposes.pop(&key)
                && !early.is_expired()
            {
                mailbox.push(early.msg);
            }
        }

        let task = SignTask {
            governance: governance.clone(),
            sign_id,
            kind,
            presignatures: self.presignatures.to_ready(governance.me),
            msg: self.msg.clone(),
            rpc: self.rpc.clone(),
            signature_timeout,
            is_proposer,
            round,
            limiter: self.limiters[request.chain].clone(),
            node_account_id: self.node_account_id.clone(),
            sync_report_tx: self.sync_report_tx.clone(),
        };

        // Spawn the async task with organizing loop
        self.tasks.spawn(
            (sign_id, kind),
            task.run(entry, self.mesh_state.clone(), mailbox),
        );
    }

    /// Spawn a fresh incarnation for every retained request; the caller must
    /// have aborted previous incarnations. Not a retirement: mailboxes,
    /// watchers, and dedup state survive.
    fn spawn_tasks(&mut self, governance: &GovernanceInfo, signature_timeout: Duration) {
        let requests: Vec<Arc<IndexedSignRequest>> = self
            .requests
            .values()
            .map(|q| Arc::clone(q.entry.request()))
            .collect();
        tracing::info!(
            count = requests.len(),
            "respawning sign tasks under new governance"
        );
        for request in requests {
            self.spawn_task(governance, request, signature_timeout);
        }
    }

    /// Route a posit to its task's mailbox, or keep a Propose for a request without one.
    fn handle_posit(&mut self, sign_id: SignId, kind: RequestKind, msg: SignPositMessage) {
        // Drop late-arriving posits for already-completed/aborted sign IDs.
        if self
            .dead_ids
            .peek(&sign_id)
            .is_some_and(|dead| dead.contains(kind))
        {
            return;
        }
        let key = (sign_id, kind);
        if let Some(mailbox) = self.posit_mailboxes.get(&key) {
            mailbox.push(msg);
            return;
        }
        // Accept, Reject and Start only go to a node that already runs the task.
        if !matches!(msg.action, PositAction::Propose) {
            return;
        }
        let proposes = self.early_proposes.entry(msg.from).or_insert_with(|| {
            LruCache::new(NonZeroUsize::new(EARLY_PROPOSES_PER_SENDER).unwrap())
        });
        if proposes
            .peek(&key)
            .is_none_or(|old| old.is_expired() || msg.round >= old.msg.round)
        {
            proposes.put(key, EarlyPropose::new(msg));
        }
    }

    /// Drop early Proposes of senders that left. A new epoch drops all of them,
    /// since they name presignatures of the old epoch. A pause drops every mailbox.
    fn prune_early_proposes(&mut self, old_epoch: u64, governance: &GovernanceInfo) {
        if governance.epoch == old_epoch {
            self.early_proposes
                .retain(|from, _| governance.participants.contains(from));
        } else {
            self.early_proposes.clear();
        }
        if !governance.is_running {
            self.posit_mailboxes.clear();
        }
    }

    /// Drop the mailbox and the early Proposes of a retired (sign, kind).
    fn forget_posits(&mut self, key: SignTaskKey) {
        self.posit_mailboxes.remove(&key);
        for proposes in self.early_proposes.values_mut() {
            proposes.pop(&key);
        }
    }

    /// A peer/chain reported this signature done: tear down and abort our task.
    fn handle_completion(&mut self, sign_id: SignId) {
        let aborted = self.retire_all(sign_id, "completion");
        if aborted {
            tracing::info!(?sign_id, "aborting signature task due to completion event");
        } else {
            tracing::info!(?sign_id, "task already completed or unable to be aborted");
        }
    }

    /// A bidirectional leg responded: retire its task. The next leg reuses
    /// the sign id under its own kind, so marking this leg dead does not block it.
    fn handle_leg_completed(&mut self, sign_id: SignId, kind: RequestKind) {
        let Some(tracked) = self.requests.get(&sign_id) else {
            return;
        };
        // This completion and the next leg's request come from different
        // chains' streams, so they can arrive out of order.
        let tracked_kind = tracked.entry.request().request_kind();
        if tracked_kind != kind {
            tracing::info!(
                ?sign_id,
                ?tracked_kind,
                ?kind,
                "ignoring leg completion for a superseded leg"
            );
            return;
        }
        if self.retire_task(sign_id, kind, "leg completed") {
            tracing::info!(
                ?sign_id,
                "aborting signature task; bidirectional leg responded"
            );
        }
    }

    /// A task's `JoinMap` entry finished (or was cancelled): tear down and log.
    fn handle_task_exit(&mut self, result: SignTaskExit) {
        self.observe_queue_size();
        let ((sign_id, kind), result) = match result {
            Ok(outcome) => outcome,
            Err((sign_id, kind)) => {
                tracing::warn!(?sign_id, ?kind, "signature task interrupted");
                self.retire_task(sign_id, kind, "interruption");
                return;
            }
        };
        // Retire only this leg: leg 2 may already have early Proposes, which are
        // dropped on on-chain completion or chain abort if leg 2 never arrives.
        self.retire_task(sign_id, kind, "task completion");
        match result {
            Ok(()) => {
                tracing::info!(?sign_id, ?kind, "signature task completed successfully");
            }
            Err(SignError::Aborted(reason)) => {
                tracing::warn!(?sign_id, ?kind, %reason, "signature task terminated");
            }
        }
    }

    /// Record a sign ID and leg kind as dead so that late-arriving peer Proposes are dropped
    /// instead of kept. Automatically LRU-evicts the stalest entry past [`MAX_DEAD_IDS`].
    fn mark_dead(&mut self, sign_id: SignId, kind: RequestKind) {
        if let Some(dead) = self.dead_ids.get_mut(&sign_id) {
            dead.insert(kind);
        } else {
            self.dead_ids.put(sign_id, DeadKinds::from_kind(kind));
        }
    }

    /// Record a sign ID as dead for all leg kinds.
    fn mark_dead_all(&mut self, sign_id: SignId) {
        self.dead_ids.put(sign_id, DeadKinds::all());
    }

    /// Clear dead flag for a specific leg kind when a request incarnation is admitted.
    fn unmark_dead(&mut self, sign_id: SignId, kind: RequestKind) {
        if let Some(dead) = self.dead_ids.get_mut(&sign_id) {
            dead.remove(kind);
            if dead.is_empty() {
                self.dead_ids.pop(&sign_id);
            }
        }
    }

    /// Common teardown when a sign request ends: abort its task if one is still
    /// running, mark the id and leg kind dead, forget the request, drop its mailbox and
    /// unwatch its delay monitoring. Returns whether a task was aborted.
    fn retire_task(&mut self, sign_id: SignId, kind: RequestKind, reason: &'static str) -> bool {
        self.mark_dead(sign_id, kind);
        let aborted = self.tasks.abort((sign_id, kind));
        if let Some(tracked) = self.requests.get(&sign_id)
            && tracked.entry.request().request_kind() == kind
        {
            self.requests.remove(&sign_id);
            self.delay_monitor.unwatch(sign_id, reason);
        }
        self.forget_posits((sign_id, kind));
        aborted
    }

    /// Complete teardown when a sign request completes, is refused, or aborts on chain regression:
    /// abort tasks and drop mailboxes for all kinds, mark all kinds dead, forget the request,
    /// and unwatch its delay monitoring. Returns whether any task was aborted.
    fn retire_all(&mut self, sign_id: SignId, reason: &'static str) -> bool {
        self.mark_dead_all(sign_id);
        let mut aborted = false;
        for kind in [
            RequestKind::Sign,
            RequestKind::SignBidirectional,
            RequestKind::RespondBidirectional,
        ] {
            aborted |= self.tasks.abort((sign_id, kind));
            self.forget_posits((sign_id, kind));
        }
        if self.requests.remove(&sign_id).is_some() {
            self.delay_monitor.unwatch(sign_id, reason);
        }
        aborted
    }

    fn handle_sign(
        &mut self,
        governance: &GovernanceInfo,
        sign: SignCommand,
        signature_timeout: Duration,
    ) {
        match sign {
            SignCommand::Completion(sign_id) => {
                self.handle_completion(sign_id);
            }
            SignCommand::LegCompleted { sign_id, kind } => {
                self.handle_leg_completed(sign_id, kind);
            }
            SignCommand::AbortChain(chain) => {
                tracing::warn!(
                    ?chain,
                    "aborting in-flight signature tasks to rebase onto the consensus checkpoint"
                );
                let to_abort: Vec<SignId> = self
                    .requests
                    .iter()
                    .filter(|(_, q)| q.entry.chain() == chain)
                    .map(|(id, _)| *id)
                    .collect();
                for sign_id in to_abort {
                    self.retire_all(sign_id, "chain aborted");
                }
            }
            SignCommand::Request(entry) => {
                let sign_id = entry.sign_id();

                // Skip tracked requests; the task map is empty while held for governance.
                // Only a second leg superseding its first leg (same sign id) is not a duplicate.
                if let Some(tracked) = self.requests.get(&sign_id) {
                    let tracked_kind = tracked.entry.request().request_kind();
                    let incoming_kind = entry.request().request_kind();
                    let is_next_leg = tracked_kind == RequestKind::SignBidirectional
                        && incoming_kind == RequestKind::RespondBidirectional;
                    if !is_next_leg {
                        tracing::info!(?sign_id, "skipping duplicate sign request");
                        return;
                    }
                    tracing::info!(
                        ?sign_id,
                        ?tracked_kind,
                        ?incoming_kind,
                        "superseding the tracked request with its next leg"
                    );
                    self.retire_task(sign_id, tracked_kind, "superseded by the next leg");
                }

                // Every route into signing passes here, checkpoint recovery included (it skips
                // admission). After the duplicate guard, so a refusal can't retire a tracked request.
                if claims_attestation_key(entry.request()) {
                    tracing::error!(
                        ?sign_id,
                        chain = %entry.chain(),
                        "refusing to sign on the reserved attestation path"
                    );
                    // Drop posits peers sent ahead of the request, and any that arrive later across all kinds.
                    self.retire_all(sign_id, "refused attestation path");
                    return;
                }

                if let Some(indexed) = entry.request().unix_timestamp_indexed {
                    record_request_latency_since(
                        entry.chain(),
                        SignRequestStep::AwaitingGeneration,
                        "ok",
                        entry.request().request_kind(),
                        indexed,
                    );
                }

                self.add_request(governance, entry, signature_timeout);
            }
        }

        self.observe_queue_size();
    }

    /// Main loop: multiplex incoming requests, posit messages, task exits, config
    /// changes, and governance updates until the request channel closes.
    async fn run(
        mut self,
        mut sign_rx: mpsc::Receiver<SignCommand>,
        cfg: watch::Receiver<Config>,
    ) -> anyhow::Result<()> {
        let mut posits = self.msg.subscribe_signature_posit().await;
        let signature_timeout = cfg.borrow().timeouts.signature_generation;

        let mut contract_watcher = self.contract.clone();

        // GUARANTEE: contract is in a running state with valid governance info
        // before we start processing any messages
        let mut governance = contract_watcher.wait_governance().await?;

        loop {
            tokio::select! {
                sign = sign_rx.recv() => {
                    let Some(sign) = sign else {
                        tracing::warn!("signature spawner sign_rx closed, terminating");
                        break;
                    };
                    self.handle_sign(&governance, sign, signature_timeout);
                }
                Some((sign_id, kind, presignature_id, round, from, action)) = posits.recv() => {
                    self.handle_posit(sign_id, kind, SignPositMessage { presignature_id, round, from, action });
                }
                Some(result) = self.tasks.join_next(), if !self.tasks.is_empty() => {
                    self.handle_task_exit(result);
                }
                new_governance = contract_watcher.next_governance(governance.clone()) => {
                    let old_epoch = governance.epoch;
                    governance = new_governance?;
                    self.prune_early_proposes(old_epoch, &governance);
                    // A governance change invalidates every incarnation — even
                    // running -> running: the watch coalesces fast transitions.
                    self.tasks.abort_all();
                    if governance.is_running {
                        self.spawn_tasks(&governance, signature_timeout);
                    } else {
                        // Entries stay in `requests` and respawn once running again.
                        tracing::info!(
                            count = self.requests.len(),
                            "governance not running; holding sign requests"
                        );
                    }
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
impl SignatureSpawner {
    fn test_dead_ids_contains(&self, sign_id: &SignId, kind: RequestKind) -> bool {
        self.dead_ids
            .peek(sign_id)
            .is_some_and(|dead| dead.contains(kind))
    }

    fn test_dead_ids_len(&self) -> usize {
        self.dead_ids.len()
    }

    fn test_posit_mailboxes_contains(&self, sign_id: &SignId, kind: RequestKind) -> bool {
        self.posit_mailboxes.contains_key(&(*sign_id, kind))
    }

    fn test_early_proposes_contains(&self, sign_id: &SignId, kind: RequestKind) -> bool {
        let key = (*sign_id, kind);
        self.early_proposes
            .values()
            .any(|proposes| proposes.contains(&key))
    }

    fn test_mailbox_holds(&self, sign_id: SignId, kind: RequestKind, presignature_id: u64) -> bool {
        self.posit_mailboxes[&(sign_id, kind)].holds(Participant::from(1), presignature_id)
    }

    fn test_tasks_contains(&self, sign_id: SignId, kind: RequestKind) -> bool {
        self.tasks.contains_key(&(sign_id, kind))
    }

    fn test_requests_contains(&self, sign_id: &SignId) -> bool {
        self.requests.contains_key(sign_id)
    }
}

impl Drop for SignatureSpawner {
    fn drop(&mut self) {
        let msg = self.msg.clone();
        tokio::spawn(msg.unsubscribe_signature_posit());
    }
}

pub struct SignatureSpawnerTask {
    handle: JoinHandle<anyhow::Result<()>>,
}

impl SignatureSpawnerTask {
    pub fn run(
        spawner: SignatureSpawner,
        sign_rx: mpsc::Receiver<SignCommand>,
        config: watch::Receiver<Config>,
    ) -> Self {
        Self {
            handle: tokio::spawn(spawner.run(sign_rx, config)),
        }
    }

    pub fn abort(&self) {
        // Aborting the loop drops the SignatureSpawner, whose JoinMap aborts every
        // in-flight sign task. Important on resharing so we don't leak tasks and
        // waste compute.
        self.handle.abort();
    }
}

impl Drop for SignatureSpawnerTask {
    fn drop(&mut self) {
        self.abort();
    }
}

#[cfg(feature = "test-feature")]
pub fn organize_posit_timeout() -> Duration {
    ORGANIZE_POSIT_TIMEOUT
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::contract::primitives::{ParticipantInfo, Participants};
    use crate::protocol::presignature::Presignature;

    use cait_sith::protocol::Participant;
    use deadpool_redis::Runtime;
    use std::mem::DropGuard;
    use tokio::sync::Notify;

    struct SpawnerSetup {
        spawner: SignatureSpawner,
        governance: GovernanceInfo,
        backlog: crate::backlog::Backlog,
        signature_timeout: Duration,
    }

    impl std::ops::Deref for SpawnerSetup {
        type Target = SignatureSpawner;
        fn deref(&self) -> &Self::Target {
            &self.spawner
        }
    }

    impl std::ops::DerefMut for SpawnerSetup {
        fn deref_mut(&mut self) -> &mut Self::Target {
            &mut self.spawner
        }
    }

    impl SpawnerSetup {
        fn handle_sign(&mut self, cmd: SignCommand) {
            self.spawner
                .handle_sign(&self.governance, cmd, self.signature_timeout);
        }

        fn request(&mut self, entry: backlog::SignEntry<Generating>) {
            self.handle_sign(SignCommand::Request(entry));
        }

        fn add_request(&mut self, entry: backlog::SignEntry<Generating>) {
            self.spawner
                .add_request(&self.governance, entry, self.signature_timeout);
        }

        fn spawn_tasks(&mut self) {
            self.spawner
                .spawn_tasks(&self.governance, self.signature_timeout);
        }

        fn leg_completed(&mut self, sign_id: SignId, kind: RequestKind) {
            self.handle_sign(SignCommand::LegCompleted { sign_id, kind });
        }

        fn completion(&mut self, sign_id: SignId) {
            self.handle_sign(SignCommand::Completion(sign_id));
        }

        fn abort_chain(&mut self, chain: Chain) {
            self.handle_sign(SignCommand::AbortChain(chain));
        }

        fn sign_entry(&self, sign_id: SignId, chain: Chain) -> backlog::SignEntry<Generating> {
            let req = crate::backlog::mock::mock_sign_request(sign_id, chain);
            backlog::SignEntry::generating(req, &self.backlog)
        }

        fn bidi_entry(&self, sign_id: SignId, chain: Chain) -> backlog::SignEntry<Generating> {
            let req = crate::backlog::mock::mock_bidi_request(sign_id, chain);
            backlog::SignEntry::generating(req, &self.backlog)
        }

        fn bidi_response_entry(
            &self,
            sign_id: SignId,
            chain: Chain,
        ) -> backlog::SignEntry<Generating> {
            let req = crate::backlog::mock::mock_bidi_response_request(
                sign_id,
                mpc_primitives::BidirectionalTxId(sign_id.request_id),
                chain,
            );
            backlog::SignEntry::generating(req, &self.backlog)
        }

        fn request_sign(&mut self, sign_id: SignId, chain: Chain) {
            let entry = self.sign_entry(sign_id, chain);
            self.request(entry);
        }

        fn request_bidi(&mut self, sign_id: SignId, chain: Chain) {
            let entry = self.bidi_entry(sign_id, chain);
            self.request(entry);
        }

        fn request_bidi_response(&mut self, sign_id: SignId, chain: Chain) {
            let entry = self.bidi_response_entry(sign_id, chain);
            self.request(entry);
        }

        fn reserved_entry(&self, sign_id: SignId) -> backlog::SignEntry<Generating> {
            let mut req = crate::backlog::mock::mock_sign_request(sign_id, Chain::Solana);
            let args = &mut Arc::make_mut(&mut req).args;
            args.key_version = mpc_primitives::LEGACY_MPC_KEY_VERSION_1;
            args.path = "solana response key".to_string();
            backlog::SignEntry::generating(req, &self.backlog)
        }

        fn request_reserved(&mut self, sign_id: SignId) {
            let entry = self.reserved_entry(sign_id);
            self.request(entry);
        }
    }

    fn propose(presignature_id: u64) -> SignPositMessage {
        SignPositMessage {
            presignature_id,
            round: 0,
            from: Participant::from(1),
            action: PositAction::Propose,
        }
    }

    fn setup() -> SpawnerSetup {
        let account_id: near_account_id::AccountId = "p-0".parse().unwrap();
        let mut participants = Participants::default();
        participants.insert(&Participant::from(0), ParticipantInfo::new(0));

        let governance = GovernanceInfo {
            me: Participant::from(0),
            threshold: 1,
            epoch: 0,
            public_key: k256::AffinePoint::default(),
            participants: [Participant::from(0)].into_iter().collect(),
            is_running: true,
        };

        let redis_cfg = deadpool_redis::Config::from_url("redis://127.0.0.1/");
        let pool = redis_cfg.create_pool(Some(Runtime::Tokio1)).unwrap();
        let presignatures = Presignature::storage(&pool, &account_id);
        let (_inbox, _outbox, msg_channel) = MessageChannel::new();
        let (rpc_tx, _rpc_rx) = mpsc::channel(1);
        let (contract, _tx) = ContractStateWatcher::with_running(
            &account_id,
            k256::AffinePoint::default(),
            1,
            participants.clone(),
        );
        let (_mesh_tx, mesh_rx) = watch::channel(MeshState::default());
        let (sync_report_tx, _sync_report_rx) = mpsc::channel(1);

        let spawner = SignatureSpawner::builder()
            .node_account_id(account_id)
            .contract(contract)
            .presignatures(presignatures)
            .mesh_state(mesh_rx)
            .msg(msg_channel)
            .rpc(RpcChannel { tx: rpc_tx })
            .sync_report_tx(sync_report_tx)
            .build();
        let backlog = crate::backlog::Backlog::new();
        let signature_timeout = crate::config::Timeouts::default().signature_generation;

        SpawnerSetup {
            spawner,
            governance,
            backlog,
            signature_timeout,
        }
    }

    #[tokio::test]
    async fn test_abort_chain_dead_ids_lifecycle() {
        let mut spawner = setup();
        let sign_id = SignId::new([42u8; 32]);
        let request = crate::backlog::mock::mock_sign_request(sign_id, Chain::Solana);

        let probe_id = SignId::new([43u8; 32]);
        let probe_request = crate::backlog::mock::mock_sign_request(probe_id, Chain::Solana);
        let dropped = Arc::new(Notify::new());
        let probe = DropGuard::new(Arc::clone(&dropped), |notify| notify.notify_one());
        let entry = backlog::SignEntry::generating(probe_request, &spawner.backlog);
        spawner.requests.insert(
            probe_id,
            SignEntry {
                entry,
                is_proposer: Arc::new(AtomicBool::new(false)),
                round: Arc::new(AtomicUsize::new(0)),
            },
        );
        spawner
            .tasks
            .spawn((probe_id, RequestKind::Sign), async move {
                let _probe = probe;
                std::future::pending::<Result<(), SignError>>().await
            });

        // Step 1: Spawn → mailbox created, request retained, not dead
        let entry = backlog::SignEntry::generating(Arc::clone(&request), &spawner.backlog);
        spawner.add_request(entry);
        assert!(spawner.test_tasks_contains(sign_id, RequestKind::Sign));
        assert!(spawner.test_posit_mailboxes_contains(&sign_id, RequestKind::Sign));
        assert!(spawner.test_requests_contains(&sign_id));
        assert!(!spawner.test_dead_ids_contains(&sign_id, RequestKind::Sign));

        // Step 2: Abort chain → mailbox removed, request dropped, marked dead
        spawner.abort_chain(Chain::Solana);
        tokio::time::timeout(Duration::from_secs(1), dropped.notified())
            .await
            .expect("aborting a chain should cancel its sign tasks");
        assert!(!spawner.test_tasks_contains(sign_id, RequestKind::Sign));
        assert!(!spawner.test_posit_mailboxes_contains(&sign_id, RequestKind::Sign));
        assert!(!spawner.test_requests_contains(&sign_id));
        assert!(spawner.test_dead_ids_contains(&sign_id, RequestKind::Sign));

        // Step 3: Late posit → dropped (dead_id check), not kept as an early Propose
        spawner.handle_posit(sign_id, RequestKind::Sign, propose(0));
        assert!(!spawner.test_early_proposes_contains(&sign_id, RequestKind::Sign));

        // Step 4: Re-spawn → dead cleared, request retained again
        let entry = backlog::SignEntry::generating(request, &spawner.backlog);
        spawner.add_request(entry);
        assert!(spawner.test_tasks_contains(sign_id, RequestKind::Sign));
        assert!(!spawner.test_dead_ids_contains(&sign_id, RequestKind::Sign));

        // Step 5: Posit after re-spawn → delivered to the new task's mailbox
        spawner.handle_posit(sign_id, RequestKind::Sign, propose(3));
        assert!(spawner.test_mailbox_holds(sign_id, RequestKind::Sign, 3));

        // Step 6: Governance respawn → task swapped in place, nothing retired,
        // and the new incarnation resumes from the entry's carried round.
        let carried = Arc::new(AtomicUsize::new(7));
        spawner.requests.get_mut(&sign_id).unwrap().round = Arc::clone(&carried);
        spawner.tasks.abort_all();
        spawner.spawn_tasks();
        assert!(spawner.test_tasks_contains(sign_id, RequestKind::Sign));
        assert!(spawner.test_requests_contains(&sign_id));
        assert!(spawner.test_posit_mailboxes_contains(&sign_id, RequestKind::Sign));
        assert!(!spawner.test_dead_ids_contains(&sign_id, RequestKind::Sign));
        assert!(
            Arc::strong_count(&carried) >= 3,
            "respawned task must share the entry's round, not a fresh one"
        );
        assert!(carried.load(Ordering::Relaxed) >= 7);
    }

    /// The second leg reuses its first leg's sign id, so retiring the first
    /// must leave that id admissible.
    #[tokio::test]
    async fn test_leg_completed_admits_the_next_leg() {
        let mut spawner = setup();
        let sign_id = SignId::new([7u8; 32]);
        let request = crate::backlog::mock::mock_sign_request(sign_id, Chain::Solana);

        // First leg in flight.
        let entry = backlog::SignEntry::generating(Arc::clone(&request), &spawner.backlog);
        spawner.add_request(entry);
        assert!(spawner.test_requests_contains(&sign_id));

        // Its response landed on chain: the task is retired and marked dead,
        // so late posits are dropped.
        spawner.leg_completed(sign_id, RequestKind::Sign);
        assert!(!spawner.test_requests_contains(&sign_id));
        assert!(!spawner.test_tasks_contains(sign_id, RequestKind::Sign));
        assert!(
            spawner.test_dead_ids_contains(&sign_id, RequestKind::Sign),
            "late posits for the completed leg are dropped; the next leg is admitted via `requests`"
        );
        spawner.handle_posit(sign_id, RequestKind::Sign, propose(0));
        assert!(!spawner.test_early_proposes_contains(&sign_id, RequestKind::Sign));

        // Second leg, same sign id: admitted rather than skipped as a duplicate.
        let entry = backlog::SignEntry::generating(request, &spawner.backlog);
        spawner.request(entry);
        assert!(spawner.test_requests_contains(&sign_id));
        assert!(spawner.test_tasks_contains(sign_id, RequestKind::Sign));
    }

    /// Checkpoint recovery hands the spawner entries that never passed admission, so
    /// the refusal has to hold here too, without catching the legitimate leg 2.
    #[tokio::test]
    async fn test_refuses_the_reserved_attestation_path() {
        let mut spawner = setup();

        // A peer that still admits the request proposes before this node sees it.
        let attack_id = SignId::new([10u8; 32]);
        spawner.handle_posit(attack_id, RequestKind::Sign, propose(0));
        spawner.request_reserved(attack_id);
        assert!(!spawner.test_requests_contains(&attack_id));
        assert!(!spawner.test_tasks_contains(attack_id, RequestKind::Sign));
        assert!(!spawner.test_early_proposes_contains(&attack_id, RequestKind::Sign));
        spawner.handle_posit(attack_id, RequestKind::Sign, propose(0));
        assert!(
            !spawner.test_early_proposes_contains(&attack_id, RequestKind::Sign),
            "late posits for a refused id must not be kept"
        );

        // A refusal sharing a tracked request's id must not retire that request.
        let tracked_id = SignId::new([12u8; 32]);
        spawner.request_sign(tracked_id, Chain::Solana);
        spawner.request_reserved(tracked_id);
        assert!(spawner.test_tasks_contains(tracked_id, RequestKind::Sign));

        let leg_two_id = SignId::new([11u8; 32]);
        let mut leg_two = crate::backlog::mock::mock_bidi_response_request(
            leg_two_id,
            mpc_primitives::BidirectionalTxId([11u8; 32]),
            Chain::Solana,
        );
        let args = &mut Arc::make_mut(&mut leg_two).args;
        args.key_version = mpc_primitives::LEGACY_MPC_KEY_VERSION_1;
        args.path = "solana response key".to_string();
        let entry = backlog::SignEntry::generating(leg_two, &spawner.backlog);
        spawner.request(entry);
        assert!(spawner.test_tasks_contains(leg_two_id, RequestKind::RespondBidirectional));
    }

    /// The duplicate guard admits a next leg over the leg it supersedes, while
    /// a request of the same kind stays a duplicate.
    #[tokio::test]
    async fn test_next_leg_supersedes_tracked_request() {
        let mut spawner = setup();
        let sign_id = SignId::new([9u8; 32]);

        // First leg in flight, with a task of its own.
        let leg1 = crate::backlog::mock::mock_bidi_request(sign_id, Chain::Solana);
        let entry = backlog::SignEntry::generating(Arc::clone(&leg1), &spawner.backlog);
        spawner.request(entry);
        assert!(spawner.test_tasks_contains(sign_id, RequestKind::SignBidirectional));
        let first_leg_task = spawner.tasks.len();

        // Same kind again: still a duplicate, so the tracked leg keeps running.
        let entry = backlog::SignEntry::generating(leg1, &spawner.backlog);
        spawner.request(entry);
        assert_eq!(spawner.tasks.len(), first_leg_task);

        // Second leg, same sign id, different kind: admitted.
        spawner.request_bidi_response(sign_id, Chain::Solana);
        assert!(spawner.test_requests_contains(&sign_id));
        assert!(spawner.test_tasks_contains(sign_id, RequestKind::RespondBidirectional));
        assert_eq!(
            spawner
                .requests
                .get(&sign_id)
                .unwrap()
                .entry
                .request()
                .request_kind(),
            mpc_primitives::RequestKind::RespondBidirectional
        );
        assert!(spawner.test_dead_ids_contains(&sign_id, RequestKind::SignBidirectional));
        assert!(!spawner.test_dead_ids_contains(&sign_id, RequestKind::RespondBidirectional));
    }

    /// Superseding runs one way. A first leg re-indexed behind a running second
    /// leg is a duplicate, not a reason to drop the leg that replaced it.
    #[tokio::test]
    async fn test_a_replayed_first_leg_does_not_supersede_the_second() {
        let mut spawner = setup();
        let sign_id = SignId::new([9u8; 32]);

        // Second leg in flight, with a task of its own.
        spawner.request_bidi_response(sign_id, Chain::Solana);
        assert!(spawner.test_tasks_contains(sign_id, RequestKind::RespondBidirectional));
        let second_leg_task = spawner.tasks.len();

        // A catchup re-scan feeds the first leg back under the same sign id.
        spawner.request_bidi(sign_id, Chain::Solana);

        assert_eq!(
            spawner.tasks.len(),
            second_leg_task,
            "the running second leg keeps its task"
        );
        assert_eq!(
            spawner
                .requests
                .get(&sign_id)
                .unwrap()
                .entry
                .request()
                .request_kind(),
            mpc_primitives::RequestKind::RespondBidirectional
        );
    }

    /// A completion can name a sign id this node does not track: catchup holds
    /// back requests but not stop events.
    #[tokio::test]
    async fn test_leg_completion_for_an_untracked_id_is_a_no_op() {
        let mut spawner = setup();
        let sign_id = SignId::new([13u8; 32]);

        // Nothing is tracked yet: the completion must not mark the id in any way.
        spawner.leg_completed(sign_id, RequestKind::SignBidirectional);
        assert!(!spawner.test_requests_contains(&sign_id));
        assert!(!spawner.test_dead_ids_contains(&sign_id, RequestKind::SignBidirectional));

        // A request arriving afterwards is admitted as usual.
        spawner.request_bidi(sign_id, Chain::Solana);
        assert!(spawner.test_requests_contains(&sign_id));
        assert!(spawner.test_tasks_contains(sign_id, RequestKind::SignBidirectional));
    }

    /// Completions and requests travel from different chains' streams, so one
    /// can land after the leg it would retire has been replaced.
    #[tokio::test]
    async fn test_late_leg_completion_spares_the_running_leg() {
        let mut spawner = setup();
        let sign_id = SignId::new([11u8; 32]);

        // The second leg is already running.
        spawner.request_bidi_response(sign_id, Chain::Solana);
        assert!(spawner.test_tasks_contains(sign_id, RequestKind::RespondBidirectional));

        // The first leg's completion arrives late: it must not retire this leg.
        spawner.leg_completed(sign_id, RequestKind::SignBidirectional);
        assert!(spawner.test_requests_contains(&sign_id));
        assert!(spawner.test_tasks_contains(sign_id, RequestKind::RespondBidirectional));

        // A completion naming the leg we do track still retires it.
        spawner.leg_completed(sign_id, RequestKind::RespondBidirectional);
        assert!(!spawner.test_requests_contains(&sign_id));
    }

    /// Round timing every node must share, pinned for both build flavours.
    #[test]
    fn round_timeouts_are_pinned() {
        let (organize_posit, ceiling) = if cfg!(feature = "test-feature") {
            (5, 30)
        } else {
            (20, 600)
        };
        assert_eq!(ORGANIZE_POSIT_TIMEOUT, Duration::from_secs(organize_posit));
        assert_eq!(ROUND_TIMEOUT_CEILING, Duration::from_secs(ceiling));
    }

    #[test]
    fn round_timeout_schedule() {
        // Every round must outlast a propose broadcast (<1s) plus accept
        // gathering inside.  For r >= 1 this holds by construction today;
        // the test serves as a guard so the code can't silently drift.
        for r in 0..64usize {
            assert!(
                round_timeout(r) >= ROUND_TIMEOUT_FLOOR,
                "round {r} is too short to complete"
            );
        }

        // Growth is monotonic from round 1, so a request that keeps failing gets
        // more time rather than retrying forever on equally short rounds.
        for r in 1..64usize {
            assert!(
                round_timeout(r + 1) >= round_timeout(r),
                "round {r} is longer than round {}",
                r + 1
            );
        }

        // Rounds must grow past a late node's indexing skew, or the two never
        // overlap: both advance at the same rate, so a fixed ceiling below the
        // skew leaves them permanently offset.
        // In addition, the overlap of the two nodes in the same round must fit a
        // Propose broadcast plus accept gathering inside (`ROUND_TIMEOUT_FLOOR`).
        let settling_overlap = |skew: Duration| {
            (1..1024usize)
                .map(round_timeout)
                .find(|&t| t.saturating_sub(skew) > ROUND_TIMEOUT_FLOOR)
                .map(|t| t - skew)
                .expect("schedule must clear the skew by a full round")
        };

        let skew = ORGANIZE_POSIT_TIMEOUT;
        let wider = 4 * skew;

        // The shared window has to scale with the skew
        // (up to some ceiling to avoid rounds that last hours).
        // `settling_overlap` needs a round that clears the skew by more than
        // ROUND_TIMEOUT_FLOOR. No round exceeds the ceiling, so that's only
        // reachable while the skew leaves enough room under it.
        assert!(
            wider < ROUND_TIMEOUT_CEILING - ROUND_TIMEOUT_FLOOR,
            "the skews compared here must leave a full round of room under the ceiling"
        );
        assert!(
            settling_overlap(wider) > settling_overlap(skew),
            "a 4x larger skew must leave a wider window, not the same floor-sized one"
        );

        // A wedged request keeps rotating rather than vanishing into an
        // unbounded round. `round` derives from a peer-supplied value, so it
        // may be arbitrary.
        assert_eq!(round_timeout(1024), ROUND_TIMEOUT_CEILING);
        assert_eq!(round_timeout(usize::MAX), ROUND_TIMEOUT_CEILING);
    }

    #[tokio::test]
    async fn test_per_chain_sign_limiter_isolation() {
        let limiters: EnumMap<Chain, SignLimiter> = EnumMap::from_fn(|_| SignLimiter::new(1));

        let eth_permit = limiters[Chain::Ethereum]
            .acquire(Duration::from_millis(10))
            .await
            .expect("Ethereum permit acquisition should succeed");

        // Ethereum is now at limit (1/1); second acquire should timeout
        let eth_second = limiters[Chain::Ethereum]
            .acquire(Duration::from_millis(10))
            .await;
        assert!(matches!(eth_second, Err(limiter::SignLimitError::Timeout)));

        // Solana has its own independent limiter pool; should acquire immediately
        let sol_permit = limiters[Chain::Solana]
            .acquire(Duration::from_millis(10))
            .await
            .expect("Solana permit acquisition should succeed despite Ethereum being exhausted");

        // Solana is now also at limit (1/1); second acquire on Solana should timeout
        let sol_second = limiters[Chain::Solana]
            .acquire(Duration::from_millis(10))
            .await;
        assert!(matches!(sol_second, Err(limiter::SignLimitError::Timeout)));

        // Release Ethereum permit; Ethereum can acquire again while Solana is still holding its permit
        drop(eth_permit);
        let eth_third = limiters[Chain::Ethereum]
            .acquire(Duration::from_millis(10))
            .await;
        assert!(eth_third.is_ok());

        drop(sol_permit);
    }

    #[tokio::test]
    async fn test_first_and_second_leg_posit_mailboxes_are_segregated() {
        let mut spawner = setup();
        let sign_id = SignId::new([77u8; 32]);

        // 1. Admit first leg (SignBidirectional)
        spawner.request_bidi(sign_id, Chain::Solana);
        assert!(spawner.test_tasks_contains(sign_id, RequestKind::SignBidirectional));
        assert!(spawner.test_posit_mailboxes_contains(&sign_id, RequestKind::SignBidirectional));
        assert!(
            !spawner.test_posit_mailboxes_contains(&sign_id, RequestKind::RespondBidirectional)
        );

        // 2. Deliver a second leg Propose while first leg is still running.
        // It must NOT be routed into first leg's mailbox. It waits until the second leg spawns.
        spawner.handle_posit(sign_id, RequestKind::RespondBidirectional, propose(999));
        assert!(spawner.test_early_proposes_contains(&sign_id, RequestKind::RespondBidirectional));

        // 3. Supersede first leg with second leg (RespondBidirectional).
        // First leg must be retired/marked dead, and second leg task must be spawned.
        spawner.request_bidi_response(sign_id, Chain::Solana);
        assert!(spawner.test_dead_ids_contains(&sign_id, RequestKind::SignBidirectional));
        assert!(!spawner.test_dead_ids_contains(&sign_id, RequestKind::RespondBidirectional));
        assert!(spawner.test_mailbox_holds(sign_id, RequestKind::RespondBidirectional, 999));
        assert!(!spawner.test_early_proposes_contains(&sign_id, RequestKind::RespondBidirectional));
        assert!(!spawner.test_posit_mailboxes_contains(&sign_id, RequestKind::SignBidirectional));
        assert!(spawner.test_tasks_contains(sign_id, RequestKind::RespondBidirectional));
        assert!(!spawner.test_tasks_contains(sign_id, RequestKind::SignBidirectional));

        // 4. A late first leg Propose arriving after first leg was superseded must be dropped by dead_ids.
        spawner.handle_posit(sign_id, RequestKind::SignBidirectional, propose(111));
        assert!(!spawner.test_early_proposes_contains(&sign_id, RequestKind::SignBidirectional));

        // 5. When the cancelled first leg task yields its exit from tasks.join_next(),
        // handle_task_exit must NOT tear down the running second leg task or its request entry.
        spawner.handle_task_exit(Err((sign_id, RequestKind::SignBidirectional)));
        assert!(spawner.test_tasks_contains(sign_id, RequestKind::RespondBidirectional));
        assert!(spawner.test_requests_contains(&sign_id));
        assert!(spawner.test_posit_mailboxes_contains(&sign_id, RequestKind::RespondBidirectional));
        assert!(!spawner.test_dead_ids_contains(&sign_id, RequestKind::RespondBidirectional));
    }

    #[tokio::test]
    async fn test_abort_chain_retires_buffered_next_leg_posits() {
        let mut spawner = setup();
        let sign_id = SignId::new([88u8; 32]);

        // 1. Admit first leg (SignBidirectional)
        spawner.request_bidi(sign_id, Chain::Solana);
        assert!(spawner.test_tasks_contains(sign_id, RequestKind::SignBidirectional));
        assert!(spawner.test_posit_mailboxes_contains(&sign_id, RequestKind::SignBidirectional));

        // 2. Deliver a second leg Propose while first leg is still running (sent by ahead peers)
        spawner.handle_posit(sign_id, RequestKind::RespondBidirectional, propose(123));
        assert!(spawner.test_early_proposes_contains(&sign_id, RequestKind::RespondBidirectional));

        // 3. Abort chain: must retire first leg AND buffered second leg posits
        spawner.abort_chain(Chain::Solana);
        assert!(!spawner.test_tasks_contains(sign_id, RequestKind::SignBidirectional));
        assert!(!spawner.test_requests_contains(&sign_id));
        assert!(!spawner.test_posit_mailboxes_contains(&sign_id, RequestKind::SignBidirectional));
        assert!(!spawner.test_early_proposes_contains(&sign_id, RequestKind::RespondBidirectional));
        assert!(spawner.test_dead_ids_contains(&sign_id, RequestKind::SignBidirectional));
        assert!(spawner.test_dead_ids_contains(&sign_id, RequestKind::RespondBidirectional));
        assert_eq!(spawner.test_dead_ids_len(), 1);
    }

    #[tokio::test]
    async fn test_completion_retires_buffered_next_leg_posits() {
        let mut spawner = setup();
        let sign_id = SignId::new([89u8; 32]);

        // 1. Admit first leg (SignBidirectional)
        spawner.request_bidi(sign_id, Chain::Solana);
        assert!(spawner.test_tasks_contains(sign_id, RequestKind::SignBidirectional));

        // 2. Deliver a second leg Propose while first leg is still running
        spawner.handle_posit(sign_id, RequestKind::RespondBidirectional, propose(124));
        assert!(spawner.test_early_proposes_contains(&sign_id, RequestKind::RespondBidirectional));

        // 3. Completion arrives: must retire first leg AND buffered second leg posits, consuming exactly 1 LRU slot
        spawner.completion(sign_id);
        assert!(!spawner.test_tasks_contains(sign_id, RequestKind::SignBidirectional));
        assert!(!spawner.test_requests_contains(&sign_id));
        assert!(!spawner.test_posit_mailboxes_contains(&sign_id, RequestKind::SignBidirectional));
        assert!(!spawner.test_early_proposes_contains(&sign_id, RequestKind::RespondBidirectional));
        assert!(spawner.test_dead_ids_contains(&sign_id, RequestKind::SignBidirectional));
        assert!(spawner.test_dead_ids_contains(&sign_id, RequestKind::RespondBidirectional));
        assert!(spawner.test_dead_ids_contains(&sign_id, RequestKind::Sign));
        assert_eq!(spawner.test_dead_ids_len(), 1);
    }

    #[tokio::test]
    async fn test_untracked_completion_aborts_task_and_uses_single_lru_slot() {
        let mut spawner = setup();
        let sign_id = SignId::new([90u8; 32]);

        // Spawn a task directly without entering requests (simulating untracked task)
        spawner
            .tasks
            .spawn((sign_id, RequestKind::RespondBidirectional), async move {
                std::future::pending::<Result<(), SignError>>().await
            });
        assert!(spawner.test_tasks_contains(sign_id, RequestKind::RespondBidirectional));
        assert!(!spawner.test_requests_contains(&sign_id));

        // Untracked completion arrives
        let aborted = spawner.retire_all(sign_id, "completion");
        assert!(aborted, "retire_all must report that a task was aborted");
        assert!(!spawner.test_tasks_contains(sign_id, RequestKind::RespondBidirectional));
        assert_eq!(spawner.test_dead_ids_len(), 1);
        assert!(spawner.test_dead_ids_contains(&sign_id, RequestKind::Sign));
        assert!(spawner.test_dead_ids_contains(&sign_id, RequestKind::SignBidirectional));
        assert!(spawner.test_dead_ids_contains(&sign_id, RequestKind::RespondBidirectional));
    }

    #[tokio::test]
    async fn test_refused_request_blocks_posits_across_all_kinds() {
        let mut spawner = setup();
        let sign_id = SignId::new([91u8; 32]);

        // Pre-buffer posits for Sign and RespondBidirectional
        spawner.handle_posit(sign_id, RequestKind::Sign, propose(0));
        spawner.handle_posit(sign_id, RequestKind::RespondBidirectional, propose(0));
        assert!(spawner.test_early_proposes_contains(&sign_id, RequestKind::Sign));
        assert!(spawner.test_early_proposes_contains(&sign_id, RequestKind::RespondBidirectional));

        // Refuse the request via attestation path
        spawner.request_reserved(sign_id);

        // All early Proposes must be cleared
        assert!(!spawner.test_early_proposes_contains(&sign_id, RequestKind::Sign));
        assert!(!spawner.test_early_proposes_contains(&sign_id, RequestKind::RespondBidirectional));
        assert_eq!(spawner.test_dead_ids_len(), 1);

        // Late posits for any kind must be dropped and cannot be kept again
        for kind in [
            RequestKind::Sign,
            RequestKind::SignBidirectional,
            RequestKind::RespondBidirectional,
        ] {
            spawner.handle_posit(sign_id, kind, propose(0));
            assert!(!spawner.test_early_proposes_contains(&sign_id, kind));
        }
    }

    /// A Propose that arrives before its request is tracked waits per sender, newest round
    /// winning, and reaches the task's mailbox when the request spawns, held or not.
    #[tokio::test]
    async fn test_early_propose_reaches_the_task_mailbox() {
        let mut spawner = setup();
        let sign_id = SignId::new([21u8; 32]);
        spawner.handle_posit(
            sign_id,
            RequestKind::Sign,
            SignPositMessage {
                round: 1,
                ..propose(8)
            },
        );
        spawner.handle_posit(sign_id, RequestKind::Sign, propose(7));
        assert!(!spawner.test_posit_mailboxes_contains(&sign_id, RequestKind::Sign));
        assert!(spawner.test_early_proposes_contains(&sign_id, RequestKind::Sign));

        spawner.request_sign(sign_id, Chain::Solana);
        assert!(!spawner.test_early_proposes_contains(&sign_id, RequestKind::Sign));
        assert!(spawner.test_mailbox_holds(sign_id, RequestKind::Sign, 8));

        // Held for governance: tracked but without a mailbox, so the Propose waits the same way.
        let held = SignId::new([22u8; 32]);
        spawner.governance.is_running = false;
        let entry = spawner.sign_entry(held, Chain::Solana);
        spawner.add_request(entry);
        spawner.handle_posit(held, RequestKind::Sign, propose(9));
        assert!(spawner.test_early_proposes_contains(&held, RequestKind::Sign));
        spawner.governance.is_running = true;
        spawner.tasks.abort_all();
        spawner.spawn_tasks();
        assert!(spawner.test_mailbox_holds(held, RequestKind::Sign, 9));
    }

    /// Accept, Reject and Start only go to a node that already runs the task.
    #[tokio::test]
    async fn test_only_proposes_wait_for_an_untracked_request() {
        let mut spawner = setup();
        let sign_id = SignId::new([23u8; 32]);
        for action in [
            PositAction::Accept,
            PositAction::RejectWithReason(PositRejectReason::InvalidRequest),
            PositAction::Start(vec![Participant::from(1)]),
        ] {
            spawner.handle_posit(
                sign_id,
                RequestKind::Sign,
                SignPositMessage {
                    action,
                    ..propose(0)
                },
            );
        }
        assert!(!spawner.test_early_proposes_contains(&sign_id, RequestKind::Sign));
        assert!(!spawner.test_posit_mailboxes_contains(&sign_id, RequestKind::Sign));
    }

    /// A sender proposing for too many untracked requests pushes out only its own oldest.
    #[tokio::test]
    async fn test_early_proposes_are_bounded_per_sender() {
        let mut spawner = setup();
        let other = SignId::new([5u8; 32]);
        spawner.handle_posit(
            other,
            RequestKind::Sign,
            SignPositMessage {
                from: Participant::from(2),
                ..propose(7)
            },
        );
        let flood_id = |i: u64| {
            let mut id = [1u8; 32];
            id[..8].copy_from_slice(&i.to_le_bytes());
            SignId::new(id)
        };
        for i in 0..=EARLY_PROPOSES_PER_SENDER as u64 {
            spawner.handle_posit(flood_id(i), RequestKind::Sign, propose(0));
        }
        assert_eq!(
            spawner.early_proposes[&Participant::from(1)].len(),
            EARLY_PROPOSES_PER_SENDER
        );
        assert!(!spawner.test_early_proposes_contains(&flood_id(0), RequestKind::Sign));
        let newest = flood_id(EARLY_PROPOSES_PER_SENDER as u64);
        assert!(spawner.test_early_proposes_contains(&newest, RequestKind::Sign));
        assert!(spawner.test_early_proposes_contains(&other, RequestKind::Sign));
    }

    /// An early Propose older than the round ceiling is for an ended round, so spawning
    /// its request does not deliver it.
    #[tokio::test(start_paused = true)]
    async fn test_early_proposes_expire_after_the_round_ceiling() {
        let mut spawner = setup();
        let stale = SignId::new([31u8; 32]);
        spawner.handle_posit(stale, RequestKind::Sign, propose(0));
        tokio::time::advance(ROUND_TIMEOUT_CEILING + Duration::from_secs(1)).await;

        spawner.request_sign(stale, Chain::Solana);
        assert!(!spawner.test_early_proposes_contains(&stale, RequestKind::Sign));
        assert!(!spawner.test_mailbox_holds(stale, RequestKind::Sign, 0));
    }

    /// An expired early Propose does not block a fresher one with a lower round.
    #[tokio::test(start_paused = true)]
    async fn test_expired_early_propose_yields_to_a_lower_round() {
        let mut spawner = setup();
        let sign_id = SignId::new([32u8; 32]);
        spawner.handle_posit(
            sign_id,
            RequestKind::Sign,
            SignPositMessage {
                round: 5,
                ..propose(5)
            },
        );
        tokio::time::advance(ROUND_TIMEOUT_CEILING + Duration::from_secs(1)).await;
        spawner.handle_posit(
            sign_id,
            RequestKind::Sign,
            SignPositMessage {
                round: 1,
                ..propose(1)
            },
        );

        spawner.request_sign(sign_id, Chain::Solana);
        assert!(spawner.test_mailbox_holds(sign_id, RequestKind::Sign, 1));
    }

    /// A governance change drops the early Proposes of senders that left, and all on a new epoch.
    #[tokio::test]
    async fn test_governance_change_prunes_early_proposes() {
        let mut spawner = setup();
        let stays = SignId::new([33u8; 32]);
        let leaves = SignId::new([34u8; 32]);
        let mut governance = spawner.governance.clone();
        governance.participants.insert(Participant::from(1));
        spawner.handle_posit(stays, RequestKind::Sign, propose(0));
        spawner.handle_posit(
            leaves,
            RequestKind::Sign,
            SignPositMessage {
                from: Participant::from(2),
                ..propose(0)
            },
        );

        spawner.prune_early_proposes(governance.epoch, &governance);
        assert!(spawner.test_early_proposes_contains(&stays, RequestKind::Sign));
        assert!(!spawner.test_early_proposes_contains(&leaves, RequestKind::Sign));

        let old_epoch = governance.epoch;
        governance.epoch += 1;
        spawner.prune_early_proposes(old_epoch, &governance);
        assert!(!spawner.test_early_proposes_contains(&stays, RequestKind::Sign));
    }

    /// A respawn keeps mailboxes; a pause drops them, so a held request only keeps Proposes.
    #[tokio::test]
    async fn test_governance_pause_drops_mailboxes() {
        let mut spawner = setup();
        let sign_id = SignId::new([35u8; 32]);
        spawner.request_sign(sign_id, Chain::Solana);
        let mut governance = spawner.governance.clone();
        spawner.prune_early_proposes(governance.epoch, &governance);
        assert!(spawner.test_posit_mailboxes_contains(&sign_id, RequestKind::Sign));

        governance.is_running = false;
        spawner.prune_early_proposes(governance.epoch, &governance);
        assert!(!spawner.test_posit_mailboxes_contains(&sign_id, RequestKind::Sign));

        let accept = SignPositMessage {
            action: PositAction::Accept,
            ..propose(0)
        };
        spawner.handle_posit(sign_id, RequestKind::Sign, accept);
        assert!(!spawner.test_early_proposes_contains(&sign_id, RequestKind::Sign));
        spawner.handle_posit(sign_id, RequestKind::Sign, propose(4));
        assert!(spawner.test_early_proposes_contains(&sign_id, RequestKind::Sign));
    }
}
