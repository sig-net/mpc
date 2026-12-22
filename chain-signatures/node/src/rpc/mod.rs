mod near_governance;

use crate::backlog::{Backlog, Publishing, SignEntry};
use crate::config::Config;
use crate::protocol::contract::RunningContractState;
use crate::protocol::contract::primitives::{ParticipantMap, Participants};
use crate::protocol::{Chain, IndexedSignRequest, ProtocolState};
use crate::sign_bidirectional::{BidirectionalProgress, SignStatus};
use crate::types::CheckpointWatcher;
use enum_map::EnumMap;
use std::collections::BTreeSet;
use std::mem::DropGuard;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

pub use near_governance::{CheckpointVoteOutcome, NearGovernanceClient};

use cait_sith::protocol::Participant;
use dashmap::{DashMap, DashSet, mapref::entry::Entry};
use k256::AffinePoint;
use mpc_chain_integration_core::{
    ChainPublisher, PublishAction,
    utils::retry::{RetryConfig, SharedBackoff, retry_op, retry_rpc},
};
pub use mpc_contract::primitives::{Read, View};
use mpc_primitives::{CheckpointDigest, RequestKind, SignId, SignKind, Signature};

use near_account_id::AccountId;
use std::collections::HashMap;
use std::time::{Duration, Instant};
use tokio::sync::{mpsc, watch};
use tokio_util::sync::CancellationToken;

/// The maximum number of concurrent RPC requests the system can make
const MAX_CONCURRENT_RPC_REQUESTS: usize = 1024;
/// The update interval to fetch and update the contract's state
const UPDATE_INTERVAL: Duration = Duration::from_secs(10);

/// First delay of the backoff between attempts to publish a response or vote
/// for a checkpoint. Jitter can double it. A proposer's first retry must land
/// inside `DEFAULT_OBSERVE_MARGIN`, which a test in `publish_failover` checks.
pub(crate) const PUBLISH_MIN_DELAY: Duration = Duration::from_secs(5);
/// Cap of that backoff. Both retry without limit, so the delay must stop
/// growing.
const PUBLISH_MAX_DELAY: Duration = Duration::from_secs(60);

/// The maximum time to wait for a checkpoint vote to complete before retrying
const VOTE_CHECKPOINT_TIMEOUT: Duration = Duration::from_secs(30);
const VOTE_CHECKPOINT_RETRY: RetryConfig = RetryConfig {
    max_times: usize::MAX,
    min_delay: PUBLISH_MIN_DELAY,
    max_delay: PUBLISH_MAX_DELAY,
    jitter: true,
};

/// Which response a publish carries. The two legs of a bidirectional request
/// share a sign id, so this is what keeps the dispatch loop's in-flight set from
/// treating a second leg as a duplicate of its first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum PublishKind {
    /// The signed transaction (an ordinary request's only response, or leg 1).
    Response,
    /// The signed execution outcome (leg 2).
    BidirectionalResponse,
}

impl PublishKind {
    fn of(kind: &SignKind) -> Self {
        match kind {
            SignKind::Sign | SignKind::SignBidirectional(_) => PublishKind::Response,
            SignKind::RespondBidirectional(_) => PublishKind::BidirectionalResponse,
        }
    }

    /// Whether an entry in `status` still waits for this response. A leg the
    /// entry has moved past was observed on chain, so publishing it again only
    /// adds a duplicate.
    fn awaited_in(self, status: &SignStatus) -> bool {
        match status {
            SignStatus::Sign(_) | SignStatus::Bidirectional(BidirectionalProgress::Initial(_)) => {
                self == PublishKind::Response
            }
            SignStatus::Bidirectional(BidirectionalProgress::Final { .. }) => {
                self == PublishKind::BidirectionalResponse
            }
            SignStatus::Bidirectional(
                BidirectionalProgress::Executing(_) | BidirectionalProgress::Parked(_),
            ) => false,
        }
    }
}

/// The backlog as a Midnight publisher's [`ResponseAwaiter`], so a publish queued behind
/// others re-checks its entry once its turn comes.
pub struct BacklogAwaiter(Backlog);

impl BacklogAwaiter {
    pub fn new(backlog: Backlog) -> Self {
        Self(backlog)
    }
}

#[async_trait::async_trait]
impl mpc_chain_midnight::ResponseAwaiter for BacklogAwaiter {
    async fn still_awaited(&self, action: &PublishAction) -> anyhow::Result<bool> {
        publish_still_awaited(&self.0, action).await
    }
}

/// A second leg waiting for its source chain to catch up: expected, so retried quietly.
#[derive(Debug, thiserror::Error)]
#[error("{0} is not caught up")]
struct SourceNotCaughtUp(Chain);

/// Whether this node's backlog still waits for the response `action` carries.
/// An entry that left the backlog was answered on chain or pruned by consensus.
/// Either way there is nothing left to publish. Errs, for a retry, on a second leg
/// whose source chain is behind: the backlog may still hold it after it was answered.
async fn publish_still_awaited(backlog: &Backlog, action: &PublishAction) -> anyhow::Result<bool> {
    let request = &action.request;
    let awaited = backlog
        .get(request.chain, &request.id)
        .await
        .is_some_and(|entry| PublishKind::of(&request.kind).awaited_in(entry.status()));
    if awaited
        && request.request_kind() == RequestKind::RespondBidirectional
        && !backlog.is_caught_up(request.chain)
        // At the cap only the blocks since the cap are missing, so a started second leg finishes.
        && backlog.checkpoints().has_slot(request.chain)
    {
        return Err(SourceNotCaughtUp(request.chain).into());
    }
    Ok(awaited)
}

/// Checkpoint votes admitted by the dispatch loop: each digest maps to the
/// ticket of the one task voting it.
///
/// A digest is admitted at most once and only above the last observed
/// consensus height; entries at or below that height are pruned. An entry is
/// kept once the contract answers its vote, so the same digest is not
/// submitted again, and released when its task stops without an answer.
#[derive(Clone, Default)]
struct CheckpointVotes {
    tickets: Arc<DashMap<CheckpointDigest, u64>>,
    next_ticket: Arc<AtomicU64>,
}

impl CheckpointVotes {
    /// Admits `checkpoint` and returns its ticket, or `None` if the digest is
    /// already admitted or at or below `settled_height`.
    fn admit(&self, checkpoint: CheckpointDigest, settled_height: Option<u64>) -> Option<u64> {
        if let Some(settled) = settled_height {
            self.tickets.retain(|admitted, _| {
                admitted.chain != checkpoint.chain || admitted.height > settled
            });
            if checkpoint.height <= settled {
                return None;
            }
        }
        match self.tickets.entry(checkpoint) {
            Entry::Occupied(_) => None,
            Entry::Vacant(vacant) => {
                let ticket = self.next_ticket.fetch_add(1, Ordering::Relaxed);
                vacant.insert(ticket);
                Some(ticket)
            }
        }
    }

    /// Releases `checkpoint` for re-admission if `ticket` still holds it, so a
    /// task outliving its entry cannot release a replacement's.
    fn release(&self, checkpoint: &CheckpointDigest, ticket: u64) {
        self.tickets
            .remove_if(checkpoint, |_, held| *held == ticket);
    }

    /// Forgets every vote for `chain`; its tasks are cancelled separately.
    fn abort(&self, chain: Chain) {
        self.tickets.retain(|admitted, _| admitted.chain != chain);
    }

    #[cfg(test)]
    fn ticket(&self, checkpoint: &CheckpointDigest) -> Option<u64> {
        self.tickets.get(checkpoint).map(|ticket| *ticket)
    }
}

/// A chain's checkpoint-vote cancellation state; both fields change together on abort.
#[derive(Default)]
struct CheckpointVoteScope {
    /// Cancels every vote task spawned in this scope.
    cancellation: CancellationToken,
    /// When the previous scope was aborted.
    aborted_at: Option<Instant>,
}

impl CheckpointVoteScope {
    /// Whether a vote created at `created_at` predates the last abort.
    fn is_stale(&self, created_at: Instant) -> bool {
        self.aborted_at
            .is_some_and(|aborted_at| aborted_at >= created_at)
    }

    /// Cancels this scope's vote tasks and starts a fresh scope.
    fn abort(&mut self) {
        self.cancellation.cancel();
        *self = Self {
            cancellation: CancellationToken::new(),
            aborted_at: Some(Instant::now()),
        };
    }
}

pub enum RpcAction {
    Publish(PublishAction),
    VoteCheckpoint {
        checkpoint: CheckpointDigest,
        created_at: Instant,
    },
    AbortCheckpoints(Chain),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GovernanceInfo {
    pub me: Participant,
    pub threshold: usize,
    pub epoch: u64,
    pub public_key: mpc_crypto::PublicKey,
    pub participants: BTreeSet<Participant>,
    pub is_running: bool,
}

#[derive(Clone)]
pub struct RpcChannel {
    pub tx: mpsc::Sender<RpcAction>,
}

impl RpcChannel {
    /// Enqueues a vote for `checkpoint`. Fails only if the dispatcher is gone.
    pub async fn vote_checkpoint(&self, checkpoint: CheckpointDigest) -> anyhow::Result<()> {
        self.tx
            .send(RpcAction::VoteCheckpoint {
                checkpoint,
                created_at: Instant::now(),
            })
            .await
            .map_err(|_| {
                anyhow::anyhow!("rpc channel closed; vote for {checkpoint:?} not enqueued")
            })
    }

    pub async fn abort_checkpoints(&self, chain: Chain) {
        if let Err(err) = self.tx.send(RpcAction::AbortCheckpoints(chain)).await {
            tracing::error!(%err, ?chain, "failed to send RPC chain abort");
        }
    }

    pub fn publish(&self, entry: SignEntry<Publishing>) {
        let request = Arc::clone(entry.request());
        self.publish_signature(request, *entry.signature(), entry.participants().to_vec());
    }

    fn publish_signature(
        &self,
        request: Arc<IndexedSignRequest>,
        signature: Signature,
        participants: Vec<Participant>,
    ) {
        let rpc = self.clone();
        tokio::spawn(async move {
            if let Err(err) = rpc
                .tx
                .send(RpcAction::Publish(PublishAction {
                    request,
                    signature,
                    participants,
                    timestamp: Instant::now(),
                }))
                .await
            {
                tracing::error!(%err, "failed to send publish action");
            }
        });
    }
}

#[derive(Clone)]
pub struct ContractStateWatcher {
    account_id: AccountId,
    contract_state: watch::Receiver<Option<ProtocolState>>,
}

impl ContractStateWatcher {
    pub fn new(id: &AccountId) -> (Self, watch::Sender<Option<ProtocolState>>) {
        let (tx, rx) = watch::channel(None);
        (
            Self {
                account_id: id.clone(),
                contract_state: rx,
            },
            tx,
        )
    }

    pub fn with(
        id: &AccountId,
        state: ProtocolState,
    ) -> (Self, watch::Sender<Option<ProtocolState>>) {
        // Set the initial state to be None so that `changed()` will pick up the first state change.
        let (tx, rx) = watch::channel(None);
        let _ = tx.send(Some(state));
        (
            Self {
                account_id: id.clone(),
                contract_state: rx,
            },
            tx,
        )
    }

    pub fn with_running(
        node_id: &AccountId,
        public_key: AffinePoint,
        threshold: usize,
        participants: Participants,
    ) -> (Self, watch::Sender<Option<ProtocolState>>) {
        Self::with(
            node_id,
            ProtocolState::Running(RunningContractState {
                epoch: 0,
                public_key,
                participants,
                leave_votes: Default::default(),
                threshold,
                threshold_votes: Default::default(),
            }),
        )
    }

    pub fn account_id(&self) -> &AccountId {
        &self.account_id
    }

    pub fn borrow_state(&self) -> watch::Ref<'_, Option<ProtocolState>> {
        self.contract_state.borrow()
    }

    pub fn state(&self) -> Option<ProtocolState> {
        self.borrow_state().clone()
    }

    pub fn governance(&self) -> Option<GovernanceInfo> {
        self.state()?.governance(&self.account_id)
    }

    /// Waits for the next contract state. A closed channel is an error, not something to wait on.
    pub async fn changed(&mut self) -> anyhow::Result<()> {
        self.contract_state
            .changed()
            .await
            .map_err(|_| anyhow::anyhow!("contract state channel closed"))
    }

    pub async fn wait_governance(&mut self) -> anyhow::Result<GovernanceInfo> {
        loop {
            if let Some(governance) = self.governance() {
                return Ok(governance);
            }
            self.changed().await?;
        }
    }

    pub async fn next_state(&mut self) -> anyhow::Result<Option<ProtocolState>> {
        self.changed().await?;
        Ok(self.contract_state.borrow_and_update().clone())
    }

    pub async fn next_governance(
        &mut self,
        current: GovernanceInfo,
    ) -> anyhow::Result<GovernanceInfo> {
        loop {
            self.changed().await?;
            let Some(state) = self.contract_state.borrow_and_update().clone() else {
                continue;
            };
            let next = state.governance(&self.account_id).unwrap_or_else(|| {
                let mut stale = current.clone();
                stale.is_running = false;
                stale
            });
            if next != current {
                tracing::info!(old = ?current, new = ?next, "signing governance changed");
                return Ok(next);
            }
        }
    }

    pub fn participants(&self) -> Option<Participants> {
        match self.borrow_state().as_ref()? {
            ProtocolState::Initializing(state) => Some(state.candidates.clone().into()),
            ProtocolState::Running(state) => Some(state.participants.clone()),
            ProtocolState::Resharing(state) => Some(state.new_participants.clone()),
        }
    }

    pub async fn me(&self) -> Option<Participant> {
        match self.borrow_state().as_ref()? {
            ProtocolState::Initializing(_) => None,
            ProtocolState::Running(state) => state
                .participants
                .find_participant(&self.account_id)
                .copied(),
            ProtocolState::Resharing(state) => state
                .new_participants
                .find_participant(&self.account_id)
                .copied(),
        }
    }

    pub async fn public_key(&self) -> Option<AffinePoint> {
        match self.borrow_state().as_ref()? {
            ProtocolState::Initializing(_) => None,
            ProtocolState::Running(state) => Some(state.public_key),
            ProtocolState::Resharing(_) => None,
        }
    }

    /// Wait until the public key is available and return it
    pub async fn wait_public_key(&mut self) -> anyhow::Result<AffinePoint> {
        loop {
            if let Some(pk) = self.public_key().await {
                return Ok(pk);
            }
            self.changed().await?;
        }
    }

    pub async fn info(&self) -> Option<(usize, Participant)> {
        match self.state()? {
            ProtocolState::Initializing(_) => None,
            ProtocolState::Running(state) => Some((
                state.threshold,
                *state.participants.find_participant(&self.account_id)?,
            )),
            ProtocolState::Resharing(state) => Some((
                state.threshold,
                *state.new_participants.find_participant(&self.account_id)?,
            )),
        }
    }

    pub async fn wait_info(&mut self) -> anyhow::Result<(usize, Participant)> {
        loop {
            if let Some((threshold, participant)) = self.info().await {
                return Ok((threshold, participant));
            }
            self.changed().await?;
        }
    }

    pub async fn participant_map(&self) -> ParticipantMap {
        let Some(state) = self.state().clone() else {
            return ParticipantMap::Zero;
        };

        match state {
            ProtocolState::Initializing(state) => {
                ParticipantMap::One(state.candidates.clone().into())
            }
            ProtocolState::Running(state) => ParticipantMap::One(state.participants.clone()),
            ProtocolState::Resharing(state) => ParticipantMap::Two(
                state.new_participants.clone(),
                state.old_participants.clone(),
            ),
        }
    }

    /// Create a list of contract states that share a single channel but use different account ids.
    #[cfg(feature = "test-feature")]
    pub fn test_batch(
        ids: &[AccountId],
        state: ProtocolState,
    ) -> (Vec<Self>, watch::Sender<Option<ProtocolState>>) {
        let (tx, rx) = watch::channel(Some(state));
        let selfs = ids
            .iter()
            .map(|id| Self {
                account_id: id.clone(),
                contract_state: rx.clone(),
            })
            .collect();
        (selfs, tx)
    }
}

pub struct RpcExecutor {
    /// The NEAR governance client used to fetch contract state and config.
    near: NearGovernanceClient,
    /// The publishers for each chain.
    publishers: HashMap<Chain, Arc<dyn ChainPublisher>>,
    /// The receiver for incoming RPC actions.
    action_rx: mpsc::Receiver<RpcAction>,
}

impl RpcExecutor {
    pub async fn new(
        near: NearGovernanceClient,
        publishers: HashMap<Chain, Arc<dyn ChainPublisher>>,
    ) -> (RpcChannel, Self) {
        let (tx, action_rx) = mpsc::channel(MAX_CONCURRENT_RPC_REQUESTS);
        (
            RpcChannel { tx },
            Self {
                near,
                publishers,
                action_rx,
            },
        )
    }

    pub async fn run(
        mut self,
        backlog: Backlog,
        contract: watch::Sender<Option<ProtocolState>>,
        config: watch::Sender<Config>,
        checkpoints: EnumMap<Chain, watch::Sender<Option<CheckpointDigest>>>,
    ) -> anyhow::Result<()> {
        // Checkpoint votes stop once the contract's consensus checkpoint reaches them.
        let consensus = EnumMap::from_fn(|chain| checkpoints[chain].subscribe());

        // Spin up update task for updating contract state, config and checkpoints
        let near = self.near.clone();
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(UPDATE_INTERVAL);
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                interval.tick().await;
                update_contract_data(&near, &contract, &config, &checkpoints).await;
            }
        });

        Self::dispatch_loop(
            &self.publishers,
            Some(backlog),
            Some(self.near.clone()),
            &consensus,
            &mut self.action_rx,
        )
        .await;
        anyhow::bail!("rpc action channel closed")
    }

    /// Dispatches incoming RPC actions to the appropriate chain publishers.
    async fn dispatch_loop(
        publishers: &HashMap<Chain, Arc<dyn ChainPublisher>>,
        backlog: Option<Backlog>,
        near: Option<NearGovernanceClient>,
        consensus: &EnumMap<Chain, CheckpointWatcher>,
        action_rx: &mut mpsc::Receiver<RpcAction>,
    ) {
        let mut vote_scopes = EnumMap::<Chain, CheckpointVoteScope>::default();
        let checkpoint_votes = CheckpointVotes::default();
        // Keep track of in-flight publish requests to avoid duplicate publishes.
        // Keyed by publish kind too: the two legs of a bidirectional request share
        // a sign id, and a first leg still retrying must not block its second.
        let in_flight: Arc<DashSet<(Chain, SignId, PublishKind)>> = Arc::new(DashSet::new());
        loop {
            let Some(action) = action_rx.recv().await else {
                return;
            };

            match action {
                RpcAction::Publish(action) => {
                    let chain = action.request.chain;
                    let Some(publisher) = publishers.get(&chain) else {
                        tracing::warn!(?chain, "no publisher configured for chain");
                        continue;
                    };

                    let sign_id = action.request.id;
                    let key = (chain, sign_id, PublishKind::of(&action.request.kind));
                    if !in_flight.insert(key) {
                        tracing::info!(
                            ?sign_id,
                            ?chain,
                            "publish already in flight; skipping duplicate"
                        );
                        continue;
                    }

                    let publisher = publisher.clone();
                    let backlog = backlog.clone();
                    let in_flight = in_flight.clone();
                    tokio::spawn(async move {
                        // Releases the `SignId` from the in-flight set however the publish ends,
                        // including during a panic unwind, so the slot is freed for re-publish.
                        let _guard = DropGuard::new((in_flight, key), |(in_flight, id)| {
                            in_flight.remove(&id);
                        });
                        execute_publish(publisher, backlog, action).await;
                    });
                }
                RpcAction::VoteCheckpoint {
                    checkpoint,
                    created_at,
                } => {
                    let chain = checkpoint.chain;
                    if vote_scopes[chain].is_stale(created_at) {
                        tracing::info!(?chain, ?checkpoint, "discarding stale checkpoint vote");
                        continue;
                    }

                    let Some(near) = near.clone() else {
                        tracing::error!(?checkpoint, "checkpoint vote has no governance client");
                        continue;
                    };

                    let settled_height = consensus[chain].borrow().map(|latest| latest.height);
                    let Some(ticket) = checkpoint_votes.admit(checkpoint, settled_height) else {
                        tracing::debug!(
                            ?checkpoint,
                            ?settled_height,
                            "skipping checkpoint vote: already admitted or settled by consensus"
                        );
                        continue;
                    };

                    tokio::spawn(run_checkpoint_vote(
                        checkpoint_votes.clone(),
                        checkpoint,
                        ticket,
                        vote_scopes[chain].cancellation.clone(),
                        consensus[chain].clone(),
                        execute_vote_checkpoint(near, checkpoint),
                    ));
                }
                RpcAction::AbortCheckpoints(chain) => {
                    vote_scopes[chain].abort();
                    checkpoint_votes.abort(chain);
                    tracing::info!(?chain, "cancelled checkpoint vote tasks");
                }
            }
        }
    }
}

async fn update_contract_data(
    near: &NearGovernanceClient,
    contract: &watch::Sender<Option<ProtocolState>>,
    config: &watch::Sender<Config>,
    checkpoints: &EnumMap<Chain, watch::Sender<Option<CheckpointDigest>>>,
) {
    let reads = vec![Read::State, Read::Config, Read::Checkpoints];
    let views = match near.read(reads).await {
        Ok(views) => views,
        Err(error) => {
            tracing::error!(?error, "could not fetch contract data via read");
            return;
        }
    };

    let mut state_view = None;
    let mut config_view = None;
    let mut checkpoints_view = None;

    for view in views {
        match view {
            View::State(s) => state_view = Some(*s),
            View::Config(c) => config_view = Some(c),
            View::Checkpoints(cp) => checkpoints_view = Some(cp),
        }
    }

    if let Some(state) = state_view
        && let Ok(protocol_state) = ProtocolState::try_from(state)
    {
        contract.send_if_modified(|old_state| {
            if let Some(old_state) = old_state
                && *old_state == protocol_state
            {
                return false;
            }
            *old_state = Some(protocol_state);
            true
        });
    }

    if let Some(contract_config) = config_view {
        config.send_if_modified(|c| c.update(contract_config));
    }

    if let Some(signed_checkpoints) = checkpoints_view {
        for (chain, tx) in checkpoints {
            let new_digest = signed_checkpoints.get(&chain).copied();
            tx.send_if_modified(|old| {
                if *old == new_digest {
                    return false;
                }
                *old = new_digest;
                true
            });
        }
    }
}

/// Publish the signature and retry if it fails, logging the error and retry attempt. Shared by all chain publishers.
/// With a `backlog`, each attempt first checks that this node still waits for the
/// response: once any node's response is observed, a retry would only land a duplicate.
pub async fn execute_publish(
    publisher: Arc<dyn ChainPublisher>,
    backlog: Option<Backlog>,
    action: PublishAction,
) {
    let chain = action.request.chain;
    let sign_id = action.request.id;

    tracing::info!(
        ?sign_id,
        ?chain,
        started_at = ?action.timestamp.elapsed(),
        "trying to publish signature",
    );

    let retry_config = RetryConfig {
        max_times: usize::MAX,
        min_delay: PUBLISH_MIN_DELAY,
        max_delay: PUBLISH_MAX_DELAY,
        jitter: true,
    };

    let publish_res = retry_op!(
        Duration::MAX, // Prevent from timing out
        retry_config,
        "publish",
        // Log the error and retry attempt
        |attempt, err, sleep| {
            if err.chain().any(|cause| cause.is::<SourceNotCaughtUp>()) {
                tracing::debug!(
                    ?sign_id,
                    retry_count = attempt,
                    ?chain,
                    "holding publish ({err:#}), retrying in {sleep:?}"
                );
            } else {
                tracing::warn!(
                    ?sign_id,
                    retry_count = attempt,
                    elapsed = ?action.timestamp.elapsed(),
                    ?chain,
                    "failed to publish ({err:#}), retrying in {sleep:?}"
                );
            }
        },
        // Try to publish the signature
        {
            if let Some(backlog) = &backlog
                && !publish_still_awaited(backlog, &action).await?
            {
                tracing::info!(
                    ?sign_id,
                    ?chain,
                    elapsed = ?action.timestamp.elapsed(),
                    "response no longer awaited; dropping publish"
                );
                return Ok(());
            }
            publisher.publish_signature(&action).await
        }
    );

    // TODO: Consider adding a metric update for failed publish attempts here, if needed.
    // Errors out only on a terminal verdict, on any attempt — `usize::MAX` never
    // exhausts a retryable one, and backon skips notify for predicate-rejected errors.
    // TODO: type the retry exit (terminal vs exhausted vs timed out) and match on it,
    // so the message cannot describe an exit that did not fire.
    if let Err(error) = publish_res {
        tracing::error!(
            ?sign_id,
            ?chain,
            elapsed = ?action.timestamp.elapsed(),
            "publish refused terminally, leaving it for failover ({error:#})"
        );
    }
}

/// Runs one admitted checkpoint vote until the contract answers it, it ends
/// in an error, it is cancelled, or consensus reaches its height. Only an
/// answer keeps the digest admitted; any other ending — a terminal transport
/// refusal after one attempt included — releases it, and a later boundary's
/// checkpoint admits a fresh vote.
async fn run_checkpoint_vote<Fut>(
    votes: CheckpointVotes,
    checkpoint: CheckpointDigest,
    ticket: u64,
    cancellation: CancellationToken,
    consensus: CheckpointWatcher,
    vote: Fut,
) where
    Fut: std::future::Future<Output = anyhow::Result<CheckpointVoteOutcome>>,
{
    let answered = tokio::select! {
        _ = cancellation.cancelled() => {
            tracing::info!(?checkpoint, "cancelled checkpoint vote");
            false
        }
        _ = consensus_reaches(consensus, checkpoint.height) => {
            tracing::info!(?checkpoint, "consensus reached checkpoint height; dropping vote");
            false
        }
        outcome = vote => match outcome {
            Ok(_) => true,
            Err(_) => {
                tracing::info!(?checkpoint, "checkpoint vote ended in error; releasing the digest");
                false
            }
        },
    };
    if !answered {
        votes.release(&checkpoint, ticket);
    }
}

/// Resolves once the consensus checkpoint is at or above `height`. Never
/// resolves if the consensus feed closes, which is not evidence of progress.
async fn consensus_reaches(mut consensus: CheckpointWatcher, height: u64) {
    if consensus
        .wait_for(|latest| latest.is_some_and(|latest| latest.height >= height))
        .await
        .is_err()
    {
        std::future::pending::<()>().await;
    }
}

async fn execute_vote_checkpoint(
    near: NearGovernanceClient,
    checkpoint: CheckpointDigest,
) -> anyhow::Result<CheckpointVoteOutcome> {
    vote_checkpoint_with_retry(
        &checkpoint,
        VOTE_CHECKPOINT_TIMEOUT,
        VOTE_CHECKPOINT_RETRY,
        near.provider_gate(),
        || near.vote_checkpoint(&checkpoint),
    )
    .await
}

/// Submit a checkpoint vote under a bounded retry policy, waiting out the NEAR
/// endpoint's shared cooldown before each attempt.
async fn vote_checkpoint_with_retry<F, Fut>(
    checkpoint: &CheckpointDigest,
    timeout: Duration,
    retry_config: RetryConfig,
    gate: &SharedBackoff,
    vote: F,
) -> anyhow::Result<CheckpointVoteOutcome>
where
    F: Fn() -> Fut + Send + Sync,
    Fut: std::future::Future<Output = anyhow::Result<CheckpointVoteOutcome>> + Send,
{
    let result = retry_rpc!(
        timeout,
        retry_config,
        gate,
        "vote checkpoint",
        |attempt, err, sleep| {
            tracing::warn!(
                ?checkpoint,
                retry_count = attempt,
                error = %format_args!("{err:#}"),
                ?sleep,
                "failed to vote for checkpoint, retrying"
            );
        },
        { vote().await }
    );

    match &result {
        Ok(CheckpointVoteOutcome::Submitted { threshold_reached }) => {
            tracing::info!(?checkpoint, threshold_reached, "checkpoint vote submitted");
        }
        Ok(CheckpointVoteOutcome::Behind) => {
            tracing::info!(
                ?checkpoint,
                "checkpoint vote ignored because checkpoint is behind the latest checkpoint"
            );
        }
        Ok(CheckpointVoteOutcome::Conflicting) => {
            tracing::warn!(
                ?checkpoint,
                "checkpoint vote ignored because a conflicting checkpoint is finalized"
            );
        }
        Err(err) => {
            tracing::error!(?checkpoint, ?err, "checkpoint vote failed permanently");
        }
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backlog::mock::{
        BacklogTestExt as _, mock_bidi_request, mock_bidi_response, mock_bidirectional_tx,
        mock_sign_request,
    };
    use crate::protocol::Governance as _;
    use crate::protocol::ProtocolState;
    use crate::protocol::contract::primitives::{ParticipantInfo, Participants};
    use crate::protocol::contract::{ResharingContractState, RunningContractState};
    use http::StatusCode;
    use mpc_chain_integration_core::GatedPublisher;
    use mpc_chain_integration_core::utils::retry::RpcFailure;
    use mpc_chain_integration_core::utils::retry::{is_provider_throttled, is_retryable};
    use mpc_chain_integration_core::utils::test::make_publish_action;
    use mpc_chain_near::test_utils::{
        block_envelope, malformed_view_envelope, method_mock, rpc_client, warm_client,
    };
    use mpc_primitives::{SignId, SignKind};
    use std::sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    };

    #[tokio::test]
    async fn vote_checkpoint_with_retry_terminates_when_rpc_hangs() {
        let checkpoint = CheckpointDigest {
            chain: Chain::Ethereum,
            height: 1,
            digest: [0; 32],
        };
        let attempts = Arc::new(AtomicUsize::new(0));
        let counter = attempts.clone();
        let vote = move || {
            let counter = counter.clone();
            async move {
                counter.fetch_add(1, Ordering::SeqCst);
                std::future::pending::<anyhow::Result<CheckpointVoteOutcome>>().await
            }
        };

        let timeout = Duration::from_millis(20);
        let retry = RetryConfig {
            min_delay: Duration::from_millis(1),
            max_delay: Duration::from_millis(2),
            max_times: 2,
            jitter: false,
        };

        let result =
            vote_checkpoint_with_retry(&checkpoint, timeout, retry, &SharedBackoff::new(), vote)
                .await;
        assert!(result.is_err());

        // 1 initial attempt + 2 retries, each cut off by the per-attempt timeout.
        assert_eq!(attempts.load(Ordering::SeqCst), 3);
    }

    /// Consensus feeds whose senders are gone: nothing is ever settled.
    fn no_consensus() -> EnumMap<Chain, CheckpointWatcher> {
        EnumMap::from_fn(|_| watch::channel(None).1)
    }

    fn checkpoint_digest(chain: Chain, height: u64, digest: u8) -> CheckpointDigest {
        CheckpointDigest {
            chain,
            height,
            digest: [digest; 32],
        }
    }

    /// Asserts that within `window`, `call` sends one request whose JSON body contains
    /// `body`, and no other request besides the signer's access key lookup.
    async fn assert_sends(
        body: serde_json::Value,
        window: Duration,
        call: impl AsyncFnOnce(&NearGovernanceClient),
    ) {
        let mut server = mockito::Server::new_async().await;
        let others = server
            .mock("POST", "/")
            .with_status(500)
            .expect(0)
            .create_async()
            .await;
        let _access_key = server
            .mock("POST", "/")
            .match_body(mockito::Matcher::PartialJson(serde_json::json!({
                "params": { "request_type": "view_access_key" }
            })))
            .with_body(
                r#"{"jsonrpc":"2.0","id":"dontcare","result":{"nonce":1,"permission":"FullAccess","block_height":1,"block_hash":"11111111111111111111111111111111"}}"#,
            )
            .create_async()
            .await;
        let mock = server
            .mock("POST", "/")
            .match_body(mockito::Matcher::PartialJson(body))
            .with_status(500)
            .expect(1)
            .create_async()
            .await;
        let near = test_governance_client(rpc_client(&server.url()), SharedBackoff::new());

        let _ = tokio::time::timeout(window, call(&near)).await;
        mock.assert_async().await;
        others.assert_async().await;
    }

    #[tokio::test]
    async fn contract_calls_are_final_and_join_is_sent_once() {
        use crate::protocol::Governance as _;
        // Shorter than the first retry delay, so a read retried on error sends once.
        let window = near_governance::NEAR_GOVERNANCE_RETRY.min_delay / 2;
        let final_query = serde_json::json!({ "params": { "finality": "final" } });
        assert_sends(final_query.clone(), window, async |near| {
            let _ = near.read(vec![Read::Config]).await;
        })
        .await;
        assert_sends(final_query, window, async |near| {
            let _ = near.candidate_info(&"node.testnet".parse().unwrap()).await;
        })
        .await;
        let final_send =
            serde_json::json!({ "method": "send_tx", "params": { "wait_until": "FINAL" } });
        assert_sends(final_send.clone(), window, async |near| {
            let _ = near.vote_reshared(1).await;
        })
        .await;
        // Jitter at most doubles the first retry delay; a resent join is a new deposit.
        let retry_window = near_governance::NEAR_GOVERNANCE_RETRY.min_delay * 3;
        assert_sends(final_send, retry_window, async |near| {
            let _ = near.propose_join().await;
        })
        .await;
    }

    fn test_governance_client(
        client: near_fetch::Client,
        gate: SharedBackoff,
    ) -> NearGovernanceClient {
        let signer = mpc_chain_near::test_utils::signer();
        let sign_sk = signer.secret_key.clone();
        let cipher_sk = mpc_keys::hpke::SecretKey::from_bytes(&[0; 32]);
        let my_addr = "http://127.0.0.1:3000".parse().unwrap();
        NearGovernanceClient::builder()
            .client(client)
            .my_addr(&my_addr)
            .sign_sk(&sign_sk)
            .cipher_sk(&cipher_sk)
            .contract_id(&mpc_chain_near::test_utils::contract_id())
            .signer(signer)
            .gates(mpc_chain_near::NearRpcGates::new(gate))
            .build()
    }

    #[tokio::test]
    async fn vote_surfaces_provider_errors_and_engages_the_shared_gate() {
        let mut server = mockito::Server::new_async().await;
        let client = warm_client(&mut server).await;
        let block = method_mock(&mut server, "block", 402, "", 2).await;
        let send = method_mock(&mut server, "send_tx", 200, "", 0).await;
        let near = test_governance_client(client, SharedBackoff::new());
        let checkpoint = checkpoint_digest(Chain::Ethereum, 10, 1);

        // One send, and its real error, not a timeout hiding it.
        let err = near
            .vote_checkpoint(&checkpoint)
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("402"), "unexpected error: {err}");

        // Through the retry loop, the 402 engages the shared NEAR gate.
        let single_attempt = RetryConfig {
            min_delay: Duration::from_millis(1),
            max_delay: Duration::from_millis(1),
            max_times: 0,
            jitter: false,
        };
        let result = vote_checkpoint_with_retry(
            &checkpoint,
            Duration::from_secs(5),
            single_attempt,
            near.provider_gate(),
            || near.vote_checkpoint(&checkpoint),
        )
        .await;

        assert!(result.is_err());
        assert!(!near.provider_gate().remaining().is_zero());
        block.assert_async().await;
        send.assert_async().await;
    }

    #[tokio::test]
    async fn read_refusals_terminate_the_retry_after_one_attempt() {
        let mut server = mockito::Server::new_async().await;
        let mock = server
            .mock("POST", "/")
            .with_status(401)
            .expect(1)
            .create_async()
            .await;
        let near = test_governance_client(rpc_client(&server.url()), SharedBackoff::new());

        let err = near.read(vec![Read::State]).await.unwrap_err();
        assert!(!is_retryable(&err), "401 on a read is terminal");
        assert!(!is_provider_throttled(&err));
        mock.assert_async().await;
    }

    // Aborted inside the retry loop's first backoff sleep, so the single
    // mocked hit pins that the first attempt already engaged the gate.
    #[tokio::test]
    async fn a_throttled_read_engages_the_shared_gate() {
        let mut server = mockito::Server::new_async().await;
        let mock = server
            .mock("POST", "/")
            .with_status(429)
            .expect(1)
            .create_async()
            .await;
        let gate = SharedBackoff::with_cooldowns(Duration::from_secs(5), Duration::from_secs(60));
        let near = test_governance_client(rpc_client(&server.url()), gate);

        let aborted =
            tokio::time::timeout(Duration::from_millis(300), near.read(vec![Read::State])).await;
        assert!(aborted.is_err(), "the read keeps retrying while throttled");
        assert!(!near.provider_gate().remaining().is_zero());
        mock.assert_async().await;
    }

    // Aborted inside the first backoff, like the throttle test above.
    #[tokio::test]
    async fn a_malformed_view_keeps_the_read_retrying() {
        let mut server = mockito::Server::new_async().await;
        let mock = server
            .mock("POST", "/")
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(malformed_view_envelope())
            .expect(1)
            .create_async()
            .await;
        let near = test_governance_client(rpc_client(&server.url()), SharedBackoff::new());

        let aborted =
            tokio::time::timeout(Duration::from_millis(300), near.read(vec![Read::State])).await;
        assert!(aborted.is_err(), "the read keeps retrying");
        assert!(near.provider_gate().remaining().is_zero(), "not a throttle");
        mock.assert_async().await;
    }

    #[tokio::test]
    async fn candidate_info_refusals_terminate_the_retry_after_one_attempt() {
        let mut server = mockito::Server::new_async().await;
        let mock = server
            .mock("POST", "/")
            .with_status(401)
            .expect(1)
            .create_async()
            .await;
        let near = test_governance_client(rpc_client(&server.url()), SharedBackoff::new());
        let account_id: AccountId = "candidate.testnet".parse().unwrap();

        let err = near.candidate_info(&account_id).await.unwrap_err();
        assert!(!is_retryable(&err), "401 on a read is terminal");
        assert!(!is_provider_throttled(&err));
        mock.assert_async().await;
    }

    #[tokio::test]
    async fn a_parked_candidate_info_refusal_paces_the_joining_tick() {
        let mut server = mockito::Server::new_async().await;
        let mock = server
            .mock("POST", "/")
            .with_status(401)
            .expect(1)
            .create_async()
            .await;
        let near = test_governance_client(rpc_client(&server.url()), SharedBackoff::new());
        let account_id: AccountId = "candidate.testnet".parse().unwrap();

        // Two Joining ticks, one round trip: the second answers from the park.
        let refusal = near.candidate_info(&account_id).await.unwrap_err();
        let parked = near.candidate_info(&account_id).await.unwrap_err();
        assert!(!is_retryable(&refusal), "401 on a read is terminal");
        assert_eq!(
            parked.to_string(),
            refusal.to_string(),
            "the parked carrier"
        );
        mock.assert_async().await;
    }

    #[test]
    fn checkpoint_votes_admit_each_digest_once() {
        let votes = CheckpointVotes::default();
        let checkpoint = checkpoint_digest(Chain::Ethereum, 10, 1);

        let ticket = votes.admit(checkpoint, None).expect("first admission");
        assert_eq!(
            votes.admit(checkpoint, None),
            None,
            "duplicate is not admitted"
        );

        // A vote that stops without an answer releases the digest for a later retry.
        votes.release(&checkpoint, ticket);
        assert!(votes.admit(checkpoint, None).is_some());
    }

    #[test]
    fn checkpoint_votes_reject_and_prune_settled_heights() {
        let votes = CheckpointVotes::default();
        let settled = checkpoint_digest(Chain::Ethereum, 10, 1);
        let pending = checkpoint_digest(Chain::Ethereum, 20, 2);
        let other_chain = checkpoint_digest(Chain::Solana, 5, 3);
        votes.admit(settled, None).unwrap();
        votes.admit(pending, None).unwrap();
        votes.admit(other_chain, None).unwrap();

        let behind = checkpoint_digest(Chain::Ethereum, 10, 4);
        assert_eq!(votes.admit(behind, Some(10)), None);
        assert_eq!(votes.ticket(&settled), None, "settled height is pruned");
        assert!(
            votes.ticket(&pending).is_some(),
            "height above consensus is kept"
        );
        assert!(
            votes.ticket(&other_chain).is_some(),
            "other chains are unaffected"
        );
    }

    #[test]
    fn checkpoint_votes_admit_a_replacement_digest_at_the_same_height() {
        let votes = CheckpointVotes::default();
        assert!(
            votes
                .admit(checkpoint_digest(Chain::Ethereum, 10, 1), None)
                .is_some()
        );
        assert!(
            votes
                .admit(checkpoint_digest(Chain::Ethereum, 10, 2), None)
                .is_some()
        );
    }

    #[test]
    fn stale_vote_task_cannot_release_its_replacement() {
        let votes = CheckpointVotes::default();
        let checkpoint = checkpoint_digest(Chain::Ethereum, 10, 1);

        let stale = votes.admit(checkpoint, None).unwrap();
        votes.abort(Chain::Ethereum);
        let replacement = votes.admit(checkpoint, None).unwrap();

        votes.release(&checkpoint, stale);
        assert_eq!(votes.ticket(&checkpoint), Some(replacement));
    }

    #[test]
    fn consensus_reaches_resolves_only_at_or_above_the_height() {
        use futures_util::FutureExt as _;

        let (consensus_tx, consensus_rx) = watch::channel(None);
        let mut reached = Box::pin(consensus_reaches(consensus_rx, 10));
        assert!((&mut reached).now_or_never().is_none());

        consensus_tx.send_replace(Some(checkpoint_digest(Chain::Ethereum, 9, 9)));
        assert!((&mut reached).now_or_never().is_none());

        consensus_tx.send_replace(Some(checkpoint_digest(Chain::Ethereum, 10, 9)));
        assert!((&mut reached).now_or_never().is_some());
    }

    #[test]
    fn consensus_reaches_never_resolves_when_the_feed_closes() {
        use futures_util::FutureExt as _;

        let (consensus_tx, consensus_rx) = watch::channel(None);
        let mut reached = Box::pin(consensus_reaches(consensus_rx, 10));
        drop(consensus_tx);
        assert!((&mut reached).now_or_never().is_none());
    }

    #[tokio::test]
    async fn vote_task_releases_its_digest_once_consensus_reaches_it() {
        let votes = CheckpointVotes::default();
        let checkpoint = checkpoint_digest(Chain::Ethereum, 10, 1);
        let ticket = votes.admit(checkpoint, None).unwrap();
        let (_consensus_tx, consensus_rx) =
            watch::channel(Some(checkpoint_digest(Chain::Ethereum, 10, 9)));

        run_checkpoint_vote(
            votes.clone(),
            checkpoint,
            ticket,
            CancellationToken::new(),
            consensus_rx,
            std::future::pending::<anyhow::Result<CheckpointVoteOutcome>>(),
        )
        .await;
        assert_eq!(votes.ticket(&checkpoint), None);
    }

    #[tokio::test]
    async fn vote_task_keeps_its_digest_after_either_submitted_outcome() {
        for threshold_reached in [false, true] {
            let votes = CheckpointVotes::default();
            let checkpoint = checkpoint_digest(Chain::Ethereum, 10, 1);
            let ticket = votes.admit(checkpoint, None).unwrap();

            run_checkpoint_vote(
                votes.clone(),
                checkpoint,
                ticket,
                CancellationToken::new(),
                watch::channel(None).1,
                async move { Ok(CheckpointVoteOutcome::Submitted { threshold_reached }) },
            )
            .await;

            assert_eq!(votes.ticket(&checkpoint), Some(ticket));
            assert_eq!(
                votes.admit(checkpoint, None),
                None,
                "an answered vote is not resubmitted"
            );
        }
    }

    #[tokio::test]
    async fn vote_task_releases_its_digest_when_the_vote_fails() {
        let votes = CheckpointVotes::default();
        let checkpoint = checkpoint_digest(Chain::Ethereum, 10, 1);
        let ticket = votes.admit(checkpoint, None).unwrap();

        run_checkpoint_vote(
            votes.clone(),
            checkpoint,
            ticket,
            CancellationToken::new(),
            watch::channel(None).1,
            async { anyhow::bail!("the endpoint refused the vote") },
        )
        .await;

        assert_eq!(votes.ticket(&checkpoint), None);
        assert_eq!(
            votes.admit(checkpoint, None),
            Some(1),
            "a later boundary admits a fresh vote for the digest"
        );
    }

    #[tokio::test]
    async fn a_failed_vote_releases_the_digest_for_the_next_boundary() {
        let mut server = mockito::Server::new_async().await;
        let client = warm_client(&mut server).await;
        let block = method_mock(&mut server, "block", 200, &block_envelope(), 2).await;
        let send = method_mock(&mut server, "send_tx", 401, "", 2).await;
        let near = test_governance_client(client, SharedBackoff::new());
        let checkpoint = checkpoint_digest(Chain::Ethereum, 10, 1);

        let (tx, mut rx) = mpsc::channel(16);
        let publishers = HashMap::new();
        let consensus = no_consensus();
        let dispatcher = tokio::spawn(async move {
            RpcExecutor::dispatch_loop(&publishers, None, Some(near), &consensus, &mut rx).await;
        });

        tx.send(RpcAction::VoteCheckpoint {
            checkpoint,
            created_at: Instant::now(),
        })
        .await
        .unwrap();
        // A retryable failure here would keep the digest locked when the
        // second action lands, so it must finish terminally first.
        tokio::time::sleep(Duration::from_millis(200)).await;

        tx.send(RpcAction::VoteCheckpoint {
            checkpoint,
            created_at: Instant::now(),
        })
        .await
        .unwrap();
        drop(tx);
        dispatcher.await.unwrap();
        // `#[tokio::test]`'s single-thread runtime: the spawned vote only
        // progresses while this task yields.
        tokio::time::sleep(Duration::from_millis(300)).await;

        send.assert_async().await;
        block.assert_async().await;
    }

    #[tokio::test]
    async fn dispatcher_skips_votes_consensus_already_settled() {
        let mut server = mockito::Server::new_async().await;
        let mock = server
            .mock("POST", "/")
            .with_status(500)
            .expect(0)
            .create_async()
            .await;

        let (_consensus_tx, consensus_rx) =
            watch::channel(Some(checkpoint_digest(Chain::Ethereum, 20, 9)));
        let mut consensus = no_consensus();
        consensus[Chain::Ethereum] = consensus_rx;

        let (tx, mut rx) = mpsc::channel(16);
        let near = test_governance_client(rpc_client(&server.url()), SharedBackoff::new());
        for height in [10, 20] {
            tx.send(RpcAction::VoteCheckpoint {
                checkpoint: checkpoint_digest(Chain::Ethereum, height, 1),
                created_at: Instant::now(),
            })
            .await
            .unwrap();
        }
        drop(tx);

        // Returns once the channel drains. A wrongly admitted vote would already
        // be spawned; the short wait gives it time to reach the server. It bounds
        // a negative check, so a slow run can only pass, never fail spuriously.
        RpcExecutor::dispatch_loop(&HashMap::new(), None, Some(near), &consensus, &mut rx).await;
        tokio::time::sleep(Duration::from_millis(200)).await;
        mock.assert_async().await;
    }

    /// Vote churn must be absorbed without completing; real governance changes
    /// and leaving the running state must be delivered.
    #[tokio::test]
    async fn next_governance_filters_non_governance_changes() {
        let account_id: AccountId = "p-0".parse().unwrap();
        let mut participants = Participants::default();
        participants.insert(&Participant::from(0), ParticipantInfo::new(0));
        let (mut watcher, tx) = ContractStateWatcher::with_running(
            &account_id,
            k256::AffinePoint::default(),
            1,
            participants.clone(),
        );
        let governance = watcher.governance().unwrap();

        let running = |epoch, leave_votes| RunningContractState {
            epoch,
            public_key: k256::AffinePoint::default(),
            participants: participants.clone(),
            leave_votes,
            threshold: 1,
            threshold_votes: Default::default(),
        };

        // Vote churn: state changed, governance content did not.
        let churn = crate::protocol::contract::primitives::Votes {
            votes: [("p-1".parse().unwrap(), Default::default())].into(),
        };
        tx.send(Some(ProtocolState::Running(running(0, churn))))
            .unwrap();
        let pending = tokio::time::timeout(
            std::time::Duration::from_millis(100),
            watcher.next_governance(governance.clone()),
        )
        .await;
        assert!(pending.is_err(), "vote churn must not wake next_governance");

        // Epoch bump: a real governance change is delivered.
        tx.send(Some(ProtocolState::Running(running(1, Default::default()))))
            .unwrap();
        let next = watcher.next_governance(governance.clone()).await.unwrap();
        assert_eq!(next.epoch, 1);

        // Leaving the running state is reported as is_running = false.
        let resharing = ResharingContractState {
            old_epoch: 1,
            old_participants: participants.clone(),
            new_participants: participants.clone(),
            threshold: 1,
            new_threshold: 1,
            public_key: k256::AffinePoint::default(),
            finished_votes: Default::default(),
            cancel_votes: Default::default(),
        };
        tx.send(Some(ProtocolState::Resharing(resharing))).unwrap();
        let next = watcher.next_governance(next).await.unwrap();
        assert!(!next.is_running);

        // Channel closed.
        drop(tx);
        assert!(watcher.next_governance(next).await.is_err());
    }

    /// A publisher that counts the number of times it has been called.
    struct CountingPublisher {
        call_count: Arc<AtomicUsize>,
    }

    #[async_trait::async_trait]
    impl ChainPublisher for CountingPublisher {
        async fn publish_signature(&self, _action: &PublishAction) -> anyhow::Result<()> {
            self.call_count.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }
    }

    /// A publisher that always fails to publish a signature.
    struct FailingPublisher;

    #[async_trait::async_trait]
    impl ChainPublisher for FailingPublisher {
        async fn publish_signature(&self, _action: &PublishAction) -> anyhow::Result<()> {
            anyhow::bail!("publisher failed")
        }
    }

    /// A publisher whose submission is rejected while another node's response
    /// lands: every call fails, and the first one removes the entry from the
    /// backlog as the observed response would.
    struct AnsweredElsewherePublisher {
        backlog: Backlog,
        call_count: Arc<AtomicUsize>,
    }

    #[async_trait::async_trait]
    impl ChainPublisher for AnsweredElsewherePublisher {
        async fn publish_signature(&self, action: &PublishAction) -> anyhow::Result<()> {
            self.call_count.fetch_add(1, Ordering::SeqCst);
            self.backlog
                .remove(action.request.chain, &action.request.id)
                .await;
            anyhow::bail!("submission rejected")
        }
    }

    /// A publisher that refuses every action terminally, as midnight now does
    /// for malformed inputs.
    struct TerminalPublisher {
        calls: Arc<AtomicUsize>,
    }

    #[async_trait::async_trait]
    impl ChainPublisher for TerminalPublisher {
        async fn publish_signature(&self, _action: &PublishAction) -> anyhow::Result<()> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            Err(anyhow::Error::new(RpcFailure::terminal(
                "bad input".to_string(),
            )))
        }
    }

    fn publish_action_for(request: &IndexedSignRequest) -> PublishAction {
        make_publish_action(request.chain, request.kind.clone(), request.id)
    }

    #[tokio::test]
    async fn publish_is_awaited_only_while_its_leg_is_pending() {
        let backlog = Backlog::new();
        let sign_id = SignId::new([3u8; 32]);
        let sign = publish_action_for(&mock_sign_request(sign_id, Chain::Solana));
        assert!(!publish_still_awaited(&backlog, &sign).await.unwrap());
        backlog.insert_mock_sign(sign_id, Chain::Solana).await;
        assert!(publish_still_awaited(&backlog, &sign).await.unwrap());

        let tx = mock_bidirectional_tx(SignId::new([4u8; 32]), Chain::Midnight);
        let first_leg = publish_action_for(&mock_bidi_request(tx.sign_id(), tx.source_chain));
        let second_leg = publish_action_for(&mock_bidi_response(&tx));
        backlog
            .insert_mock_bidirectional(tx.sign_id(), tx.source_chain)
            .await;
        assert!(publish_still_awaited(&backlog, &first_leg).await.unwrap());
        assert!(!publish_still_awaited(&backlog, &second_leg).await.unwrap());

        backlog.remove(tx.source_chain, &tx.sign_id()).await;
        let executing = backlog.insert_mock_executing(&tx).await;
        assert!(!publish_still_awaited(&backlog, &first_leg).await.unwrap());
        assert!(!publish_still_awaited(&backlog, &second_leg).await.unwrap());

        executing.park().await.unwrap();
        assert!(backlog.get(tx.source_chain, &tx.sign_id()).await.is_some());
        assert!(!publish_still_awaited(&backlog, &first_leg).await.unwrap());
        assert!(!publish_still_awaited(&backlog, &second_leg).await.unwrap());

        backlog.remove(tx.source_chain, &tx.sign_id()).await;
        backlog.insert_mock_final(&tx).await;
        assert!(!publish_still_awaited(&backlog, &first_leg).await.unwrap());
        // Behind on the source chain, the awaited second leg is retried, not published.
        let behind = publish_still_awaited(&backlog, &second_leg)
            .await
            .unwrap_err();
        assert!(behind.is::<SourceNotCaughtUp>());
        backlog.set_caught_up(tx.source_chain, true);
        assert!(publish_still_awaited(&backlog, &second_leg).await.unwrap());
    }

    #[tokio::test]
    async fn a_started_second_leg_publishes_at_the_cap() {
        let backlog = Backlog::new();
        let tx = mock_bidirectional_tx(SignId::new([5u8; 32]), Chain::Midnight);
        let second_leg = publish_action_for(&mock_bidi_response(&tx));
        backlog.insert_mock_final(&tx).await;
        let interval = crate::backlog::checkpoint_interval(tx.source_chain).unwrap();
        for i in 1..=crate::backlog::MAX_PENDING_CHECKPOINTS as u64 {
            backlog
                .set_processed_block(tx.source_chain, i * interval)
                .await
                .unwrap();
        }
        assert!(!backlog.checkpoints().has_slot(tx.source_chain));
        assert!(!backlog.is_caught_up(tx.source_chain));
        assert!(publish_still_awaited(&backlog, &second_leg).await.unwrap());
    }

    /// The Midnight publisher's re-check reads the backlog's own answer.
    #[tokio::test]
    async fn backlog_awaiter_answers_from_the_backlog() {
        use mpc_chain_midnight::ResponseAwaiter as _;

        let backlog = Backlog::new();
        let sign_id = SignId::new([6u8; 32]);
        let action = publish_action_for(&mock_sign_request(sign_id, Chain::Midnight));
        let awaiter = BacklogAwaiter::new(backlog.clone());

        backlog.insert_mock_sign(sign_id, Chain::Midnight).await;
        assert!(awaiter.still_awaited(&action).await.unwrap());
        backlog.remove(Chain::Midnight, &sign_id).await;
        assert!(!awaiter.still_awaited(&action).await.unwrap());
    }

    #[tokio::test(start_paused = true)]
    async fn publish_retry_stops_once_the_response_is_observed() {
        let backlog = Backlog::new();
        let sign_id = SignId::new([5u8; 32]);
        backlog.insert_mock_sign(sign_id, Chain::Midnight).await;
        let call_count = Arc::new(AtomicUsize::new(0));
        let publisher = Arc::new(AnsweredElsewherePublisher {
            backlog: backlog.clone(),
            call_count: call_count.clone(),
        });

        let action = publish_action_for(&mock_sign_request(sign_id, Chain::Midnight));
        execute_publish(publisher, Some(backlog), action).await;

        assert_eq!(call_count.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn execute_publish_ends_a_terminal_refusal_after_one_attempt() {
        let backlog = Backlog::new();
        let sign_id = SignId::new([8u8; 32]);
        backlog.insert_mock_sign(sign_id, Chain::Midnight).await;
        let calls = Arc::new(AtomicUsize::new(0));
        let publisher: Arc<dyn ChainPublisher> = Arc::new(TerminalPublisher {
            calls: calls.clone(),
        });

        let action = publish_action_for(&mock_sign_request(sign_id, Chain::Midnight));
        tokio::time::timeout(
            Duration::from_millis(500),
            execute_publish(publisher, Some(backlog.clone()), action.clone()),
        )
        .await
        .expect("a terminal refusal ends the publish without a backoff sleep");

        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert!(
            publish_still_awaited(&backlog, &action).await.unwrap(),
            "a refused publish stays in the backlog for the failover sweep"
        );
    }

    fn test_participants() -> Participants {
        let mut participants = Participants::default();
        participants.insert(&Participant::from(0), ParticipantInfo::new(0));
        participants.insert(&Participant::from(1), ParticipantInfo::new(1));
        participants.insert(&Participant::from(2), ParticipantInfo::new(2));
        participants
    }

    #[tokio::test]
    async fn wait_governance_tracks_resharing_state() {
        let account_id: AccountId = "p-0".parse().unwrap();
        let participants = test_participants();
        let (mut watcher, tx) = ContractStateWatcher::new(&account_id);

        let initial = RunningContractState {
            epoch: 0,
            public_key: AffinePoint::default(),
            participants: participants.clone(),
            leave_votes: Default::default(),
            threshold: 2,
            threshold_votes: Default::default(),
        };
        tx.send(Some(ProtocolState::Running(initial))).unwrap();

        let governance = watcher.governance().expect("running governance");
        assert_eq!(governance.epoch, 0);
        assert_eq!(governance.threshold, 2);
        assert_eq!(governance.me, Participant::from(0));

        let resharing = ResharingContractState {
            old_epoch: 0,
            old_participants: participants.clone(),
            new_participants: participants.clone(),
            threshold: 2,
            new_threshold: 2,
            public_key: AffinePoint::default(),
            finished_votes: Default::default(),
            cancel_votes: Default::default(),
        };
        tx.send(Some(ProtocolState::Resharing(resharing))).unwrap();

        let paused = watcher.governance().expect("resharing governance");
        assert_eq!(paused.epoch, 1);
        assert_eq!(paused.threshold, 2);
        assert_eq!(paused.me, Participant::from(0));

        let running = RunningContractState {
            epoch: 1,
            public_key: AffinePoint::default(),
            participants,
            leave_votes: Default::default(),
            threshold: 2,
            threshold_votes: Default::default(),
        };
        tx.send(Some(ProtocolState::Running(running))).unwrap();

        let resumed = watcher.wait_governance().await.unwrap();
        assert_eq!(resumed.epoch, 1);
        assert_eq!(resumed.threshold, 2);
        assert_eq!(resumed.me, Participant::from(0));
    }

    #[tokio::test]
    async fn executor_dispatches_to_configured_publisher() {
        let call_count = Arc::new(AtomicUsize::new(0));

        // Create a publisher for Ethereum that counts the number of times it has been called.
        let mut publishers: HashMap<Chain, Arc<dyn ChainPublisher>> = HashMap::new();
        publishers.insert(
            Chain::Ethereum,
            Arc::new(CountingPublisher {
                call_count: call_count.clone(),
            }),
        );

        let (tx, mut rx) = mpsc::channel(16);
        // Send a publish action to the executor.
        tx.send(RpcAction::Publish(make_publish_action(
            Chain::Ethereum,
            SignKind::Sign,
            SignId::new([0u8; 32]),
        )))
        .await
        .unwrap();

        // Closing the channel will cause dispatch_loop to return
        drop(tx);

        RpcExecutor::dispatch_loop(&publishers, None, None, &no_consensus(), &mut rx).await;

        // Give spawned tasks a chance to complete
        tokio::task::yield_now().await;

        assert_eq!(call_count.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn executor_ignores_action_for_unconfigured_chain() {
        let call_count = Arc::new(AtomicUsize::new(0));

        // Create a publisher for Canton
        let mut publishers: HashMap<Chain, Arc<dyn ChainPublisher>> = HashMap::new();
        publishers.insert(
            Chain::Canton,
            Arc::new(CountingPublisher {
                call_count: call_count.clone(),
            }),
        );

        let (tx, mut rx) = mpsc::channel(16);

        // Send a publish action for Ethereum (not configured)
        tx.send(RpcAction::Publish(make_publish_action(
            Chain::Ethereum,
            SignKind::Sign,
            SignId::new([0u8; 32]),
        )))
        .await
        .unwrap();

        drop(tx);

        RpcExecutor::dispatch_loop(&publishers, None, None, &no_consensus(), &mut rx).await;
        tokio::task::yield_now().await;

        assert_eq!(call_count.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn executor_continues_after_publisher_error() {
        let call_count = Arc::new(AtomicUsize::new(0));

        // Create a publisher for NEAR that always fails, and a publisher for Solana that counts calls.
        let mut publishers: HashMap<Chain, Arc<dyn ChainPublisher>> = HashMap::new();
        publishers.insert(Chain::NEAR, Arc::new(FailingPublisher));
        publishers.insert(
            Chain::Solana,
            Arc::new(CountingPublisher {
                call_count: call_count.clone(),
            }),
        );

        let (tx, mut rx) = mpsc::channel(16);

        // Send a publish action for NEAR (which will fail) and then for Solana (which should succeed)
        tx.send(RpcAction::Publish(make_publish_action(
            Chain::NEAR,
            SignKind::Sign,
            SignId::new([0u8; 32]),
        )))
        .await
        .unwrap();
        tx.send(RpcAction::Publish(make_publish_action(
            Chain::Solana,
            SignKind::Sign,
            SignId::new([1u8; 32]),
        )))
        .await
        .unwrap();

        drop(tx);

        RpcExecutor::dispatch_loop(&publishers, None, None, &no_consensus(), &mut rx).await;

        // Yield enough times to let both spawned tasks complete.
        // Each task calls publish_signature once and returns immediately.
        for _ in 0..10 {
            tokio::task::yield_now().await;
        }

        assert_eq!(call_count.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn executor_dispatches_to_correct_publishers() {
        const NEAR_ACTION_COUNT: usize = 3;
        const SOL_ACTION_COUNT: usize = 2;

        let near_count = Arc::new(AtomicUsize::new(0));
        let sol_count = Arc::new(AtomicUsize::new(0));

        // Create publishers for NEAR and Solana that count the number of times they have been called.
        let mut publishers: HashMap<Chain, Arc<dyn ChainPublisher>> = HashMap::new();

        publishers.insert(
            Chain::NEAR,
            Arc::new(CountingPublisher {
                call_count: near_count.clone(),
            }),
        );
        publishers.insert(
            Chain::Solana,
            Arc::new(CountingPublisher {
                call_count: sol_count.clone(),
            }),
        );

        let (tx, mut rx) = mpsc::channel(16);

        // Send multiple publish actions for NEAR and Solana
        for i in 0..NEAR_ACTION_COUNT {
            tx.send(RpcAction::Publish(make_publish_action(
                Chain::NEAR,
                SignKind::Sign,
                SignId::new([i as u8; 32]),
            )))
            .await
            .unwrap();
        }

        for i in 0..SOL_ACTION_COUNT {
            tx.send(RpcAction::Publish(make_publish_action(
                Chain::Solana,
                SignKind::Sign,
                SignId::new([(NEAR_ACTION_COUNT + i) as u8; 32]),
            )))
            .await
            .unwrap();
        }

        drop(tx);

        RpcExecutor::dispatch_loop(&publishers, None, None, &no_consensus(), &mut rx).await;
        tokio::task::yield_now().await;

        assert_eq!(near_count.load(Ordering::SeqCst), NEAR_ACTION_COUNT);
        assert_eq!(sol_count.load(Ordering::SeqCst), SOL_ACTION_COUNT);
    }

    #[tokio::test]
    async fn executor_aborts_checkpoint_vote_on_abort_checkpoints() {
        let mut server = mockito::Server::new_async().await;
        let mock = server
            .mock("POST", "/")
            .with_status(500)
            .expect_at_least(1)
            .expect_at_most(2)
            .create_async()
            .await;

        let near = test_governance_client(rpc_client(&server.url()), SharedBackoff::new());

        let (tx, mut rx) = mpsc::channel(16);
        let publishers = HashMap::new();
        let dispatch = tokio::spawn(async move {
            RpcExecutor::dispatch_loop(&publishers, None, Some(near), &no_consensus(), &mut rx)
                .await;
        });

        tx.send(RpcAction::VoteCheckpoint {
            checkpoint: CheckpointDigest {
                chain: Chain::Ethereum,
                height: 10,
                digest: [7; 32],
            },
            created_at: Instant::now(),
        })
        .await
        .unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
        tx.send(RpcAction::AbortCheckpoints(Chain::Ethereum))
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_secs(2)).await;

        drop(tx);
        dispatch.await.unwrap();
        mock.assert_async().await;
    }

    #[tokio::test]
    async fn executor_dedupes_concurrent_publishes_with_the_same_sign_id() {
        let call_count = Arc::new(AtomicUsize::new(0));
        let mut publishers: HashMap<Chain, Arc<dyn ChainPublisher>> = HashMap::new();
        publishers.insert(
            Chain::Ethereum,
            Arc::new(CountingPublisher {
                call_count: call_count.clone(),
            }),
        );

        let (tx, mut rx) = mpsc::channel(16);
        let sign_id = SignId::new([7u8; 32]);

        // Multiple publishes for the SAME SignId
        for _ in 0..5 {
            tx.send(RpcAction::Publish(make_publish_action(
                Chain::Ethereum,
                SignKind::Sign,
                sign_id,
            )))
            .await
            .unwrap();
        }

        drop(tx);

        RpcExecutor::dispatch_loop(&publishers, None, None, &no_consensus(), &mut rx).await;

        // Let the single in-flight publish finish.
        tokio::task::yield_now().await;

        assert_eq!(call_count.load(Ordering::SeqCst), 1);
    }

    /// Records the instant of its first call; always succeeds.
    struct TimestampingPublisher {
        first_call: Arc<Mutex<Option<Instant>>>,
    }

    #[async_trait::async_trait]
    impl ChainPublisher for TimestampingPublisher {
        async fn publish_signature(&self, _action: &PublishAction) -> anyhow::Result<()> {
            let mut first = self.first_call.lock().unwrap();
            if first.is_none() {
                *first = Some(Instant::now());
            }
            Ok(())
        }
    }

    /// Fails its first call with a throttle error, then succeeds; records call times.
    struct ThrottledFirstPublisher {
        calls: Arc<Mutex<Vec<Instant>>>,
    }

    #[async_trait::async_trait]
    impl ChainPublisher for ThrottledFirstPublisher {
        async fn publish_signature(&self, _action: &PublishAction) -> anyhow::Result<()> {
            let mut calls = self.calls.lock().unwrap();
            let first = calls.is_empty();
            calls.push(Instant::now());
            drop(calls);
            if first {
                anyhow::bail!("HTTP 429 Too Many Requests");
            }
            Ok(())
        }
    }

    #[tokio::test]
    async fn dispatch_parks_a_gated_publisher_on_its_own_chains_cooldown_gate() {
        let canton_call = Arc::new(Mutex::new(None));
        let midnight_call = Arc::new(Mutex::new(None));

        // canton's gate is already cooling down when the action arrives
        let canton_gate =
            SharedBackoff::with_cooldowns(Duration::from_millis(400), Duration::from_millis(800));
        canton_gate.extend_cooldown();

        let mut publishers: HashMap<Chain, Arc<dyn ChainPublisher>> = HashMap::new();
        publishers.insert(
            Chain::Canton,
            Arc::new(GatedPublisher::new(
                TimestampingPublisher {
                    first_call: canton_call.clone(),
                },
                canton_gate,
                "canton publish",
            )),
        );
        publishers.insert(
            Chain::Midnight,
            Arc::new(GatedPublisher::new(
                TimestampingPublisher {
                    first_call: midnight_call.clone(),
                },
                SharedBackoff::new(),
                "midnight publish",
            )),
        );

        let (tx, mut rx) = mpsc::channel(16);
        let sent_at = Instant::now();
        // canton is sent first; midnight overtaking it below proves the gates are per-chain
        tx.send(RpcAction::Publish(make_publish_action(
            Chain::Canton,
            SignKind::Sign,
            SignId::new([0u8; 32]),
        )))
        .await
        .unwrap();
        tx.send(RpcAction::Publish(make_publish_action(
            Chain::Midnight,
            SignKind::Sign,
            SignId::new([1u8; 32]),
        )))
        .await
        .unwrap();

        // close the channel so dispatch_loop drains the two actions and returns
        drop(tx);
        RpcExecutor::dispatch_loop(&publishers, None, None, &no_consensus(), &mut rx).await;

        // midnight fired while canton was still parked; canton lands once
        // its window elapses
        let canton_at = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if let Some(at) = *canton_call.lock().unwrap() {
                    return at;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("canton publish fires after its window");
        let midnight_at = midnight_call
            .lock()
            .unwrap()
            .expect("midnight publish fired");

        assert!(
            canton_at.duration_since(sent_at) >= Duration::from_millis(350),
            "canton publish must wait out its engaged gate, took {:?}",
            canton_at.duration_since(sent_at)
        );
        assert!(
            midnight_at < canton_at,
            "midnight's idle gate must not park behind canton's cooldown"
        );
    }

    #[tokio::test]
    async fn execute_publish_parks_on_the_gate_a_throttled_publisher_engaged() {
        let calls = Arc::new(Mutex::new(Vec::new()));
        let gate =
            SharedBackoff::with_cooldowns(Duration::from_millis(300), Duration::from_millis(600));
        let publisher: Arc<dyn ChainPublisher> = Arc::new(GatedPublisher::new(
            ThrottledFirstPublisher {
                calls: calls.clone(),
            },
            gate,
            "midnight publish",
        ));

        // first publish hits the 429: the gated publisher engages the window
        let throttled = tokio::spawn(execute_publish(
            publisher.clone(),
            None,
            make_publish_action(Chain::Midnight, SignKind::Sign, SignId::new([2u8; 32])),
        ));

        let first_at = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if let Some(at) = calls.lock().unwrap().first().copied() {
                    return at;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("first (throttled) call fires");

        // concurrent same-chain publish: its first attempt must wait for the
        // window the 429 response opened
        let concurrent = tokio::spawn(execute_publish(
            publisher,
            None,
            make_publish_action(Chain::Midnight, SignKind::Sign, SignId::new([3u8; 32])),
        ));
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if calls.lock().unwrap().len() >= 2 {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("concurrent publish fires");

        let second_at = calls.lock().unwrap()[1];
        assert!(
            second_at.duration_since(first_at) >= Duration::from_millis(250),
            "a publish sharing the gate must wait out the window the 429 opened, took {:?}",
            second_at.duration_since(first_at)
        );

        throttled.abort();
        concurrent.abort();
    }

    /// Fails every call with Midnight's limiter-403 carrier, as `GatedPublisher`
    /// receives it from the chain.
    struct MidnightLimiter403Publisher {
        calls: Arc<Mutex<Vec<tokio::time::Instant>>>,
    }

    #[async_trait::async_trait]
    impl ChainPublisher for MidnightLimiter403Publisher {
        async fn publish_signature(&self, _action: &PublishAction) -> anyhow::Result<()> {
            self.calls.lock().unwrap().push(tokio::time::Instant::now());
            Err(anyhow::Error::new(RpcFailure::throttled_with_status(
                StatusCode::FORBIDDEN,
                "Request rejected `403`".to_string(),
            ))
            .context("[internal] a node read or send failed"))
        }
    }

    #[tokio::test(start_paused = true)]
    async fn execute_publish_retries_the_midnight_limiter_403_instead_of_failing_over() {
        let calls = Arc::new(Mutex::new(Vec::new()));
        let gate = SharedBackoff::with_cooldowns(Duration::from_secs(60), Duration::from_secs(120));
        let publisher: Arc<dyn ChainPublisher> = Arc::new(GatedPublisher::new(
            MidnightLimiter403Publisher {
                calls: calls.clone(),
            },
            gate.clone(),
            "midnight publish",
        ));

        let retried = tokio::spawn(execute_publish(
            publisher,
            None,
            make_publish_action(Chain::Midnight, SignKind::Sign, SignId::new([4u8; 32])),
        ));
        // 120 virtual s must cover `PUBLISH_MIN_DELAY` (5 s) plus the
        // `SharedBackoff` window this test builds (60 s base).
        tokio::time::timeout(Duration::from_secs(120), async {
            loop {
                if calls.lock().unwrap().len() >= 2 {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("the limiter 403 is retried, never exited to failover");

        let calls = calls.lock().unwrap();
        assert!(
            calls[1] - calls[0] >= Duration::from_secs(60),
            "the second attempt waited out the shared gate: {:?}",
            calls[1] - calls[0]
        );
        assert!(
            gate.remaining() > Duration::ZERO,
            "the shared cooldown engaged"
        );

        retried.abort();
    }
}
