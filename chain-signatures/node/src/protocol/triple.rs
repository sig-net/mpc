use super::MpcSignProtocol;
use super::message::{MessageChannel, PositProtocolId, TripleMessage};
use super::posit::{PositAction, PositInternalAction, Posits};
use crate::config::Config;
use crate::mesh::MeshState;
use crate::protocol::{AcceptLimits, should_generate};
use crate::storage::protocol_storage::StockCounts;

use crate::protocol::posit::{PositRejectReason, Positor};
use crate::storage::triple_storage::{TriplePair, TriplePairSlot, TripleStorage};
use crate::types::TripleProtocol;
use mpc_chain_near::AffinePointExt as _;
use mpc_utils::task::JoinMap;

use cait_sith::protocol::{Action, InitializationError, Participant};
// Triples carry secret scalar shares; they are stored and redacted on Debug.
#[allow(clippy::disallowed_types)]
use cait_sith::triples::{TriplePub, TripleShare};
use chrono::Utc;
use k256::Secp256k1;
use serde::{Deserialize, Serialize};
use tokio::sync::{Semaphore, mpsc, watch};
use tokio::task::JoinHandle;

use std::collections::HashSet;
use std::fmt;
use std::sync::Arc;
use std::time::{Duration, Instant};

/// Unique number used to identify a specific ongoing triple generation protocol.
/// Without `TripleId` it would be unclear where to route incoming cait-sith triple generation
/// messages.
pub type TripleId = u64;

/// Triple pokes running at once per node, which bounds the CPU they take from messaging.
const MAX_CONCURRENT_TRIPLE_POKES: usize = 2;

// The share is secret scalar material; Debug below redacts it. The alias keeps
// the allow on a real item (attributes on macro invocations are ignored).
#[allow(clippy::disallowed_types)]
type SecretTripleShare = TripleShare<Secp256k1>;

/// A completed triple.
#[derive(Clone, Serialize, Deserialize)]
pub struct Triple {
    pub share: SecretTripleShare,
    pub public: TriplePub<Secp256k1>,
}

// Manual Debug: `TripleShare` derives Debug and would print the secret scalars
// `a`, `b` and `c`. `TriplePair` derives Debug from this impl, so it redacts too.
impl fmt::Debug for Triple {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Triple")
            .field("public", &self.public)
            .field("share", &"[REDACTED]")
            .finish_non_exhaustive()
    }
}

// TODO(#1269): assert !Serialize once Rule 5 removes Redis secret serialization.
static_assertions::assert_not_impl_any!(Triple: std::fmt::Display);

struct TripleGenerator {
    id: TripleId,
    me: Participant,
    owner: Participant,
    participants: Vec<Participant>,
    protocol: TripleProtocol,
    timeout: Duration,
    slot: TriplePairSlot,
    created: Instant,
    inbox: mpsc::Receiver<TripleMessage>,
    msg: MessageChannel,
    pokes: Arc<Semaphore>,
    #[cfg(feature = "debug-page")]
    debug_view: crate::web::debug::DebugPageTaskHandle,
}

#[bon::bon]
impl TripleGenerator {
    #[builder]
    pub async fn new(
        id: TripleId,
        me: Participant,
        owner: Participant,
        threshold: usize,
        participants: &[Participant],
        timeout: Duration,
        slot: TriplePairSlot,
        msg: &MessageChannel,
        pokes: Arc<Semaphore>,
        node_account_id: &str,
    ) -> Result<Self, InitializationError> {
        #[cfg(not(feature = "debug-page"))]
        let _ = node_account_id;

        let mut participants = participants.to_vec();
        // Participants can be out of order, so let's sort them before doing anything.
        participants.sort();

        let protocol =
            cait_sith::triples::generate_triple_many::<Secp256k1, 2>(&participants, me, threshold)?;

        let inbox = msg.subscribe_triple(id).await;
        Ok(Self {
            id,
            me,
            owner,
            participants,
            protocol: Box::new(protocol),
            timeout,
            slot,
            created: Instant::now(),
            inbox,
            msg: msg.clone(),
            pokes,
            #[cfg(feature = "debug-page")]
            debug_view: crate::web::debug::register_task(
                node_account_id.to_string(),
                format!("TripleGenerator {id:#?}"),
            ),
        })
    }

    /// Receive the next message for the triple protocol; error out on the timeout being reached
    /// or the channel having been closed (aborted).
    async fn recv(&mut self) -> Option<TripleMessage> {
        match tokio::time::timeout(
            self.timeout.saturating_sub(self.created.elapsed()),
            self.inbox.recv(),
        )
        .await
        {
            Ok(Some(msg)) => Some(msg),
            Ok(None) => {
                tracing::warn!(id = self.id, "triple generation aborted");
                None
            }
            Err(_err) => {
                tracing::warn!(id = self.id, "triple generation timeout");
                None
            }
        }
    }

    async fn run(mut self, epoch: u64) {
        let start_time = Instant::now();
        let mut total_wait = Duration::from_millis(0);
        let mut total_pokes = 0;
        let mut poke_last_time = self.created;
        crate::metrics::protocols::TRIPLE_BEFORE_POKE_DELAY
            .observe(self.created.elapsed().as_millis() as f64);

        loop {
            // Let tasks this one woke (outbox, next permit holder) run before the next poke.
            tokio::task::yield_now().await;
            // Held only while poking, never while waiting for a peer's message.
            let Ok(Ok(permit)) = tokio::time::timeout(
                self.timeout.saturating_sub(self.created.elapsed()),
                self.pokes.acquire(),
            )
            .await
            else {
                crate::metrics::protocols::TRIPLE_GENERATOR_FAILURES.inc();
                if self.owner == self.me {
                    crate::metrics::protocols::TRIPLE_GENERATOR_OWNED_FAILURES.inc();
                }
                tracing::warn!(
                    id = self.id,
                    "triple generation timeout waiting for a poke permit"
                );
                break;
            };
            let poke_start_time = Instant::now();
            // Hands this worker's other tasks to another thread while the poke runs.
            let poke_result = tokio::task::block_in_place(|| self.protocol.poke());
            let poke_end_time = Instant::now();
            drop(permit);
            // Lets an abort requested during the poke take effect before its action runs.
            tokio::task::yield_now().await;

            let action = match poke_result {
                Ok(action) => action,
                Err(err) => {
                    crate::metrics::protocols::TRIPLE_GENERATOR_FAILURES.inc();
                    if self.owner == self.me {
                        crate::metrics::protocols::TRIPLE_GENERATOR_OWNED_FAILURES.inc();
                    }
                    tracing::warn!(
                        id = self.id,
                        ?err,
                        elapsed = ?start_time.elapsed(),
                        "triple generation failed",
                    );
                    break;
                }
            };

            total_wait += poke_start_time - poke_last_time;
            total_pokes += 1;
            poke_last_time = poke_end_time;
            crate::metrics::protocols::TRIPLE_POKE_CPU_TIME
                .observe((poke_end_time - poke_start_time).as_millis() as f64);
            #[cfg(feature = "debug-page")]
            self.render_debug(total_pokes);

            match action {
                Action::Wait => {
                    // Wait for the next set of messages to arrive.
                    let Some(msg) = self.recv().await else {
                        crate::metrics::protocols::TRIPLE_GENERATOR_FAILURES.inc();
                        if self.owner == self.me {
                            crate::metrics::protocols::TRIPLE_GENERATOR_OWNED_FAILURES.inc();
                        }
                        break;
                    };
                    self.protocol.message(msg.from, msg.data);
                }
                Action::SendMany(data) => {
                    for to in &self.participants {
                        if *to == self.me {
                            continue;
                        }

                        let message = TripleMessage {
                            id: self.id,
                            epoch,
                            from: self.me,
                            data: data.clone(),
                            timestamp: Utc::now().timestamp() as u64,
                        };
                        self.msg.send(self.me, *to, message).await;
                    }
                }
                Action::SendPrivate(to, data) => {
                    let message = TripleMessage {
                        id: self.id,
                        epoch,
                        from: self.me,
                        data: data.clone(),
                        timestamp: Utc::now().timestamp() as u64,
                    };
                    self.msg.send(self.me, to, message).await;
                }
                Action::Return(outputs) => {
                    crate::metrics::protocols::NUM_TOTAL_HISTORICAL_TRIPLE_GENERATORS_SUCCESS.inc();
                    crate::metrics::protocols::TRIPLE_LATENCY
                        .observe(start_time.elapsed().as_secs_f64());
                    // this measures from generator creation to finishing. TRIPLE_LATENCY instead starts from the first poke() on the generator
                    crate::metrics::protocols::TRIPLE_LATENCY_TOTAL
                        .observe(self.created.elapsed().as_secs_f64());
                    crate::metrics::protocols::TRIPLE_ACCRUED_WAIT_DELAY
                        .observe(total_wait.as_millis() as f64);
                    crate::metrics::protocols::TRIPLE_POKES_CNT.observe(total_pokes as f64);

                    // Assuming outputs is Vec<(TripleShare, TriplePub)> with 2 elements
                    let [first, second, ..] = &outputs[..] else {
                        tracing::warn!(
                            id = self.id,
                            triples = outputs.len(),
                            "unexpected, not enough triples to make pair"
                        );
                        break;
                    };
                    let first = Triple {
                        share: first.0.clone(),
                        public: first.1.clone(),
                    };
                    let second = Triple {
                        share: second.0.clone(),
                        public: second.1.clone(),
                    };

                    let pair_is_mine = self.owner == self.me;

                    tracing::debug!(
                        id = ?self.id,
                        me = ?self.me,
                        owner = ?self.owner,
                        pair_is_mine,
                        participants = ?self.participants,
                        big_a0 = ?first.public.big_a.to_base58(),
                        big_a1 = ?second.public.big_a.to_base58(),
                        elapsed = ?self.created.elapsed(),
                        "completed triple pair generation"
                    );

                    if pair_is_mine {
                        crate::metrics::protocols::NUM_TOTAL_HISTORICAL_TRIPLE_GENERATIONS_OWNED_SUCCESS.inc();
                    }
                    let pair = TriplePair {
                        id: self.id,
                        triple0: first,
                        triple1: second,
                        holders: Some(self.participants.clone()),
                    };
                    self.slot.insert(pair, self.owner).await;
                    break;
                }
            }
        }
    }

    #[cfg(feature = "debug-page")]
    fn render_debug(&self, total_pokes: i32) {
        let markup = maud::html! {
            p { (format!("{total_pokes} pokes")) }
        };
        self.debug_view.send(markup);
    }
}

impl Drop for TripleGenerator {
    fn drop(&mut self) {
        let id = self.id;
        let msg = self.msg.clone();
        tokio::spawn(async move {
            msg.unsubscribe_triple(id).await;
        });
    }
}

/// Abstracts how triples are generated by providing a way to request a new triple that will be
/// complete some time in the future and a way to take an already generated triple.
pub struct TripleSpawner {
    /// Triple Storage that contains all triples that were generated by the us + others.
    triple_storage: TripleStorage,

    /// The set of all ongoing triple generation protocols. This is a map of `TripleId` to
    /// the `JoinHandle` of the triple generation task. Calling `join_next` will wait on
    /// the next task to complete and return the result of the task. This is only restricted
    /// through `max_mine_generations`.
    ongoing: JoinMap<TripleId, ()>,

    /// The set of ongoing triples that are owned by the current node.
    ongoing_owned: HashSet<TripleId>,
    /// Stock counts refreshed on the expiration tick; see [`StockCounts`].
    stock: StockCounts,

    /// The protocol posits that are currently in progress.
    posits: Posits<TripleId, ()>,

    me: Participant,
    threshold: usize,
    epoch: u64,
    msg: MessageChannel,
    node_account_id: String,
    /// Shared by this node's triple generators; see [`MAX_CONCURRENT_TRIPLE_POKES`].
    pokes: Arc<Semaphore>,

    #[cfg(feature = "debug-page")]
    posits_debug_view: crate::web::debug::DebugPageTaskHandle,
}

impl fmt::Debug for TripleSpawner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TripleSpawner")
            .field("me", &self.me)
            .field("threshold", &self.threshold)
            .field("epoch", &self.epoch)
            .field("ongoing_owned", &self.ongoing_owned)
            .finish()
    }
}

impl TripleSpawner {
    pub fn new(
        me: Participant,
        threshold: usize,
        epoch: u64,
        storage: &TripleStorage,
        msg: MessageChannel,
        node_account_id: String,
    ) -> Self {
        #[cfg(feature = "debug-page")]
        let posits_debug_view = crate::web::debug::register_task(
            node_account_id.clone(),
            "Posits TripleSpawner".to_string(),
        );
        Self {
            me,
            threshold,
            epoch,
            triple_storage: storage.clone(),
            ongoing: JoinMap::new(),
            ongoing_owned: HashSet::new(),
            stock: StockCounts::default(),
            posits: Posits::new(me),
            msg,
            node_account_id,
            pokes: Arc::new(Semaphore::new(MAX_CONCURRENT_TRIPLE_POKES)),
            #[cfg(feature = "debug-page")]
            posits_debug_view,
        }
    }

    pub async fn contains(&self, id: TripleId) -> bool {
        self.triple_storage.contains(id).await
    }

    pub async fn contains_mine(&self, id: TripleId) -> bool {
        self.triple_storage.contains_by_owner(id, self.me).await
    }

    pub fn contains_ongoing(&self, id: TripleId) -> bool {
        self.ongoing.contains_key(&id)
    }

    /// Returns the number of unspent triples assigned to this node.
    pub async fn len_mine(&self) -> usize {
        self.triple_storage.len_by_owner(self.me).await
    }

    pub fn len_ongoing(&self) -> usize {
        self.ongoing.len()
    }

    pub fn len_mine_generations(&self) -> usize {
        self.posits.len_proposed() + self.ongoing_owned.len()
    }

    /// Read the stock counts from storage. Called once a second from the run
    /// loop, so the 100 ms stockpile tick decides from memory.
    async fn refresh_stock(&mut self) {
        self.stock = self.triple_storage.stock_counts(self.me).await;
    }

    /// Returns the number of unspent triples we will have in the manager once
    /// all ongoing generation protocols complete.
    pub async fn len_potential(&self) -> usize {
        self.triple_storage.len_generated().await + self.ongoing.len()
    }

    /// Returns why a PROPOSE fails storage or load checks or `None` if they pass.
    async fn propose_rejection(
        &self,
        id: TripleId,
        from: Participant,
        limits: AcceptLimits,
    ) -> Option<PositRejectReason> {
        // Generations this node runs or has promised to join: a PROPOSE it
        // accepted commits it before the START arrives.
        let committed = self.ongoing.len() + self.posits.len();
        // A repeat of a posit we already hold commits nothing new, so the load
        // bounds do not apply; `act` checks the proposer and refreshes its clock.
        let repeat = self.posits.contains(&id);
        if self.contains_ongoing(id) {
            tracing::warn!(id, ?from, "triple already generating");
            Some(PositRejectReason::AlreadyGenerating)
        } else if !repeat && committed >= limits.ongoing {
            tracing::warn!(id, ?from, committed, "triple generations saturated");
            Some(PositRejectReason::Saturated)
        } else if !repeat && self.stock.generated >= limits.generated {
            tracing::warn!(
                id,
                ?from,
                generated = self.stock.generated,
                "triple pool overstocked"
            );
            Some(PositRejectReason::Overstocked)
        } else if self.contains(id).await {
            tracing::warn!(id, ?from, "triple already generated");
            Some(PositRejectReason::AlreadyGenerating)
        } else {
            None
        }
    }

    /// Lets integration tests feed posit messages without the run loop.
    #[cfg(any(test, feature = "test-feature"))]
    pub async fn process_posit_for_test(
        &mut self,
        id: TripleId,
        from: Participant,
        action: PositAction,
        timeout: Duration,
        limits: AcceptLimits,
    ) {
        self.process_posit(id, from, action, timeout, limits).await;
    }

    async fn process_posit(
        &mut self,
        id: TripleId,
        from: Participant,
        action: PositAction,
        timeout: Duration,
        limits: AcceptLimits,
    ) {
        let rejection = match action {
            PositAction::Propose => self.propose_rejection(id, from, limits).await,
            _ => None,
        };
        let internal_action = if let Some(reason) = rejection {
            if matches!(reason, PositRejectReason::AlreadyGenerating) {
                self.posits.remove(&id);
            }
            PositInternalAction::Reply(PositAction::RejectWithReason(reason))
        } else {
            let internal_action = self.posits.act(id, from, self.threshold, &action);
            #[cfg(feature = "debug-page")]
            self.posits_debug_view
                .send(self.posits.render_debug(self.threshold));
            internal_action
        };

        match internal_action {
            PositInternalAction::None | PositInternalAction::Abort => {}
            PositInternalAction::Reply(action) => {
                self.msg
                    .send_posit(self.me, from, PositProtocolId::Triple(id), action)
                    .await;
            }
            PositInternalAction::StartProtocol(participants, positor) => {
                self.start_generation(id, participants, positor, timeout)
                    .await;
            }
        }
    }

    /// Propose a new triple generation protocol to the network.
    async fn propose_posit(&mut self, active: &[Participant]) {
        let pair_id = rand::random();
        self.posits.propose(pair_id, (), active);
        self.msg
            .broadcast_posit(
                self.me,
                active,
                PositProtocolId::Triple(pair_id),
                PositAction::Propose,
            )
            .await;
    }

    async fn start_generation(
        &mut self,
        id: TripleId,
        participants: Vec<Participant>,
        positor: Positor<()>,
        timeout: Duration,
    ) {
        let is_proposer = positor.is_proposer();

        // Peers start generating as soon as START arrives. Announce only once we
        // hold the slot: without us they cannot converge and stall until timeout.
        if let Err(err) = self
            .generate_with_id(id, &participants, positor.id(), timeout)
            .await
        {
            tracing::warn!(
                id,
                ?participants,
                is_proposer,
                ?err,
                "unable to start triple generation"
            );
            return;
        }

        if !is_proposer {
            return;
        }

        self.ongoing_owned.insert(id);
        self.msg
            .broadcast_posit(
                self.me,
                &participants,
                PositProtocolId::Triple(id),
                PositAction::Start(participants.clone()),
            )
            .await;
    }

    async fn generate_with_id(
        &mut self,
        id: TripleId,
        participants: &[Participant],
        owner: Participant,
        timeout: Duration,
    ) -> Result<(), InitializationError> {
        // Check if the `id` is already in the system. Error out and have the next cycle try again.
        let Some(slot) = self.triple_storage.create_slot(id, owner).await else {
            return Err(InitializationError::BadParameters(format!(
                "triple {id} is already generating, in use, or stored"
            )));
        };

        tracing::info!(?id, "starting protocol to generate a new triple");
        let generator = TripleGenerator::builder()
            .id(id)
            .me(self.me)
            .owner(owner)
            .threshold(self.threshold)
            .participants(participants)
            .timeout(timeout)
            .slot(slot)
            .msg(&self.msg)
            .pokes(self.pokes.clone())
            .node_account_id(&self.node_account_id)
            .build()
            .await?;

        self.ongoing.spawn(id, generator.run(self.epoch));
        crate::metrics::protocols::NUM_TOTAL_HISTORICAL_TRIPLE_GENERATORS.inc();

        Ok(())
    }

    /// Generate new triple pairs if this node owns fewer than its floor.
    async fn stockpile(&mut self, participants: &[Participant], cfg: &Config) {
        if should_generate(
            self.stock,
            self.len_mine_generations(),
            cfg.protocol.min_mine_triple_pairs as usize,
            cfg.protocol.max_mine_generations as usize,
        ) {
            self.propose_posit(participants).await;
        }
    }

    async fn run(
        mut self,
        num_nodes: usize,
        mut mesh_state: watch::Receiver<MeshState>,
        mut cfg: watch::Receiver<Config>,
        ongoing_gen_tx: watch::Sender<usize>,
    ) {
        let mut stockpile_interval = tokio::time::interval(Duration::from_millis(100));
        stockpile_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut expiration_interval = tokio::time::interval(Duration::from_secs(1));
        expiration_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut posits = self.msg.subscribe_triple_posit().await;

        let mut active = mesh_state.borrow().active().keys_vec();
        let mut config = cfg.borrow().clone();
        let timeout = config.timeouts.triple_generation;
        let mut limits = accept_limits(&config, num_nodes);
        let mut last_active_warn = None;

        self.refresh_stock().await;
        loop {
            tokio::select! {
                _ = expiration_interval.tick() => {
                    for action in self.posits.expire_and_start(self.threshold, Duration::from_secs(10), Duration::from_secs(2)) {
                        let (id, PositInternalAction::StartProtocol(participants, positor)) = action else {
                            continue;
                        };
                        self.start_generation(id, participants, positor, timeout).await;
                    }
                    self.refresh_stock().await;
                    crate::metrics::storage::NUM_TRIPLES_MINE.set(self.stock.mine as i64);
                    crate::metrics::storage::NUM_TRIPLES_TOTAL.set(self.stock.generated as i64);
                    crate::metrics::protocols::NUM_TRIPLE_GENERATORS_INTRODUCED
                        .set(self.len_mine_generations() as i64);
                    crate::metrics::protocols::NUM_TRIPLE_GENERATORS_TOTAL
                        .set(self.len_ongoing() as i64);
                }
                Some((id, from, action)) = posits.recv() => {
                    self.process_posit(id, from, action, timeout, limits).await;
                }
                // `join_next` returns None on the set being empty, so don't handle that case
                Some(result) = self.ongoing.join_next(), if !self.ongoing.is_empty() => {
                    let id = match result {
                        Ok((id, ())) => id,
                        Err(id) => {
                            tracing::warn!(id, "triple generation task interrupted");
                            id
                        }
                    };
                    self.ongoing_owned.remove(&id);
                    let _ = ongoing_gen_tx.send(self.ongoing.len());
                }
                _ = stockpile_interval.tick() => {
                    if active.len() >= self.threshold {
                        last_active_warn = None;
                        self.stockpile(&active, &config).await;
                        let _ = ongoing_gen_tx.send(self.ongoing.len());

                    } else if last_active_warn.is_none_or(|i: Instant| i.elapsed() > Duration::from_secs(60)) {
                        tracing::warn!(
                            ?active,
                            threshold = self.threshold,
                            "not enough active participants to generate triples"
                        );
                        last_active_warn = Some(Instant::now());
                    }
                }
                Ok(()) = cfg.changed() => {
                    config = cfg.borrow().clone();
                    limits = accept_limits(&config, num_nodes);
                }
                Ok(()) = mesh_state.changed() => {
                    active = mesh_state.borrow().active().keys_vec();
                }
            }
        }
    }
}

fn accept_limits(config: &Config, num_nodes: usize) -> AcceptLimits {
    AcceptLimits::new(
        config.protocol.min_mine_triple_pairs as usize,
        config.protocol.max_mine_generations as usize,
        num_nodes,
    )
}

impl Drop for TripleSpawner {
    fn drop(&mut self) {
        let msg = self.msg.clone();
        tokio::spawn(msg.unsubscribe_triple_posit());
    }
}

pub struct TripleSpawnerTask {
    ongoing_gen_rx: watch::Receiver<usize>,
    handle: JoinHandle<()>,
}

impl TripleSpawnerTask {
    pub fn run(
        me: Participant,
        threshold: usize,
        num_nodes: usize,
        epoch: u64,
        ctx: &MpcSignProtocol,
    ) -> Self {
        let (ongoing_gen_tx, ongoing_gen_rx) = watch::channel(0);
        let manager = TripleSpawner::new(
            me,
            threshold,
            epoch,
            &ctx.triple_storage.to_ready(me),
            ctx.msg_channel.clone(),
            ctx.my_account_id.to_string(),
        );

        Self {
            ongoing_gen_rx,
            handle: tokio::spawn(manager.run(
                num_nodes,
                ctx.mesh_state.clone(),
                ctx.config.clone(),
                ongoing_gen_tx,
            )),
        }
    }

    pub fn len_ongoing(&self) -> usize {
        // NOTE: no need to call `changed` or `borrow_and_update` here, since we only want to
        // observe whatever is the latest value in the channel. This is not meant to wait for
        // the next updated value.
        *self.ongoing_gen_rx.borrow()
    }

    pub fn abort(&self) {
        // NOTE: since dropping the handle here, TripleSpawner will drop their JoinSet/JoinMap
        // which will also abort all ongoing triple generation tasks. This is important to note
        // since we do not want to leak any triple generation tasks when we are resharing, and
        // potentially wasting compute.
        self.handle.abort();
    }
}

impl Drop for TripleSpawnerTask {
    fn drop(&mut self) {
        self.abort();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use mpc_primitives::ScalarExt as _;
    fn scalar() -> k256::Scalar {
        // 0x2a repeated 32 times; base58 = 3qbR1eZRqXUWroWKKYhbDmR3FfqTHfqSU8zZSxtANzYh
        <Secp256k1 as k256::elliptic_curve::CurveArithmetic>::Scalar::from_bytes([0x2a; 32])
            .unwrap()
    }

    fn triple() -> Triple {
        #[allow(clippy::disallowed_types)] // constructing a test secret scalar share
        let share = TripleShare {
            a: scalar(),
            b: scalar(),
            c: scalar(),
        };
        Triple {
            share,
            public: TriplePub {
                big_a: <Secp256k1 as k256::elliptic_curve::CurveArithmetic>::AffinePoint::default(),
                big_b: <Secp256k1 as k256::elliptic_curve::CurveArithmetic>::AffinePoint::default(),
                big_c: <Secp256k1 as k256::elliptic_curve::CurveArithmetic>::AffinePoint::default(),
                participants: vec![],
                threshold: 1,
            },
        }
    }

    /// `Triple`'s manual `Debug` prints `[REDACTED]` instead of the scalars
    /// `a`, `b`, `c` that `TripleShare`'s derived `Debug` would expose.
    #[test]
    fn triple_debug_redacts_the_secret_share() {
        let triple = triple();
        let rendered = format!("{triple:?}");

        assert!(
            rendered.contains("[REDACTED]"),
            "expected redaction marker in Debug output"
        );
        assert!(
            rendered.contains("public"),
            "expected public marker in Debug output"
        );
        let secret_hex = hex::encode(scalar().to_bytes());
        assert!(
            !rendered.contains(&secret_hex),
            "triple secret leaked in Debug output"
        );
        assert!(
            !rendered.contains("3qbR1eZRqXUWroWKKYhbDmR3FfqTHfqSU8zZSxtANzYh"),
            "triple secret leaked as base58"
        );
    }
}
