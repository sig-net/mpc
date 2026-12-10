use super::message::{MessageChannel, PositProtocolId, PresignatureMessage};
use super::posit::{PositAction, Positor, Posits};
use super::triple::TripleId;
use crate::config::Config;
use crate::mesh::MeshState;
use crate::protocol::MpcSignProtocol;
use crate::protocol::contract::primitives::intersect_vec;
use crate::protocol::posit::{PositInternalAction, PositRejectReason};
use crate::protocol::{AcceptLimits, should_generate};
use crate::storage::TripleStorage;
use crate::storage::presignature_storage::{PresignatureSlot, PresignatureStorage};
use crate::storage::protocol_storage::StockCounts;
use crate::storage::triple_storage::{TriplesReserved, TriplesTaken, TriplesTakenDropper};
use crate::types::{PresignatureProtocol, SecretKeyShare};
use mpc_chain_near::AffinePointExt as _;
use mpc_utils::task::JoinMap;

use cait_sith::protocol::{Action, InitializationError, Participant};
// Presignatures are built from cait-sith's secret output; this crate holds it
// only to store and combine it, never to print it.
#[allow(clippy::disallowed_types)]
use cait_sith::{KeygenOutput, PresignArguments, PresignOutput};
use chrono::Utc;
use k256::{AffinePoint, Scalar, Secp256k1};
use mpc_contract::config::ProtocolConfig;
use mpc_crypto::PublicKey;
use serde::ser::SerializeStruct;
use serde::{Deserialize, Serialize};
use sha3::{Digest, Sha3_256};
use std::collections::HashSet;
use std::fmt;
use std::time::{Duration, Instant};
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;
use tokio::time;

/// Unique number used to identify a specific ongoing presignature generation protocol.
/// Without `PresignatureId` it would be unclear where to route incoming cait-sith presignature
/// generation messages.
pub type PresignatureId = u64;

/// The full presignature id. This encompasses the presignature id and the triple pair
/// that was used to generate it.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash, Ord, PartialOrd, Serialize, Deserialize)]
pub struct FullPresignatureId {
    pub id: PresignatureId,
    pub pair_id: TripleId,
}

impl FullPresignatureId {
    pub fn from_pair(pair_id: TripleId) -> Self {
        let id = hash_as_id(pair_id);
        Self { id, pair_id }
    }

    pub fn validate(&self) -> bool {
        self.id == hash_as_id(self.pair_id)
    }
}

// The presignature holds cait-sith secret material only for storage/signing.
#[allow(clippy::disallowed_types)]
/// A completed presignature.
pub struct Presignature {
    pub id: PresignatureId,
    pub output: PresignOutput<Secp256k1>,
    /// Original protocol participants
    pub participants: Vec<Participant>,
    /// Nodes still holding their share of the artifact
    pub holders: Option<Vec<Participant>>,
}

impl fmt::Debug for Presignature {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Presignature")
            .field("id", &self.id)
            .field("participants", &self.participants)
            .field("holders", &self.holders)
            .finish()
    }
}

// TODO(#1269): assert !Serialize once Rule 5 removes Redis secret serialization.
static_assertions::assert_not_impl_any!(Presignature: std::fmt::Display);

impl Serialize for Presignature {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        let mut state = serializer.serialize_struct("Presignature", 5)?;
        state.serialize_field("id", &self.id)?;
        state.serialize_field("output_big_r", &self.output.big_r)?;
        state.serialize_field("output_k", &self.output.k)?;
        state.serialize_field("output_sigma", &self.output.sigma)?;
        state.serialize_field("participants", &self.participants)?;
        state.end()
    }
}

impl<'de> Deserialize<'de> for Presignature {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        #[derive(Deserialize)]
        struct PresignatureFields {
            id: PresignatureId,
            output_big_r: AffinePoint,
            output_k: Scalar,
            output_sigma: Scalar,
            participants: Vec<Participant>,
        }

        let fields = PresignatureFields::deserialize(deserializer)?;

        Ok(Self {
            id: fields.id,
            output: PresignOutput {
                big_r: fields.output_big_r,
                k: fields.output_k,
                sigma: fields.output_sigma,
            },
            holders: None,
            participants: fields.participants,
        })
    }
}

/// An ongoing presignature generator.
pub struct PresignatureGenerator {
    id: PresignatureId,
    owner: Participant,
    participants: Vec<Participant>,
    protocol: PresignatureProtocol,
    dropper: TriplesTakenDropper,
    created: Instant,
    timeout: Duration,
    slot: PresignatureSlot,
    inbox: mpsc::Receiver<PresignatureMessage>,
    msg: MessageChannel,
    #[cfg(feature = "debug-page")]
    debug_view: crate::web::debug::DebugPageTaskHandle,
}

impl PresignatureGenerator {
    /// Receive the next message for the presignature protocol; error out on the timeout being reached
    /// or the channel having been closed (aborted).
    async fn recv(&mut self) -> Option<PresignatureMessage> {
        match tokio::time::timeout(
            self.timeout.saturating_sub(self.created.elapsed()),
            self.inbox.recv(),
        )
        .await
        {
            Ok(Some(msg)) => Some(msg),
            Ok(None) => {
                tracing::warn!(
                    id = self.id,
                    owner = ?self.owner,
                    "presignature generation aborted",
                );
                None
            }
            Err(_err) => {
                tracing::warn!(
                    id = self.id,
                    owner = ?self.owner,
                    "presignature generation timeout",
                );
                None
            }
        }
    }

    pub async fn run(mut self, me: Participant, epoch: u64) {
        let start_time = Instant::now();
        let mut total_wait = Duration::from_millis(0);
        let mut total_pokes = 0;
        let mut poke_last_time = self.created;
        crate::metrics::protocols::PRESIGNATURE_BEFORE_POKE_DELAY
            .observe(self.created.elapsed().as_millis() as f64);

        loop {
            let poke_start_time = Instant::now();
            let action = match self.protocol.poke() {
                Ok(action) => action,
                Err(err) => {
                    crate::metrics::protocols::PRESIGNATURE_GENERATOR_FAILURES.inc();
                    if self.owner == me {
                        crate::metrics::protocols::PRESIGNATURE_GENERATOR_MINE_FAILURES.inc();
                    }
                    tracing::warn!(
                        id = ?self.id,
                        owner = ?self.owner,
                        ?err,
                        "presignature generation failed",
                    );
                    break;
                }
            };

            total_wait += poke_start_time - poke_last_time;
            total_pokes += 1;
            poke_last_time = Instant::now();
            crate::metrics::protocols::PRESIGNATURE_POKE_CPU_TIME
                .observe(poke_start_time.elapsed().as_millis() as f64);
            #[cfg(feature = "debug-page")]
            self.render_debug(total_pokes);

            match action {
                Action::Wait => {
                    // Wait for the next set of messages to arrive.
                    let Some(msg) = self.recv().await else {
                        crate::metrics::protocols::PRESIGNATURE_GENERATOR_FAILURES.inc();
                        if self.owner == me {
                            crate::metrics::protocols::PRESIGNATURE_GENERATOR_MINE_FAILURES.inc();
                        }
                        break;
                    };
                    self.protocol.message(msg.from, msg.data);
                }
                Action::SendMany(data) => {
                    for to in &self.participants {
                        if *to == me {
                            continue;
                        }
                        self.msg
                            .send(
                                me,
                                *to,
                                PresignatureMessage {
                                    id: self.id,
                                    pair_id: self.dropper.id,
                                    epoch,
                                    from: me,
                                    data: data.clone(),
                                    timestamp: Utc::now().timestamp() as u64,
                                },
                            )
                            .await;
                    }
                }
                Action::SendPrivate(to, data) => {
                    self.msg
                        .send(
                            me,
                            to,
                            PresignatureMessage {
                                id: self.id,
                                pair_id: self.dropper.id,
                                epoch,
                                from: me,
                                data,
                                timestamp: Utc::now().timestamp() as u64,
                            },
                        )
                        .await;
                }
                Action::Return(output) => {
                    crate::metrics::protocols::PRESIGNATURE_LATENCY
                        .observe(start_time.elapsed().as_secs_f64());
                    crate::metrics::protocols::NUM_TOTAL_HISTORICAL_PRESIGNATURE_GENERATORS_SUCCESS
                        .inc();
                    crate::metrics::protocols::PRESIGNATURE_ACCRUED_WAIT_DELAY
                        .observe(total_wait.as_millis() as f64);
                    crate::metrics::protocols::PRESIGNATURE_POKES_CNT.observe(total_pokes as f64);

                    tracing::info!(
                        id = ?self.id,
                        ?me,
                        owner = ?self.owner,
                        big_r = ?output.big_r.to_base58(),
                        elapsed = ?self.created.elapsed(),
                        "completed presignature generation"
                    );
                    let presignature = Presignature {
                        id: self.id,
                        output,
                        participants: self.participants.clone(),
                        holders: Some(self.participants.clone()),
                    };
                    if self.owner == me {
                        tracing::info!(id = self.id, "assigning presignature to myself");
                        crate::metrics::protocols::NUM_TOTAL_HISTORICAL_PRESIGNATURE_GENERATORS_MINE_SUCCESS.inc();
                    }
                    self.slot.insert(presignature, self.owner).await;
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

impl Drop for PresignatureGenerator {
    fn drop(&mut self) {
        let id = self.id;
        let msg = self.msg.clone();
        tokio::spawn(async move {
            msg.unsubscribe_presignature(id).await;
        });
    }
}

/// Abstracts how triples are generated by providing a way to request a new triple that will be
/// complete some time in the future and a way to take an already generated triple.
pub struct PresignatureSpawner {
    triples: TripleStorage,
    presignatures: PresignatureStorage,
    /// Ongoing presignature generation protocols.
    ongoing: JoinMap<PresignatureId, ()>,
    ongoing_owned: HashSet<PresignatureId>,
    /// Stock counts refreshed on the expiration tick; see [`StockCounts`].
    stock: StockCounts,
    /// The protocol posits that are currently in progress. The proposer side
    /// holds a reservation on the triple pair: the pair stays in storage until
    /// the posit round succeeds and generation starts, so a failed round does
    /// not waste it.
    posits: Posits<FullPresignatureId, TriplesReserved>,

    me: Participant,
    threshold: usize,
    epoch: u64,
    private_share: SecretKeyShare,
    public_key: PublicKey,
    msg: MessageChannel,
    node_account_id: String,

    #[cfg(feature = "debug-page")]
    posits_debug_view: crate::web::debug::DebugPageTaskHandle,
}

#[bon::bon]
impl PresignatureSpawner {
    #[builder]
    pub fn new(
        me: Participant,
        threshold: usize,
        epoch: u64,
        private_share: &SecretKeyShare,
        public_key: &PublicKey,
        triples: &TripleStorage,
        presignatures: &PresignatureStorage,
        msg: MessageChannel,
        node_account_id: String,
    ) -> Self {
        #[cfg(feature = "debug-page")]
        let posits_debug_view = crate::web::debug::register_task(
            node_account_id.clone(),
            "Posits PresignatureSpawner".to_string(),
        );
        Self {
            triples: triples.clone(),
            presignatures: presignatures.clone(),
            ongoing: JoinMap::new(),
            ongoing_owned: HashSet::new(),
            stock: StockCounts::default(),
            posits: Posits::new(me),
            me,
            threshold,
            epoch,
            private_share: *private_share,
            public_key: *public_key,
            msg,
            node_account_id,
            #[cfg(feature = "debug-page")]
            posits_debug_view,
        }
    }

    /// Returns true if the presignature with the given id is already generated
    pub async fn contains(&self, id: PresignatureId) -> bool {
        self.presignatures.contains(id).await
    }

    /// Returns true if the mine presignature with the given id is already generated
    pub async fn contains_mine(&self, id: PresignatureId) -> bool {
        self.presignatures.contains_by_owner(id, self.me).await
    }

    /// Returns true if the presignature with the given id is already ongoing
    pub fn contains_ongoing(&self, id: PresignatureId) -> bool {
        self.ongoing.contains_key(&id)
    }

    /// Returns the number of unspent presignatures available in the manager.
    pub async fn len_generated(&self) -> usize {
        self.presignatures.len_generated().await
    }

    /// Returns the number of unspent presignatures assigned to this node.
    pub async fn len_mine(&self) -> usize {
        self.presignatures.len_by_owner(self.me).await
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
        self.stock = self.presignatures.stock_counts(self.me).await;
    }

    /// Returns the number of unspent presignatures we will have in the manager once
    /// all ongoing generation protocols complete.
    pub async fn len_potential(&self) -> usize {
        let complete_presignatures = self.len_generated().await;
        let ongoing_generators = self.ongoing.len();
        complete_presignatures + ongoing_generators
    }

    /// Returns why a PROPOSE fails id or storage checks or `None` if they pass.
    async fn propose_rejection(
        &self,
        id: FullPresignatureId,
        from: Participant,
        limits: AcceptLimits,
    ) -> Option<PositRejectReason> {
        // Generations this node runs or has promised to join: a PROPOSE it
        // accepted commits it before the START arrives.
        let committed = self.ongoing.len() + self.posits.len();
        // A repeat of a posit we already hold commits nothing new, so the load
        // bounds do not apply; `act` checks the proposer and refreshes its clock.
        let repeat = self.posits.contains(&id);
        if !id.validate() {
            tracing::error!(
                ?id,
                ?from,
                "presignature id does not match the expected hash"
            );
            Some(PositRejectReason::InvalidRequest)
        } else if self.contains_ongoing(id.id) {
            tracing::warn!(?id, ?from, "presignature already generating");
            Some(PositRejectReason::AlreadyGenerating)
        } else if !repeat && committed >= limits.ongoing {
            tracing::warn!(?id, ?from, committed, "presignature generations saturated");
            Some(PositRejectReason::Saturated)
        } else if !repeat && self.stock.generated >= limits.generated {
            tracing::warn!(
                ?id,
                ?from,
                generated = self.stock.generated,
                "presignature pool overstocked"
            );
            Some(PositRejectReason::Overstocked)
        } else if self.contains(id.id).await {
            tracing::warn!(?id, ?from, "presignature already generated");
            Some(PositRejectReason::AlreadyGenerating)
        } else if !{
            // TODO: we can potentially wait for the triples to exist first to then be able to accept.
            // whereas we just blatantly reject here. The problem with waiting is that the other side
            // might expire their posit first.
            self.triples.contains_reserved(id.pair_id).await
                || self.triples.contains(id.pair_id).await
        } {
            tracing::warn!(?id, ?from, "presignature required triples are not known");
            Some(PositRejectReason::MissingArtifact)
        } else {
            None
        }
    }

    /// Lets integration tests feed posit messages without the run loop.
    #[cfg(any(test, feature = "test-feature"))]
    pub async fn process_posit_for_test(
        &mut self,
        id: FullPresignatureId,
        from: Participant,
        action: PositAction,
        timeout: Duration,
        limits: AcceptLimits,
    ) {
        self.process_posit(id, from, action, timeout, limits).await;
    }

    async fn process_posit(
        &mut self,
        id: FullPresignatureId,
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
                    .send_posit(self.me, from, PositProtocolId::Presignature(id), action)
                    .await;
            }
            PositInternalAction::StartProtocol(participants, positor) => {
                self.start_generation(id, positor, participants, timeout)
                    .await;
            }
        }
    }

    /// Starts a new presignature generation protocol.
    async fn propose_posit(&mut self, active: &[Participant]) {
        // To ensure there is no contention between different nodes we are only using triples
        // that we own. This way in a non-BFT environment we are guaranteed to never try
        // to use the same triple as any other node.
        //
        // The pair is only reserved here and stays in storage. It is taken out of
        // storage once the posit round succeeds and generation starts. Dropping the
        // reservation on a failed round returns the pair to the pool.
        // TODO: have all this part be a separate task such that finding a pair of triples is done in parallel instead
        // of waiting for storage to respond here.

        // IDs that were found unsuitable this round (kept in storage, skipped on the next peek)
        let mut local_skip: Vec<TripleId> = Vec::new();
        let (reservation, participants) = loop {
            let Some(reservation) = self.triples.peek_mine(&local_skip).await else {
                return;
            };

            let pair_id = reservation.id;
            // use holders (not original participants) since some nodes may have lost the artifact.
            let participants = intersect_vec(&[active, reservation.holders()]);
            if participants.len() < self.threshold {
                tracing::warn!(
                    ?pair_id,
                    ?active,
                    ?participants,
                    "intersection < threshold, skipping triple pair"
                );
                local_skip.push(pair_id);
                // drop: in-memory reservation released, pair stays in storage
                continue;
            }

            break (reservation, participants);
        };

        let id = FullPresignatureId::from_pair(reservation.id);
        tracing::info!(?id, "proposing protocol to generate a new presignature");

        self.posits.propose(id, reservation, &participants);
        self.msg
            .broadcast_posit(
                self.me,
                &participants,
                PositProtocolId::Presignature(id),
                PositAction::Propose,
            )
            .await;
    }

    /// Generate new presignatures if this node owns fewer than the per-node minimum
    /// (`min_mine_presignatures`).
    async fn stockpile(&mut self, active: &[Participant], cfg: &ProtocolConfig) {
        if should_generate(
            self.stock,
            self.len_mine_generations(),
            cfg.min_mine_presignatures as usize,
            cfg.max_mine_generations as usize,
        ) {
            tracing::debug!("not enough presignatures, generating");
            self.propose_posit(active).await;
        }
    }

    async fn generate(
        &mut self,
        id: FullPresignatureId,
        positor: Positor<TriplesReserved>,
        participants: &[Participant],
        timeout: Duration,
    ) -> Result<(), InitializationError> {
        let owner = positor.id();
        tracing::info!(
            ?id,
            ?owner,
            "starting protocol to generate a new presignature",
        );

        let Some(slot) = self.presignatures.create_slot(id.id, owner).await else {
            // Dropping the positor here releases the reservation (proposer only),
            // returning the pair to the pool.
            return Err(InitializationError::BadParameters(format!(
                "presignature {} is already generating, in use, or stored",
                id.id
            )));
        };

        let triples = match positor {
            Positor::Proposer(_, reservation) => {
                // Commit: only now that the posit round succeeded and generation is
                // starting is the pair actually removed from storage.
                let Some(taken) = reservation.commit().await else {
                    return Err(InitializationError::BadParameters(format!(
                        "failed to commit triple pair reservation {}",
                        id.pair_id
                    )));
                };
                PendingTriples::Available(taken)
            }
            Positor::Deliberator(_) => PendingTriples::InStorage(id.pair_id, self.triples.clone()),
        };

        let mut participants = participants.to_vec();
        participants.sort();

        let me = self.me;
        let threshold = self.threshold;
        let epoch = self.epoch;
        let msg = self.msg.clone();
        #[cfg(feature = "debug-page")]
        let node_account_id = self.node_account_id.clone();
        #[cfg(not(feature = "debug-page"))]
        let _ = self.node_account_id.clone();
        let keygen_out = KeygenOutput {
            private_share: self.private_share,
            public_key: self.public_key,
        };

        let task = async move {
            let Some(triples) = triples.fetch(owner, timeout).await else {
                return;
            };

            let (pair, dropper) = triples.take();
            let protocol = match cait_sith::presign(
                &participants,
                me,
                // These paramaters appear to be to make it easier to use different indexing schemes for triples
                // Introduced in this PR https://github.com/LIT-Protocol/cait-sith/pull/7
                &participants,
                me,
                PresignArguments {
                    triple0: (pair.triple0.share, pair.triple0.public),
                    triple1: (pair.triple1.share, pair.triple1.public),
                    keygen_out,
                    threshold,
                },
            ) {
                Ok(protocol) => Box::new(protocol),
                Err(err) => {
                    tracing::warn!(?id, ?err, "failed to initialize presignature protocol");
                    return;
                }
            };

            crate::metrics::protocols::NUM_TOTAL_HISTORICAL_PRESIGNATURE_GENERATORS.inc();
            if owner == me {
                crate::metrics::protocols::NUM_TOTAL_HISTORICAL_PRESIGNATURE_GENERATORS_MINE.inc();
            }

            let inbox = msg.subscribe_presignature(id.id).await;
            let generator = PresignatureGenerator {
                id: id.id,
                owner,
                participants,
                protocol,
                dropper,
                created: Instant::now(),
                timeout,
                slot,
                inbox,
                msg,
                #[cfg(feature = "debug-page")]
                debug_view: crate::web::debug::register_task(
                    node_account_id,
                    format!("PresignatureGenerator {id:#?}"),
                ),
            };
            generator.run(me, epoch).await;
        };

        self.ongoing.spawn(id.id, task);
        if owner == me {
            self.ongoing_owned.insert(id.id);
        }

        Ok(())
    }

    async fn start_generation(
        &mut self,
        id: FullPresignatureId,
        positor: Positor<TriplesReserved>,
        participants: Vec<Participant>,
        timeout: Duration,
    ) {
        let is_proposer = positor.is_proposer();

        // Peers spend the pair as soon as START arrives. Announce only once our
        // own slot and commit have succeeded, so we cannot back out after they did.
        if let Err(err) = self.generate(id, positor, &participants, timeout).await {
            tracing::warn!(
                ?id,
                ?participants,
                is_proposer,
                ?err,
                "unable to start presignature generation"
            );
            return;
        }

        if !is_proposer {
            return;
        }

        self.msg
            .broadcast_posit(
                self.me,
                &participants,
                PositProtocolId::Presignature(id),
                PositAction::Start(participants.clone()),
            )
            .await;
    }

    async fn run(
        mut self,
        num_nodes: usize,
        mut mesh_state: watch::Receiver<MeshState>,
        mut cfg: watch::Receiver<Config>,
        ongoing_gen_tx: watch::Sender<usize>,
    ) {
        let mut last_active_warn: Option<Instant> = None;
        let mut stockpile_interval = time::interval(Duration::from_millis(100));
        stockpile_interval.set_missed_tick_behavior(time::MissedTickBehavior::Skip);
        let mut expiration_interval = tokio::time::interval(Duration::from_secs(1));
        expiration_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut posits = self.msg.subscribe_presignature_posit().await;

        let mut protocol = cfg.borrow().protocol.clone();
        let timeout = cfg.borrow().timeouts.presignature_generation;
        let mut active = mesh_state.borrow().active().keys_vec();
        let mut limits = accept_limits(&protocol, num_nodes);

        self.refresh_stock().await;
        loop {
            tokio::select! {
                _ = expiration_interval.tick() => {
                    for (id, action) in self.posits.expire_and_start(self.threshold, Duration::from_secs(10), Duration::from_secs(2)) {
                        let PositInternalAction::StartProtocol(participants, positor) = action else {
                            tracing::warn!(
                                ?id,
                                "presignature posit expired: insufficient accepts"
                            );
                            continue;
                        };
                        self.start_generation(id, positor, participants, timeout).await;
                    }
                    self.refresh_stock().await;
                    crate::metrics::storage::NUM_PRESIGNATURES_MINE.set(self.stock.mine as i64);
                    crate::metrics::storage::NUM_PRESIGNATURES_TOTAL.set(self.stock.generated as i64);
                    crate::metrics::protocols::NUM_PRESIGNATURE_GENERATORS_TOTAL
                        .set(self.ongoing.len() as i64);
                }
                Some((id, from, action)) = posits.recv() => {
                    self.process_posit(id, from, action, timeout, limits).await;
                }
                // `join_next` returns None on the set being empty, so don't handle that case
                Some(result) = self.ongoing.join_next(), if !self.ongoing.is_empty() => {
                    let id = match result {
                        Ok((id, ())) => id,
                        Err(id) => {
                            tracing::warn!(id, "presignature generation task interrupted");
                            id
                        }
                    };
                    self.ongoing_owned.remove(&id);
                    let _ = ongoing_gen_tx.send(self.ongoing.len());
                }
                _ = stockpile_interval.tick() => {
                    if active.len() >= self.threshold {
                        last_active_warn = None;
                        self.stockpile(&active, &protocol).await;
                        let _ = ongoing_gen_tx.send(self.ongoing.len());

                    } else if last_active_warn.is_none_or(|i: Instant| i.elapsed() > Duration::from_secs(60)) {
                        tracing::warn!(
                            ?active,
                            threshold = self.threshold,
                            "not enough active participants to generate presignatures"
                        );
                        last_active_warn = Some(Instant::now());
                    }
                }
                Ok(()) = cfg.changed() => {
                    protocol = cfg.borrow().protocol.clone();
                    limits = accept_limits(&protocol, num_nodes);
                }
                Ok(()) = mesh_state.changed() => {
                    active = mesh_state.borrow().active().keys_vec();
                }
            }
        }
    }
}

fn accept_limits(protocol: &ProtocolConfig, num_nodes: usize) -> AcceptLimits {
    AcceptLimits::new(
        protocol.min_mine_presignatures as usize,
        protocol.max_mine_generations as usize,
        num_nodes,
    )
}

impl Drop for PresignatureSpawner {
    fn drop(&mut self) {
        let msg = self.msg.clone();
        tokio::spawn(msg.unsubscribe_presignature_posit());
    }
}

pub fn hash_as_id(pair_id: TripleId) -> PresignatureId {
    let mut hasher = Sha3_256::new();
    hasher.update(pair_id.to_le_bytes());
    let id: [u8; 32] = hasher.finalize().into();
    let id = u64::from_le_bytes(crate::util::first_8_bytes(id));

    PresignatureId::from(id)
}

pub struct PresignatureSpawnerTask {
    ongoing_gen_rx: watch::Receiver<usize>,
    handle: JoinHandle<()>,
}

impl PresignatureSpawnerTask {
    pub fn run(
        me: Participant,
        threshold: usize,
        num_nodes: usize,
        epoch: u64,
        ctx: &MpcSignProtocol,
        private_share: &SecretKeyShare,
        public_key: &PublicKey,
    ) -> Self {
        let (ongoing_gen_tx, ongoing_gen_rx) = watch::channel(0);
        let spawner = PresignatureSpawner::builder()
            .me(me)
            .threshold(threshold)
            .epoch(epoch)
            .private_share(private_share)
            .public_key(public_key)
            .triples(&ctx.triple_storage.to_ready(me))
            .presignatures(&ctx.presignature_storage.to_ready(me))
            .msg(ctx.msg_channel.clone())
            .node_account_id(ctx.my_account_id.to_string())
            .build();

        Self {
            ongoing_gen_rx,
            handle: tokio::spawn(spawner.run(
                num_nodes,
                ctx.mesh_state.clone(),
                ctx.config.clone(),
                ongoing_gen_tx,
            )),
        }
    }

    pub fn len_ongoing(&self) -> usize {
        // NOTE: no need to call `chaned` or `borrow_and_update` here, since we only want to
        // observe whatever is the latest value in the channel. This is not meant to wait for
        // the next updated value.
        *self.ongoing_gen_rx.borrow()
    }

    pub fn abort(&self) {
        // NOTE: since dropping the handle here, PresignatureSpawner will drop their JoinSet/JoinMap
        // which will also abort all ongoing presignature generation tasks. This is important to note
        // since we do not want to leak any presignature generation tasks when we are resharing, and
        // potentially wasting compute.
        self.handle.abort();
    }
}

impl Drop for PresignatureSpawnerTask {
    fn drop(&mut self) {
        self.abort();
    }
}

/// Represents a triple pair that is either available immediately or will eventually be available within
/// the storage, in which case the `fetch` method will block until they are available alongside a timeout.
#[allow(clippy::large_enum_variant)]
enum PendingTriples {
    Available(TriplesTaken),
    InStorage(TripleId, TripleStorage),
}

impl PendingTriples {
    async fn fetch(self, owner: Participant, timeout: Duration) -> Option<TriplesTaken> {
        let (pair_id, storage) = match self {
            Self::InStorage(pair_id, storage) => (pair_id, storage),
            Self::Available(triples) => return Some(triples),
        };

        let triples = tokio::time::timeout(timeout, async {
            let mut interval = tokio::time::interval(Duration::from_millis(200));
            loop {
                interval.tick().await;
                if let Some(triples) = storage.take(pair_id, owner).await {
                    break triples;
                };
            }
        })
        .await;

        match triples {
            Ok(triples) => Some(triples),
            Err(_) => {
                tracing::warn!(?pair_id, "timeout waiting for triple pair to be available");
                None
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use cait_sith::{PresignOutput, protocol::Participant};
    use k256::{Secp256k1, elliptic_curve::CurveArithmetic};

    use crate::protocol::presignature::Presignature;
    use mpc_primitives::ScalarExt as _;

    /// `Presignature`'s manual `Debug` omits `output`, whose `k` and `sigma`
    /// are secret shares. Check raw, hex and base58 spellings all stay hidden.
    #[test]
    #[allow(clippy::disallowed_types)] // constructing a test presignature output
    fn presignature_debug_redacts_the_secret_output() {
        let secret = <Secp256k1 as CurveArithmetic>::Scalar::from_bytes([0x2a; 32]).unwrap();
        let presignature = Presignature {
            id: 1,
            output: PresignOutput {
                big_r: <Secp256k1 as CurveArithmetic>::AffinePoint::default(),
                k: secret,
                sigma: secret,
            },
            participants: vec![Participant::from(1)],
            holders: None,
        };

        let rendered = format!("{presignature:?}");
        assert!(
            rendered.contains("Presignature"),
            "expected Presignature in Debug output"
        );
        assert!(
            !rendered.contains(&hex::encode(secret.to_bytes())),
            "presignature secret leaked in Debug output"
        );
        assert!(
            !rendered.contains("3qbR1eZRqXUWroWKKYhbDmR3FfqTHfqSU8zZSxtANzYh"),
            "presignature secret leaked as base58"
        );
    }

    #[tokio::test]
    async fn test_presignature_serialize_deserialize() {
        let presignature = Presignature {
            id: 1,
            output: PresignOutput {
                big_r: <Secp256k1 as CurveArithmetic>::AffinePoint::default(),
                k: <Secp256k1 as CurveArithmetic>::Scalar::ZERO,
                sigma: <Secp256k1 as CurveArithmetic>::Scalar::ONE,
            },
            participants: vec![Participant::from(1), Participant::from(2)],
            holders: None,
        };

        // Serialize Presignature to JSON
        let serialized =
            serde_json::to_string(&presignature).expect("Failed to serialize Presignature");

        // Deserialize JSON back to Presignature
        let deserialized: Presignature =
            serde_json::from_str(&serialized).expect("Failed to deserialize Presignature");

        // Assert that the original and deserialized Presignature are equal
        assert_eq!(presignature.id, deserialized.id);
        assert_eq!(presignature.output.big_r, deserialized.output.big_r);
        assert_eq!(presignature.output.k, deserialized.output.k);
        assert_eq!(presignature.output.sigma, deserialized.output.sigma);
        assert_eq!(presignature.participants, deserialized.participants);
    }
}
