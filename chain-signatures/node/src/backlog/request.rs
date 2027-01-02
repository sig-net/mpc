use super::{Backlog, BacklogError};
use crate::respond_bidirectional::CompletedTx;
use crate::sign_bidirectional::{
    BidirectionalProgress, SignBidirectionalEventExt as _, SignProgress, SignStatus,
};
use anyhow::Context as _;
use cait_sith::FullSignature;
use cait_sith::protocol::Participant;
use k256::Secp256k1;
use mpc_crypto::{derive_key, reconstruct_signature};
use mpc_primitives::{
    BidirectionalTx, Chain, ExecutionOutcome, IndexedSignRequest, PublicKey,
    SignBidirectionalEvent, SignId, SignKind, Signature,
};
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

/// Type alias for [`SignProgress`], indicating any progress state (generating or publishing).
pub type AnyProgress = SignProgress;

// --- Typestate Markers ---

/// Typestate marker for plain single-phase sign requests.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sign<P>(pub P);

/// Typestate marker for two-phase bidirectional requests.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Bidirectional<P>(pub P);

/// Typestate marker: request is awaiting or actively running Cait-Sith MPC signing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Generating;

/// Typestate marker: signature has been produced and is ready to publish / awaiting confirmation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Publishing(Arc<PublishData>);

#[derive(Debug, Serialize, Deserialize)]
struct PublishData {
    signature: Signature,
    participants: Vec<Participant>,
    is_proposer: bool,
    #[serde(default)]
    publishing_since: Option<u64>,
    #[serde(skip)]
    publish_dispatched: AtomicBool,
}

impl PartialEq for PublishData {
    fn eq(&self, other: &Self) -> bool {
        self.signature == other.signature
            && self.participants == other.participants
            && self.is_proposer == other.is_proposer
            && self.publishing_since == other.publishing_since
    }
}

impl Eq for PublishData {}

impl Publishing {
    pub fn new(
        signature: Signature,
        participants: impl Into<Vec<Participant>>,
        is_proposer: bool,
    ) -> Self {
        Self::with_publishing_since(
            signature,
            participants,
            is_proposer,
            Some(mpc_utils::time::current_unix_timestamp()),
        )
    }

    pub fn with_publishing_since(
        signature: Signature,
        participants: impl Into<Vec<Participant>>,
        is_proposer: bool,
        publishing_since: Option<u64>,
    ) -> Self {
        Self(Arc::new(PublishData {
            signature,
            participants: participants.into(),
            is_proposer,
            publishing_since,
            publish_dispatched: AtomicBool::new(false),
        }))
    }

    pub fn signature(&self) -> &Signature {
        &self.0.signature
    }

    pub fn participants(&self) -> &[Participant] {
        &self.0.participants
    }

    pub fn is_proposer(&self) -> bool {
        self.0.is_proposer
    }

    pub fn publishing_since(&self) -> Option<u64> {
        self.0.publishing_since
    }

    pub fn publish_dispatched(&self) -> bool {
        self.0.publish_dispatched.load(Ordering::Acquire)
    }

    pub fn mark_publish_dispatched(&self) -> bool {
        !self.0.publish_dispatched.swap(true, Ordering::AcqRel)
    }
}

/// Typestate marker: Phase 1 of bidirectional signing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Initial<P = Generating>(pub P);

/// A destination-chain execution being awaited, with when this node observed
/// the initial response. The observation is node-local: `None` when rebuilt
/// from a backlog status.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecutionWatch {
    pub tx: Arc<BidirectionalTx>,
    pub respond_observed_at: Option<Instant>,
}

impl ExecutionWatch {
    pub fn new(tx: Arc<BidirectionalTx>, respond_observed_at: Option<Instant>) -> Self {
        Self {
            tx,
            respond_observed_at,
        }
    }
}

/// Typestate marker: Phase 1.5 awaiting destination-chain execution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Executing(pub ExecutionWatch);

/// Typestate marker: Phase 2 signing the final respond transaction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Final<P = Generating>(pub P);

// --- SignEntry Typestate Handle ---

/// A typed handle to an in-flight backlog request, parameterized by its lifecycle state.
///
/// Every transition consumes `self` and returns the next typestate via `.advance(...)`,
/// keeping the underlying `Backlog` storage in sync automatically without requiring
/// callers to pass raw `Backlog` references across handler functions.
#[derive(Debug, Clone)]
pub struct SignEntry<State = SignStatus> {
    pub(crate) chain: Chain,
    pub(crate) request: Arc<IndexedSignRequest>,
    pub(crate) state: State,
    pub(crate) backlog: Backlog,
}

impl<State> SignEntry<State> {
    pub fn chain(&self) -> Chain {
        self.chain
    }

    pub fn sign_id(&self) -> SignId {
        self.request.id
    }

    pub fn request_id(&self) -> [u8; 32] {
        self.request.id.request_id
    }

    pub fn request(&self) -> &Arc<IndexedSignRequest> {
        &self.request
    }

    pub fn into_request(self) -> Arc<IndexedSignRequest> {
        self.request
    }

    pub fn state(&self) -> &State {
        &self.state
    }

    pub fn backlog(&self) -> &Backlog {
        &self.backlog
    }

    fn map_state<Next>(self, f: impl FnOnce(State) -> Next) -> SignEntry<Next> {
        SignEntry {
            chain: self.chain,
            request: self.request,
            state: f(self.state),
            backlog: self.backlog,
        }
    }

    fn transition<Next>(self, state: Next) -> SignEntry<Next> {
        self.map_state(|_| state)
    }

    /// Record a published signature's transaction; false if the entry was answered meanwhile,
    /// which keeps its outcome.
    async fn executing(&self, tx: Arc<BidirectionalTx>) -> Result<bool, BacklogError> {
        let mut pending = self.backlog.pending(&self.chain).write().await;
        let entry = pending
            .requests
            .get_mut(&self.request.id)
            .ok_or(BacklogError::NotFound {
                chain: self.chain,
                id: self.request.id,
            })?;
        entry.add_tx_id(tx.id);
        if !entry.awaits_execution() {
            return Ok(false);
        }
        entry.status = SignStatus::Bidirectional(BidirectionalProgress::Executing(tx));
        Ok(true)
    }

    async fn responding(
        &self,
        respond_request: Arc<IndexedSignRequest>,
        observe: impl FnOnce(&IndexedSignRequest),
    ) -> Result<(), BacklogError> {
        let mut pending = self.backlog.pending(&self.chain).write().await;
        let entry = pending
            .requests
            .get_mut(&self.request.id)
            .ok_or(BacklogError::NotFound {
                chain: self.chain,
                id: self.request.id,
            })?;
        // Two streams can pick one sibling; the second must not reset the first's progress.
        if !entry.awaits_execution() {
            return Err(BacklogError::AlreadyAnswered);
        }
        // Register while holding the write lock: the source stream can settle this leg
        // as soon as its final request becomes visible.
        observe(&respond_request);
        entry.status = SignStatus::Bidirectional(BidirectionalProgress::Final {
            respond_request,
            progress: SignProgress::Generating,
        });
        Ok(())
    }

    /// Complete and remove this request from the backlog.
    /// Returns `true` if the entry was removed, `false` otherwise.
    pub async fn complete(self) -> bool {
        self.backlog.remove(self.chain, &self.request.id).await
    }

    /// Check that a respond event's signature is valid for this entry's active sign request.
    pub fn verify_signature(
        &self,
        root_public_key: PublicKey,
        signature: &Signature,
    ) -> anyhow::Result<()> {
        mpc_crypto::verify_signature(
            root_public_key,
            self.request.args.epsilon,
            self.request.args.payload,
            signature,
        )
        .with_context(|| {
            format!(
                "respond event carried invalid signature for sign id {:?}",
                self.sign_id()
            )
        })
    }
}

impl<State: PartialEq> PartialEq for SignEntry<State> {
    fn eq(&self, other: &Self) -> bool {
        self.chain == other.chain && self.request == other.request && self.state == other.state
    }
}

impl<State: Eq> Eq for SignEntry<State> {}

// --- General Transitions ---

impl SignEntry<Generating> {
    pub fn generating(request: Arc<IndexedSignRequest>, backlog: &Backlog) -> Self {
        Self {
            chain: request.chain,
            request,
            state: Generating,
            backlog: backlog.clone(),
        }
    }

    /// Advance from `Generating` to `Publishing`, reconstructing and validating the signature
    /// against the derived key.
    pub async fn advance(
        self,
        public_key: PublicKey,
        output: &FullSignature<Secp256k1>,
        participants: impl Into<Vec<Participant>>,
        is_proposer: bool,
    ) -> Result<SignEntry<Publishing>, BacklogError> {
        let expected_public_key = derive_key(public_key, self.request.args.epsilon);
        let signature = reconstruct_signature(
            &expected_public_key,
            &output.big_r,
            &output.s,
            self.request.args.payload,
        )
        .ok_or(BacklogError::InvalidSignature)?;

        let publish = Publishing::new(signature, participants, is_proposer);
        // Stored before the entry shows it, since anything that publishes reads the entry. A store
        // that fails still publishes, unprotected, as before there were records.
        let status = self.publishing_status(&publish);
        let store = self.backlog.checkpoints.storage();
        if let Err(err) = store.put_local(self.chain, self.request.id, &status).await {
            tracing::error!(
                sign_id = ?self.request.id,
                chain = ?self.chain,
                error = %format_args!("{err:#}"),
                "failed to store the signature; publishing it without a record"
            );
        }
        if let Err(err) = self.record_publishing(&publish).await {
            // The request left while signing and its records were deleted before this one.
            if matches!(err, BacklogError::NotFound { .. })
                && let Err(err) = store.remove_local(self.chain, &[self.request.id]).await
            {
                tracing::warn!(sign_id = ?self.request.id, ?err, "failed to remove a local record");
            }
            return Err(err);
        }
        Ok(self.transition(publish))
    }

    fn publishing_status(&self, publish: &Publishing) -> SignStatus {
        let progress = SignProgress::Publishing(publish.clone());
        match &self.request.kind {
            SignKind::Sign => SignStatus::Sign(progress),
            SignKind::SignBidirectional(_) => {
                SignStatus::Bidirectional(BidirectionalProgress::Initial(progress))
            }
            SignKind::RespondBidirectional(_) => {
                SignStatus::Bidirectional(BidirectionalProgress::Final {
                    respond_request: Arc::clone(&self.request),
                    progress,
                })
            }
        }
    }

    async fn record_publishing(&self, publish: &Publishing) -> Result<(), BacklogError> {
        let mut pending = self.backlog.pending(&self.chain).write().await;
        let entry = pending
            .requests
            .get_mut(&self.request.id)
            .ok_or(BacklogError::NotFound {
                chain: self.chain,
                id: self.request.id,
            })?;
        // A round of one leg must not fill the other's progress: a first leg finishing after its
        // request was answered would publish its signature as the response.
        let progress = match (&self.request.kind, &mut entry.status) {
            (SignKind::Sign, SignStatus::Sign(progress))
            | (
                SignKind::SignBidirectional(_),
                SignStatus::Bidirectional(BidirectionalProgress::Initial(progress)),
            )
            | (
                SignKind::RespondBidirectional(_),
                SignStatus::Bidirectional(BidirectionalProgress::Final { progress, .. }),
            ) => progress,
            _ => return Err(BacklogError::InvalidPublishTransition),
        };
        if !progress.is_generating() {
            return Err(BacklogError::InvalidPublishTransition);
        }
        *progress = SignProgress::Publishing(publish.clone());
        Ok(())
    }
}

impl SignEntry<Publishing> {
    pub fn publishing(&self) -> &Publishing {
        &self.state
    }

    pub fn signature(&self) -> &Signature {
        self.state.signature()
    }

    pub fn participants(&self) -> &[Participant] {
        self.state.participants()
    }

    pub fn is_proposer(&self) -> bool {
        self.state.is_proposer()
    }

    pub fn publishing_since(&self) -> Option<u64> {
        self.state.publishing_since()
    }

    pub fn publish_dispatched(&self) -> bool {
        self.state.publish_dispatched()
    }

    pub async fn mark_publish_dispatched(&self) -> bool {
        self.state.mark_publish_dispatched()
    }
}

// --- Single-phase Sign Transitions ---

impl From<SignEntry<Sign<Generating>>> for SignEntry<Generating> {
    fn from(entry: SignEntry<Sign<Generating>>) -> Self {
        entry.map_state(|_| Generating)
    }
}

impl From<SignEntry<Publishing>> for SignEntry<Sign<Publishing>> {
    fn from(entry: SignEntry<Publishing>) -> Self {
        entry.map_state(Sign)
    }
}

impl SignEntry<Sign<Generating>> {
    pub fn sign(request: Arc<IndexedSignRequest>, backlog: &Backlog) -> Self {
        Self {
            chain: request.chain,
            request,
            state: Sign(Generating),
            backlog: backlog.clone(),
        }
    }

    /// Advance from `Generating` to `Publishing`, reconstructing and validating the signature
    /// against the derived key.
    pub async fn advance(
        self,
        public_key: PublicKey,
        output: &FullSignature<Secp256k1>,
        participants: impl Into<Vec<Participant>>,
        is_proposer: bool,
    ) -> Result<SignEntry<Sign<Publishing>>, BacklogError> {
        SignEntry::<Generating>::from(self)
            .advance(public_key, output, participants, is_proposer)
            .await
            .map(Into::into)
    }
}

impl SignEntry<Sign<Publishing>> {
    pub fn publishing(&self) -> &Publishing {
        &self.state.0
    }

    pub fn signature(&self) -> &Signature {
        self.state.0.signature()
    }

    pub fn participants(&self) -> &[Participant] {
        self.state.0.participants()
    }

    pub fn is_proposer(&self) -> bool {
        self.state.0.is_proposer()
    }

    pub fn publishing_since(&self) -> Option<u64> {
        self.state.0.publishing_since()
    }
}

// --- Bidirectional Transitions ---

impl From<SignEntry<Bidirectional<Initial<Generating>>>> for SignEntry<Generating> {
    fn from(entry: SignEntry<Bidirectional<Initial<Generating>>>) -> Self {
        entry.map_state(|_| Generating)
    }
}

impl From<SignEntry<Publishing>> for SignEntry<Bidirectional<Initial<Publishing>>> {
    fn from(entry: SignEntry<Publishing>) -> Self {
        entry.map_state(|p| Bidirectional(Initial(p)))
    }
}

impl SignEntry<Bidirectional<Initial<Generating>>> {
    pub fn bidirectional(request: Arc<IndexedSignRequest>, backlog: &Backlog) -> Self {
        Self {
            chain: request.chain,
            request,
            state: Bidirectional(Initial(Generating)),
            backlog: backlog.clone(),
        }
    }

    /// Advance Phase 1 from `Generating` to `Publishing`, reconstructing and validating the signature
    /// against the derived key.
    pub async fn advance(
        self,
        public_key: PublicKey,
        output: &FullSignature<Secp256k1>,
        participants: impl Into<Vec<Participant>>,
        is_proposer: bool,
    ) -> Result<SignEntry<Bidirectional<Initial<Publishing>>>, BacklogError> {
        SignEntry::<Generating>::from(self)
            .advance(public_key, output, participants, is_proposer)
            .await
            .map(Into::into)
    }
}

impl SignEntry<Bidirectional<Initial<Publishing>>> {
    pub fn publishing(&self) -> &Publishing {
        &self.state.0.0
    }

    pub fn signature(&self) -> &Signature {
        self.state.0.0.signature()
    }

    pub fn participants(&self) -> &[Participant] {
        self.state.0.0.participants()
    }

    pub fn is_proposer(&self) -> bool {
        self.state.0.0.is_proposer()
    }

    pub fn publishing_since(&self) -> Option<u64> {
        self.state.0.0.publishing_since()
    }

    /// Advance Phase 1 into destination-chain `Executing`.
    pub async fn advance(
        self,
        tx: Arc<BidirectionalTx>,
    ) -> Result<SignEntry<Bidirectional<Executing>>, BacklogError> {
        let awaits = self.executing(Arc::clone(&tx)).await?;
        let entry = self.transition(Bidirectional(Executing(ExecutionWatch::new(
            tx,
            Some(Instant::now()),
        ))));
        if awaits {
            entry.watch_execution().await;
        }
        Ok(entry)
    }
}

impl SignEntry<Bidirectional<Initial<AnyProgress>>> {
    /// Advance Phase 1 into destination-chain `Executing`.
    pub async fn advance(
        self,
        tx: Arc<BidirectionalTx>,
    ) -> Result<SignEntry<Bidirectional<Executing>>, BacklogError> {
        let awaits = self.executing(Arc::clone(&tx)).await?;
        let entry = self.transition(Bidirectional(Executing(ExecutionWatch::new(
            tx,
            Some(Instant::now()),
        ))));
        if awaits {
            entry.watch_execution().await;
        }
        Ok(entry)
    }
}

impl<P> SignEntry<Bidirectional<Initial<P>>> {
    /// Return the underlying [`SignBidirectionalEvent`] for this initial bidirectional entry.
    pub fn sign_bidirectional_event(&self) -> &SignBidirectionalEvent {
        match &self.request.kind {
            SignKind::SignBidirectional(event) => event,
            _ => unreachable!("guaranteed by Bidirectional typestate invariant"),
        }
    }
}

impl SignEntry<Bidirectional<Executing>> {
    pub fn execution_tx(&self) -> &Arc<BidirectionalTx> {
        &self.state.0.0.tx
    }

    /// How long this entry has been waiting on the target chain.
    pub fn awaiting_execution(&self) -> Option<Duration> {
        self.respond_observed_at().map(|at| at.elapsed())
    }

    /// When this node observed the initial response.
    pub(crate) fn respond_observed_at(&self) -> Option<Instant> {
        self.state.0.0.respond_observed_at
    }

    /// This entry as the watch that found its execution, which may be of a later signature than
    /// the one its status names.
    pub(crate) fn with_execution_watch(mut self, watch: ExecutionWatch) -> Self {
        self.state.0.0 = watch;
        self
    }

    /// This execution as a watch record.
    pub(crate) fn execution_watch(&self) -> ExecutionWatch {
        self.state.0.0.clone()
    }

    /// Watch execution of this bidirectional transaction on its target chain.
    pub async fn watch_execution(&self) {
        self.backlog.watch_execution(self).await;
    }

    /// Retain a terminal extraction failure without retrying target-chain execution.
    pub async fn park(self) -> Result<(), BacklogError> {
        self.backlog
            .park_execution(self.chain, &self.request.id, self.execution_tx())
            .await
    }

    /// Advance destination-chain `Executing` into Phase 2 response signing based on
    /// the target-chain execution outcome.
    ///
    /// The response sign request is constructed directly from the entry's execution
    /// transaction and original sign request context, guaranteeing by construction
    /// that the sign ID, chain, and `RespondBidirectional` kind match.
    pub async fn advance(
        self,
        outcome: ExecutionOutcome,
        block_height: u64,
    ) -> anyhow::Result<SignEntry<Bidirectional<Final<Generating>>>> {
        self.advance_observing(outcome, block_height, |_| {}).await
    }

    pub(crate) async fn advance_observing(
        self,
        outcome: ExecutionOutcome,
        block_height: u64,
        observe: impl FnOnce(&IndexedSignRequest),
    ) -> anyhow::Result<SignEntry<Bidirectional<Final<Generating>>>> {
        let chain_ctx = match &self.request.kind {
            SignKind::SignBidirectional(event) => event.chain_ctx.clone(),
            _ => None,
        };

        // `Bidirectional<Executing>` is reachable only from the initial leg, so
        // this request's indexing time is when the round trip began. The
        // follow-up request stamps itself with "now", so it must be carried.
        let origin_indexed_at = self.request.unix_timestamp_indexed;

        let completed_tx = CompletedTx::new(
            Arc::clone(self.execution_tx()),
            chain_ctx,
            origin_indexed_at,
            block_height,
            self.request.args.entropy,
        );
        let sign_request = match outcome {
            ExecutionOutcome::Success { output } => {
                completed_tx.create_sign_request_from_serialized_output(output)?
            }
            ExecutionOutcome::Failed => {
                tracing::info!("Tx failed: {:?}", self.execution_tx().id);
                completed_tx.create_failed_sign_request().await?
            }
            ExecutionOutcome::Unviable => completed_tx.create_unviable_sign_request()?,

            ExecutionOutcome::ExtractionFailed => {
                anyhow::bail!("output extraction failure cannot enter response signing")
            }
        };

        let respond_request = Arc::new(sign_request);
        self.responding(Arc::clone(&respond_request), observe)
            .await?;
        Ok(SignEntry {
            chain: self.chain,
            request: respond_request,
            state: Bidirectional(Final(Generating)),
            backlog: self.backlog,
        })
    }
}

impl SignEntry<Bidirectional<BidirectionalProgress>> {
    /// Record a later signature of the request: an execution under it must be found too (#1428).
    /// Checked against the first leg, as this entry's own request is the response once in Final.
    /// Returns false if the request was quarantined instead, so its signing must be retired.
    pub(crate) async fn record_published_transaction_signature(
        self,
        signature: Signature,
        root_pk: PublicKey,
    ) -> anyhow::Result<bool> {
        let (sign_id, source_chain) = (self.request.id, self.chain);
        let Some(stored) = self.backlog.entry(source_chain, &sign_id).await else {
            return Ok(true);
        };
        let first_leg = &stored.request;
        let SignKind::SignBidirectional(event) = &first_leg.kind else {
            return Ok(true);
        };
        mpc_crypto::verify_signature(
            root_pk,
            first_leg.args.epsilon,
            first_leg.args.payload,
            &signature,
        )?;
        // A first signature, on an entry answered as a sibling: a node that has not answered it
        // quarantines it (see `advance_bidirectional_to_execution`), so this one must too.
        if stored.tx_ids.is_empty()
            && let Err(err) = event.validate()
        {
            tracing::error!(
                ?sign_id,
                ?source_chain,
                ?err,
                "quarantining bidirectional request that can never advance"
            );
            self.backlog.remove(source_chain, &sign_id).await;
            return Ok(false);
        }
        let tx = event.to_bidirectional_tx(sign_id.request_id, signature, root_pk)?;
        self.backlog.add_published_tx(Arc::new(tx)).await;
        Ok(true)
    }
}

impl From<SignEntry<Bidirectional<Final<Generating>>>> for SignEntry<Generating> {
    fn from(entry: SignEntry<Bidirectional<Final<Generating>>>) -> Self {
        entry.map_state(|_| Generating)
    }
}

impl From<SignEntry<Publishing>> for SignEntry<Bidirectional<Final<Publishing>>> {
    fn from(entry: SignEntry<Publishing>) -> Self {
        entry.map_state(|p| Bidirectional(Final(p)))
    }
}

impl SignEntry<Bidirectional<Final<Generating>>> {
    /// Advance Phase 2 from `Generating` to `Publishing`, reconstructing and validating the signature
    /// against the derived key.
    pub async fn advance(
        self,
        public_key: PublicKey,
        output: &FullSignature<Secp256k1>,
        participants: impl Into<Vec<Participant>>,
        is_proposer: bool,
    ) -> Result<SignEntry<Bidirectional<Final<Publishing>>>, BacklogError> {
        SignEntry::<Generating>::from(self)
            .advance(public_key, output, participants, is_proposer)
            .await
            .map(Into::into)
    }
}

impl<P> SignEntry<Bidirectional<Final<P>>> {
    pub fn respond_request(&self) -> &Arc<IndexedSignRequest> {
        &self.request
    }
}

impl SignEntry<Bidirectional<Final<Publishing>>> {
    pub fn publishing(&self) -> &Publishing {
        &self.state.0.0
    }

    pub fn signature(&self) -> &Signature {
        self.state.0.0.signature()
    }

    pub fn participants(&self) -> &[Participant] {
        self.state.0.0.participants()
    }

    pub fn is_proposer(&self) -> bool {
        self.state.0.0.is_proposer()
    }

    pub fn publishing_since(&self) -> Option<u64> {
        self.state.0.0.publishing_since()
    }
}

// --- SignState Trait & Backlog Accessor ---

/// Trait for converting a runtime [`SignStatus`] into a typed [`SignEntry`] state.
pub trait SignState: Sized {
    fn try_from_status(status: &SignStatus) -> Option<Self>;
}

impl SignState for Sign<Generating> {
    fn try_from_status(status: &SignStatus) -> Option<Self> {
        match status {
            SignStatus::Sign(SignProgress::Generating) => Some(Sign(Generating)),
            _ => None,
        }
    }
}

impl SignState for Sign<Publishing> {
    fn try_from_status(status: &SignStatus) -> Option<Self> {
        match status {
            SignStatus::Sign(SignProgress::Publishing(publish)) => Some(Sign(publish.clone())),
            _ => None,
        }
    }
}

impl SignState for Generating {
    fn try_from_status(status: &SignStatus) -> Option<Self> {
        if status.is_pending_generation() {
            Some(Generating)
        } else {
            None
        }
    }
}

impl SignState for Publishing {
    fn try_from_status(status: &SignStatus) -> Option<Self> {
        status.publishing().cloned()
    }
}

impl SignState for Bidirectional<Initial<Generating>> {
    fn try_from_status(status: &SignStatus) -> Option<Self> {
        match status {
            SignStatus::Bidirectional(BidirectionalProgress::Initial(SignProgress::Generating)) => {
                Some(Bidirectional(Initial(Generating)))
            }
            _ => None,
        }
    }
}

impl SignState for Bidirectional<Initial<Publishing>> {
    fn try_from_status(status: &SignStatus) -> Option<Self> {
        match status {
            SignStatus::Bidirectional(BidirectionalProgress::Initial(
                SignProgress::Publishing(publish),
            )) => Some(Bidirectional(Initial(publish.clone()))),
            _ => None,
        }
    }
}

impl SignState for Bidirectional<Executing> {
    fn try_from_status(status: &SignStatus) -> Option<Self> {
        match status {
            SignStatus::Bidirectional(BidirectionalProgress::Executing(tx)) => Some(Bidirectional(
                Executing(ExecutionWatch::new(Arc::clone(tx), None)),
            )),
            _ => None,
        }
    }
}

impl SignState for Bidirectional<Final<Generating>> {
    fn try_from_status(status: &SignStatus) -> Option<Self> {
        match status {
            SignStatus::Bidirectional(BidirectionalProgress::Final {
                progress: SignProgress::Generating,
                ..
            }) => Some(Bidirectional(Final(Generating))),
            _ => None,
        }
    }
}

impl SignState for Bidirectional<Final<Publishing>> {
    fn try_from_status(status: &SignStatus) -> Option<Self> {
        match status {
            SignStatus::Bidirectional(BidirectionalProgress::Final {
                progress: SignProgress::Publishing(publish),
                ..
            }) => Some(Bidirectional(Final(publish.clone()))),
            _ => None,
        }
    }
}

impl SignState for Sign<AnyProgress> {
    fn try_from_status(status: &SignStatus) -> Option<Self> {
        match status {
            SignStatus::Sign(progress) => Some(Sign(progress.clone())),
            _ => None,
        }
    }
}

impl SignState for Bidirectional<Initial<AnyProgress>> {
    fn try_from_status(status: &SignStatus) -> Option<Self> {
        match status {
            SignStatus::Bidirectional(BidirectionalProgress::Initial(progress)) => {
                Some(Bidirectional(Initial(progress.clone())))
            }
            _ => None,
        }
    }
}

impl SignState for Bidirectional<Final<AnyProgress>> {
    fn try_from_status(status: &SignStatus) -> Option<Self> {
        match status {
            SignStatus::Bidirectional(BidirectionalProgress::Final { progress, .. }) => {
                Some(Bidirectional(Final(progress.clone())))
            }
            _ => None,
        }
    }
}

impl SignState for Bidirectional<BidirectionalProgress> {
    fn try_from_status(status: &SignStatus) -> Option<Self> {
        match status {
            SignStatus::Bidirectional(progress) => Some(Bidirectional(progress.clone())),
            _ => None,
        }
    }
}

impl SignState for SignStatus {
    fn try_from_status(status: &SignStatus) -> Option<Self> {
        Some(status.clone())
    }
}

impl SignEntry<SignStatus> {
    /// Return a reference to the entry's [`SignStatus`].
    pub fn status(&self) -> &SignStatus {
        &self.state
    }

    /// Return the execution transaction if this entry is in the executing state.
    pub fn execution_tx(&self) -> Option<&Arc<BidirectionalTx>> {
        self.state.execution_tx()
    }

    /// Try to cast a borrowed dynamic entry into a specific typestate.
    pub fn cast<State: SignState>(&self) -> Option<SignEntry<State>> {
        let state = State::try_from_status(&self.state)?;
        Some(SignEntry {
            chain: self.chain,
            request: Arc::clone(&self.request),
            state,
            backlog: self.backlog.clone(),
        })
    }

    /// Consume and convert this dynamic entry into a specific typestate.
    #[allow(
        clippy::result_large_err,
        reason = "the in-memory storage holds the old and the new checkpoints until the switch."
    )]
    pub fn try_into<State: SignState>(self) -> Result<SignEntry<State>, Self> {
        if let Some(state) = State::try_from_status(&self.state) {
            Ok(SignEntry {
                chain: self.chain,
                request: self.request,
                state,
                backlog: self.backlog,
            })
        } else {
            Err(self)
        }
    }

    /// Check if this dynamic entry matches a specific typestate without cloning.
    pub fn is<State: SignState>(&self) -> bool {
        State::try_from_status(&self.state).is_some()
    }
}

impl Backlog {
    /// Retrieve an in-flight entry matching the requested typestate `State`.
    pub async fn get_by<State: SignState>(
        &self,
        chain: Chain,
        id: &SignId,
    ) -> Option<SignEntry<State>> {
        self.get(chain, id).await?.try_into().ok()
    }

    /// Insert a single-phase sign request into the backlog and return its initial [`SignEntry`].
    pub async fn insert_sign(
        &self,
        request: Arc<IndexedSignRequest>,
    ) -> SignEntry<Sign<Generating>> {
        self.insert(Arc::clone(&request)).await;
        SignEntry::sign(request, self)
    }

    /// Insert a two-phase bidirectional sign request into the backlog and return its initial [`SignEntry`].
    pub async fn insert_bidirectional(
        &self,
        request: Arc<IndexedSignRequest>,
    ) -> SignEntry<Bidirectional<Initial<Generating>>> {
        self.insert(Arc::clone(&request)).await;
        SignEntry::bidirectional(request, self)
    }
}
