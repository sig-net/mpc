//! Publishes finished MPC signatures to the Midnight signet responder: one respond
//! intent per signature, built, proven, paid for and posted in process.

use std::future::Future;
use std::sync::Arc;
use std::time::Instant;

use anyhow::Context as _;
use async_trait::async_trait;
use k256::elliptic_curve::sec1::ToEncodedPoint as _;
use midnight_ledger_v9::dust::DustSecretKey;
use minocrab_publisher::{Attestation, EcdsaSignature};
use mpc_chain_integration_core::utils::retry::RpcFailure;
use mpc_chain_integration_core::{
    ChainPublisher, PublishAction, PublisherTelemetry, RecoveringPublisher, ResponseAwaiter,
};
use mpc_primitives::{Chain, SignKind, Signature};
use mpc_utils::time::current_unix_timestamp;
use secrecy::ExposeSecret as _;

use crate::attestation::validate_attestation_response;
use crate::checkpoint::ProgressStore;
use crate::config::{MidnightConfig, PublisherConfig};
use crate::dust_feed::IndexerDustEvents;
use crate::funding::{FundingWallet, dust_secret_key, parse_seed};
use crate::intent::{IntentRequest, RespondCircuit, Submitted};
use crate::native::{NativeIntentClient, Provers};
use crate::output_storage::{OutputStore, RecoveringOutputStore};
use crate::rpc::publisher::{MidnightPublisherRpc, PinnedReads};
use crate::submit_error::{SubmitError, refusal_code};
use crate::types::{BlockHash, MidnightAddress};

const SPECK_PER_DUST: f64 = 1e15;

/// What one finalized hash yielded. One hash for every read is the whole point: fees
/// drift per block, so parameters priced at one block against a state read at another
/// produce an intent the node answers `OutOfGas`.
pub(crate) struct PinnedState {
    pub at_hash: BlockHash,
    pub contract_state: Vec<u8>,
    pub ledger_parameters: Vec<u8>,
}

/// What builds a respond intent and turns it into a finalized transaction: the native
/// client in production, a stand-in in the in-process tests. `submit` takes the bytes
/// `build` wrote. `Submitted` names the transaction, opaque here, and carries the
/// funding wallet's DUST before it.
#[async_trait]
pub(crate) trait IntentClient: Send + Sync {
    async fn build(&self, request: &IntentRequest) -> anyhow::Result<Vec<u8>>;
    async fn submit(&self, intent: &[u8]) -> anyhow::Result<Submitted>;
}

/// One respond call, marshalled off the action before anything is read.
struct RespondCall {
    circuit: RespondCircuit,
    request_id: [u8; 32],
    signature: EcdsaSignature,
}

/// Local config, circuit provers, and DUST key validated synchronously before
/// background connect.
pub(crate) struct PublisherSetup {
    config: MidnightConfig,
    provers: Arc<Provers>,
    key: DustSecretKey,
}

impl PublisherSetup {
    pub(crate) fn new(config: &MidnightConfig) -> anyhow::Result<Self> {
        config.validate()?;
        let provers = Arc::new(Provers::new(
            &config.publisher.contract_artifacts_dir,
            &config.publisher.zk_params_dir,
        )?);
        let key = parse_seed(config.publisher.funding_seed.expose_secret())
            .and_then(|seed| dust_secret_key(&seed))?;
        Ok(Self {
            config: config.clone(),
            provers,
            key,
        })
    }
}

/// Posts MPC responses to the Midnight signet responder.
pub(crate) struct MidnightPublisher {
    config: PublisherConfig,
    reads: Arc<dyn PinnedReads>,
    client: Arc<dyn IntentClient>,
    output_store: Option<Arc<dyn OutputStore>>,
    responder_address: MidnightAddress,
    telemetry: Arc<dyn PublisherTelemetry>,
    awaiter: Arc<dyn ResponseAwaiter>,
    /// One funding wallet pays every fee, and a fee's UTXOs are reserved only once it
    /// is posted, so build-to-submit is one serial flow.
    flow: tokio::sync::Mutex<()>,
}

impl MidnightPublisher {
    /// Dials the node and starts the funding wallet and optional output cache.
    pub(crate) async fn connect(
        setup: &PublisherSetup,
        telemetry: Arc<dyn PublisherTelemetry>,
        awaiter: Arc<dyn ResponseAwaiter>,
        checkpoints: Option<Arc<dyn ProgressStore>>,
    ) -> anyhow::Result<Self> {
        // The refusal an unsupported network meets: connect() fails on the id the
        // node reports, before anything starts.
        let rpc = Arc::new(
            MidnightPublisherRpc::connect(&setup.config)
                .await
                .map_err(classify_connect_error)?,
        );
        let output_store = RecoveringOutputStore::start(
            setup.config.publisher.output_storage.as_ref(),
            rpc.network_id(),
            setup.config.central_address,
        )?
        .map(|store| Arc::new(store) as Arc<dyn OutputStore>);
        let wallet = FundingWallet::start(
            setup.key.clone(),
            Arc::new(IndexerDustEvents::new(
                setup.config.publisher.indexer_ws_url.clone(),
            )),
            checkpoints,
            telemetry.clone(),
        );
        let client = Arc::new(NativeIntentClient::new(
            rpc.clone(),
            wallet,
            setup.provers.clone(),
            rpc.network_id(),
            setup.config.publisher.submit_timeout,
        ));
        Ok(Self::new(
            &setup.config.publisher,
            setup.config.responder_address,
            rpc,
            client,
            output_store,
            telemetry,
            awaiter,
        ))
    }

    fn new(
        config: &PublisherConfig,
        responder_address: MidnightAddress,
        reads: Arc<dyn PinnedReads>,
        client: Arc<dyn IntentClient>,
        output_store: Option<Arc<dyn OutputStore>>,
        telemetry: Arc<dyn PublisherTelemetry>,
        awaiter: Arc<dyn ResponseAwaiter>,
    ) -> Self {
        Self {
            config: config.clone(),
            responder_address,
            reads,
            client,
            output_store,
            telemetry,
            awaiter,
            flow: tokio::sync::Mutex::new(()),
        }
    }

    /// Counts a failed publish that carries an error class.
    fn record_refusal(&self, error: &anyhow::Error) {
        if let Some(code) = refusal_code(error) {
            self.telemetry.publish_refused(code);
        }
    }

    async fn still_awaited(
        &self,
        action: &PublishAction,
        stage: &'static str,
    ) -> anyhow::Result<bool> {
        if self.awaiter.still_awaited(action).await? {
            return Ok(true);
        }
        tracing::info!(
            sign_id = ?action.request.id,
            stage,
            elapsed = ?action.timestamp.elapsed(),
            "midnight: response no longer awaited; dropping publish"
        );
        Ok(false)
    }

    /// The contract state and ledger parameters at one finalized hash.
    async fn pin(
        &self,
        responder_address: &MidnightAddress,
        at_hash: BlockHash,
    ) -> anyhow::Result<PinnedState> {
        let contract_state = self
            .reads
            .contract_state(responder_address, &at_hash)
            .await?
            .with_context(|| {
                format!("midnight responder {responder_address} is not present at {at_hash}")
            })?;
        let ledger_parameters = self.reads.ledger_parameters(&at_hash).await?;
        Ok(PinnedState {
            at_hash,
            contract_state,
            ledger_parameters,
        })
    }
}

impl MidnightPublisher {
    // TODO: Batch responses if one-response-per-transaction publication becomes a bottleneck.
    // Retries currently operate per request.
    async fn publish(&self, action: &PublishAction) -> anyhow::Result<()> {
        let call = respond_call(action)
            .map_err(|refusal| SubmitError::GateRefusal { source: refusal }.into_publish_error())?;
        if let (Some(store), SignKind::RespondBidirectional(response)) =
            (&self.output_store, &action.request.kind)
        {
            // Compact circuit byte payloads need a compile-time size, but serialized
            // execution outcomes vary in length across requests. Cache the exact attested
            // bytes off-chain when possible; cache availability does not gate the response.
            if let Err(error) = store
                .ensure_output(
                    &call.request_id,
                    response
                        .attestation
                        .as_ref()
                        .context("Midnight attestation metadata is missing")?,
                    &response.output,
                )
                .await
            {
                tracing::warn!(
                    request_id = %hex::encode(call.request_id),
                    ?error,
                    "Midnight output caching failed; continuing with on-chain response"
                );
            }
        }
        let queued = Instant::now();
        let _flow = self.flow.lock().await;
        let queued_for = queued.elapsed();
        if !self.still_awaited(action, "queued").await? {
            return Ok(());
        }
        let responder_address = self.responder_address;
        let sign_id = action.request.id;
        tracing::info!(
            ?sign_id,
            circuit = call.circuit.name(),
            responder = %responder_address,
            request_id = %hex::encode(call.request_id),
            elapsed = ?action.timestamp.elapsed(),
            ?queued_for,
            "midnight: publishing signature"
        );

        // One head for every read below it.
        let at_hash = self.reads.finalized_head().await?;
        let chain = self.pin(&responder_address, at_hash).await?;
        let request = IntentRequest {
            circuit: call.circuit,
            contract_address: responder_address,
            request_id: call.request_id,
            signature: call.signature,
            contract_state: chain.contract_state,
            ledger_parameters: chain.ledger_parameters,
            ttl_seconds: ttl_seconds(&self.config, current_unix_timestamp()),
        };
        let building = Instant::now();
        let bytes = self.client.build(&request).await?;
        let build_took = building.elapsed();
        if !self.still_awaited(action, "built").await? {
            return Ok(());
        }

        // Both proofs and the wait for finality run inside submit.
        let submitting = Instant::now();
        let submitted = self.client.submit(&bytes).await.with_context(|| {
            format!(
                "submitting the midnight respond intent built over the chain at {} \
                     failed after {:?}",
                chain.at_hash,
                submitting.elapsed()
            )
        })?;
        let submit_took = submitting.elapsed();
        self.telemetry
            .funding_wallet_observed(submitted.dust_balance as f64 / SPECK_PER_DUST);

        tracing::info!(
            ?sign_id,
            circuit = call.circuit.name(),
            at_hash = %chain.at_hash,
            receipt = %submitted.tx_id,
            elapsed = ?action.timestamp.elapsed(),
            ?build_took,
            ?submit_took,
            "midnight: published respond successfully"
        );
        self.telemetry.record_publish_metrics(action);
        Ok(())
    }
}

#[async_trait]
impl ChainPublisher for MidnightPublisher {
    async fn publish_signature(&self, action: &PublishAction) -> anyhow::Result<()> {
        let result = self.publish(action).await;
        if let Err(error) = &result {
            self.record_refusal(error);
        }
        result
    }
}

fn classify_connect_error(error: anyhow::Error) -> anyhow::Error {
    if error
        .chain()
        .any(|cause| cause.is::<crate::types::UnsupportedNetwork>())
    {
        return anyhow::Error::new(RpcFailure::terminal(format!("{error:#}")));
    }
    error
}

/// Connects [`MidnightPublisher`] in the background after synchronous local
/// setup, failing publishes retryably until ready.
pub struct RecoveringMidnightPublisher {
    inner: RecoveringPublisher<MidnightPublisher>,
}

impl RecoveringMidnightPublisher {
    /// Validates local setup synchronously, then connects in the background.
    pub fn start(
        config: &MidnightConfig,
        telemetry: Arc<dyn PublisherTelemetry>,
        awaiter: Arc<dyn ResponseAwaiter>,
        checkpoints: Option<Arc<dyn ProgressStore>>,
    ) -> anyhow::Result<Self> {
        let setup = Arc::new(PublisherSetup::new(config)?);
        Ok(Self::spawn(move || {
            let setup = setup.clone();
            let telemetry = telemetry.clone();
            let awaiter = awaiter.clone();
            let checkpoints = checkpoints.clone();
            async move { MidnightPublisher::connect(&setup, telemetry, awaiter, checkpoints).await }
        }))
    }

    fn spawn<F, Fut>(connect: F) -> Self
    where
        F: FnMut() -> Fut + Send + 'static,
        Fut: Future<Output = anyhow::Result<MidnightPublisher>> + Send,
    {
        Self {
            inner: RecoveringPublisher::spawn("midnight", connect),
        }
    }
}

#[async_trait]
impl ChainPublisher for RecoveringMidnightPublisher {
    async fn publish_signature(&self, action: &PublishAction) -> anyhow::Result<()> {
        self.inner.publish_signature(action).await
    }
}

/// The action as one respond call, or a refusal: every gate is here, ahead of the
/// first read, so a refused action costs nothing.
fn respond_call(action: &PublishAction) -> anyhow::Result<RespondCall> {
    anyhow::ensure!(
        action.request.chain == Chain::Midnight,
        "midnight publisher was handed a {:?} request",
        action.request.chain
    );
    let signature = circuit_signature(&action.signature)?;
    let request_id = action.request.id.request_id;

    match &action.request.kind {
        SignKind::SignBidirectional(event) => {
            anyhow::ensure!(
                event.chain == Chain::Midnight,
                "midnight publisher was handed a request routed to it carrying a {:?} event",
                event.chain
            );
            Ok(RespondCall {
                circuit: RespondCircuit::Respond,
                request_id,
                signature,
            })
        }
        // The on-chain event carries the signature and attestation metadata; output
        // storage is handled by the publisher, when configured, before it builds this
        // circuit call.
        SignKind::RespondBidirectional(_) => {
            let attestation = validate_attestation_response(&action.request)?;
            Ok(RespondCall {
                circuit: RespondCircuit::RespondBidirectional(Attestation {
                    block_height: attestation.block_height,
                    output_kind: attestation.outcome_kind as u8,
                    serialized_output_length: attestation.serialized_output_length,
                    output_hash: attestation.output_hash,
                    digest: attestation.digest,
                }),
                request_id,
                signature,
            })
        }
        SignKind::Sign => anyhow::bail!(
            "midnight publisher serves SignBidirectional and RespondBidirectional only, not Sign"
        ),
    }
}

/// The signature in the shape the circuit pushes. Nothing re-encodes downstream, so a
/// transposition introduced here lands on chain under the right request id and
/// recovers a different key.
fn circuit_signature(signature: &Signature) -> anyhow::Result<EcdsaSignature> {
    let encoded = signature.big_r.to_encoded_point(false);
    let (Some(x), Some(y)) = (encoded.x(), encoded.y()) else {
        anyhow::bail!("midnight respond: big_r has no affine coordinates (identity point)");
    };
    // The circuit takes Uint<8>; only the parities 0 and 1 recover the key.
    anyhow::ensure!(
        signature.recovery_id <= 1,
        "midnight respond: recovery_id {} is not 0 or 1",
        signature.recovery_id
    );
    Ok(EcdsaSignature {
        big_r_x: (*x).into(),
        big_r_y: (*y).into(),
        s: signature.s.to_bytes().into(),
        recovery_id: signature.recovery_id,
    })
}

/// The respond intent's expiry, as absolute unix seconds: one publish's build and
/// submit budgets summed. The fee intent the submit adds expires first, so its TTL
/// is the one that bounds how late the transaction can land.
fn ttl_seconds(config: &PublisherConfig, now: u64) -> u64 {
    now.saturating_add(config.build_budget.as_secs())
        .saturating_add(config.submit_timeout.as_secs())
}

#[cfg(test)]
mod tests {
    use super::*;

    use crate::submit_error::SubmitError;
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    use crate::output_storage::GcsOutputStore;
    use crate::types::NetworkId;
    use mpc_chain_integration_core::NoopPublisherTelemetry;
    use mpc_chain_integration_core::utils::{
        retry::{is_provider_throttled, is_retryable},
        test::make_publish_action,
    };
    use mpc_primitives::{
        AttestationMetadata, BidirectionalTxId, Chain, RespondBidirectionalTx,
        SignBidirectionalEvent, SignId, SignKind,
    };

    /// An arbitrary well-formed central address, which namespaces the output cache.
    const CENTRAL: &str = "d7b3c45da613be25050bbdf3fde4cef8f66154d3a52ca8c1edd878bd6391f169";
    /// An arbitrary well-formed responder address, which responses are posted to.
    const RESPONDER: &str = "6e1f0c2a9b8d7e5f4a3c2b1d0e9f8a7b6c5d4e3f2a1b0c9d8e7f6a5b4c3d2e1f";
    const REQUEST_ID: [u8; 32] = [0x5c; 32];
    /// Two different heads, so a per-read re-reader cannot pass the one-hash assertion.
    const HEAD_ONE: &str = "0x1111111111111111111111111111111111111111111111111111111111111111";
    const HEAD_TWO: &str = "0x2222222222222222222222222222222222222222222222222222222222222222";

    /// Distinct per read, so a test can tell which read produced which bytes.
    const CONTRACT_STATE: &[u8] = include_bytes!("../fixtures/initial-responder-state.mn");
    const LEDGER_PARAMETERS: &[u8] = b"ledger-parameters";

    /// One read the publisher made: which surface, and at which hash.
    #[derive(Debug, Clone, PartialEq, Eq)]
    struct Read {
        method: &'static str,
        at_hash: String,
    }

    /// An in-process node stand-in serving a DIFFERENT finalized head on every ask.
    #[derive(Default)]
    struct StubReads {
        calls: Mutex<Vec<Read>>,
        contract_addresses: Mutex<Vec<String>>,
        heads_served: Mutex<usize>,
        /// `false` makes `contract_state` answer "no contract here".
        contract_present: bool,
        head_one_contract_state: Option<Vec<u8>>,
        head_one_ledger_parameters: Option<Vec<u8>>,
        ledger_parameters: Option<Vec<u8>>,
    }
    impl StubReads {
        fn new() -> Arc<Self> {
            Arc::new(Self {
                contract_present: true,
                ..Default::default()
            })
        }

        fn absent() -> Arc<Self> {
            Arc::new(Self::default())
        }

        fn corrupt_on_head_one(corrupt_contract_state: bool) -> Arc<Self> {
            Arc::new(Self {
                contract_present: true,
                head_one_contract_state: corrupt_contract_state.then(|| vec![0xff]),
                head_one_ledger_parameters: (!corrupt_contract_state).then(|| vec![0xff]),
                ledger_parameters: Some(crate::native::tests::serialized_ledger_parameters()),
                ..Default::default()
            })
        }

        fn reads(&self) -> Vec<Read> {
            self.calls.lock().unwrap().clone()
        }

        fn contract_addresses(&self) -> Vec<String> {
            self.contract_addresses.lock().unwrap().clone()
        }

        fn record(&self, method: &'static str, at_hash: &BlockHash) {
            self.calls.lock().unwrap().push(Read {
                method,
                at_hash: at_hash.to_string(),
            });
        }
    }

    #[async_trait]
    impl PinnedReads for StubReads {
        async fn finalized_head(&self) -> anyhow::Result<BlockHash> {
            let mut served = self.heads_served.lock().unwrap();
            *served += 1;
            let head = if *served == 1 { HEAD_ONE } else { HEAD_TWO };
            self.record("finalized_head", &BlockHash::from_0x_hex(head).unwrap());
            Ok(BlockHash::from_0x_hex(head).unwrap())
        }

        async fn contract_state(
            &self,
            address: &MidnightAddress,
            at_hash: &BlockHash,
        ) -> anyhow::Result<Option<Vec<u8>>> {
            self.contract_addresses
                .lock()
                .unwrap()
                .push(address.to_hex());
            self.record("contract_state", at_hash);
            if *at_hash == BlockHash::from_0x_hex(HEAD_ONE).unwrap()
                && let Some(bytes) = &self.head_one_contract_state
            {
                return Ok(Some(bytes.clone()));
            }
            Ok(self.contract_present.then(|| CONTRACT_STATE.to_vec()))
        }

        async fn ledger_parameters(&self, at_hash: &BlockHash) -> anyhow::Result<Vec<u8>> {
            self.record("ledger_parameters", at_hash);
            if *at_hash == BlockHash::from_0x_hex(HEAD_ONE).unwrap()
                && let Some(bytes) = &self.head_one_ledger_parameters
            {
                return Ok(bytes.clone());
            }
            Ok(self
                .ledger_parameters
                .clone()
                .unwrap_or_else(|| LEDGER_PARAMETERS.to_vec()))
        }
    }

    /// The builder's grant, and so the bytes `submit` must be handed back: the
    /// pass-through property every stub client asserts.
    const GRANTED_INTENT: &[u8] = &[0xde, 0xad, 0xbe, 0xef];

    /// A refused build, the way packaged artifacts from the wrong build refuse.
    const BUILD_REFUSAL: &str =
        "[contract_mismatch] the deployed respond operation has another verifier key";

    /// An in-process client. Grants every build with `GRANTED_INTENT` and keeps the
    /// request for assertions on the marshalling; counting submits is the only mark a
    /// proving run leaves.
    #[derive(Default)]
    struct StubClient {
        built: Mutex<Vec<IntentRequest>>,
        refuse_build: bool,
        submitted: std::sync::atomic::AtomicUsize,
        /// What `submit` refuses with.
        submit_failure: Option<&'static str>,
        /// The error classes `build` and `submit` fail with.
        build_refusal: Option<fn(String) -> SubmitError>,
        submit_refusal: Option<fn(String) -> SubmitError>,
        /// The DUST a landed submit reports.
        dust_balance: u128,
    }

    impl StubClient {
        fn new() -> Arc<Self> {
            Arc::new(Self::default())
        }

        fn refusing_build() -> Arc<Self> {
            Arc::new(Self {
                refuse_build: true,
                ..Default::default()
            })
        }

        fn refusing_submit(failure: &'static str) -> Arc<Self> {
            Arc::new(Self {
                submit_failure: Some(failure),
                ..Default::default()
            })
        }

        fn built(&self) -> Vec<IntentRequest> {
            self.built.lock().unwrap().clone()
        }

        fn submissions(&self) -> usize {
            self.submitted.load(std::sync::atomic::Ordering::SeqCst)
        }
    }

    #[async_trait]
    impl IntentClient for StubClient {
        async fn build(&self, request: &IntentRequest) -> anyhow::Result<Vec<u8>> {
            anyhow::ensure!(!self.refuse_build, "{BUILD_REFUSAL}");
            if let Some(class) = self.build_refusal {
                return Err(refused(class));
            }
            self.built.lock().unwrap().push(request.clone());
            Ok(GRANTED_INTENT.to_vec())
        }

        async fn submit(&self, intent: &[u8]) -> anyhow::Result<Submitted> {
            // The bytes have to be the builder's own: whatever is proved and paid for is this.
            assert_eq!(
                intent, GRANTED_INTENT,
                "the submitter must be handed the bytes the builder wrote"
            );
            if let Some(failure) = self.submit_failure {
                // Before the record: a submit that failed posted nothing.
                anyhow::bail!("{failure}");
            }
            if let Some(class) = self.submit_refusal {
                return Err(refused(class));
            }
            self.submitted
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Ok(Submitted {
                tx_id: crate::types::LedgerTxHash::from_bytes([0x5a; 32]),
                dust_balance: self.dust_balance,
            })
        }
    }

    struct LandingWithoutReply {
        attempts: std::sync::atomic::AtomicUsize,
    }

    #[async_trait]
    impl IntentClient for LandingWithoutReply {
        async fn build(&self, _request: &IntentRequest) -> anyhow::Result<Vec<u8>> {
            Ok(GRANTED_INTENT.to_vec())
        }

        async fn submit(&self, _intent: &[u8]) -> anyhow::Result<Submitted> {
            self.attempts
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Err(SubmitError::Ambiguous(
                "the transaction was not seen finalized; it may still land, and a later \
                 publisher retry may post the response again"
                    .to_string(),
            )
            .into_publish_error())
        }
    }

    #[derive(Default)]
    struct BlockingClient {
        attempts: std::sync::atomic::AtomicUsize,
        entered: tokio::sync::Notify,
        release: tokio::sync::Notify,
    }

    #[async_trait]
    impl IntentClient for BlockingClient {
        async fn build(&self, _request: &IntentRequest) -> anyhow::Result<Vec<u8>> {
            Ok(GRANTED_INTENT.to_vec())
        }

        async fn submit(&self, _intent: &[u8]) -> anyhow::Result<Submitted> {
            let attempt = self
                .attempts
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            self.entered.notify_one();
            if attempt == 0 {
                self.release.notified().await;
            }
            Ok(Submitted {
                tx_id: crate::types::LedgerTxHash::from_bytes([0x5b; 32]),
                dust_balance: 0,
            })
        }
    }

    /// The two budgets the publisher spends, pinned because `ttl_seconds` is their sum
    /// and a test reading a default would test the default.
    fn config() -> PublisherConfig {
        PublisherConfig {
            build_budget: Duration::from_secs(5),
            submit_timeout: Duration::from_secs(30),
            ..Default::default()
        }
    }

    fn publisher(reads: Arc<dyn PinnedReads>, client: Arc<dyn IntentClient>) -> MidnightPublisher {
        awaiting_publisher(reads, client, ScriptedAwaiter::new(&[]))
    }

    #[derive(Debug, PartialEq)]
    struct StoredOutput {
        request_id: [u8; 32],
        metadata: AttestationMetadata,
        output: Vec<u8>,
    }

    #[derive(Default)]
    struct StubOutputStore {
        outputs: Mutex<Vec<StoredOutput>>,
        failure: bool,
    }

    #[async_trait]
    impl OutputStore for StubOutputStore {
        async fn ensure_output(
            &self,
            request_id: &[u8; 32],
            metadata: &AttestationMetadata,
            output: &[u8],
        ) -> anyhow::Result<()> {
            anyhow::ensure!(!self.failure, "output storage unavailable");
            self.outputs.lock().unwrap().push(StoredOutput {
                request_id: *request_id,
                metadata: *metadata,
                output: output.to_vec(),
            });
            Ok(())
        }
    }

    fn sign_event(chain: Chain) -> SignBidirectionalEvent {
        SignBidirectionalEvent {
            sender: [0; 32],
            serialized_transaction: vec![],
            caip2_id: "eip155:31337".to_string(),
            key_version: mpc_primitives::LATEST_MPC_KEY_VERSION,
            deposit: 0,
            path: String::new(),
            algo: String::new(),
            dest: String::new(),
            params: String::new(),
            output_deserialization_schema: vec![],
            respond_serialization_schema: vec![],
            chain,
            chain_ctx: None,
        }
    }

    fn respond_action() -> PublishAction {
        make_publish_action(
            Chain::Midnight,
            SignKind::SignBidirectional(Box::new(sign_event(Chain::Midnight))),
            SignId::new(REQUEST_ID),
        )
    }

    const METADATA: AttestationMetadata = AttestationMetadata {
        key_version: mpc_primitives::LATEST_MPC_KEY_VERSION,
        block_height: 42,
        outcome_kind: mpc_primitives::AttestationOutcomeKind::Executed,
    };

    fn bidirectional_action(output: Vec<u8>) -> PublishAction {
        let mut action = make_publish_action(
            Chain::Midnight,
            SignKind::RespondBidirectional(RespondBidirectionalTx {
                tx_id: BidirectionalTxId([0x11; 32]),
                output,
                attestation: Some(METADATA),
                outcome_kind: None,
                origin_indexed_at: None,
                chain_ctx: None,
            }),
            SignId::new(REQUEST_ID),
        );
        let request = Arc::make_mut(&mut action.request);
        request.args.key_version = METADATA.key_version;
        let SignKind::RespondBidirectional(response) = &request.kind else {
            unreachable!()
        };
        let digest =
            mpc_compact_hashing::compute_attestation_hash(&REQUEST_ID, &METADATA, &response.output)
                .unwrap();
        use mpc_primitives::ScalarExt as _;
        request.args.payload = k256::Scalar::from_bytes(digest).unwrap();
        action
    }

    #[tokio::test]
    async fn invalid_attestation_metadata_is_rejected_before_cache_or_chain_io() {
        for case in 0..10 {
            // Case 8 changes only the outcome of an empty successful output,
            // so the hash comparison, rather than the output constraint, rejects it.
            let mut action = bidirectional_action(if case == 8 { vec![] } else { vec![1] });
            let request = Arc::make_mut(&mut action.request);
            let SignKind::RespondBidirectional(response) = &mut request.kind else {
                unreachable!()
            };
            match case {
                0 => response.attestation = None,
                1 => response.attestation.as_mut().unwrap().key_version += 1,
                2 => {
                    response.attestation.as_mut().unwrap().outcome_kind =
                        mpc_primitives::AttestationOutcomeKind::Failed
                }
                3 => {
                    response.attestation.as_mut().unwrap().outcome_kind =
                        mpc_primitives::AttestationOutcomeKind::Unviable
                }
                4 => response.attestation.as_mut().unwrap().block_height += 1,
                5 => response.output[0] ^= 1,
                6 => response.output.push(0),
                7 => request.id.request_id[0] ^= 1,
                8 => {
                    response.attestation.as_mut().unwrap().outcome_kind =
                        mpc_primitives::AttestationOutcomeKind::Failed
                }
                9 => request.args.payload += k256::Scalar::ONE,
                _ => unreachable!(),
            }
            let reads = StubReads::new();
            let client = StubClient::new();
            let store = Arc::new(StubOutputStore::default());
            let mut publisher = publisher(reads.clone(), client.clone());
            publisher.output_store = Some(store.clone());
            let err = publisher
                .publish_signature(&action)
                .await
                .expect_err(&format!("case {case}"));
            assert!(
                !is_retryable(&err),
                "case {case}: an attestation refusal must be terminal: {err:#}"
            );
            assert!(store.outputs.lock().unwrap().is_empty());
            assert!(reads.reads().is_empty());
            assert!(client.built().is_empty());
            assert_eq!(client.submissions(), 0);
        }
    }

    #[derive(Clone, Default)]
    struct LogWriter(Arc<Mutex<Vec<u8>>>);

    impl std::io::Write for LogWriter {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[tokio::test]
    async fn final_response_publishes_when_output_storage_fails() {
        let reads = StubReads::new();
        let client = StubClient::new();
        let mut publisher = publisher(reads.clone(), client.clone());
        publisher.output_store = Some(Arc::new(StubOutputStore {
            failure: true,
            ..Default::default()
        }));
        let logs = LogWriter::default();
        let writer = logs.clone();
        let _registration_guard = tracing::subscriber::set_default(tracing_subscriber::registry());
        let subscriber = tracing_subscriber::fmt()
            .without_time()
            .with_ansi(false)
            .with_writer(move || writer.clone())
            .finish();
        let _subscriber_guard = tracing::subscriber::set_default(subscriber);
        let result = publisher
            .publish_signature(&bidirectional_action(vec![0xde, 0xad, 0xbe, 0xef, 1]))
            .await;

        result.expect("optional output storage must not block the on-chain response");
        let recorded = String::from_utf8(logs.0.lock().unwrap().clone()).unwrap();
        let warning = recorded
            .lines()
            .find(|line| line.contains("output caching failed"))
            .unwrap();
        assert!(warning.contains("WARN"), "{recorded}");
        assert!(warning.contains(&hex::encode(REQUEST_ID)), "{recorded}");
        assert!(warning.contains("output storage unavailable"), "{recorded}");
        assert!(!recorded.contains("ERROR"), "{recorded}");
        assert_eq!(reads.reads().len(), 3);
        assert_eq!(client.built().len(), 1);
        assert_eq!(client.built()[0].circuit.name(), "respondBidirectional");
        assert_eq!(client.submissions(), 1);
    }

    async fn gcs_store(endpoint: String, timeout: Duration) -> GcsOutputStore {
        let client = google_cloud_storage::client::Storage::builder()
            .with_endpoint(endpoint)
            .with_credentials(google_cloud_auth::credentials::anonymous::Builder::new().build())
            .build()
            .await
            .unwrap();
        GcsOutputStore::new(
            &crate::config::OutputStorageConfig::new("outputs".into(), timeout),
            NetworkId::Preprod,
            MidnightAddress::from_hex(CENTRAL).unwrap(),
            client,
        )
        .unwrap()
    }

    #[tokio::test]
    async fn gcs_failures_do_not_block_final_responses() {
        // A denied upload, conflicting bytes, and a denied conflict readback all
        // leave the optional cache unavailable but must still submit the response.
        for (upload_status, read_status, existing) in [
            (403, None, vec![]),
            (412, Some(200), vec![0, 254, 0]),
            (412, Some(200), vec![0, 255]),
            (412, Some(403), vec![]),
        ] {
            let mut server = mockito::Server::new_async().await;
            let write = server
                .mock("POST", "/upload/storage/v1/b/outputs/o")
                .match_query(mockito::Matcher::Any)
                .with_status(upload_status)
                .create_async()
                .await;
            let read = if let Some(status) = read_status {
                let object = format!("v1/preprod/{CENTRAL}/{}.bin", hex::encode(REQUEST_ID));
                let encoded: String =
                    url::form_urlencoded::byte_serialize(object.as_bytes()).collect();
                Some(
                    server
                        .mock("GET", format!("/storage/v1/b/outputs/o/{encoded}").as_str())
                        .match_query(mockito::Matcher::UrlEncoded("alt".into(), "media".into()))
                        .with_header("x-goog-generation", "1")
                        .with_status(status)
                        .with_body(existing)
                        .create_async()
                        .await,
                )
            } else {
                None
            };
            let client = StubClient::new();
            let mut publisher = publisher(StubReads::new(), client.clone());
            publisher.output_store = Some(Arc::new(
                gcs_store(server.url(), Duration::from_secs(2)).await,
            ));
            publisher
                .publish_signature(&bidirectional_action(vec![0, 255, 0]))
                .await
                .unwrap();
            assert_eq!(client.submissions(), 1);
            assert_eq!(client.built()[0].request_id, REQUEST_ID);
            write.assert_async().await;
            if let Some(read) = read {
                read.assert_async().await;
            }
        }
    }

    #[tokio::test]
    async fn gcs_timeout_does_not_block_final_responses() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let client = StubClient::new();
        let mut publisher = publisher(StubReads::new(), client.clone());
        publisher.output_store = Some(Arc::new(
            gcs_store(
                format!("http://{}", listener.local_addr().unwrap()),
                Duration::from_millis(100),
            )
            .await,
        ));
        tokio::time::timeout(
            Duration::from_secs(2),
            publisher.publish_signature(&bidirectional_action(vec![1])),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(client.submissions(), 1);
    }

    #[tokio::test]
    async fn responses_continue_during_initialization_and_cache_after_recovery() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let mut server = mockito::Server::new_async().await;
        let write = server
            .mock("POST", "/upload/storage/v1/b/outputs/o")
            .match_query(mockito::Matcher::Any)
            .with_status(200)
            .with_body(r#"{"bucket":"outputs","generation":"1"}"#)
            .expect(2)
            .create_async()
            .await;
        let mut initialized = Some(gcs_store(server.url(), Duration::from_secs(2)).await);
        let attempts = Arc::new(AtomicUsize::new(0));
        let calls = attempts.clone();
        let release = Arc::new(tokio::sync::Semaphore::new(0));
        let gate = release.clone();
        let entered = Arc::new(tokio::sync::Notify::new());
        let attempts_started = entered.clone();
        let completed = Arc::new(tokio::sync::Notify::new());
        let initialized_signal = completed.clone();
        tokio::time::pause();
        let store =
            RecoveringOutputStore::spawn("outputs".into(), Duration::from_secs(2), move || {
                let result = if calls.fetch_add(1, Ordering::SeqCst) == 0 {
                    Err(anyhow::anyhow!("initialization failed"))
                } else {
                    Ok(initialized.take().expect("client initializes only once"))
                };
                attempts_started.notify_one();
                let gate = gate.clone();
                let completed = initialized_signal.clone();
                async move {
                    if result.is_ok() {
                        gate.acquire().await.unwrap().forget();
                        completed.notify_one();
                    }
                    result
                }
            });
        let client = StubClient::new();
        let mut publisher = publisher(StubReads::new(), client.clone());
        publisher.output_store = Some(Arc::new(store));
        entered.notified().await;
        assert_eq!(attempts.load(Ordering::SeqCst), 1);
        let started = tokio::time::Instant::now();
        publisher
            .publish_signature(&bidirectional_action(vec![1]))
            .await
            .unwrap();
        assert_eq!(started.elapsed(), Duration::ZERO);
        assert_eq!(client.submissions(), 1);
        tokio::time::timeout(Duration::from_secs(2), entered.notified())
            .await
            .unwrap();
        assert_eq!(attempts.load(Ordering::SeqCst), 2);
        let started = tokio::time::Instant::now();
        publisher
            .publish_signature(&bidirectional_action(vec![2]))
            .await
            .unwrap();
        assert_eq!(started.elapsed(), Duration::ZERO);
        assert_eq!(client.submissions(), 2);
        release.add_permits(1);
        completed.notified().await;
        tokio::time::advance(Duration::from_secs(120)).await;
        tokio::task::yield_now().await;
        assert_eq!(attempts.load(Ordering::SeqCst), 2);
        tokio::time::resume();
        for output in [vec![3], vec![4]] {
            publisher
                .publish_signature(&bidirectional_action(output))
                .await
                .unwrap();
        }
        assert_eq!(client.submissions(), 4);
        write.assert_async().await;
    }

    #[tokio::test]
    async fn storage_failure_does_not_hide_chain_submission_failure() {
        let client = StubClient::refusing_submit("node refused submission");
        let mut publisher = publisher(StubReads::new(), client.clone());
        publisher.output_store = Some(Arc::new(StubOutputStore {
            failure: true,
            ..Default::default()
        }));
        let error = publisher
            .publish_signature(&bidirectional_action(vec![1]))
            .await
            .unwrap_err();
        assert!(format!("{error:#}").contains("node refused submission"));
        assert_eq!(client.built().len(), 1);
        assert_eq!(client.submissions(), 0);
    }

    #[tokio::test]
    async fn final_response_publishes_when_output_storage_is_disabled() {
        let client = StubClient::new();
        let mut publisher = publisher(StubReads::new(), client.clone());
        publisher.output_store = None;
        publisher
            .publish_signature(&bidirectional_action(vec![0, 255, 0]))
            .await
            .unwrap();
        assert_eq!(client.submissions(), 1);
    }

    #[tokio::test]
    async fn only_final_responses_store_the_exact_output() {
        let store = Arc::new(StubOutputStore::default());
        let mut publisher = publisher(StubReads::new(), StubClient::new());
        publisher.output_store = Some(store.clone());
        publisher
            .publish_signature(&respond_action())
            .await
            .unwrap();
        assert!(store.outputs.lock().unwrap().is_empty());
        for output in [vec![], vec![0, 255, 0], vec![0xde, 0xad, 0xbe, 0xef, 1]] {
            publisher
                .publish_signature(&bidirectional_action(output.clone()))
                .await
                .unwrap();
            assert_eq!(
                store.outputs.lock().unwrap().pop(),
                Some(StoredOutput {
                    request_id: REQUEST_ID,
                    metadata: METADATA,
                    output
                })
            );
        }
    }

    #[tokio::test]
    async fn storage_finishes_before_chain_reads_without_holding_the_wallet_lock() {
        #[derive(Default)]
        struct BlockingStore {
            entered: tokio::sync::Notify,
            release: tokio::sync::Notify,
        }
        #[async_trait]
        impl OutputStore for BlockingStore {
            async fn ensure_output(
                &self,
                _: &[u8; 32],
                _: &AttestationMetadata,
                _: &[u8],
            ) -> anyhow::Result<()> {
                self.entered.notify_one();
                self.release.notified().await;
                Ok(())
            }
        }
        let store = Arc::new(BlockingStore::default());
        let reads = StubReads::new();
        let client = StubClient::new();
        let mut publisher = publisher(reads.clone(), client.clone());
        publisher.output_store = Some(store.clone());
        let publisher = Arc::new(publisher);
        let task_publisher = publisher.clone();
        let task = tokio::spawn(async move {
            task_publisher
                .publish_signature(&bidirectional_action(vec![1]))
                .await
        });
        tokio::time::timeout(Duration::from_secs(1), store.entered.notified())
            .await
            .unwrap();
        assert!(reads.reads().is_empty());
        assert!(client.built().is_empty());
        tokio::time::timeout(
            Duration::from_secs(1),
            publisher.publish_signature(&respond_action()),
        )
        .await
        .unwrap()
        .unwrap();
        store.release.notify_one();
        task.await.unwrap().unwrap();
        assert_eq!(client.submissions(), 2);
    }

    #[tokio::test]
    async fn publish_signature_rejects_actions_neither_circuit_answers() {
        // Five gates here, the attestation gates in their own test: one property —
        // a refused action must not reach the node, the builder or the submitter,
        // its verdict is terminal, and it is counted.
        let telemetry = Arc::new(WalletTelemetry::default());
        let cases = [
            (
                make_publish_action(
                    Chain::Canton,
                    SignKind::SignBidirectional(Box::new(sign_event(Chain::Canton))),
                    SignId::new(REQUEST_ID),
                ),
                "Canton",
            ),
            (
                make_publish_action(
                    Chain::Midnight,
                    SignKind::SignBidirectional(Box::new(sign_event(Chain::Canton))),
                    SignId::new(REQUEST_ID),
                ),
                "Canton",
            ),
            (
                make_publish_action(Chain::Midnight, SignKind::Sign, SignId::new(REQUEST_ID)),
                "Sign",
            ),
            (
                {
                    let mut action = respond_action();
                    action.signature.recovery_id = 2;
                    action
                },
                "recovery_id 2",
            ),
            (
                {
                    let mut action = respond_action();
                    action.signature.big_r = k256::AffinePoint::IDENTITY;
                    action
                },
                "identity point",
            ),
        ];
        for (action, named) in cases {
            let reads = StubReads::new();
            let client = StubClient::new();
            let publisher = MidnightPublisher::new(
                &config(),
                MidnightAddress::from_hex(RESPONDER).expect("RESPONDER is a 32-byte hex address"),
                reads.clone(),
                client.clone(),
                None,
                telemetry.clone(),
                ScriptedAwaiter::new(&[]),
            );

            let err = publisher
                .publish_signature(&action)
                .await
                .expect_err("neither circuit answers this action");
            assert!(format!("{err:#}").contains(named), "got: {err:#}");
            assert!(
                !is_retryable(&err),
                "a fixed-input refusal must be terminal: {err:#}"
            );
            assert!(reads.reads().is_empty(), "a refused action read the node");
            assert!(
                client.built().is_empty(),
                "a refused action reached the builder"
            );
            assert_eq!(client.submissions(), 0);
        }
        assert_eq!(*telemetry.refusals.lock().unwrap(), vec!["gate_refusal"; 5]);
    }

    #[tokio::test]
    async fn publish_signature_reads_contract_and_ledger_state_at_one_finalized_hash() {
        // The stub serves a different head on every ask, so a per-read taker would
        // spread the two reads across blocks.
        let reads = StubReads::new();
        let client = StubClient::new();
        let publisher = publisher(reads.clone(), client.clone());

        publisher
            .publish_signature(&respond_action())
            .await
            .expect("the stub client grants and accepts");

        let at_hashes: Vec<String> = reads
            .reads()
            .into_iter()
            .filter(|read| read.method != "finalized_head")
            .map(|read| read.at_hash)
            .collect();
        assert_eq!(
            at_hashes,
            vec![HEAD_ONE.to_string(); 2],
            "both reads must pin the first head, and there must be exactly two"
        );
        assert_eq!(
            reads
                .reads()
                .iter()
                .filter(|read| read.method == "finalized_head")
                .count(),
            1,
            "the head is taken once per publish"
        );
        assert_eq!(client.submissions(), 1);
    }

    /// A failure shaped the way the native client shapes it.
    fn refused(class: fn(String) -> SubmitError) -> anyhow::Error {
        class("refused by the stub".to_string()).into_publish_error()
    }

    #[derive(Default)]
    struct WalletTelemetry {
        balances: Mutex<Vec<f64>>,
        refusals: Mutex<Vec<String>>,
    }

    impl PublisherTelemetry for WalletTelemetry {
        fn record_publish_metrics(&self, _action: &PublishAction) {}

        fn funding_wallet_observed(&self, balance: f64) {
            self.balances.lock().unwrap().push(balance);
        }

        fn publish_refused(&self, code: &str) {
            self.refusals.lock().unwrap().push(code.to_string());
        }
    }

    fn telemetry_publisher(
        client: Arc<StubClient>,
        telemetry: Arc<WalletTelemetry>,
    ) -> MidnightPublisher {
        MidnightPublisher::new(
            &config(),
            MidnightAddress::from_hex(RESPONDER).expect("RESPONDER is a 32-byte hex address"),
            StubReads::new(),
            client,
            Some(Arc::new(StubOutputStore::default())),
            telemetry,
            ScriptedAwaiter::new(&[]),
        )
    }

    #[tokio::test]
    async fn a_landed_publish_reports_the_wallet_s_dust_balance() {
        let telemetry = Arc::new(WalletTelemetry::default());
        let client = Arc::new(StubClient {
            dust_balance: 4_210_000_000_000_000,
            ..Default::default()
        });

        telemetry_publisher(client, telemetry.clone())
            .publish_signature(&respond_action())
            .await
            .expect("the stub client grants and accepts");

        assert_eq!(*telemetry.balances.lock().unwrap(), vec![4.21]);
        assert!(telemetry.refusals.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn refused_builds_and_submits_are_counted_by_their_code() {
        let telemetry = Arc::new(WalletTelemetry::default());
        let clients = [
            StubClient {
                build_refusal: Some(SubmitError::ContractMismatch),
                ..Default::default()
            },
            StubClient {
                submit_refusal: Some(SubmitError::WalletUnfunded),
                ..Default::default()
            },
            StubClient {
                submit_refusal: Some(SubmitError::Ambiguous),
                ..Default::default()
            },
            // Without an error class there is nothing to count.
            StubClient {
                submit_failure: Some("pipe closed"),
                ..Default::default()
            },
        ];
        for client in clients {
            telemetry_publisher(Arc::new(client), telemetry.clone())
                .publish_signature(&respond_action())
                .await
                .expect_err("every stub fails the publish");
        }

        assert_eq!(
            *telemetry.refusals.lock().unwrap(),
            vec!["contract_mismatch", "wallet_unfunded", "ambiguous_submit"]
        );
        assert!(telemetry.balances.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn publish_signature_recovers_by_repinning_after_undecodable_pinned_reads() {
        let action = respond_action();
        for corrupt_contract_state in [true, false] {
            let reads = StubReads::corrupt_on_head_one(corrupt_contract_state);
            let client = crate::native::tests::RealBuildStubSubmit::new();
            let telemetry = Arc::new(WalletTelemetry::default());
            let publisher = MidnightPublisher::new(
                &config(),
                MidnightAddress::from_hex(RESPONDER).expect("RESPONDER is a 32-byte hex address"),
                reads.clone(),
                client.clone(),
                None,
                telemetry.clone(),
                ScriptedAwaiter::new(&[]),
            );

            let err = publisher
                .publish_signature(&action)
                .await
                .expect_err("corrupted pinned read on HEAD_ONE must fail build");
            assert_eq!(refusal_code(&err), Some("internal"));
            assert!(is_retryable(&err), "{err:#}");
            assert_eq!(client.submissions(), 0);
            client.assert_wallet_untouched();
            assert_eq!(*telemetry.refusals.lock().unwrap(), vec!["internal"]);

            publisher
                .publish_signature(&action)
                .await
                .expect("retry on HEAD_TWO with valid pinned reads must publish");
            assert_eq!(client.submissions(), 1);
            client.assert_wallet_untouched();
            let pinned: Vec<(&str, String)> = reads
                .reads()
                .into_iter()
                .filter(|read| read.method != "finalized_head")
                .map(|read| (read.method, read.at_hash))
                .collect();
            assert_eq!(
                pinned,
                vec![
                    ("contract_state", HEAD_ONE.to_string()),
                    ("ledger_parameters", HEAD_ONE.to_string()),
                    ("contract_state", HEAD_TWO.to_string()),
                    ("ledger_parameters", HEAD_TWO.to_string()),
                ],
                "attempt 1 pinned HEAD_ONE and attempt 2 re-pinned HEAD_TWO"
            );
        }
    }

    #[test]
    fn a_submit_failing_at_any_time_stays_retryable() {
        // The carrier carries the verdict; the elapsed render is diagnostics.
        for elapsed in [
            Duration::from_millis(400),
            Duration::from_millis(401_300),
            Duration::from_secs(403),
            Duration::from_secs(405),
        ] {
            let wrapped = format!(
                "submitting the midnight respond intent built over the chain at \
                 {HEAD_ONE} failed after {elapsed:?}"
            );
            let error = SubmitError::StateConflict(
                crate::native::PaidConflict::for_test(),
                "expired".into(),
            )
            .into_publish_error()
            .context(wrapped);
            assert!(is_retryable(&error), "{error:#}");
        }
    }

    #[tokio::test]
    async fn a_rejected_intent_fails_the_publish_without_spending_a_proof() {
        // Proving is the one expensive step, and a refusal means no intent was built.
        let client = StubClient::refusing_build();
        let publisher = publisher(StubReads::new(), client.clone());

        let err = publisher
            .publish_signature(&respond_action())
            .await
            .expect_err("a refused request cannot be published");
        assert!(
            format!("{err:#}").contains("contract_mismatch"),
            "the builder's verdict has to reach the caller: {err:#}"
        );
        assert_eq!(
            client.submissions(),
            0,
            "a refused intent reached the prover"
        );
    }

    #[tokio::test]
    async fn a_lost_submit_reply_is_a_retryable_error_and_the_retry_posts_again() {
        for action in [respond_action(), bidirectional_action(vec![0xab; 32])] {
            let client = Arc::new(LandingWithoutReply {
                attempts: std::sync::atomic::AtomicUsize::new(0),
            });
            let publisher = publisher(StubReads::new(), client.clone());

            for expected_attempts in 1..=2 {
                let error = publisher
                    .publish_signature(&action)
                    .await
                    .expect_err("a lost answer is not a published signature");
                assert_eq!(
                    refusal_code(&error),
                    Some("ambiguous_submit"),
                    "the ambiguity must survive to the caller: {error:#}"
                );
                assert!(
                    is_retryable(&error),
                    "an ambiguous submit remains retryable: {error:#}"
                );
                assert!(
                    format!("{error:#}")
                        .contains("a later publisher retry may post the response again"),
                    "the error must disclose the duplicate-post policy: {error:#}"
                );
                assert_eq!(
                    client.attempts.load(Ordering::SeqCst),
                    expected_attempts,
                    "each publish attempt submits exactly once"
                );
            }
            assert_eq!(
                client.attempts.load(Ordering::SeqCst),
                2,
                "the retry must repost when settlement is handled by the backlog"
            );
        }
    }

    #[tokio::test]
    async fn concurrent_publishes_serialize_before_the_first_pinned_read() {
        let reads = StubReads::new();
        let client = Arc::new(BlockingClient::default());
        let publisher = Arc::new(publisher(reads.clone(), client.clone()));
        let first_entered = client.entered.notified();

        let first = tokio::spawn({
            let publisher = publisher.clone();
            async move { publisher.publish_signature(&respond_action()).await }
        });
        first_entered.await;
        let second = tokio::spawn({
            let publisher = publisher.clone();
            async move { publisher.publish_signature(&respond_action()).await }
        });
        tokio::task::yield_now().await;

        assert_eq!(
            reads
                .reads()
                .iter()
                .filter(|read| read.method == "finalized_head")
                .count(),
            1,
            "the second flow read state while the first still held the funding wallet"
        );

        client.release.notify_one();
        first
            .await
            .expect("the first task returns")
            .expect("the first publish succeeds");
        second
            .await
            .expect("the second task returns")
            .expect("the second publish succeeds");
        assert_eq!(client.attempts.load(Ordering::SeqCst), 2);
    }

    /// Answers each ask from a script, then `true`, counting the asks.
    struct ScriptedAwaiter {
        answers: Mutex<std::collections::VecDeque<bool>>,
        asks: AtomicUsize,
    }

    impl ScriptedAwaiter {
        fn new(answers: &[bool]) -> Arc<Self> {
            Arc::new(Self {
                answers: Mutex::new(answers.iter().copied().collect()),
                asks: AtomicUsize::new(0),
            })
        }

        fn asks(&self) -> usize {
            self.asks.load(Ordering::SeqCst)
        }
    }

    #[async_trait]
    impl ResponseAwaiter for ScriptedAwaiter {
        async fn still_awaited(&self, _action: &PublishAction) -> anyhow::Result<bool> {
            self.asks.fetch_add(1, Ordering::SeqCst);
            Ok(self.answers.lock().unwrap().pop_front().unwrap_or(true))
        }
    }

    fn awaiting_publisher(
        reads: Arc<dyn PinnedReads>,
        client: Arc<dyn IntentClient>,
        awaiter: Arc<ScriptedAwaiter>,
    ) -> MidnightPublisher {
        MidnightPublisher::new(
            &config(),
            MidnightAddress::from_hex(RESPONDER).expect("RESPONDER is a 32-byte hex address"),
            reads,
            client,
            Some(Arc::new(StubOutputStore::default())),
            Arc::new(NoopPublisherTelemetry),
            awaiter,
        )
    }

    #[tokio::test]
    async fn a_response_observed_while_queued_is_dropped_before_any_read() {
        let reads = StubReads::new();
        let client = StubClient::new();
        let awaiter = ScriptedAwaiter::new(&[false]);
        let publisher = awaiting_publisher(reads.clone(), client.clone(), awaiter.clone());

        publisher
            .publish_signature(&respond_action())
            .await
            .expect("a response another node landed settles this publish");

        assert_eq!(awaiter.asks(), 1);
        assert!(
            reads.reads().is_empty(),
            "nothing is read for a dropped publish"
        );
        assert!(
            client.built().is_empty(),
            "nothing is built for a dropped publish"
        );
        assert_eq!(client.submissions(), 0);
    }

    #[tokio::test]
    async fn a_response_observed_during_the_build_is_dropped_before_submit() {
        let client = StubClient::new();
        let awaiter = ScriptedAwaiter::new(&[true, false]);
        let publisher = awaiting_publisher(StubReads::new(), client.clone(), awaiter.clone());

        publisher
            .publish_signature(&respond_action())
            .await
            .expect("a response another node landed settles this publish");

        assert_eq!(awaiter.asks(), 2);
        assert_eq!(client.built().len(), 1);
        assert_eq!(
            client.submissions(),
            0,
            "an answered response is not paid for"
        );
    }

    #[tokio::test]
    async fn a_response_still_awaited_is_published() {
        let client = StubClient::new();
        let awaiter = ScriptedAwaiter::new(&[]);
        let publisher = awaiting_publisher(StubReads::new(), client.clone(), awaiter.clone());

        publisher
            .publish_signature(&respond_action())
            .await
            .expect("the stub client grants and accepts");

        assert_eq!(awaiter.asks(), 2, "asked once queued and once built");
        assert_eq!(client.submissions(), 1);
    }

    /// The publish queued behind another asks only once its turn comes, so a response
    /// that lands while it waits is not built or paid for.
    #[tokio::test]
    async fn a_queued_publish_asks_after_the_flow_it_waited_for() {
        let reads = StubReads::new();
        let client = Arc::new(BlockingClient::default());
        // First publish: queued, built. Second publish: answered while it waited.
        let awaiter = ScriptedAwaiter::new(&[true, true, false]);
        let publisher = Arc::new(awaiting_publisher(
            reads.clone(),
            client.clone(),
            awaiter.clone(),
        ));
        let first_entered = client.entered.notified();

        let first = tokio::spawn({
            let publisher = publisher.clone();
            async move { publisher.publish_signature(&respond_action()).await }
        });
        tokio::time::timeout(Duration::from_secs(5), first_entered)
            .await
            .expect("the first publish reaches submit");
        let second = tokio::spawn({
            let publisher = publisher.clone();
            async move { publisher.publish_signature(&respond_action()).await }
        });
        tokio::task::yield_now().await;
        assert_eq!(awaiter.asks(), 2, "the queued publish has not asked yet");

        client.release.notify_one();
        first.await.unwrap().expect("the first publish succeeds");
        second
            .await
            .unwrap()
            .expect("the second publish is settled by the landed response");
        assert_eq!(awaiter.asks(), 3);
        assert_eq!(
            client.attempts.load(Ordering::SeqCst),
            1,
            "only the first publish reached submit"
        );
    }

    #[tokio::test]
    async fn a_submit_that_fails_must_not_be_reported_as_a_published_signature() {
        // An `Ok` here settles the signature as answered and nothing retries it.
        let client = StubClient::refusing_submit("no spendable dust");
        let publisher = publisher(StubReads::new(), client.clone());

        let err = publisher
            .publish_signature(&respond_action())
            .await
            .expect_err("a post that never landed is not a published signature");
        assert!(
            format!("{err:#}").contains("no spendable dust"),
            "got: {err:#}"
        );
        assert!(
            format!("{err:#}").contains("failed after"),
            "a failed submit says how long it ran: {err:#}"
        );
        assert_eq!(client.submissions(), 0);
    }

    #[tokio::test]
    async fn a_responder_absent_at_the_pinned_hash_fails_the_publish() {
        // A wrong responder address or a node that cannot reach the block: either way
        // there is nothing to prove against.
        let publisher = publisher(StubReads::absent(), StubClient::new());

        let err = publisher
            .publish_signature(&respond_action())
            .await
            .expect_err("an absent contract has no respond operation");
        assert!(format!("{err:#}").contains("not present"), "got: {err:#}");
    }

    #[tokio::test]
    async fn the_build_request_is_marshalled_from_the_pinned_reads_and_the_action() {
        // Only this side can see a field filled from the wrong read or a transposed
        // coordinate.
        let client = StubClient::new();
        let reads = StubReads::new();
        let publisher = publisher(reads.clone(), client.clone());

        let action = respond_action();
        let before = current_unix_timestamp();
        publisher.publish_signature(&action).await.expect("granted");
        let after = current_unix_timestamp();

        let [request] = client.built().try_into().expect("one build per publish");
        assert_eq!(request.circuit, RespondCircuit::Respond);
        assert_eq!(request.contract_address.to_hex(), RESPONDER);
        assert_eq!(reads.contract_addresses(), [RESPONDER]);
        assert_eq!(request.request_id, REQUEST_ID);
        assert_eq!(request.contract_state, CONTRACT_STATE);
        assert_eq!(request.ledger_parameters, LEDGER_PARAMETERS);

        // Against the action's own signature, so a swapped x and y is caught.
        let encoded = action.signature.big_r.to_encoded_point(false);
        assert_eq!(
            request.signature,
            EcdsaSignature {
                big_r_x: (*encoded.x().unwrap()).into(),
                big_r_y: (*encoded.y().unwrap()).into(),
                s: action.signature.s.to_bytes().into(),
                recovery_id: action.signature.recovery_id,
            }
        );

        let ttl = request.ttl_seconds;
        let budget = config().build_budget.as_secs() + config().submit_timeout.as_secs();
        assert!(
            (before.saturating_add(budget)..=after.saturating_add(budget)).contains(&ttl),
            "the ttl {ttl} is the two-budget sum {budget} from a time in {before}..={after}"
        );
    }

    #[tokio::test]
    async fn a_bidirectional_action_names_the_other_circuit_on_the_same_request() {
        // Output storage does not change the circuit arguments.
        let client = StubClient::new();
        let publisher = publisher(StubReads::new(), client.clone());

        publisher
            .publish_signature(&bidirectional_action(vec![0xab; 32]))
            .await
            .expect("granted");

        let [request] = client.built().try_into().expect("one build per publish");
        assert_eq!(request.contract_address.to_hex(), RESPONDER);
        assert_eq!(request.request_id, REQUEST_ID);
        assert_eq!(
            request.circuit,
            RespondCircuit::RespondBidirectional(Attestation {
                block_height: 42,
                output_kind: 0,
                serialized_output_length: 32,
                output_hash: mpc_compact_hashing::compute_attested_output_hash(&[0xab; 32]),
                digest: mpc_compact_hashing::compute_attestation_hash(
                    &REQUEST_ID,
                    &METADATA,
                    &[0xab; 32]
                )
                .unwrap(),
            })
        );
    }

    #[tokio::test]
    async fn publishes_fail_retryably_until_the_publisher_connects() {
        let client = StubClient::new();
        let mut connected = Some(publisher(StubReads::new(), client.clone()));
        let attempts = Arc::new(AtomicUsize::new(0));
        let calls = attempts.clone();
        tokio::time::pause();
        let recovering = RecoveringMidnightPublisher::spawn(move || {
            let result = if calls.fetch_add(1, Ordering::SeqCst) == 0 {
                Err(anyhow::anyhow!("midnight node unreachable"))
            } else {
                Ok(connected.take().expect("connects only once"))
            };
            async move { result }
        });
        tokio::task::yield_now().await;
        assert_eq!(attempts.load(Ordering::SeqCst), 1);

        let error = recovering
            .publish_signature(&respond_action())
            .await
            .expect_err("nothing is connected yet");
        assert!(
            is_retryable(&error),
            "a publish before the connection must stay retryable: {error:#}"
        );
        assert!(!is_provider_throttled(&error), "{error:#}");
        assert_eq!(client.submissions(), 0);

        tokio::time::sleep(Duration::from_secs(1)).await;
        tokio::task::yield_now().await;
        assert_eq!(attempts.load(Ordering::SeqCst), 2);
        recovering
            .publish_signature(&respond_action())
            .await
            .expect("the connected publisher posts");
        assert_eq!(client.submissions(), 1);

        tokio::time::sleep(Duration::from_secs(120)).await;
        tokio::task::yield_now().await;
        assert_eq!(attempts.load(Ordering::SeqCst), 2, "connected means done");
    }

    #[tokio::test]
    async fn start_rejects_a_configuration_that_can_never_publish() {
        let config = MidnightConfig {
            node_url: "ftp://127.0.0.1:1".parse().unwrap(),
            central_address: MidnightAddress::from_hex(CENTRAL)
                .expect("CENTRAL is a 32-byte hex address"),
            responder_address: MidnightAddress::from_hex(RESPONDER)
                .expect("RESPONDER is a 32-byte hex address"),
            publisher: PublisherConfig {
                funding_seed: "ab".repeat(32).into(),
                indexer_ws_url: "ws://127.0.0.1:1/api/v3/graphql/ws".parse().unwrap(),
                ..Default::default()
            },
            rpc: Default::default(),
            indexer: Default::default(),
        };

        let error = RecoveringMidnightPublisher::start(
            &config,
            Arc::new(NoopPublisherTelemetry),
            ScriptedAwaiter::new(&[]),
            None,
        )
        .err()
        .expect("an ftp node_url is refused before any connection attempt");
        assert!(format!("{error:#}").contains("node_url"), "{error:#}");
    }

    #[tokio::test]
    async fn unsupported_network_connect_failure_stops_retrying_and_fails_terminally() {
        let attempts = Arc::new(AtomicUsize::new(0));
        let calls = attempts.clone();
        tokio::time::pause();
        let recovering = RecoveringMidnightPublisher::spawn(move || {
            calls.fetch_add(1, Ordering::SeqCst);
            async {
                let err = anyhow::Error::new(crate::types::UnsupportedNetwork("devnet-v99".into()))
                    .context("the midnight node reported an unknown network");
                Err(classify_connect_error(err))
            }
        });
        tokio::task::yield_now().await;
        assert_eq!(attempts.load(Ordering::SeqCst), 1);

        let error = recovering
            .publish_signature(&respond_action())
            .await
            .expect_err("unsupported network must fail publish");
        assert!(
            !is_retryable(&error),
            "unsupported network must be terminal: {error:#}"
        );
        assert!(format!("{error:#}").contains("devnet-v99"), "{error:#}");

        tokio::time::sleep(Duration::from_secs(120)).await;
        tokio::task::yield_now().await;
        assert_eq!(
            attempts.load(Ordering::SeqCst),
            1,
            "unsupported network must not retry in background"
        );
    }

    #[test]
    fn start_rejects_missing_prover_artifacts_synchronously() {
        let missing_dir = std::env::temp_dir().join(format!(
            "signet-missing-midnight-artifacts-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&missing_dir);

        let config = MidnightConfig {
            // Unreachable port proves start() fails before dialing RPC.
            node_url: "http://127.0.0.1:1".parse().unwrap(),
            central_address: MidnightAddress::from_hex(CENTRAL)
                .expect("CENTRAL is a 32-byte hex address"),
            responder_address: MidnightAddress::from_hex(RESPONDER)
                .expect("RESPONDER is a 32-byte hex address"),
            publisher: PublisherConfig {
                funding_seed: "ab".repeat(32).into(),
                indexer_ws_url: "ws://127.0.0.1:1/api/v3/graphql/ws".parse().unwrap(),
                contract_artifacts_dir: missing_dir.clone(),
                zk_params_dir: missing_dir,
                ..Default::default()
            },
            rpc: Default::default(),
            indexer: Default::default(),
        };

        let error = RecoveringMidnightPublisher::start(
            &config,
            Arc::new(NoopPublisherTelemetry),
            ScriptedAwaiter::new(&[]),
            None,
        )
        .err()
        .expect("missing prover artifacts must fail start() synchronously");
        assert!(
            format!("{error:#}").contains("packaged contract artifact"),
            "{error:#}"
        );
    }
}
