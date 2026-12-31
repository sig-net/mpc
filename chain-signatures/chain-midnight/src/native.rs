//! Builds, proves, pays for and posts respond intents in process.
//!
//! The call comes from `minocrab-publisher`, which writes the respond call's transcript
//! and proves it under the responder's packaged keys with zkir v3. The fee is a second
//! intent spending the funding wallet's DUST, proven with the ledger's own zkir v2
//! prover. Both halves are sealed separately and merged, the way the Midnight wallet
//! SDK finalizes a balanced transaction.
//!
//! A submit has one budget, `PublisherConfig::submit_timeout`, from the first wait to
//! the finalized landing.

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use midnight_base_crypto::data_provider::{BASE_URL, FetchMode, MidnightDataProvider, OutputMode};
use midnight_base_crypto::hash::HashOutput;
use midnight_base_crypto::time::Timestamp;
use midnight_coin_structure::contract::ContractAddress;
use midnight_ledger_v9::dust::{DUST_EXPECTED_FILES, DustNullifier, DustResolver};
use midnight_ledger_v9::structure::LedgerParameters;
use midnight_onchain_runtime::cost_model::INITIAL_COST_MODEL;
use midnight_onchain_state::state::ContractState;
use midnight_storage::DefaultDB;
use minocrab_publisher::intent::{PreimageIntent, build_intent, preimage_tx};
use minocrab_publisher::{Deployment, InProcessProver, ManagedDir, SignerResolver};
use rand::rngs::StdRng;
use rand::{Rng as _, SeedableRng as _};
use tokio::time::Instant;
use tokio_util::task::AbortOnDropHandle;

use crate::funding::{FeePayer, SealedTx, UnprovenTx, dust_deficit};
use crate::intent::{IntentRequest, RespondCircuit, Submitted};
use crate::landing_watch::{WatchEnd, watch_landing};
use crate::publisher::IntentClient;
use crate::rpc::submit::{SubmitChain, SubmitRefusal};
use crate::submit_error::{SubmitError, WalletReport};
use crate::types::{BlockHash, LedgerTxHash, NetworkId};

/// The respond intent's segment; the fee intent takes the next free one.
const RESPOND_SEGMENT: u16 = 1;
/// How long the fee intent, and so the whole transaction, stays includable.
const FEE_TTL: Duration = Duration::from_secs(180);
/// A fee intent shorter-lived than this is not worth submitting.
const MIN_FEE_TTL: Duration = Duration::from_secs(30);
/// Kept free of the DUST wait: proving, pricing and the landing need it.
const WORK_RESERVE: Duration = Duration::from_secs(120);
/// How long past its TTL a landed transaction may take to finalize.
const FINALITY_SLACK: Duration = Duration::from_secs(60);
/// How long after a submit went unanswered the transaction is first sent again. Each
/// further unanswered attempt doubles the wait, up to `MAX_RESEND_DELAY`, so a node
/// shedding load is not asked again at a fixed pace.
const RESEND_DELAY: Duration = Duration::from_secs(6);
const MAX_RESEND_DELAY: Duration = Duration::from_secs(60);

/// What a submit spent before it asked the wallet to pay, for its log line.
struct SubmitTimings {
    started: Instant,
    wallet_wait: Duration,
    prove_respond: Duration,
}

/// The packaged contract keys and the parameters every proof needs.
pub(crate) struct Provers {
    managed: ManagedDir,
    contract: SignerResolver,
    params: MidnightDataProvider,
    dust: DustResolver,
}

impl Provers {
    /// `artifacts` holds `keys/<circuit>.{prover,verifier}` and `zkir/<circuit>.bzkir`;
    /// `zk_params` holds the KZG parameters and the DUST spend keys, and missing
    /// files are fetched into it and checked against the ledger's pinned hashes.
    pub(crate) fn new(
        artifacts: impl Into<std::path::PathBuf>,
        zk_params: impl Into<std::path::PathBuf>,
    ) -> anyhow::Result<Self> {
        let zk_params = zk_params.into();
        // Built directly: `MidnightDataProvider::new` resolves a cache directory from
        // HOME, XDG_CACHE_HOME or MIDNIGHT_PP and fails when none is set, and the node
        // replaces that directory with `zk_params` anyway.
        let provider = |expected: Vec<_>| MidnightDataProvider {
            fetch_mode: FetchMode::OnDemand,
            base_url: BASE_URL.clone(),
            output_mode: OutputMode::Log,
            expected_data: expected,
            dir: zk_params.clone(),
        };
        let managed = ManagedDir::new(artifacts);
        for circuit in ["respond", "respondBidirectional"] {
            for path in [
                managed.prover_key_path(circuit),
                managed.verifier_key_path(circuit),
                managed.ir_path(circuit),
            ] {
                anyhow::ensure!(
                    path.is_file(),
                    "midnight publisher: the packaged contract artifact {} is missing",
                    path.display()
                );
            }
        }
        Ok(Self {
            contract: SignerResolver::new(managed.clone()),
            managed,
            params: provider(vec![]),
            dust: DustResolver(provider(DUST_EXPECTED_FILES.to_vec())),
        })
    }
}

pub(crate) struct NativeIntentClient<W, C> {
    chain: Arc<C>,
    wallet: W,
    provers: Arc<Provers>,
    network_id: NetworkId,
    submit_timeout: Duration,
}

impl<W: FeePayer, C: SubmitChain + 'static> NativeIntentClient<W, C> {
    pub(crate) fn new(
        chain: Arc<C>,
        wallet: W,
        provers: Arc<Provers>,
        network_id: NetworkId,
        submit_timeout: Duration,
    ) -> Self {
        Self {
            chain,
            wallet,
            provers,
            network_id,
            submit_timeout,
        }
    }

    fn build_intent(&self, request: &IntentRequest) -> Result<Vec<u8>, SubmitError> {
        let state: ContractState<DefaultDB> = midnight_serialize::tagged_deserialize(
            &mut &request.contract_state[..],
        )
        .map_err(|error| SubmitError::Internal(format!("contractState did not decode: {error}")))?;
        let parameters: LedgerParameters =
            midnight_serialize::tagged_deserialize(&mut &request.ledger_parameters[..]).map_err(
                |error| SubmitError::Internal(format!("ledgerParameters did not decode: {error}")),
            )?;
        let circuit = request.circuit.name();
        let packaged = self
            .provers
            .managed
            .verifier_key_hash(circuit)
            .map_err(|error| SubmitError::ContractMismatch(error.to_string()))?;
        let deployment = Deployment::new(
            ContractAddress(HashOutput(*request.contract_address.as_bytes())),
            [(circuit.to_string(), packaged)],
        );
        deployment
            .check_deployed(&state)
            .map_err(|error| SubmitError::DeployMismatch(error.to_string()))?;

        let call = match &request.circuit {
            RespondCircuit::Respond => minocrab_publisher::respond::<DefaultDB>(
                &deployment,
                &request.request_id,
                &request.signature,
            ),
            RespondCircuit::RespondBidirectional(attestation) => {
                minocrab_publisher::respond_bidirectional::<DefaultDB>(
                    &deployment,
                    &request.request_id,
                    attestation,
                    &request.signature,
                )
            }
        }
        .map_err(|error| SubmitError::BadRequest(error.to_string()))?;

        let mut rng = StdRng::from_entropy();
        let prototype = call
            .prototype(&state.data, &parameters, rng.r#gen())
            .map_err(|error| SubmitError::Internal(error.to_string()))?;
        let intent = build_intent(
            &mut rng,
            vec![prototype],
            Timestamp::from_secs(request.ttl_seconds),
        );
        let mut bytes = Vec::new();
        midnight_serialize::tagged_serialize(&intent, &mut bytes)
            .map_err(|error| SubmitError::Internal(format!("serializing the intent: {error}")))?;
        Ok(bytes)
    }

    /// Submits the given intent to the wallet, proving and paying for it as necessary.
    /// Returns a `Submitted` result if successful, or a `SubmitError` otherwise.
    async fn submit_intent(&self, intent: &[u8]) -> Result<Submitted, SubmitError> {
        let deadline = Instant::now() + self.submit_timeout;
        let intent: PreimageIntent<DefaultDB> =
            midnight_serialize::tagged_deserialize(&mut &intent[..]).map_err(|error| {
                SubmitError::BadRequest(format!("the intent did not decode: {error}"))
            })?;

        let started = Instant::now();
        self.wallet
            .ready_by(deadline.checked_sub(WORK_RESERVE).unwrap_or(deadline))
            .await?;
        let wallet_wait = started.elapsed();

        let stage = Instant::now();
        let base = self.prove_respond(intent, deadline).await?;
        let prove_respond = stage.elapsed();
        let before = SubmitTimings {
            started,
            wallet_wait,
            prove_respond,
        };
        self.pay_for(&base, deadline, before).await
    }

    /// Pays for the proven respond `base` and posts it.
    async fn pay_for(
        &self,
        base: &SealedTx,
        deadline: Instant,
        before: SubmitTimings,
    ) -> Result<Submitted, SubmitError> {
        let head = self.chain.finalized_head().await.map_err(node)?;
        let parameters: LedgerParameters = midnight_serialize::tagged_deserialize(
            &mut &self.chain.ledger_parameters(&head).await.map_err(node)?[..],
        )
        .map_err(|error| {
            SubmitError::Internal(format!("ledger parameters did not decode: {error}"))
        })?;
        let head_number = self.chain.block_number(&head).await.map_err(node)?;
        let ctime = self.fee_ctime_at(&head, deadline).await?;

        let wall = mpc_utils::time::current_unix_timestamp();
        let remaining = deadline.saturating_duration_since(Instant::now());
        let fee_ttl = fee_ttl(remaining).ok_or_else(|| {
            SubmitError::ProvingTimeout(format!(
                "{remaining:?} of the submit budget is left, too little to land a transaction; \
                 nothing was posted"
            ))
        })?;
        let ttl = Timestamp::from_secs(wall + fee_ttl.as_secs());

        let stage = Instant::now();
        let plan = self.wallet.plan(
            base,
            &parameters,
            ctime,
            ttl,
            self.network_id.as_str(),
            &mut StdRng::from_entropy(),
        );
        let plan = plan?;
        let price_fee = stage.elapsed();
        let fee_tx = plan.tx;
        let stage = Instant::now();
        let fee_sealed = self.prove_fee(fee_tx, deadline).await?;
        let prove_fee = stage.elapsed();
        let (bytes, tx_hash) = paid_transaction(base, &fee_sealed, &parameters)?;

        tracing::info!(
            fee = plan.fee,
            tx_hash = %tx_hash,
            wallet_wait = ?before.wallet_wait,
            prove_respond = ?before.prove_respond,
            ?price_fee,
            ?prove_fee,
            before_post = ?before.started.elapsed(),
            "midnight: posting respond"
        );
        let tx_id = self
            .post(&bytes, tx_hash, &plan.spent, head_number, ttl, deadline)
            .await?;
        Ok(Submitted {
            tx_id,
            dust_balance: plan.available,
        })
    }

    /// The fee's `ctime` at `head`, once the replay has caught up with what the
    /// indexer reports; see [`fee_ctime`].
    async fn fee_ctime_at(
        &self,
        head: &BlockHash,
        deadline: Instant,
    ) -> Result<Timestamp, SubmitError> {
        let head_time = self.chain.block_time(head).await.map_err(node)?;
        let indexed_time = self.wallet.indexed_time().await?;
        // Events indexed up to `indexed_time` may still be on their way to the replay.
        self.wallet
            .ready_by(deadline.checked_sub(WORK_RESERVE).unwrap_or(deadline))
            .await?;
        Ok(fee_ctime(head_time, indexed_time, self.wallet.sync_time()))
    }

    /// The respond call proven under the packaged contract keys (zkir v3).
    async fn prove_respond(
        &self,
        intent: PreimageIntent<DefaultDB>,
        deadline: Instant,
    ) -> Result<SealedTx, SubmitError> {
        let respond = preimage_tx(self.network_id.as_str(), RESPOND_SEGMENT, intent);
        let provers = self.provers.clone();
        let proven = prove_blocking(deadline, move || async move {
            let prover = InProcessProver {
                rng: StdRng::from_entropy(),
                resolver: &provers.contract,
                params: &provers.params,
            };
            respond.prove(prover, &INITIAL_COST_MODEL).await
        })
        .await?;
        Ok(proven.seal(StdRng::from_entropy()))
    }

    /// The fee transaction's DUST spends proven under the ledger's spend keys (zkir v2).
    async fn prove_fee(
        &self,
        fee_tx: UnprovenTx,
        deadline: Instant,
    ) -> Result<SealedTx, SubmitError> {
        let provers = self.provers.clone();
        let proven = prove_blocking(deadline, move || async move {
            let prover = midnight_zkir::LocalProvingProvider {
                rng: StdRng::from_entropy(),
                resolver: &provers.dust,
                params: &provers.params,
            };
            fee_tx.prove(prover, &INITIAL_COST_MODEL).await
        })
        .await?;
        Ok(proven.seal(StdRng::from_entropy()))
    }
}

pub(crate) use post::PaidConflict;

mod post {
    use super::*;

    /// Proof token whose private field is constructible only in this module
    /// ([`NativeIntentClient::post`]), after a fee was planned and reserved,
    /// so no pre-payment failure can produce [`SubmitError::StateConflict`]
    /// (and therefore [`WalletReport::Strike`]).
    #[derive(Debug)]
    pub(crate) struct PaidConflict {
        _private: (),
    }

    impl PaidConflict {
        #[cfg(test)]
        pub(crate) const fn for_test() -> Self {
            Self { _private: () }
        }
    }

    impl<W: FeePayer, C: SubmitChain + 'static> NativeIntentClient<W, C> {
        /// Posts a paid transaction and waits for it: the UTXOs it spends stay
        /// reserved until it lands, the node refuses the first submit, its runtime
        /// cannot carry the call, it could not be sent, a finalized block past its
        /// TTL does not hold it, or the budget ends the wait, never before a minute
        /// past its TTL.
        /// The deadline's ambiguous exit finds that reservation expired — the fee's
        /// TTL leaves the budget that slack — so the retry may plan the same UTXOs,
        /// and if this transaction landed after all, the node refuses that spend.
        /// A read verdict or a throttle ending `post` earlier holds the reservation:
        /// the retry plans other UTXOs, or stops at a busy wallet until they expire.
        /// Only here can [`SubmitError::StateConflict`] be constructed, so
        /// [`report_submit`] strikes the restored wallet solely after payment.
        pub(super) async fn post(
            &self,
            bytes: &[u8],
            tx_hash: LedgerTxHash,
            spent: &[DustNullifier],
            after: u64,
            ttl: Timestamp,
            deadline: Instant,
        ) -> Result<LedgerTxHash, SubmitError> {
            self.wallet.reserve(
                spent,
                Timestamp::from_secs(ttl.to_secs() + FINALITY_SLACK.as_secs()),
            );
            let started = Instant::now();
            let unanswered = match self.chain.submit(bytes).await {
                Ok(()) => false,
                Err(SubmitRefusal::Refused(reason)) => {
                    // TODO: exonerate refusals of the wallet's own just-reserved
                    // nullifiers (a late landing, not a stale snapshot); ship a
                    // cycle regression test with it (safe to defer: a drop takes
                    // three of these in a row, and only costs a replay).
                    self.wallet.release(spent);
                    return Err(SubmitError::StateConflict(
                        PaidConflict { _private: () },
                        format!("the node refused the transaction: {reason}; nothing was posted"),
                    ));
                }
                Err(SubmitRefusal::Unsent(error)) => {
                    self.wallet.release(spent);
                    return Err(SubmitError::Node {
                        source: error
                            .context("the transaction could not be sent; nothing was posted"),
                    });
                }
                Err(SubmitRefusal::Mismatch(error)) => {
                    self.wallet.release(spent);
                    return Err(SubmitError::ContractMismatch(error.to_string()));
                }
                // A throttle status proves only that the client got a refusal, not that the node
                // never ran the call, so the reservation stays held as for `WatchEnd::ThrottledScan`.
                Err(SubmitRefusal::Throttled(source)) => {
                    return Err(throttled_submit(tx_hash, source));
                }
                Err(SubmitRefusal::Unanswered(error)) => {
                    tracing::warn!(
                        error = %format_args!("{error:#}"),
                        tx_hash = %tx_hash,
                        "midnight: submit unanswered; sending it again while watching for the \
                         transaction"
                    );
                    true
                }
            };
            let submitted = started.elapsed();
            // Ends with the wait, so a resend held up by the node never delays the scan.
            // TODO: abort-and-await the resend before returning if an exit must also
            // quiesce the task; an RPC already in flight cannot be recalled, and the
            // same-intent resend is idempotent either way.
            let _resending = unanswered.then(|| {
                AbortOnDropHandle::new(tokio::spawn(resend(
                    self.chain.clone(),
                    bytes.to_vec(),
                    tx_hash,
                )))
            });
            let end = watch_landing(self.chain.as_ref(), tx_hash, after, ttl, deadline).await;

            let landed = match &end {
                WatchEnd::Landed(landing) => Some(landing),
                WatchEnd::Expired
                | WatchEnd::Budget
                | WatchEnd::TerminalRead(_)
                | WatchEnd::ThrottledScan(_) => None,
            };
            tracing::info!(
                tx_hash = %tx_hash,
                ?submitted,
                settled = ?started.elapsed(),
                ?landed,
                outcome = %end,
                "midnight: respond settled"
            );
            match end {
                // The respond's only transcript and the DUST spends are guaranteed, which
                // a partial success commits and readers read; the reservation ends when
                // the replay sees the spends.
                WatchEnd::Landed(_) => Ok(tx_hash),
                WatchEnd::Expired => {
                    self.wallet.release(spent);
                    // Expiry strikes with the refusal: after an unanswered first
                    // submit, `resend` only logs the node's refusal, so a stale spend
                    // surfaces here as `WatchEnd::Expired`.
                    Err(SubmitError::StateConflict(
                        PaidConflict { _private: () },
                        format!("transaction {tx_hash} expired without landing"),
                    ))
                }
                WatchEnd::Budget => Err(SubmitError::Ambiguous(format!(
                    "transaction {tx_hash} was not seen finalized within the submit budget; it may \
                     still land, and a later publisher retry may post the response again"
                ))),
                WatchEnd::TerminalRead(error) => Err(SubmitError::ReadRefused { source: error }),
                // TODO: the escape lands before the first resend rung, so an
                // unanswered submit is never resent, the retry should scan for
                // the unobserved submit before paying again.
                WatchEnd::ThrottledScan(error) => Err(SubmitError::Node { source: error }),
            }
        }
    }
}

#[async_trait]
impl<W, C> IntentClient for NativeIntentClient<W, C>
where
    W: FeePayer + 'static,
    C: SubmitChain + 'static,
{
    async fn build(&self, request: &IntentRequest) -> anyhow::Result<Vec<u8>> {
        self.build_intent(request)
            .map_err(SubmitError::into_publish_error)
    }

    /// Tells the wallet how the submit ended via [`WalletReport`]: a landing
    /// clears strikes, an unsynced/busy wallet or throttled node exit leaves
    /// replay untouched, a post-payment `state_conflict` strikes the restored
    /// state, sustained `wallet_unfunded`/`internal` failures drop a stuck
    /// checkpoint once, and remaining failures restart replay from the latest
    /// checkpoint.
    async fn submit(&self, intent: &[u8]) -> anyhow::Result<Submitted> {
        let submitted = self.submit_intent(intent).await;
        report_submit(&self.wallet, &submitted);
        submitted.map_err(SubmitError::into_publish_error)
    }
}

/// Reports the result of a submit to the wallet, updating its state accordingly.
fn report_submit<W: FeePayer>(wallet: &W, submitted: &Result<Submitted, SubmitError>) {
    let report = match submitted {
        Ok(_) => WalletReport::Landed,
        Err(error) => error.wallet_report(),
    };
    match report {
        WalletReport::Landed => wallet.landed(),
        WalletReport::Strike => wallet.struck(),
        WalletReport::RestartReplay => wallet.failed(),
        WalletReport::Stuck => wallet.stuck(),
        WalletReport::None => {}
    }
}

/// The fee's `ctime`. The spend proves against the replayed state's DUST roots,
/// which the chain looks up by `ctime`, so it names a time the replay has seen: no
/// later than the finalized head or the newest block the indexer has indexed, and
/// no earlier than the newest replayed event. The replay is checked caught up after
/// the indexer answers, up to the newest event id the indexer names right after it.
/// An event the subscription has not delivered can still leave the roots stale when
/// the indexer names none in time, or when a subscription opened since serves an
/// indexer that has not stored it yet; the node then refuses the spend and the publish
/// retries.
fn fee_ctime(head_time: Timestamp, indexed_time: Timestamp, sync_time: Timestamp) -> Timestamp {
    head_time.min(indexed_time).max(sync_time)
}

/// The respond merged with its proven fee, serialized, and its ledger hash. The plan
/// priced the fee over a mock proof, so the real one is checked to still pay.
fn paid_transaction(
    base: &SealedTx,
    fee: &SealedTx,
    parameters: &LedgerParameters,
) -> Result<(Vec<u8>, LedgerTxHash), SubmitError> {
    let transaction = base
        .merge(fee)
        .map_err(|error| SubmitError::Internal(format!("merging the fee: {error:?}")))?;
    let owed = transaction
        .fees(parameters, false)
        .map_err(|error| SubmitError::Internal(format!("pricing the transaction: {error:?}")))?;
    let short = dust_deficit(&transaction, owed)?;
    if short > 0 {
        return Err(SubmitError::Internal(format!(
            "the proven transaction is {short} SPECKS short of its fee; nothing was posted"
        )));
    }
    let mut bytes = Vec::new();
    midnight_serialize::tagged_serialize(&transaction, &mut bytes)
        .map_err(|error| SubmitError::Internal(format!("serializing the transaction: {error}")))?;
    Ok((
        bytes,
        LedgerTxHash::from_bytes(transaction.transaction_hash().0.0),
    ))
}

/// How long the fee intent stays includable with `remaining` of the budget left:
/// enough of it must remain to see the transaction finalized past its TTL.
fn fee_ttl(remaining: Duration) -> Option<Duration> {
    Some(FEE_TTL.min(remaining.saturating_sub(FINALITY_SLACK))).filter(|ttl| *ttl >= MIN_FEE_TTL)
}

/// Runs a proof on the blocking pool: proving holds a core for seconds, and the
/// zkir provers do their own file reads.
async fn prove_blocking<T, E, F, Fut>(deadline: Instant, job: F) -> Result<T, SubmitError>
where
    T: Send + 'static,
    E: std::fmt::Debug + Send + 'static,
    F: FnOnce() -> Fut + Send + 'static,
    Fut: std::future::Future<Output = Result<T, E>>,
{
    let handle = tokio::runtime::Handle::current();
    let proving = tokio::task::spawn_blocking(move || handle.block_on(job()));
    match tokio::time::timeout_at(deadline, proving).await {
        Err(_) => Err(SubmitError::ProvingTimeout(
            "proving outlasted the submit budget; nothing was posted".to_string(),
        )),
        Ok(Err(join)) => Err(SubmitError::Internal(format!(
            "the proving task failed: {join}"
        ))),
        Ok(Ok(Err(error))) => Err(SubmitError::Internal(format!("proving failed: {error:?}"))),
        Ok(Ok(Ok(proven))) => Ok(proven),
    }
}

/// Sends a transaction whose submit went unanswered again, `RESEND_DELAY` later and
/// then at doubling intervals, until a node answers one. A throttle backs off like a
/// non-answer: the first submit may already be in the pool. The ledger applies an intent
/// once, so a resend cannot post it twice, and a refusal may be the transaction already
/// in a block, so only the landing scan decides the outcome.
async fn resend<C: SubmitChain>(chain: Arc<C>, transaction: Vec<u8>, tx_hash: LedgerTxHash) {
    let mut delay = RESEND_DELAY;
    loop {
        tokio::time::sleep(delay).await;
        match chain.submit(&transaction).await {
            Ok(()) => {
                tracing::info!(
                    tx_hash = %tx_hash,
                    "midnight: the node took the resent respond transaction"
                );
                return;
            }
            Err(SubmitRefusal::Refused(reason)) => {
                tracing::info!(
                    tx_hash = %tx_hash,
                    %reason,
                    "midnight: the node refused the resent respond transaction; watching for it"
                );
                return;
            }
            Err(SubmitRefusal::Mismatch(error)) => {
                tracing::warn!(
                    error = %format_args!("{error:#}"),
                    tx_hash = %tx_hash,
                    "midnight: the node cannot carry the resent respond transaction; watching \
                     for it"
                );
                return;
            }
            Err(
                SubmitRefusal::Unanswered(error)
                | SubmitRefusal::Unsent(error)
                | SubmitRefusal::Throttled(error),
            ) => {
                if let Some(count) = mpc_utils::throttle::check("midnight:resend-unanswered") {
                    tracing::warn!(
                        count,
                        error = %format_args!("{error:#}"),
                        tx_hash = %tx_hash,
                        "midnight: resent respond transactions went unanswered"
                    );
                }
                delay = (delay * 2).min(MAX_RESEND_DELAY);
            }
        }
    }
}

fn node(error: anyhow::Error) -> SubmitError {
    SubmitError::Node { source: error }
}

/// The throttled-submit exit, logged by transaction so the posting log does not dead-end.
fn throttled_submit(tx_hash: LedgerTxHash, source: anyhow::Error) -> SubmitError {
    tracing::warn!(
        tx_hash = %tx_hash,
        error = %format_args!("{source:#}"),
        "midnight: the node throttled the submit; retrying through the shared gate"
    );
    node(source)
}

#[cfg(test)]
pub(crate) mod tests {
    use crate::MidnightAddress;
    use std::collections::VecDeque;
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

    use http::StatusCode;
    use midnight_ledger_v9::structure::{
        ContractAction, ContractCall, INITIAL_PARAMETERS, Intent, ProofPreimageMarker, Signature,
    };
    use midnight_transient_crypto::commitment::PedersenRandomness;
    use mpc_chain_integration_core::utils::retry::{RpcFailure, SharedBackoff, is_retryable};

    use super::*;
    use crate::chain_mock::scan_read_rejected;
    use crate::emissions::{Emission, EmissionKind, MISC_PAYLOAD_LEN, emissions_of_call};
    use crate::funding::tests::{base, funded_key, replayed};
    use crate::funding::{FeePlan, plan_fee};
    use crate::landing_watch::LANDING_POLL;
    use crate::rpc::publisher::PinnedReads;
    use crate::rpc::submit::Landing;
    use crate::submit_error::refusal_code;
    use crate::test_utils::{EventRecorder, RecordedFields, rejected_http};
    use minocrab_publisher::{Attestation, EcdsaSignature};

    /// The responder's initial state with the package's verifier keys
    /// (`midnight-devtools`' `gen:initial-state`).
    const RESPONDER_STATE: &[u8] = include_bytes!("../fixtures/initial-responder-state.mn");
    const RESPONDER: &str = "5555555555555555555555555555555555555555555555555555555555555555";
    const REQUEST_ID: &str = "abf32e141d471192a834779b0a8960aa05a7f94534564f477420eef80f588c48";
    const TTL: u64 = 1_800_000_000;
    const TX_HASH: [u8; 32] = [0x7a; 32];

    type ChainIntent = Intent<Signature, ProofPreimageMarker, PedersenRandomness, DefaultDB>;

    /// How a submit's end was reported to the wallet.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum Report {
        Failed,
        Struck,
        Stuck,
    }

    /// A wallet that records reservations; the build and post paths never plan.
    #[derive(Default)]
    pub(super) struct RecordingWallet {
        reserved: Mutex<Vec<Vec<DustNullifier>>>,
        reserved_until: Mutex<Vec<Timestamp>>,
        released: Mutex<Vec<Vec<DustNullifier>>>,
        waited_until: Mutex<Vec<Instant>>,
        sync_secs: AtomicU64,
        indexed_secs: u64,
        /// Where the replay stands once `ready_by` has waited for it, if it moves.
        caught_up_secs: Option<u64>,
        reports: Mutex<Vec<Report>>,
        landings: AtomicU64,
    }

    impl FeePayer for RecordingWallet {
        async fn ready_by(&self, deadline: Instant) -> Result<(), SubmitError> {
            self.waited_until.lock().unwrap().push(deadline);
            if let Some(secs) = self.caught_up_secs {
                self.sync_secs.store(secs, Ordering::SeqCst);
            }
            Ok(())
        }

        fn sync_time(&self) -> Timestamp {
            Timestamp::from_secs(self.sync_secs.load(Ordering::SeqCst))
        }

        async fn indexed_time(&self) -> Result<Timestamp, SubmitError> {
            Ok(Timestamp::from_secs(self.indexed_secs))
        }

        fn plan(
            &self,
            _base: &SealedTx,
            _parameters: &LedgerParameters,
            _ctime: Timestamp,
            _ttl: Timestamp,
            _network_id: &str,
            _rng: &mut StdRng,
        ) -> Result<FeePlan, SubmitError> {
            unimplemented!("no test prices a fee")
        }

        fn reserve(&self, spent: &[DustNullifier], until: Timestamp) {
            self.reserved.lock().unwrap().push(spent.to_vec());
            self.reserved_until.lock().unwrap().push(until);
        }

        fn release(&self, spent: &[DustNullifier]) {
            self.released.lock().unwrap().push(spent.to_vec());
        }

        fn failed(&self) {
            self.reports.lock().unwrap().push(Report::Failed);
        }

        fn struck(&self) {
            self.reports.lock().unwrap().push(Report::Struck);
        }

        fn stuck(&self) {
            self.reports.lock().unwrap().push(Report::Stuck);
        }

        fn landed(&self) {
            self.landings.fetch_add(1, Ordering::SeqCst);
        }
    }

    /// A chain whose finalized head moves `step` blocks (one by default) per ask, from
    /// `head` up to `last`, with blocks six seconds apart from time 1000.
    // TODO: retire onto `crate::chain_mock::ScriptedChain` when the native tests
    // relocate, so one mock serves every scan suite.
    pub(super) struct ScriptedChain {
        head: Mutex<u64>,
        last: u64,
        step: u64,
        /// The blocks each head read asked about, by method.
        number_reads: Mutex<Vec<u64>>,
        time_reads: Mutex<Vec<u64>>,
        hash_lookups: Mutex<Vec<u64>>,
        /// What each submit answers, in turn; past the last, the node takes it.
        submit: Mutex<VecDeque<SubmitRefusal>>,
        /// When each submit was sent.
        submitted: Mutex<Vec<Instant>>,
        landing: Option<(u64, Landing)>,
        landing_reads: Mutex<VecDeque<u64>>,
        /// When set, the landing read at that height fails once with this error.
        failing_read: Mutex<Option<(u64, anyhow::Error)>>,
        /// When set, every landing read fails with this HTTP status.
        throttling: Mutex<Option<u16>>,
        /// When set, `finalized_head` fails once with this error.
        failing_head: Mutex<Option<anyhow::Error>>,
        /// When set, `ledger_parameters` fails once with this error.
        failing_parameters: Mutex<Option<anyhow::Error>>,
        /// A block whose first time read fails.
        failing_time: Mutex<Option<u64>>,
    }

    impl ScriptedChain {
        pub(super) fn new(head: u64, last: u64, landing: Option<(u64, Landing)>) -> Self {
            Self {
                head: Mutex::new(head),
                last,
                step: 1,
                number_reads: Mutex::new(Vec::new()),
                time_reads: Mutex::new(Vec::new()),
                hash_lookups: Mutex::new(Vec::new()),
                submit: Mutex::new(VecDeque::new()),
                submitted: Mutex::new(Vec::new()),
                landing,
                landing_reads: Mutex::new(VecDeque::new()),
                failing_read: Mutex::new(None),
                throttling: Mutex::new(None),
                failing_head: Mutex::new(None),
                failing_parameters: Mutex::new(None),
                failing_time: Mutex::new(None),
            }
        }

        fn stepping(mut self, step: u64) -> Self {
            self.step = step;
            self
        }

        fn failing_once_at(self, number: u64) -> Self {
            self.failing_read_with(
                number,
                anyhow::anyhow!("the node dropped the read of block {number}"),
            )
        }

        fn failing_read_with(self, number: u64, error: anyhow::Error) -> Self {
            *self.failing_read.lock().unwrap() = Some((number, error));
            self
        }

        fn throttling_every_read(self, status: u16) -> Self {
            *self.throttling.lock().unwrap() = Some(status);
            self
        }

        fn failing_head_with(self, error: anyhow::Error) -> Self {
            *self.failing_head.lock().unwrap() = Some(error);
            self
        }

        fn failing_parameters_with(self, error: anyhow::Error) -> Self {
            *self.failing_parameters.lock().unwrap() = Some(error);
            self
        }

        fn failing_time_once_at(self, number: u64) -> Self {
            *self.failing_time.lock().unwrap() = Some(number);
            self
        }

        fn refusing(self, refusal: SubmitRefusal) -> Self {
            self.submit.lock().unwrap().push_back(refusal);
            self
        }

        fn submits(&self) -> Vec<Instant> {
            self.submitted.lock().unwrap().clone()
        }
    }

    fn block_hash(number: u64) -> BlockHash {
        let mut bytes = [0u8; 32];
        bytes[24..].copy_from_slice(&number.to_be_bytes());
        BlockHash::from_bytes(bytes)
    }

    fn block_number_of(hash: &BlockHash) -> u64 {
        u64::from_be_bytes(hash.as_bytes()[24..].try_into().unwrap())
    }

    #[async_trait]
    impl PinnedReads for ScriptedChain {
        async fn finalized_head(&self) -> anyhow::Result<BlockHash> {
            if let Some(error) = self.failing_head.lock().unwrap().take() {
                return Err(error);
            }
            let mut head = self.head.lock().unwrap();
            *head = (*head + self.step).min(self.last);
            Ok(block_hash(*head))
        }

        async fn contract_state(
            &self,
            _: &MidnightAddress,
            _: &BlockHash,
        ) -> anyhow::Result<Option<Vec<u8>>> {
            unimplemented!("the post path reads no contract state")
        }

        async fn ledger_parameters(&self, _: &BlockHash) -> anyhow::Result<Vec<u8>> {
            if let Some(error) = self.failing_parameters.lock().unwrap().take() {
                return Err(error);
            }
            Ok(ledger_parameters())
        }
    }

    #[async_trait]
    impl SubmitChain for ScriptedChain {
        async fn block_number(&self, at: &BlockHash) -> anyhow::Result<u64> {
            let number = block_number_of(at);
            self.number_reads.lock().unwrap().push(number);
            Ok(number)
        }

        async fn block_hash_at(&self, number: u64) -> anyhow::Result<Option<BlockHash>> {
            self.hash_lookups.lock().unwrap().push(number);
            Ok(Some(block_hash(number)))
        }

        async fn block_time(&self, at: &BlockHash) -> anyhow::Result<Timestamp> {
            let number = block_number_of(at);
            self.time_reads.lock().unwrap().push(number);
            let mut failing = self.failing_time.lock().unwrap();
            if *failing == Some(number) {
                *failing = None;
                anyhow::bail!("the node dropped the time read of block {number}");
            }
            Ok(Timestamp::from_secs(1000 + 6 * number))
        }

        async fn submit(&self, transaction: &[u8]) -> Result<(), SubmitRefusal> {
            assert_eq!(
                transaction, b"tx",
                "every submit sends the same transaction"
            );
            self.submitted.lock().unwrap().push(Instant::now());
            self.submit.lock().unwrap().pop_front().map_or(Ok(()), Err)
        }

        async fn landing(
            &self,
            at: &BlockHash,
            tx_hash: LedgerTxHash,
        ) -> anyhow::Result<Option<Landing>> {
            assert_eq!(tx_hash, LedgerTxHash::from_bytes(TX_HASH));
            let number = block_number_of(at);
            self.landing_reads.lock().unwrap().push_back(number);
            if let Some(status) = *self.throttling.lock().unwrap() {
                return Err(scan_read_rejected(status));
            }
            let mut failing = self.failing_read.lock().unwrap();
            if let Some((_, error)) = failing.take_if(|(at, _)| *at == number) {
                return Err(error);
            }
            Ok(self
                .landing
                .filter(|(at, _)| *at == number)
                .map(|(_, landing)| landing))
        }
    }

    /// A managed directory holding the verifier keys the fixture state carries, as
    /// `keys/<circuit>.verifier`.
    fn managed_dir(verifier: impl Fn(&str, Vec<u8>) -> Vec<u8>) -> tempfile::TempDir {
        let state: ContractState<DefaultDB> =
            midnight_serialize::tagged_deserialize(&mut &RESPONDER_STATE[..]).unwrap();
        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path();
        std::fs::create_dir_all(dir.join("keys")).unwrap();
        std::fs::create_dir_all(dir.join("zkir")).unwrap();
        for circuit in ["respond", "respondBidirectional"] {
            // Empty: a test that proves with them fails at the first one.
            std::fs::write(dir.join("keys").join(format!("{circuit}.prover")), b"").unwrap();
            std::fs::write(dir.join("zkir").join(format!("{circuit}.bzkir")), b"").unwrap();
        }
        for circuit in ["respond", "respondBidirectional"] {
            let op = state
                .operations
                .get(&circuit.as_bytes().into())
                .expect("the fixture carries every responder circuit");
            let mut bytes = Vec::new();
            midnight_serialize::tagged_serialize(op.v3.as_ref().unwrap(), &mut bytes).unwrap();
            std::fs::write(
                dir.join("keys").join(format!("{circuit}.verifier")),
                verifier(circuit, bytes),
            )
            .unwrap();
        }
        temp
    }

    /// A client over a managed directory that lives as long as the client: the
    /// build reads the verifier keys from it.
    struct TestClient {
        client: NativeIntentClient<RecordingWallet, ScriptedChain>,
        _dir: tempfile::TempDir,
    }

    impl std::ops::Deref for TestClient {
        type Target = NativeIntentClient<RecordingWallet, ScriptedChain>;

        fn deref(&self) -> &Self::Target {
            &self.client
        }
    }

    impl std::ops::DerefMut for TestClient {
        fn deref_mut(&mut self) -> &mut Self::Target {
            &mut self.client
        }
    }

    fn client_over(dir: tempfile::TempDir, chain: ScriptedChain) -> TestClient {
        TestClient {
            client: NativeIntentClient::new(
                Arc::new(chain),
                RecordingWallet::default(),
                Arc::new(Provers::new(dir.path(), dir.path()).unwrap()),
                NetworkId::Undeployed,
                Duration::from_secs(420),
            ),
            _dir: dir,
        }
    }

    fn client() -> TestClient {
        client_over(
            managed_dir(|_, bytes| bytes),
            ScriptedChain::new(0, 0, None),
        )
    }

    pub(crate) fn serialized_ledger_parameters() -> Vec<u8> {
        ledger_parameters()
    }

    /// Runs the real native builder (`ContractState` and `LedgerParameters`
    /// deserialization) and stubs `submit` after verifying the built preimage decodes.
    pub(crate) struct RealBuildStubSubmit {
        native: TestClient,
        submissions: AtomicUsize,
    }

    impl RealBuildStubSubmit {
        pub(crate) fn new() -> Arc<Self> {
            Arc::new(Self {
                native: client(),
                submissions: AtomicUsize::new(0),
            })
        }

        pub(crate) fn submissions(&self) -> usize {
            self.submissions.load(Ordering::SeqCst)
        }

        pub(crate) fn assert_wallet_untouched(&self) {
            assert!(
                self.native.wallet.reports.lock().unwrap().is_empty(),
                "build must not report to the funding wallet"
            );
            assert_eq!(
                self.native.wallet.landings.load(Ordering::SeqCst),
                0,
                "build must not notify a landing on the funding wallet"
            );
        }
    }

    #[async_trait]
    impl IntentClient for RealBuildStubSubmit {
        async fn build(&self, request: &IntentRequest) -> anyhow::Result<Vec<u8>> {
            self.native.build(request).await
        }

        async fn submit(&self, intent: &[u8]) -> anyhow::Result<Submitted> {
            let _: PreimageIntent<DefaultDB> =
                midnight_serialize::tagged_deserialize(&mut &intent[..])
                    .expect("real builder must produce a valid serialized PreimageIntent");
            self.submissions.fetch_add(1, Ordering::SeqCst);
            Ok(Submitted {
                tx_id: LedgerTxHash::from_bytes(TX_HASH),
                dust_balance: 0,
            })
        }
    }

    fn ledger_parameters() -> Vec<u8> {
        let mut bytes = Vec::new();
        midnight_serialize::tagged_serialize(&INITIAL_PARAMETERS, &mut bytes).unwrap();
        bytes
    }

    fn hex32(value: &str) -> [u8; 32] {
        hex::decode(format!("{value:0>64}"))
            .unwrap()
            .try_into()
            .unwrap()
    }

    pub(super) fn respond_request() -> IntentRequest {
        IntentRequest {
            circuit: RespondCircuit::Respond,
            contract_address: MidnightAddress::from_bytes(hex32(RESPONDER)),
            request_id: hex32(REQUEST_ID),
            signature: EcdsaSignature {
                big_r_x: [0x11; 32],
                big_r_y: [0x22; 32],
                s: [0x33; 32],
                recovery_id: 1,
            },
            contract_state: RESPONDER_STATE.to_vec(),
            ledger_parameters: ledger_parameters(),
            ttl_seconds: TTL,
        }
    }

    /// The compiled responder's own `respondBidirectional` event, captured by
    /// `midnight-devtools`' `gen:api-parity-vectors`, as a request.
    pub(super) fn bidirectional_request() -> IntentRequest {
        let fixtures: serde_json::Value =
            serde_json::from_str(include_str!("../fixtures/api-parity-vectors.json")).unwrap();
        let event = &fixtures["responseEvent"];
        let text = |value: &serde_json::Value| value.as_str().unwrap().to_string();
        let uint64 = |value: &serde_json::Value| text(value).parse::<u64>().unwrap();
        IntentRequest {
            circuit: RespondCircuit::RespondBidirectional(Attestation {
                block_height: uint64(&event["blockHeight"]),
                output_kind: event["outputKind"].as_u64().unwrap() as u8,
                serialized_output_length: uint64(&event["serializedOutputLength"]),
                output_hash: hex32(&text(&event["outputHash"])),
                digest: hex32(&text(&event["digest"])),
            }),
            request_id: hex32(&text(&event["requestId"])),
            signature: EcdsaSignature {
                big_r_x: hex32(&text(&event["signature"]["bigR"]["x"])),
                big_r_y: hex32(&text(&event["signature"]["bigR"]["y"])),
                s: hex32(&text(&event["signature"]["s"])),
                recovery_id: event["signature"]["recoveryId"].as_u64().unwrap() as u8,
            },
            ..respond_request()
        }
    }

    /// The one call the built intent carries, decoded as the ledger's own `Intent`.
    fn sole_call(bytes: &[u8]) -> ContractCall<ProofPreimageMarker, DefaultDB> {
        let intent: ChainIntent = midnight_serialize::tagged_deserialize(&mut &bytes[..]).unwrap();
        assert_eq!(intent.ttl, Timestamp::from_secs(TTL));
        let actions: Vec<_> = intent.actions.iter_deref().cloned().collect();
        assert_eq!(actions.len(), 1, "one contract call");
        let ContractAction::Call(call) = &actions[0] else {
            panic!("the single action must be a call");
        };
        assert_eq!(hex::encode(call.address.0.0), RESPONDER);
        assert!(call.guaranteed_transcript.is_some());
        assert!(call.fallible_transcript.is_none());
        (**call).clone()
    }

    #[test]
    fn a_respond_intent_emits_the_signature_the_request_carries() {
        let call = sole_call(&client().build_intent(&respond_request()).unwrap());
        assert_eq!(call.entry_point.0.as_slice(), b"respond");
        let mut payload = [0u8; MISC_PAYLOAD_LEN];
        hex::decode_to_slice(REQUEST_ID, &mut payload[0..32]).unwrap();
        payload[32..64].fill(0x11);
        payload[64..96].fill(0x22);
        payload[96..128].fill(0x33);
        payload[128] = 1;
        assert_eq!(
            emissions_of_call(&call).unwrap(),
            vec![Emission {
                kind: EmissionKind::SignatureResponded,
                payload,
            }]
        );
    }

    #[test]
    fn a_bidirectional_intent_emits_the_payload_the_compiled_contract_emits() {
        // The compiled responder's own emission for this event, captured by
        // `midnight-devtools`' `gen:api-parity-vectors`.
        let fixtures: serde_json::Value =
            serde_json::from_str(include_str!("../fixtures/api-parity-vectors.json")).unwrap();
        let event = &fixtures["responseEvent"];
        let text = |value: &serde_json::Value| value.as_str().unwrap().to_string();
        let request = bidirectional_request();
        let call = sole_call(&client().build_intent(&request).unwrap());
        assert_eq!(call.entry_point.0.as_slice(), b"respondBidirectional");
        let payload: [u8; MISC_PAYLOAD_LEN] = hex::decode(text(&event["payload"]))
            .unwrap()
            .try_into()
            .unwrap();
        assert_eq!(
            emissions_of_call(&call).unwrap(),
            vec![Emission {
                kind: EmissionKind::RespondBidirectional,
                payload,
            }]
        );
    }

    #[tokio::test]
    async fn a_contract_the_artifacts_do_not_prove_for_is_awaited_not_refused() {
        // The packaged respond key is another circuit's, so the deployed one differs:
        // an on-chain upgrade may still be landing, so the publish retries rather
        // than paying a failover that hits the same mismatch everywhere.
        let dir = managed_dir(|circuit, bytes| {
            if circuit == "respond" {
                let mut tampered = bytes;
                let last = tampered.len() - 1;
                tampered[last] ^= 1;
                tampered
            } else {
                bytes
            }
        });
        let client = client_over(dir, ScriptedChain::new(0, 0, None));
        let error = client.build(&respond_request()).await.unwrap_err();
        assert_eq!(
            crate::submit_error::refusal_code(&error),
            Some("deploy_mismatch"),
            "{error:#}"
        );
        assert!(is_retryable(&error), "{error:#}");

        let mut empty = Vec::new();
        midnight_serialize::tagged_serialize(&ContractState::<DefaultDB>::default(), &mut empty)
            .unwrap();
        let error = client
            .build(&IntentRequest {
                contract_state: empty,
                ..respond_request()
            })
            .await
            .unwrap_err();
        assert_eq!(
            crate::submit_error::refusal_code(&error),
            Some("deploy_mismatch"),
            "{error:#}"
        );
        assert!(is_retryable(&error), "{error:#}");
    }

    #[test]
    fn provers_refuse_a_directory_without_the_packaged_artifacts() {
        let dir = managed_dir(|_, bytes| bytes);
        std::fs::remove_file(dir.path().join("zkir/respondBidirectional.bzkir")).unwrap();
        let error = Provers::new(dir.path(), dir.path())
            .err()
            .expect("an artifact is missing");
        assert!(
            format!("{error:#}").contains("respondBidirectional.bzkir"),
            "{error:#}"
        );
    }

    #[tokio::test]
    async fn the_publisher_sees_build_and_submit_failures_with_their_verdict() {
        let client = client();
        let built = client
            .build(&IntentRequest {
                contract_state: vec![0xff],
                ..respond_request()
            })
            .await
            .unwrap_err();
        assert_eq!(
            crate::submit_error::refusal_code(&built),
            Some("internal"),
            "{built:#}"
        );
        assert!(
            is_retryable(&built),
            "an undecodable pinned RPC read must stay retryable: {built:#}"
        );
        assert!(
            built
                .downcast_ref::<mpc_chain_integration_core::utils::retry::RpcFailure>()
                .is_some(),
            "a classified failure carries its verdict: {built:#}"
        );
        assert!(
            client.wallet.reports.lock().unwrap().is_empty(),
            "a failed build never disturbs the funding wallet"
        );
        assert_eq!(client.wallet.landings.load(Ordering::SeqCst), 0);

        let submitted = client.submit(&[0xff]).await.unwrap_err();
        assert_eq!(
            crate::submit_error::refusal_code(&submitted),
            Some("bad_request"),
            "{submitted:#}"
        );
        assert!(
            !is_retryable(&submitted),
            "malformed intent bytes handed to submit must remain terminal: {submitted:#}"
        );
        assert!(
            submitted
                .downcast_ref::<mpc_chain_integration_core::utils::retry::RpcFailure>()
                .is_some(),
            "a classified failure carries its verdict: {submitted:#}"
        );
        assert_eq!(
            *client.wallet.reports.lock().unwrap(),
            vec![Report::Failed],
            "the wallet hears of the failed submit, from before it paid anything"
        );
    }

    #[test]
    fn the_wallet_hears_how_each_submit_ended() {
        let wallet = RecordingWallet::default();
        let landed = Ok(Submitted {
            tx_id: LedgerTxHash::from_bytes([0x00; 32]),
            dust_balance: 1,
        });
        report_submit(&wallet, &landed);
        report_submit(&wallet, &Err(SubmitError::WalletUnsynced("syncing".into())));
        report_submit(
            &wallet,
            &Err(SubmitError::StateConflict(
                PaidConflict::for_test(),
                "refused".into(),
            )),
        );
        report_submit(&wallet, &Err(SubmitError::WalletBusy("held".into())));
        report_submit(&wallet, &Err(SubmitError::WalletUnfunded("empty".into())));
        report_submit(&wallet, &Err(SubmitError::Internal("spending DUST".into())));
        // Throttled node exits leave the wallet's replay untouched; non-throttled
        // node failures still restart it from the checkpoint.
        for status in [402u16, 403, 429] {
            report_submit(
                &wallet,
                &Err(SubmitError::Node {
                    source: rejected_http(status),
                }),
            );
            report_submit(
                &wallet,
                &Err(SubmitError::Node {
                    source: scan_read_rejected(status),
                }),
            );
        }
        report_submit(
            &wallet,
            &Err(SubmitError::Node {
                source: rejected_http(500),
            }),
        );
        // A submit that outlived its proving or landing budget implicates nothing.
        report_submit(&wallet, &Err(SubmitError::ProvingTimeout("budget".into())));
        report_submit(&wallet, &Err(SubmitError::Ambiguous("unlanded".into())));
        assert_eq!(wallet.landings.load(Ordering::SeqCst), 1, "one landing");
        assert_eq!(
            *wallet.reports.lock().unwrap(),
            vec![
                Report::Struck,
                Report::Stuck,
                Report::Stuck,
                Report::Failed,
                Report::Failed,
                Report::Failed,
            ],
            "every failure other than unsynced, busy, or throttled reports its exact wallet action"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn post_failures_strike_the_restored_wallet_by_their_class() {
        let client = client_over(
            managed_dir(|_, bytes| bytes),
            ScriptedChain::new(10, 20, None)
                .refusing(SubmitRefusal::Refused("1010: Invalid Transaction".into())),
        );
        let error = client
            .post(
                b"tx",
                LedgerTxHash::from_bytes(TX_HASH),
                &spent(),
                10,
                Timestamp::from_secs(5000),
                deadline(),
            )
            .await
            .unwrap_err();
        assert!(matches!(error, SubmitError::StateConflict(..)), "{error}");
        assert!(
            client.wallet.reports.lock().unwrap().is_empty(),
            "post defers wallet reporting to report_submit"
        );
        report_submit(&client.wallet, &Err(error));
        assert_eq!(
            *client.wallet.reports.lock().unwrap(),
            [Report::Struck],
            "report_submit strikes the refusal once"
        );

        let client = client_over(
            managed_dir(|_, bytes| bytes),
            // Block 14, at 1084, is the first past a 1080 TTL.
            ScriptedChain::new(10, 20, None),
        );
        let error = client
            .post(
                b"tx",
                LedgerTxHash::from_bytes(TX_HASH),
                &spent(),
                10,
                Timestamp::from_secs(1080),
                deadline(),
            )
            .await
            .unwrap_err();
        assert!(matches!(error, SubmitError::StateConflict(..)), "{error}");
        assert!(
            client.wallet.reports.lock().unwrap().is_empty(),
            "post defers wallet reporting to report_submit"
        );
        report_submit(&client.wallet, &Err(error));
        assert_eq!(
            *client.wallet.reports.lock().unwrap(),
            [Report::Struck],
            "report_submit strikes the unlanded expiry once"
        );
    }

    #[tokio::test]
    async fn a_submit_failing_before_the_wallet_pays_strikes_nothing() {
        let client = client();
        let intent = client.build(&respond_request()).await.unwrap();
        // The packaged keys are empty here, so proving the respond fails.
        client
            .submit(&intent)
            .await
            .expect_err("nothing can be proven");
        assert_eq!(
            *client.wallet.reports.lock().unwrap(),
            vec![Report::Stuck],
            "a proving failure before the wallet paid reports stuck, never a strike"
        );
    }

    #[tokio::test]
    async fn undecodable_pinned_state_is_retryable() {
        let cases: Vec<(&str, IntentRequest)> = vec![
            (
                "undecodable contract state",
                IntentRequest {
                    contract_state: vec![0xff],
                    ..respond_request()
                },
            ),
            (
                "undecodable ledger parameters",
                IntentRequest {
                    ledger_parameters: vec![0xff],
                    ..respond_request()
                },
            ),
        ];
        let client = client();
        for (case, request) in cases {
            let error = client.build(&request).await.unwrap_err();
            assert_eq!(
                crate::submit_error::refusal_code(&error),
                Some("internal"),
                "{case}: {error:#}"
            );
            assert!(
                is_retryable(&error),
                "{case}: undecodable pinned RPC payloads must be retryable: {error:#}"
            );
            assert!(
                client.wallet.reports.lock().unwrap().is_empty(),
                "{case}: a build decode failure must not report to the wallet"
            );
            assert_eq!(client.wallet.landings.load(Ordering::SeqCst), 0);
        }
    }

    fn spent() -> Vec<DustNullifier> {
        vec![DustNullifier(midnight_transient_crypto::curve::Fr::from(
            7u64,
        ))]
    }

    /// Far past every scripted TTL in these tests' paused clock.
    fn deadline() -> Instant {
        Instant::now() + Duration::from_secs(300)
    }

    #[tokio::test(start_paused = true)]
    async fn a_transaction_that_lands_is_answered_with_its_hash() {
        let client = client_over(
            managed_dir(|_, bytes| bytes),
            ScriptedChain::new(10, 20, Some((13, Landing::Applied))),
        );
        let landed = client
            .post(
                b"tx",
                LedgerTxHash::from_bytes(TX_HASH),
                &spent(),
                10,
                Timestamp::from_secs(5000),
                deadline(),
            )
            .await
            .unwrap();
        assert_eq!(landed, LedgerTxHash::from_bytes(TX_HASH));
        assert_eq!(*client.wallet.reserved.lock().unwrap(), vec![spent()]);
        assert_eq!(
            *client.wallet.reserved_until.lock().unwrap(),
            vec![Timestamp::from_secs(5000 + FINALITY_SLACK.as_secs())],
            "the reservation outlives the TTL by the finality slack"
        );
        assert!(client.wallet.released.lock().unwrap().is_empty());
        let reads: Vec<u64> = client
            .chain
            .landing_reads
            .lock()
            .unwrap()
            .iter()
            .copied()
            .collect();
        assert_eq!(
            reads,
            vec![11, 12, 13],
            "every block after the pin, in order, once"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_refused_submit_releases_its_utxos() {
        let client = client_over(
            managed_dir(|_, bytes| bytes),
            ScriptedChain::new(10, 20, None)
                .refusing(SubmitRefusal::Refused("1010: Invalid Transaction".into())),
        );
        let error = client
            .post(
                b"tx",
                LedgerTxHash::from_bytes(TX_HASH),
                &spent(),
                10,
                Timestamp::from_secs(5000),
                deadline(),
            )
            .await
            .unwrap_err();
        assert!(matches!(error, SubmitError::StateConflict(..)), "{error}");
        assert_eq!(*client.wallet.released.lock().unwrap(), vec![spent()]);
        assert!(client.chain.landing_reads.lock().unwrap().is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn an_unsent_transaction_releases_its_utxos_without_blaming_the_chain() {
        let client = client_over(
            managed_dir(|_, bytes| bytes),
            ScriptedChain::new(10, 20, None)
                .refusing(SubmitRefusal::Unsent(anyhow::anyhow!("connection refused"))),
        );
        let error = client
            .post(
                b"tx",
                LedgerTxHash::from_bytes(TX_HASH),
                &spent(),
                10,
                Timestamp::from_secs(5000),
                deadline(),
            )
            .await
            .unwrap_err();
        assert!(matches!(error, SubmitError::Node { .. }), "{error}");
        assert_eq!(*client.wallet.released.lock().unwrap(), vec![spent()]);
        report_submit(&client.wallet, &Err(error));
        assert_eq!(
            *client.wallet.reports.lock().unwrap(),
            [Report::Failed],
            "a node that never carried the transaction strikes nothing"
        );
        assert!(client.chain.landing_reads.lock().unwrap().is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn a_runtime_without_the_call_is_a_contract_mismatch() {
        let client = client_over(
            managed_dir(|_, bytes| bytes),
            ScriptedChain::new(10, 20, None).refusing(SubmitRefusal::Mismatch(anyhow::anyhow!(
                "send_mn_transaction did not match the node's metadata"
            ))),
        );
        let error = client
            .post(
                b"tx",
                LedgerTxHash::from_bytes(TX_HASH),
                &spent(),
                10,
                Timestamp::from_secs(5000),
                deadline(),
            )
            .await
            .unwrap_err();
        assert_eq!(*client.wallet.released.lock().unwrap(), vec![spent()]);
        let submitted = Err(error);
        report_submit(&client.wallet, &submitted);
        assert_eq!(
            *client.wallet.reports.lock().unwrap(),
            [Report::Failed],
            "a runtime without the call strikes nothing"
        );
        let error = match submitted {
            Err(error) => error.into_publish_error(),
            Ok(_) => unreachable!("a runtime without the call cannot submit"),
        };
        assert_eq!(
            crate::submit_error::refusal_code(&error),
            Some("contract_mismatch"),
            "{error:#}"
        );
        assert!(
            !is_retryable(&error),
            "a node without the call must be terminal: {error:#}"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn an_unanswered_submit_is_still_watched_for() {
        let client = client_over(
            managed_dir(|_, bytes| bytes),
            ScriptedChain::new(10, 20, Some((12, Landing::Applied))).refusing(
                SubmitRefusal::Unanswered(anyhow::anyhow!("connection reset")),
            ),
        );
        let landed = client
            .post(
                b"tx",
                LedgerTxHash::from_bytes(TX_HASH),
                &spent(),
                10,
                Timestamp::from_secs(5000),
                deadline(),
            )
            .await
            .unwrap();
        assert_eq!(landed, LedgerTxHash::from_bytes(TX_HASH));
    }

    fn unanswered() -> SubmitRefusal {
        SubmitRefusal::Unanswered(anyhow::anyhow!("request timed out"))
    }

    /// The refusal `classify_submit_reply` produces for a transport throttle.
    fn throttled(status: u16) -> SubmitRefusal {
        crate::rpc::submit::classify_submit_reply(Err(crate::test_utils::rejected(status)))
            .expect_err("a throttle is a refusal")
    }

    /// Whether the publish error engages a fresh gate, read from the gate's state after the call.
    fn engages_the_gate(published: &anyhow::Error) -> bool {
        let gate = SharedBackoff::with_cooldowns(Duration::from_secs(60), Duration::from_secs(60));
        gate.engage_if_throttled(published).is_some() && gate.remaining() > Duration::ZERO
    }

    /// Reports a failed `post` to `wallet` and converts it to the publish error,
    /// avoiding repeated `Result<Submitted, SubmitError>` wrapping at call sites.
    fn report_post_error<W: FeePayer>(wallet: &W, error: SubmitError) -> anyhow::Error {
        let submitted = Err(error);
        report_submit(wallet, &submitted);
        let Err(error) = submitted else {
            unreachable!("the post failed");
        };
        error.into_publish_error()
    }

    /// The throttled exit end to end: `Node` holding its reservation and reporting nothing
    /// to the wallet, retryable as `internal`, its carrier keeping `status` and engaging
    /// the gate.
    fn assert_throttled_exit(wallet: &RecordingWallet, error: SubmitError, status: u16) {
        assert!(matches!(error, SubmitError::Node { .. }), "{error:#}");
        assert!(
            wallet.released.lock().unwrap().is_empty(),
            "the reservation is held: {error:#}"
        );
        let published = report_post_error(wallet, error);
        assert!(
            wallet.reports.lock().unwrap().is_empty(),
            "a throttle neither strikes nor reloads the wallet"
        );
        assert!(is_retryable(&published), "{published:#}");
        assert!(
            engages_the_gate(&published),
            "the exit engages the gate: {published:#}"
        );
        assert_eq!(refusal_code(&published), Some("internal"), "{published:#}");
        let carrier = published
            .chain()
            .find_map(|cause| cause.downcast_ref::<RpcFailure>())
            .unwrap_or_else(|| panic!("the exit carries its carrier: {published:#}"));
        assert_eq!(
            carrier.status(),
            StatusCode::from_u16(status).ok(),
            "{published:#}"
        );
    }

    /// The gaps between consecutive submits.
    fn gaps(submits: &[Instant]) -> Vec<Duration> {
        submits.windows(2).map(|pair| pair[1] - pair[0]).collect()
    }

    #[tokio::test(start_paused = true)]
    async fn an_unanswered_submit_is_sent_again_ever_later_until_the_node_answers() {
        // Block 25 is the scan's 15th ask, 28 s in.
        let client = client_over(
            managed_dir(|_, bytes| bytes),
            ScriptedChain::new(10, 30, Some((25, Landing::Applied)))
                .refusing(unanswered())
                .refusing(unanswered()),
        );
        let landed = client
            .post(
                b"tx",
                LedgerTxHash::from_bytes(TX_HASH),
                &spent(),
                10,
                Timestamp::from_secs(5000),
                deadline(),
            )
            .await
            .unwrap();
        assert_eq!(landed, LedgerTxHash::from_bytes(TX_HASH));
        let submits = client.chain.submits();
        assert_eq!(submits.len(), 3, "sent until the third was answered");
        assert_eq!(gaps(&submits), [RESEND_DELAY, RESEND_DELAY * 2]);
        assert!(client.wallet.released.lock().unwrap().is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn a_resend_the_node_takes_is_not_sent_again() {
        let client = client_over(
            managed_dir(|_, bytes| bytes),
            ScriptedChain::new(10, 30, Some((25, Landing::Applied))).refusing(unanswered()),
        );
        client
            .post(
                b"tx",
                LedgerTxHash::from_bytes(TX_HASH),
                &spent(),
                10,
                Timestamp::from_secs(5000),
                deadline(),
            )
            .await
            .unwrap();
        assert_eq!(client.chain.submits().len(), 2);
    }

    #[tokio::test(start_paused = true)]
    async fn a_resend_that_could_not_be_sent_is_sent_again() {
        let client = client_over(
            managed_dir(|_, bytes| bytes),
            ScriptedChain::new(10, 30, Some((25, Landing::Applied)))
                .refusing(unanswered())
                .refusing(SubmitRefusal::Unsent(anyhow::anyhow!(
                    "reading the node's runtime"
                ))),
        );
        client
            .post(
                b"tx",
                LedgerTxHash::from_bytes(TX_HASH),
                &spent(),
                10,
                Timestamp::from_secs(5000),
                deadline(),
            )
            .await
            .unwrap();
        assert_eq!(client.chain.submits().len(), 3);
    }

    #[tokio::test(start_paused = true)]
    async fn resends_to_a_node_that_never_answers_back_off_to_their_cap() {
        // The head stalls inside the TTL, so the wait runs to its deadline.
        let mut chain = ScriptedChain::new(10, 12, None);
        for _ in 0..20 {
            chain = chain.refusing(unanswered());
        }
        let client = client_over(managed_dir(|_, bytes| bytes), chain);
        let error = client
            .post(
                b"tx",
                LedgerTxHash::from_bytes(TX_HASH),
                &spent(),
                10,
                Timestamp::from_secs(5000),
                Instant::now() + Duration::from_secs(300),
            )
            .await
            .unwrap_err();
        assert!(matches!(error, SubmitError::Ambiguous(_)), "{error}");
        report_submit(&client.wallet, &Err(error));
        assert_eq!(
            *client.wallet.reports.lock().unwrap(),
            [Report::Failed],
            "a submit that only outlived its watch strikes nothing"
        );
        let secs = |s| Duration::from_secs(s);
        assert_eq!(
            gaps(&client.chain.submits()),
            [
                secs(6),
                secs(12),
                secs(24),
                secs(48),
                secs(60),
                secs(60),
                secs(60)
            ]
        );
        tokio::time::sleep(MAX_RESEND_DELAY * 2).await;
        assert_eq!(
            client.chain.submits().len(),
            8,
            "nothing is sent past the deadline"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_refused_resend_is_not_sent_again_and_the_scan_decides() {
        let client = client_over(
            managed_dir(|_, bytes| bytes),
            ScriptedChain::new(10, 20, Some((19, Landing::Applied)))
                .refusing(unanswered())
                .refusing(SubmitRefusal::Refused(
                    "1012: Transaction is temporarily banned".into(),
                )),
        );
        let landed = client
            .post(
                b"tx",
                LedgerTxHash::from_bytes(TX_HASH),
                &spent(),
                10,
                Timestamp::from_secs(5000),
                deadline(),
            )
            .await
            .unwrap();
        assert_eq!(landed, LedgerTxHash::from_bytes(TX_HASH));
        assert_eq!(client.chain.submits().len(), 2);
        assert!(client.wallet.released.lock().unwrap().is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn a_resend_the_node_cannot_carry_is_not_sent_again_and_the_scan_decides() {
        let client = client_over(
            managed_dir(|_, bytes| bytes),
            // Block 25 is the scan's 15th ask, 28 s in: room for further resends.
            ScriptedChain::new(10, 30, Some((25, Landing::Applied)))
                .refusing(unanswered())
                .refusing(SubmitRefusal::Mismatch(anyhow::anyhow!(
                    "send_mn_transaction did not match the node's metadata"
                ))),
        );
        let landed = client
            .post(
                b"tx",
                LedgerTxHash::from_bytes(TX_HASH),
                &spent(),
                10,
                Timestamp::from_secs(5000),
                deadline(),
            )
            .await
            .unwrap();
        assert_eq!(landed, LedgerTxHash::from_bytes(TX_HASH));
        assert_eq!(client.chain.submits().len(), 2);
        assert!(client.wallet.released.lock().unwrap().is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn an_answered_submit_is_not_sent_again() {
        let client = client_over(
            managed_dir(|_, bytes| bytes),
            ScriptedChain::new(10, 20, Some((19, Landing::Applied))),
        );
        client
            .post(
                b"tx",
                LedgerTxHash::from_bytes(TX_HASH),
                &spent(),
                10,
                Timestamp::from_secs(5000),
                deadline(),
            )
            .await
            .unwrap();
        assert_eq!(client.chain.submits().len(), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn a_transaction_the_node_never_answers_for_still_expires() {
        // Block 26, at 1156, is the first past a 1150 TTL, 30 s in.
        let mut chain = ScriptedChain::new(10, 30, None);
        for _ in 0..10 {
            chain = chain.refusing(unanswered());
        }
        let client = client_over(managed_dir(|_, bytes| bytes), chain);
        let error = client
            .post(
                b"tx",
                LedgerTxHash::from_bytes(TX_HASH),
                &spent(),
                10,
                Timestamp::from_secs(1150),
                deadline(),
            )
            .await
            .unwrap_err();
        assert!(matches!(error, SubmitError::StateConflict(..)), "{error}");
        assert_eq!(*client.wallet.released.lock().unwrap(), vec![spent()]);
        let submits = client.chain.submits();
        assert_eq!(
            submits.len(),
            3,
            "the first and two resends until it expired"
        );
        assert_eq!(gaps(&submits), [RESEND_DELAY, RESEND_DELAY * 2]);
        tokio::time::sleep(MAX_RESEND_DELAY * 2).await;
        assert_eq!(
            client.chain.submits().len(),
            3,
            "nothing is sent once the wait has ended"
        );
    }

    /// A chain on the clock: block `10 + s / 6` is final `s` seconds in, and the
    /// transaction lands in block `lands`. Reads answer at once; every submit is held
    /// for the 10 s request timeout and goes unanswered.
    struct ClockChain {
        start: Instant,
        lands: u64,
        submits: Mutex<Vec<Instant>>,
    }

    #[async_trait]
    impl PinnedReads for ClockChain {
        async fn finalized_head(&self) -> anyhow::Result<BlockHash> {
            Ok(block_hash(10 + self.start.elapsed().as_secs() / 6))
        }

        async fn contract_state(
            &self,
            _: &MidnightAddress,
            _: &BlockHash,
        ) -> anyhow::Result<Option<Vec<u8>>> {
            unimplemented!("the post path reads no contract state")
        }

        async fn ledger_parameters(&self, _: &BlockHash) -> anyhow::Result<Vec<u8>> {
            Ok(ledger_parameters())
        }
    }

    #[async_trait]
    impl SubmitChain for ClockChain {
        async fn block_number(&self, at: &BlockHash) -> anyhow::Result<u64> {
            Ok(block_number_of(at))
        }

        async fn block_hash_at(&self, number: u64) -> anyhow::Result<Option<BlockHash>> {
            Ok(Some(block_hash(number)))
        }

        async fn block_time(&self, at: &BlockHash) -> anyhow::Result<Timestamp> {
            Ok(Timestamp::from_secs(1000 + 6 * block_number_of(at)))
        }

        async fn submit(&self, _transaction: &[u8]) -> Result<(), SubmitRefusal> {
            self.submits.lock().unwrap().push(Instant::now());
            tokio::time::sleep(Duration::from_secs(10)).await;
            Err(unanswered())
        }

        async fn landing(
            &self,
            at: &BlockHash,
            _tx_hash: LedgerTxHash,
        ) -> anyhow::Result<Option<Landing>> {
            Ok((block_number_of(at) == self.lands).then_some(Landing::Applied))
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_resend_held_up_by_the_node_neither_delays_the_scan_nor_outlives_the_deadline() {
        // Block 13 is final 18 s in; the second budget ends 21 s in.
        for budget in [300, 21] {
            let start = Instant::now();
            let dir = managed_dir(|_, bytes| bytes);
            let client = NativeIntentClient::new(
                Arc::new(ClockChain {
                    start,
                    lands: 13,
                    submits: Mutex::default(),
                }),
                RecordingWallet::default(),
                Arc::new(Provers::new(dir.path(), dir.path()).unwrap()),
                NetworkId::Undeployed,
                Duration::from_secs(420),
            );
            let landed = client
                .post(
                    b"tx",
                    LedgerTxHash::from_bytes(TX_HASH),
                    &spent(),
                    10,
                    Timestamp::from_secs(5000),
                    start + Duration::from_secs(budget),
                )
                .await
                .unwrap_or_else(|error| panic!("budget {budget} s: {error}"));
            assert_eq!(landed, LedgerTxHash::from_bytes(TX_HASH));
            assert!(
                start.elapsed() <= Duration::from_secs(18) + LANDING_POLL,
                "budget {budget} s: seen {:?} in",
                start.elapsed()
            );
            let sent = client.chain.submits.lock().unwrap().len();
            tokio::time::sleep(MAX_RESEND_DELAY * 2).await;
            assert_eq!(
                client.chain.submits.lock().unwrap().len(),
                sent,
                "budget {budget} s: nothing is sent once the wait has ended"
            );
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_partial_success_answers_the_publish() {
        let client = client_over(
            managed_dir(|_, bytes| bytes),
            ScriptedChain::new(10, 20, Some((12, Landing::PartialSuccess))),
        );
        let landed = client
            .post(
                b"tx",
                LedgerTxHash::from_bytes(TX_HASH),
                &spent(),
                10,
                Timestamp::from_secs(5000),
                deadline(),
            )
            .await
            .unwrap();
        assert_eq!(landed, LedgerTxHash::from_bytes(TX_HASH));
        assert!(
            client.wallet.released.lock().unwrap().is_empty(),
            "the guaranteed segment spent the DUST; the replay ends the reservation"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn the_settle_log_names_which_landing_the_watch_ended_in() {
        let recorder = EventRecorder::default();
        // Keep a second scoped dispatch registered so callsites first reached by a
        // parallel test register against the live dispatches, not that thread's default.
        let _registration_guard = tracing::subscriber::set_default(tracing_subscriber::registry());
        let subscriber = tracing_subscriber::layer::SubscriberExt::with(
            tracing_subscriber::registry(),
            recorder.clone(),
        );
        let _subscriber_guard = tracing::subscriber::set_default(subscriber);
        for landing in [Landing::Applied, Landing::PartialSuccess] {
            let client = client_over(
                managed_dir(|_, bytes| bytes),
                ScriptedChain::new(10, 20, Some((12, landing))),
            );
            assert_eq!(
                client
                    .post(
                        b"tx",
                        LedgerTxHash::from_bytes(TX_HASH),
                        &spent(),
                        10,
                        Timestamp::from_secs(5000),
                        deadline(),
                    )
                    .await
                    .unwrap(),
                LedgerTxHash::from_bytes(TX_HASH)
            );
        }
        // The budget exit logs the same event with no landing to name.
        let client = client_over(
            managed_dir(|_, bytes| bytes),
            ScriptedChain::new(10, 12, None),
        );
        let error = client
            .post(
                b"tx",
                LedgerTxHash::from_bytes(TX_HASH),
                &spent(),
                10,
                Timestamp::from_secs(5000),
                Instant::now() + Duration::from_secs(30),
            )
            .await
            .unwrap_err();
        assert!(matches!(error, SubmitError::Ambiguous(_)), "{error}");

        let client = client_over(
            managed_dir(|_, bytes| bytes),
            ScriptedChain::new(10, 20, None),
        );
        let error = client
            .post(
                b"tx",
                LedgerTxHash::from_bytes(TX_HASH),
                &spent(),
                10,
                Timestamp::from_secs(1080),
                deadline(),
            )
            .await
            .unwrap_err();

        assert!(matches!(error, SubmitError::StateConflict(..)), "{error}");

        let client = client_over(
            managed_dir(|_, bytes| bytes),
            ScriptedChain::new(10, 20, None).failing_read_with(13, scan_read_rejected(404)),
        );
        let error = client
            .post(
                b"tx",
                LedgerTxHash::from_bytes(TX_HASH),
                &spent(),
                10,
                Timestamp::from_secs(5000),
                deadline(),
            )
            .await
            .unwrap_err();

        assert!(
            matches!(error, SubmitError::ReadRefused { .. }),
            "{error:#}"
        );

        // The throttled-scan escape settles the same way, naming its class.
        let client = client_over(
            managed_dir(|_, bytes| bytes),
            ScriptedChain::new(10, 20, None).throttling_every_read(429),
        );
        let error = client
            .post(
                b"tx",
                LedgerTxHash::from_bytes(TX_HASH),
                &spent(),
                10,
                Timestamp::from_secs(5000),
                deadline(),
            )
            .await
            .unwrap_err();
        assert!(matches!(error, SubmitError::Node { .. }), "{error:#}");

        let settles: Vec<RecordedFields> = recorder
            .snapshot()
            .into_iter()
            .filter(|fields| fields.contains_key("settled"))
            .collect();
        assert_eq!(settles.len(), 6, "{settles:?}");
        for (fields, landed, outcome) in [
            (&settles[0], "Some(Applied)", "Landed(Applied)"),
            (
                &settles[1],
                "Some(PartialSuccess)",
                "Landed(PartialSuccess)",
            ),
            (&settles[2], "None", "Budget"),
            (&settles[3], "None", "Expired"),
        ] {
            assert_eq!(
                fields.get("landed").map(String::as_str),
                Some(landed),
                "{fields:?}"
            );
            assert_eq!(
                fields.get("outcome").map(String::as_str),
                Some(outcome),
                "{fields:?}"
            );
        }
        assert_eq!(
            settles[4].get("landed").map(String::as_str),
            Some("None"),
            "{:?}",
            settles[4]
        );
        assert!(
            settles[4].get("outcome").is_some_and(
                |outcome| outcome.starts_with("TerminalRead") && outcome.contains("404")
            ),
            "{:?}",
            settles[4]
        );
        assert_eq!(
            settles[5].get("landed").map(String::as_str),
            Some("None"),
            "{:?}",
            settles[5]
        );
        assert!(
            settles[5].get("outcome").is_some_and(
                |outcome| outcome.starts_with("ThrottledScan") && outcome.contains("429")
            ),
            "{:?}",
            settles[5]
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_terminal_scan_read_holds_reservations_and_is_not_retryable() {
        let client = client_over(
            managed_dir(|_, bytes| bytes),
            ScriptedChain::new(10, 20, Some((13, Landing::Applied)))
                .failing_read_with(13, scan_read_rejected(404)),
        );
        let error = client
            .post(
                b"tx",
                LedgerTxHash::from_bytes(TX_HASH),
                &spent(),
                10,
                Timestamp::from_secs(5000),
                deadline(),
            )
            .await
            .unwrap_err();
        assert!(
            matches!(error, SubmitError::ReadRefused { .. }),
            "{error:#}"
        );
        assert!(client.wallet.released.lock().unwrap().is_empty());
        assert!(
            client.wallet.reports.lock().unwrap().is_empty(),
            "the read exit strikes and reports nothing"
        );
        assert_eq!(
            *client.wallet.reserved_until.lock().unwrap(),
            vec![Timestamp::from_secs(5000 + FINALITY_SLACK.as_secs())],
            "the reservation keeps its original lifetime"
        );
        let published = SubmitError::into_publish_error(error);
        assert!(!is_retryable(&published), "{published:#}");
        assert_eq!(
            refusal_code(&published),
            Some("read_refused"),
            "{published:#}"
        );
        let carrier = published
            .chain()
            .find_map(|cause| cause.downcast_ref::<RpcFailure>())
            .unwrap_or_else(|| panic!("the exit carries its carrier: {published:#}"));
        assert_eq!(
            carrier.status(),
            StatusCode::from_u16(404).ok(),
            "{published:#}"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_standing_read_throttle_reposts_per_attempt() {
        let client = client_over(
            managed_dir(|_, bytes| bytes),
            ScriptedChain::new(10, 30, None).throttling_every_read(429),
        );
        let error = client
            .post(
                b"tx",
                LedgerTxHash::from_bytes(TX_HASH),
                &spent(),
                10,
                Timestamp::from_secs(5000),
                deadline(),
            )
            .await
            .unwrap_err();
        assert!(matches!(error, SubmitError::Node { .. }), "{error:#}");
        assert!(
            client.wallet.released.lock().unwrap().is_empty(),
            "the reservation is held"
        );
        let published = report_post_error(&client.wallet, error);
        assert!(
            client.wallet.reports.lock().unwrap().is_empty(),
            "neither post nor submit reports a throttle to the wallet"
        );
        assert!(is_retryable(&published), "{published:#}");
        assert!(
            SharedBackoff::new()
                .engage_if_throttled(&published)
                .is_some(),
            "the exit engages the publisher's gate: {published:#}"
        );
        assert_eq!(refusal_code(&published), Some("internal"), "{published:#}");

        // The first attempt's reservation must stay held to its original
        // lifetime — the retry neither releases nor extends it.
        let fresh = vec![DustNullifier(midnight_transient_crypto::curve::Fr::from(
            8u64,
        ))];
        *client.chain.throttling.lock().unwrap() = Some(402);
        let error = client
            .post(
                b"tx",
                LedgerTxHash::from_bytes(TX_HASH),
                &fresh,
                13,
                Timestamp::from_secs(5000),
                deadline(),
            )
            .await
            .unwrap_err();
        let published = report_post_error(&client.wallet, error);
        assert!(
            client.wallet.reports.lock().unwrap().is_empty(),
            "a second throttled attempt also leaves the wallet untouched"
        );
        assert!(
            SharedBackoff::new()
                .engage_if_throttled(&published)
                .is_some(),
            "a second post throttled with 402 ends alike: {published:#}"
        );
        assert_eq!(client.chain.submits().len(), 2, "one submit per post");
        assert_eq!(
            *client.wallet.reserved_until.lock().unwrap(),
            vec![
                Timestamp::from_secs(5000 + FINALITY_SLACK.as_secs()),
                Timestamp::from_secs(5000 + FINALITY_SLACK.as_secs()),
            ],
            "both reservations are held to their original lifetimes"
        );
        assert!(client.wallet.released.lock().unwrap().is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn a_limiter_403_scan_is_a_throttle_not_a_read_refusal() {
        // Every throttle status (402, 429, and Midnight's limiter 403) escapes the scan
        // as a throttle, never as `ReadRefused`.
        for status in [402u16, 403, 429] {
            let client = client_over(
                managed_dir(|_, bytes| bytes),
                ScriptedChain::new(10, 30, None).throttling_every_read(status),
            );
            let error = client
                .post(
                    b"tx",
                    LedgerTxHash::from_bytes(TX_HASH),
                    &spent(),
                    10,
                    Timestamp::from_secs(5000),
                    deadline(),
                )
                .await
                .unwrap_err();
            assert_throttled_exit(&client.wallet, error, status);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_throttled_submit_holds_the_reservation_for_the_gate() {
        // Delivery is unknown, so the reservation stays held. The scripted landing is a tripwire:
        // the watch must never reach it.
        for status in [402u16, 403, 429] {
            let client = client_over(
                managed_dir(|_, bytes| bytes),
                ScriptedChain::new(10, 20, Some((12, Landing::Applied)))
                    .refusing(throttled(status)),
            );
            let error = client
                .post(
                    b"tx",
                    LedgerTxHash::from_bytes(TX_HASH),
                    &spent(),
                    10,
                    Timestamp::from_secs(5000),
                    deadline(),
                )
                .await
                .unwrap_err();
            assert!(
                client.chain.landing_reads.lock().unwrap().is_empty(),
                "the watch never scanned: {error:#}"
            );
            assert_throttled_exit(&client.wallet, error, status);
            tokio::time::sleep(Duration::from_secs(20)).await;
            assert_eq!(client.chain.submits().len(), 1, "no resend ran");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_throttled_presend_read_submits_nothing_reserves_nothing_and_reports_nothing() {
        let mut rng = StdRng::seed_from_u64(11);
        let base = base(&mut rng, Timestamp::from_secs(5000));
        for (chain, status) in [
            (
                ScriptedChain::new(10, 20, None).failing_head_with(scan_read_rejected(403)),
                403u16,
            ),
            (
                ScriptedChain::new(10, 20, None).failing_parameters_with(scan_read_rejected(429)),
                429u16,
            ),
        ] {
            let client = client_over(managed_dir(|_, bytes| bytes), chain);
            let timings = SubmitTimings {
                started: Instant::now(),
                wallet_wait: Duration::ZERO,
                prove_respond: Duration::ZERO,
            };
            let submitted = client.pay_for(&base, deadline(), timings).await;
            report_submit(&client.wallet, &submitted);
            assert!(client.chain.submits().is_empty(), "nothing was submitted");
            assert!(
                client.wallet.reserved.lock().unwrap().is_empty(),
                "nothing was reserved"
            );
            assert!(
                client.wallet.reports.lock().unwrap().is_empty(),
                "no wallet report was emitted"
            );
            let published = submitted.unwrap_err().into_publish_error();
            assert!(is_retryable(&published), "{published:#}");
            assert!(engages_the_gate(&published), "{published:#}");
            let carrier = published
                .chain()
                .find_map(|cause| cause.downcast_ref::<RpcFailure>())
                .expect("the carrier survives");
            assert_eq!(carrier.status(), StatusCode::from_u16(status).ok());
        }

        // A throttled runtime read inside `submit()` (`Unsent`) releases the
        // reservation before returning and likewise leaves the wallet replay alone.
        let client = client_over(
            managed_dir(|_, bytes| bytes),
            ScriptedChain::new(10, 20, None)
                .refusing(SubmitRefusal::Unsent(rejected_http(403).context("runtime"))),
        );
        let error = client
            .post(
                b"tx",
                LedgerTxHash::from_bytes(TX_HASH),
                &spent(),
                10,
                Timestamp::from_secs(5000),
                deadline(),
            )
            .await
            .unwrap_err();
        assert_eq!(*client.wallet.released.lock().unwrap(), vec![spent()]);
        let published = report_post_error(&client.wallet, error);
        assert!(
            client.wallet.reports.lock().unwrap().is_empty(),
            "a throttled unsent submit does not reload the wallet"
        );
        assert!(is_retryable(&published), "{published:#}");
        assert!(engages_the_gate(&published), "{published:#}");
    }

    #[tokio::test(start_paused = true)]
    async fn a_throttled_exit_preserves_a_real_wallets_replay_progress_and_readiness() {
        let (wallet, _store, source, resumed_at) = crate::funding::tests::restored_wallet().await;
        let sync_before = wallet.sync_time();
        let dir = managed_dir(|_, bytes| bytes);
        let client = NativeIntentClient::new(
            Arc::new(ScriptedChain::new(10, 30, None).throttling_every_read(403)),
            wallet,
            Arc::new(Provers::new(dir.path(), dir.path()).unwrap()),
            NetworkId::Undeployed,
            Duration::from_secs(420),
        );

        let future_ttl = Timestamp::from_secs(mpc_utils::time::current_unix_timestamp() + 180);
        let error = client
            .post(
                b"tx",
                LedgerTxHash::from_bytes(TX_HASH),
                &spent(),
                10,
                future_ttl,
                deadline(),
            )
            .await
            .unwrap_err();
        let _ = report_post_error(&client.wallet, error);

        // Unlike `wallet.failed()`, the wallet stays ready at once with its replay
        // past the restored checkpoint and can plan the next fee without recovery.
        client
            .wallet
            .ready_by(Instant::now() + Duration::from_millis(1))
            .await
            .expect("a throttled exit leaves the wallet ready");
        assert_eq!(client.wallet.sync_time(), sync_before);
        let mut rng = StdRng::seed_from_u64(19);
        let base = base(&mut rng, future_ttl);
        let planned = client
            .wallet
            .plan(
                &base,
                &INITIAL_PARAMETERS,
                sync_before,
                future_ttl,
                "undeployed",
                &mut rng,
            )
            .expect("a subsequent fee plan succeeds without waiting for replay recovery");

        // Reserve every spendable UTXO across throttled attempts until `plan`
        // deterministically hits `WalletBusy`, then pass `WalletBusy` through
        // `report_submit` repeatedly and verify replay never restarts and
        // reservations stay intact until released.
        let mut held = vec![planned.spent.clone()];
        let error = client
            .post(
                b"tx",
                LedgerTxHash::from_bytes(TX_HASH),
                &planned.spent,
                13,
                future_ttl,
                deadline(),
            )
            .await
            .unwrap_err();
        let _ = report_post_error(&client.wallet, error);

        loop {
            match client.wallet.plan(
                &base,
                &INITIAL_PARAMETERS,
                sync_before,
                future_ttl,
                "undeployed",
                &mut rng,
            ) {
                Ok(next) => {
                    assert!(
                        !next.spent.is_empty(),
                        "each fee plan reserves at least one UTXO"
                    );
                    assert!(next.available < planned.available);
                    assert!(
                        held.iter()
                            .flat_map(|s| s.iter())
                            .all(|n| !next.spent.contains(n)),
                        "reserved UTXOs are excluded from subsequent plans"
                    );
                    let error = client
                        .post(
                            b"tx",
                            LedgerTxHash::from_bytes(TX_HASH),
                            &next.spent,
                            16,
                            future_ttl,
                            deadline(),
                        )
                        .await
                        .unwrap_err();
                    let _ = report_post_error(&client.wallet, error);
                    held.push(next.spent);
                }
                Err(busy @ SubmitError::WalletBusy(_)) => {
                    let _ = report_post_error(&client.wallet, busy);
                    break;
                }
                Err(other) => panic!("expected WalletBusy once UTXOs are reserved, got {other}"),
            }
        }

        for _ in 0..3 {
            let busy = client
                .wallet
                .plan(
                    &base,
                    &INITIAL_PARAMETERS,
                    sync_before,
                    future_ttl,
                    "undeployed",
                    &mut rng,
                )
                .err()
                .expect("held reservations keep the wallet busy");
            assert!(matches!(busy, SubmitError::WalletBusy(_)), "{busy}");
            let published = report_post_error(&client.wallet, busy);
            assert!(is_retryable(&published), "{published:#}");
            client
                .wallet
                .ready_by(Instant::now() + Duration::from_millis(1))
                .await
                .expect("WalletBusy leaves the wallet ready without reloading replay");
            assert_eq!(client.wallet.sync_time(), sync_before);
            assert_eq!(
                client.wallet.reservation_count(),
                held.len(),
                "reporting WalletBusy keeps active reservations intact"
            );
        }

        tokio::time::sleep(Duration::from_secs(10)).await;
        assert_eq!(
            source.froms(),
            vec![Some(resumed_at)],
            "neither throttled exits nor WalletBusy retries restarted the DUST subscription"
        );

        for reserved in &held {
            client.wallet.release(reserved);
        }
        assert_eq!(client.wallet.reservation_count(), 0);
        client
            .wallet
            .plan(
                &base,
                &INITIAL_PARAMETERS,
                sync_before,
                future_ttl,
                "undeployed",
                &mut rng,
            )
            .expect("releasing the held reservations lets fee planning succeed again");
    }

    #[tokio::test(start_paused = true)]
    async fn a_500_or_throttled_resends_stay_watched_and_leave_the_gate_alone() {
        // A 500 or a throttle on a resend is one more non-answer: the watch runs to its
        // budget and the gate stays untouched.
        for refusal in [
            SubmitRefusal::Unanswered(rejected_http(500).context("author_submitExtrinsic failed")),
            throttled(403),
        ] {
            let client = client_over(
                managed_dir(|_, bytes| bytes),
                ScriptedChain::new(10, 30, None)
                    .refusing(unanswered())
                    .refusing(refusal),
            );
            let error = client
                .post(
                    b"tx",
                    LedgerTxHash::from_bytes(TX_HASH),
                    &spent(),
                    10,
                    Timestamp::from_secs(5000),
                    deadline(),
                )
                .await
                .unwrap_err();
            assert!(matches!(error, SubmitError::Ambiguous(_)), "{error:#}");
            assert!(
                !client.chain.landing_reads.lock().unwrap().is_empty(),
                "the watch ran"
            );
            assert_eq!(
                client.chain.submits().len(),
                3,
                "the initial submit and two resends"
            );
            assert!(
                client.wallet.released.lock().unwrap().is_empty(),
                "an ambiguous submit holds its reservation: {error:#}"
            );
            let published = SubmitError::into_publish_error(error);
            assert!(is_retryable(&published), "{published:#}");
            assert!(
                !engages_the_gate(&published),
                "neither refusal is a throttle on the submit: {published:#}"
            );
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_throttled_resend_backs_off_and_the_scan_decides() {
        // Block 21 is read by the 20 s scan: two throttled resends back off at 6 s and
        // 18 s, then the scan finds the landing and no third is sent.
        let client = client_over(
            managed_dir(|_, bytes| bytes),
            ScriptedChain::new(10, 30, Some((21, Landing::Applied)))
                .refusing(unanswered())
                .refusing(throttled(403))
                .refusing(throttled(403)),
        );
        let landed = client
            .post(
                b"tx",
                LedgerTxHash::from_bytes(TX_HASH),
                &spent(),
                10,
                Timestamp::from_secs(5000),
                deadline(),
            )
            .await
            .unwrap();
        assert_eq!(landed, LedgerTxHash::from_bytes(TX_HASH));
        let submits = client.chain.submits();
        assert_eq!(
            submits.len(),
            3,
            "the first submit and two throttled resends"
        );
        assert_eq!(
            gaps(&submits),
            [Duration::from_secs(6), Duration::from_secs(12)]
        );
    }

    #[tokio::test(start_paused = true)]
    async fn an_early_exit_stops_the_resends_of_an_unanswered_submit() {
        // Both exits come before the first resend rung (`RESEND_DELAY`, 6 s).
        for (chain, class) in [
            (
                ScriptedChain::new(10, 20, None)
                    .refusing(SubmitRefusal::Unanswered(anyhow::anyhow!("no answer")))
                    .failing_read_with(13, scan_read_rejected(404)),
                "read_refused",
            ),
            (
                ScriptedChain::new(10, 20, None)
                    .refusing(SubmitRefusal::Unanswered(anyhow::anyhow!("no answer")))
                    .throttling_every_read(429),
                "internal",
            ),
        ] {
            let client = client_over(managed_dir(|_, bytes| bytes), chain);
            let error = client
                .post(
                    b"tx",
                    LedgerTxHash::from_bytes(TX_HASH),
                    &spent(),
                    10,
                    Timestamp::from_secs(5000),
                    deadline(),
                )
                .await
                .unwrap_err();
            assert_eq!(error.code(), class, "{error:#}");
            tokio::time::sleep(Duration::from_secs(20)).await;
            assert_eq!(
                client.chain.submits().len(),
                1,
                "no resend outlived the watch"
            );
        }
    }

    #[test]
    fn the_fee_ctime_is_a_time_the_replay_has_fully_seen() {
        let at = Timestamp::from_secs;
        // The indexer behind the finalized head: its newest block bounds ctime.
        assert_eq!(fee_ctime(at(100), at(90), at(80)), at(90));
        // The indexer ahead of finality: the finalized head bounds it.
        assert_eq!(fee_ctime(at(100), at(110), at(80)), at(100));
        // The replay holds an event past both: ctime may not precede it.
        assert_eq!(fee_ctime(at(100), at(110), at(105)), at(105));
    }

    #[tokio::test]
    async fn the_fee_ctime_reads_the_head_the_indexer_and_the_caught_up_replay() {
        // Block 10 is at 1060.
        let mut client = client();
        client.wallet.indexed_secs = 1050;
        let deadline = deadline();
        let ctime = client
            .fee_ctime_at(&block_hash(10), deadline)
            .await
            .unwrap();
        assert_eq!(ctime, Timestamp::from_secs(1050), "the indexer bounds it");

        // The replay was behind the indexer, and delivered an event past it once waited for.
        client.wallet.sync_secs = AtomicU64::new(1040);
        client.wallet.caught_up_secs = Some(1055);
        let ctime = client
            .fee_ctime_at(&block_hash(10), deadline)
            .await
            .unwrap();
        assert_eq!(
            ctime,
            Timestamp::from_secs(1055),
            "the replay, once waited for"
        );
        assert_eq!(
            *client.wallet.waited_until.lock().unwrap(),
            vec![deadline - WORK_RESERVE; 2],
            "the wait leaves the work its reserve"
        );
    }

    #[test]
    fn the_proven_fee_is_merged_and_checked_to_pay_before_posting() {
        let local = replayed();
        let ctime = local.sync_time;
        let ttl = Timestamp::from_secs(ctime.to_secs() + 180);
        let mut rng = StdRng::seed_from_u64(7);
        let base = base(&mut rng, ttl);
        let plan = plan_fee(
            &funded_key(),
            &local,
            &[],
            &base,
            &INITIAL_PARAMETERS,
            ctime,
            ttl,
            "undeployed",
            &mut rng,
        )
        .unwrap();
        let fee = plan.tx.mock_prove().unwrap();

        let (bytes, tx_hash) = paid_transaction(&base, &fee, &INITIAL_PARAMETERS).unwrap();
        let posted: SealedTx = midnight_serialize::tagged_deserialize(&mut &bytes[..]).unwrap();
        assert_eq!(posted.transaction_hash().0.0, *tx_hash.as_bytes());
        assert_eq!(
            base.merge(&fee).unwrap().transaction_hash().0.0,
            *tx_hash.as_bytes(),
            "the posted transaction is the respond and its fee"
        );

        // Priced higher than the plan was: the fee no longer pays.
        let mut dearer = INITIAL_PARAMETERS.clone();
        dearer.fee_prices.overall_price =
            midnight_base_crypto::cost_model::FixedPoint::from_u64_div(1 << 40, 1);
        let error = paid_transaction(&base, &fee, &dearer).unwrap_err();
        assert!(matches!(error, SubmitError::Internal(_)), "{error}");
        assert!(format!("{error}").contains("short of its fee"), "{error}");
    }

    #[test]
    fn the_fee_ttl_leaves_the_landing_its_finality_slack() {
        let secs = Duration::from_secs;
        assert_eq!(fee_ttl(secs(420)), Some(FEE_TTL));
        assert_eq!(fee_ttl(secs(100)), Some(secs(40)));
        assert_eq!(fee_ttl(secs(90)), Some(MIN_FEE_TTL));
        assert_eq!(fee_ttl(secs(89)), None);
        assert_eq!(fee_ttl(secs(0)), None);
    }

    #[tokio::test(start_paused = true)]
    async fn a_failed_landing_read_is_retried_on_the_same_block() {
        let client = client_over(
            managed_dir(|_, bytes| bytes),
            ScriptedChain::new(10, 20, Some((13, Landing::Applied))).failing_once_at(13),
        );
        let landed = client
            .post(
                b"tx",
                LedgerTxHash::from_bytes(TX_HASH),
                &spent(),
                10,
                Timestamp::from_secs(5000),
                deadline(),
            )
            .await
            .unwrap();
        assert_eq!(landed, LedgerTxHash::from_bytes(TX_HASH));
        let reads: Vec<u64> = client
            .chain
            .landing_reads
            .lock()
            .unwrap()
            .iter()
            .copied()
            .collect();
        assert_eq!(reads, vec![11, 12, 13, 13]);
    }

    #[tokio::test]
    async fn proving_past_the_deadline_is_a_proving_timeout() {
        // Already due: the proof is still running when the deadline is checked.
        let error = prove_blocking(Instant::now(), || async {
            std::thread::sleep(Duration::from_millis(200));
            Ok::<_, std::convert::Infallible>(())
        })
        .await
        .unwrap_err();
        assert!(matches!(error, SubmitError::ProvingTimeout(_)), "{error}");
    }

    #[tokio::test(start_paused = true)]
    async fn a_transaction_past_its_ttl_unlanded_releases_its_utxos() {
        // Block 14 is at 1084: past a 1080 TTL. At exactly 1084 the ledger still
        // takes the intent (it expires only when the TTL is below the block time),
        // so block 15, at 1090, is the first past it.
        for (ttl, last_read) in [(1080, 14), (1084, 15)] {
            let client = client_over(
                managed_dir(|_, bytes| bytes),
                ScriptedChain::new(10, 20, None),
            );
            let error = client
                .post(
                    b"tx",
                    LedgerTxHash::from_bytes(TX_HASH),
                    &spent(),
                    10,
                    Timestamp::from_secs(ttl),
                    deadline(),
                )
                .await
                .unwrap_err();
            assert!(matches!(error, SubmitError::StateConflict(..)), "{error}");
            assert_eq!(*client.wallet.released.lock().unwrap(), vec![spent()]);
            let reads: Vec<u64> = client
                .chain
                .landing_reads
                .lock()
                .unwrap()
                .iter()
                .copied()
                .collect();
            assert_eq!(reads, (11..=last_read).collect::<Vec<_>>(), "TTL {ttl}");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_transaction_unseen_by_the_deadline_stays_reserved_and_is_ambiguous() {
        // The head stalls at 12, inside the TTL, so the outcome stays unknown.
        let client = client_over(
            managed_dir(|_, bytes| bytes),
            ScriptedChain::new(10, 12, None),
        );
        let error = client
            .post(
                b"tx",
                LedgerTxHash::from_bytes(TX_HASH),
                &spent(),
                10,
                Timestamp::from_secs(5000),
                Instant::now() + Duration::from_secs(30),
            )
            .await
            .unwrap_err();
        assert!(matches!(error, SubmitError::Ambiguous(_)), "{error}");
        assert!(
            error
                .to_string()
                .contains("a later publisher retry may post the response again"),
            "{error}"
        );
        assert!(client.wallet.released.lock().unwrap().is_empty());
        assert_eq!(
            *client.chain.number_reads.lock().unwrap(),
            [11, 12],
            "a standing head is read once"
        );
        assert_eq!(*client.chain.time_reads.lock().unwrap(), [11, 12]);
        assert_eq!(
            *client.chain.landing_reads.lock().unwrap(),
            [11, 12],
            "every block after the pin, once"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_failed_time_read_at_a_standing_head_is_retried() {
        // The head stands at 12, at 1072: past a 1070 TTL. Its first time read fails,
        // so the next scan of that same head compares its time again and it expires.
        let client = client_over(
            managed_dir(|_, bytes| bytes),
            ScriptedChain::new(11, 12, None).failing_time_once_at(12),
        );
        let error = client
            .post(
                b"tx",
                LedgerTxHash::from_bytes(TX_HASH),
                &spent(),
                10,
                Timestamp::from_secs(1070),
                deadline(),
            )
            .await
            .unwrap_err();
        assert!(matches!(error, SubmitError::StateConflict(..)), "{error}");
        assert_eq!(*client.wallet.released.lock().unwrap(), vec![spent()]);
        assert_eq!(*client.chain.time_reads.lock().unwrap(), [12, 12]);
    }

    #[tokio::test(start_paused = true)]
    async fn a_failed_read_at_a_standing_head_is_retried() {
        // The head stops at 13, the block whose first read fails: the next scan of
        // that same head reads it again rather than taking it as scanned.
        let client = client_over(
            managed_dir(|_, bytes| bytes),
            ScriptedChain::new(10, 13, Some((13, Landing::Applied))).failing_once_at(13),
        );
        let landed = client
            .post(
                b"tx",
                LedgerTxHash::from_bytes(TX_HASH),
                &spent(),
                10,
                Timestamp::from_secs(5000),
                deadline(),
            )
            .await
            .unwrap();
        assert_eq!(landed, LedgerTxHash::from_bytes(TX_HASH));
        assert_eq!(
            *client.chain.landing_reads.lock().unwrap(),
            [11, 12, 13, 13]
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_head_that_jumps_is_scanned_through_every_block_before_it() {
        // Heads 13 and 16: blocks 11, 12, 14 and 15 are looked up by number, each
        // head is its own hash, and the transaction lands in block 15.
        let client = client_over(
            managed_dir(|_, bytes| bytes),
            ScriptedChain::new(10, 20, Some((15, Landing::Applied))).stepping(3),
        );
        let landed = client
            .post(
                b"tx",
                LedgerTxHash::from_bytes(TX_HASH),
                &spent(),
                10,
                Timestamp::from_secs(5000),
                deadline(),
            )
            .await
            .unwrap();
        assert_eq!(landed, LedgerTxHash::from_bytes(TX_HASH));
        assert_eq!(*client.chain.hash_lookups.lock().unwrap(), [11, 12, 14, 15]);
        assert_eq!(
            *client.chain.landing_reads.lock().unwrap(),
            [11, 12, 13, 14, 15]
        );
        assert_eq!(*client.chain.number_reads.lock().unwrap(), [13, 16]);
        assert_eq!(
            *client.chain.time_reads.lock().unwrap(),
            [13],
            "the scan that lands reads no time"
        );
    }
}

#[cfg(test)]
mod bench {
    //! What each proof costs in process. `MIDNIGHT_BENCH_ARTIFACTS` is the package's
    //! `dist/managed`, `MIDNIGHT_BENCH_ZK_PARAMS` the parameter store, and
    //! `MIDNIGHT_BENCH_RUNS` the samples per step (10). Prints one JSON line per
    //! sample; proving wants `--release`.

    use midnight_ledger_v9::structure::INITIAL_PARAMETERS;

    use super::tests::{RecordingWallet, ScriptedChain, bidirectional_request, respond_request};
    use super::*;
    use crate::funding::plan_fee;
    use crate::funding::tests::{funded_key, replayed};

    fn env(name: &str) -> String {
        std::env::var(name).unwrap_or_else(|_| panic!("{name} must be set"))
    }

    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "needs MIDNIGHT_BENCH_ARTIFACTS and MIDNIGHT_BENCH_ZK_PARAMS"]
    async fn proving_cost() {
        let runs: usize = std::env::var("MIDNIGHT_BENCH_RUNS")
            .map(|runs| runs.parse().unwrap())
            .unwrap_or(10);
        let client = NativeIntentClient::new(
            Arc::new(ScriptedChain::new(0, 0, None)),
            RecordingWallet::default(),
            Arc::new(
                Provers::new(
                    env("MIDNIGHT_BENCH_ARTIFACTS"),
                    env("MIDNIGHT_BENCH_ZK_PARAMS"),
                )
                .unwrap(),
            ),
            NetworkId::Undeployed,
            Duration::from_secs(3600),
        );
        let deadline = Instant::now() + Duration::from_secs(3600);
        let sample = |step: &str, run: usize, took: Duration, extra: serde_json::Value| {
            println!(
                "{}",
                serde_json::json!({ "step": step, "run": run, "ms": took.as_secs_f64() * 1e3, "extra": extra })
            );
        };

        let mut base = None;
        for request in [respond_request(), bidirectional_request()] {
            let intent = client.build_intent(&request).unwrap();
            for run in 0..runs {
                let preimage = midnight_serialize::tagged_deserialize(&mut &intent[..]).unwrap();
                let started = Instant::now();
                let sealed = client.prove_respond(preimage, deadline).await.unwrap();
                sample(
                    request.circuit.name(),
                    run,
                    started.elapsed(),
                    serde_json::Value::Null,
                );
                base.get_or_insert(sealed);
            }
        }

        let base = base.unwrap();
        let (key, local) = (funded_key(), replayed());
        let ctime = local.sync_time;
        let ttl = Timestamp::from_secs(ctime.to_secs() + 180);
        let mut rng = StdRng::seed_from_u64(7);
        for run in 0..runs {
            let started = Instant::now();
            let plan = plan_fee(
                &key,
                &local,
                &[],
                &base,
                &INITIAL_PARAMETERS,
                ctime,
                ttl,
                "undeployed",
                &mut rng,
            )
            .unwrap();
            sample(
                "price_fee",
                run,
                started.elapsed(),
                serde_json::json!({ "spends": plan.spent.len() }),
            );
            let started = Instant::now();
            let fee = client.prove_fee(plan.tx, deadline).await.unwrap();
            sample("prove_fee", run, started.elapsed(), serde_json::Value::Null);
            let merged = base.merge(&fee).unwrap();
            let owed = merged.fees(&INITIAL_PARAMETERS, false).unwrap();
            assert_eq!(
                dust_deficit(&merged, owed).unwrap(),
                0,
                "the proven fee pays"
            );
        }
    }
}

#[cfg(test)]
mod live {
    //! Against a running stack: `MIDNIGHT_LIVE_*` name a node, its indexer, a deployed
    //! responder, a funded seed and the artifact directories. Proving wants `--release`.

    use super::*;
    use crate::config::{MidnightConfig, PublisherConfig};
    use crate::dust_feed::IndexerDustEvents;
    use crate::funding::{FundingWallet, dust_secret_key, parse_seed};
    use crate::rpc::publisher::{MidnightPublisherRpc, PinnedReads};
    use crate::types::MidnightAddress;
    use minocrab_publisher::{Attestation, EcdsaSignature};
    use mpc_chain_integration_core::NoopPublisherTelemetry;
    use secrecy::ExposeSecret as _;

    fn env(name: &str) -> String {
        std::env::var(name).unwrap_or_else(|_| panic!("{name} must be set"))
    }

    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "needs a running Midnight stack named by MIDNIGHT_LIVE_*"]
    async fn a_respond_and_a_bidirectional_respond_land_and_apply() {
        let _ = tracing_subscriber::fmt().with_env_filter("info").try_init();
        let config = MidnightConfig {
            node_url: env("MIDNIGHT_LIVE_NODE_URL").parse().unwrap(),
            // Unread: this test only posts.
            central_address: MidnightAddress::from_bytes([0; 32]),
            responder_address: MidnightAddress::from_hex(&env("MIDNIGHT_LIVE_RESPONDER")).unwrap(),
            publisher: PublisherConfig {
                funding_seed: env("MIDNIGHT_LIVE_SEED").into(),
                indexer_ws_url: env("MIDNIGHT_LIVE_INDEXER_WS_URL").parse().unwrap(),
                contract_artifacts_dir: env("MIDNIGHT_LIVE_ARTIFACTS").into(),
                zk_params_dir: env("MIDNIGHT_LIVE_ZK_PARAMS").into(),
                ..Default::default()
            },
            rpc: Default::default(),
            indexer: Default::default(),
        };
        config.validate().unwrap();
        let rpc = Arc::new(MidnightPublisherRpc::connect(&config).await.unwrap());
        let key =
            dust_secret_key(&parse_seed(config.publisher.funding_seed.expose_secret()).unwrap())
                .unwrap();
        let wallet = FundingWallet::start(
            key,
            Arc::new(IndexerDustEvents::new(
                config.publisher.indexer_ws_url.clone(),
            )),
            None,
            Arc::new(NoopPublisherTelemetry),
        );
        let provers = Arc::new(
            Provers::new(
                &config.publisher.contract_artifacts_dir,
                &config.publisher.zk_params_dir,
            )
            .unwrap(),
        );
        let client = NativeIntentClient::new(
            rpc.clone(),
            wallet,
            provers,
            rpc.network_id(),
            config.publisher.submit_timeout,
        );
        let responder = config.responder_address;
        let bidirectional = RespondCircuit::RespondBidirectional(Attestation {
            block_height: 123_456,
            output_kind: 0,
            serialized_output_length: 32,
            output_hash: [0x44; 32],
            digest: [0x55; 32],
        });
        for circuit in [
            RespondCircuit::Respond,
            bidirectional,
            RespondCircuit::Respond,
        ] {
            let head = rpc.finalized_head().await.unwrap();
            let state = rpc
                .contract_state(&responder, &head)
                .await
                .unwrap()
                .unwrap();
            let parameters = rpc.ledger_parameters(&head).await.unwrap();
            let request = IntentRequest {
                circuit,
                contract_address: config.responder_address,
                request_id: rand::random(),
                signature: EcdsaSignature {
                    big_r_x: [0x11; 32],
                    big_r_y: [0x22; 32],
                    s: [0x33; 32],
                    recovery_id: 1,
                },
                contract_state: state,
                ledger_parameters: parameters,
                ttl_seconds: mpc_utils::time::current_unix_timestamp() + 600,
            };
            let started = std::time::Instant::now();
            let intent = client.build(&request).await.unwrap();
            let landed = client
                .submit(&intent)
                .await
                .unwrap_or_else(|error| panic!("{}: {error:#}", circuit.name()));
            println!(
                "{}: landed {} in {:?}",
                circuit.name(),
                landed.tx_id,
                started.elapsed()
            );
        }
    }
}
