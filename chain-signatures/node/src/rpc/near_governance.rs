use crate::protocol::Governance;
use mpc_chain_integration_core::utils::retry::{
    RetryConfig, RpcFailure, SharedBackoff, is_retryable, retry_rpc,
};
use mpc_chain_near::{NearRpcGates, view_json};
use mpc_contract::errors::CheckpointError;
pub use mpc_contract::primitives::{Read, View};
use mpc_keys::hpke;
use mpc_primitives::CheckpointDigest;

use near_account_id::AccountId;
use near_crypto::InMemorySigner;
use near_fetch::Client as NearFetchClient;
use near_primitives::types::Finality;
use serde_json::json;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::time::Instant;
use url::Url;

/// Timeout for NEAR governance RPC calls (vote, join)
const NEAR_GOVERNANCE_TIMEOUT: Duration = Duration::from_secs(30);
/// Each attempt is a single send, so allow more attempts than when near-fetch
/// also retried within one.
pub(super) const NEAR_GOVERNANCE_RETRY: RetryConfig = RetryConfig {
    min_delay: Duration::from_secs(1),
    max_delay: Duration::from_secs(10),
    max_times: 5,
    jitter: true,
};

/// A resent join is a new transaction with its own deposit. A join that times out
/// before final and lands later still pays twice if the next final read misses it.
const NEAR_JOIN_RETRY: RetryConfig = RetryConfig {
    max_times: 0,
    ..NEAR_GOVERNANCE_RETRY
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CheckpointVoteOutcome {
    Submitted { threshold_reached: bool },
    Behind,
    Conflicting,
}

/// A terminal read refusal parked for a cooldown and answered from the
/// cache without an RPC: its only caller is `NodeState::Joining`'s 1 s tick
/// (protocol/mod.rs), which would otherwise re-ask a refusing endpoint every
/// second for the outage's duration. Clones share one park.
// TODO: local fix only. Once the Joining tick backs off by itself (see the
// TODO in protocol/consensus.rs), remove the park.
#[derive(Clone, Default)]
struct RefusalPark {
    inner: Arc<Mutex<Option<ParkedRefusal>>>,
}

#[derive(Clone)]
struct ParkedRefusal {
    retry_at: Instant,
    failure: RpcFailure,
}

impl RefusalPark {
    /// How long a fresh refusal parks the Err path.
    const WINDOW: Duration = Duration::from_secs(30);

    /// The cached refusal to answer with, `None` once its window elapsed.
    fn parked(&self) -> Option<anyhow::Error> {
        let inner = self.inner.lock().unwrap();
        inner
            .as_ref()
            .filter(|refusal| Instant::now() < refusal.retry_at)
            .map(|refusal| refusal.failure.clone().into())
    }

    /// Parks a terminal refusal; retryables keep the retry ladder's own
    /// pacing.
    fn park(&self, err: &anyhow::Error) {
        if is_retryable(err) {
            return;
        }
        if let Some(failure) = err
            .chain()
            .find_map(|cause| cause.downcast_ref::<RpcFailure>())
        {
            *self.inner.lock().unwrap() = Some(ParkedRefusal {
                retry_at: Instant::now() + Self::WINDOW,
                failure: failure.clone(),
            });
        }
    }

    /// Clears the park after a successful call.
    fn clear(&self) {
        self.inner.lock().unwrap().take();
    }
}

/// NEAR [`Governance`] client.
///
/// Owns the RPC connection and signer used to submit MPC governance transactions
/// and read MPC contract state (`read`) for the
/// node's contract-state watcher.
#[derive(Clone)]
pub struct NearGovernanceClient {
    client: NearFetchClient,
    contract_id: AccountId,
    my_addr: Url,
    signer: InMemorySigner,
    cipher_pk: hpke::PublicKey,
    sign_pk: near_crypto::PublicKey,
    gates: NearRpcGates,
    candidate_refusal: RefusalPark,
}

#[bon::bon]
impl NearGovernanceClient {
    #[builder]
    pub fn new(
        client: NearFetchClient,
        my_addr: &Url,
        sign_sk: &near_crypto::SecretKey,
        cipher_sk: &hpke::SecretKey,
        contract_id: &AccountId,
        signer: InMemorySigner,
        gates: NearRpcGates,
    ) -> Self {
        Self {
            client,
            contract_id: contract_id.clone(),
            my_addr: my_addr.clone(),
            signer,
            cipher_pk: cipher_sk.public_key(),
            sign_pk: sign_sk.public_key(),
            gates,
            candidate_refusal: RefusalPark::default(),
        }
    }

    /// The NEAR endpoint's shared cooldown, for retry loops outside this client.
    pub fn provider_gate(&self) -> &SharedBackoff {
        &self.gates.provider
    }

    /// Read views from the MPC contract at the latest final block.
    pub async fn read(&self, reads: Vec<Read>) -> anyhow::Result<Vec<View>> {
        retry_rpc!(
            NEAR_GOVERNANCE_TIMEOUT,
            NEAR_GOVERNANCE_RETRY,
            self.gates.provider,
            "governance_read",
            {
                view_json(
                    self.client
                        .view(&self.contract_id, "read")
                        .args_json(json!({ "reads": reads }))
                        .finality(Finality::Final),
                )
                .await
            }
        )
    }

    /// Submit a checkpoint vote.
    ///
    /// Returns a terminal outcome for successful, behind, or conflicting
    /// checkpoints. Contract-level checkpoint rejections are not retried.
    ///
    /// A single send; the retry loop in `execute_vote_checkpoint` retries it
    /// and bounds each attempt.
    pub async fn vote_checkpoint(
        &self,
        checkpoint: &CheckpointDigest,
    ) -> anyhow::Result<CheckpointVoteOutcome> {
        let call = self
            .client
            .call(&self.signer, &self.contract_id, "vote_checkpoint")
            .args_json(json!({ "checkpoint": checkpoint }))
            .max_gas();
        let transaction = self.gates.transact(call).await;

        let transaction = match transaction {
            Ok(transaction) => transaction,
            Err(err)
                if err
                    .to_string()
                    .contains(&CheckpointError::CheckpointBehind.to_string()) =>
            {
                return Ok(CheckpointVoteOutcome::Behind);
            }
            Err(err)
                if err
                    .to_string()
                    .contains(&CheckpointError::ConflictingCheckpoint.to_string()) =>
            {
                return Ok(CheckpointVoteOutcome::Conflicting);
            }
            Err(err) => {
                tracing::warn!(error = %format_args!("{err:#}"), ?checkpoint, "failed to vote for checkpoint");
                return Err(err);
            }
        };

        match transaction.into_result() {
            Ok(transaction) => Ok(CheckpointVoteOutcome::Submitted {
                threshold_reached: transaction.json()?,
            }),
            Err(err)
                if err
                    .to_string()
                    .contains(&CheckpointError::CheckpointBehind.to_string()) =>
            {
                Ok(CheckpointVoteOutcome::Behind)
            }
            Err(err)
                if err
                    .to_string()
                    .contains(&CheckpointError::ConflictingCheckpoint.to_string()) =>
            {
                Ok(CheckpointVoteOutcome::Conflicting)
            }
            Err(err) => Err(err.into()),
        }
    }
}

impl Governance for NearGovernanceClient {
    fn propose_join(&self) -> impl std::future::Future<Output = anyhow::Result<()>> + Send {
        tracing::info!(signer_id = %self.signer.account_id, "joining the protocol");
        async move {
            retry_rpc!(
                NEAR_GOVERNANCE_TIMEOUT,
                NEAR_JOIN_RETRY,
                self.gates.provider,
                "propose_join",
                {
                    let call = self
                        .client
                        .call(&self.signer, &self.contract_id, "join")
                        .args_json(json!({
                            "url": self.my_addr,
                            "cipher_pk": self.cipher_pk.to_bytes(),
                            "sign_pk": self.sign_pk,
                        }))
                        .deposit(mpc_contract::REQUIRED_JOIN_DEPOSIT)
                        .max_gas();
                    // A contract panic repeats on every retry, and retrying
                    // blocks the consensus loop. The loop calls join again.
                    self.gates
                        .transact(call)
                        .await?
                        .into_result()
                        .map_err(|err| RpcFailure::terminal(err.to_string()))?;
                    Ok(())
                }
            )
        }
    }

    fn candidate_info(
        &self,
        account_id: &AccountId,
    ) -> impl std::future::Future<
        Output = anyhow::Result<Option<mpc_contract::primitives::CandidateEntry>>,
    > + Send {
        let account_id = account_id.clone();
        async move {
            if let Some(err) = self.candidate_refusal.parked() {
                return Err(err);
            }
            let result = retry_rpc!(
                NEAR_GOVERNANCE_TIMEOUT,
                NEAR_GOVERNANCE_RETRY,
                self.gates.provider,
                "governance_candidate_info",
                {
                    view_json(
                        self.client
                            .view(&self.contract_id, "candidate_info")
                            .args_json(json!({ "account_id": account_id }))
                            // Accepted risk: in a finality lag this misses a timed-out join that
                            // lands later, so the Joining loop pays the deposit again.
                            .finality(Finality::Final),
                    )
                    .await
                }
            );
            match result {
                Ok(candidacy) => {
                    self.candidate_refusal.clear();
                    Ok(candidacy)
                }
                Err(err) => {
                    self.candidate_refusal.park(&err);
                    Err(err)
                }
            }
        }
    }

    fn vote_reshared(
        &self,
        epoch: u64,
    ) -> impl std::future::Future<Output = anyhow::Result<bool>> + Send {
        tracing::info!(%epoch, signer_id = %self.signer.account_id, "voting for reshared");
        async move {
            retry_rpc!(
                NEAR_GOVERNANCE_TIMEOUT,
                NEAR_GOVERNANCE_RETRY,
                self.gates.provider,
                "vote_reshared",
                {
                    let call = self
                        .client
                        .call(&self.signer, &self.contract_id, "vote_reshared")
                        .args_json(json!({
                            "epoch": epoch
                        }))
                        .max_gas();
                    let result = self
                        .gates
                        .transact(call)
                        .await
                        .inspect_err(|err| {
                            tracing::warn!(error = %format_args!("{err:#}"), "failed to vote for reshared");
                        })?
                        .json()?;
                    Ok(result)
                }
            )
        }
    }

    fn vote_public_key(
        &self,
        public_key: &near_crypto::PublicKey,
    ) -> impl std::future::Future<Output = anyhow::Result<bool>> + Send {
        tracing::info!(%public_key, signer_id = %self.signer.account_id, "voting for public key");
        async move {
            retry_rpc!(
                NEAR_GOVERNANCE_TIMEOUT,
                NEAR_GOVERNANCE_RETRY,
                self.gates.provider,
                "vote_public_key",
                {
                    let call = self
                        .client
                        .call(&self.signer, &self.contract_id, "vote_pk")
                        .args_json(json!({
                            "public_key": public_key
                        }))
                        .max_gas();
                    let result = self
                        .gates
                        .transact(call)
                        .await
                        .inspect_err(|err| {
                            tracing::warn!(error = %format_args!("{err:#}"), "failed to vote for public key");
                        })?
                        .json()?;
                    Ok(result)
                }
            )
        }
    }

    fn vote_threshold(
        &self,
        new_threshold: usize,
    ) -> impl std::future::Future<Output = anyhow::Result<bool>> + Send {
        tracing::info!(
            new_threshold,
            signer_id = %self.signer.account_id,
            "voting for new threshold"
        );
        async move {
            retry_rpc!(
                NEAR_GOVERNANCE_TIMEOUT,
                NEAR_GOVERNANCE_RETRY,
                self.gates.provider,
                "vote_threshold",
                {
                    let call = self
                        .client
                        .call(&self.signer, &self.contract_id, "vote_threshold")
                        .args_json(json!({
                            "new_threshold": new_threshold
                        }))
                        .max_gas();
                    let result = self
                        .gates
                        .transact(call)
                        .await
                        .inspect_err(|err| {
                            tracing::warn!(error = %format_args!("{err:#}"), "failed to vote for new threshold");
                        })?
                        .json()?;
                    Ok(result)
                }
            )
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn refused() -> anyhow::Error {
        anyhow::Error::new(RpcFailure::read_status(
            http::StatusCode::UNAUTHORIZED,
            "the endpoint refused the read".to_string(),
        ))
    }

    // The paused clock suffices here: the park owns no IO, while the read
    // path's 30 s timeout would race any request under auto-advance.
    #[tokio::test(start_paused = true)]
    async fn the_park_answers_with_the_cached_refusal_until_its_window_ends() {
        let park = RefusalPark::default();
        park.park(&refused());

        let parked = park.parked().expect("the refusal is parked");
        assert!(!is_retryable(&parked), "the terminal verdict survives");
        assert_eq!(parked.to_string(), "the endpoint refused the read");

        tokio::time::sleep(RefusalPark::WINDOW + Duration::from_millis(1)).await;
        assert!(park.parked().is_none(), "the window elapsed");
    }

    #[test]
    fn retryable_failures_do_not_park() {
        let park = RefusalPark::default();
        park.park(&RpcFailure::retryable("still flaking".to_string()).into());
        assert!(park.parked().is_none());
    }
}
