//! Finalized reads with retry: the read-partition verdict, the contract-state
//! wire policy, and the network-id decode boundary.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use anyhow::Context as _;
use http::StatusCode;
use jsonrpsee::core::client::Error as JsonrpseeClientError;
use jsonrpsee::types::error::{INVALID_PARAMS_CODE, OVERSIZED_RESPONSE_CODE};
use mpc_chain_integration_core::utils::retry::{
    RetryConfig, RpcFailure, SharedBackoff, exhausted, run_gated,
};
use subxt::SubstrateConfig;
use subxt::backend::legacy::LegacyRpcMethods;
#[cfg(feature = "sandbox")]
use subxt::backend::legacy::rpc_methods::NumberOrHex;
use subxt::backend::legacy::rpc_methods::{BlockDetails, Bytes};
use subxt::backend::rpc::RpcClient;
use subxt::ext::codec::DecodeAll as _;
use subxt::ext::subxt_rpcs::{Error as RawRpcError, UserError, rpc_params};
use subxt::utils::H256;

#[cfg(feature = "sandbox")]
use super::transport::connect_http_endpoint;
use super::transport::{MAX_CALLER_STATE_BYTES, MAX_RESPONSE_SIZE, MIN_PROVING_RESPONSE_CAP};
#[cfg(feature = "sandbox")]
use crate::config::RpcConfig;
use crate::proofs::finality::MAX_PROOF_BYTES;
use crate::types::{BlockHash, MidnightAddress, NetworkId};

const STATE_TOO_LARGE: &str = "midnight contract state exceeds the protocol limit";

/// The connected runtime is the canonical owner of the wallet network identity.
pub(super) const NETWORK_ID_ENTRY: &str = "MidnightRuntimeApi_get_network_id";

/// What produced an [`OversizedContractState`] marker. The publish path treats
/// only a client-cap refusal as terminal, because [`MAX_RESPONSE_SIZE`] is a
/// compile-time constant.
#[derive(Debug)]
enum OversizedContractStateSource {
    /// The jsonrpsee HTTP client refused the response before reading it.
    ClientCap,
    /// An RPC node returned [`OVERSIZED_RESPONSE_CODE`] with a cap at least as
    /// large as [`MIN_PROVING_RESPONSE_CAP`].
    NodeCap,
    /// The decoded state exceeded [`MAX_CALLER_STATE_BYTES`]. Used by the
    /// indexer admission path.
    DecodedLimit,
}

#[derive(Debug)]
struct OversizedContractState {
    detail: String,
    source: Option<RawRpcError>,
    provenance: OversizedContractStateSource,
}

impl std::fmt::Display for OversizedContractState {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "{STATE_TOO_LARGE}: {}", self.detail)
    }
}

impl std::error::Error for OversizedContractState {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.source
            .as_ref()
            .map(|source| source as &(dyn std::error::Error + 'static))
    }
}

pub fn oversized_contract_state(detail: impl Into<String>) -> anyhow::Error {
    anyhow::Error::new(OversizedContractState {
        detail: detail.into(),
        source: None,
        provenance: OversizedContractStateSource::DecodedLimit,
    })
}

pub fn is_oversized_contract_state(err: &anyhow::Error) -> bool {
    err.chain()
        .any(|cause| cause.is::<OversizedContractState>())
        || err
            .downcast_ref::<ReadFailed>()
            .is_some_and(|read| is_oversized_contract_state(&read.0))
}

fn decode_network_id(answer: &[u8]) -> anyhow::Result<NetworkId> {
    let mut payload = answer;
    let reported = String::decode_all(&mut payload)
        .context("midnight runtime returned a malformed network id")?;
    NetworkId::try_from(reported.as_str()).context("the midnight node reported an unknown network")
}

/// The network id of the node at `node_http_url` once it has imported block 1, or
/// `None` while it has not; an unlisted id is an error naming it, never a reported
/// value. Dials afresh on every call, so a sandbox that is still booting answers with
/// a connection error and the caller keeps polling.
#[cfg(feature = "sandbox")]
pub async fn probe_network_id(node_http_url: &str) -> anyhow::Result<Option<NetworkId>> {
    let rpc = connect_http_endpoint(node_http_url, &RpcConfig::default())?;
    let legacy = LegacyRpcMethods::<SubstrateConfig>::new(rpc);
    let block_one = legacy
        .chain_get_block_hash(Some(NumberOrHex::Number(1)))
        .await
        .context("fetching the hash of midnight block 1")?;
    if block_one.is_none() {
        return Ok(None);
    }
    network_id(&legacy).await.map(Some)
}

/// The `midnight_contractState` parameters: the address as 64 bare hex characters
/// — the one wire surface that takes it without `0x` — beside the `0x`-prefixed
/// block hash.
pub(super) async fn network_id(
    legacy: &LegacyRpcMethods<SubstrateConfig>,
) -> anyhow::Result<NetworkId> {
    let finalized = legacy
        .chain_get_finalized_head()
        .await
        .context("failed to fetch the midnight finalized head")?;
    let answer = legacy
        .state_call(NETWORK_ID_ENTRY, Some(&[]), Some(finalized))
        .await
        .context("failed to fetch the midnight network id")?;
    decode_network_id(&answer)
}

fn contract_state_params(
    address: &MidnightAddress,
    at_block_hash: &BlockHash,
) -> subxt::ext::subxt_rpcs::client::RpcParams {
    rpc_params![address.to_hex(), at_block_hash.to_string()]
}

pub(super) async fn publisher_contract_state(
    rpc: &RpcClient,
    address: &MidnightAddress,
    at_block_hash: &BlockHash,
) -> anyhow::Result<Option<Vec<u8>>> {
    let response = rpc
        .request::<String>(
            "midnight_contractState",
            contract_state_params(address, at_block_hash),
        )
        .await;

    match classify_contract_state_reply(response)? {
        ContractStateReply::State(state) => Ok(state),
        // Only the client-cap refusal is terminal on the publish path: the cap
        // is a compile-time constant, so retry cannot help. A node-cap refusal
        // is retryable because the operator can raise the node's response cap.
        ContractStateReply::TooLarge(marker)
            if matches!(marker.provenance, OversizedContractStateSource::ClientCap) =>
        {
            Err(anyhow::Error::new(marker)
                .context("the responder's state was refused by the client's own cap"))
        }
        ContractStateReply::TooLarge(marker) => {
            let err = marker.source.unwrap_or_else(|| {
                RawRpcError::User(UserError {
                    code: OVERSIZED_RESPONSE_CODE,
                    message: "response too large".into(),
                    data: None,
                })
            });
            Err(anyhow::Error::new(err).context("midnight_contractState failed"))
        }
        ContractStateReply::Other(err) => {
            Err(anyhow::Error::new(err).context("midnight_contractState failed"))
        }
    }
}

/// One `midnight_contractState` answer, classified once for both transports. The node
/// builds every rpc error as invalid-params with the reason only in the text, so
/// contract absence stays a text match under the code gate.
enum ContractStateReply {
    /// The state bytes, or `None` when the contract is not present at that block.
    State(Option<Vec<u8>>),
    /// State over [`MAX_CALLER_STATE_BYTES`]: definitive, since retrying cannot
    /// shrink a contract's state.
    TooLarge(OversizedContractState),
    /// Anything else; the transport's own policy decides.
    Other(RawRpcError),
}

fn classify_contract_state_reply(
    response: Result<String, RawRpcError>,
) -> anyhow::Result<ContractStateReply> {
    Ok(match response {
        Ok(state_hex) => ContractStateReply::State(Some(
            hex::decode(state_hex.trim_start_matches("0x"))
                .context("midnight_contractState returned non-hex state")?,
        )),
        Err(RawRpcError::User(reply))
            if reply.code == INVALID_PARAMS_CODE
                && reply.message.contains("Contract not present") =>
        {
            ContractStateReply::State(None)
        }
        // The client refuses a response over MAX_RESPONSE_SIZE before it sees the
        // bytes; that is over 16 MiB of state, so over the limit on every node.
        Err(err) if is_response_too_large(&err) => {
            ContractStateReply::TooLarge(OversizedContractState {
                detail: format!("response over the client cap of {MAX_RESPONSE_SIZE} bytes"),
                source: Some(err),
                provenance: OversizedContractStateSource::ClientCap,
            })
        }
        // The RPC node refused the response for its size. Under a cap that fits every
        // admissible state the state is over the limit on every node; under a
        // smaller cap the verdict would be that node's configuration, so the block
        // is held like any other read failure.
        Err(RawRpcError::User(reply)) if reply.code == OVERSIZED_RESPONSE_CODE => {
            match server_response_cap(&reply) {
                Some(cap) if cap >= MIN_PROVING_RESPONSE_CAP => {
                    ContractStateReply::TooLarge(OversizedContractState {
                        detail: format!("response over the rpc node's cap of {cap} bytes"),
                        source: Some(RawRpcError::User(reply)),
                        provenance: OversizedContractStateSource::NodeCap,
                    })
                }
                cap => {
                    if let Some(count) = mpc_utils::throttle::check("midnight:rpc-cap-refusal") {
                        tracing::warn!(
                            count,
                            ?cap,
                            min_cap = MIN_PROVING_RESPONSE_CAP,
                            "the midnight rpc node's response cap refused a contract state"
                        );
                    }
                    ContractStateReply::Other(RawRpcError::User(reply))
                }
            }
        }
        Err(err) => ContractStateReply::Other(err),
    })
}

/// The cap a jsonrpsee server names in its oversized-response error, whose data is
/// the string `Exceeded max limit of <bytes>` (jsonrpsee-core 0.24.10,
/// `server/method_response.rs`).
fn server_response_cap(reply: &UserError) -> Option<usize> {
    let data: String = serde_json::from_str(reply.data.as_ref()?.get()).ok()?;
    data.strip_prefix("Exceeded max limit of ")?.parse().ok()
}

/// The indexer's limit on a caller state it did receive. The publisher reads the
/// responder through the same classifier and is not bound by it.
fn admit_caller_state(state: Option<Vec<u8>>) -> anyhow::Result<Option<Vec<u8>>> {
    match state {
        Some(state) if state.len() > MAX_CALLER_STATE_BYTES => Err(oversized_contract_state(
            format!("{} bytes, limit {MAX_CALLER_STATE_BYTES}", state.len()),
        )),
        state => Ok(state),
    }
}

/// Whether the RPC node refused to send its answer for its size.
fn is_refused_for_size(error: &RawRpcError) -> bool {
    matches!(error, RawRpcError::User(reply) if reply.code == OVERSIZED_RESPONSE_CODE)
}

/// Whether the jsonrpsee HTTP transport refused the response body for its size:
/// up front on a `Content-Length` over the cap, or while streaming a body without
/// one.
fn is_response_too_large(error: &RawRpcError) -> bool {
    use jsonrpsee::core::http_helpers::HttpError;

    let RawRpcError::Client(client_error) = error else {
        return false;
    };
    let Some(JsonrpseeClientError::Transport(transport_error)) =
        client_error.downcast_ref::<JsonrpseeClientError>()
    else {
        return false;
    };
    match transport_error.downcast_ref::<jsonrpsee::http_client::transport::Error>() {
        Some(jsonrpsee::http_client::transport::Error::Http(HttpError::TooLarge)) => true,
        Some(jsonrpsee::http_client::transport::Error::Http(HttpError::Stream(stream))) => {
            stream.is::<http_body_util::LengthLimitError>()
        }
        _ => false,
    }
}

/// The bare payload of the ledger-parameters `Result<Vec<u8>, _>` runtime-API answer
/// at `MidnightRuntimeApi` version 2 (node 2.0.0-rc.4). `None` is the `Err` variant:
/// only its discriminant is decoded, so an unseen ledger error stays `Err`.
pub(super) fn unwrap_runtime_api_result(answer: &[u8]) -> anyhow::Result<Option<Vec<u8>>> {
    let (variant, mut payload) = answer
        .split_first()
        .context("runtime api returned an empty Result envelope")?;
    match *variant {
        0 => Ok(Some(
            Vec::<u8>::decode_all(&mut payload)
                .context("runtime api Ok payload is not a SCALE Vec<u8>")?,
        )),
        1 => Ok(None),
        other => anyhow::bail!("runtime api returned Result variant {other}"),
    }
}

/// What the node answers to `grandpa_proveFinality`.
pub(super) enum FinalityAnswer {
    Proof(Vec<u8>),
    Missing,
    /// Over the node's response cap, the client's, or [`MAX_PROOF_BYTES`].
    TooLarge,
}

/// The one-shot reads over an explicit transport, so offline tests can drive them.
pub(super) struct Reads {
    rpc: RpcClient,
    legacy: LegacyRpcMethods<SubstrateConfig>,
    request_timeout: Duration,
    retry: RetryConfig,
    gate: SharedBackoff,
    /// Receives gate windows armed by throttled reads, in milliseconds.
    parked_ms: Option<Arc<AtomicU64>>,
}

/// The HTTP status a read carrier or raw transport rejection carries, if any.
/// jsonrpsee stores a parsed `StatusCode` as u16 (jsonrpsee-http-client 0.24.10
/// src/transport.rs:337), so `from_u16` cannot fail on what it produces.
pub fn rejected_http_status(error: &anyhow::Error) -> Option<StatusCode> {
    error.chain().find_map(|cause| {
        if let Some(failure) = cause.downcast_ref::<RpcFailure>() {
            return failure.status();
        }
        let RawRpcError::Client(client_error) = cause.downcast_ref::<RawRpcError>()? else {
            return None;
        };
        let JsonrpseeClientError::Transport(transport_error) =
            client_error.downcast_ref::<JsonrpseeClientError>()?
        else {
            return None;
        };
        let jsonrpsee::http_client::transport::Error::Rejected { status_code } =
            transport_error.downcast_ref::<jsonrpsee::http_client::transport::Error>()?
        else {
            return None;
        };
        StatusCode::from_u16(*status_code).ok()
    })
}

/// The read-path verdict for a node error: oversized state terminal, an
/// upstream carrier verbatim, else the read partition over the typed status.
/// A bare 403 is a throttle: Midnight node rate-limits with it.
pub fn read_verdict(error: &anyhow::Error) -> RpcFailure {
    if is_oversized_contract_state(error) {
        return RpcFailure::terminal(format!("{error:#}"));
    }
    if let Some(failure) = RpcFailure::from_read_chain(error) {
        return failure;
    }
    match rejected_http_status(error) {
        Some(StatusCode::FORBIDDEN) => {
            RpcFailure::throttled_with_status(StatusCode::FORBIDDEN, format!("{error:#}"))
        }
        Some(status) => RpcFailure::read_status(status, format!("{error:#}")),
        None => RpcFailure::retryable(format!("{error:#}")),
    }
}

/// The failed read above its carrier at the root (anyhow's `chain()` skips
/// `context` values): reachable only via `downcast_ref::<ReadFailed>`, the
/// field preserves the typed cause beyond the carrier's render, and
/// [`is_oversized_contract_state`] recurses into it for the size marker.
#[derive(Debug, thiserror::Error)]
#[error("a midnight read failed")]
struct ReadFailed(#[source] anyhow::Error);

/// Attaches `error`'s computed [`RpcFailure`] verdict as the root carrier over
/// [`ReadFailed`]`(error)`, so [`run_gated`] classifies reads by the typed verdict
/// and never re-decides one from rendered text (a node 4000 error saying "429"
/// stays a non-throttle). An upstream carrier is returned verbatim by
/// [`read_verdict`], so re-wrapping a carried error keeps the first verdict.
pub fn attach_read_carrier(error: anyhow::Error) -> anyhow::Error {
    anyhow::Error::new(read_verdict(&error)).context(ReadFailed(error))
}

/// Ordinary retryables climb the ladder. Terminal reads and throttles do not.
/// [`Reads::retry_read`] reattempts throttles outside that budget.
fn is_read_retryable(error: &anyhow::Error) -> bool {
    let verdict = read_verdict(error);
    !(verdict.is_terminal() || verdict.is_throttled())
}

impl Reads {
    pub(super) fn new(
        rpc: RpcClient,
        request_timeout: Duration,
        retry: RetryConfig,
        gate: SharedBackoff,
    ) -> Self {
        Self {
            legacy: LegacyRpcMethods::<SubstrateConfig>::new(rpc.clone()),
            rpc,
            request_timeout,
            retry,
            gate,
            parked_ms: None,
        }
    }

    pub(super) fn with_park_register(mut self, parked_ms: Arc<AtomicU64>) -> Self {
        self.parked_ms = Some(parked_ms);
        self
    }

    pub(super) async fn retry_read<T, F, Fut>(
        &self,
        operation: &'static str,
        attempt: F,
    ) -> anyhow::Result<T>
    where
        F: FnMut() -> Fut,
        Fut: std::future::Future<Output = anyhow::Result<T>>,
    {
        self.retry_read_with(self.retry, operation, attempt).await
    }

    // TODO: make the read layer own cancellation and park
    // accounting, then remove reattempt_throttle and through_throttle.
    async fn retry_read_with<T, F, Fut>(
        &self,
        retry: RetryConfig,
        operation: &'static str,
        mut attempt: F,
    ) -> anyhow::Result<T>
    where
        F: FnMut() -> Fut,
        Fut: std::future::Future<Output = anyhow::Result<T>>,
    {
        let mut retry_count = 0u32;
        // Throttles reuse the ordinary retry ladder without consuming a rung.
        use mpc_chain_integration_core::backon::BackoffBuilder as _;
        let mut backoff = retry.build().build();
        loop {
            let future = attempt();
            let result = run_gated(&self.gate, operation, async {
                tokio::time::timeout(self.request_timeout, future)
                    .await
                    .map_err(|_| {
                        anyhow::anyhow!("operation timed out after {:?}", self.request_timeout)
                    })?
                    .map_err(attach_read_carrier)
            })
            .await;
            match result {
                Ok(value) => return Ok(value),
                Err(error) if read_verdict(&error).is_throttled() => {
                    // Credit the window the next run_gated waits out.
                    if let Some(parked_ms) = self.parked_ms.as_deref() {
                        parked_ms
                            .fetch_add(self.gate.remaining().as_millis() as u64, Ordering::Relaxed);
                    }
                }
                Err(error) => {
                    if !is_read_retryable(&error) {
                        return Err(exhausted(error, retry_count));
                    }
                    let Some(retry_in) = backoff.next() else {
                        return Err(exhausted(error, retry_count));
                    };
                    retry_count += 1;
                    tracing::warn!(
                        operation,
                        attempt = retry_count,
                        error = %format_args!("{error:#}"),
                        ?retry_in,
                        "RPC call failed, retrying"
                    );
                    tokio::time::sleep(retry_in).await;
                }
            }
        }
    }

    pub(super) async fn finalized_head(&self) -> anyhow::Result<H256> {
        self.retry_read("midnight_finalized_head", || async {
            self.legacy
                .chain_get_finalized_head()
                .await
                .map_err(anyhow::Error::new)
                .context("failed to fetch the midnight finalized head")
        })
        .await
    }

    pub(super) async fn header(
        &self,
        hash: H256,
    ) -> anyhow::Result<Option<<SubstrateConfig as subxt::Config>::Header>> {
        self.retry_read("midnight_header", || async {
            self.legacy
                .chain_get_header(Some(hash))
                .await
                .map_err(anyhow::Error::new)
                .context("failed to fetch a block header")
        })
        .await
    }

    /// Header and body in one call: `chain_getBlock` carries the header.
    pub(super) async fn block(
        &self,
        hash: H256,
    ) -> anyhow::Result<Option<BlockDetails<SubstrateConfig>>> {
        self.block_with(hash, self.retry).await
    }

    /// [`block`](Self::block) in a single attempt.
    pub(super) async fn block_once(
        &self,
        hash: H256,
    ) -> anyhow::Result<Option<BlockDetails<SubstrateConfig>>> {
        let once = RetryConfig {
            max_times: 0,
            ..self.retry
        };
        self.block_with(hash, once).await
    }

    async fn block_with(
        &self,
        hash: H256,
        retry: RetryConfig,
    ) -> anyhow::Result<Option<BlockDetails<SubstrateConfig>>> {
        self.retry_read_with(retry, "midnight_block", || async {
            self.legacy
                .chain_get_block(Some(hash))
                .await
                .map_err(anyhow::Error::new)
                .context("failed to fetch a midnight block")
        })
        .await
    }

    /// `grandpa_proveFinality`: a justification for `number` or a later block of the same
    /// authority set, with the headers in between.
    pub(super) async fn finality_proof(&self, number: u32) -> anyhow::Result<FinalityAnswer> {
        self.retry_read("midnight_finality_proof", || async {
            let answer: Result<Option<Bytes>, _> = self
                .rpc
                .request("grandpa_proveFinality", rpc_params![number])
                .await;
            match answer {
                Ok(Some(proof)) if proof.0.len() > MAX_PROOF_BYTES => Ok(FinalityAnswer::TooLarge),
                Ok(Some(proof)) => Ok(FinalityAnswer::Proof(proof.0)),
                Ok(None) => Ok(FinalityAnswer::Missing),
                Err(err) if is_response_too_large(&err) || is_refused_for_size(&err) => {
                    Ok(FinalityAnswer::TooLarge)
                }
                Err(err) => Err(anyhow::Error::new(err).context(format!(
                    "failed to fetch a finality proof for block {number}"
                ))),
            }
        })
        .await
    }

    /// `state_getReadProof`: the trie nodes that prove `keys` in the state of block `at`.
    pub(super) async fn read_proof(
        &self,
        keys: &[&[u8]],
        at: H256,
    ) -> anyhow::Result<Vec<Vec<u8>>> {
        self.retry_read("midnight_read_proof", || async {
            let proof = self
                .legacy
                .state_get_read_proof(keys.iter().copied(), Some(at))
                .await
                .map_err(anyhow::Error::new)
                .context("failed to fetch a midnight state proof")?;
            Ok(proof.proof.into_iter().map(|node| node.0).collect())
        })
        .await
    }

    pub(super) async fn contract_state(
        &self,
        address: &MidnightAddress,
        at_block_hash: &BlockHash,
    ) -> anyhow::Result<Option<Vec<u8>>> {
        self.retry_read("midnight_contractState", || async {
            let response: Result<String, _> = self
                .rpc
                .request(
                    "midnight_contractState",
                    contract_state_params(address, at_block_hash),
                )
                .await;

            match classify_contract_state_reply(response)? {
                ContractStateReply::State(state) => admit_caller_state(state),
                ContractStateReply::TooLarge(err) => Err(anyhow::Error::new(err)),
                ContractStateReply::Other(err) => {
                    Err(anyhow::Error::new(err).context("midnight_contractState failed"))
                }
            }
        })
        .await
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::rpc::support::*;

    use crate::rpc::publisher::MidnightPublisherRpc;
    use crate::rpc::transport::connect_http;
    use crate::submit_error::SubmitError;
    use jsonrpsee::RpcModule;
    use jsonrpsee::server::ServerBuilder;
    use mpc_chain_integration_core::utils::retry::RpcFailure;
    use mpc_chain_integration_core::utils::retry::{is_provider_throttled, is_retryable};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
    use subxt::backend::rpc::RawValue;
    use subxt::ext::codec::Encode as _;
    use subxt::ext::subxt_rpcs::UserError;

    #[tokio::test]
    async fn real_http_statuses_follow_the_read_partition() {
        // Terminal reads fail immediately and ordinary retryables spend the ladder.
        for (status, reason, expected_attempts) in [
            (404, "Not Found", 1),
            (409, "Conflict", 3),
            (500, "Internal Server Error", 3),
        ] {
            let (address, calls, server) = http_status_server(status, reason).await;
            let config = http_config(address);
            let reads = Reads::new(
                connect_http(&config).expect("build request-only client"),
                Duration::from_secs(1),
                attempts(2),
                SharedBackoff::new(),
            );

            let err = tokio::time::timeout(Duration::from_secs(1), reads.finalized_head())
                .await
                .expect("bounded retry policy timed out")
                .expect_err("an HTTP rejection must fail the read");
            server.abort();
            let _ = server.await;

            assert_eq!(
                rejected_http_status(&err),
                Some(StatusCode::from_u16(status).unwrap()),
                "status {status} was lost from the typed error chain: {err:#}"
            );
            assert_eq!(
                calls.load(Ordering::SeqCst),
                expected_attempts,
                "HTTP {status} used the wrong retry policy"
            );
        }

        // Standing throttles stay parked rather than returning an error.
        for (status, reason) in [
            (403, "Forbidden"),
            (429, "Too Many Requests"),
            (402, "Payment Required"),
        ] {
            let (address, calls, server) = http_status_server(status, reason).await;
            let config = http_config(address);
            let reads = Reads::new(
                connect_http(&config).expect("build request-only client"),
                Duration::from_secs(1),
                attempts(2),
                SharedBackoff::new(),
            );
            let read = tokio::spawn(async move { reads.finalized_head().await });
            let deadline = std::time::Instant::now() + Duration::from_secs(5);
            while calls.load(Ordering::SeqCst) == 0 {
                assert!(
                    std::time::Instant::now() < deadline,
                    "the throttled read never reached the node"
                );
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            tokio::time::sleep(Duration::from_millis(300)).await;
            assert!(
                !read.is_finished(),
                "a standing {status} must keep the read parked, not return"
            );
            read.abort();
            server.abort();
            let _ = server.await;

            assert_eq!(
                calls.load(Ordering::SeqCst),
                1,
                "HTTP {status} must park after one wire call, not climb the ladder"
            );
        }
    }

    #[tokio::test]
    async fn a_throttled_read_reattempts_in_place_paced_by_the_gate() {
        let head = format!("0x{}", hex::encode([0x43u8; 32]));
        let node = scripted_rpc_node(&[(
            "chain_getFinalizedHead",
            vec![Err(403), Err(403), Ok(serde_json::Value::String(head))],
        )])
        .await;
        let mut config = http_config(node.address);
        config.rpc.request_timeout = Duration::from_millis(100);
        let gate =
            SharedBackoff::with_cooldowns(Duration::from_millis(200), Duration::from_millis(400));
        let parked_ms = Arc::new(AtomicU64::new(0));
        let reads = Reads::new(
            connect_http(&config).expect("build request-only client"),
            config.rpc.request_timeout,
            attempts(2),
            gate.clone(),
        )
        .with_park_register(parked_ms.clone());

        let head = tokio::time::timeout(Duration::from_secs(5), reads.finalized_head())
            .await
            .expect("the gate-paced reattempts stay bounded")
            .expect("the throttled read reattempts until it succeeds");

        assert_eq!(head, H256::from([0x43u8; 32]));
        // Two throttles must not exhaust the ordinary retry budget.
        assert_eq!(
            node.calls("chain_getFinalizedHead"),
            3,
            "each throttle reattempts once, outside the ladder's budget"
        );
        let parked = Duration::from_millis(parked_ms.load(Ordering::SeqCst));
        assert!(
            parked >= Duration::from_millis(500),
            "each reattempt charges the window the gate armed, charged {parked:?}"
        );
    }

    /// The structured RPC cause under a carried read failure.
    fn carried_rpc_cause(error: &anyhow::Error) -> Option<&RawRpcError> {
        error.downcast_ref::<ReadFailed>().and_then(|read| {
            read.0
                .chain()
                .find_map(|cause| cause.downcast_ref::<RawRpcError>())
        })
    }

    #[tokio::test]
    async fn a_text_429_node_error_retries_its_budget_without_engaging_the_gate() {
        let server = ServerBuilder::default()
            .build("127.0.0.1:0")
            .await
            .expect("bind HTTP rpc server");
        let address = server.local_addr().expect("HTTP rpc server address");
        let mut module = RpcModule::new(());
        module
            .register_method("chain_getFinalizedHead", |_, _, _| {
                Err::<String, _>(jsonrpsee::types::ErrorObjectOwned::owned(
                    4000,
                    "429 Too Many Requests".to_owned(),
                    None::<serde_json::Value>,
                ))
            })
            .expect("register finalized-head method");
        let _handle = server.start(module);

        // A long base makes any gate engagement observable as a non-zero
        // remaining window at the end of the ladder.
        let gate = SharedBackoff::with_cooldowns(Duration::from_secs(60), Duration::from_secs(300));
        let calls = Arc::new(AtomicUsize::new(0));
        let counted = CountingRpc {
            inner: connect_http(&http_config(address)).expect("build transport"),
            calls: calls.clone(),
        };
        let reads = Reads::new(
            RpcClient::new(counted),
            READ_TIMEOUT,
            attempts(2),
            gate.clone(),
        );

        let err = tokio::time::timeout(Duration::from_secs(5), reads.finalized_head())
            .await
            .expect("the statusless read is bounded")
            .expect_err("the node's 4000 error fails the read");

        // (a) the ordinary retry budget is spent: 1 + max_times wire calls.
        assert_eq!(
            calls.load(Ordering::SeqCst),
            3,
            "a statusless 4000 error must climb the whole ladder"
        );
        // (b) the shared cooldown never engaged: the typed verdict, not the
        // rendered "429", decides at the gate.
        assert_eq!(
            gate.remaining(),
            Duration::ZERO,
            "a rendered 429 must not engage the gate: {err:#}"
        );
        let verdict = read_verdict(&err);
        assert!(!verdict.is_terminal(), "{err:#}");
        assert!(!verdict.is_throttled(), "{err:#}");
        assert!(!is_provider_throttled(&err), "{err:#}");
        assert_eq!(
            rejected_http_status(&err),
            None,
            "a node 4000 error carries no HTTP status"
        );
        let cause = carried_rpc_cause(&err).expect("retry must retain the structured RPC cause");
        let RawRpcError::User(user) = cause else {
            panic!("unexpected structured cause: {cause:?}");
        };
        assert_eq!(user.code, 4000);
        assert_eq!(user.message, "429 Too Many Requests");
    }

    #[test]
    fn an_oversized_marker_under_the_read_carrier_is_still_found() {
        let carried = attach_read_carrier(oversized_contract_state("42 bytes").context("a read"));
        assert!(is_oversized_contract_state(&carried), "{carried:#}");
        assert!(read_verdict(&carried).is_terminal(), "{carried:#}");

        // The submit boundary re-attaches over retry_read's carried errors;
        // the descent is recursive, so the marker survives both layers.
        let twice = attach_read_carrier(carried);
        assert!(is_oversized_contract_state(&twice), "{twice:#}");
        assert!(read_verdict(&twice).is_terminal(), "{twice:#}");
    }

    /// jsonrpsee's `Rejected` wire shape (jsonrpsee-http-client 0.24.10
    /// src/transport.rs:376), as a raw HTTP status fails these reads.
    fn rejected_read(status: u16) -> anyhow::Error {
        let transport = jsonrpsee::http_client::transport::Error::Rejected {
            status_code: status,
        };
        let client = JsonrpseeClientError::Transport(Box::new(transport));
        anyhow::Error::new(RawRpcError::Client(Box::new(client)))
            .context("failed to fetch the midnight finalized head")
    }

    #[test]
    fn every_http_status_classifies_under_the_read_partition() {
        // Every status jsonrpsee can report — parsed StatusCode, so 100..=599
        // (jsonrpsee-http-client 0.24.10 src/transport.rs:337) — at both call
        // sites of the shared derivation. 402/403/429 are throttled, not terminal.
        for code in 100..=599u16 {
            let read = attach_read_carrier(rejected_read(code));
            let node = SubmitError::Node {
                source: rejected_read(code),
            }
            .into_publish_error();
            for error in [&read, &node] {
                assert_eq!(
                    is_retryable(error),
                    !matches!(code, 400 | 401 | 404 | 405),
                    "{code}: {error:#}"
                );
                assert_eq!(
                    is_provider_throttled(error),
                    matches!(code, 402 | 403 | 429),
                    "{code}: {error:#}"
                );
            }
            assert_eq!(
                is_read_retryable(&rejected_read(code)),
                !matches!(code, 400 | 401 | 402 | 403 | 404 | 405 | 429),
                "{code}"
            );
        }
    }

    #[test]
    fn a_statusless_read_failure_is_retryable_and_never_throttled() {
        // No typed status means no gate, however status-like the render.
        let node_answer = RawRpcError::User(UserError {
            code: 4000,
            message: "429 Too Many Requests".into(),
            data: None,
        });
        let error = attach_read_carrier(
            anyhow::Error::new(node_answer).context("midnight_contractState failed"),
        );
        assert!(is_retryable(&error), "{error:#}");
        assert!(!is_provider_throttled(&error), "{error:#}");
    }

    #[test]
    fn upstream_carriers_win_over_the_read_derivation() {
        let terminal = attach_read_carrier(
            anyhow::Error::new(RpcFailure::terminal("upstream refused".to_string()))
                .context("a read"),
        );
        assert!(!is_retryable(&terminal), "{terminal:#}");

        // The carrier's verdict wins over the read partition its status implies.
        let retryable = attach_read_carrier(
            anyhow::Error::new(RpcFailure::retryable_with_status(
                StatusCode::FORBIDDEN,
                "upstream retry".to_string(),
            ))
            .context("a read"),
        );
        assert!(is_retryable(&retryable), "{retryable:#}");
        assert!(!is_provider_throttled(&retryable), "{retryable:#}");
    }

    /// A real jsonrpsee server refuses a response over its cap. Under a cap that
    /// fits every admissible state that proves the state is over the limit; under
    /// a smaller cap it is the node's configuration, so the read is retried.
    #[tokio::test]
    async fn server_response_cap_refusal_is_a_drop_only_under_an_admissible_cap() {
        for (server_cap, state_bytes, expected_drop, expected_attempts) in [
            (15 * 1024 * 1024, 8 * 1024 * 1024, true, 1),
            (64 * 1024, 100 * 1024, false, 3),
        ] {
            let server = ServerBuilder::default()
                .max_response_body_size(server_cap)
                .build("127.0.0.1:0")
                .await
                .expect("bind HTTP rpc server");
            let address = server.local_addr().expect("HTTP rpc server address");
            let mut module = RpcModule::new(());
            module
                .register_method("midnight_contractState", move |_, _, _| {
                    "ab".repeat(state_bytes)
                })
                .expect("register state method");
            let _handle = server.start(module);

            let config = http_config(address);
            let calls = Arc::new(AtomicUsize::new(0));
            let counted = CountingRpc {
                inner: connect_http(&config).expect("build transport"),
                calls: calls.clone(),
            };
            let reads = Reads::new(
                RpcClient::new(counted),
                READ_TIMEOUT,
                attempts(2),
                SharedBackoff::new(),
            );
            let err = reads
                .contract_state(&test_address(), &test_at_hash())
                .await
                .expect_err("the server refuses the response");
            assert_eq!(
                is_oversized_contract_state(&err),
                expected_drop,
                "cap {server_cap}: {err:#}"
            );
            assert_eq!(
                calls.load(Ordering::SeqCst),
                expected_attempts,
                "cap {server_cap}"
            );
        }
    }

    /// A state both caps let through is still bounded by the decoded length.
    #[tokio::test]
    async fn a_state_over_the_limit_but_under_both_caps_is_a_drop() {
        let server = ServerBuilder::default()
            .max_response_body_size(MAX_RESPONSE_SIZE)
            .build("127.0.0.1:0")
            .await
            .expect("bind HTTP rpc server");
        let address = server.local_addr().expect("HTTP rpc server address");
        let mut module = RpcModule::new(());
        module
            .register_method("midnight_contractState", |_, _, _| {
                "ab".repeat(MAX_CALLER_STATE_BYTES + 1)
            })
            .expect("register state method");
        let _handle = server.start(module);

        let calls = Arc::new(AtomicUsize::new(0));
        let counted = CountingRpc {
            inner: connect_http(&http_config(address)).expect("build transport"),
            calls: calls.clone(),
        };
        let reads = Reads::new(
            RpcClient::new(counted),
            READ_TIMEOUT,
            attempts(2),
            SharedBackoff::new(),
        );
        let err = reads
            .contract_state(&test_address(), &test_at_hash())
            .await
            .expect_err("one byte over the limit");
        assert!(is_oversized_contract_state(&err), "{err:#}");
        assert_eq!(calls.load(Ordering::SeqCst), 1, "a drop is not retried");
    }

    #[test]
    fn contract_state_limit_is_on_the_decoded_length() {
        let at_limit = vec![0xab; MAX_CALLER_STATE_BYTES];
        assert_eq!(
            admit_caller_state(Some(at_limit.clone()))
                .expect("a state at the limit is admitted")
                .map(|state| state.len()),
            Some(MAX_CALLER_STATE_BYTES)
        );
        assert_eq!(admit_caller_state(None).expect("absence is a value"), None);

        let mut over = at_limit;
        over.push(0xcd);
        let err = admit_caller_state(Some(over)).expect_err("one byte over is too large");
        assert!(is_oversized_contract_state(&err));
    }

    const NOT_PRESENT_MSG: &str = "Contract not present at the requested address";
    const UNSERVABLE_MSG: &str = "Unable to get requested contract state";

    fn stub_reads(reply: Canned, retry: RetryConfig) -> (Reads, Arc<AtomicUsize>) {
        let (rpc, calls) = stub_rpc(reply);
        (
            Reads::new(rpc, READ_TIMEOUT, retry, SharedBackoff::new()),
            calls,
        )
    }

    /// Pins the wire pair both transports send: the address bare 64-hex, the block
    /// hash `0x`-prefixed — the one seam where the two conventions meet.
    #[tokio::test]
    async fn contract_state_params_pin_the_bare_address_and_prefixed_hash() {
        let server = ServerBuilder::default()
            .build("127.0.0.1:0")
            .await
            .expect("bind HTTP rpc server");
        let address = server.local_addr().expect("HTTP rpc server address");
        let mut module = RpcModule::new(());
        module
            .register_method("midnight_contractState", |params, _, _| {
                assert_eq!(
                    params.parse::<Vec<String>>().unwrap(),
                    [ADDRESS, AT_HASH],
                    "the address must be bare 64-hex and the block hash 0x-prefixed"
                );
                "0xcafe"
            })
            .expect("register state method");
        let _handle = server.start(module);

        let rpc = connect_http(&http_config(address)).expect("build transport");
        let reads = Reads::new(rpc.clone(), READ_TIMEOUT, attempts(1), SharedBackoff::new());
        reads
            .contract_state(&test_address(), &test_at_hash())
            .await
            .expect("the reader must succeed against the stub")
            .expect("the stub serves a state");
        publisher_contract_state(&rpc, &test_address(), &test_at_hash())
            .await
            .expect("the publisher must succeed against the stub")
            .expect("the stub serves a state");
    }

    #[tokio::test]
    async fn contract_state_reply_policy_is_typed_and_budgeted() {
        const DATA: &str = r#"{"detail":"recover me"}"#;
        let (publisher_rpc, _) = stub_rpc(Canned::UserWithData(
            INVALID_PARAMS_CODE,
            UNSERVABLE_MSG,
            DATA,
        ));
        let publisher_error =
            publisher_contract_state(&publisher_rpc, &test_address(), &test_at_hash())
                .await
                .expect_err("the node reply is a publisher read failure");
        let publisher_cause = publisher_error
            .chain()
            .find_map(|cause| cause.downcast_ref::<RawRpcError>())
            .expect("the publisher must retain the structured RPC cause");
        let RawRpcError::User(publisher_user) = publisher_cause else {
            panic!("unexpected publisher cause: {publisher_cause:?}");
        };
        assert_eq!(publisher_user.code, INVALID_PARAMS_CODE);
        assert_eq!(publisher_user.message, UNSERVABLE_MSG);
        assert_eq!(
            publisher_user.data.as_deref().map(RawValue::get),
            Some(DATA)
        );

        let (reads, calls) = stub_reads(
            Canned::User(INVALID_PARAMS_CODE, NOT_PRESENT_MSG),
            attempts(2),
        );
        assert_eq!(
            reads
                .contract_state(&test_address(), &test_at_hash())
                .await
                .expect("contract-not-present is a value"),
            None
        );
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        for (reply, expected_class, expected_attempts) in [
            (
                Canned::UserWithData(INVALID_PARAMS_CODE, UNSERVABLE_MSG, DATA),
                false,
                3,
            ),
            // a refusal that does not name its cap is held
            (
                Canned::UserWithData(
                    OVERSIZED_RESPONSE_CODE,
                    "state exceeds the response limit",
                    DATA,
                ),
                false,
                3,
            ),
            (Canned::UserWithData(12345, STATE_TOO_LARGE, DATA), false, 3),
            // the cap the refusal names decides: admissible cap proves the size
            (
                Canned::UserWithData(
                    OVERSIZED_RESPONSE_CODE,
                    "Response is too big",
                    r#""Exceeded max limit of 15728640""#,
                ),
                true,
                1,
            ),
            (
                Canned::UserWithData(
                    OVERSIZED_RESPONSE_CODE,
                    "Response is too big",
                    r#""Exceeded max limit of 65536""#,
                ),
                false,
                3,
            ),
            (Canned::ClientErr, false, 3),
            (Canned::ClientTooLarge, true, 1),
        ] {
            let (reads, calls) = stub_reads(reply, attempts(2));
            let err = reads
                .contract_state(&test_address(), &test_at_hash())
                .await
                .expect_err("the canned node answer is a failure");

            assert_eq!(is_oversized_contract_state(&err), expected_class, "{err:#}");
            let cause = carried_rpc_cause(&err)
                .expect("retry must retain the structured RPC cause under the carrier");
            match (reply, cause) {
                (Canned::UserWithData(code, message, data), RawRpcError::User(user)) => {
                    assert_eq!(user.code, code);
                    assert_eq!(user.message, message);
                    assert_eq!(user.data.as_deref().map(RawValue::get), Some(data));
                }
                (Canned::ClientErr | Canned::ClientTooLarge, RawRpcError::Client(_)) => {}
                _ => panic!("unexpected structured cause: {cause:?}"),
            }
            assert_eq!(
                calls.load(Ordering::SeqCst),
                expected_attempts,
                "classification changed the retry policy"
            );
        }
    }

    #[test]
    fn network_id_decoder_consumes_the_whole_scale_value() {
        let encoded = "preview".to_string().encode();
        assert_eq!(decode_network_id(&encoded).unwrap(), NetworkId::Preview);

        let mut trailing = encoded;
        trailing.push(0xff);
        let err = decode_network_id(&trailing)
            .expect_err("a trailing byte must make the network id malformed");
        assert!(
            err.to_string()
                .contains("midnight runtime returned a malformed network id"),
            "the decoder boundary must identify the malformed network id: {err:#}"
        );
    }

    #[test]
    fn an_unknown_network_id_fails_the_decode_boundary_with_the_reported_id() {
        let err = decode_network_id(&"devnet".to_string().encode())
            .expect_err("the publisher builds for no unknown network");
        assert!(
            format!("{err:#}").contains("'devnet'"),
            "the refusal must name the node's answer: {err:#}"
        );
    }

    #[tokio::test]
    async fn connect_refuses_a_node_on_an_unlisted_network() {
        let server = ServerBuilder::default()
            .build("127.0.0.1:0")
            .await
            .expect("bind HTTP rpc server");
        let address = server.local_addr().expect("HTTP rpc server address");
        let mut module = RpcModule::new(());
        module
            .register_method("chain_getFinalizedHead", |_, _, _| hash_of_byte(0x43))
            .expect("register finalized-head method");
        let devnet = "devnet".to_string().encode();
        module
            .register_method("state_call", move |params, _, _| {
                let (method, _, _) = params.parse::<(String, String, String)>().unwrap();
                assert_eq!(method, NETWORK_ID_ENTRY);
                format!("0x{}", hex::encode(&devnet))
            })
            .expect("register state-call method");
        let _handle = server.start(module);

        let error = MidnightPublisherRpc::connect(&http_config(address))
            .await
            .err()
            .expect("a node on an unlisted network must not connect");
        let rendered = format!("{error:#}");
        assert!(rendered.contains("'devnet'"), "{rendered}");
        assert!(rendered.contains("unknown network"), "{rendered}");
    }

    /// An unlisted id errors naming it — deterministic, unlike `None`, which is
    /// reserved for a node that has not imported block 1 yet.
    #[cfg(feature = "sandbox")]
    #[tokio::test]
    async fn probing_a_node_on_an_unlisted_network_errors_with_the_reported_id() {
        let server = ServerBuilder::default()
            .build("127.0.0.1:0")
            .await
            .expect("bind HTTP rpc server");
        let address = server.local_addr().expect("HTTP rpc server address");
        let mut module = RpcModule::new(());
        module
            .register_method("chain_getBlockHash", |_, _, _| hash_of_byte(0x43))
            .expect("register block-hash method");
        module
            .register_method("chain_getFinalizedHead", |_, _, _| hash_of_byte(0x43))
            .expect("register finalized-head method");
        let devnet = "devnet".to_string().encode();
        module
            .register_method("state_call", move |params, _, _| {
                let (method, _, _) = params.parse::<(String, String, String)>().unwrap();
                assert_eq!(method, NETWORK_ID_ENTRY);
                format!("0x{}", hex::encode(&devnet))
            })
            .expect("register state-call method");
        let _handle = server.start(module);

        let error = probe_network_id(&format!("http://{address}"))
            .await
            .expect_err("an unlisted network is a probe error, never a reported id");
        let rendered = format!("{error:#}");
        assert!(rendered.contains("'devnet'"), "{rendered}");
        assert!(rendered.contains("unknown network"), "{rendered}");
    }

    #[test]
    fn runtime_api_result_envelope_unwraps_ok_err_and_garbage() {
        // Ok(vec![0xaa, 0xbb]): discriminant 0, then a SCALE Vec<u8>.
        let mut ok = vec![0u8];
        ok.extend(vec![0xaau8, 0xbb].encode());
        assert_eq!(
            unwrap_runtime_api_result(&ok).unwrap(),
            Some(vec![0xaa, 0xbb])
        );
        // Err(anything): discriminant 1; the error payload is never decoded.
        assert_eq!(unwrap_runtime_api_result(&[1u8, 0xff]).unwrap(), None);
        // An empty answer and an unknown discriminant are decode faults, not values.
        assert!(unwrap_runtime_api_result(&[]).is_err());
        assert!(unwrap_runtime_api_result(&[2u8]).is_err());
        // Trailing bytes after the Ok payload are a fault: the envelope must consume
        // the whole answer or the read is not what this decoder thinks it is.
        let mut trailing = vec![0u8];
        trailing.extend(vec![0xaau8].encode());
        trailing.push(0x99);
        let err = unwrap_runtime_api_result(&trailing)
            .expect_err("a trailing byte must make the runtime API payload malformed");
        assert!(
            err.to_string()
                .contains("runtime api Ok payload is not a SCALE Vec<u8>"),
            "the decoder boundary must identify the malformed payload: {err:#}"
        );
    }
}
