mod cbor;
mod error;
#[cfg(test)]
pub mod mock;

#[cfg(feature = "debug-page")]
pub mod debug;

use self::error::Error;
use crate::backlog::{Backlog, Checkpoint, CheckpointFacts};
use crate::config::NetworkConfig;
use crate::metrics::messaging::WEB_ENDPOINT_LATENCY;
use crate::protocol::state::{NodeStateWatcher, NodeStatus};
use crate::protocol::sync::{self, SyncError};
use crate::protocol::{Chain, MessageChannel};
use crate::rpc::ContractStateWatcher;
use crate::storage::{Initializing, PresignatureStorage, TripleStorage};
use crate::web::cbor::Cbor;
use crate::web::error::Result;

use anyhow::Context;
use axum::body::Body;
use axum::extract::{DefaultBodyLimit, Query};
use axum::http::{HeaderName, HeaderValue, Request, StatusCode};
use axum::middleware::{self, Next};
use axum::response::Response;
use axum::routing::{get, post};
use axum::{Extension, Json, Router};
use axum_extra::extract::WithRejection;
use mpc_keys::hpke::Ciphered;
use near_account_id::AccountId;
use prometheus::{Encoder, TextEncoder};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tower_http::timeout::TimeoutLayer;
use tracing::Instrument;

/// Per-endpoint timeouts. Server and caller use the same ones, except for checkpoints, so a
/// node never serves a request its caller already gave up on.
pub const MSG_TIMEOUT: Duration = Duration::from_secs(1);
pub const STATUS_TIMEOUT: Duration = Duration::from_secs(1);
pub const SYNC_TIMEOUT: Duration = Duration::from_secs(30);
pub const CHECKPOINT_TIMEOUT: Duration = Duration::from_secs(5);
/// How long a caller waits for a whole checkpoint. Longer than `CHECKPOINT_TIMEOUT`, the server's
/// limit, which does not cover the transfer.
pub const CHECKPOINT_FETCH_TIMEOUT: Duration = Duration::from_secs(60);
/// Cap for the endpoints no node calls: the health check, metrics and the debug page.
const DEFAULT_TIMEOUT: Duration = Duration::from_secs(5);

/// Answers 408 once a request outlives `timeout`.
fn timeout(timeout: Duration) -> TimeoutLayer {
    TimeoutLayer::with_status_code(StatusCode::REQUEST_TIMEOUT, timeout)
}

struct AxumState {
    node: NodeStateWatcher,
    /// Only used by the debug page.
    #[cfg_attr(
        not(feature = "debug-page"),
        allow(dead_code, reason = "only used by the debug page")
    )]
    triple_storage: TripleStorage<Initializing>,
    #[cfg_attr(
        not(feature = "debug-page"),
        allow(dead_code, reason = "only used by the debug page")
    )]
    presignature_storage: PresignatureStorage<Initializing>,
    contract: ContractStateWatcher,
    network: NetworkConfig,
    msg_channel: MessageChannel,
    /// Only used to label the debug page.
    #[cfg_attr(
        not(feature = "debug-page"),
        allow(dead_code, reason = "only used by the debug page")
    )]
    my_account_id: AccountId,
    backlog: Backlog,
}

#[bon::builder]
pub async fn run(
    port: u16,
    msg_channel: MessageChannel,
    node: NodeStateWatcher,
    triple_storage: TripleStorage<Initializing>,
    presignature_storage: PresignatureStorage<Initializing>,
    contract: ContractStateWatcher,
    network: NetworkConfig,
    my_account_id: AccountId,
    backlog: Backlog,
) -> anyhow::Result<()> {
    tracing::info!("starting web server");
    let axum_state = AxumState {
        msg_channel,
        node,
        triple_storage,
        presignature_storage,
        contract,
        network,
        my_account_id,
        backlog,
    };

    // Sync can be a large payload, so we set a higher limit for payload.
    let sync = Router::new()
        .route("/sync", post(sync).layer(timeout(SYNC_TIMEOUT)))
        .layer(DefaultBodyLimit::max(20 * 1024 * 1024));

    let mut router = Router::new()
        // Liveness: the process serves HTTP. Node state is on `/status`.
        .route(
            "/",
            get(|| async {
                tracing::debug!("liveness probe answered");
                StatusCode::OK
            })
            .layer(timeout(DEFAULT_TIMEOUT)),
        )
        .route("/msg", post(msg).layer(timeout(MSG_TIMEOUT)))
        .route("/status", get(status).layer(timeout(STATUS_TIMEOUT)))
        .route("/metrics", get(metrics).layer(timeout(DEFAULT_TIMEOUT)))
        .route(
            "/checkpoint",
            get(checkpoint).layer(timeout(CHECKPOINT_TIMEOUT)),
        )
        .route("/debug", get(debug::page).layer(timeout(DEFAULT_TIMEOUT)))
        .merge(sync);

    if cfg!(feature = "bench") {
        router = router.route(
            "/bench/metrics",
            get(bench_metrics).layer(timeout(DEFAULT_TIMEOUT)),
        );
    }

    let app = router
        .layer(middleware::from_fn(request_id_middleware))
        .layer(Extension(Arc::new(axum_state)));

    let addr = format!("0.0.0.0:{port}");
    let listener = tokio::net::TcpListener::bind(&addr)
        .await
        .with_context(|| format!("failed to bind web server on {addr}"))?;

    tracing::info!(?addr, "starting http server");
    axum::serve(listener, app)
        .await
        .with_context(|| format!("web server on {addr} exited with an error"))?;
    anyhow::bail!("web server on {addr} exited")
}

async fn request_id_middleware(mut req: Request<Body>, next: Next) -> Response {
    let header_name = HeaderName::from_static("x-request-id");
    let request_id = req
        .headers()
        .get(&header_name)
        .and_then(|value| value.to_str().ok())
        .map(|value| value.to_string())
        .unwrap_or_else(|| hex::encode(rand::random::<u128>().to_be_bytes()));

    req.extensions_mut().insert(request_id.clone());

    let span = tracing::info_span!("request", %request_id);
    let mut response = next.run(req).instrument(span).await;
    if let Ok(value) = HeaderValue::from_str(&request_id) {
        response.headers_mut().insert(header_name, value);
    }
    response
}

#[tracing::instrument(level = "debug", skip_all)]
async fn msg(
    Extension(state): Extension<Arc<AxumState>>,
    WithRejection(Cbor(encrypted), _): WithRejection<Cbor<Vec<Ciphered>>, Error>,
) {
    let start = Instant::now();
    for encrypted in encrypted.into_iter() {
        let msg_channel = state.msg_channel.clone();
        tokio::spawn(async move {
            msg_channel.send_inbox(encrypted).await;
        });
    }
    WEB_ENDPOINT_LATENCY
        .with_label_values(&["msg"])
        .observe(start.elapsed().as_millis() as f64);
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct CheckpointResponse {
    #[serde(default)]
    pub version: u64,
    pub checkpoints: HashMap<Chain, Checkpoint>,
    #[serde(default)]
    pub facts: HashMap<Chain, CheckpointFacts>,
}

impl CheckpointResponse {
    /// Peers ask by digest and get what it covers; an old-format body's facts hash differently.
    pub(crate) fn insert(&mut self, chain: Chain, by_digest: bool, checkpoint: Checkpoint) {
        if !by_digest {
            self.checkpoints.insert(chain, checkpoint);
        } else if checkpoint.legacy_digest.is_none() {
            self.facts.insert(chain, checkpoint.facts());
        }
    }

    /// The body to adopt for `chain`.
    pub(crate) fn adoptable(mut self, chain: Chain) -> Option<Checkpoint> {
        self.facts.remove(&chain).map(Checkpoint::from)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StatusResponse {
    pub status: NodeStatus,
    #[serde(default)]
    pub protocol_version: u64,
}

#[tracing::instrument(level = "debug", skip_all)]
async fn status(Extension(web): Extension<Arc<AxumState>>) -> Json<StatusResponse> {
    Json(StatusResponse {
        status: web.node.status(),
        protocol_version: crate::PROTOCOL_VERSION,
    })
}

#[tracing::instrument(level = "debug", skip_all)]
async fn metrics() -> (StatusCode, String) {
    let grab_metrics = || {
        let encoder = TextEncoder::new();
        let mut buffer = vec![];
        encoder
            .encode(&prometheus::gather(), &mut buffer)
            .context("failed to encode metrics")?;

        let response =
            String::from_utf8(buffer).with_context(|| "failed to convert bytes to string")?;

        Ok::<String, anyhow::Error>(response)
    };

    match grab_metrics() {
        Ok(response) => (StatusCode::OK, response),
        Err(err) => {
            tracing::error!("failed to generate prometheus metrics: {err}");
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                "failed to generate prometheus metrics".to_string(),
            )
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BenchMetrics {
    pub sig_gen: Vec<f64>,
    pub presig_gen: Vec<f64>,
}

#[tracing::instrument(level = "debug", skip_all)]
async fn bench_metrics() -> Json<BenchMetrics> {
    Json(BenchMetrics {
        sig_gen: crate::metrics::protocols::SIGN_GENERATION_LATENCY.exact(),
        presig_gen: crate::metrics::protocols::PRESIGNATURE_LATENCY.exact(),
    })
}

#[tracing::instrument(level = "debug", skip_all)]
async fn sync(
    Extension(state): Extension<Arc<AxumState>>,
    WithRejection(Cbor(update), _): WithRejection<Cbor<Ciphered>, Error>,
) -> Result<Cbor<Ciphered>> {
    let start = Instant::now();
    let me = state.contract.me().await.ok_or(SyncError::NotParticipant)?;
    let participants = state.contract.participant_map().await;
    let response = sync::process_sync_update(
        &update,
        &state.triple_storage,
        &state.presignature_storage,
        me,
        &state.network,
        &participants,
    )
    .await?;
    WEB_ENDPOINT_LATENCY
        .with_label_values(&["sync"])
        .observe(start.elapsed().as_millis() as f64);
    Ok(Cbor(response))
}

type ChainAndDigest = (Chain, Option<[u8; 32]>);

#[derive(Debug, Deserialize)]
pub struct CheckpointQuery {
    /// Combined chain selection and digest filter. Entries are separated by commas.
    /// Examples:
    /// - `"Ethereum"` -> latest Ethereum checkpoint
    /// - `"Solana:0x<64 hex chars>"` -> specific Solana checkpoint by digest
    /// - `"Solana:0x...,Ethereum"` -> mix of filters
    #[serde(default)]
    query: Option<String>,
}

impl CheckpointQuery {
    #[allow(
        clippy::result_large_err,
        reason = "called once per checkpoint query; the error is not on a hot path."
    )]
    fn parse(self) -> Result<Vec<ChainAndDigest>, Error> {
        let Some(query) = self.query else {
            return Ok(Chain::iter()
                .into_iter()
                .map(|chain| (chain, None))
                .collect());
        };

        let mut selections = Vec::new();
        for entry in query.split(',') {
            let entry = entry.trim();
            if entry.is_empty() {
                return Err(Error::InvalidParameters(
                    "query parameter contains an empty segment".to_string(),
                ));
            }

            let mut parts = entry.splitn(2, ':');
            let chain_part = parts
                .next()
                .expect("splitn(2) always returns at least one part")
                .trim();
            let chain = chain_part.parse::<Chain>().map_err(|e| {
                Error::InvalidParameters(format!("Invalid chain '{}': {}", chain_part, e))
            })?;

            let digest = match parts.next() {
                Some(suffix) => {
                    let suffix = suffix.trim();
                    let hex = suffix.strip_prefix("0x").ok_or_else(|| {
                        Error::InvalidParameters(format!(
                            "Digest for '{}' must start with '0x' (got '{}').",
                            chain_part, suffix
                        ))
                    })?;
                    if hex.len() != 64 {
                        return Err(Error::InvalidParameters(format!(
                            "Digest for '{}' must be 64 hex chars, got {}.",
                            chain_part,
                            hex.len()
                        )));
                    }
                    let mut bytes = [0u8; 32];
                    hex::decode_to_slice(hex, &mut bytes).map_err(|e| {
                        Error::InvalidParameters(format!(
                            "Invalid hex digest for '{}': {}",
                            chain_part, e
                        ))
                    })?;
                    Some(bytes)
                }
                None => None,
            };

            selections.push((chain, digest));
        }

        Ok(selections)
    }
}

#[tracing::instrument(level = "debug", skip_all)]
async fn checkpoint(
    Extension(state): Extension<Arc<AxumState>>,
    Query(query): Query<CheckpointQuery>,
) -> Result<Cbor<CheckpointResponse>> {
    let start = Instant::now();

    let mut resp = CheckpointResponse {
        version: crate::CHECKPOINT_VERSION,
        ..Default::default()
    };
    let selections = query.parse()?;

    for (chain, digest) in selections {
        let checkpoints = state.backlog.checkpoints();
        let found = match digest {
            Some(digest) => checkpoints.storage().find_checkpoint(chain, digest).await,
            None => checkpoints.highest(chain).await,
        };
        let checkpoint = found.unwrap_or_else(|err| {
            tracing::warn!(%chain, error = %format_args!("{err:#}"), "failed to read a checkpoint for a peer");
            None
        });

        let Some(checkpoint) = checkpoint else {
            tracing::debug!(?chain, ?digest, "unable to find checkpoint");
            continue;
        };

        resp.insert(chain, digest.is_some(), checkpoint);
    }

    WEB_ENDPOINT_LATENCY
        .with_label_values(&["checkpoint"])
        .observe(start.elapsed().as_millis() as f64);

    Ok(Cbor(resp))
}

#[cfg(not(feature = "debug-page"))]
mod debug {
    pub async fn page() -> axum::response::Html<String> {
        "<html><body>Debug page disabled. Compile the node with --features=debug-page to show useful information here.</bod></html>".to_string().into()
    }
}
