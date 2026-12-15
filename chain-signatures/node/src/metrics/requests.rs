use std::sync::LazyLock;
use std::time::Duration;

use prometheus::{CounterVec, HistogramVec, IntGauge, exponential_buckets};

use crate::metrics::{
    LatencyStart, try_create_counter_vec_with_node_and_version,
    try_create_histogram_vec_with_node_and_version,
};
use crate::protocol::Chain;
use mpc_primitives::RequestKind;

/// Steps and statuses of the sign request
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignRequestStep {
    /// Time from block timestamp to first seen by indexer (Status: ok)
    /// Measures: network propagation delay + indexer polling latency
    Indexing,
    /// Time from indexing to signature generation start (Status: ok)
    AwaitingGeneration,
    /// Cumulative time in the organizing phase across all attempts (Status: ok).
    /// See `PhaseDurations` for the additivity caveat around governance pauses.
    Organizing,
    /// Cumulative time in the posit phase across all attempts (Status: ok).
    Posit,
    /// Cumulative time in the generating phase across all attempts (Status: ok).
    Generating,
    /// Time to respond to the sign request (Status: ok)
    Responding,
    /// Bidirectional only: time from the observed initial response to the
    /// target-chain execution being confirmed (Status: ok, execution_failed)
    AwaitingExecution,
    /// Bidirectional only: time across both legs, from indexing the initial
    /// request to the final response landing (Status: ok, execution_failed)
    BidirectionalTotal,
    /// Time from local indexing of a request leg until this node verifies and
    /// applies the response. A leg without an indexing timestamp is timed from
    /// watch registration. The status is `in_time` before the chain's SLI deadline
    /// and `expired` at or after it.
    Total,
}

impl SignRequestStep {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Indexing => "indexing",
            Self::AwaitingGeneration => "awaiting_generation",
            Self::Organizing => "organizing",
            Self::Posit => "posit",
            Self::Generating => "generating",
            Self::Responding => "responding",
            Self::AwaitingExecution => "awaiting_execution",
            Self::BidirectionalTotal => "bidirectional_total",
            Self::Total => "total",
        }
    }
}

static SIGN_REQUEST_LATENCY: LazyLock<HistogramVec> = LazyLock::new(|| {
    try_create_histogram_vec_with_node_and_version(
        "multichain_sign_request_latency_sec",
        "Latency of sign request processing with step, status and request kind specification.",
        &["chain", "step", "status", "kind"],
        // Start: 30ms, Factor: 1.4, Count: 42
        // Range: 0.03s -> ~29,300s (8.1 hours)
        Some(exponential_buckets(0.03, 1.4, 42).unwrap()),
    )
    .unwrap()
});

/// Observe a request latency given the elapsed duration directly. Use this
/// when the caller already has a `Duration` — e.g. an accumulator that
/// summed time across multiple attempts.
pub fn record_request_latency(
    chain: Chain,
    step: SignRequestStep,
    status: &str,
    kind: RequestKind,
    latency: Duration,
) {
    SIGN_REQUEST_LATENCY
        .with_label_values(&[chain.as_str(), step.as_str(), status, kind.as_str()])
        .observe(latency.as_secs_f64());
}

/// Observe a request latency by computing the elapsed time from a start
/// point (Instant, unix timestamp, SystemTime). Sugar around
/// `record_request_latency` for callers that have a start instead of a
/// pre-computed duration.
pub fn record_request_latency_since(
    chain: Chain,
    step: SignRequestStep,
    status: &str,
    kind: RequestKind,
    start: impl LatencyStart,
) {
    SIGN_REQUEST_LATENCY
        .with_label_values(&[chain.as_str(), step.as_str(), status, kind.as_str()])
        .observe(start.elapsed_seconds());
}
/// The number of latencies recorded under these labels.
#[cfg(test)]
pub(crate) fn request_latency_count(
    chain: Chain,
    step: SignRequestStep,
    status: &str,
    kind: RequestKind,
) -> u64 {
    SIGN_REQUEST_LATENCY
        .with_label_values(&[chain.as_str(), step.as_str(), status, kind.as_str()])
        .get_sample_count()
}

/// How many legs were counted as delayed under these labels.
#[cfg(test)]
pub(crate) fn delayed_count(chain: Chain, kind: RequestKind) -> u64 {
    SIGN_REQUEST_DELAYED
        .with_label_values(&[chain.as_str(), kind.as_str()])
        .get() as u64
}

/// Some chains do not provide information about the block time.
/// For that reason we record indexing step reached with 0.0 latency.
pub fn record_indexing_step_reached(chain: Chain, kind: RequestKind) {
    SIGN_REQUEST_LATENCY
        .with_label_values(&[
            chain.as_str(),
            SignRequestStep::Indexing.as_str(),
            "ok",
            kind.as_str(),
        ])
        .observe(0.0);
}

pub(crate) static SIGN_REQUEST_DELAYED: LazyLock<CounterVec> = LazyLock::new(|| {
    try_create_counter_vec_with_node_and_version(
        "multichain_sign_request_delayed",
        "Number of request legs without a response by their deadline, by chain and request kind; every node reports the legs it watched.",
        &["chain", "kind"],
    )
    .unwrap()
});

/// Counts back-edges to organizing in the sign request state machine.
/// `from_phase` identifies the source: organizing (self-loop), posit
/// (consensus failed/timeout), or generating (construction or MPC failed).
pub(crate) static SIGN_REQUEST_LOOPS: LazyLock<CounterVec> = LazyLock::new(|| {
    try_create_counter_vec_with_node_and_version(
        "multichain_sign_request_loops_total",
        "Number of back-edges to organizing in the sign request state machine, by chain and source phase.",
        &["chain", "from_phase"],
    )
    .unwrap()
});

/// Executions resolved without a wait start — displaced or recovered
/// watches — excluded from the awaiting-execution latency histogram.
pub(crate) static EXECUTION_WAIT_UNMEASURED: LazyLock<CounterVec> = LazyLock::new(|| {
    try_create_counter_vec_with_node_and_version(
        "multichain_execution_wait_unmeasured_total",
        "Executions resolved without a wait start, excluded from the awaiting-execution latency histogram, by source chain.",
        &["chain"],
    )
    .unwrap()
});

pub(crate) static RESPONSE_SLI_RECOVERING: LazyLock<IntGauge> = LazyLock::new(|| {
    super::try_create_int_gauge_vec_with_node_account_id(
        "multichain_response_sli_recovering",
        "1 while loading response SLI decisions or reconciling already caught-up chains, 0 otherwise",
        &[],
    )
    .unwrap()
    .with_label_values(&[] as &[&str])
});

pub(crate) static SIGN_QUEUE_SIZE: LazyLock<IntGauge> = LazyLock::new(|| {
    super::try_create_int_gauge_vec_with_node_account_id(
        "multichain_sign_queue_size",
        "number of requests in sign queue",
        &[],
    )
    .unwrap()
    .with_label_values(&[] as &[&str])
});

pub(crate) static BACKLOG_SIZE: LazyLock<prometheus::IntGaugeVec> = LazyLock::new(|| {
    super::try_create_int_gauge_vec_with_node_account_id(
        "multichain_backlog_size",
        "number of pending backlog requests by chain",
        &["chain"],
    )
    .unwrap()
});

pub(crate) static PENDING_CHECKPOINTS: LazyLock<prometheus::IntGaugeVec> = LazyLock::new(|| {
    super::try_create_int_gauge_vec_with_node_account_id(
        "multichain_pending_checkpoints",
        "number of locally accumulated pending checkpoints by chain",
        &["chain"],
    )
    .unwrap()
});
