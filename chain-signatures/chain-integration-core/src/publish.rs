use std::future::Future;
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use crate::utils::retry::{RpcFailure, SharedBackoff, run_gated};

use cait_sith::protocol::Participant;
use mpc_primitives::{IndexedSignRequest, Signature};
use tokio::task::JoinHandle;

/// Trait for publishing signatures to different blockchains (single attempt, caller handles retries).
#[async_trait::async_trait]
pub trait ChainPublisher: Send + Sync + 'static {
    /// Publishes a signature, resolving only once the response is on chain or
    /// the attempt fails. The caller's retry loop owns liveness retries and
    /// duplicate suppression.
    async fn publish_signature(&self, action: &PublishAction) -> anyhow::Result<()>;
}

/// [`ChainPublisher`] adapter that owns a chain's shared cooldown gate for
/// publishers without internal gating: each attempt waits out the gate, a
/// provider-throttled error extends the window for everyone sharing it, and
/// a successful publish resets the penalty. Throttles classify per
/// [`is_provider_throttled`](crate::utils::retry::is_provider_throttled) —
/// the carrier's verdict, seeded from the 429/402 status table.
/// `operation` labels the throttle warn so
/// shared-gate events stay attributable per chain. Single-attempt like the
/// inner publisher — the caller's retry loop still owns retries.
///
/// TODO: transitional - deleted once every client gates its publishes
/// internally.
pub struct GatedPublisher<P> {
    inner: P,
    gate: SharedBackoff,
    operation: &'static str,
}

impl<P: ChainPublisher> GatedPublisher<P> {
    pub fn new(inner: P, gate: SharedBackoff, operation: &'static str) -> Self {
        Self {
            inner,
            gate,
            operation,
        }
    }
}

#[async_trait::async_trait]
impl<P: ChainPublisher> ChainPublisher for GatedPublisher<P> {
    async fn publish_signature(&self, action: &PublishAction) -> anyhow::Result<()> {
        run_gated(
            &self.gate,
            self.operation,
            self.inner.publish_signature(action),
        )
        .await
    }
}

/// Whether this node still waits for the response an action carries.
///
/// Publishers that queue or batch actions internally re-check when an action's
/// turn comes so a response another node already landed is dropped instead of
/// published a second time.
#[async_trait::async_trait]
pub trait ResponseAwaiter: Send + Sync {
    async fn still_awaited(&self, action: &PublishAction) -> anyhow::Result<bool>;
}

/// [`ResponseAwaiter`] that always reports `true`, for standalone publishers or
/// tests without a live backlog handle.
pub struct AlwaysAwaited;

#[async_trait::async_trait]
impl ResponseAwaiter for AlwaysAwaited {
    async fn still_awaited(&self, _action: &PublishAction) -> anyhow::Result<bool> {
        Ok(true)
    }
}

enum ConnectionState<P> {
    Connected(P),
    Failed(RpcFailure),
}

/// Extracts a terminal [`RpcFailure`] only when `error` carries an explicit
/// terminal [`RpcFailure`] cause, preserving outer anyhow context via
/// [`RpcFailure::from_read_chain`]. Untyped errors and bare transport statuses
/// return `None` so background connection keeps retrying rather than permanently
/// disabling the publisher for the lifetime of the process.
fn terminal_connect_failure(error: &anyhow::Error) -> Option<RpcFailure> {
    let has_terminal_carrier = error.chain().any(|cause| {
        cause
            .downcast_ref::<RpcFailure>()
            .is_some_and(RpcFailure::is_terminal)
    });
    if !has_terminal_carrier {
        return None;
    }
    Some(
        RpcFailure::from_read_chain(error)
            .unwrap_or_else(|| RpcFailure::terminal(format!("{error:#}"))),
    )
}

/// [`ChainPublisher`] wrapper that connects in the background so a temporarily
/// unreachable endpoint does not block node startup, while stopping retries and
/// surfacing failures explicitly marked terminal via [`RpcFailure`] (such as
/// network mismatches or invalid local artifacts).
pub struct RecoveringPublisher<P> {
    chain: &'static str,
    state: Arc<OnceLock<ConnectionState<P>>>,
    connector: JoinHandle<()>,
}

impl<P: ChainPublisher> RecoveringPublisher<P> {
    pub fn spawn<F, Fut>(chain: &'static str, mut connect: F) -> Self
    where
        F: FnMut() -> Fut + Send + 'static,
        Fut: Future<Output = anyhow::Result<P>> + Send,
    {
        let state = Arc::new(OnceLock::new());
        let slot = state.clone();
        let connector = tokio::spawn(async move {
            let mut delay = Duration::from_secs(1);
            loop {
                match connect().await {
                    Ok(publisher) => {
                        let _ = slot.set(ConnectionState::Connected(publisher));
                        tracing::info!(chain, "publisher connected");
                        return;
                    }
                    Err(error) => {
                        if let Some(failure) = terminal_connect_failure(&error) {
                            tracing::error!(
                                chain,
                                error = %format_args!("{error:#}"),
                                "publisher failed to connect terminally; stopping background retries"
                            );
                            let _ = slot.set(ConnectionState::Failed(failure));
                            return;
                        }
                        tracing::warn!(
                            chain,
                            error = %format_args!("{error:#}"),
                            retry_in = ?delay,
                            "publisher failed to connect; retrying in background"
                        );
                    }
                }
                tokio::time::sleep(delay).await;
                delay = (delay * 2).min(Duration::from_secs(60));
            }
        });
        Self {
            chain,
            state,
            connector,
        }
    }
}

impl<P> Drop for RecoveringPublisher<P> {
    fn drop(&mut self) {
        self.connector.abort();
    }
}

#[async_trait::async_trait]
impl<P: ChainPublisher> ChainPublisher for RecoveringPublisher<P> {
    async fn publish_signature(&self, action: &PublishAction) -> anyhow::Result<()> {
        match self.state.get() {
            Some(ConnectionState::Connected(publisher)) => {
                publisher.publish_signature(action).await
            }
            Some(ConnectionState::Failed(failure)) => Err(anyhow::Error::new(failure.clone())),
            None => Err(anyhow::Error::new(RpcFailure::retryable(format!(
                "{} publisher is still connecting",
                self.chain
            )))),
        }
    }
}

/// Represents a signature that is ready to be published to a blockchain.
#[derive(Clone)]
pub struct PublishAction {
    /// The indexed sign request that this signature corresponds to.
    pub request: Arc<IndexedSignRequest>,
    /// The actual signature to be published.
    pub signature: Signature,
    /// The participants involved in the signing process.
    pub participants: Vec<Participant>,
    /// The timestamp when the publish action was created.
    pub timestamp: Instant,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::utils::retry::{RpcFailure, is_retryable};
    use crate::utils::test::make_publish_action;
    use mpc_primitives::{Chain, SignId, SignKind};
    use std::time::Duration;

    struct OkPublisher;

    #[async_trait::async_trait]
    impl ChainPublisher for OkPublisher {
        async fn publish_signature(&self, _action: &PublishAction) -> anyhow::Result<()> {
            Ok(())
        }
    }

    struct ThrottledPublisher;

    #[async_trait::async_trait]
    impl ChainPublisher for ThrottledPublisher {
        async fn publish_signature(&self, _action: &PublishAction) -> anyhow::Result<()> {
            anyhow::bail!("HTTP 429 Too Many Requests")
        }
    }

    struct ServerErrorPublisher;

    #[async_trait::async_trait]
    impl ChainPublisher for ServerErrorPublisher {
        async fn publish_signature(&self, _action: &PublishAction) -> anyhow::Result<()> {
            anyhow::bail!("HTTP 500 Internal Server Error")
        }
    }

    fn gate_with(base_ms: u64) -> SharedBackoff {
        SharedBackoff::with_cooldowns(
            Duration::from_millis(base_ms),
            Duration::from_millis(base_ms * 2),
        )
    }

    fn action() -> PublishAction {
        make_publish_action(Chain::Hydration, SignKind::Sign, SignId::new([0u8; 32]))
    }

    #[tokio::test]
    async fn gated_publisher_waits_out_an_engaged_gate() {
        let gate = gate_with(300);
        gate.extend_cooldown();
        let gated = GatedPublisher::new(OkPublisher, gate, "publish");

        let start = std::time::Instant::now();
        gated.publish_signature(&action()).await.unwrap();

        // the attempt must not fire before the pre-engaged window closes
        assert!(
            start.elapsed() >= Duration::from_millis(250),
            "gated publish must wait out the engaged cooldown, took {:?}",
            start.elapsed()
        );
    }

    #[tokio::test]
    async fn gated_publisher_extends_the_gate_on_throttled_errors() {
        let gate = gate_with(300);
        let gated = GatedPublisher::new(ThrottledPublisher, gate.clone(), "publish");

        assert!(gated.publish_signature(&action()).await.is_err());

        // the 429-flavored error must have opened the window: a shared
        // holder (e.g. the indexer) now waits before its next call
        let start = std::time::Instant::now();
        gate.wait().await;
        assert!(
            start.elapsed() >= Duration::from_millis(250),
            "the throttled error must engage the shared cooldown, took {:?}",
            start.elapsed()
        );
    }

    struct OverrideThrottledPublisher;

    #[async_trait::async_trait]
    impl ChainPublisher for OverrideThrottledPublisher {
        async fn publish_signature(&self, _action: &PublishAction) -> anyhow::Result<()> {
            Err(anyhow::Error::new(RpcFailure::throttled_with_status(
                http::StatusCode::FORBIDDEN,
                "node answers 403".into(),
            ))
            .context("midnight publish"))
        }
    }

    #[tokio::test]
    async fn gated_publisher_extends_the_gate_on_chain_override_throttles() {
        let gate = gate_with(300);
        let gated = GatedPublisher::new(OverrideThrottledPublisher, gate.clone(), "publish");

        assert!(gated.publish_signature(&action()).await.is_err());

        let start = std::time::Instant::now();
        gate.wait().await;
        assert!(
            start.elapsed() >= Duration::from_millis(250),
            "the chain-override throttle must engage the shared cooldown, took {:?}",
            start.elapsed()
        );
    }

    #[tokio::test]
    async fn gated_publisher_does_not_engage_the_gate_on_other_errors() {
        let gate = gate_with(300);
        let gated = GatedPublisher::new(ServerErrorPublisher, gate.clone(), "publish");

        assert!(gated.publish_signature(&action()).await.is_err());

        assert_eq!(
            gate.remaining(),
            Duration::ZERO,
            "a non-throttle error must not engage the cooldown"
        );
    }

    #[tokio::test]
    async fn gated_publisher_resets_escalation_on_success() {
        let gate = gate_with(300);
        let base = gate.extend_cooldown();
        let escalated = gate.extend_cooldown();
        assert!(escalated > base, "second engage must escalate");

        let gated = GatedPublisher::new(OkPublisher, gate.clone(), "publish");
        gated.publish_signature(&action()).await.unwrap();

        // a successful publish drops the penalty back to the base cooldown
        assert_eq!(
            gate.extend_cooldown(),
            base,
            "success must reset the escalation level"
        );
    }

    #[tokio::test]
    async fn recovering_publisher_stops_retrying_on_terminal_connect_error() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let attempts = Arc::new(AtomicUsize::new(0));
        let calls = attempts.clone();
        let (done_tx, done_rx) = tokio::sync::oneshot::channel();
        let mut done_tx = Some(done_tx);
        let recovering = RecoveringPublisher::<OkPublisher>::spawn("midnight", move || {
            calls.fetch_add(1, Ordering::SeqCst);
            let done = done_tx.take();
            async move {
                if let Some(done) = done {
                    let _ = done.send(());
                }
                Err(anyhow::Error::new(RpcFailure::terminal(
                    "unsupported network devnet-v99".to_string(),
                ))
                .context("probing network"))
            }
        });

        done_rx.await.unwrap();
        for _ in 0..10 {
            if recovering.connector.is_finished() {
                break;
            }
            tokio::task::yield_now().await;
        }
        assert!(
            recovering.connector.is_finished(),
            "terminal connect errors must exit the background retry task"
        );
        assert_eq!(attempts.load(Ordering::SeqCst), 1);

        let err = recovering
            .publish_signature(&action())
            .await
            .expect_err("terminal connect error must fail publishes");
        assert!(
            !is_retryable(&err),
            "terminal connect error must stay terminal on publish: {err:#}"
        );
        assert!(format!("{err:#}").contains("probing network"), "{err:#}");
        assert!(format!("{err:#}").contains("devnet-v99"), "{err:#}");
    }

    #[tokio::test]
    async fn recovering_publisher_retries_untyped_errors_carrying_status_like_numbers() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let attempts = Arc::new(AtomicUsize::new(0));
        let calls = attempts.clone();
        let (first_tx, first_rx) = tokio::sync::oneshot::channel();
        let (connected_tx, connected_rx) = tokio::sync::oneshot::channel();
        let mut first_tx = Some(first_tx);
        let mut connected_tx = Some(connected_tx);
        let recovering = RecoveringPublisher::spawn("midnight", move || {
            let attempt = calls.fetch_add(1, Ordering::SeqCst);
            let first = first_tx.take();
            let connected = if attempt > 0 {
                connected_tx.take()
            } else {
                None
            };
            async move {
                if attempt == 0 {
                    if let Some(first) = first {
                        let _ = first.send(());
                    }
                    anyhow::bail!("connect timed out after 404 ms; proxy answered 403");
                }
                if let Some(connected) = connected {
                    let _ = connected.send(());
                }
                Ok(OkPublisher)
            }
        });

        first_rx.await.unwrap();
        assert_eq!(attempts.load(Ordering::SeqCst), 1);
        let err = recovering
            .publish_signature(&action())
            .await
            .expect_err("still connecting after first transient failure");
        assert!(is_retryable(&err), "{err:#}");

        tokio::time::timeout(Duration::from_secs(5), connected_rx)
            .await
            .expect("second attempt must fire after 1s backoff")
            .unwrap();
        for _ in 0..10 {
            if recovering.connector.is_finished() {
                break;
            }
            tokio::task::yield_now().await;
        }
        assert_eq!(attempts.load(Ordering::SeqCst), 2);
        recovering
            .publish_signature(&action())
            .await
            .expect("second attempt connects and publishes");
    }
}
