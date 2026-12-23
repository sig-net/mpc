//! Retry macros, strategy configuration, and terminal-aware supervisor loops,
//! plus the shared cooldown gate and typed error classification they rely on.

mod classify;
mod gate;

// Re-export the retry macros
pub use crate::{retry_op, retry_rpc};

pub use classify::{
    RpcFailure, http_status_read_retryable, http_status_retryable, is_provider_throttled,
    is_retryable, is_retryable_typed, is_throttle_status,
};
pub use gate::{SharedBackoff, exhausted, run_gated};

use std::future::Future;
use std::time::Duration;

use backon::ExponentialBuilder;
use tokio_util::sync::CancellationToken;

/// Configuration for retrying RPC calls with exponential backoff.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RetryConfig {
    pub min_delay: Duration,
    pub max_delay: Duration,
    pub max_times: usize,
    pub jitter: bool,
}

impl RetryConfig {
    /// Builds an [`ExponentialBuilder`] from this configuration.
    pub fn build(self) -> ExponentialBuilder {
        let mut b = ExponentialBuilder::default()
            .with_min_delay(self.min_delay)
            .with_max_delay(self.max_delay)
            .with_max_times(self.max_times);
        if self.jitter {
            b = b.with_jitter();
        }
        b
    }
}

/// Retries `poll` at a fixed `delay` until it returns `Ok(Some(T))`,
/// `cancel` fires, or it fails with a typed terminal verdict
/// ([`is_retryable_typed`]). Terminal errors are returned to the caller;
/// cancel resolves to `Ok(None)` ahead of a poll that is already ready or
/// completes as the token fires.
///
/// Companion to [`retry_rpc!`] for supervisor loops: one work item (a
/// block, a page) instead of a single call. Identify the item in the warn
/// via error context, e.g. `.with_context(|| format!("slot {slot}"))`.
pub async fn retry_until_some_or_terminal<T, F, Fut>(
    cancel: &CancellationToken,
    delay: Duration,
    operation: &str,
    poll: F,
) -> anyhow::Result<Option<T>>
where
    F: Fn() -> Fut,
    Fut: Future<Output = anyhow::Result<Option<T>>>,
{
    loop {
        // Cancellation takes precedence over a ready result.
        tokio::select! {
            biased;
            _ = cancel.cancelled() => return Ok(None),
            result = poll() => match result {
                Ok(Some(value)) => {
                    // A poll completing as the token fires is a cancelled run.
                    return if cancel.is_cancelled() { Ok(None) } else { Ok(Some(value)) };
                }
                Ok(None) => {},
                Err(err) if !is_retryable_typed(&err) => return Err(err),
                Err(err) => tracing::warn!(
                    operation,
                    error = %format_args!("{err:#}"),
                    "retrying after failure"
                ),
            },
        }
        // TODO: escalate `delay` across consecutive failures (double to a cap, with
        // jitter) so every caller inherits backoff instead of a fixed poll.
        tokio::select! {
            biased;
            _ = cancel.cancelled() => return Ok(None),
            _ = tokio::time::sleep(delay) => {}
        }
    }
}

/// Unit-shaped [`retry_until_some_or_terminal`].
pub async fn retry_until_ok_or_terminal<F, Fut>(
    cancel: &CancellationToken,
    delay: Duration,
    operation: &str,
    process: F,
) -> anyhow::Result<()>
where
    F: Fn() -> Fut,
    Fut: Future<Output = anyhow::Result<()>>,
{
    retry_until_some_or_terminal(cancel, delay, operation, || async {
        process().await.map(Some)
    })
    .await
    .map(|_| ())
}

/// Wraps an async call with a timeout and [`backon`] exponential-backoff retry strategy.
/// Use for retries that are not RPC-shaped (RPC calls should prefer [`retry_rpc!`],
/// which gates on the shared per-chain cooldown).
///
/// # Forms
///
/// ## 1. Standard — named operation, structured [`tracing::warn`] on every retry
/// ```ignore
/// retry_op!(timeout, strategy, "op_name", { code })
/// ```
///
/// ## 2. Full — named operation, custom notify closure
/// ```ignore
/// retry_op!(timeout, strategy, "op_name", |attempt, err, sleep| { notify }, { code })
/// ```
///
/// # Parameters
///
/// | Parameter  | Type                  | Description                                              |
/// |------------|-----------------------|----------------------------------------------------------|
/// | `timeout`  | [`Duration`]          | Per-attempt deadline. Timeout counts as a retryable error|
/// | `strategy` | [`RetryConfig`]       | Retry policy |
/// | `op_name`  | `&str`                | Logged as `operation=` in tracing spans                  |
/// | `attempt`  | injected `u32`        | 1-indexed retry count, available inside `notify`         |
/// | `err`      | injected `&anyhow::Error` | The error that triggered this retry                  |
/// | `sleep`    | injected [`Duration`] | How long backon will sleep before the next attempt       |
/// | `code`     | `{ async block }`     | The fallible async operation. Must return `anyhow::Result<T>` |
///
/// # Return value
///
/// Returns `anyhow::Result<T>` — either the first successful value or the last
/// error after all retries are exhausted.
///
/// # Examples
///
/// ## Standard form (most common)
/// ```ignore
/// // Retries up to strategy.max_times, logs each failure via tracing::warn!
/// let slot: u64 = retry_op!(SOL_RPC_TIMEOUT, self.retry_strategy, "get_slot", {
///     self.rpc_client.get_slot().await.map_err(anyhow::Error::from)
/// })?;
/// ```
///
/// ## Full form (custom retry logging)
/// ```ignore
/// let block = retry_op!(
///     RPC_TIMEOUT,
///     self.retry_strategy,
///     "get_block",
///     |attempt, err, sleep| {
///         tracing::error!(attempt, error = %format_args!("{err:#}"), retry_in = ?sleep, "get_block failed");
///     },
///     {
///         client.get_block(block_id).await
///     }
/// )?;
/// ```
#[macro_export]
macro_rules! retry_op {
    // Standard form: op_name string, default structured logging
    ($timeout:expr, $strategy:expr, $op_name:literal, { $($code:tt)* }) => {
        $crate::retry_op!($timeout, $strategy, $op_name, |attempt, err, sleep| {
            tracing::warn!(
                operation = $op_name,
                attempt,
                error = %format_args!("{err:#}"),
                retry_in = ?sleep,
                "call failed, retrying"
            )
        }, { $($code)* })
    };

    // Full form: op_name string, custom notify closure
    ($timeout:expr, $strategy:expr, $op_name:literal, |$attempt:ident, $err:ident, $sleep:ident| $notify:block, { $($code:tt)* }) => {{
        let mut attempt_counter: u32 = 0;
        let op = || async {
            let fut = async { $($code)* };
            match tokio::time::timeout($timeout, fut).await {
                Ok(Ok(res)) => Ok(res),
                Ok(Err(e)) => Err(e),
                Err(_) => Err(anyhow::anyhow!("Operation timed out after {:?}", $timeout)),
            }
        };
        use $crate::backon::Retryable as _;
        op.retry(&$strategy.build())
            // Retry only if the error is retryable (e.g., not a 4xx client error)
            .when(|e: &anyhow::Error| $crate::utils::retry::is_retryable(e))
            // Log each retry attempt with the user-provided notify closure
            .notify(|$err: &anyhow::Error, $sleep: std::time::Duration| {
                attempt_counter += 1;
                let $attempt = attempt_counter;
                $notify
            })
            .await
            .map_err(|e| $crate::utils::retry::exhausted(e, attempt_counter))
    }};
}

/// Like [`retry_op!`], but gates every attempt on a shared cooldown
/// ([`SharedBackoff`]): each attempt waits out the global cooldown before
/// firing, a provider throttle extends the shared window, and a success resets the
/// penalty. Prevents retry storms when an endpoint starts rate-limiting or runs
/// out of credits. Per-call backoff still applies on top.
///
/// # Forms
///
/// ## 1. Standard — named operation, structured [`tracing::warn`] on every retry
/// ```ignore
/// retry_rpc!(timeout, strategy, shared, "op_name", { code })
/// ```
///
/// ## 2. Full — named operation, custom notify closure
/// ```ignore
/// retry_rpc!(timeout, strategy, shared, "op_name", |attempt, err, sleep| { notify }, { code })
/// ```
///
/// See [`retry_op!`] for the other parameters; `shared` is a [`SharedBackoff`]
/// handle cloned across all call sites hitting the same endpoint.
#[macro_export]
macro_rules! retry_rpc {
    // Standard form: op_name string, default structured logging
    ($timeout:expr, $strategy:expr, $shared:expr, $op_name:literal, { $($code:tt)* }) => {
        $crate::retry_rpc!($timeout, $strategy, $shared, $op_name, |attempt, err, sleep| {
            tracing::warn!(
                operation = $op_name,
                attempt,
                error = %format_args!("{err:#}"),
                retry_in = ?sleep,
                "RPC call failed, retrying"
            )
        }, { $($code)* })
    };

    // Full form: op_name string, custom notify closure
    ($timeout:expr, $strategy:expr, $shared:expr, $op_name:literal, |$attempt:ident, $err:ident, $sleep:ident| $notify:block, { $($code:tt)* }) => {{
        let shared = &$shared;
        let mut attempt_counter: u32 = 0;
        let op = || async {
            $crate::utils::retry::run_gated(shared, $op_name, async {
                tokio::time::timeout($timeout, async { $($code)* })
                    .await
                    .map_err(|_| anyhow::anyhow!("Operation timed out after {:?}", $timeout))?
            })
            .await
        };
        use $crate::backon::Retryable as _;
        op.retry(&$strategy.build())
            .when(|e: &anyhow::Error| $crate::utils::retry::is_retryable(e))
            .notify(|$err: &anyhow::Error, $sleep: std::time::Duration| {
                attempt_counter += 1;
                let $attempt = attempt_counter;
                $notify
            })
            .await
            .map_err(|e| $crate::utils::retry::exhausted(e, attempt_counter))
    }};
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::utils::retry::RpcFailure;
    use http::StatusCode;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU32, Ordering};

    fn gated_test_config() -> RetryConfig {
        RetryConfig {
            min_delay: Duration::from_millis(1),
            max_delay: Duration::from_millis(5),
            max_times: 2,
            jitter: false,
        }
    }

    #[tokio::test]
    async fn terminal_aborts_do_not_claim_exhaustion() {
        // a terminal error returns before notify fires: no retries, no context
        let err: anyhow::Result<()> =
            retry_op!(Duration::from_secs(5), gated_test_config(), "test_op", {
                Err(anyhow::Error::new(RpcFailure::terminal("nope".into())))
            });
        let err = err.unwrap_err();
        assert!(!format!("{err:#}").contains("exhausted"), "{err:#}");

        // retryable exhaustion keeps the accurate count (1 initial + 2 retries)
        let gate =
            SharedBackoff::with_cooldowns(Duration::from_millis(1), Duration::from_millis(2));
        let err: anyhow::Result<()> = retry_rpc!(
            Duration::from_secs(5),
            gated_test_config(),
            gate,
            "test_op",
            {
                Err(anyhow::anyhow!(
                    "HTTP status client error (429 Too Many Requests)"
                ))
            }
        );
        let err = err.unwrap_err();
        assert!(
            format!("{err:#}").contains("exhausted after 3 attempts"),
            "{err:#}"
        );
    }

    #[tokio::test]
    async fn macro_engages_global_cooldown_on_429() {
        let shared =
            SharedBackoff::with_cooldowns(Duration::from_millis(50), Duration::from_millis(200));
        let calls = Arc::new(AtomicU32::new(0));
        let start = std::time::Instant::now();

        // Spawn two concurrent tasks that will each hit the 429 and trigger the shared cooldown.
        let mut handles = Vec::new();
        for _ in 0..2 {
            let shared = shared.clone();
            let calls = calls.clone();
            handles.push(tokio::spawn(async move {
                let attempts = calls.clone();
                let _: anyhow::Result<()> = retry_rpc!(
                    Duration::from_secs(5),
                    gated_test_config(),
                    shared,
                    "test_op",
                    {
                        attempts.fetch_add(1, Ordering::Relaxed);
                        Err(anyhow::anyhow!(
                            "HTTP status client error (429 Too Many Requests)"
                        ))
                    }
                );
            }));
        }
        for h in handles {
            h.await.unwrap();
        }

        // (1 initial + max_times retries) per op
        assert_eq!(calls.load(Ordering::Relaxed), 6);
        // Without the gate, 6 calls with 1-5ms backoff finish in ~20ms.
        assert!(start.elapsed() >= Duration::from_millis(100));
    }

    #[tokio::test]
    async fn macro_engages_global_cooldown_on_402() {
        let shared =
            SharedBackoff::with_cooldowns(Duration::from_millis(50), Duration::from_millis(200));
        let _: anyhow::Result<()> = retry_rpc!(
            Duration::from_secs(5),
            RetryConfig {
                max_times: 0,
                ..gated_test_config()
            },
            shared,
            "test_op",
            {
                Err(anyhow::anyhow!(
                    "rpc: the server returned a non-OK (200) status code: [402 Payment Required]"
                ))
            }
        );
        assert!(shared.remaining() > Duration::ZERO);
    }

    #[tokio::test]
    async fn macro_reports_success_after_429() {
        let shared =
            SharedBackoff::with_cooldowns(Duration::from_millis(50), Duration::from_millis(200));
        let calls = Arc::new(AtomicU32::new(0));
        let attempts = calls.clone();
        let start = std::time::Instant::now();

        // The first attempt returns a 429, the second attempt succeeds.
        let res: anyhow::Result<u32> = retry_rpc!(
            Duration::from_secs(5),
            gated_test_config(),
            shared,
            "test_op",
            {
                if attempts.fetch_add(1, Ordering::Relaxed) == 0 {
                    Err(anyhow::anyhow!(
                        "HTTP status client error (429 Too Many Requests)"
                    ))
                } else {
                    Ok(42)
                }
            }
        );
        assert_eq!(res.unwrap(), 42);
        assert_eq!(calls.load(Ordering::Relaxed), 2);
        // The retry had to wait out the cooldown window set by the first attempt.
        assert!(start.elapsed() >= Duration::from_millis(50));
    }

    #[tokio::test]
    async fn retry_until_some_or_terminal_retries_none_then_yields_the_value() {
        let cancel = CancellationToken::new();
        let calls = Arc::new(AtomicU32::new(0));
        let calls_clone = calls.clone();

        let val =
            retry_until_some_or_terminal(&cancel, Duration::from_millis(1), "test_op", move || {
                let calls = calls_clone.clone();
                async move {
                    if calls.fetch_add(1, Ordering::Relaxed) == 0 {
                        Ok(None)
                    } else {
                        Ok(Some(7u64))
                    }
                }
            })
            .await
            .unwrap();

        assert_eq!(val, Some(7));
        assert_eq!(calls.load(Ordering::Relaxed), 2);
    }

    #[tokio::test]
    async fn retry_until_ok_or_terminal_retries_transient_then_succeeds() {
        let cancel = CancellationToken::new();
        let calls = Arc::new(AtomicU32::new(0));
        let calls_clone = calls.clone();

        retry_until_ok_or_terminal(&cancel, Duration::from_millis(1), "test_op", move || {
            let calls = calls_clone.clone();
            async move {
                if calls.fetch_add(1, Ordering::Relaxed) == 0 {
                    Err(anyhow::anyhow!("transient"))
                } else {
                    Ok(())
                }
            }
        })
        .await
        .unwrap();

        assert_eq!(calls.load(Ordering::Relaxed), 2);
    }

    /// An untyped error with "slot 401" context is retryable — item
    /// numbers are not status codes.
    #[tokio::test]
    async fn retry_until_ok_or_terminal_retries_untyped_errors_whatever_their_text() {
        let cancel = CancellationToken::new();
        let calls = Arc::new(AtomicU32::new(0));
        let calls_clone = calls.clone();

        retry_until_ok_or_terminal(&cancel, Duration::from_millis(1), "test_op", move || {
            let calls = calls_clone.clone();
            async move {
                if calls.fetch_add(1, Ordering::Relaxed) == 0 {
                    Err(anyhow::anyhow!("blockTime unavailable").context("slot 401"))
                } else {
                    Ok(())
                }
            }
        })
        .await
        .unwrap();

        assert_eq!(calls.load(Ordering::Relaxed), 2);
    }

    #[tokio::test]
    async fn retry_until_ok_or_terminal_returns_a_terminal_error_immediately() {
        let cancel = CancellationToken::new();
        let calls = Arc::new(AtomicU32::new(0));
        let calls_clone = calls.clone();

        let err =
            retry_until_ok_or_terminal(&cancel, Duration::from_millis(1), "test_op", move || {
                let calls = calls_clone.clone();
                async move {
                    calls.fetch_add(1, Ordering::Relaxed);
                    Err(anyhow::Error::new(RpcFailure::read_status(
                        StatusCode::UNAUTHORIZED,
                        "terminal read rejection".to_string(),
                    )))
                }
            })
            .await
            .unwrap_err();

        assert!(!is_retryable(&err), "{err:#}");
        assert_eq!(calls.load(Ordering::Relaxed), 1);
    }

    #[tokio::test]
    async fn retry_until_ok_or_terminal_returns_terminal_after_a_retryable_attempt() {
        let cancel = CancellationToken::new();
        let calls = Arc::new(AtomicU32::new(0));
        let calls_clone = calls.clone();

        let err =
            retry_until_ok_or_terminal(&cancel, Duration::from_millis(1), "test_op", move || {
                let calls = calls_clone.clone();
                async move {
                    if calls.fetch_add(1, Ordering::Relaxed) == 0 {
                        Err(anyhow::anyhow!("transient"))
                    } else {
                        Err(anyhow::Error::new(RpcFailure::read_status(
                            StatusCode::UNAUTHORIZED,
                            "terminal read rejection".to_string(),
                        )))
                    }
                }
            })
            .await
            .unwrap_err();

        assert!(!is_retryable(&err), "{err:#}");
        assert_eq!(calls.load(Ordering::Relaxed), 2);
    }

    #[tokio::test]
    async fn retry_until_ok_or_terminal_resolves_ok_on_cancel() {
        let cancel = CancellationToken::new();
        cancel.cancel();

        retry_until_ok_or_terminal(&cancel, Duration::from_millis(1), "test_op", || async {
            Err::<(), anyhow::Error>(anyhow::anyhow!("transient"))
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn retry_until_ok_or_terminal_prefers_a_precancel_over_a_ready_poll() {
        let cancel = CancellationToken::new();
        cancel.cancel();
        let calls = Arc::new(AtomicU32::new(0));
        let calls_clone = calls.clone();

        retry_until_ok_or_terminal(&cancel, Duration::from_millis(1), "test_op", move || {
            let calls = calls_clone.clone();
            async move {
                calls.fetch_add(1, Ordering::Relaxed);
                Err(anyhow::Error::new(RpcFailure::read_status(
                    StatusCode::UNAUTHORIZED,
                    "terminal read rejection".to_string(),
                )))
            }
        })
        .await
        .unwrap();

        assert_eq!(calls.load(Ordering::Relaxed), 0);
    }

    #[tokio::test]
    async fn retry_until_some_or_terminal_prefers_cancel_over_an_in_flight_poll() {
        let cancel = CancellationToken::new();
        let token = cancel.clone();

        let result =
            retry_until_some_or_terminal(&cancel, Duration::from_millis(1), "test_op", move || {
                let token = token.clone();
                async move {
                    token.cancel();
                    Ok::<_, anyhow::Error>(Some(1))
                }
            })
            .await
            .unwrap();

        assert_eq!(result, None);
    }

    #[tokio::test]
    async fn retry_until_some_or_terminal_resolves_ok_when_cancelled_during_the_retry_sleep() {
        let cancel = CancellationToken::new();
        let delay = Duration::from_secs(60);
        let (polled_tx, polled_rx) = tokio::sync::oneshot::channel();
        let polled_tx = std::cell::Cell::new(Some(polled_tx));

        let canceller = tokio::spawn({
            let token = cancel.clone();
            async move {
                polled_rx.await.expect("the poll reports its first call");
                // Lands inside `sleep(delay)`: the poll has returned and the
                // helper's 60s park has just begun.
                tokio::time::sleep(delay / 10).await;
                token.cancel();
            }
        });

        let started = std::time::Instant::now();
        let result = retry_until_some_or_terminal(&cancel, delay, "test_op", move || {
            let polled_tx = polled_tx.take();
            async move {
                if let Some(tx) = polled_tx {
                    let _ = tx.send(());
                }
                Ok::<Option<()>, anyhow::Error>(None)
            }
        })
        .await
        .unwrap();
        canceller.await.unwrap();

        assert_eq!(result, None);
        assert!(started.elapsed() < delay);
    }
}
