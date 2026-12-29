//! The watch over one submitted transaction. It scans the finalized blocks
//! after its submit until one holds it, its TTL passes, or the budget ends;
//! a terminal read verdict exits at once, repeated throttling exits to the
//! publisher's gate. The caller, `NativeIntentClient::post`, turns the end
//! into reservation and error.

use std::time::Duration;

use anyhow::Context as _;
use midnight_base_crypto::time::Timestamp;
use mpc_chain_integration_core::utils::retry::RpcFailure;
use tokio::time::Instant;

use crate::rpc::reader::BlockRef;
use crate::rpc::reads::read_verdict;
use crate::rpc::submit::{Landing, SubmitChain};
use crate::types::{BlockHash, LedgerTxHash};

pub(crate) const LANDING_POLL: Duration = Duration::from_secs(2);

/// Throttled scans in a row before the watch hands the wait to the
/// publisher's gate instead of polling the rest of the budget out.
const THROTTLED_SCANS_TO_EXIT: u32 = 3;

/// Returns whether the provider rate-limited the scan, from the typed verdict
/// only: the rendered text carries block numbers.
fn throttled_scan(verdict: &RpcFailure) -> bool {
    verdict.is_throttled()
}

/// How a scan ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ScanClass {
    /// Finished, or the head stood — nothing failed.
    Completed,
    /// The provider throttled the scan.
    Throttled,
    /// The scan failed for another reason.
    Failed,
}

/// Counts throttled scans in a row; any other class resets the count.
struct ThrottleEscape(u32);

impl ThrottleEscape {
    /// True when the throttled scans in a row reach the threshold.
    fn record(&mut self, class: ScanClass) -> bool {
        match class {
            ScanClass::Throttled => {
                self.0 += 1;
                self.0 >= THROTTLED_SCANS_TO_EXIT
            }
            ScanClass::Completed | ScanClass::Failed => {
                self.0 = 0;
                false
            }
        }
    }
}

/// How the watch over one submitted transaction ended.
#[derive(Debug)]
pub(crate) enum WatchEnd {
    /// A finalized block holds the transaction, applied or partially.
    Landed(Landing),
    /// No finalized block held it by one past the intent's TTL.
    Expired,
    /// The submit budget ended first; the transaction may still land.
    Budget,
    /// A scan read the transport refused with a classic client error.
    TerminalRead(anyhow::Error),
    /// The provider throttled [`THROTTLED_SCANS_TO_EXIT`] scans in a row; the
    /// publisher's gate paces the retry.
    ThrottledScan(anyhow::Error),
}

impl std::fmt::Display for WatchEnd {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Landed(landing) => write!(f, "Landed({landing:?})"),
            Self::Expired => write!(f, "Expired"),
            Self::Budget => write!(f, "Budget"),
            Self::TerminalRead(error) => write!(f, "TerminalRead({error:#})"),
            Self::ThrottledScan(error) => write!(f, "ThrottledScan({error:#})"),
        }
    }
}

/// The watch's scan cursor. `through` is the highest block a landing read
/// cleared: a failed read leaves it short, so the retry re-reads that block.
/// `head` is the head a scan last completed at, time read included: while it
/// stands, no block is new and no read is spent on it.
struct ScanCursor {
    through: BlockRef,
    head: Option<BlockHash>,
}

/// What one scan concluded. Never `Budget`, `TerminalRead` or `ThrottledScan`:
/// only the loop around the scans can conclude those.
enum ScanOutcome {
    Landed(Landing),
    Expired,
}

impl ScanCursor {
    /// Scans the blocks after `through` up to the finalized head for `tx_hash`,
    /// then compares the head's time with `ttl`; `Ok(None)` when the head stands.
    async fn scan<C: SubmitChain>(
        &mut self,
        chain: &C,
        tx_hash: LedgerTxHash,
        ttl: Timestamp,
    ) -> anyhow::Result<Option<ScanOutcome>> {
        let head = chain.finalized_head().await?;
        if self.head == Some(head) {
            return Ok(None);
        }
        let head_ref = chain.block_ref(&head).await?;
        while self.through.number < head_ref.number {
            let number = self.through.number + 1;
            let block = if number == head_ref.number {
                head_ref.clone()
            } else {
                let hash = chain
                    .block_hash_at(number)
                    .await?
                    .with_context(|| format!("the node has no finalized block {number}"))?;
                BlockRef {
                    number,
                    hash,
                    parent_hash: self.through.hash,
                }
            };
            if let Some(landing) = chain.landing(&block.hash, tx_hash).await? {
                return Ok(Some(ScanOutcome::Landed(landing)));
            }
            self.through = block;
        }
        if chain.block_time(&head).await? > ttl {
            return Ok(Some(ScanOutcome::Expired));
        }
        self.head = Some(head);
        Ok(None)
    }
}

/// Scans each finalized block after `after` for `tx_hash` until one holds it,
/// until a finalized block past `ttl` holds none of it (`WatchEnd::Expired`),
/// or until `deadline`, when the outcome is unknown. A terminal read verdict
/// ends the watch at once; [`THROTTLED_SCANS_TO_EXIT`] throttled scans in a
/// row end it for the publisher's gate.
pub(crate) async fn watch_landing<C: SubmitChain>(
    chain: &C,
    tx_hash: LedgerTxHash,
    after: BlockRef,
    ttl: Timestamp,
    deadline: Instant,
) -> WatchEnd {
    let mut cursor = ScanCursor {
        through: after,
        head: None,
    };
    let mut escape = ThrottleEscape(0);
    loop {
        match tokio::time::timeout_at(deadline, cursor.scan(chain, tx_hash, ttl)).await {
            Ok(Ok(Some(ScanOutcome::Landed(landing)))) => return WatchEnd::Landed(landing),
            Ok(Ok(Some(ScanOutcome::Expired))) => return WatchEnd::Expired,
            Ok(Ok(None)) => {
                escape.record(ScanClass::Completed);
            }
            Ok(Err(error)) => {
                let verdict = read_verdict(&error);
                if verdict.is_terminal() {
                    return WatchEnd::TerminalRead(error);
                }
                let class = if throttled_scan(&verdict) {
                    ScanClass::Throttled
                } else {
                    ScanClass::Failed
                };
                if escape.record(class) {
                    return WatchEnd::ThrottledScan(error);
                }
                if let Some(count) = mpc_utils::throttle::check("midnight:watch-retry") {
                    tracing::warn!(
                        count,
                        error = %format_args!("{error:#}"),
                        tx_hash = %tx_hash,
                        "midnight: watching for the respond transaction failed; retrying"
                    );
                }
            }
            Err(_) => return WatchEnd::Budget,
        }
        if tokio::time::timeout_at(deadline, tokio::time::sleep(LANDING_POLL))
            .await
            .is_err()
        {
            return WatchEnd::Budget;
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use midnight_base_crypto::time::Timestamp;
    use tokio::time::Instant;

    use mpc_chain_integration_core::utils::retry::is_provider_throttled;

    use crate::chain_mock::{LandingRead, ScriptedChain, TX_HASH, block_ref, scan_read_rejected};
    use crate::rpc::publisher::PinnedReads;
    use crate::rpc::reader::BlockRef;
    use crate::rpc::reads::read_verdict;
    use crate::rpc::submit::{Landing, SubmitChain, SubmitRefusal};
    use crate::types::{BlockHash, LedgerTxHash, MidnightAddress};

    use super::ScanClass::*;
    use super::{LANDING_POLL, ScanClass, ThrottleEscape, WatchEnd, throttled_scan, watch_landing};

    fn tx_hash() -> LedgerTxHash {
        LedgerTxHash::from_bytes(TX_HASH)
    }

    fn far_deadline() -> Instant {
        Instant::now() + Duration::from_secs(300)
    }

    #[tokio::test(start_paused = true)]
    async fn a_failed_landing_read_is_retried_on_the_same_block() {
        let chain = ScriptedChain::new(10, 20)
            .failing_read_at(13)
            .landing_at(13, Landing::Applied);
        let end = watch_landing(
            &chain,
            tx_hash(),
            block_ref(10),
            Timestamp::from_secs(5000),
            far_deadline(),
        )
        .await;
        assert!(matches!(end, WatchEnd::Landed(Landing::Applied)), "{end:?}");
        assert_eq!(
            chain
                .landing_reads
                .lock()
                .unwrap()
                .iter()
                .copied()
                .collect::<Vec<_>>(),
            [11, 12, 13, 13]
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_failed_read_at_a_standing_head_is_retried() {
        let chain = ScriptedChain::new(10, 13)
            .failing_read_at(13)
            .landing_at(13, Landing::Applied);
        let end = watch_landing(
            &chain,
            tx_hash(),
            block_ref(10),
            Timestamp::from_secs(5000),
            far_deadline(),
        )
        .await;
        assert!(matches!(end, WatchEnd::Landed(Landing::Applied)), "{end:?}");
        assert_eq!(
            chain
                .landing_reads
                .lock()
                .unwrap()
                .iter()
                .copied()
                .collect::<Vec<_>>(),
            [11, 12, 13, 13]
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_failed_time_read_at_a_standing_head_is_retried() {
        // The head stands at 12, at 1072: past a 1070 TTL. Its first time read fails,
        // so the next scan of that same head compares its time again and it expires.
        let chain = ScriptedChain::new(11, 12).failing_time_once_at(12);
        let end = watch_landing(
            &chain,
            tx_hash(),
            block_ref(10),
            Timestamp::from_secs(1070),
            far_deadline(),
        )
        .await;
        assert!(matches!(end, WatchEnd::Expired), "{end:?}");
        assert_eq!(*chain.time_reads.lock().unwrap(), [12, 12]);
    }

    #[tokio::test(start_paused = true)]
    async fn a_transaction_past_its_ttl_unlanded_ends_expired() {
        // A block at exactly the TTL still holds the intent, so the watch scans
        // one block further than a non-strict compare would.
        for (ttl, reads) in [
            (1080u64, vec![11, 12, 13, 14]),
            (1084, vec![11, 12, 13, 14, 15]),
        ] {
            let chain = ScriptedChain::new(10, 20);
            let end = watch_landing(
                &chain,
                tx_hash(),
                block_ref(10),
                Timestamp::from_secs(ttl),
                far_deadline(),
            )
            .await;
            assert!(matches!(end, WatchEnd::Expired), "ttl {ttl}: {end:?}");
            assert_eq!(
                chain
                    .landing_reads
                    .lock()
                    .unwrap()
                    .iter()
                    .copied()
                    .collect::<Vec<_>>(),
                reads,
                "ttl {ttl}: the block at exactly the TTL is scanned through, not past"
            );
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_transaction_unseen_by_the_deadline_ends_at_budget() {
        // The head stalls at 12, inside the TTL, so the outcome stays unknown.
        let chain = ScriptedChain::new(10, 12);
        let end = watch_landing(
            &chain,
            tx_hash(),
            block_ref(10),
            Timestamp::from_secs(5000),
            Instant::now() + Duration::from_secs(30),
        )
        .await;
        assert!(matches!(end, WatchEnd::Budget), "{end:?}");
        assert_eq!(
            *chain.header_reads.lock().unwrap(),
            [11, 12],
            "a standing head is read once"
        );
        assert_eq!(*chain.time_reads.lock().unwrap(), [11, 12]);
        assert_eq!(
            chain
                .landing_reads
                .lock()
                .unwrap()
                .iter()
                .copied()
                .collect::<Vec<_>>(),
            [11, 12],
            "every block after the pin, once"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_scan_read_outlasting_the_deadline_ends_at_budget() {
        // The 30 s deadline drops the 40 s read mid-flight: the outcome stays
        // Budget whichever verdict the dropped read was carrying.
        for verdict in [
            LandingRead::Fail(scan_read_rejected(403)),
            LandingRead::Fail(scan_read_rejected(429)),
            LandingRead::Found(Landing::Applied),
        ] {
            let chain =
                ScriptedChain::new(10, 20).delaying_read_at(11, Duration::from_secs(40), verdict);
            let end = watch_landing(
                &chain,
                tx_hash(),
                block_ref(10),
                Timestamp::from_secs(5000),
                Instant::now() + Duration::from_secs(30),
            )
            .await;
            assert!(
                matches!(end, WatchEnd::Budget),
                "the deadline dropped the read still in flight: {end:?}"
            );
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_retryable_status_scan_read_keeps_the_watch_scanning() {
        // Retryable-with-status — 409 included, a shared provider's transient
        // (`read_verdict`'s status partition): the watch must re-read, not exit.
        for status in [500u16, 409] {
            let chain = ScriptedChain::new(10, 13)
                .failing_read_with(13, scan_read_rejected(status))
                .landing_at(13, Landing::Applied);
            let end = watch_landing(
                &chain,
                tx_hash(),
                block_ref(10),
                Timestamp::from_secs(5000),
                far_deadline(),
            )
            .await;
            assert!(
                matches!(end, WatchEnd::Landed(Landing::Applied)),
                "status {status}: {end:?}"
            );
            assert_eq!(
                chain
                    .landing_reads
                    .lock()
                    .unwrap()
                    .iter()
                    .copied()
                    .collect::<Vec<_>>(),
                [11, 12, 13, 13],
                "status {status}: the failed block is re-read, not exited on"
            );
        }
    }

    #[tokio::test(start_paused = true)]
    async fn an_absent_block_number_never_ends_the_watch() {
        // The watch's own None-wrap renders "…block 403": carrier-less, must not exit.
        for number in [403u64, 429] {
            let chain = ScriptedChain::new(number - 1, number + 2)
                .stepping(2)
                .missing_hash_at(number);
            let end = watch_landing(
                &chain,
                tx_hash(),
                block_ref(number - 1),
                Timestamp::from_secs(5000),
                Instant::now() + Duration::from_secs(30),
            )
            .await;
            assert!(matches!(end, WatchEnd::Budget), "number {number}: {end:?}");
            let lookups = chain.hash_lookups.lock().unwrap().clone();
            assert!(
                lookups.len() > 1 && lookups.iter().all(|looked| *looked == number),
                "number {number}: the watch kept polling {lookups:?}"
            );
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_head_that_jumps_is_scanned_through_every_block_before_it() {
        // A head jump must not skip blocks: every block before the head is
        // looked up by number, each head once.
        let chain = ScriptedChain::new(10, 20)
            .landing_at(15, Landing::Applied)
            .stepping(3);
        let end = watch_landing(
            &chain,
            tx_hash(),
            block_ref(10),
            Timestamp::from_secs(5000),
            far_deadline(),
        )
        .await;
        assert!(matches!(end, WatchEnd::Landed(Landing::Applied)), "{end:?}");
        assert_eq!(*chain.hash_lookups.lock().unwrap(), [11, 12, 14, 15]);
        assert_eq!(
            chain
                .landing_reads
                .lock()
                .unwrap()
                .iter()
                .copied()
                .collect::<Vec<_>>(),
            [11, 12, 13, 14, 15]
        );
        assert_eq!(*chain.header_reads.lock().unwrap(), [13, 16]);
        assert_eq!(
            *chain.time_reads.lock().unwrap(),
            [13],
            "the scan that lands reads no time"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_terminal_scan_read_ends_the_watch_at_once() {
        // A terminal read verdict ends the watch at once. 404 is the classic
        // client error here; `read_verdict` makes 403 a throttle instead.
        let chain = ScriptedChain::new(10, 20)
            .failing_read_with(13, scan_read_rejected(404))
            .landing_at(13, Landing::Applied);
        let started = Instant::now();
        let end = watch_landing(
            &chain,
            tx_hash(),
            block_ref(10),
            Timestamp::from_secs(5000),
            far_deadline(),
        )
        .await;
        assert!(
            matches!(end, WatchEnd::TerminalRead(_)),
            "the watch ends on the failing scan, not the budget: {end:?}"
        );
        assert!(
            started.elapsed() < LANDING_POLL * 3,
            "the terminal read exits at once: {:?}",
            started.elapsed()
        );
        assert_eq!(
            chain
                .landing_reads
                .lock()
                .unwrap()
                .iter()
                .copied()
                .collect::<Vec<_>>(),
            [11, 12, 13],
            "no scan follows the terminal read"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_transient_scan_throttle_keeps_polling_the_posted_submit() {
        // Two throttled scans stay under the limit: the watch re-reads each
        // failed block and lands the submit.
        let chain = ScriptedChain::new(10, 13)
            .failing_read_with(11, scan_read_rejected(429))
            .failing_read_with(12, scan_read_rejected(429))
            .landing_at(13, Landing::Applied);
        let end = watch_landing(
            &chain,
            tx_hash(),
            block_ref(10),
            Timestamp::from_secs(5000),
            far_deadline(),
        )
        .await;
        assert!(matches!(end, WatchEnd::Landed(Landing::Applied)), "{end:?}");
        assert_eq!(
            chain
                .landing_reads
                .lock()
                .unwrap()
                .iter()
                .copied()
                .collect::<Vec<_>>(),
            [11, 11, 12, 12, 13],
            "each throttled block is re-read, none escapes"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_non_throttled_scan_resets_the_escape_count() {
        // 429, 429, 500, 429, 429: the 500 resets the count, so the watch
        // never exits and still lands.
        let chain = ScriptedChain::new(10, 16)
            .failing_read_with(11, scan_read_rejected(429))
            .failing_read_with(12, scan_read_rejected(429))
            .failing_read_with(13, scan_read_rejected(500))
            .failing_read_with(14, scan_read_rejected(429))
            .failing_read_with(15, scan_read_rejected(429))
            .landing_at(16, Landing::Applied);
        let end = watch_landing(
            &chain,
            tx_hash(),
            block_ref(10),
            Timestamp::from_secs(5000),
            far_deadline(),
        )
        .await;
        assert!(matches!(end, WatchEnd::Landed(Landing::Applied)), "{end:?}");
    }

    #[tokio::test(start_paused = true)]
    async fn a_completed_scan_resets_the_escape_count() {
        // A scan completes between throttles — the flapping-provider reset.
        let chain = ScriptedChain::new(10, 20)
            .stepping(2)
            .failing_read_with(11, scan_read_rejected(429))
            .failing_read_with(15, scan_read_rejected(429))
            .failing_read_with(17, scan_read_rejected(429))
            .landing_at(20, Landing::Applied);
        let end = watch_landing(
            &chain,
            tx_hash(),
            block_ref(10),
            Timestamp::from_secs(5000),
            far_deadline(),
        )
        .await;
        assert!(matches!(end, WatchEnd::Landed(Landing::Applied)), "{end:?}");
        assert_eq!(
            chain
                .landing_reads
                .lock()
                .unwrap()
                .iter()
                .copied()
                .collect::<Vec<_>>(),
            [11, 11, 12, 13, 14, 15, 15, 16, 17, 17, 18, 19, 20],
            "each throttled block is re-read once the head moves past it"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_third_consecutive_throttled_scan_ends_the_watch_for_the_gate() {
        // 402, 403 and 429 all count: the third throttled
        // scan in a row exits with the carrier the gate reads.
        let chain = ScriptedChain::new(10, 13)
            .failing_read_with(11, scan_read_rejected(429))
            .failing_read_with(12, scan_read_rejected(403))
            .failing_read_with(13, scan_read_rejected(402));
        let started = Instant::now();
        let end = watch_landing(
            &chain,
            tx_hash(),
            block_ref(10),
            Timestamp::from_secs(5000),
            far_deadline(),
        )
        .await;
        assert!(
            started.elapsed() < LANDING_POLL * 3,
            "three scans, two polls: {:?}",
            started.elapsed()
        );
        let error = match end {
            WatchEnd::ThrottledScan(error) => error,
            end => panic!("expected the throttled escape: {end:?}"),
        };
        assert!(
            is_provider_throttled(&error),
            "the escape carries the throttle for the gate: {error:#}"
        );
        assert_eq!(
            chain
                .landing_reads
                .lock()
                .unwrap()
                .iter()
                .copied()
                .collect::<Vec<_>>(),
            [11, 11, 12, 12, 13],
            "the third throttled scan escapes: block 13 is never re-read"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_throttle_on_any_scan_read_ends_the_watch_for_the_gate() {
        // The escape must not depend on which scan read carries the status;
        // `ScriptedChain::stepping(2)` makes each scan look a block up by
        // number, and an unscripted landing lets it reach the head's time read.
        // TODO: drop `OneReadFails` once `chain_mock::ScriptedChain` takes a
        // per-read failure hook.
        struct OneReadFails<'a> {
            inner: &'a ScriptedChain,
            read: &'static str,
        }

        #[async_trait::async_trait]
        impl PinnedReads for OneReadFails<'_> {
            async fn finalized_head(&self) -> anyhow::Result<BlockHash> {
                self.fail_or("finalized_head", || self.inner.finalized_head())
                    .await
            }

            async fn contract_state(
                &self,
                address: &MidnightAddress,
                at: &BlockHash,
            ) -> anyhow::Result<Option<Vec<u8>>> {
                self.inner.contract_state(address, at).await
            }

            async fn ledger_parameters(&self, at: &BlockHash) -> anyhow::Result<Vec<u8>> {
                self.inner.ledger_parameters(at).await
            }
        }

        #[async_trait::async_trait]
        impl SubmitChain for OneReadFails<'_> {
            async fn block_ref(&self, at: &BlockHash) -> anyhow::Result<BlockRef> {
                self.fail_or("block_ref", || self.inner.block_ref(at)).await
            }

            async fn block_hash_at(&self, number: u64) -> anyhow::Result<Option<BlockHash>> {
                self.fail_or("block_hash_at", || self.inner.block_hash_at(number))
                    .await
            }

            async fn block_time(
                &self,
                at: &BlockHash,
            ) -> anyhow::Result<midnight_base_crypto::time::Timestamp> {
                self.fail_or("block_time", || self.inner.block_time(at))
                    .await
            }

            async fn submit(&self, transaction: &[u8]) -> Result<(), SubmitRefusal> {
                self.inner.submit(transaction).await
            }

            async fn landing(
                &self,
                at: &BlockHash,
                tx_hash: LedgerTxHash,
            ) -> anyhow::Result<Option<Landing>> {
                self.fail_or("landing", || self.inner.landing(at, tx_hash))
                    .await
            }
        }

        impl OneReadFails<'_> {
            async fn fail_or<T, F, Fut>(&self, read: &'static str, call: F) -> anyhow::Result<T>
            where
                F: FnOnce() -> Fut,
                Fut: std::future::Future<Output = anyhow::Result<T>>,
            {
                if self.read == read {
                    Err(scan_read_rejected(429))
                } else {
                    call().await
                }
            }
        }

        for read in [
            "finalized_head",
            "block_ref",
            "block_hash_at",
            "block_time",
            "landing",
        ] {
            let inner = ScriptedChain::new(10, 13).stepping(2);
            let end = watch_landing(
                &OneReadFails {
                    inner: &inner,
                    read,
                },
                tx_hash(),
                block_ref(10),
                Timestamp::from_secs(5000),
                far_deadline(),
            )
            .await;
            assert!(matches!(end, WatchEnd::ThrottledScan(_)), "{read}: {end:?}");
        }
    }

    #[test]
    fn the_escape_fires_only_on_three_throttled_scans_in_a_row() {
        // Every 5-scan script: the escape fires exactly at the first run of
        // three throttled scans. A shorter script can miss a broken reset arm.
        let classes = [Throttled, Failed, Completed];
        for digits in 0..3u32.pow(5) {
            let mut rest = digits;
            let script: Vec<ScanClass> = (0..5)
                .map(|_| {
                    let class = classes[(rest % 3) as usize];
                    rest /= 3;
                    class
                })
                .collect();
            let first_escape = (2..script.len()).find(|&end| {
                script[end - 2..=end]
                    .iter()
                    .all(|class| *class == Throttled)
            });
            let mut escape = ThrottleEscape(0);
            for (at, class) in script.iter().enumerate() {
                let fired = escape.record(*class);
                assert_eq!(fired, first_escape == Some(at), "{script:?}");
                if fired {
                    break;
                }
            }
        }
    }

    #[test]
    fn the_escape_set_couples_to_the_gate_throttle_set() {
        // Both predicates read the raw scan error here; the carrier hop to
        // the gate is pinned in `a_standing_read_throttle_reposts_per_attempt`.
        for code in 100..=599u16 {
            let read = scan_read_rejected(code);
            assert_eq!(
                throttled_scan(&read_verdict(&read)),
                is_provider_throttled(&read),
                "status {code}: the watch's escape set and the gate's throttle set diverge"
            );
        }
    }
}
