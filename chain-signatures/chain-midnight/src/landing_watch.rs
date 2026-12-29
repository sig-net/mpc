//! The watch over one submitted transaction. It scans the finalized blocks
//! after its submit until one holds it, its TTL passes, or the budget ends;
//! a terminal read verdict exits at once, repeated throttling exits to the
//! publisher's gate. The caller, `NativeIntentClient::post`, turns the end
//! into reservation and error.

use std::time::Duration;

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
/// cleared (initially the pre-submit pin): a failed landing read leaves it at
/// the last cleared block, and a failed ancestry walk leaves it untouched.
/// `head` is the finalized head a scan last completed at, time read included:
/// while it stands, no block is new and no read is spent on it.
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
    /// Walks backwards from `head` (`number > self.through.number`) by `parent_hash`
    /// down to `self.through.hash`, returning the verified blocks in ascending order.
    async fn unvisited_ancestors<C: SubmitChain>(
        &self,
        chain: &C,
        head: BlockRef,
    ) -> anyhow::Result<Vec<BlockRef>> {
        let mut unvisited = vec![head];
        loop {
            let child = unvisited.last().expect("seeded with head");
            let expected_number = child.number - 1;
            let parent_hash = child.parent_hash;
            if expected_number == self.through.number {
                anyhow::ensure!(
                    parent_hash == self.through.hash,
                    "midnight block {} ({}) has parent {parent_hash}, expected finalized block {} \
                     ({})",
                    child.number,
                    child.hash,
                    self.through.number,
                    self.through.hash,
                );
                unvisited.reverse();
                return Ok(unvisited);
            }
            let parent = chain.block_ref(&parent_hash).await?;
            anyhow::ensure!(
                parent.hash == parent_hash && parent.number == expected_number,
                "midnight block {parent_hash} reported header ({}, {}), expected \
                 ({expected_number}, {parent_hash})",
                parent.number,
                parent.hash,
            );
            unvisited.push(parent);
        }
    }

    /// Verifies the `parent_hash` chain from `finalized_head` back to `through`,
    /// scans any unvisited finalized blocks in ascending order for `tx_hash`,
    /// then compares the head's time with `ttl`; `Ok(None)` when the head stands
    /// or lags behind `through`.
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
        anyhow::ensure!(
            head_ref.hash == head,
            "the node served header {} when asked for {head}",
            head_ref.hash,
        );
        match head_ref.number.cmp(&self.through.number) {
            std::cmp::Ordering::Less => return Ok(None),
            std::cmp::Ordering::Equal => {
                anyhow::ensure!(
                    head == self.through.hash,
                    "finalized head {head} at block {} conflicts with finalized block {}",
                    self.through.number,
                    self.through.hash,
                );
            }
            std::cmp::Ordering::Greater => {
                for block in self.unvisited_ancestors(chain, head_ref).await? {
                    if let Some(landing) = chain.landing(&block.hash, tx_hash).await? {
                        return Ok(Some(ScanOutcome::Landed(landing)));
                    }
                    self.through = block;
                }
            }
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
    async fn a_missing_ancestor_header_never_ends_the_watch() {
        // A carrier-less missing header at block 403 or 429 must keep retrying
        // rather than exiting as terminal or throttled.
        for number in [403u64, 429] {
            let chain = ScriptedChain::new(number - 1, number + 1)
                .stepping(2)
                .missing_header_at(number);
            let end = watch_landing(
                &chain,
                tx_hash(),
                block_ref(number - 1),
                Timestamp::from_secs(5000),
                Instant::now() + Duration::from_secs(30),
            )
            .await;
            assert!(matches!(end, WatchEnd::Budget), "number {number}: {end:?}");
            let reads = chain.header_reads.lock().unwrap().clone();
            assert!(
                reads.iter().filter(|&&read| read == number).count() > 1,
                "number {number}: the watch kept polling {reads:?}"
            );
            assert!(
                chain.landing_reads.lock().unwrap().is_empty(),
                "number {number}: no landing read runs before ancestry verifies"
            );
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_head_that_jumps_is_scanned_through_every_block_before_it() {
        // A head jump walks backwards by `parent_hash` down to `through` before
        // scanning every intermediate block in ascending order.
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
        assert_eq!(
            *chain.header_reads.lock().unwrap(),
            [13, 12, 11, 16, 15, 14]
        );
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

        for read in ["finalized_head", "block_ref", "block_time", "landing"] {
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

    #[tokio::test(start_paused = true)]
    async fn an_unchanged_initial_head_already_past_ttl_expires_at_once() {
        // Block 10 is at 1060. When the host clock lags and computes a TTL of 1050
        // while the finalized head stands at block 10, `head: None` checks block
        // 10's time on the first poll and expires without waiting for block 11.
        let chain = ScriptedChain::new(10, 10);
        let started = Instant::now();
        let end = watch_landing(
            &chain,
            tx_hash(),
            block_ref(10),
            Timestamp::from_secs(1050),
            far_deadline(),
        )
        .await;
        assert!(matches!(end, WatchEnd::Expired), "{end:?}");
        assert_eq!(started.elapsed(), Duration::ZERO);
        assert!(chain.landing_reads.lock().unwrap().is_empty());
        assert_eq!(*chain.header_reads.lock().unwrap(), [10]);
        assert_eq!(*chain.time_reads.lock().unwrap(), [10]);

        // Inside the TTL, a standing initial head is checked once and then rests.
        let chain = ScriptedChain::new(10, 10);
        let end = watch_landing(
            &chain,
            tx_hash(),
            block_ref(10),
            Timestamp::from_secs(5000),
            Instant::now() + Duration::from_secs(30),
        )
        .await;
        assert!(matches!(end, WatchEnd::Budget), "{end:?}");
        assert_eq!(*chain.header_reads.lock().unwrap(), [10]);
        assert_eq!(*chain.time_reads.lock().unwrap(), [10]);
        assert!(chain.landing_reads.lock().unwrap().is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn a_failed_ancestry_walk_leaves_the_cursor_untouched_and_scans_no_landings() {
        let chain = ScriptedChain::new(10, 14)
            .stepping(4)
            .failing_header_once_at(12)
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
            *chain.header_reads.lock().unwrap(),
            [14, 13, 12, 14, 13, 12, 11],
            "the first walk stops at 12; the retry verifies 14..=11 back to 10"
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
            "no landing read ran during the failed ancestry walk"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_failed_landing_mid_range_preserves_verified_progress_and_resumes_there() {
        let chain = ScriptedChain::new(10, 14)
            .stepping(4)
            .failing_read_at(13)
            .landing_at(14, Landing::Applied);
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
            *chain.header_reads.lock().unwrap(),
            [14, 13, 12, 11, 14, 13],
            "the retry walks down only to the last cleared block (12)"
        );
        assert_eq!(
            chain
                .landing_reads
                .lock()
                .unwrap()
                .iter()
                .copied()
                .collect::<Vec<_>>(),
            [11, 12, 13, 13, 14],
            "cleared blocks 11 and 12 are not scanned again"
        );
    }

    #[derive(Clone)]
    struct ForkNode {
        block_ref: BlockRef,
        time: Timestamp,
        landing: Option<Landing>,
    }

    /// Hash-addressed mock of a load-balanced RPC pool holding multiple branches
    /// at the same height and returning a scripted sequence of `finalized_head`s.
    struct ForkedBackendChain {
        heads: std::sync::Mutex<std::collections::VecDeque<BlockHash>>,
        nodes: std::collections::HashMap<BlockHash, ForkNode>,
        fail_header_once: std::sync::Mutex<std::collections::HashSet<BlockHash>>,
        header_reads: std::sync::Mutex<Vec<BlockHash>>,
        time_reads: std::sync::Mutex<Vec<BlockHash>>,
        landing_reads: std::sync::Mutex<Vec<BlockHash>>,
    }

    impl ForkedBackendChain {
        fn new(heads: impl IntoIterator<Item = BlockHash>) -> Self {
            Self {
                heads: std::sync::Mutex::new(heads.into_iter().collect()),
                nodes: std::collections::HashMap::new(),
                fail_header_once: std::sync::Mutex::new(std::collections::HashSet::new()),
                header_reads: std::sync::Mutex::new(Vec::new()),
                time_reads: std::sync::Mutex::new(Vec::new()),
                landing_reads: std::sync::Mutex::new(Vec::new()),
            }
        }

        fn with_block(
            mut self,
            block_ref: BlockRef,
            time_secs: u64,
            landing: Option<Landing>,
        ) -> Self {
            self.nodes.insert(
                block_ref.hash,
                ForkNode {
                    block_ref,
                    time: Timestamp::from_secs(time_secs),
                    landing,
                },
            );
            self
        }

        fn failing_header_once(self, hash: BlockHash) -> Self {
            self.fail_header_once.lock().unwrap().insert(hash);
            self
        }
    }

    fn tagged_hash(number: u64, branch: u8) -> BlockHash {
        let mut bytes = [0u8; 32];
        bytes[0] = branch;
        bytes[24..].copy_from_slice(&number.to_be_bytes());
        BlockHash::from_bytes(bytes)
    }

    fn tagged_ref(number: u64, branch: u8, parent_hash: BlockHash) -> BlockRef {
        BlockRef {
            number,
            hash: tagged_hash(number, branch),
            parent_hash,
        }
    }

    #[async_trait::async_trait]
    impl PinnedReads for ForkedBackendChain {
        async fn finalized_head(&self) -> anyhow::Result<BlockHash> {
            let mut heads = self.heads.lock().unwrap();
            let next = if heads.len() > 1 {
                heads.pop_front().unwrap()
            } else {
                *heads.front().expect("at least one scripted head")
            };
            Ok(next)
        }

        async fn contract_state(
            &self,
            _: &MidnightAddress,
            _: &BlockHash,
        ) -> anyhow::Result<Option<Vec<u8>>> {
            unimplemented!("watch_landing reads no contract state")
        }

        async fn ledger_parameters(&self, _: &BlockHash) -> anyhow::Result<Vec<u8>> {
            unimplemented!("watch_landing reads no ledger parameters")
        }
    }

    #[async_trait::async_trait]
    impl SubmitChain for ForkedBackendChain {
        async fn block_ref(&self, at: &BlockHash) -> anyhow::Result<BlockRef> {
            self.header_reads.lock().unwrap().push(*at);
            if self.fail_header_once.lock().unwrap().remove(at) {
                anyhow::bail!("midnight node has no header for {at}");
            }
            self.nodes
                .get(at)
                .map(|node| node.block_ref.clone())
                .ok_or_else(|| anyhow::anyhow!("midnight node has no header for {at}"))
        }

        async fn block_time(&self, at: &BlockHash) -> anyhow::Result<Timestamp> {
            self.time_reads.lock().unwrap().push(*at);
            self.nodes
                .get(at)
                .map(|node| node.time)
                .ok_or_else(|| anyhow::anyhow!("midnight node has no block time at {at}"))
        }

        async fn submit(&self, _: &[u8]) -> Result<(), SubmitRefusal> {
            unimplemented!("watch_landing submits nothing")
        }

        async fn landing(
            &self,
            at: &BlockHash,
            asked: LedgerTxHash,
        ) -> anyhow::Result<Option<Landing>> {
            assert_eq!(asked, tx_hash());
            self.landing_reads.lock().unwrap().push(*at);
            self.nodes
                .get(at)
                .map(|node| node.landing)
                .ok_or_else(|| anyhow::anyhow!("midnight node has no events at {at}"))
        }
    }

    #[tokio::test(start_paused = true)]
    async fn an_orphaned_fork_block_with_the_transaction_never_reports_landed() {
        let pin = tagged_ref(998, 1, tagged_hash(997, 1));
        let fork_999 = tagged_ref(999, 2, pin.hash);
        let canon_999 = tagged_ref(999, 1, pin.hash);
        let canon_1000 = tagged_ref(1000, 1, canon_999.hash);

        let chain = ForkedBackendChain::new([pin.hash, canon_1000.hash])
            .with_block(pin.clone(), 1000, None)
            .with_block(fork_999.clone(), 1006, Some(Landing::Applied))
            .with_block(canon_999.clone(), 1006, None)
            .with_block(canon_1000.clone(), 1012, None)
            .failing_header_once(canon_999.hash);

        let end = watch_landing(
            &chain,
            tx_hash(),
            pin,
            Timestamp::from_secs(1010),
            far_deadline(),
        )
        .await;
        assert!(matches!(end, WatchEnd::Expired), "{end:?}");
        assert_eq!(
            *chain.landing_reads.lock().unwrap(),
            [canon_999.hash, canon_1000.hash],
            "the orphaned fork block is never scanned"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_canonical_landing_is_found_despite_an_orphaned_fork_at_the_same_height() {
        let pin = tagged_ref(998, 1, tagged_hash(997, 1));
        let fork_999 = tagged_ref(999, 2, pin.hash);
        let canon_999 = tagged_ref(999, 1, pin.hash);
        let canon_1000 = tagged_ref(1000, 1, canon_999.hash);

        let chain = ForkedBackendChain::new([canon_1000.hash])
            .with_block(pin.clone(), 1000, None)
            .with_block(fork_999, 1006, None)
            .with_block(canon_999.clone(), 1006, Some(Landing::Applied))
            .with_block(canon_1000.clone(), 1012, None)
            .failing_header_once(canon_999.hash);

        let end = watch_landing(
            &chain,
            tx_hash(),
            pin,
            Timestamp::from_secs(1010),
            far_deadline(),
        )
        .await;
        assert!(matches!(end, WatchEnd::Landed(Landing::Applied)), "{end:?}");
        assert_eq!(*chain.landing_reads.lock().unwrap(), [canon_999.hash]);
        assert!(
            chain.time_reads.lock().unwrap().is_empty(),
            "landing at 999 returns before checking 1000's expiry"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_regressing_finalized_head_neither_clobbers_standing_head_nor_expires_early() {
        let b9 = tagged_ref(9, 1, tagged_hash(8, 1));
        let pin = tagged_ref(10, 1, b9.hash);
        let b11 = tagged_ref(11, 1, pin.hash);
        let b12 = tagged_ref(12, 1, b11.hash);
        let b13 = tagged_ref(13, 1, b12.hash);

        // b9 and b11 carry timestamps past the TTL as tripwires: a regressed
        // finalized_head (< through.number) must never evaluate expiry or
        // overwrite `self.head` (so the second b12 poll short-circuits).
        let chain = ForkedBackendChain::new([b9.hash, b12.hash, b11.hash, b12.hash, b13.hash])
            .with_block(b9.clone(), 9999, None)
            .with_block(pin.clone(), 1060, None)
            .with_block(b11.clone(), 9999, None)
            .with_block(b12.clone(), 1072, None)
            .with_block(b13.clone(), 1078, Some(Landing::Applied));

        let end = watch_landing(
            &chain,
            tx_hash(),
            pin,
            Timestamp::from_secs(5000),
            far_deadline(),
        )
        .await;
        assert!(matches!(end, WatchEnd::Landed(Landing::Applied)), "{end:?}");
        assert_eq!(
            *chain.header_reads.lock().unwrap(),
            [b9.hash, b12.hash, b11.hash, b11.hash, b13.hash],
            "the second b12 poll short-circuited on the preserved standing head"
        );
        assert_eq!(
            *chain.time_reads.lock().unwrap(),
            [b12.hash],
            "neither regressed head had its timestamp evaluated"
        );
        assert_eq!(
            *chain.landing_reads.lock().unwrap(),
            [b11.hash, b12.hash, b13.hash]
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_conflicting_hash_or_broken_parent_link_retries_without_advancing_or_expiring() {
        let pin = tagged_ref(404, 1, tagged_hash(403, 1));
        let split_404 = tagged_ref(404, 2, tagged_hash(403, 2));
        let split_405 = tagged_ref(405, 2, split_404.hash);
        let canon_405 = tagged_ref(405, 1, pin.hash);

        // Poll 1 serves a conflicting finalized head at the pin's height (past TTL);
        // Poll 2 serves a child whose parent is `split_404` (carrying a fake landing);
        // Poll 3 serves the canonical child extending `pin`.
        let chain = ForkedBackendChain::new([split_404.hash, split_405.hash, canon_405.hash])
            .with_block(pin.clone(), 1000, None)
            .with_block(split_404, 9999, None)
            .with_block(split_405, 9999, Some(Landing::Applied))
            .with_block(canon_405.clone(), 1006, Some(Landing::PartialSuccess));

        let end = watch_landing(
            &chain,
            tx_hash(),
            pin,
            Timestamp::from_secs(2000),
            far_deadline(),
        )
        .await;
        assert!(
            matches!(end, WatchEnd::Landed(Landing::PartialSuccess)),
            "{end:?}"
        );
        assert_eq!(
            *chain.landing_reads.lock().unwrap(),
            [canon_405.hash],
            "disjoint branches are rejected before scanning their events"
        );
        assert!(
            chain.time_reads.lock().unwrap().is_empty(),
            "same-height hash conflict must not evaluate expiry"
        );
    }
}
