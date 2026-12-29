//! The M6 expiry evidence layer: windows extracted from serialized
//! transactions, a cross-pass memoized solidified-block cache, and the
//! absence walk. Attestations sit at the deterministic boundary — the
//! first solidified block at or past the window's end.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use futures_util::TryStreamExt;
use futures_util::stream::{Stream, StreamExt, iter};
use mpc_chain_integration_core::utils::retry::is_retryable_typed;
use mpc_chain_integration_core::{ExpiryDeferralKind, WatchedExecution, unexecutable_outcome};
use mpc_primitives::{BidirectionalTx, BidirectionalTxId, ChainEvent, SignId};
use mpc_tron_wire::{MAX_EXPIRATION_SPAN_MS, pb::RawTransaction};
use tokio::sync::Mutex;

use crate::client::TronHttp;
use crate::types::SolidifiedBlock;

/// The TaPoS window extracted from a serialized transaction.
#[derive(Clone, Copy)]
pub(crate) struct TxWindow {
    /// The expiration timestamp of the transaction.
    expiration: i64,
    /// The reference slice derived from the block ID (bytes 8..16).
    ref_block_bytes: [u8; 2],
    /// The block hash referenced by the transaction's TaPoS field.
    ref_block_hash: [u8; 8],
}

/// One flat id's entries; the txID is the hash of their (identical)
/// bytes, so they share a window and one verdict settles them.
pub(crate) type Group = Vec<(SignId, Arc<BidirectionalTx>, TxWindow)>;

/// Extracts the TaPoS window from a serialized transaction, if possible.
pub(crate) fn tx_window(tx: &BidirectionalTx) -> Option<TxWindow> {
    let window = RawTransaction::parse(&tx.serialized_transaction)
        .ok()
        .and_then(|raw| {
            Some(TxWindow {
                expiration: raw.expiration,
                ref_block_bytes: raw.ref_block_bytes.as_slice().try_into().ok()?,
                ref_block_hash: raw.ref_block_hash.as_slice().try_into().ok()?,
            })
        });

    if window.is_none() {
        tracing::warn!(
            sign_id = ?tx.sign_id(),
            ?tx.id,
            "cannot parse a window with TaPoS reference fields; admission validated these bytes"
        );
    }
    window
}

/// The M6 attestation for one expired, unexecuted entry.
pub(crate) fn expired_event(sign_id: SignId, tx: &BidirectionalTx, boundary: u64) -> ChainEvent {
    ChainEvent::ExecutionConfirmed {
        tx_id: tx.id,
        sign_id,
        source_chain: tx.source_chain,
        block_height: boundary,
        result: unexecutable_outcome(tx.source_chain),
    }
}

/// Groups pending entries whose TaPoS windows have closed relative to the given head block.
pub(crate) fn closed_groups(pending: Vec<WatchedExecution>, head: &SolidifiedBlock) -> Vec<Group> {
    let windows: Vec<_> = pending
        .into_iter()
        .filter_map(|WatchedExecution { sign_id, tx }| {
            // Unparsable bytes are warned in tx_window.
            tx_window(&tx).map(|window| (sign_id, tx, window))
        })
        .collect();

    // Gate-less admission allows any expiration. Windows more than a full span out
    // stay on the receipt arm for a long time (bidirectional-tron §6).
    let far_future = windows
        .iter()
        .filter(|(.., window)| {
            window.expiration.saturating_sub(head.timestamp) > MAX_EXPIRATION_SPAN_MS as i64
        })
        .count();

    if far_future > 0 {
        tracing::warn!(
            count = far_future,
            head = head.timestamp,
            "pending Tron windows more than 24h out; unscannable until they close"
        );
    }

    let groups: HashMap<BidirectionalTxId, Vec<_>> = windows
        .into_iter()
        .filter(|(.., window)| head.timestamp >= window.expiration)
        .fold(HashMap::new(), |mut groups, (sign_id, tx, window)| {
            groups.entry(tx.id).or_default().push((sign_id, tx, window));
            groups
        });
    groups.into_values().collect()
}

/// One walk's answer for a flat id's bytes.
#[derive(Debug)]
pub(crate) enum ExpiryVerdict {
    Included,
    Absent { boundary: u64, start: u64 },
}

/// One 3 s slot — java-tron `Parameter.ChainConstant.BLOCK_PRODUCED_INTERVAL`
/// (GreatVoyage-v4.8.2.4): one block per slot (`DposService.validBlock`).
const SLOT_MS: u64 = 3_000;

/// The fixed window's width (bidirectional-tron §4), derived from
/// [`MAX_EXPIRATION_SPAN_MS`]: the includable parents' timestamps span
/// 24 h — 28,800 slots — and one block per slot ([`SLOT_MS`]) bounds
/// the walk whatever the timestamp spacing.
const MAX_WALK_SPAN: u64 = MAX_EXPIRATION_SPAN_MS / SLOT_MS;

// Compile-time pins for window and TaPoS modulus consistency.
const _: () = assert!(
    MAX_WALK_SPAN * SLOT_MS == MAX_EXPIRATION_SPAN_MS,
    "a truncating division would silently narrow the window"
);
const _: () = assert!(
    MAX_WALK_SPAN < TAPOS_MODULUS,
    "tapos_candidate's uniqueness needs the window narrower than the modulus"
);

/// TaPoS: `refBlockBytes` holds the reference height's low 16 bits.
const TAPOS_MODULUS: u64 = 1 << 16;

/// The one height in `floor..=boundary` ≡ `residue` mod the TaPoS
/// modulus — the window is narrower than the modulus.
fn tapos_candidate(floor: u64, boundary: u64, residue: u16) -> Option<u64> {
    let residue = residue as u64;
    let back = (boundary % TAPOS_MODULUS + TAPOS_MODULUS - residue) % TAPOS_MODULUS;
    boundary.checked_sub(back).filter(|number| *number >= floor)
}

/// Bounds in-flight requests per buffered level: span derivation and
/// each sequential per-id block walk each cap at this width.
/// Disjoint spans still need separate sequential walks, increasing pass latency.
pub(crate) const MAX_CONCURRENT_PROVIDER_REQUESTS: usize = 8;

/// One block's search surface.
#[derive(Clone, Copy)]
struct BlockHeader {
    timestamp: i64,
    ref_slice: [u8; 8],
}

/// The inclusive range whose complete reads prove an id's absence.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Span {
    start: u64,
    boundary: u64,
}

impl Span {
    fn covers(&self, number: u64) -> bool {
        (self.start..=self.boundary).contains(&number)
    }
}

/// Solidified reads memoized across passes, never the full blocks.
/// In-memory by design: a process restart re-walks the pending windows.
#[derive(Clone, Default)]
pub(crate) struct SolidityCache {
    /// Memoized block headers, keyed by block number.
    headers: Arc<Mutex<HashMap<u64, BlockHeader>>>,
    /// Memoized membership for each transaction ID, keyed by block number.
    membership: Arc<Mutex<HashMap<BidirectionalTxId, HashMap<u64, bool>>>>,
    /// The cached span for each transaction ID, keyed by the ID.
    spans: Arc<Mutex<HashMap<BidirectionalTxId, Span>>>,
}

impl SolidityCache {
    /// Trims headers to the head span, keeps scanning ids' membership
    /// and spans whole.
    pub(crate) async fn prune(&self, head: u64, scanning: &[BidirectionalTxId]) {
        let floor = head.saturating_sub(MAX_WALK_SPAN);
        self.headers
            .lock()
            .await
            .retain(|number, _| *number >= floor);

        let scanning: HashSet<_> = scanning.iter().copied().collect();

        // Only departed ids drop: writes stay within each active id's
        // own span, so its map cannot outgrow the window.
        self.membership
            .lock()
            .await
            .retain(|id, _| scanning.contains(id));

        // Same lifecycle as membership.
        self.spans
            .lock()
            .await
            .retain(|id, _| scanning.contains(id));
    }

    #[cfg(test)]
    pub(crate) async fn seed_membership(&self, id: BidirectionalTxId, blocks: HashMap<u64, bool>) {
        self.membership.lock().await.insert(id, blocks);
    }

    #[cfg(test)]
    pub(crate) async fn min_membership_block(&self, id: BidirectionalTxId) -> Option<u64> {
        self.membership
            .lock()
            .await
            .get(&id)
            .and_then(|blocks| blocks.keys().min().copied())
    }

    #[cfg(test)]
    pub(crate) async fn membership_blocks(&self, id: BidirectionalTxId) -> Vec<u64> {
        let mut numbers: Vec<u64> = self
            .membership
            .lock()
            .await
            .get(&id)
            .map(|blocks| blocks.keys().copied().collect())
            .unwrap_or_default();
        numbers.sort_unstable();
        numbers
    }
}

/// Why a scan pass, or one of its ids, got no verdict;
/// [`Deferral::kind`] gives its metric class.
#[derive(Debug, thiserror::Error)]
pub(crate) enum Deferral {
    #[error(
        "solidified block {number} at or below the scan head {head} is absent: \
         pruned history or a lagging instance"
    )]
    Absent { number: u64, head: u64 },
    #[error("announced head {head} unserved by number, or nothing solidified at or past {ts}")]
    NothingSolidified { ts: i64, head: u64 },
    #[error("solidity head unserved: nothing solidified on the instance")]
    HeadUnserved,
    #[error("solidity head read failed")]
    HeadReadFailed {
        #[source]
        cause: anyhow::Error,
    },
    #[error("solidified block {number} read failed")]
    Provider {
        number: u64,
        #[source]
        cause: anyhow::Error,
    },
}

impl Deferral {
    /// The operator fix this deferral calls for.
    pub(crate) fn kind(&self) -> ExpiryDeferralKind {
        match self {
            Self::Absent { .. } | Self::NothingSolidified { .. } | Self::HeadUnserved => {
                ExpiryDeferralKind::History
            }
            Self::HeadReadFailed { cause } | Self::Provider { cause, .. } => read_kind(cause),
        }
    }
}

/// Reads the same typed verdict `retry_rpc!` retried by
/// (`is_retryable_typed`), so the kind cannot disagree with whether the
/// request was re-sent.
fn read_kind(cause: &anyhow::Error) -> ExpiryDeferralKind {
    if is_retryable_typed(cause) {
        ExpiryDeferralKind::Provider
    } else {
        ExpiryDeferralKind::Refused
    }
}

/// One scan pass's read surface over the shared cache.
#[derive(Clone)]
pub(crate) struct SolidityView<'a> {
    client: &'a TronHttp,
    head: u64,
    cache: SolidityCache,
}

impl<'a> SolidityView<'a> {
    pub(crate) fn new(client: &'a TronHttp, head: u64, cache: SolidityCache) -> Self {
        Self {
            client,
            head,
            cache,
        }
    }

    /// A block's header; `None` when not solidified on the serving
    /// instance.
    async fn header(&self, number: u64) -> Result<Option<BlockHeader>, Deferral> {
        let hit = self.cache.headers.lock().await.get(&number).copied();
        if let Some(hit) = hit {
            return Ok(Some(hit));
        }
        Ok(self.fetched_block(number).await?.as_ref().map(header_of))
    }

    /// One provider fetch, its header memoized; `None` when not
    /// solidified on the serving instance.
    async fn fetched_block(&self, number: u64) -> Result<Option<SolidifiedBlock>, Deferral> {
        let block = self
            .client
            .get_block_solidity(number)
            .await
            .map_err(|cause| Deferral::Provider { number, cause })?;

        if let Some(block) = &block {
            self.cache
                .headers
                .lock()
                .await
                .insert(number, header_of(block));
        }
        Ok(block)
    }

    /// A header that must resolve; misreading absent as ancient would
    /// converge on a wrong boundary, the height every node shares.
    async fn require_header(&self, number: u64) -> Result<BlockHeader, Deferral> {
        self.header(number).await?.ok_or(Deferral::Absent {
            number,
            head: self.head,
        })
    }

    /// The first block number at or past `ts`, deferring when nothing
    /// that new is solidified. Timestamps strictly increase with
    /// height, so a lower-bound binary search.
    async fn first_at_or_after(&self, ts: i64) -> Result<u64, Deferral> {
        let (mut lo, mut hi) = (0, self.head);
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            if self.require_header(mid).await?.timestamp >= ts {
                hi = mid;
            } else {
                lo = mid + 1;
            }
        }
        // The converged probe may be the head itself; absent there only
        // means nothing that new is solidified yet.
        self.header(lo)
            .await?
            .filter(|header| header.timestamp >= ts)
            .ok_or(Deferral::NothingSolidified {
                ts,
                head: self.head,
            })?;
        Ok(lo)
    }

    /// The walk's start: the in-window candidate whose ID bytes 8..16
    /// equal `ref_block_hash`, else the fixed window's floor; a read
    /// failure defers. The floor fallback relies on
    /// `TronWatcher::verify_genesis_identity` to reject a wrong-network provider.
    // TODO(spec doc/bidirectional-tron.md §4): after amendment,
    // check the previous-cycle reference too; two mismatches prove
    // absence and a match shortens the walk through the candidate.
    async fn walk_start(&self, window: &TxWindow, boundary: u64) -> Result<u64, Deferral> {
        let floor = boundary.saturating_sub(MAX_WALK_SPAN);
        let residue = u16::from_be_bytes(window.ref_block_bytes);
        let Some(candidate) = tapos_candidate(floor, boundary, residue) else {
            return Ok(floor);
        };
        Ok(
            if self.require_header(candidate).await?.ref_slice == window.ref_block_hash {
                candidate
            } else {
                floor
            },
        )
    }

    /// The id's span, memoized across passes. A failed read caches
    /// nothing: a provisional span would attest over the wrong blocks.
    async fn span(&self, tx_id: BidirectionalTxId, window: &TxWindow) -> Result<Span, Deferral> {
        let hit = self.cache.spans.lock().await.get(&tx_id).copied();
        if let Some(hit) = hit {
            return Ok(hit);
        }
        let boundary = self.first_at_or_after(window.expiration).await?;
        let start = self.walk_start(window, boundary).await?;
        let span = Span { start, boundary };
        self.cache.spans.lock().await.insert(tx_id, span);
        Ok(span)
    }

    /// One result per target: spans freeze before any walk starts and
    /// walks run sequentially, so one complete block read records
    /// membership for every covering id; an item's `Err` is its own.
    pub(crate) fn verdicts(
        self,
        targets: Vec<(BidirectionalTxId, TxWindow)>,
    ) -> impl Stream<Item = (BidirectionalTxId, Result<ExpiryVerdict, Deferral>)> + 'a {
        futures_util::stream::once(async move {
            let view = &self;
            let mut results = iter(targets)
                .map(|(tx_id, window)| async move { (tx_id, view.span(tx_id, &window).await) })
                .buffered(MAX_CONCURRENT_PROVIDER_REQUESTS)
                .collect::<Vec<_>>()
                .await;
            let covering: Arc<[(BidirectionalTxId, Span)]> = results
                .iter()
                .filter_map(|(tx_id, span)| span.as_ref().ok().map(|span| (*tx_id, *span)))
                .collect();
            // Errors first, then ascending boundaries.
            results.sort_by_key(|(.., span)| match span {
                Err(_) => (0, 0),
                Ok(span) => (1, span.boundary),
            });
            iter(results).then(move |(tx_id, span)| {
                let covering = Arc::clone(&covering);
                let view = self.clone();
                async move {
                    let verdict = match span {
                        Ok(span) => view.walk(tx_id, span, &covering).await.map(|included| {
                            if included {
                                ExpiryVerdict::Included
                            } else {
                                ExpiryVerdict::Absent {
                                    boundary: span.boundary,
                                    start: span.start,
                                }
                            }
                        }),
                        Err(deferral) => Err(deferral),
                    };
                    (tx_id, verdict)
                }
            })
        })
        .flatten()
    }

    /// The M6 proof over the packable span (bidirectional-tron §4):
    /// complete false results over every block are the evidence for
    /// `Absent`. `covering` is every derived id's frozen span, the
    /// walker's own included.
    async fn walk(
        &self,
        tx_id: BidirectionalTxId,
        span: Span,
        covering: &[(BidirectionalTxId, Span)],
    ) -> Result<bool, Deferral> {
        iter(span.start..=span.boundary)
            .map(|number| self.contains(tx_id, number, covering))
            .buffer_unordered(MAX_CONCURRENT_PROVIDER_REQUESTS)
            .try_any(std::future::ready)
            .await
    }

    /// Whether `txid` is resident in block `number`; absent/failed reads
    /// cache nothing, so later covering walks may retry. Successful
    /// writes preserve existing bits. Every covering id relies on the
    /// provider's complete transaction list (bidirectional-tron §2) for
    /// the widened fan-out.
    // TODO: a per-pass set of failed block numbers would let later walks fail
    // on that block at once instead of each retrying it (~75 s per covering
    // id). `Absent` still needs complete reads and the next pass retries.
    async fn contains(
        &self,
        txid: BidirectionalTxId,
        number: u64,
        covering: &[(BidirectionalTxId, Span)],
    ) -> Result<bool, Deferral> {
        let hit = self
            .cache
            .membership
            .lock()
            .await
            .get(&txid)
            .and_then(|blocks| blocks.get(&number))
            .copied();
        if let Some(hit) = hit {
            return Ok(hit);
        }

        let block = self.fetched_block(number).await?.ok_or(Deferral::Absent {
            number,
            head: self.head,
        })?;

        let residents: HashSet<_> = block.txids.iter().collect();
        let mut membership = self.cache.membership.lock().await;
        for (covered, _) in covering.iter().filter(|(.., span)| span.covers(number)) {
            let resident = residents.contains(&covered.0);
            membership
                .entry(*covered)
                .or_default()
                .entry(number)
                .or_insert(resident);
        }
        Ok(residents.contains(&txid.0))
    }
}

fn header_of(block: &SolidifiedBlock) -> BlockHeader {
    BlockHeader {
        timestamp: block.timestamp,
        ref_slice: block.ref_slice,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::TronConfig;
    use crate::test_utils::*;
    use mockito::Matcher;
    use mpc_chain_integration_core::utils::retry::{RpcFailure, SharedBackoff};
    use mpc_primitives::{Chain, ExecutionOutcome};
    use mpc_tron_wire::pb::{Message as _, RawTransaction};

    #[tokio::test]
    async fn prune_keeps_active_memberships_whole_and_drops_departed_ids() {
        let head = 2 * MAX_WALK_SPAN;
        let floor = MAX_WALK_SPAN;
        let cache = SolidityCache::default();
        let scanning = BidirectionalTxId([1; 32]);
        {
            let mut headers = cache.headers.lock().await;
            for number in [floor - 1, floor, floor + 1] {
                headers.insert(
                    number,
                    BlockHeader {
                        timestamp: 0,
                        ref_slice: [0; 8],
                    },
                );
            }
            let mut membership = cache.membership.lock().await;
            membership.insert(
                scanning,
                HashMap::from([(1, true), (floor - 1, false), (floor, false)]),
            );
            membership.insert(BidirectionalTxId([2; 32]), HashMap::from([(floor, true)]));
        }

        cache.prune(head, &[scanning]).await;

        let headers = cache.headers.lock().await;
        assert_eq!(headers.len(), 2, "only the head span survives");
        assert!(!headers.contains_key(&(floor - 1)));
        let membership = cache.membership.lock().await;
        assert_eq!(membership.len(), 1, "departed ids drop");
        assert_eq!(
            membership[&scanning],
            HashMap::from([(1, true), (floor - 1, false), (floor, false)]),
            "an active membership survives whole, however far below the head"
        );
    }

    #[tokio::test]
    async fn memoized_reads_skip_the_provider() {
        let mut server = mockito::Server::new_async().await;
        // The header fetch and the membership fetch, once each.
        let block = server
            .mock("POST", "/walletsolidity/getblockbynum")
            .expect(2)
            .with_header("content-type", "application/json")
            .with_body(
                r#"{ "blockID": "00000000000000010000000000000000000000000000000000000000000000ff",
                     "block_header": { "raw_data": { "number": 1, "timestamp": 1730000000000, "txTrieRoot": "0000000000000000000000000000000000000000000000000000000000000000" } },
                     "transactions": [] }"#,
            )
            .create_async()
            .await;
        let config = TronConfig {
            endpoint: server.url().parse().unwrap(),
            ..TronConfig::default()
        };
        let client = TronHttp::new(&config, SharedBackoff::new()).unwrap();
        let view = SolidityView::new(&client, 1, SolidityCache::default());

        for _ in 0..2 {
            assert_eq!(
                view.header(1).await.unwrap().unwrap().timestamp,
                1_730_000_000_000
            );
            let covering = [(
                BidirectionalTxId([9; 32]),
                Span {
                    start: 1,
                    boundary: 1,
                },
            )];
            assert!(
                !view
                    .contains(BidirectionalTxId([9; 32]), 1, &covering)
                    .await
                    .unwrap()
            );
        }
        block.assert_async().await;
    }

    /// Fan-out preserves a cached inclusion and reuses it without more reads.
    #[tokio::test]
    async fn a_fanout_read_cannot_overwrite_a_covered_ids_cached_true_bit() {
        let (mut server, config, _) = expiry_stack().await;
        let (_, _, tx_a) = expiry_tx(1, Chain::Midnight, SOLIDITY_TS - 126_000);
        let (_, _, tx_b) = expiry_tx(2, Chain::Midnight, SOLIDITY_TS - 40_000);
        let cache = SolidityCache::default();
        cache
            .seed_membership(tx_b.id, (3..=32).map(|n| (n, n == 3)).collect())
            .await;
        cache.spans.lock().await.insert(
            tx_b.id,
            Span {
                start: 3,
                boundary: 32,
            },
        );

        let block_three = solid_block_mock_at(&mut server, 3, ladder_ts(3), &[tx_a.id.0])
            .expect(2)
            .create();
        for number in [2u64, 4, 5, 10, 20] {
            solid_block_mock_at(&mut server, number, ladder_ts(number), &[])
                .expect(1)
                .create();
        }

        let client = TronHttp::new(&config, SharedBackoff::new()).unwrap();
        let view = SolidityView::new(&client, 41, cache.clone());
        let targets = vec![
            (tx_a.id, tx_window(&tx_a).unwrap()),
            (tx_b.id, tx_window(&tx_b).unwrap()),
        ];
        let verdicts: Vec<(BidirectionalTxId, Result<ExpiryVerdict, Deferral>)> =
            view.verdicts(targets).collect().await;
        let [(id_a, verdict_a), (id_b, verdict_b)] = verdicts.as_slice() else {
            panic!("one verdict per target: {verdicts:?}")
        };
        assert_eq!(
            [*id_a, *id_b],
            [tx_a.id, tx_b.id],
            "earliest boundary first"
        );
        assert!(
            matches!(verdict_a, Ok(ExpiryVerdict::Included)),
            "A resolves Included from its live read: {verdict_a:?}"
        );
        assert!(
            matches!(verdict_b, Ok(ExpiryVerdict::Included)),
            "B resumes Included from cache: {verdict_b:?}"
        );
        block_three.assert_async().await;
        let bits = &cache.membership.lock().await[&tx_b.id];
        assert!(bits[&3], "A's fresh read must preserve B's cached true bit");
    }

    #[test]
    fn tx_window_rejects_malformed_tapos_fields() {
        let (_, _, tx) = expiry_tx(1, Chain::Midnight, 1_728_000_060_000);
        let mut malformed = (*tx).clone();
        let mut raw = RawTransaction::parse(&tx.serialized_transaction).unwrap();
        raw.ref_block_bytes = vec![0x03];
        malformed.serialized_transaction = raw.encode_to_vec();
        assert!(
            tx_window(&malformed).is_none(),
            "old-checkpoint entries with malformed TaPoS fields never scan"
        );
    }

    /// Pins the metric class of every `Deferral` variant.
    #[test]
    fn a_deferral_names_its_kind_over_every_variant() {
        let absent = Deferral::Absent {
            number: 3,
            head: 41,
        };
        let nothing = Deferral::NothingSolidified {
            ts: SOLIDITY_TS as i64,
            head: 45,
        };
        let provider = Deferral::Provider {
            number: 3,
            cause: anyhow::anyhow!("boom"),
        };
        let head_unserved = Deferral::HeadUnserved;
        let head_failed = Deferral::HeadReadFailed {
            cause: anyhow::anyhow!("boom"),
        };

        // Matches `post_text`'s refused-read cause so classification branches identically.
        let refused_cause = || {
            anyhow::Error::new(RpcFailure::read_status(
                reqwest::StatusCode::UNAUTHORIZED,
                "tron http walletsolidity/getblockbynum: 401 Unauthorized".to_owned(),
            ))
        };

        let refused = Deferral::Provider {
            number: 3,
            cause: refused_cause(),
        };

        let head_refused = Deferral::HeadReadFailed {
            cause: refused_cause(),
        };

        assert_eq!(absent.kind(), ExpiryDeferralKind::History);
        assert_eq!(nothing.kind(), ExpiryDeferralKind::History);
        assert_eq!(provider.kind(), ExpiryDeferralKind::Provider);
        assert_eq!(head_unserved.kind(), ExpiryDeferralKind::History);
        assert_eq!(head_failed.kind(), ExpiryDeferralKind::Provider);
        assert_eq!(refused.kind(), ExpiryDeferralKind::Refused);
        assert_eq!(head_refused.kind(), ExpiryDeferralKind::Refused);
    }

    /// Eligibility over a live window; assembly refuses dead ones.
    #[test]
    fn the_scan_eligibility_ends_at_or_past_the_expiration() {
        const EXPIRATION: i64 = 1_728_000_060_000;
        let head = |timestamp| SolidifiedBlock {
            number: 41,
            timestamp,
            ref_slice: [0; 8],
            txids: Vec::new(),
        };
        let tx = || expiry_tx(1, Chain::Midnight, EXPIRATION as u64).2;
        let eligible = |head_ts: i64| {
            let pending = vec![WatchedExecution {
                sign_id: SignId::new([1; 32]),
                tx: tx(),
            }];
            let groups = closed_groups(pending, &head(head_ts));
            groups.len() == 1 && groups[0].len() == 1
        };
        assert!(!eligible(EXPIRATION - 1));
        assert!(eligible(EXPIRATION), "the end block is past the window");
        assert!(eligible(i64::MAX));
        let mut unparsable = (*tx()).clone();
        unparsable.serialized_transaction = vec![0xff];
        let groups = closed_groups(
            vec![WatchedExecution {
                sign_id: SignId::new([1; 32]),
                tx: unparsable.into(),
            }],
            &head(i64::MAX),
        );
        assert!(groups.is_empty(), "unparsable bytes never scan");
    }

    /// Returns a new transaction with modified TaPoS fields.
    fn retapos(tx: &Arc<BidirectionalTx>, bytes: [u8; 2], hash: [u8; 8]) -> Arc<BidirectionalTx> {
        let mut raw = RawTransaction::parse(&tx.serialized_transaction).unwrap();
        raw.ref_block_bytes = bytes.to_vec();
        raw.ref_block_hash = hash.to_vec();
        let raw = raw.encode_to_vec();
        let mut tx = (**tx).clone();
        tx.id = BidirectionalTxId(RawTransaction::parse(&raw).unwrap().txid());
        tx.serialized_transaction = raw;
        Arc::new(tx)
    }

    /// Returns the expiry verdict for a given transaction at a specific block height using the provided Tron configuration.
    async fn verdict_at(
        config: &TronConfig,
        tx: &BidirectionalTx,
        head: u64,
    ) -> anyhow::Result<ExpiryVerdict> {
        let client = TronHttp::new(config, SharedBackoff::new()).unwrap();
        let view = SolidityView::new(&client, head, SolidityCache::default());
        single_verdict(view, tx).await
    }

    /// Delegates to the multi-target pass (`verdicts`) with exactly one target.
    async fn single_verdict(
        view: SolidityView<'_>,
        tx: &BidirectionalTx,
    ) -> anyhow::Result<ExpiryVerdict> {
        let window = tx_window(tx).unwrap();
        let stream = view.verdicts(vec![(tx.id, window)]);
        tokio::pin!(stream);
        stream
            .next()
            .await
            .map(|(.., verdict)| verdict.map_err(anyhow::Error::new))
            .expect("one verdict per target")
    }

    /// Returns the expiry verdict for a given transaction using the provided Tron configuration.
    async fn verdict_of(
        config: &TronConfig,
        tx: &BidirectionalTx,
    ) -> anyhow::Result<ExpiryVerdict> {
        verdict_at(config, tx, LADDER_TOP).await
    }

    /// Asserts an `Absent` verdict whose walked span equals `span`.
    fn assert_absent(verdict: anyhow::Result<ExpiryVerdict>, span: std::ops::RangeInclusive<u64>) {
        match verdict.unwrap() {
            ExpiryVerdict::Absent { boundary, start } => {
                assert_eq!(start..=boundary, span, "the walked span");
            }
            other => panic!("absence over {span:?} expected, got {other:?}"),
        }
    }

    /// The retention invariant behind `prune`: writes land only on
    /// walked heights, across heads.
    #[tokio::test]
    async fn membership_writes_stay_within_the_walked_span() {
        let (mut server, config, _) = expiry_stack().await;
        solid_block_ladder(&mut server, &[]);
        let client = TronHttp::new(&config, SharedBackoff::new()).unwrap();
        let cache = SolidityCache::default();
        let (_, _, tx) = expiry_tx(1, Chain::Midnight, SOLIDITY_TS - 40_000);

        for head in [32, LADDER_TOP] {
            let view = SolidityView::new(&client, head, cache.clone());
            assert_absent(single_verdict(view, &tx).await, 3..=32);
        }

        let membership = cache.membership.lock().await;
        let blocks = &membership[&tx.id];
        assert_eq!(
            blocks.keys().min(),
            Some(&3),
            "the candidate is the lowest write"
        );
        assert_eq!(blocks.len(), 30, "one bit per walked block");
    }

    #[test]
    fn tapos_candidate_names_the_unique_in_window_height() {
        assert_eq!(tapos_candidate(0, 32, 32), Some(32), "the boundary itself");
        assert_eq!(tapos_candidate(0, 32, 3), Some(3), "the fixture shape");
        assert_eq!(tapos_candidate(3, 32, 3), Some(3), "the floor is inclusive");
        assert_eq!(
            tapos_candidate(65_536, 65_536, 0),
            Some(65_536),
            "modulus wrap"
        );
        assert_eq!(
            tapos_candidate(0, 65_541, 65_530),
            Some(65_530),
            "previous cycle"
        );
        assert_eq!(tapos_candidate(0, 70_000, 4_460), Some(69_996));
        assert_eq!(tapos_candidate(4, 32, 3), None, "below the floor");
        assert_eq!(tapos_candidate(0, 2, 3), None, "a future reference");
    }

    #[tokio::test]
    async fn an_unmatched_reference_walks_the_full_fixed_window() {
        let (mut server, config, _) = expiry_stack().await;
        let block_one = solid_block_mock_at(&mut server, 1, ladder_ts(1), &[])
            .expect(1)
            .create();
        solid_block_ladder(&mut server, &[]);
        let (_, _, tx) = expiry_tx(1, Chain::Midnight, SOLIDITY_TS - 40_000);
        let tx = retapos(&tx, [0x00, 0x03], [0xee; 8]);

        assert_absent(verdict_of(&config, &tx).await, 0..=32);
        block_one.assert_async().await;
    }

    #[tokio::test]
    async fn a_resolved_reference_shortens_the_walk() {
        let (mut server, config, _) = expiry_stack().await;
        let below_reference = server
            .mock("POST", "/walletsolidity/getblockbynum")
            .match_body(Matcher::Json(serde_json::json!({ "num": 1 })))
            .expect(0)
            .create();
        solid_block_ladder(&mut server, &[]);
        let (_, _, tx) = expiry_tx(1, Chain::Midnight, SOLIDITY_TS - 40_000);

        assert_absent(verdict_of(&config, &tx).await, 3..=32);
        below_reference.assert_async().await;
    }

    #[tokio::test]
    async fn a_future_reference_walks_the_full_fixed_window() {
        let (mut server, config, _) = expiry_stack().await;
        let block_one = solid_block_mock_at(&mut server, 1, ladder_ts(1), &[])
            .expect(1)
            .create();
        solid_block_ladder(&mut server, &[]);
        let (_, _, tx) = expiry_tx(1, Chain::Midnight, SOLIDITY_TS - 40_000);
        let tx = retapos(&tx, [0x00, 0x21], [0x03; 8]);

        assert_absent(verdict_of(&config, &tx).await, 0..=32);
        block_one.assert_async().await;
    }

    #[tokio::test]
    async fn inclusion_at_the_boundary_is_included() {
        let (mut server, config, _) = expiry_stack().await;
        let (_, _, tx) = expiry_tx(1, Chain::Midnight, SOLIDITY_TS - 40_000);
        solid_block_ladder(&mut server, &[(32, tx.id.0)]);

        let verdict = verdict_of(&config, &tx).await.unwrap();
        assert!(matches!(verdict, ExpiryVerdict::Included), "{verdict:?}");
    }

    #[tokio::test]
    async fn inclusion_at_the_window_floor_is_included() {
        let (mut server, config, _) = expiry_stack().await;
        let (_, _, tx) = expiry_tx(1, Chain::Midnight, SOLIDITY_TS - 40_000);
        let tx = retapos(&tx, [0x00, 0x03], [0xee; 8]);
        solid_block_ladder(&mut server, &[(0, tx.id.0)]);

        let verdict = verdict_of(&config, &tx).await.unwrap();
        assert!(matches!(verdict, ExpiryVerdict::Included), "{verdict:?}");
    }

    #[tokio::test]
    async fn missed_slots_preserve_the_window() {
        let (mut server, config, _) = expiry_stack().await;
        for number in 0..=LADDER_TOP {
            let timestamp = if number <= 30 {
                ladder_ts(number)
            } else {
                ladder_ts(30) + (number - 30) as i64 * 9_000
            };
            solid_block_mock_at(&mut server, number, timestamp, &[]).create();
        }
        let expiration = (ladder_ts(30) + 3_000) as u64;
        let (_, _, tx) = expiry_tx(1, Chain::Midnight, expiration);

        assert_absent(verdict_of(&config, &tx).await, 3..=31);
    }

    /// An absent TaPoS candidate defers, naming the block and the
    /// scan head it sits at or below.
    #[tokio::test]
    async fn an_absent_candidate_header_defers_naming_block_and_head() {
        let (mut server, config, _) = expiry_stack().await;
        for number in 0..=LADDER_TOP {
            if number != 3 {
                solid_block_mock(&mut server, number, &[]);
            }
        }
        server
            .mock("POST", "/walletsolidity/getblockbynum")
            .match_body(Matcher::Json(serde_json::json!({ "num": 3 })))
            .with_header("content-type", "application/json")
            .with_body("{}")
            .create();
        let (_, _, tx) = expiry_tx(1, Chain::Midnight, SOLIDITY_TS - 40_000);

        let err = format!("{:#}", verdict_of(&config, &tx).await.unwrap_err());
        assert!(
            err.contains(
                "solidified block 3 at or below the scan head 45 is absent: \
                 pruned history or a lagging instance"
            ),
            "{err}"
        );
    }

    /// A window closing one slot past the head's timestamp defers with
    /// the announced head and the unserved timestamp named.
    #[tokio::test]
    async fn a_window_closing_past_the_head_defers_naming_the_unserved_head() {
        let (mut server, config, _) = expiry_stack().await;
        solid_block_ladder(&mut server, &[]);
        let (_, _, tx) = expiry_tx(1, Chain::Midnight, SOLIDITY_TS + 3_000);

        let err = format!("{:#}", verdict_of(&config, &tx).await.unwrap_err());
        assert!(
            err.contains(
                "announced head 45 unserved by number, \
                 or nothing solidified at or past 1728000103000"
            ),
            "{err}"
        );
    }

    /// A head announced but unserved by number defers, naming the head.
    #[tokio::test]
    async fn an_announced_head_unserved_by_number_defers_naming_it() {
        let (mut server, config, _) = expiry_stack().await;
        let unserved = server
            .mock("POST", "/walletsolidity/getblockbynum")
            .match_body(Matcher::Json(serde_json::json!({ "num": 41 })))
            .with_header("content-type", "application/json")
            .with_body("{}")
            .expect(1)
            .create();
        solid_block_ladder(&mut server, &[]);
        let (_, _, tx) = expiry_tx(1, Chain::Midnight, ladder_ts(41) as u64);
        let client = TronHttp::new(&config, SharedBackoff::new()).unwrap();
        let view = SolidityView::new(&client, 41, SolidityCache::default());

        let err = format!("{:#}", single_verdict(view, &tx).await.unwrap_err());
        assert!(
            err.contains(&format!(
                "announced head 41 unserved by number, or nothing solidified at or past {}",
                ladder_ts(41)
            )),
            "{err}"
        );
        unserved.assert_async().await;
    }

    /// A boundary-search probe failing on every retry defers with the
    /// underlying HTTP error rendered as the deferral's `#[source]`.
    #[tokio::test]
    async fn a_failed_probe_read_defers_with_its_cause_rendered() {
        let (mut server, config, _) = expiry_stack().await;
        let failing_probe = server
            .mock("POST", "/walletsolidity/getblockbynum")
            .match_body(Matcher::Json(serde_json::json!({ "num": 22 })))
            .with_status(500)
            .expect(1 + RETRY.max_times)
            .create();
        solid_block_ladder(&mut server, &[]);
        let (_, _, tx) = expiry_tx(1, Chain::Midnight, SOLIDITY_TS - 40_000);

        let err = format!("{:#}", verdict_of(&config, &tx).await.unwrap_err());
        assert!(err.contains("solidified block 22 read failed"), "{err}");
        assert!(
            err.contains("tron http walletsolidity/getblockbynum: 500"),
            "{err}"
        );
        assert!(
            err.contains(&format!("exhausted after {} attempts", 1 + RETRY.max_times)),
            "{err}"
        );
        failing_probe.assert_async().await;
    }

    /// A probe the provider refuses with a terminal 4xx defers as
    /// `Refused`, read once: the ladder does not retry it.
    #[tokio::test]
    async fn a_refused_probe_read_defers_as_refused_without_a_ladder() {
        let (mut server, config, _) = expiry_stack().await;
        let refused = server
            .mock("POST", "/walletsolidity/getblockbynum")
            .match_body(Matcher::Json(serde_json::json!({ "num": 22 })))
            .with_status(401)
            .expect(1)
            .create();
        solid_block_ladder(&mut server, &[]);
        let (_, _, tx) = expiry_tx(1, Chain::Midnight, SOLIDITY_TS - 40_000);
        let client = TronHttp::new(&config, SharedBackoff::new()).unwrap();
        let view = SolidityView::new(&client, LADDER_TOP, SolidityCache::default());

        let stream = view.verdicts(vec![(tx.id, tx_window(&tx).unwrap())]);
        tokio::pin!(stream);
        let (.., verdict) = stream.next().await.expect("one verdict per target");
        let err = verdict.expect_err("a refused probe defers");

        assert_eq!(err.kind(), ExpiryDeferralKind::Refused);
        assert!(
            format!("{:#}", anyhow::Error::new(err))
                .contains("tron http walletsolidity/getblockbynum: 401"),
            "the typed status renders"
        );

        refused.assert_async().await;
    }

    #[tokio::test]
    async fn a_boundary_past_the_window_walks_from_the_floor() {
        const BOUNDARY: u64 = 30_000;
        let (mut server, config, _) = expiry_stack().await;
        let expiration = ladder_ts(BOUNDARY) as u64;
        for number in search_probes(BOUNDARY, expiration as i64) {
            solid_block_mock_at(&mut server, number, ladder_ts(number), &[]).create();
        }
        solid_block_mock_at(&mut server, BOUNDARY, ladder_ts(BOUNDARY), &[])
            .expect(1)
            .create();
        let (_, _, tx) = expiry_tx(1, Chain::Midnight, expiration);
        let tx = retapos(&tx, [0x00, 0x03], [0xee; 8]);
        // Inclusion at the floor short-circuits the walk on the first
        // batch; the membership minimum pins the start.
        let floor = BOUNDARY - MAX_WALK_SPAN;
        solid_block_mock_at(&mut server, floor, ladder_ts(floor), &[tx.id.0])
            .expect(1)
            .create();
        server
            .mock("POST", "/walletsolidity/getblockbynum")
            .with_header("content-type", "application/json")
            .with_body_from_request(|request| {
                let body: serde_json::Value =
                    serde_json::from_slice(request.body().expect("request body")).unwrap();
                let number = body["num"].as_u64().expect("requested block number");
                format!(
                    r#"{{ "blockID": "{}",
                         "block_header": {{ "raw_data": {{ "number": {number}, "timestamp": {}, "txTrieRoot": "{}" }} }},
                         "transactions": [] }}"#,
                    hex::encode(synthetic_block_id(number, number as u8)),
                    ladder_ts(number),
                    hex::encode([0u8; 32]),
                )
                .into_bytes()
            })
            .create();

        let client = TronHttp::new(&config, SharedBackoff::new()).unwrap();
        let cache = SolidityCache::default();
        let view = SolidityView::new(&client, BOUNDARY, cache.clone());
        let verdict = single_verdict(view, &tx).await.unwrap();
        assert!(matches!(verdict, ExpiryVerdict::Included), "{verdict:?}");
        assert_eq!(
            cache.min_membership_block(tx.id).await,
            Some(BOUNDARY - MAX_WALK_SPAN),
            "the walk started at the floor"
        );
    }

    #[test]
    fn expired_event_attests_by_source_policy() {
        const EXPIRATION: u64 = 1_728_000_060_000;
        let midnight = expiry_tx(1, Chain::Midnight, EXPIRATION).2;
        let canton = expiry_tx(2, Chain::Canton, EXPIRATION).2;
        let assert_event = |tx: &BidirectionalTx, unviable: bool| {
            let ChainEvent::ExecutionConfirmed {
                tx_id,
                sign_id,
                source_chain,
                block_height,
                result,
            } = expired_event(tx.sign_id(), tx, 41)
            else {
                panic!("expected an ExecutionConfirmed")
            };
            assert_eq!(tx_id, tx.id);
            assert_eq!(sign_id, tx.sign_id());
            assert_eq!(source_chain, tx.source_chain);
            assert_eq!(block_height, 41);
            assert_eq!(
                matches!(result, ExecutionOutcome::Unviable),
                unviable,
                "midnight attests unviable, legacy sources refund failed"
            );
        };
        assert_event(&midnight, true);
        assert_event(&canton, false);
    }

    #[tokio::test]
    async fn malformed_probe_defers_as_provider_without_caching_header_or_span() {
        let (mut server, config, _) = expiry_stack().await;
        let (_, _, tx) = expiry_tx(1, Chain::Midnight, SOLIDITY_TS - 40_000);
        // Probe height 22 serves an omitted transactions list with non-zero txTrieRoot once.
        let malformed_probe = server
            .mock("POST", "/walletsolidity/getblockbynum")
            .match_body(Matcher::Json(serde_json::json!({ "num": 22 })))
            .with_header("content-type", "application/json")
            .with_body(format!(
                r#"{{ "blockID": "{}",
                     "block_header": {{ "raw_data": {{ "number": 22, "timestamp": {}, "txTrieRoot": "{}" }} }} }}"#,
                hex::encode(synthetic_block_id(22, 22)),
                ladder_ts(22),
                hex::encode([0xaa; 32]),
            ))
            .expect(1)
            .create();
        solid_block_ladder(&mut server, &[(20, tx.id.0)]);

        let client = TronHttp::new(&config, SharedBackoff::new()).unwrap();
        let cache = SolidityCache::default();

        let err = single_verdict(SolidityView::new(&client, LADDER_TOP, cache.clone()), &tx)
            .await
            .expect_err("malformed probe must defer")
            .downcast::<Deferral>()
            .expect("deferral");
        assert_eq!(err.kind(), ExpiryDeferralKind::Provider);
        assert!(
            !cache.headers.lock().await.contains_key(&22),
            "malformed probe must not cache a header"
        );
        assert!(
            !cache.spans.lock().await.contains_key(&tx.id),
            "failed probe derivation must not cache a span"
        );
        assert!(
            !cache.membership.lock().await.contains_key(&tx.id),
            "failed probe derivation must not cache membership"
        );
        malformed_probe.assert_async().await;

        let verdict = single_verdict(SolidityView::new(&client, LADDER_TOP, cache), &tx)
            .await
            .expect("clean retry resolves");
        assert!(matches!(verdict, ExpiryVerdict::Included));
    }

    #[tokio::test]
    async fn malformed_candidate_header_defers_without_caching_header_or_span() {
        let (mut server, config, _) = expiry_stack().await;
        let (_, _, tx) = expiry_tx(1, Chain::Midnight, SOLIDITY_TS - 40_000);
        // TaPoS candidate height 3 serves a malformed blockID once.
        let malformed_candidate = server
            .mock("POST", "/walletsolidity/getblockbynum")
            .match_body(Matcher::Json(serde_json::json!({ "num": 3 })))
            .with_header("content-type", "application/json")
            .with_body(format!(
                r#"{{ "blockID": "corrupt",
                     "block_header": {{ "raw_data": {{ "number": 3, "timestamp": {}, "txTrieRoot": "{}" }} }},
                     "transactions": [] }}"#,
                ladder_ts(3),
                hex::encode([0u8; 32]),
            ))
            .expect(1)
            .create();
        solid_block_ladder(&mut server, &[(20, tx.id.0)]);

        let client = TronHttp::new(&config, SharedBackoff::new()).unwrap();
        let cache = SolidityCache::default();

        let err = single_verdict(SolidityView::new(&client, LADDER_TOP, cache.clone()), &tx)
            .await
            .expect_err("malformed TaPoS candidate must defer")
            .downcast::<Deferral>()
            .expect("deferral");
        assert_eq!(err.kind(), ExpiryDeferralKind::Provider);
        assert!(
            !cache.headers.lock().await.contains_key(&3),
            "malformed TaPoS candidate must not cache a header"
        );
        assert!(
            !cache.spans.lock().await.contains_key(&tx.id),
            "failed TaPoS lookup must not cache a provisional span"
        );
        malformed_candidate.assert_async().await;

        let verdict = single_verdict(SolidityView::new(&client, LADDER_TOP, cache.clone()), &tx)
            .await
            .expect("clean retry resolves");
        assert!(matches!(verdict, ExpiryVerdict::Included));
        assert_eq!(cache.min_membership_block(tx.id).await, Some(3));
    }

    #[tokio::test]
    async fn malformed_walk_block_caches_no_membership_and_resolves_included_on_retry() {
        let (mut server, config, _) = expiry_stack().await;
        let (_, _, tx) = expiry_tx(1, Chain::Midnight, SOLIDITY_TS - 40_000);
        // Block 20 holds tx.id on chain, but pass 1 serves a truncated txID alongside a clean entry.
        let malformed_walk_block = server
            .mock("POST", "/walletsolidity/getblockbynum")
            .match_body(Matcher::Json(serde_json::json!({ "num": 20 })))
            .with_header("content-type", "application/json")
            .with_body(format!(
                r#"{{ "blockID": "{}",
                     "block_header": {{ "raw_data": {{ "number": 20, "timestamp": {}, "txTrieRoot": "{}" }} }},
                     "transactions": [{{ "txID": "{}" }}, {{ "txID": "deadbeef" }}] }}"#,
                hex::encode(synthetic_block_id(20, 20)),
                ladder_ts(20),
                hex::encode([0x11u8; 32]),
                hex::encode([0x99u8; 32]),
            ))
            .expect(1)
            .create();
        solid_block_ladder(&mut server, &[(20, tx.id.0)]);

        let client = TronHttp::new(&config, SharedBackoff::new()).unwrap();
        let cache = SolidityCache::default();

        let err = single_verdict(SolidityView::new(&client, LADDER_TOP, cache.clone()), &tx)
            .await
            .expect_err("malformed walk block must defer")
            .downcast::<Deferral>()
            .expect("deferral");
        assert_eq!(err.kind(), ExpiryDeferralKind::Provider);
        assert_eq!(
            cache.spans.lock().await.get(&tx.id).copied(),
            Some(Span {
                start: 3,
                boundary: 32,
            }),
            "the valid span derived before the walk stays cached"
        );
        assert!(
            cache
                .membership
                .lock()
                .await
                .get(&tx.id)
                .and_then(|blocks| blocks.get(&20))
                .is_none(),
            "malformed block 20 must never cache a false membership bit"
        );
        malformed_walk_block.assert_async().await;

        let verdict = single_verdict(SolidityView::new(&client, LADDER_TOP, cache), &tx)
            .await
            .expect("clean retry resolves inclusion");
        assert!(matches!(verdict, ExpiryVerdict::Included));
    }
}
