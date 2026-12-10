//! The M6 expiry evidence layer: windows read from serialized
//! transactions, cross-pass memos, and one absence walk per pass over
//! the union of every closed id's span.

mod walk;

pub(crate) use walk::{MAX_CONCURRENT_PROVIDER_REQUESTS, SolidityView, deferral_kind};

use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::ops::RangeInclusive;
use std::sync::Arc;

use mpc_chain_integration_core::{WatchedExecution, unexecutable_outcome};
use mpc_primitives::{BidirectionalTx, BidirectionalTxId, ChainEvent, SignId};
use mpc_tron_wire::{MAX_EXPIRATION_SPAN_MS, pb::RawTransaction};
use tokio::sync::Mutex;

use crate::types::SolidifiedBlock;

/// The lower-bound binary search over a monotone predicate — heights
/// must probe `true` from some point on. Returns every probed height so
/// tests can budget fetches without a drifting mirror of this loop.
pub(crate) async fn lower_bound<E, F>(
    hi: u64,
    mut probe: impl FnMut(u64) -> F,
) -> Result<(u64, Vec<u64>), E>
where
    F: Future<Output = Result<bool, E>>,
{
    let (mut lo, mut hi) = (0, hi);
    let mut probed = Vec::new();
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        probed.push(mid);
        if probe(mid).await? {
            hi = mid;
        } else {
            lo = mid + 1;
        }
    }
    Ok((lo, probed))
}

/// The TaPoS window extracted from a serialized transaction.
#[derive(Clone)]
pub(crate) struct TxWindow {
    /// The window's deadline: closes it once the head passes it, and
    /// anchors the boundary search at the first solidified block at or
    /// after it. Inclusion is membership-checked, never assumed.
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

    // Gate-less admission allows any expiration. Windows more than a
    // full span out stay on the receipt arm for a long time (doc §6).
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

/// The blocks an id's absence must be proven over: the walk ascends
/// `start..=boundary`. Built once at span derivation (expiry/walk.rs
/// `SolidityView::span`) and threaded as this type — a positional swap
/// would attest `Absent` over an unread span.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Span {
    pub(crate) start: u64,
    pub(crate) boundary: u64,
}

impl Span {
    /// Whether `number` lies in the walked range.
    pub(crate) fn covers(&self, number: u64) -> bool {
        self.start <= number && number <= self.boundary
    }
}

/// One walk's answer for a flat id's bytes.
#[derive(Debug)]
pub(crate) enum ExpiryVerdict {
    Included,
    Absent(Span),
}

/// One block's search surface.
#[derive(Clone, Copy)]
struct BlockHeader {
    timestamp: i64,
    ref_slice: [u8; 8],
}

/// Solidified reads memoized across passes, never the full blocks.
/// In-memory by design: a process restart re-walks the pending windows.
#[derive(Clone, Default)]
pub(crate) struct SolidityCache {
    /// Memoized block headers, keyed by block number.
    headers: Arc<Mutex<HashMap<u64, BlockHeader>>>,
    /// Memoized membership for each transaction ID, keyed by block number.
    membership: Arc<Mutex<HashMap<BidirectionalTxId, HashMap<u64, bool>>>>,
    /// Memoized so every pass attests over the same, identically derived span.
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

        // Active ids keep their bits — an ancient span resumes across
        // prunes — and their maps hold only walked heights, so they stay bounded.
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
    pub(crate) async fn seed_spans(&self, id: BidirectionalTxId, span: Span) {
        self.spans.lock().await.insert(id, span);
    }

    #[cfg(test)]
    pub(crate) async fn min_membership_block(&self, id: BidirectionalTxId) -> Option<u64> {
        self.membership
            .lock()
            .await
            .get(&id)
            .and_then(|blocks| blocks.keys().min().copied())
    }
}

/// One 3 s slot — java-tron `Parameter.ChainConstant.BLOCK_PRODUCED_INTERVAL`
/// (GreatVoyage-v4.8.2.4): one block per slot (`DposService.validBlock`).
const SLOT_MS: u64 = 3_000;

/// The fixed window's width (doc §7.4), derived from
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

/// Spans merged into disjoint ascending ranges, so no block is walked twice.
fn merged_spans(spans: impl IntoIterator<Item = RangeInclusive<u64>>) -> Vec<RangeInclusive<u64>> {
    let mut spans: Vec<_> = spans.into_iter().collect();
    spans.sort_by_key(|span| *span.start());
    let mut merged: Vec<RangeInclusive<u64>> = Vec::with_capacity(spans.len());
    for span in spans {
        match merged.last_mut() {
            Some(last)
                if last
                    .end()
                    .checked_add(1)
                    .is_none_or(|next| *span.start() <= next) =>
            {
                *last = *last.start()..=(*last.end()).max(*span.end());
            }
            _ => merged.push(span),
        }
    }
    merged
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_utils::*;
    use mpc_primitives::{Chain, ExecutionOutcome};
    use mpc_tron_wire::pb::{Message as _, RawTransaction};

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

    #[test]
    fn merged_spans_are_disjoint_and_ascending() {
        let merged = merged_spans([40..=41, 3..=32, 10..=20, 33..=35, 100..=100]);
        assert_eq!(
            merged,
            [3..=35, 40..=41, 100..=100],
            "contained and adjacent spans merge; disjoint ones stay apart"
        );
        let blocks: u64 = merged
            .iter()
            .map(|span| span.end() - span.start() + 1)
            .sum();
        assert_eq!(blocks, 33 + 2 + 1, "each block appears once");
        let merged = merged_spans([u64::MAX - 1..=u64::MAX, u64::MAX..=u64::MAX]);
        assert_eq!(merged.len(), 1, "the overlapping tails merge");
        assert_eq!(
            merged[0],
            u64::MAX - 1..=u64::MAX,
            "adjacency at u64::MAX does not overflow the merge"
        );
    }
}
