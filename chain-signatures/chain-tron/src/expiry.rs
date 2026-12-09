//! The M6 expiry evidence layer: windows extracted from serialized
//! transactions, a cross-pass memoized solidified-block cache, and the
//! absence walk over the union of every closed id's span — each block is
//! read once however many ids cover it. Attestations sit at the boundary
//! every node derives: the first solidified block at or past the window's end.

use std::collections::{HashMap, HashSet};
use std::ops::RangeInclusive;
use std::sync::{Arc, Mutex as StdMutex};

use futures_util::stream::{Stream, StreamExt, iter, once};
use mpc_chain_integration_core::{WatchedExecution, unexecutable_outcome};
use mpc_primitives::{BidirectionalTx, BidirectionalTxId, ChainEvent, SignId};
use mpc_tron_wire::{MAX_EXPIRATION_SPAN_MS, pb::RawTransaction};
use tokio::sync::Mutex;

use crate::client::TronHttp;
use crate::types::SolidifiedBlock;

/// The TaPoS window extracted from a serialized transaction.
#[derive(Clone)]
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

/// One walk's answer for a flat id's bytes.
#[derive(Debug)]
pub(crate) enum ExpiryVerdict {
    Included,
    Absent { boundary: u64, start: u64 },
}

/// Why an id's scan deferred this pass. `Clone` because one failed block
/// defers every id whose span covers it; each id then gets its own `anyhow`
/// wrapper at [`SolidityView::verdicts`], so the chain stays whole and the
/// arm stays reachable through `downcast_ref`.
#[derive(Debug, Clone, thiserror::Error)]
pub(crate) enum Deferral {
    /// A solidified block below the head is absent on the serving instance.
    #[error(
        "solidified block {number} below the scan head {head} is absent: \
         pruned history or a lagging instance"
    )]
    Absent { number: u64, head: u64 },
    /// Nothing solidified at or past `ts` yet.
    #[error("nothing solidified at or past {ts}")]
    NothingSolidified { ts: i64 },
    /// The provider read for block `number` failed.
    #[error("block {number} read failed: {cause}")]
    Provider {
        number: u64,
        #[source]
        cause: Arc<anyhow::Error>,
    },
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

/// Bounds in-flight provider requests per scan phase: spans derive eight
/// at a time, then the union walk reads eight blocks at a time, never both.
// TODO: one shared semaphore in `TronHttp` capping every call path
// (receipt arm, heads, scans) at the resource, so this per-phase bound
// is no longer the only ceiling.
pub(crate) const MAX_CONCURRENT_PROVIDER_REQUESTS: usize = 8;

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
    /// The cached span for each transaction ID, keyed by the ID.
    /// The tuple holds `(boundary, start)`.
    spans: Arc<Mutex<HashMap<BidirectionalTxId, (u64, u64)>>>,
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

        // Only departed ids drop: an active id's map holds only the
        // heights `verdict` walked, so it cannot outgrow the window.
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
        if let Some(hit) = self.cache.headers.lock().await.get(&number) {
            return Ok(Some(*hit));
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
            .map_err(|source| Deferral::Provider {
                number,
                cause: Arc::new(source),
            })?;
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
    // TODO: require a genesis block ID check before enabling Tron
    // requests - with the floor fallback, a wrong-network provider can
    // attest Absent for a transaction executed on the intended network.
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
            .ok_or(Deferral::NothingSolidified { ts })
            .map(|_| lo)
    }

    /// The walk's start: the in-window candidate whose ID bytes 8..16
    /// equal `ref_block_hash`, else the fixed window's floor; a read
    /// failure defers.
    // TODO(spec doc/bidirectional-calls.md §7.4): after amendment,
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

    /// The id's `(boundary, start)`, derived once and memoized across
    /// passes; a read failure defers without caching.
    async fn span(
        &self,
        tx_id: BidirectionalTxId,
        window: &TxWindow,
    ) -> Result<(u64, u64), Deferral> {
        if let Some(span) = self.cache.spans.lock().await.get(&tx_id).copied() {
            return Ok(span);
        }
        let boundary = self.first_at_or_after(window.expiration).await?;
        let start = self.walk_start(window, boundary).await?;
        self.cache
            .spans
            .lock()
            .await
            .insert(tx_id, (boundary, start));
        Ok((boundary, start))
    }

    /// The M6 proof over the packable span (doc §7.4): `Absent` only
    /// after every block in the span supplied its complete transaction
    /// list — one target through [`Self::verdicts`].
    pub(crate) async fn verdict(
        &self,
        tx_id: BidirectionalTxId,
        window: &TxWindow,
    ) -> anyhow::Result<ExpiryVerdict> {
        let mut results = Box::pin(self.clone().verdicts(vec![(tx_id, window.clone())]));
        results
            .next()
            .await
            .map(|(_, result)| result)
            .expect("every target meets its boundary block in the union walk")
    }

    /// Resolves every target exactly once. Spans derive first, eight at a
    /// time, a failure deferring its id; the walk then reads the union of
    /// the derived spans block by block, each block once however many ids
    /// it serves. Results stream as the walk ascends, so a pass cut by the
    /// stall budget loses only the tail and every bit read survives in
    /// the cache for the next one.
    pub(crate) fn verdicts(
        self,
        targets: Vec<(BidirectionalTxId, TxWindow)>,
    ) -> impl Stream<Item = (BidirectionalTxId, anyhow::Result<ExpiryVerdict>)> + Send + 'a {
        let deriving = self.clone();
        let spans = iter(targets)
            .map(move |(tx_id, window)| {
                let view = deriving.clone();
                async move { (tx_id, view.span(tx_id, &window).await) }
            })
            .buffered(MAX_CONCURRENT_PROVIDER_REQUESTS);
        let walking = self;
        once(async move {
            let mut spans = Box::pin(spans);
            let (mut derived, mut deferred) = (
                Vec::new(),
                Vec::<(BidirectionalTxId, anyhow::Result<ExpiryVerdict>)>::new(),
            );
            while let Some((tx_id, span)) = spans.next().await {
                match span {
                    Ok((boundary, start)) => derived.push((tx_id, boundary, start)),
                    Err(deferral) => deferred.push((tx_id, Err(anyhow::Error::new(deferral)))),
                }
            }
            iter(deferred).chain(walking.walk(derived))
        })
        .flatten()
    }

    /// The union walk: ascending and ordered — an `Absent` at a boundary
    /// is sound only once every earlier block's failure has deferred its
    /// ids, so results are consumed in block order, not completion order.
    fn walk(
        self,
        spans: Vec<(BidirectionalTxId, u64, u64)>,
    ) -> impl Stream<Item = (BidirectionalTxId, anyhow::Result<ExpiryVerdict>)> + Send + 'a {
        let walk = Walk::new(spans);
        let blocks: Vec<u64> = merged_spans(walk.ranges()).into_iter().flatten().collect();
        let (serving_view, serving, applying) = (self.clone(), walk.clone(), walk);
        iter(blocks)
            .map(move |number| {
                let (view, walk) = (serving_view.clone(), serving.clone());
                async move { view.serve(number, &walk).await }
            })
            .buffered(MAX_CONCURRENT_PROVIDER_REQUESTS)
            .then(move |served| {
                let (view, walk) = (self.clone(), applying.clone());
                async move { view.apply(served, &walk).await }
            })
            .flat_map(iter)
    }

    /// One block's read for the searching ids whose span covers it and
    /// that hold no bit for it yet; a block every covering id knows is
    /// not read, which keeps a resumed pass at zero requests.
    async fn serve(&self, number: u64, walk: &Walk) -> Served {
        let covering = walk.searching_covering(number);
        let membership = self.cache.membership.lock().await;
        let served: Vec<_> = covering
            .into_iter()
            .filter(|(_, id)| {
                !membership
                    .get(id)
                    .is_some_and(|blocks| blocks.contains_key(&number))
            })
            .collect();
        drop(membership);
        if served.is_empty() {
            return Served::Known { number };
        }
        match self.fetched_block(number).await {
            Ok(Some(block)) => Served::Read {
                number,
                served,
                block,
            },
            Ok(None) => Served::Failed {
                number,
                served,
                deferral: Deferral::Absent {
                    number,
                    head: self.head,
                },
            },
            Err(deferral) => Served::Failed {
                number,
                served,
                deferral,
            },
        }
    }

    /// Fans one block's outcome out to the ids it served and settles the
    /// ids whose boundary it is; their results, in resolution order.
    async fn apply(
        &self,
        served: Served,
        walk: &Walk,
    ) -> Vec<(BidirectionalTxId, anyhow::Result<ExpiryVerdict>)> {
        let number = served.number();
        let mut results = Vec::new();
        match served {
            Served::Known { .. } => {}
            Served::Failed {
                served, deferral, ..
            } => results.extend(
                served
                    .into_iter()
                    .filter(|(i, _)| walk.defer(*i))
                    .map(|(_, id)| (id, Err(anyhow::Error::new(deferral.clone())))),
            ),
            Served::Read {
                number,
                served,
                block,
            } => {
                let residents: HashSet<[u8; 32]> = block.txids.iter().copied().collect();
                let included = {
                    let mut membership = self.cache.membership.lock().await;
                    served
                        .into_iter()
                        .filter(|(i, _)| walk.searching(*i))
                        .filter(|(_, id)| {
                            let resident = residents.contains(&id.0);
                            membership.entry(*id).or_default().insert(number, resident);
                            resident
                        })
                        .collect::<Vec<_>>()
                };
                for (i, id) in included {
                    walk.set_status(i, Status::Included);
                    results.push((id, Ok(ExpiryVerdict::Included)));
                }
            }
        }
        results.extend(
            walk.settle(number)
                .into_iter()
                .map(|(id, boundary, start)| (id, Ok(ExpiryVerdict::Absent { boundary, start }))),
        );
        results
    }
}

fn header_of(block: &SolidifiedBlock) -> BlockHeader {
    BlockHeader {
        timestamp: block.timestamp,
        ref_slice: block.ref_slice,
    }
}

/// One block's read outcome for the `(index, id)` pairs it was issued for.
enum Served {
    /// Every covering searching id already held a bit; nothing was read.
    Known { number: u64 },
    Read {
        number: u64,
        served: Vec<(usize, BidirectionalTxId)>,
        block: SolidifiedBlock,
    },
    Failed {
        number: u64,
        served: Vec<(usize, BidirectionalTxId)>,
        deferral: Deferral,
    },
}

impl Served {
    fn number(&self) -> u64 {
        match self {
            Self::Known { number } | Self::Read { number, .. } | Self::Failed { number, .. } => {
                *number
            }
        }
    }
}

/// One walk's per-id progress; the bits live in the cache, the status here.
#[derive(Clone)]
struct Walk(Arc<StdMutex<Vec<Target>>>);

struct Target {
    id: BidirectionalTxId,
    boundary: u64,
    start: u64,
    status: Status,
}

impl Target {
    fn covers(&self, number: u64) -> bool {
        self.start <= number && number <= self.boundary
    }
}

#[derive(Clone, Copy, PartialEq)]
enum Status {
    Searching,
    Included,
    Absent,
    Deferred,
}

impl Walk {
    fn new(spans: Vec<(BidirectionalTxId, u64, u64)>) -> Self {
        Self(Arc::new(StdMutex::new(
            spans
                .into_iter()
                .map(|(id, boundary, start)| Target {
                    id,
                    boundary,
                    start,
                    status: Status::Searching,
                })
                .collect(),
        )))
    }

    fn ranges(&self) -> Vec<RangeInclusive<u64>> {
        self.0
            .lock()
            .unwrap()
            .iter()
            .map(|target| target.start..=target.boundary)
            .collect()
    }

    /// The ids ride along so `Served` can name them without a second
    /// lookup once statuses may have moved on.
    fn searching_covering(&self, number: u64) -> Vec<(usize, BidirectionalTxId)> {
        self.0
            .lock()
            .unwrap()
            .iter()
            .enumerate()
            .filter(|(_, target)| target.status == Status::Searching && target.covers(number))
            .map(|(i, target)| (i, target.id))
            .collect()
    }

    fn searching(&self, i: usize) -> bool {
        self.0.lock().unwrap()[i].status == Status::Searching
    }

    /// The first outcome wins: a settled target is never moved back to `Deferred`.
    fn defer(&self, i: usize) -> bool {
        let mut targets = self.0.lock().unwrap();
        let still_searching = targets[i].status == Status::Searching;
        if still_searching {
            targets[i].status = Status::Deferred;
        }
        still_searching
    }

    /// Skips the searching check: within one `apply` the caller has just made it.
    fn set_status(&self, i: usize, status: Status) {
        self.0.lock().unwrap()[i].status = status;
    }

    /// Settles every searching id whose boundary is `number` as `Absent`.
    fn settle(&self, number: u64) -> Vec<(BidirectionalTxId, u64, u64)> {
        let mut targets = self.0.lock().unwrap();
        targets
            .iter_mut()
            .filter(|target| target.status == Status::Searching && target.boundary == number)
            .map(|target| {
                target.status = Status::Absent;
                (target.id, target.boundary, target.start)
            })
            .collect()
    }
}

/// The union of spans as disjoint ascending ranges; adjacent ones merge
/// so the walk never visits a block twice.
fn merged_spans(spans: impl IntoIterator<Item = RangeInclusive<u64>>) -> Vec<RangeInclusive<u64>> {
    let mut spans: Vec<_> = spans.into_iter().collect();
    spans.sort_by_key(|span| *span.start());
    let mut merged: Vec<RangeInclusive<u64>> = Vec::with_capacity(spans.len());
    for span in spans {
        match merged.last_mut() {
            Some(last) if *span.start() <= *last.end() + 1 => {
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
    use crate::config::TronConfig;
    use crate::test_utils::*;
    use mockito::Matcher;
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
    async fn memoized_headers_skip_the_provider() {
        let mut server = mockito::Server::new_async().await;
        // The membership memo is pinned by `membership_writes_stay_within_
        // the_walked_span` and the watcher's pass tests.
        let block = server
            .mock("POST", "/walletsolidity/getblockbynum")
            .expect(1)
            .with_header("content-type", "application/json")
            .with_body(
                r#"{ "blockID": "00000000000000000000000000000000000000000000000000000000000000ff",
                     "block_header": { "raw_data": { "number": 1, "timestamp": 1730000000000 } },
                     "transactions": [] }"#,
            )
            .create_async()
            .await;
        let config = TronConfig {
            endpoint: server.url().parse().unwrap(),
            ..TronConfig::default()
        };
        let client = TronHttp::new(&config).unwrap();
        let view = SolidityView::new(&client, 1, SolidityCache::default());

        for _ in 0..2 {
            assert_eq!(
                view.header(1).await.unwrap().unwrap().timestamp,
                1_730_000_000_000
            );
        }
        block.assert_async().await;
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
        let client = TronHttp::new(config).unwrap();
        let view = SolidityView::new(&client, head, SolidityCache::default());
        view.verdict(tx.id, &tx_window(tx).unwrap()).await
    }

    /// Returns the expiry verdict for a given transaction using the provided Tron configuration.
    async fn verdict_of(
        config: &TronConfig,
        tx: &BidirectionalTx,
    ) -> anyhow::Result<ExpiryVerdict> {
        verdict_at(config, tx, LADDER_TOP).await
    }

    /// Asserts an `Absent` verdict whose walked span equals `span`.
    fn assert_absent(verdict: anyhow::Result<ExpiryVerdict>, span: RangeInclusive<u64>) {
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
        let client = TronHttp::new(&config).unwrap();
        let cache = SolidityCache::default();
        let (_, _, tx) = expiry_tx(1, Chain::Midnight, SOLIDITY_TS - 40_000);
        let window = tx_window(&tx).unwrap();

        for head in [32, LADDER_TOP] {
            let view = SolidityView::new(&client, head, cache.clone());
            assert_absent(view.verdict(tx.id, &window).await, 3..=32);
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

    /// A seeded id's bits never suppress a read a fresh id needs, and a
    /// block both need is read once — the two ways a union walk could
    /// diverge from one walk per id.
    #[tokio::test]
    async fn an_id_with_memoized_bits_shares_the_walk_with_a_new_id() {
        let (mut server, config, _) = expiry_stack().await;
        let (_, _, memoized) = expiry_tx(1, Chain::Midnight, SOLIDITY_TS - 40_000);
        let (_, _, fresh) = expiry_tx(2, Chain::Midnight, SOLIDITY_TS - 40_000);
        // Neither is a boundary-search probe; each precedes the ladder.
        let ten = solid_block_mock_at(&mut server, 10, ladder_ts(10), &[])
            .expect(1)
            .create();
        let twenty_five = solid_block_mock_at(&mut server, 25, ladder_ts(25), &[])
            .expect(1)
            .create();
        solid_block_ladder(&mut server, &[]);
        let client = TronHttp::new(&config).unwrap();
        let cache = SolidityCache::default();
        cache
            .seed_membership(
                memoized.id,
                (3..=20).map(|number| (number, false)).collect(),
            )
            .await;
        let view = SolidityView::new(&client, LADDER_TOP, cache.clone());

        let targets = [&memoized, &fresh]
            .map(|tx| (tx.id, tx_window(tx).unwrap()))
            .to_vec();
        let results: HashMap<_, _> = view.verdicts(targets).collect().await;

        for tx in [&memoized, &fresh] {
            match &results[&tx.id] {
                Ok(ExpiryVerdict::Absent {
                    boundary: 32,
                    start: 3,
                }) => {}
                other => panic!("{:?}: {other:?}", tx.id),
            }
        }
        assert_eq!(
            cache.min_membership_block(fresh.id).await,
            Some(3),
            "the fresh id walked from the candidate"
        );
        assert_eq!(
            cache.membership.lock().await[&memoized.id].len(),
            30,
            "one bit per block of the span"
        );
        ten.assert_async().await;
        twenty_five.assert_async().await;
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
            .match_body(Matcher::PartialJson(serde_json::json!({ "num": 1 })))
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

    #[tokio::test]
    async fn an_unreadable_candidate_header_defers() {
        let (mut server, config, _) = expiry_stack().await;
        for number in 0..=LADDER_TOP {
            if number != 3 {
                solid_block_mock(&mut server, number, &[]);
            }
        }
        server
            .mock("POST", "/walletsolidity/getblockbynum")
            .match_body(Matcher::PartialJson(serde_json::json!({ "num": 3 })))
            .with_header("content-type", "application/json")
            .with_body("{}")
            .create();
        let (_, _, tx) = expiry_tx(1, Chain::Midnight, SOLIDITY_TS - 40_000);

        let err = verdict_of(&config, &tx).await.unwrap_err();
        assert!(
            matches!(
                err.downcast_ref::<Deferral>(),
                Some(Deferral::Absent {
                    number: 3,
                    head: LADDER_TOP,
                })
            ),
            "{err:#}"
        );
        assert!(
            format!("{err:#}").contains("block 3"),
            "the chain renders: {err:#}"
        );
    }

    /// A failed block read defers as `Deferral::Provider`, with the
    /// `post_text` status error still in the rendered chain.
    #[tokio::test]
    async fn a_failed_block_read_defers_as_a_provider_failure() {
        let (mut server, config, _) = expiry_stack().await;
        let failed = server
            .mock("POST", "/walletsolidity/getblockbynum")
            .match_body(Matcher::Json(serde_json::json!({ "num": 10 })))
            .with_status(500)
            .with_header("content-type", "application/json")
            .with_body("upstream unavailable")
            // Every attempt (1 + RETRY.max_times) must fail: mockito serves an
            // expectation-less stub once, then falls through to the ladder's 200.
            .expect_at_least(RETRY.max_times + 1)
            .create();
        solid_block_ladder(&mut server, &[]);
        let (_, _, tx) = expiry_tx(1, Chain::Midnight, SOLIDITY_TS - 40_000);

        let err = verdict_of(&config, &tx).await.unwrap_err();
        assert!(
            matches!(
                err.downcast_ref::<Deferral>(),
                Some(Deferral::Provider { number: 10, .. })
            ),
            "{err:#}"
        );
        let chain = format!("{err:#}");
        assert!(chain.starts_with("block 10 read failed: "), "{chain}");
        assert!(
            chain.contains("tron http walletsolidity/getblockbynum: 500"),
            "{chain}"
        );
        failed.assert_async().await;
    }

    /// A head older than the expiration defers as `Deferral::NothingSolidified`
    /// from `first_at_or_after`, which never walks below the boundary.
    #[tokio::test]
    async fn a_head_before_the_expiration_defers_nothing_solidified() {
        let (mut server, config, _) = expiry_stack().await;
        solid_block_ladder(&mut server, &[]);
        const EXPIRATION: u64 = SOLIDITY_TS - 40_000;
        let (_, _, tx) = expiry_tx(1, Chain::Midnight, EXPIRATION);

        let err = verdict_at(&config, &tx, 10).await.unwrap_err();
        assert!(
            matches!(
                err.downcast_ref::<Deferral>(),
                Some(Deferral::NothingSolidified { ts }) if *ts == EXPIRATION as i64
            ),
            "{err:#}"
        );
        assert!(
            format!("{err:#}").contains("nothing solidified at or past"),
            "{err:#}"
        );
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
        solid_block_mock_at(
            &mut server,
            BOUNDARY - MAX_WALK_SPAN,
            ladder_ts(BOUNDARY - MAX_WALK_SPAN),
            &[tx.id.0],
        )
        .expect(1)
        .create();
        server
            .mock("POST", "/walletsolidity/getblockbynum")
            .with_header("content-type", "application/json")
            .with_body(r#"{ "block_header": { "raw_data": {} }, "transactions": [] }"#)
            .create();

        let client = TronHttp::new(&config).unwrap();
        let cache = SolidityCache::default();
        let view = SolidityView::new(&client, BOUNDARY, cache.clone());
        let verdict = view.verdict(tx.id, &tx_window(&tx).unwrap()).await.unwrap();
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
}
