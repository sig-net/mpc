//! The scan's only provider reader: derives each id's span, then walks
//! the union of spans block by block, reading each block once, however
//! many ids cover it. Results are consumed in block order — an `Absent`
//! at a boundary is sound only after every earlier failure has deferred
//! its ids.

use std::collections::{HashMap, HashSet};
use std::ops::RangeInclusive;
use std::sync::{Arc, Mutex as StdMutex};

use futures_util::stream::{Stream, StreamExt, iter, once};
use mpc_primitives::BidirectionalTxId;

use super::{
    BlockHeader, ExpiryVerdict, MAX_WALK_SPAN, SolidityCache, Span, TxWindow, merged_spans,
    tapos_candidate,
};
use crate::client::TronHttp;
use crate::types::SolidifiedBlock;
use mpc_chain_integration_core::ExpiryDeferralKind;

/// In-flight cap per phase — spans, then blocks; never both at once.
// TODO: one semaphore in `TronHttp` capping every call path (receipts,
// heads, scans); this per-phase cap is not a resource-wide ceiling.
pub(crate) const MAX_CONCURRENT_PROVIDER_REQUESTS: usize = 8;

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
        // `closed_groups` gates on head.timestamp >= ts, so absent here
        // means the provider cannot serve a block it announced.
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

    /// The id's span, memoized across passes. A failed read caches
    /// nothing: a provisional span would attest over the wrong blocks.
    async fn span(&self, tx_id: BidirectionalTxId, window: &TxWindow) -> Result<Span, Deferral> {
        if let Some(span) = self.cache.spans.lock().await.get(&tx_id).copied() {
            return Ok(span);
        }
        let boundary = self.first_at_or_after(window.expiration).await?;
        let start = self.walk_start(window, boundary).await?;
        let span = Span { start, boundary };
        self.cache.spans.lock().await.insert(tx_id, span);
        Ok(span)
    }

    /// Marks spans with a cached true bit, which proves inclusion: bits
    /// are only written by [`Self::apply`] from fully read blocks.
    async fn mark_resumed(&self, spans: &mut [DerivedSpan]) {
        let membership = self.cache.membership.lock().await;
        for DerivedSpan { id, span, resumed } in spans {
            *resumed = membership.get(id).is_some_and(|bits| {
                bits.iter()
                    .any(|(&number, &resident)| resident && span.covers(number))
            });
        }
    }

    /// Resolves every target exactly once (doc §7.4: `Absent` only after
    /// every block of the span supplied its full transaction list).
    /// Results stream as the walk ascends: a pass cut by the stall budget
    /// loses only the unsent tail. Every bit survives in the cache, so a
    /// cached true bit returns `Included` again next pass, with no reads
    /// ([`Self::mark_resumed`]).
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
                Vec::<DerivedSpan>::new(),
                Vec::<(BidirectionalTxId, anyhow::Result<ExpiryVerdict>)>::new(),
            );
            while let Some((tx_id, span)) = spans.next().await {
                match span {
                    Ok(span) => derived.push(DerivedSpan {
                        id: tx_id,
                        span,
                        resumed: false,
                    }),
                    Err(deferral) => deferred.push((tx_id, Err(anyhow::Error::new(deferral)))),
                }
            }
            walking.mark_resumed(&mut derived).await;
            iter(deferred).chain(walking.walk(derived))
        })
        .flatten()
    }

    /// Block order, not completion order: a boundary may settle `Absent`
    /// only once every earlier block's result, failures included, is applied.
    fn walk(
        self,
        spans: Vec<DerivedSpan>,
    ) -> impl Stream<Item = (BidirectionalTxId, anyhow::Result<ExpiryVerdict>)> + Send + 'a {
        let resumed = spans
            .iter()
            .filter(|span| span.resumed)
            .map(|span| span.id)
            .collect::<Vec<_>>();
        let walk = Walk::new(spans);
        let ranges = merged_spans(walk.ranges());
        let (serving_view, serving, applying) = (self.clone(), walk.clone(), walk);
        iter(
            resumed
                .into_iter()
                .map(|id| (id, Ok(ExpiryVerdict::Included))),
        )
        .chain(
            iter(ranges)
                .flat_map(iter)
                .map(move |number| {
                    let (view, walk) = (serving_view.clone(), serving.clone());
                    async move { view.serve(number, &walk).await }
                })
                .buffered(MAX_CONCURRENT_PROVIDER_REQUESTS)
                .then(move |served| {
                    let (view, walk) = (self.clone(), applying.clone());
                    async move { view.apply(served, &walk).await }
                })
                .flat_map(iter),
        )
    }

    /// Reads `number` only for searching ids that still lack a bit for
    /// it — a block every covering id holds a bit for costs no request.
    async fn serve(&self, number: u64, walk: &Walk) -> Served {
        let covering = walk.searching_covering(number);
        let membership = self.cache.membership.lock().await;
        let served: Vec<_> = covering
            .into_iter()
            .filter(|id| {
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

    /// One block's outcome becomes per-id results, in resolution order.
    async fn apply(
        &self,
        served: Served,
        walk: &Walk,
    ) -> Vec<(BidirectionalTxId, anyhow::Result<ExpiryVerdict>)> {
        let number = served.number();
        let mut results = Vec::new();
        match served {
            // No searching id holds a true bit (`mark_resumed` marked
            // them all), so every bit here is false: nothing to do.
            Served::Known { .. } => {}
            Served::Failed {
                served, deferral, ..
            } => results.extend(
                served
                    .into_iter()
                    .filter(|id| walk.defer(id))
                    .map(|id| (id, Err(anyhow::Error::new(deferral.clone())))),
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
                        .filter(|id| {
                            let resident = residents.contains(&id.0);
                            membership.entry(*id).or_default().insert(number, resident);
                            resident
                        })
                        .collect::<Vec<_>>()
                };
                for id in included {
                    if walk.include(&id) {
                        results.push((id, Ok(ExpiryVerdict::Included)));
                    }
                }
            }
        }
        results.extend(
            walk.settle(number)
                .into_iter()
                .map(|(id, span)| (id, Ok(ExpiryVerdict::Absent(span)))),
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

/// Why a pass ended without a verdict for an id. `Clone` because one
/// failed block defers every id it covers; `verdicts` wraps each copy in
/// its own `anyhow::Error`, so both the chain and the arm survive.
#[derive(Debug, Clone, thiserror::Error)]
enum Deferral {
    #[error(
        "solidified block {number} below the scan head {head} is absent: \
         pruned history or a lagging instance"
    )]
    Absent { number: u64, head: u64 },
    #[error("nothing solidified at or past {ts}")]
    NothingSolidified { ts: i64 },
    #[error("block {number} read failed: {cause}")]
    Provider {
        number: u64,
        #[source]
        cause: Arc<anyhow::Error>,
    },
}

/// The deferral's metric class, read off the typed error — never off
/// the rendered message. Every `Err` the walk streams wraps a
/// `Deferral`, so `None` here is defensive and rides the provider class.
pub(crate) fn deferral_kind(err: &anyhow::Error) -> ExpiryDeferralKind {
    match err.downcast_ref::<Deferral>() {
        Some(Deferral::Provider { .. }) | None => ExpiryDeferralKind::Provider,
        Some(Deferral::Absent { .. }) => ExpiryDeferralKind::History,
        Some(Deferral::NothingSolidified { .. }) => ExpiryDeferralKind::Lag,
    }
}

/// Summarizes one block's read outcome for the ids it was issued for.
enum Served {
    /// Every covering searching id already held a bit; nothing was read.
    Known { number: u64 },
    Read {
        number: u64,
        served: Vec<BidirectionalTxId>,
        block: SolidifiedBlock,
    },
    Failed {
        number: u64,
        served: Vec<BidirectionalTxId>,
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

/// One derived span participating in a single walk pass.
struct DerivedSpan {
    id: BidirectionalTxId,
    span: Span,
    resumed: bool,
}

/// One walk's per-id progress, keyed by id; the bits live in
/// [`SolidityCache`], the status here. The flat map carries no
/// ordering invariant for the buffered window to honor.
//
// TODO: `searching_covering` and `settle` scan the whole map per block;
// a boundary→targets index built in `Walk::new` makes both O(matches).
// Pair with the per-phase-cap TODO on `MAX_CONCURRENT_PROVIDER_REQUESTS`.
#[derive(Clone)]
struct Walk(Arc<StdMutex<HashMap<BidirectionalTxId, Target>>>);

struct Target {
    span: Span,
    status: Status,
}

#[derive(Clone, Copy, PartialEq)]
enum Status {
    Searching,
    Included,
    Absent,
    Deferred,
}

impl Status {
    /// Only searching ids take part in the walk.
    fn is_searching(self) -> bool {
        matches!(self, Self::Searching)
    }
}

impl Walk {
    /// Resumed ids never scan — their `Included` verdict comes from the
    /// span-join scan ([`SolidityView::mark_resumed`]).
    fn new(spans: Vec<DerivedSpan>) -> Self {
        Self(Arc::new(StdMutex::new(
            spans
                .into_iter()
                .filter(|derived| !derived.resumed)
                .map(|derived| {
                    let DerivedSpan { id, span, .. } = derived;
                    (
                        id,
                        Target {
                            span,
                            status: Status::Searching,
                        },
                    )
                })
                .collect(),
        )))
    }

    /// Every served id's span, for the merged union the pipeline walks.
    fn ranges(&self) -> Vec<RangeInclusive<u64>> {
        self.0
            .lock()
            .unwrap()
            .values()
            .map(|target| target.span.start..=target.span.boundary)
            .collect()
    }

    /// Ids ride along: by the time a read lands, statuses may have moved on.
    fn searching_covering(&self, number: u64) -> Vec<BidirectionalTxId> {
        self.0
            .lock()
            .unwrap()
            .iter()
            .filter(|(_, target)| target.status.is_searching() && target.span.covers(number))
            .map(|(id, _)| *id)
            .collect()
    }

    /// The first outcome wins: a settled target is never moved back to `Deferred`.
    fn defer(&self, id: &BidirectionalTxId) -> bool {
        let mut targets = self.0.lock().unwrap();
        match targets.get_mut(id) {
            Some(target) if target.status.is_searching() => {
                target.status = Status::Deferred;
                true
            }
            _ => false,
        }
    }

    /// The first outcome wins: a settled target is never moved to `Included`.
    fn include(&self, id: &BidirectionalTxId) -> bool {
        let mut targets = self.0.lock().unwrap();
        match targets.get_mut(id) {
            Some(target) if target.status.is_searching() => {
                target.status = Status::Included;
                true
            }
            _ => false,
        }
    }

    /// Attestation lands at the boundary — the one height every node
    /// derives identically — so settle keys on boundary equality, not
    /// coverage.
    fn settle(&self, number: u64) -> Vec<(BidirectionalTxId, Span)> {
        let mut targets = self.0.lock().unwrap();
        targets
            .iter_mut()
            .filter(|(_, target)| target.status.is_searching() && target.span.boundary == number)
            .map(|(id, target)| {
                target.status = Status::Absent;
                (*id, target.span)
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::ops::RangeInclusive;

    use mockito::Matcher;
    use mpc_primitives::{BidirectionalTx, Chain};

    use super::*;
    use crate::config::TronConfig;
    use crate::expiry::tx_window;
    use crate::test_utils::*;

    #[test]
    fn deferral_kind_classifies_every_variant_and_the_head_gate() {
        assert_eq!(
            deferral_kind(&anyhow::Error::msg("head fetch failed")),
            ExpiryDeferralKind::Provider,
            "the head gate wraps no Deferral"
        );
        assert_eq!(
            deferral_kind(&anyhow::Error::new(Deferral::Provider {
                number: 10,
                cause: Arc::new(anyhow::Error::msg("500")),
            })),
            ExpiryDeferralKind::Provider
        );
        assert_eq!(
            deferral_kind(&anyhow::Error::new(Deferral::Absent {
                number: 3,
                head: LADDER_TOP,
            })),
            ExpiryDeferralKind::History
        );
        assert_eq!(
            deferral_kind(&anyhow::Error::new(Deferral::NothingSolidified { ts: 1 })),
            ExpiryDeferralKind::Lag
        );
    }

    #[tokio::test]
    async fn memoized_headers_skip_the_provider() {
        let mut server = mockito::Server::new_async().await;
        // Membership memoization is pinned by `membership_writes_stay_within_the_walked_span`.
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

    /// One target's verdict through `verdicts`, the only path.
    async fn verdict_from(
        view: &SolidityView<'_>,
        tx: &BidirectionalTx,
    ) -> anyhow::Result<ExpiryVerdict> {
        let targets = vec![(tx.id, tx_window(tx).unwrap())];
        let mut results: Vec<_> = view.clone().verdicts(targets).collect().await;
        assert_eq!(results.len(), 1, "one target yields one verdict");
        results.pop().unwrap().1
    }

    /// Fresh view per call; isolates head-dependent behavior.
    async fn verdict_at(
        config: &TronConfig,
        tx: &BidirectionalTx,
        head: u64,
    ) -> anyhow::Result<ExpiryVerdict> {
        let client = TronHttp::new(config).unwrap();
        let view = SolidityView::new(&client, head, SolidityCache::default());
        verdict_from(&view, tx).await
    }

    /// Uses the head covered by the ladder mocks.
    async fn verdict_of(
        config: &TronConfig,
        tx: &BidirectionalTx,
    ) -> anyhow::Result<ExpiryVerdict> {
        verdict_at(config, tx, LADDER_TOP).await
    }

    /// Failure output names the walked span, the assertion most tests hinge on.
    fn assert_absent(verdict: anyhow::Result<ExpiryVerdict>, walked: RangeInclusive<u64>) {
        match verdict.unwrap() {
            ExpiryVerdict::Absent(span) => {
                assert_eq!(span.start..=span.boundary, walked, "the walked span");
            }
            other => panic!("absence over {walked:?} expected, got {other:?}"),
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

        for head in [32, LADDER_TOP] {
            let view = SolidityView::new(&client, head, cache.clone());
            assert_absent(verdict_from(&view, &tx).await, 3..=32);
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

    /// A seeded id's bits must not suppress a fresh id's read, and a
    /// block both need is read once.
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
                Ok(ExpiryVerdict::Absent(span)) if span.boundary == 32 && span.start == 3 => {}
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

    /// A cached true bit in the span returns `Included` — no reads, no
    /// `Absent` verdict.
    #[tokio::test]
    async fn a_cached_true_bit_resumes_as_included_without_reads() {
        let (mut server, config, _) = expiry_stack().await;
        let (_, _, tx) = expiry_tx(1, Chain::Midnight, SOLIDITY_TS - 40_000);
        // Every block the span covers: the resumed id must not read any.
        let covered = (3..=32)
            .map(|number| {
                solid_block_mock_at(&mut server, number, ladder_ts(number), &[])
                    .expect(0)
                    .create()
            })
            .collect::<Vec<_>>();
        let client = TronHttp::new(&config).unwrap();
        let cache = SolidityCache::default();
        seed_cut_pass(&cache, tx.id).await;
        let view = SolidityView::new(&client, LADDER_TOP, cache);

        let verdict = verdict_from(&view, &tx).await.unwrap();
        assert!(matches!(verdict, ExpiryVerdict::Included), "{verdict:?}");
        for mock in covered {
            mock.assert_async().await;
        }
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

    /// A head older than the expiration defers as `Deferral::NothingSolidified`.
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
        let verdict = verdict_from(&view, &tx).await.unwrap();
        assert!(matches!(verdict, ExpiryVerdict::Included), "{verdict:?}");
        assert_eq!(
            cache.min_membership_block(tx.id).await,
            Some(BOUNDARY - MAX_WALK_SPAN),
            "the walk started at the floor"
        );
    }
}
