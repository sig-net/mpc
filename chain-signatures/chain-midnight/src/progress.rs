//! How far this node has verified the finalized chain. It outlives one `run()` of the
//! indexer, so a supervised restart goes on where the last run stopped; the newest point
//! also goes to the node's store, so a process restart does not walk every authority set
//! since the trusted block again.

use std::ops::RangeInclusive;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use subxt::utils::H256;
use tokio::time::Instant;

use crate::checkpoint::{CHECKPOINT_INTERVAL, CHECKPOINT_TIMEOUT, CheckpointStore};
use crate::proofs::chain::{FinalizedPoint, VerifiedChain};
use crate::proofs::runtime::{Runtime, RuntimeSpec};
use crate::types::BlockHash;

/// Verified hashes kept below the last processed block, under two hours of them. A run that
/// starts again a little below it, or a lagging RPC node naming an older head, then needs no
/// new proof.
const KEPT_BLOCKS: u32 = 1024;

pub(crate) struct Progress {
    /// The operator's trusted block, which every point below follows from.
    trusted: BlockHash,
    store: Option<Arc<dyn CheckpointStore>>,
    state: Mutex<State>,
}

#[derive(Default)]
struct State {
    chain: Option<VerifiedChain>,
    /// The runtime last used, with the blocks it is known to run.
    runtime: Option<(RangeInclusive<u32>, Arc<Runtime>)>,
    saved_at: Option<Instant>,
}

impl Progress {
    pub(crate) fn new(trusted: BlockHash, store: Option<Arc<dyn CheckpointStore>>) -> Self {
        Self {
            trusted,
            store,
            state: Default::default(),
        }
    }

    pub(crate) fn trusted(&self) -> BlockHash {
        self.trusted
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Runs `read` on the verified chain, or returns `None` before [`start`](Self::start).
    pub(crate) fn chain<T>(&self, read: impl FnOnce(&mut VerifiedChain) -> T) -> Option<T> {
        self.state().chain.as_mut().map(read)
    }

    pub(crate) fn start(&self, point: FinalizedPoint) {
        self.state().chain = Some(VerifiedChain::new(point));
    }

    /// Notes that `number` was processed, which lets the blocks well below it go. The
    /// runtime carries over to the next block only, unless this one replaced it: a run
    /// that goes on elsewhere may have passed a block that did.
    pub(crate) fn processed(&self, number: u32, runtime_replaced: bool) {
        self.chain(|chain| chain.forget_below(number.saturating_sub(KEPT_BLOCKS)));
        let last = number + u32::from(!runtime_replaced);
        let mut state = self.state();
        state.runtime = state
            .runtime
            .take()
            .filter(|(blocks, _)| blocks.contains(&number))
            .map(|(_, runtime)| (number..=last, runtime));
    }

    /// The runtime `spec`, if it is known to run the block `number`.
    pub(crate) fn runtime(&self, number: u32, spec: &RuntimeSpec) -> Option<Arc<Runtime>> {
        let state = self.state();
        let (blocks, runtime) = state.runtime.as_ref()?;
        (blocks.contains(&number) && runtime.spec == *spec).then(|| runtime.clone())
    }

    pub(crate) fn use_runtime(&self, number: u32, runtime: Arc<Runtime>) {
        self.state().runtime = Some((number..=number, runtime));
    }

    /// The stored point, if it was reached from this trusted block. Without one, the walk
    /// starts at the trusted block. A point that decodes is taken as it is.
    pub(crate) async fn load(&self) -> Option<FinalizedPoint> {
        let store = self.store.as_ref()?;
        let bytes = match timed(CHECKPOINT_TIMEOUT, store.load()).await {
            Ok(bytes) => bytes?,
            Err(error) => {
                tracing::warn!(
                    error = %format_args!("{error:#}"),
                    "midnight: loading the finality checkpoint failed; starting at the trusted block"
                );
                return None;
            }
        };
        match FinalizedPoint::decode_for(&bytes, self.trusted) {
            Ok(Some(point)) => {
                tracing::info!(
                    height = point.number,
                    set_id = point.authorities.id,
                    "midnight: resuming from the finality checkpoint"
                );
                Some(point)
            }
            Ok(None) => {
                tracing::info!(
                    trusted_block = %self.trusted,
                    "midnight: the finality checkpoint was reached from another trusted block; starting at this one"
                );
                None
            }
            Err(error) => {
                tracing::warn!(
                    error = %format_args!("{error:#}"),
                    "midnight: ignoring an unreadable finality checkpoint"
                );
                None
            }
        }
    }

    /// Stores the newest point unless one was stored less than [`CHECKPOINT_INTERVAL`] ago.
    pub(crate) async fn save_if_due(&self) {
        let Some(store) = &self.store else { return };
        let bytes = {
            let mut state = self.state();
            if state
                .saved_at
                .is_some_and(|saved| saved.elapsed() < CHECKPOINT_INTERVAL)
            {
                return;
            }
            let Some(chain) = &state.chain else { return };
            let bytes = chain.point().encode_for(self.trusted);
            state.saved_at = Some(Instant::now());
            bytes
        };
        if let Err(error) = timed(CHECKPOINT_TIMEOUT, store.save(&bytes)).await {
            tracing::warn!(
                error = %format_args!("{error:#}"),
                "midnight: keeping the finality checkpoint failed"
            );
        }
    }

    pub(crate) fn holds(&self, hash: H256) -> bool {
        self.chain(|chain| chain.holds(hash)).unwrap_or(false)
    }
}

async fn timed<T>(
    limit: Duration,
    operation: impl Future<Output = anyhow::Result<T>>,
) -> anyhow::Result<T> {
    tokio::time::timeout(limit, operation)
        .await
        .map_err(|_| anyhow::anyhow!("timed out after {limit:?}"))?
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proofs::testing::{CAPTURED_METADATA, runtime_code, set_of};

    /// Counts saves, and holds the store's calls up while `stalls`.
    #[derive(Default)]
    struct CountingStore {
        saved: Mutex<Vec<u32>>,
        stalls: bool,
    }

    #[async_trait::async_trait]
    impl CheckpointStore for CountingStore {
        async fn load(&self) -> anyhow::Result<Option<Vec<u8>>> {
            if self.stalls {
                std::future::pending::<()>().await;
            }
            Ok(None)
        }
        async fn save(&self, checkpoint: &[u8]) -> anyhow::Result<()> {
            if self.stalls {
                std::future::pending::<()>().await;
            }
            let point = FinalizedPoint::decode_for(checkpoint, TRUSTED)?.expect("the same root");
            self.saved.lock().unwrap().push(point.number);
            Ok(())
        }
        async fn clear(&self) -> anyhow::Result<()> {
            unreachable!("nothing clears the finality checkpoint")
        }
    }

    const TRUSTED: BlockHash = BlockHash::from_bytes([7; 32]);

    fn point(number: u32) -> FinalizedPoint {
        FinalizedPoint {
            number,
            hash: H256::from_low_u64_be(number.into()),
            parent_hash: H256::from_low_u64_be(u64::from(number) - 1),
            authorities: set_of(0, &[(1, 1)]),
        }
    }

    #[tokio::test(start_paused = true)]
    async fn the_point_is_stored_at_once_and_then_once_per_interval() {
        let store = Arc::new(CountingStore::default());
        let progress = Progress::new(TRUSTED, Some(store.clone()));
        progress.save_if_due().await;
        assert!(
            store.saved.lock().unwrap().is_empty(),
            "nothing is verified"
        );

        progress.start(point(10));
        progress.save_if_due().await;
        for number in [11, 12] {
            tokio::time::advance(CHECKPOINT_INTERVAL - Duration::from_secs(1)).await;
            progress.chain(|chain| {
                chain.extend(vec![H256::from_low_u64_be(number.into())], point(number))
            });
            progress.save_if_due().await;
            assert_eq!(*store.saved.lock().unwrap().last().unwrap(), number - 1);
            tokio::time::advance(Duration::from_secs(1)).await;
            progress.save_if_due().await;
        }
        assert_eq!(*store.saved.lock().unwrap(), [10, 11, 12]);
    }

    #[test]
    fn blocks_well_below_the_processed_one_are_forgotten() {
        let progress = Progress::new(TRUSTED, None);
        progress.start(point(10));
        let newest = 10 + 2 * KEPT_BLOCKS;
        let hashes = (11..=newest).map(|number| H256::from_low_u64_be(number.into()));
        progress.chain(|chain| chain.extend(hashes.collect(), point(newest)));
        progress.processed(newest, false);
        let lowest = progress.chain(|chain| chain.lowest().0);
        assert_eq!(lowest, Some(newest - KEPT_BLOCKS));
    }

    #[test]
    fn a_runtime_carries_over_from_one_block_to_the_next_only() {
        let progress = Progress::new(TRUSTED, None);
        let runtime = Arc::new(Runtime::from_code(&runtime_code(CAPTURED_METADATA)).unwrap());
        let spec = runtime.spec.clone();
        let known = |number| progress.runtime(number, &spec).is_some();

        progress.use_runtime(5, runtime.clone());
        assert!(known(5) && !known(4) && !known(6));
        progress.processed(5, false);
        // Block 5 may be tried again.
        assert!(known(5) && known(6) && !known(7));
        let newer = RuntimeSpec {
            version: spec.version + 1,
            ..spec.clone()
        };
        assert!(progress.runtime(6, &newer).is_none());

        progress.processed(6, true);
        assert!(known(6) && !known(7), "block 6 replaced it");
        progress.use_runtime(8, runtime);
        progress.processed(9, false);
        assert!(!known(9) && !known(10), "block 8 may have replaced it");
    }

    /// Paused time moves on by itself, so a missing timeout would hang the test.
    #[tokio::test(start_paused = true)]
    async fn a_stalled_store_holds_nothing_up() {
        let store = CountingStore {
            stalls: true,
            ..Default::default()
        };
        let progress = Progress::new(TRUSTED, Some(Arc::new(store)));
        assert_eq!(progress.load().await, None);
        progress.start(point(10));
        progress.save_if_due().await;
    }
}
