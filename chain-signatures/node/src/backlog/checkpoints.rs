use super::{BacklogEntry, MAX_PENDING_CHECKPOINTS, PendingRequests};
use crate::storage::checkpoint_storage::CheckpointStorage;

use enum_map::EnumMap;
use mpc_primitives::{
    BidirectionalTxId, Chain, CheckpointDigest, CheckpointRef, SignArgs, SignId, SignKind,
};
use sha3::Digest;
use std::collections::BTreeMap;
use std::fmt;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

/// One request as nodes send it to each other. The digest hashes every field.
/// A new field breaks the build until `digest_bytes` hashes it too.
#[derive(serde::Serialize, serde::Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct EntryFacts {
    pub id: SignId,
    pub args: SignArgs,
    pub chain: Chain,
    pub kind: SignKind,
    pub tx_ids: Vec<BidirectionalTxId>,
    pub unviable_at: Option<u64>,
}

impl EntryFacts {
    fn digest_bytes(&self) -> Vec<u8> {
        let Self {
            id,
            args,
            chain,
            kind,
            tx_ids,
            unviable_at,
        } = self;
        let mut bytes = Vec::new();
        ciborium::into_writer(&(id, args, chain, kind, tx_ids, unviable_at), &mut bytes)
            .expect("encoding into memory cannot fail");
        bytes
    }
}

/// The checkpoint as peers exchange it; a node's own copy adds its progress.
#[derive(serde::Serialize, serde::Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct CheckpointFacts {
    pub chain: Chain,
    pub block_height: u64,
    pub entries: Vec<EntryFacts>,
}

impl From<CheckpointFacts> for Checkpoint {
    fn from(facts: CheckpointFacts) -> Self {
        Self {
            chain: facts.chain,
            block_height: facts.block_height,
            pending_requests: facts.entries.into_iter().map(Into::into).collect(),
            legacy_digest: None,
        }
    }
}

/// A checkpoint represents the backlog state at a specific block height.
#[derive(serde::Serialize, serde::Deserialize, Clone, PartialEq, Eq)]
pub struct Checkpoint {
    pub chain: Chain,
    pub block_height: u64,
    pub pending_requests: Vec<BacklogEntry>,
    /// Present only on a body written before the digest covered source facts. Such a body
    /// hashes as it did then, over its entries' phases; the value itself is not trusted.
    #[serde(
        rename = "cumulative_digest",
        default,
        skip_serializing_if = "Option::is_none",
        with = "serde_bytes"
    )]
    pub legacy_digest: Option<[u8; 32]>,
}

/// Above this many requests a checkpoint's `Debug` shows their count instead of their ids,
/// which keeps a checkpoint log line under about 100 KB.
const MAX_DEBUG_SIGN_IDS: usize = 1000;

impl fmt::Debug for Checkpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        struct DebugPendingRequests<'a>(&'a [BacklogEntry]);
        impl<'a> fmt::Debug for DebugPendingRequests<'a> {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                let mut list = f.debug_list();
                for entry in self.0 {
                    list.entry(&entry.sign_id());
                }
                list.finish()
            }
        }

        let mut debug = f.debug_struct("Checkpoint");
        debug
            .field("chain", &self.chain)
            .field("block_height", &self.block_height);
        if self.pending_requests.len() <= MAX_DEBUG_SIGN_IDS {
            debug.field(
                "pending_requests",
                &DebugPendingRequests(&self.pending_requests),
            );
        } else {
            debug.field("pending_request_count", &self.pending_requests.len());
        }
        debug.finish()
    }
}

impl Checkpoint {
    pub fn empty(chain: Chain) -> Self {
        Self::reset(chain, 0)
    }

    /// The canonical *reset* checkpoint for `(chain, block_height)`: an empty
    /// backlog at that height, digesting to
    /// [`mpc_primitives::reset_checkpoint_digest`].
    pub fn reset(chain: Chain, block_height: u64) -> Self {
        Self {
            chain,
            block_height,
            pending_requests: Vec::new(),
            legacy_digest: None,
        }
    }

    /// Stored checkpoints are looked up by this digest and checked against it, so a release that
    /// changes it must hash older bodies as before, as `legacy_digest` does.
    pub fn digest(&self) -> [u8; 32] {
        mpc_primitives::checkpoint_digest(
            self.chain,
            self.block_height,
            self.pending_requests
                .iter()
                .map(|entry| entry.sign_id().request_id),
            match self.legacy_digest {
                Some(_) => self.legacy_entries_digest(),
                None => self.entries_digest(),
            },
        )
    }

    /// The hash earlier versions took over their entries.
    fn legacy_entries_digest(&self) -> [u8; 32] {
        let mut hasher = sha3::Sha3_256::new();
        for entry in &self.pending_requests {
            hasher.update([entry.status().consensus_tag()]);
        }
        hasher.finalize().into()
    }

    /// The source facts of each entry, which every node that processed the chain holds alike
    /// (doc/checkpoints.md); a node's own progress stays out of it.
    fn entries_digest(&self) -> [u8; 32] {
        let mut hasher = sha3::Sha3_256::new();
        for entry in &self.pending_requests {
            hasher.update(entry.facts().digest_bytes());
        }
        hasher.finalize().into()
    }

    /// What a peer gets of this checkpoint.
    pub(crate) fn facts(&self) -> CheckpointFacts {
        CheckpointFacts {
            chain: self.chain,
            block_height: self.block_height,
            entries: self
                .pending_requests
                .iter()
                .map(BacklogEntry::facts)
                .collect(),
        }
    }

    /// This checkpoint with each entry's progress rebuilt from its source facts.
    pub(crate) fn without_progress(&self, root_pk: mpc_primitives::PublicKey) -> Self {
        Self {
            pending_requests: self
                .pending_requests
                .iter()
                .map(|entry| entry.without_progress(root_pk))
                .collect(),
            ..self.clone()
        }
    }

    pub fn len(&self) -> usize {
        self.pending_requests.len()
    }

    pub fn is_empty(&self) -> bool {
        self.pending_requests.is_empty()
    }
}

impl From<&Checkpoint> for CheckpointDigest {
    fn from(checkpoint: &Checkpoint) -> Self {
        Self {
            chain: checkpoint.chain,
            height: checkpoint.block_height,
            digest: checkpoint.digest(),
        }
    }
}

/// Delay before a failed read or write is retried; doubles up to `MAX_STORE_RETRY_DELAY`.
const STORE_RETRY_DELAY: Duration = Duration::from_secs(1);
const MAX_STORE_RETRY_DELAY: Duration = Duration::from_secs(30);

/// The settled checkpoint a chain's backlog descends from and what the node built on it
/// (doc/checkpoints.md, Section 4); storage has the checkpoints themselves.
#[derive(Debug, Default)]
struct Lineage {
    /// Height and digest of the settled checkpoint the node indexes from.
    base: Option<(u64, [u8; 32])>,
    /// The chain's reset count when the base settled.
    resets: u64,
    /// The digest of what the node built at each height above the base since it last re-indexed.
    built: BTreeMap<u64, [u8; 32]>,
}

/// This node's checkpoints of every chain: the stored bodies and each chain's `Lineage`.
#[derive(Debug, Clone)]
pub struct Checkpoints {
    storage: CheckpointStorage,
    lineages: Arc<EnumMap<Chain, Mutex<Lineage>>>,
    pending_counts: Arc<EnumMap<Chain, AtomicUsize>>,
}

#[derive(Debug, thiserror::Error)]
pub enum CheckpointError {
    #[error("pending checkpoint cap reached for {chain}")]
    PendingCap { chain: Chain, tx_count: usize },
    #[error("a different pending checkpoint is stored for {chain} at height {height}")]
    Conflict { chain: Chain, height: u64 },
    #[error("failed to persist checkpoint for {chain}: {source:#}")]
    Storage {
        chain: Chain,
        #[source]
        source: anyhow::Error,
    },
}

impl Checkpoints {
    /// Creates a checkpoint tracker backed by `storage`.
    pub(crate) fn new(storage: CheckpointStorage) -> Self {
        Self {
            storage,
            lineages: Arc::default(),
            pending_counts: Arc::default(),
        }
    }

    fn lineage(&self, chain: Chain) -> MutexGuard<'_, Lineage> {
        let lineage = self.lineages[chain].lock();
        lineage.unwrap_or_else(PoisonError::into_inner)
    }

    /// Reads the base from storage, on process start. Returns the checkpoint to index from: the
    /// base or, before anything settled, the lowest one the node stored.
    #[allow(dead_code, reason = "the backlog calls it once it uses this store.")]
    pub(crate) async fn load(&self, chain: Chain) -> Option<Checkpoint> {
        let (resets, start) = retry_storage(chain, || self.storage.load_start(chain)).await?;
        if let Some(resets) = resets {
            let mut lineage = self.lineage(chain);
            lineage.resets = resets;
            lineage.base = Some((start.block_height, start.digest()));
        }
        Some(start)
    }

    /// Stores a checkpoint the node built and adds it to the lineage. Must finish before the vote.
    #[allow(dead_code, reason = "the backlog calls it once it uses this store.")]
    pub(crate) async fn record(&self, checkpoint: &Checkpoint) {
        let (chain, height) = (checkpoint.chain, checkpoint.block_height);
        retry_storage(chain, || self.storage.put_checkpoint(checkpoint)).await;
        let mut lineage = self.lineage(chain);
        lineage.built.insert(height, checkpoint.digest());
        observe(chain, &lineage);
    }

    /// Takes a newer settled checkpoint as the base if the backlog descends from it and no reset
    /// came in between. Otherwise returns it, for a rebase. `None` means nothing is left to do.
    pub async fn on_settled(&self, settled: Option<CheckpointRef>) -> Option<CheckpointRef> {
        let settled = settled?;
        let CheckpointDigest {
            chain,
            height,
            digest,
        } = settled.checkpoint;
        let descends = {
            let lineage = self.lineage(chain);
            let base = lineage.base.map(|(height, _)| (lineage.resets, height));
            if base.is_some_and(|base| settled.order() <= base) {
                return None;
            }
            // A reset dropped the contract's votes, so the node must rebase and vote again, even if
            // it built this very checkpoint.
            let built = lineage.built.get(&height);
            let built = built.filter(|_| settled.resets == lineage.resets);
            if built.is_some_and(|built| *built != digest) {
                tracing::error!(%chain, height, "the checkpoint this node built differs from the settled one; rebasing");
            }
            built == Some(&digest)
        };
        // The node's copy may be missing: during a restart, its old process can still rebase and
        // delete it.
        let find = || self.storage.find_checkpoint(chain, digest);
        if descends && let Some(own) = retry_storage(chain, find).await {
            self.set_base(settled.resets, &own).await;
            return None;
        }
        Some(settled)
    }

    /// Makes a settled checkpoint the base and deletes every other one at or below its height.
    pub(crate) async fn set_base(&self, resets: u64, checkpoint: &Checkpoint) {
        let (chain, height) = (checkpoint.chain, checkpoint.block_height);
        let store = || self.storage.store_base(resets, checkpoint);
        retry_storage(chain, store).await;
        let mut lineage = self.lineage(chain);
        lineage.resets = resets;
        lineage.base = Some((height, checkpoint.digest()));
        lineage.built.retain(|built, _| *built > height);
        observe(chain, &lineage);
        tracing::info!(%chain, height, resets, "took the settled checkpoint as the base");
    }

    /// Forgets the checkpoints built above the base: the node re-indexes and builds them again.
    pub(crate) fn clear_built(&self, chain: Chain) {
        let mut lineage = self.lineage(chain);
        lineage.built.clear();
        observe(chain, &lineage);
    }

    /// Updates the pending-checkpoint metric for `chain`.
    fn observe(&self, chain: Chain, len: usize) {
        crate::metrics::requests::PENDING_CHECKPOINTS
            .with_label_values(&[chain.as_str()])
            .set(len as i64);
    }

    /// Durably records an unconfirmed checkpoint.
    pub(crate) async fn persist_pending(
        &self,
        checkpoint: &Checkpoint,
    ) -> Result<(), CheckpointError> {
        let chain = checkpoint.chain;
        if !self.has_slot(chain) {
            return Err(CheckpointError::PendingCap {
                chain,
                tx_count: checkpoint.len(),
            });
        }

        let count = self
            .storage
            .persist_pending(checkpoint)
            .await
            .map_err(|source| CheckpointError::Storage { chain, source })?
            .ok_or(CheckpointError::Conflict {
                chain,
                height: checkpoint.block_height,
            })?;

        // The count comes from storage: a write whose reply was lost is still counted.
        self.pending_counts[chain].store(count, Ordering::Release);
        self.observe(chain, count);
        Ok(())
    }

    /// Captures the current request state as a deterministic checkpoint.
    pub(crate) fn snapshot(requests: &PendingRequests, chain: Chain) -> Checkpoint {
        let mut pending_requests = requests.requests.values().cloned().collect::<Vec<_>>();
        pending_requests.sort_by_key(|entry| entry.sign_id());

        Checkpoint {
            chain,
            block_height: requests.processed_block_height.unwrap_or(0),
            pending_requests,
            legacy_digest: None,
        }
    }

    /// Promotes a pending checkpoint when its digest reaches consensus, or
    /// confirms it if already promoted.
    pub async fn confirm(&self, chain: Chain, digest: [u8; 32]) -> Result<bool, CheckpointError> {
        let outcome = self
            .storage
            .promote_pending(chain, digest)
            .await
            .map_err(|source| CheckpointError::Storage { chain, source })?;

        // Not a fault by itself: a node behind consensus has no such checkpoint yet.
        let Some(remaining_count) = outcome else {
            tracing::debug!(
                ?chain,
                ?digest,
                "pending checkpoint not found for promotion"
            );
            return Ok(false);
        };

        self.pending_counts[chain].store(remaining_count, Ordering::Release);
        self.observe(chain, remaining_count);
        tracing::info!(
            ?chain,
            ?digest,
            remaining_count,
            "consensus checkpoint confirmed"
        );
        Ok(true)
    }

    /// Hydrates the pending checkpoint count from storage into the local counter.
    pub(crate) async fn hydrate(&self, chain: Chain) -> Result<usize, CheckpointError> {
        let count = self
            .storage
            .pending_count(chain)
            .await
            .map_err(|source| CheckpointError::Storage { chain, source })?;
        self.pending_counts[chain].store(count, Ordering::Release);
        self.observe(chain, count);
        Ok(count)
    }

    /// Replaces durable checkpoint state with a consensus checkpoint after regression.
    pub(crate) async fn regress(&self, checkpoint: &Checkpoint) -> Result<(), CheckpointError> {
        let chain = checkpoint.chain;
        self.storage
            .reset_to_latest(checkpoint)
            .await
            .map_err(|source| CheckpointError::Storage { chain, source })?;
        self.pending_counts[chain].store(0, Ordering::Release);
        self.observe(chain, 0);
        Ok(())
    }

    /// Returns the newest pending checkpoint or the latest confirmed checkpoint.
    pub async fn latest(&self, chain: Chain) -> Result<Option<Checkpoint>, CheckpointError> {
        self.storage
            .latest(chain)
            .await
            .map_err(|source| CheckpointError::Storage { chain, source })
    }

    /// Returns whether a pending or confirmed checkpoint is stored for `chain`.
    pub(crate) async fn has_checkpoint(&self, chain: Chain) -> Result<bool, CheckpointError> {
        self.storage
            .has_checkpoint(chain)
            .await
            .map_err(|source| CheckpointError::Storage { chain, source })
    }

    /// Loads the durable unconfirmed checkpoints for `chain`, ordered by height.
    pub(crate) async fn load_pending(
        &self,
        chain: Chain,
    ) -> Result<Vec<Checkpoint>, CheckpointError> {
        self.storage
            .load_pending(chain)
            .await
            .map_err(|source| CheckpointError::Storage { chain, source })
    }

    /// Reports whether `chain` can create another pending checkpoint.
    pub(crate) fn has_slot(&self, chain: Chain) -> bool {
        self.count(chain) < MAX_PENDING_CHECKPOINTS
    }

    /// Returns the number of locally pending checkpoints for `chain`.
    pub(crate) fn count(&self, chain: Chain) -> usize {
        self.pending_counts[chain].load(Ordering::Acquire)
    }

    /// The highest checkpoint the node built above the base or, if there is none, the base.
    pub async fn highest(&self, chain: Chain) -> anyhow::Result<Option<Checkpoint>> {
        let newest = {
            let lineage = self.lineage(chain);
            let built = lineage.built.values().next_back().copied();
            built.or(lineage.base.map(|(_, digest)| digest))
        };
        match newest {
            Some(digest) => self.storage.find_checkpoint(chain, digest).await,
            None => Ok(None),
        }
    }

    /// Finds a checkpoint by digest, searching durable latest and pending storage.
    pub(crate) async fn find(&self, chain: Chain, digest: [u8; 32]) -> Option<Checkpoint> {
        self.storage.find(chain, digest).await.ok().flatten()
    }

    /// Returns the backing storage.
    pub(crate) fn storage(&self) -> &CheckpointStorage {
        &self.storage
    }
}

/// Retries a storage read or write without limit, so the caller never continues after a failure.
pub(crate) async fn retry_storage<T, F: Future<Output = anyhow::Result<T>>>(
    chain: Chain,
    operation: impl Fn() -> F,
) -> T {
    let mut retry_delay = STORE_RETRY_DELAY;
    loop {
        match operation().await {
            Ok(value) => return value,
            Err(err) => tracing::error!(
                %chain,
                error = %format_args!("{err:#}"),
                ?retry_delay,
                "checkpoint storage failed; retrying"
            ),
        }
        tokio::time::sleep(retry_delay).await;
        retry_delay = (retry_delay * 2).min(MAX_STORE_RETRY_DELAY);
    }
}

fn observe(chain: Chain, lineage: &Lineage) {
    crate::metrics::requests::PENDING_CHECKPOINTS
        .with_label_values(&[chain.as_str()])
        .set(lineage.built.len() as i64);
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::sync::Barrier;

    fn checkpoint(height: u64) -> Checkpoint {
        Checkpoint::reset(Chain::Ethereum, height)
    }

    fn checkpoint_with_requests(count: usize) -> Checkpoint {
        let mut checkpoint = checkpoint(100);
        checkpoint.pending_requests = (0..count)
            .map(|i| {
                let mut id = [0u8; 32];
                id[..8].copy_from_slice(&(i as u64).to_le_bytes());
                BacklogEntry::new(crate::backlog::mock::mock_sign_request(
                    mpc_primitives::SignId::new(id),
                    Chain::Ethereum,
                ))
            })
            .collect();
        checkpoint
    }

    #[test]
    fn debug_lists_sign_ids_up_to_the_limit() {
        let debug = format!("{:?}", checkpoint_with_requests(MAX_DEBUG_SIGN_IDS));
        assert_eq!(debug.matches("SignId(").count(), MAX_DEBUG_SIGN_IDS);
        assert!(debug.len() < 100_000, "{} bytes", debug.len());
    }

    #[test]
    fn debug_shows_only_the_count_above_the_limit() {
        let debug = format!("{:?}", checkpoint_with_requests(MAX_DEBUG_SIGN_IDS + 1));
        assert!(!debug.contains("SignId("), "{debug}");
        assert!(
            debug.contains(&format!(
                "pending_request_count: {}",
                MAX_DEBUG_SIGN_IDS + 1
            )),
            "{debug}"
        );
    }

    #[tokio::test]
    async fn concurrent_persistence_respects_pending_checkpoint_cap() {
        let checkpoints = Checkpoints::new(CheckpointStorage::in_memory());
        for height in 0..MAX_PENDING_CHECKPOINTS as u64 - 1 {
            assert!(
                checkpoints
                    .persist_pending(&checkpoint(height))
                    .await
                    .is_ok()
            );
        }

        let barrier = Arc::new(Barrier::new(2));
        let first = {
            let checkpoints = checkpoints.clone();
            let barrier = barrier.clone();
            tokio::spawn(async move {
                barrier.wait().await;
                checkpoints
                    .persist_pending(&checkpoint(MAX_PENDING_CHECKPOINTS as u64))
                    .await
            })
        };
        let second = {
            let checkpoints = checkpoints.clone();
            tokio::spawn(async move {
                barrier.wait().await;
                checkpoints
                    .persist_pending(&checkpoint(MAX_PENDING_CHECKPOINTS as u64 + 1))
                    .await
            })
        };

        let first = first.await.unwrap();
        let second = second.await.unwrap();
        assert!(
            matches!(first, Ok(())) && matches!(second, Err(CheckpointError::PendingCap { .. }))
                || matches!(second, Ok(()))
                    && matches!(first, Err(CheckpointError::PendingCap { .. }))
        );
        assert_eq!(checkpoints.count(Chain::Ethereum), MAX_PENDING_CHECKPOINTS);
        assert!(!checkpoints.has_slot(Chain::Ethereum));
    }

    #[tokio::test]
    async fn persist_stalls_at_cap() {
        let checkpoints = Checkpoints::new(CheckpointStorage::in_memory());
        for height in 0..MAX_PENDING_CHECKPOINTS as u64 {
            checkpoints
                .persist_pending(&checkpoint(height))
                .await
                .unwrap();
        }

        assert!(!checkpoints.has_slot(Chain::Ethereum));
        assert!(matches!(
            checkpoints
                .persist_pending(&checkpoint(MAX_PENDING_CHECKPOINTS as u64))
                .await,
            Err(CheckpointError::PendingCap { .. })
        ));
    }

    #[tokio::test]
    async fn persist_is_idempotent_for_identical_checkpoint() {
        let checkpoints = Checkpoints::new(CheckpointStorage::in_memory());
        let checkpoint = checkpoint(1);

        checkpoints.persist_pending(&checkpoint).await.unwrap();
        checkpoints.persist_pending(&checkpoint).await.unwrap();

        assert_eq!(checkpoints.count(checkpoint.chain), 1);
    }

    #[tokio::test]
    async fn confirmation_frees_pending_slot() {
        let checkpoints = Checkpoints::new(CheckpointStorage::in_memory());
        for height in 0..MAX_PENDING_CHECKPOINTS as u64 {
            checkpoints
                .persist_pending(&checkpoint(height))
                .await
                .unwrap();
        }

        let latest = checkpoint(MAX_PENDING_CHECKPOINTS as u64 - 1);
        assert!(!checkpoints.has_slot(latest.chain));
        assert!(matches!(
            checkpoints.confirm(latest.chain, latest.digest()).await,
            Ok(true)
        ));
        assert!(checkpoints.has_slot(latest.chain));
        assert!(
            checkpoints
                .persist_pending(&checkpoint(MAX_PENDING_CHECKPOINTS as u64))
                .await
                .is_ok()
        );
    }

    #[tokio::test]
    async fn confirmation_removes_pending_checkpoints_through_confirmed_height() {
        let checkpoints = Checkpoints::new(CheckpointStorage::in_memory());
        let first = checkpoint(1);
        let second = checkpoint(2);
        let third = checkpoint(3);
        checkpoints.persist_pending(&first).await.unwrap();
        checkpoints.persist_pending(&second).await.unwrap();
        checkpoints.persist_pending(&third).await.unwrap();

        assert!(matches!(
            checkpoints.confirm(second.chain, second.digest()).await,
            Ok(true)
        ));
        assert_eq!(checkpoints.count(first.chain), 1);
        assert_eq!(checkpoints.latest(first.chain).await.unwrap(), Some(third));
    }

    #[tokio::test]
    async fn unknown_consensus_digest_preserves_checkpoint_state() {
        let checkpoints = Checkpoints::new(CheckpointStorage::in_memory());
        let checkpoint = checkpoint(1);
        checkpoints.persist_pending(&checkpoint).await.unwrap();

        assert!(matches!(
            checkpoints.confirm(checkpoint.chain, [1; 32]).await,
            Ok(false)
        ));
        assert_eq!(checkpoints.count(checkpoint.chain), 1);
        assert_eq!(
            checkpoints.latest(checkpoint.chain).await.unwrap(),
            Some(checkpoint)
        );
    }

    #[tokio::test]
    async fn hydrate_initializes_pending_counter_after_restart() {
        let storage = CheckpointStorage::in_memory();
        let first = checkpoint(1);
        let second = checkpoint(2);
        let checkpoints = Checkpoints::new(storage.clone());
        checkpoints.persist_pending(&first).await.unwrap();
        checkpoints.persist_pending(&second).await.unwrap();

        let restarted = Checkpoints::new(storage);
        assert_eq!(restarted.hydrate(first.chain).await.unwrap(), 2);
        assert_eq!(restarted.count(first.chain), 2);
        assert_eq!(
            restarted.find(first.chain, first.digest()).await,
            Some(first)
        );
    }

    #[tokio::test]
    async fn hydrate_loads_durable_pending_count() {
        let storage = CheckpointStorage::in_memory();
        let confirmed = checkpoint(2);
        let stale_pending = checkpoint(1);
        let fresh_pending = checkpoint(3);
        storage.persist(&confirmed).await.unwrap();
        storage.persist_pending(&stale_pending).await.unwrap();
        storage.persist_pending(&fresh_pending).await.unwrap();

        let checkpoints = Checkpoints::new(storage);
        assert_eq!(checkpoints.hydrate(confirmed.chain).await.unwrap(), 2);
        assert_eq!(checkpoints.count(confirmed.chain), 2);
        assert_eq!(
            checkpoints
                .find(stale_pending.chain, stale_pending.digest())
                .await,
            Some(stale_pending)
        );
    }

    #[tokio::test]
    async fn regression_resets_checkpoint_state() {
        let checkpoints = Checkpoints::new(CheckpointStorage::in_memory());
        checkpoints.persist_pending(&checkpoint(1)).await.unwrap();
        checkpoints.persist_pending(&checkpoint(2)).await.unwrap();
        let consensus = checkpoint(0);

        checkpoints.regress(&consensus).await.unwrap();

        assert_eq!(checkpoints.count(consensus.chain), 0);
        assert_eq!(
            checkpoints
                .storage()
                .load_latest(consensus.chain)
                .await
                .unwrap(),
            Some(consensus)
        );
    }

    const CHAIN: Chain = Chain::Ethereum;

    fn checkpoints() -> Checkpoints {
        Checkpoints::new(CheckpointStorage::in_memory())
    }

    /// A checkpoint with one request, unlike the empty one that a reset to `height` settles.
    fn busy(height: u64, request: u8) -> Checkpoint {
        let mut checkpoint = checkpoint(height);
        checkpoint.pending_requests.push(BacklogEntry::new(
            crate::backlog::mock::mock_sign_request(
                mpc_primitives::SignId::new([request; 32]),
                CHAIN,
            ),
        ));
        checkpoint
    }

    fn settled(checkpoint: &Checkpoint) -> Option<CheckpointRef> {
        settled_after(0, checkpoint)
    }

    fn settled_after(resets: u64, checkpoint: &Checkpoint) -> Option<CheckpointRef> {
        Some(CheckpointRef::new(resets, checkpoint.into()))
    }

    async fn find(checkpoints: &Checkpoints, checkpoint: &Checkpoint) -> Option<Checkpoint> {
        checkpoints
            .storage()
            .find_checkpoint(CHAIN, checkpoint.digest())
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn an_own_checkpoint_becomes_the_base() {
        let checkpoints = checkpoints();
        let restarted = || Checkpoints::new(checkpoints.storage().clone());
        let [first, second] = [1, 2].map(|height| busy(height, 1));
        // Empty, so its digest is the one that a reset to this height would settle.
        let third = checkpoint(3);
        for checkpoint in [&first, &second, &third] {
            checkpoints.record(checkpoint).await;
        }
        // Before anything settles, a restart begins at the lowest checkpoint the node stored.
        assert_eq!(restarted().load(CHAIN).await, Some(first.clone()));

        assert_eq!(checkpoints.on_settled(settled(&second)).await, None);
        assert_eq!(find(&checkpoints, &first).await, None);
        assert_eq!(find(&checkpoints, &second).await, Some(second.clone()));
        let latest = checkpoints.highest(CHAIN).await.unwrap();
        assert_eq!(latest, Some(third.clone()));
        let restarted = restarted();
        assert_eq!(restarted.load(CHAIN).await, Some(second));

        for not_above in [&first, &busy(2, 2)] {
            assert_eq!(checkpoints.on_settled(settled(not_above)).await, None);
        }
        assert_eq!(checkpoints.on_settled(settled(&third)).await, None);
    }

    #[tokio::test]
    async fn a_voted_checkpoint_the_backlog_does_not_descend_from_is_a_rebase() {
        let checkpoints = checkpoints();
        let (old, new) = (busy(2, 1), busy(2, 2));
        checkpoints.record(&old).await;
        // A re-index with another release can build another checkpoint at the same height.
        checkpoints.record(&new).await;

        let wanted = settled(&old).unwrap();
        assert_eq!(checkpoints.on_settled(Some(wanted)).await, Some(wanted));
        assert_eq!(find(&checkpoints, &old).await, Some(old.clone()));
        checkpoints.set_base(0, &old).await;
        assert_eq!(checkpoints.on_settled(Some(wanted)).await, None);
    }

    /// During a restart, the node's old process can still rebase further and delete a checkpoint.
    #[tokio::test]
    async fn an_own_checkpoint_missing_from_storage_is_a_rebase() {
        let backlog = crate::backlog::Backlog::new();
        let checkpoints = backlog.checkpoints();
        let [own, above, later] = [1, 2, 3].map(|height| busy(height, 1));
        checkpoints.record(&own).await;
        checkpoints.record(&above).await;
        let other = Checkpoints::new(checkpoints.storage().clone());
        other.set_base(0, &later).await;

        assert_eq!(checkpoints.on_settled(settled(&own)).await, settled(&own));
        let root_pk = k256::AffinePoint::GENERATOR;
        backlog.rebase(0, &own, root_pk).await;
    }

    /// A reset drops all votes, so the node rebases even onto its base or a checkpoint it built.
    #[tokio::test]
    async fn a_reset_is_a_rebase_even_onto_what_the_node_holds() {
        let checkpoints = checkpoints();
        checkpoints.set_base(1, &checkpoint(5)).await;
        for (resets, height) in [(2, 6), (3, 6), (4, 5)] {
            for built in [6, 7] {
                checkpoints.record(&checkpoint(built)).await;
            }
            let reset = settled_after(resets, &checkpoint(height));
            assert_eq!(checkpoints.on_settled(reset).await, reset);
            checkpoints.clear_built(CHAIN);
            checkpoints.set_base(resets, &checkpoint(height)).await;
        }
    }

    #[tokio::test]
    async fn a_reset_below_the_base_keeps_what_is_above_it() {
        let storage = CheckpointStorage::in_memory();
        let checkpoints = Checkpoints::new(storage.clone());
        let (base, above, reset) = (busy(10, 1), busy(11, 1), checkpoint(4));
        checkpoints.set_base(0, &base).await;
        checkpoints.record(&above).await;

        let newest = settled_after(1, &reset);
        assert_eq!(checkpoints.on_settled(newest).await, newest);
        checkpoints.set_base(1, &reset).await;
        for kept in [&base, &above, &reset] {
            assert_eq!(find(&checkpoints, kept).await.as_ref(), Some(kept));
        }

        // A lagging RPC replica still reports what settled before the reset.
        let restarted = Checkpoints::new(storage);
        assert_eq!(restarted.load(CHAIN).await, Some(reset));
        assert_eq!(restarted.on_settled(settled(&above)).await, None);
        // Votes cast after the reset can settle the old base again, which is then newer.
        let again = settled_after(1, &base);
        assert_eq!(restarted.on_settled(again).await, again);
    }

    #[test]
    fn reset_checkpoint_digest_is_the_shared_derivation() {
        // The contract settles this digest without holding the checkpoint, so
        // the two must agree exactly or a reset would look like a divergence
        // that no peer can resolve.
        let reset = Checkpoint::reset(Chain::Solana, 42);
        assert_eq!(
            reset.digest(),
            mpc_primitives::reset_checkpoint_digest(Chain::Solana, 42)
        );
        assert!(reset.pending_requests.is_empty());
        assert_eq!(reset.block_height, 42);
    }

    #[tokio::test]
    async fn find_falls_back_to_confirmed_checkpoint() {
        let checkpoints = Checkpoints::new(CheckpointStorage::in_memory());
        let checkpoint = checkpoint(1);
        checkpoints.persist_pending(&checkpoint).await.unwrap();
        assert!(matches!(
            checkpoints
                .confirm(checkpoint.chain, checkpoint.digest())
                .await,
            Ok(true)
        ));

        assert_eq!(
            checkpoints
                .find(checkpoint.chain, checkpoint.digest())
                .await,
            Some(checkpoint)
        );
    }

    #[tokio::test]
    async fn confirm_reports_storage_error_when_promotion_fails() {
        let checkpoints = Checkpoints::new(CheckpointStorage::failing());
        let checkpoint = checkpoint(1);

        assert!(matches!(
            checkpoints
                .confirm(checkpoint.chain, checkpoint.digest())
                .await,
            Err(CheckpointError::Storage { .. })
        ));
    }

    #[tokio::test]
    async fn confirm_treats_already_promoted_checkpoint_as_confirmed() {
        let storage = CheckpointStorage::in_memory();
        let checkpoints = Checkpoints::new(storage.clone());
        let checkpoint = checkpoint(1);

        checkpoints.persist_pending(&checkpoint).await.unwrap();
        storage
            .promote_pending(checkpoint.chain, checkpoint.digest())
            .await
            .unwrap();

        assert!(matches!(
            checkpoints
                .confirm(checkpoint.chain, checkpoint.digest())
                .await,
            Ok(true)
        ));
        assert_eq!(checkpoints.count(checkpoint.chain), 0);
    }

    #[tokio::test]
    async fn find_finds_confirmed_and_pending_checkpoints() {
        let storage = CheckpointStorage::in_memory();
        let checkpoints = Checkpoints::new(storage.clone());
        let confirmed = checkpoint(1);
        let pending = checkpoint(2);

        storage.persist(&confirmed).await.unwrap();
        checkpoints.persist_pending(&pending).await.unwrap();

        assert_eq!(
            checkpoints.find(confirmed.chain, confirmed.digest()).await,
            Some(confirmed)
        );
        assert_eq!(
            checkpoints.find(pending.chain, pending.digest()).await,
            Some(pending)
        );
    }

    #[tokio::test]
    async fn confirm_reports_storage_error_when_lookup_fails() {
        let checkpoints = Checkpoints::new(CheckpointStorage::failing());

        // No local checkpoint and a failing storage: the lookup error must be
        // surfaced instead of being reported as "not found".
        assert!(matches!(
            checkpoints.confirm(Chain::Ethereum, [1; 32]).await,
            Err(CheckpointError::Storage { .. })
        ));
    }

    #[tokio::test]
    async fn find_serves_pending_digest_before_hydration() {
        let storage = CheckpointStorage::in_memory();
        let checkpoint = checkpoint(1);
        storage.persist_pending(&checkpoint).await.unwrap();

        // A fresh `Checkpoints` has an empty counter until `hydrate`
        // initializes it, as happens right after a restart before the mesh is active.
        // The durable pending body must still be findable.
        let checkpoints = Checkpoints::new(storage);

        assert_eq!(
            checkpoints
                .find(checkpoint.chain, checkpoint.digest())
                .await,
            Some(checkpoint)
        );
    }

    #[tokio::test]
    async fn confirm_promotes_pending_digest_before_hydration() {
        let storage = CheckpointStorage::in_memory();
        let checkpoint = checkpoint(1);
        storage.persist_pending(&checkpoint).await.unwrap();

        let checkpoints = Checkpoints::new(storage);
        assert!(matches!(
            checkpoints
                .confirm(checkpoint.chain, checkpoint.digest())
                .await,
            Ok(true)
        ));
        assert_eq!(
            checkpoints
                .storage()
                .load_latest(checkpoint.chain)
                .await
                .unwrap(),
            Some(checkpoint)
        );
    }

    #[test]
    fn test_checkpoint_debug_formatting() {
        let cp = checkpoint(3);
        let debug_str = format!("{cp:?}");
        assert!(debug_str.starts_with("Checkpoint {"));
        assert!(debug_str.contains("pending_requests: ["));
        assert!(!debug_str.contains("PendingRequest"));
        assert!(!debug_str.contains("PendingTx"));
        assert!(!debug_str.contains("IndexedSignRequest"));
        assert!(!debug_str.contains("payload"));
        for entry in &cp.pending_requests {
            assert!(debug_str.contains(&hex::encode(entry.sign_id().request_id)));
        }
    }
}
