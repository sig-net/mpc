use super::{BacklogEntry, MAX_PENDING_CHECKPOINTS, PendingRequests};
use crate::storage::checkpoint_storage::CheckpointStorage;

use enum_map::EnumMap;
use mpc_primitives::{
    BidirectionalTxId, Chain, CheckpointDigest, SettledCheckpoint, SignArgs, SignId, SignKind,
};
use sha3::Digest;
use std::collections::BTreeMap;
use std::fmt;
use std::sync::{Arc, Mutex, MutexGuard};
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

/// Every chain's checkpoints.
#[derive(Debug, Clone)]
pub struct Checkpoints {
    storage: CheckpointStorage,
    lineages: Arc<EnumMap<Chain, Mutex<Lineage>>>,
}

impl Checkpoints {
    pub(crate) fn new(storage: CheckpointStorage) -> Self {
        Self {
            storage,
            lineages: Arc::default(),
        }
    }

    fn lineage(&self, chain: Chain) -> MutexGuard<'_, Lineage> {
        self.lineages[chain].lock().expect("lineage lock poisoned")
    }

    /// Reads the base from storage, on process start. Returns the checkpoint to index from: the
    /// base or, before anything settled, the lowest one the node voted for.
    pub(crate) async fn load(&self, chain: Chain) -> Option<Checkpoint> {
        let (resets, start) = retry_storage(chain, || self.storage.load_start(chain)).await?;
        if let Some(resets) = resets {
            let mut lineage = self.lineage(chain);
            lineage.resets = resets;
            lineage.base = Some((start.block_height, start.digest()));
        }
        Some(start)
    }

    /// Stores a checkpoint the node built, before its vote.
    pub(crate) async fn record(&self, checkpoint: &Checkpoint) {
        let (chain, height) = (checkpoint.chain, checkpoint.block_height);
        retry_storage(chain, || self.storage.put_checkpoint(checkpoint)).await;
        let mut lineage = self.lineage(chain);
        lineage.built.insert(height, checkpoint.digest());
        observe(chain, &lineage);
    }

    /// Compares the newest settled checkpoint with the node's own, and takes it as the base where
    /// the backlog descends from it. Returns it if the node has to rebase onto it.
    pub async fn on_settled(
        &self,
        settled: Option<SettledCheckpoint>,
    ) -> Option<SettledCheckpoint> {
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
            // A reset dropped the votes, so after one the node votes again, whatever it built.
            let built = lineage.built.get(&height);
            let built = built.filter(|_| settled.resets == lineage.resets);
            if built.is_some_and(|built| *built != digest) {
                tracing::error!(%chain, height, "built another checkpoint than the settled one");
            }
            built == Some(&digest)
        };
        // Storage can lack it: another process of this node may have rebased further.
        let find = || self.storage.find_checkpoint(chain, digest);
        if descends && let Some(own) = retry_storage(chain, find).await {
            self.set_base(settled.resets, &own).await;
            return None;
        }
        Some(settled)
    }

    /// Makes a settled checkpoint the base and drops everything at or below it.
    pub(crate) async fn set_base(&self, resets: u64, checkpoint: &Checkpoint) {
        let (chain, height) = (checkpoint.chain, checkpoint.block_height);
        let store_base = || self.storage.rebase_checkpoints(resets, checkpoint);
        retry_storage(chain, store_base).await;
        let mut lineage = self.lineage(chain);
        lineage.resets = resets;
        lineage.base = Some((height, checkpoint.digest()));
        lineage.built.retain(|built, _| *built > height);
        observe(chain, &lineage);
        tracing::info!(%chain, height, resets, "took the settled checkpoint as the base");
    }

    /// Forgets what was built, as the node re-indexes.
    pub(crate) fn start_over(&self, chain: Chain) {
        let mut lineage = self.lineage(chain);
        lineage.built.clear();
        observe(chain, &lineage);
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

    /// Whether the node is below the cap on checkpoints built above the base.
    pub(crate) fn has_slot(&self, chain: Chain) -> bool {
        self.count(chain) < MAX_PENDING_CHECKPOINTS
    }

    /// How many checkpoints the node built above the base since it last re-indexed.
    pub(crate) fn count(&self, chain: Chain) -> usize {
        self.lineage(chain).built.len()
    }

    /// The checkpoint at the greatest height the node built or, without one, its base.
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

    /// The chain's reset count when the base settled.
    pub(crate) fn resets(&self, chain: Chain) -> u64 {
        self.lineage(chain).resets
    }

    /// Returns the backing storage.
    pub(crate) fn storage(&self) -> &CheckpointStorage {
        &self.storage
    }
}

/// Retries a storage read or write until it succeeds, so the node never goes on without it.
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

    const CHAIN: Chain = Chain::Ethereum;

    fn checkpoints() -> Checkpoints {
        Checkpoints::new(CheckpointStorage::in_memory())
    }

    /// A checkpoint with one request, so that it is not the one a reset settles.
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

    fn settled(checkpoint: &Checkpoint) -> Option<SettledCheckpoint> {
        settled_after(0, checkpoint)
    }

    fn settled_after(resets: u64, checkpoint: &Checkpoint) -> Option<SettledCheckpoint> {
        Some(SettledCheckpoint::new(resets, checkpoint.into()))
    }

    async fn find(checkpoints: &Checkpoints, checkpoint: &Checkpoint) -> Option<Checkpoint> {
        checkpoints
            .storage()
            .find_checkpoint(CHAIN, checkpoint.digest())
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn a_settlement_frees_the_cap() {
        let checkpoints = checkpoints();
        for height in 1..=MAX_PENDING_CHECKPOINTS as u64 {
            assert!(checkpoints.has_slot(CHAIN));
            checkpoints.record(&checkpoint(height)).await;
        }
        assert!(!checkpoints.has_slot(CHAIN));

        let outcome = checkpoints.on_settled(settled(&checkpoint(1)));
        assert_eq!(outcome.await, None);
        assert!(checkpoints.has_slot(CHAIN));
    }

    #[tokio::test]
    async fn an_own_checkpoint_becomes_the_base() {
        let checkpoints = checkpoints();
        let [first, second, third] = [1, 2, 3].map(|height| busy(height, 1));
        for checkpoint in [&first, &second, &third] {
            checkpoints.record(checkpoint).await;
        }

        let outcome = checkpoints.on_settled(settled(&second)).await;
        assert_eq!(outcome, None);
        assert_eq!(find(&checkpoints, &first).await, None);
        assert_eq!(find(&checkpoints, &second).await, Some(second.clone()));
        let latest = checkpoints.highest(CHAIN).await.unwrap();
        assert_eq!(latest, Some(third.clone()));
        assert_eq!(checkpoints.count(CHAIN), 1);
        let stored = checkpoints.storage().load_start(CHAIN).await.unwrap();
        assert_eq!(stored, Some((Some(0), second)));
        assert_eq!(find(&checkpoints, &third).await, Some(third));
    }

    #[tokio::test]
    async fn a_voted_checkpoint_the_backlog_does_not_descend_from_is_a_rebase() {
        let checkpoints = checkpoints();
        let (old, new) = (busy(2, 1), busy(2, 2));
        checkpoints.record(&old).await;
        // As after a re-index with another release.
        checkpoints.record(&new).await;

        let wanted = settled(&old).unwrap();
        assert_eq!(checkpoints.on_settled(Some(wanted)).await, Some(wanted));
        assert_eq!(find(&checkpoints, &old).await, Some(old.clone()));
        checkpoints.set_base(0, &old).await;
        assert_eq!(checkpoints.on_settled(Some(wanted)).await, None);
    }

    /// An old process that still runs can rebase further and delete it.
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
        assert_eq!(checkpoints.count(CHAIN), 0, "it builds what is above again");
    }

    #[tokio::test]
    async fn a_lower_settled_checkpoint_is_ignored() {
        let checkpoints = checkpoints();
        checkpoints.set_base(0, &busy(4, 1)).await;
        for height in [3, 4] {
            let other = busy(height, 2);
            let outcome = checkpoints.on_settled(settled(&other)).await;
            assert_eq!(outcome, None);
        }
    }

    /// A reset to a height the node built, or to its base, still dropped the votes above.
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
            checkpoints.start_over(CHAIN);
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

        // A lagging replica still returns what settled before the reset.
        let restarted = Checkpoints::new(storage);
        assert_eq!(restarted.load(CHAIN).await, Some(reset));
        assert_eq!(restarted.on_settled(settled(&above)).await, None);
        // Late votes can settle the old base again.
        let again = settled_after(1, &base);
        assert_eq!(restarted.on_settled(again).await, again);
    }

    #[tokio::test]
    async fn a_restart_starts_from_the_base_and_counts_nothing_as_built() {
        let storage = CheckpointStorage::in_memory();
        let checkpoints = Checkpoints::new(storage.clone());
        let [first, second, third] = [1, 2, 3].map(|height| busy(height, 1));
        for checkpoint in [&first, &second, &third] {
            checkpoints.record(checkpoint).await;
        }

        let restarted = Checkpoints::new(storage.clone());
        // Nothing is settled yet, so the lowest voted one is the best start.
        assert_eq!(restarted.load(CHAIN).await, Some(first));

        checkpoints.set_base(0, &second).await;
        let restarted = Checkpoints::new(storage);
        assert_eq!(restarted.load(CHAIN).await, Some(second));
        assert_eq!(restarted.count(CHAIN), 0);
        let found = find(&restarted, &third).await;
        assert_eq!(found, Some(third));
    }

    #[tokio::test(start_paused = true)]
    async fn a_base_that_cannot_be_stored_is_retried() {
        let storage = CheckpointStorage::in_memory();
        storage.fail_next(3);
        let base = busy(2, 1);
        Checkpoints::new(storage.clone()).set_base(0, &base).await;
        let stored = storage.load_start(CHAIN).await.unwrap();
        assert_eq!(stored, Some((Some(0), base)));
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
