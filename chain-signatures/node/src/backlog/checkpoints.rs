use super::{BacklogEntry, MAX_PENDING_CHECKPOINTS, PendingRequests};
use crate::storage::checkpoint_storage::CheckpointStorage;

use enum_map::EnumMap;
use mpc_primitives::{BidirectionalTxId, Chain, CheckpointDigest, SignArgs, SignId, SignKind};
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

impl From<&Checkpoint> for mpc_primitives::CheckpointDigest {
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

/// A release that changes the digest adds one per height; more than a few point to a bug.
const EXPECTED_CHECKPOINTS_PER_HEIGHT: usize = 3;

/// One chain's checkpoints (doc/checkpoints.md, Section 4).
#[derive(Debug, Default)]
struct Store {
    /// The settled checkpoint the node indexes from, with its digest.
    base: Option<([u8; 32], Checkpoint)>,
    /// What the node built above the base since it last re-indexed, by height, with its digest.
    built: BTreeMap<u64, ([u8; 32], Checkpoint)>,
}

/// Every chain's checkpoints, kept in memory and written through to storage.
#[derive(Debug, Clone)]
pub struct Checkpoints {
    storage: CheckpointStorage,
    stores: Arc<EnumMap<Chain, Mutex<Store>>>,
}

impl Checkpoints {
    pub(crate) fn new(storage: CheckpointStorage) -> Self {
        Self {
            storage,
            stores: Arc::default(),
        }
    }

    fn store(&self, chain: Chain) -> MutexGuard<'_, Store> {
        self.stores[chain].lock().expect("store lock poisoned")
    }

    /// Reads the base from storage, on process start. Returns the checkpoint to index from: the
    /// base or, before anything settled, the lowest one the node voted for.
    pub(crate) async fn load(&self, chain: Chain) -> Option<Checkpoint> {
        let (base, voted) = retry_storage(chain, || self.storage.load_checkpoints(chain)).await;
        self.store(chain).base = base.clone().map(|base| (base.digest(), base));
        base.or_else(|| voted.into_iter().min_by_key(|voted| voted.block_height))
    }

    /// The checkpoint with this digest, if the node ever voted for it and stores it.
    pub(crate) async fn find_stored(&self, wanted: CheckpointDigest) -> Option<Checkpoint> {
        let chain = wanted.chain;
        let (base, voted) = retry_storage(chain, || self.storage.load_checkpoints(chain)).await;
        voted
            .into_iter()
            .chain(base)
            .find(|checkpoint| checkpoint.digest() == wanted.digest)
    }

    /// Stores a checkpoint the node built, before its vote.
    pub(crate) async fn record(&self, checkpoint: &Checkpoint) {
        let (chain, height) = (checkpoint.chain, checkpoint.block_height);
        let stored = retry_storage(chain, || self.storage.put_checkpoint(checkpoint)).await;
        if stored > EXPECTED_CHECKPOINTS_PER_HEIGHT {
            tracing::warn!(%chain, height, stored, "keeps building different checkpoints at one height");
        }
        let mut store = self.store(chain);
        let built = (checkpoint.digest(), checkpoint.clone());
        store.built.insert(height, built);
        observe(chain, &store);
    }

    /// Compares the newest settled checkpoint with the node's own, and takes it as the base where
    /// the backlog descends from it. Returns it if the node has to rebase onto it.
    pub(crate) async fn settle(
        &self,
        settled: Option<CheckpointDigest>,
    ) -> Option<CheckpointDigest> {
        let settled = settled?;
        let own = {
            let store = self.store(settled.chain);
            let base = store.base.as_ref().map(|(_, base)| base.block_height);
            if base.is_some_and(|base| settled.height <= base) {
                return None;
            }
            let built = store.built.get(&settled.height);
            built
                .filter(|(digest, _)| *digest == settled.digest)
                .map(|(_, checkpoint)| checkpoint.clone())
        };
        let Some(checkpoint) = own else {
            return Some(settled);
        };
        self.set_base(&checkpoint).await;
        None
    }

    /// Makes a settled checkpoint the base and drops everything at or below it.
    pub(crate) async fn set_base(&self, checkpoint: &Checkpoint) {
        let (chain, height) = (checkpoint.chain, checkpoint.block_height);
        let digest = checkpoint.digest();
        retry_storage(chain, || self.storage.rebase_checkpoints(checkpoint)).await;
        let mut store = self.store(chain);
        let built = store.built.get(&height).map(|(digest, _)| *digest);
        if built.is_some_and(|built| built != digest) {
            tracing::error!(%chain, height, ?built, ?digest, "built another checkpoint than the settled one");
        }
        store.base = Some((digest, checkpoint.clone()));
        store.built.retain(|built, _| *built > height);
        observe(chain, &store);
        let aligned = built == Some(digest);
        tracing::info!(%chain, height, aligned, "rebased onto the settled checkpoint");
    }

    /// Forgets what was built.
    pub(crate) fn start_over(&self, chain: Chain) {
        let mut store = self.store(chain);
        store.built.clear();
        observe(chain, &store);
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
        self.store(chain).built.len()
    }

    /// The newest checkpoint the node built or, without one, its base.
    pub fn latest(&self, chain: Chain) -> Option<Checkpoint> {
        let store = self.store(chain);
        let newest = store.built.values().next_back().or(store.base.as_ref());
        newest.map(|(_, checkpoint)| checkpoint.clone())
    }

    /// The checkpoint with this digest, if it is the base or the node built it.
    pub fn find(&self, chain: Chain, wanted: [u8; 32]) -> Option<Checkpoint> {
        let store = self.store(chain);
        let mut held = store.built.values().chain(&store.base);
        held.find(|(digest, _)| *digest == wanted)
            .map(|(_, checkpoint)| checkpoint.clone())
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

fn observe(chain: Chain, store: &Store) {
    crate::metrics::requests::PENDING_CHECKPOINTS
        .with_label_values(&[chain.as_str()])
        .set(store.built.len() as i64);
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

    fn settled(checkpoint: &Checkpoint) -> Option<CheckpointDigest> {
        let (height, digest) = (checkpoint.block_height, checkpoint.digest());
        Some(CheckpointDigest::new(checkpoint.chain, height, digest))
    }

    #[tokio::test]
    async fn a_settlement_frees_the_cap() {
        let checkpoints = checkpoints();
        for height in 1..=MAX_PENDING_CHECKPOINTS as u64 {
            assert!(checkpoints.has_slot(CHAIN));
            checkpoints.record(&checkpoint(height)).await;
        }
        assert!(!checkpoints.has_slot(CHAIN));

        let outcome = checkpoints.settle(settled(&checkpoint(1)));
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

        let outcome = checkpoints.settle(settled(&second)).await;
        assert_eq!(outcome, None);
        assert_eq!(checkpoints.find(CHAIN, first.digest()), None);
        assert_eq!(
            checkpoints.find(CHAIN, second.digest()),
            Some(second.clone())
        );
        assert_eq!(checkpoints.latest(CHAIN), Some(third.clone()));
        assert_eq!(checkpoints.count(CHAIN), 1);
        assert_eq!(
            checkpoints.storage().load_checkpoints(CHAIN).await.unwrap(),
            (Some(second), vec![third])
        );
    }

    #[tokio::test]
    async fn a_voted_checkpoint_the_backlog_does_not_descend_from_is_a_rebase() {
        let checkpoints = checkpoints();
        let (old, new) = (busy(2, 1), busy(2, 2));
        checkpoints.record(&old).await;
        checkpoints.start_over(CHAIN);
        checkpoints.record(&new).await;

        let wanted = settled(&old).unwrap();
        assert_eq!(checkpoints.settle(Some(wanted)).await, Some(wanted));
        assert_eq!(checkpoints.find_stored(wanted).await, Some(old.clone()));
        checkpoints.set_base(&old).await;
        assert_eq!(checkpoints.settle(Some(wanted)).await, None);
    }

    #[tokio::test]
    async fn a_node_takes_a_settled_checkpoint_it_has_not_built() {
        let checkpoints = checkpoints();
        let next = busy(10, 1);
        let outcome = checkpoints.settle(settled(&next)).await;
        assert_eq!(outcome, settled(&next));
    }

    #[tokio::test]
    async fn a_node_that_built_another_checkpoint_takes_the_settled_one() {
        let checkpoints = checkpoints();
        let other = busy(10, 2);
        checkpoints.record(&busy(10, 1)).await;
        let outcome = checkpoints.settle(settled(&other)).await;
        assert_eq!(outcome, settled(&other));
    }

    #[tokio::test]
    async fn a_lower_settled_checkpoint_is_ignored() {
        let checkpoints = checkpoints();
        checkpoints.set_base(&busy(4, 1)).await;
        for height in [3, 4] {
            let other = busy(height, 2);
            let outcome = checkpoints.settle(settled(&other)).await;
            assert_eq!(outcome, None);
        }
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

        checkpoints.set_base(&second).await;
        let restarted = Checkpoints::new(storage);
        assert_eq!(restarted.load(CHAIN).await, Some(second));
        assert_eq!(restarted.count(CHAIN), 0);
        let found = restarted.find_stored(settled(&third).unwrap()).await;
        assert_eq!(found, Some(third.clone()));
        restarted.record(&third).await;
    }

    #[tokio::test(start_paused = true)]
    async fn a_base_that_cannot_be_stored_is_retried() {
        let storage = CheckpointStorage::in_memory();
        storage.fail_next_put(3);
        let base = busy(2, 1);
        Checkpoints::new(storage.clone()).set_base(&base).await;
        let stored = storage.load_checkpoints(CHAIN).await.unwrap();
        assert_eq!(stored, (Some(base), vec![]));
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
