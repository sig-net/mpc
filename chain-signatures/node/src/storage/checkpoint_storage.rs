use crate::protocol::Chain;

use crate::backlog::Checkpoint;
use crate::sign_bidirectional::{BidirectionalProgress, SignStatus};
use anyhow::Context;
use deadpool_redis::Pool;
use mpc_primitives::SignId;
use near_account_id::AccountId;
use redis::AsyncCommands;
use tokio::sync::RwLock;

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

/// Opaque response SLI fields and values. These are local to one node.
pub(crate) type DecisionRecords = HashMap<Vec<u8>, Vec<u8>>;

#[derive(Clone, Debug)]
pub enum CheckpointStorage {
    Redis(Pool, AccountId),
    InMemory {
        latest: Arc<RwLock<HashMap<Chain, Checkpoint>>>,
        pending: Arc<RwLock<HashMap<Chain, BTreeMap<u64, Checkpoint>>>>,
        checkpoints: Arc<RwLock<HashMap<Chain, InMemoryCheckpoints>>>,
        local: Arc<InMemoryLocalStorage>,
        /// Upcoming calls to fail, for tests of transient errors.
        #[cfg(test)]
        injected_failures: Arc<InjectedFailures>,
        /// Upcoming calls to fail, for tests of transient errors.
        #[cfg(test)]
        failures: Arc<std::sync::atomic::AtomicUsize>,
    },
    /// A storage configured to fail operations, used to exercise error paths in tests.
    #[cfg(test)]
    Failing,
}

impl Default for CheckpointStorage {
    fn default() -> Self {
        Self::in_memory()
    }
}

impl CheckpointStorage {
    pub fn in_memory() -> Self {
        Self::InMemory {
            latest: Arc::new(RwLock::new(HashMap::new())),
            pending: Arc::new(RwLock::new(HashMap::new())),
            checkpoints: Arc::default(),
            local: Arc::default(),
            #[cfg(test)]
            injected_failures: Arc::default(),
            #[cfg(test)]
            failures: Arc::default(),
        }
    }

    #[cfg(test)]
    pub fn failing() -> Self {
        Self::Failing
    }

    #[cfg(test)]
    pub(crate) fn delay_writes(&self) -> usize {
        let Self::InMemory { local, .. } = self else {
            unreachable!()
        };
        local.delay_writes.load(std::sync::atomic::Ordering::SeqCst)
    }

    #[cfg(test)]
    pub(crate) async fn hold_delay_decisions(
        &self,
    ) -> tokio::sync::RwLockWriteGuard<'_, DecisionRecords> {
        let Self::InMemory { local, .. } = self else {
            unreachable!()
        };
        local.delay_decisions.write().await
    }

    /// Makes the next `times` calls to `load_pending` fail; in-memory storage only.
    #[cfg(test)]
    pub fn fail_next_load_pending(&self, times: usize) {
        if let Self::InMemory {
            injected_failures, ..
        } = self
        {
            injected_failures
                .load_pending
                .store(times, std::sync::atomic::Ordering::SeqCst);
        }
    }

    /// Makes the next `times` calls to `persist_pending` fail after the write,
    /// as when the reply is lost; in-memory storage only.
    #[cfg(test)]
    pub fn fail_next_persist_pending(&self, times: usize) {
        if let Self::InMemory {
            injected_failures, ..
        } = self
        {
            injected_failures
                .persist_pending
                .store(times, std::sync::atomic::Ordering::SeqCst);
        }
    }

    #[cfg(test)]
    fn take_injected_load_pending_failure(&self) -> bool {
        matches!(self, Self::InMemory { injected_failures, .. }
            if take_injected_failure(&injected_failures.load_pending))
    }

    #[cfg(test)]
    fn take_injected_persist_pending_failure(&self) -> bool {
        matches!(self, Self::InMemory { injected_failures, .. }
            if take_injected_failure(&injected_failures.persist_pending))
    }

    /// Makes the next `times` calls that load or write checkpoints fail; in-memory storage only.
    /// `put_checkpoint` fails after the write, as if only the reply of Redis was lost.
    #[cfg(test)]
    pub fn fail_next(&self, times: usize) {
        if let Self::InMemory { failures, .. } = self {
            failures.store(times, std::sync::atomic::Ordering::SeqCst);
        }
    }

    #[cfg(test)]
    fn take_injected_failure(&self) -> anyhow::Result<()> {
        use std::sync::atomic::Ordering::SeqCst;
        if let Self::InMemory { failures, .. } = self {
            let taken = failures.try_update(SeqCst, SeqCst, |left| left.checked_sub(1));
            anyhow::ensure!(taken.is_err(), "injected failure");
        }
        Ok(())
    }

    fn key(&self, kind: &str, chain: Chain) -> String {
        match self {
            CheckpointStorage::Redis(_, account_id) => {
                format!(
                    "{account_id}:checkpoint:{kind}:{}:{chain}",
                    crate::CHECKPOINT_STORAGE_VERSION
                )
            }
            _ => format!("checkpoint:{kind}:{chain}"),
        }
    }

    pub(crate) async fn load_delay_decisions(&self) -> anyhow::Result<DecisionRecords> {
        match self {
            Self::Redis(pool, account_id) => {
                let mut conn = pool.get().await?;
                Ok(conn.hgetall(delay_decisions_key(account_id)).await?)
            }
            Self::InMemory { local, .. } => Ok(local.delay_decisions.read().await.clone()),
            #[cfg(test)]
            Self::Failing => anyhow::bail!("failing storage"),
        }
    }

    pub(crate) async fn update_delay_decisions(
        &self,
        updates: &[(Vec<u8>, Option<Vec<u8>>)],
    ) -> anyhow::Result<()> {
        match self {
            Self::Redis(pool, account_id) => {
                let mut conn = pool.get().await?;
                let key = delay_decisions_key(account_id);
                for batch in updates.chunks(1024) {
                    let mut pipe = redis::pipe();
                    for (field, value) in batch {
                        match value {
                            Some(value) => pipe.hset(&key, field, value),
                            None => pipe.hdel(&key, field),
                        }
                        .ignore();
                    }
                    pipe.query_async::<()>(&mut *conn).await?;
                }
            }
            Self::InMemory { local, .. } => {
                #[cfg(test)]
                local
                    .delay_writes
                    .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let mut records = local.delay_decisions.write().await;
                for (field, value) in updates {
                    if let Some(value) = value {
                        records.insert(field.clone(), value.clone());
                    } else {
                        records.remove(field);
                    }
                }
            }
            #[cfg(test)]
            Self::Failing => anyhow::bail!("failing storage"),
        }
        Ok(())
    }

    fn checkpoint_key(&self, chain: Chain) -> String {
        self.key("latest", chain)
    }

    fn pending_checkpoint_key(&self, chain: Chain) -> String {
        self.key("pending", chain)
    }

    fn pending_digest_key(&self, chain: Chain) -> String {
        self.key("pending_digest", chain)
    }

    /// Where the base is stored, under the name that earlier versions read.
    fn base_key(&self, chain: Chain) -> String {
        self.key("latest", chain)
    }

    /// Every stored checkpoint by height and digest: those the node built and a copy of the base,
    /// so that a lookup by digest finds it too.
    fn stored_key(&self, chain: Chain) -> String {
        self.key("stored", chain)
    }

    /// Where earlier versions store the checkpoints they voted for, by height.
    // TODO: delete these keys and `pending_digest` once every network runs a version with `stored`.
    fn pending_key(&self, chain: Chain) -> String {
        self.key("pending", chain)
    }

    /// The reset count of the base; missing counts as 0.
    fn resets_key(&self, chain: Chain) -> String {
        self.key("resets", chain)
    }

    fn local_key(&self, chain: Chain) -> String {
        self.key("local", chain)
    }

    /// Store what this node signed for one leg of a request, before it is published.
    pub async fn put_local(
        &self,
        chain: Chain,
        id: SignId,
        status: &SignStatus,
    ) -> anyhow::Result<()> {
        match self {
            CheckpointStorage::Redis(pool, _) => {
                let bytes = encode_local(status)?;
                let mut conn = pool.get().await.context("failed to get redis connection")?;
                conn.hset::<_, _, _, ()>(
                    self.local_key(chain),
                    local_field(id, leg(status)),
                    bytes,
                )
                .await
                .context("failed to store local record")?;
            }
            CheckpointStorage::InMemory { local, .. } => {
                local
                    .signatures
                    .write()
                    .await
                    .entry(chain)
                    .or_default()
                    .insert((id, leg(status)), status.clone());
            }
            #[cfg(test)]
            CheckpointStorage::Failing => anyhow::bail!("failing storage"),
        }
        Ok(())
    }

    /// This node's records for `chain`, up to one per leg of a request. One that cannot be read
    /// is skipped, which costs only signing that leg again.
    pub async fn load_local(&self, chain: Chain) -> anyhow::Result<Vec<(SignId, SignStatus)>> {
        match self {
            CheckpointStorage::Redis(pool, _) => {
                let mut conn = pool.get().await.context("failed to get redis connection")?;
                let stored: HashMap<Vec<u8>, Vec<u8>> = conn
                    .hgetall(self.local_key(chain))
                    .await
                    .context("failed to load local records")?;
                let decode = |(field, bytes): (Vec<u8>, Vec<u8>)| {
                    let id = SignId::new(field.get(..32)?.try_into().ok()?);
                    decode_local(&bytes)
                        .inspect_err(|err| {
                            tracing::warn!(?chain, ?id, ?err, "skipping unreadable local record");
                        })
                        .ok()
                        .map(|status| (id, status))
                };
                Ok(stored.into_iter().filter_map(decode).collect())
            }
            CheckpointStorage::InMemory { local, .. } => {
                let local = local.signatures.read().await;
                let records = local.get(&chain).into_iter().flatten();
                Ok(records
                    .map(|((id, _), status)| (*id, status.clone()))
                    .collect())
            }
            #[cfg(test)]
            CheckpointStorage::Failing => anyhow::bail!("failing storage"),
        }
    }

    /// Delete this node's records of both legs of `ids`.
    pub async fn remove_local(&self, chain: Chain, ids: &[SignId]) -> anyhow::Result<()> {
        if ids.is_empty() {
            return Ok(());
        }
        match self {
            CheckpointStorage::Redis(pool, _) => {
                let fields: Vec<Vec<u8>> = ids
                    .iter()
                    .flat_map(|id| LEGS.map(|leg| local_field(*id, leg)))
                    .collect();
                let mut conn = pool.get().await.context("failed to get redis connection")?;
                conn.hdel::<_, _, ()>(self.local_key(chain), fields)
                    .await
                    .context("failed to remove local records")?;
            }
            CheckpointStorage::InMemory { local, .. } => {
                if let Some(records) = local.signatures.write().await.get_mut(&chain) {
                    records.retain(|(id, _), _| !ids.contains(id));
                }
            }
            #[cfg(test)]
            CheckpointStorage::Failing => anyhow::bail!("failing storage"),
        }
        Ok(())
    }

    /// Where to index from: the base and its reset count or, before anything settled, the lowest
    /// stored checkpoint and no count.
    pub async fn load_start(
        &self,
        chain: Chain,
    ) -> anyhow::Result<Option<(Option<u64>, Checkpoint)>> {
        match self {
            CheckpointStorage::Redis(pool, _) => {
                let mut conn = pool.get().await.context("failed to get redis connection")?;
                type Body = Vec<u8>;
                let (latest, resets, pending): (Option<Body>, Option<u64>, HashMap<String, Body>) =
                    redis::pipe()
                        .atomic()
                        .get(self.base_key(chain))
                        .get(self.resets_key(chain))
                        .hgetall(self.pending_key(chain))
                        .query_async(&mut conn)
                        .await
                        .context("failed to load checkpoints")?;
                // Copy what an earlier version stored under `latest` and `pending` to `stored`,
                // where checkpoints are looked up by digest.
                let stored = self.stored_key(chain);
                let base = latest
                    .as_deref()
                    .and_then(|body| read_checkpoint(chain, body));
                let copy = base.as_ref().map(stored_field).zip(latest.as_ref());
                let mut copies: Vec<(String, &Body)> = copy.into_iter().collect();
                let mut unreadable: Option<u64> = None;
                for (height, body) in &pending {
                    match read_checkpoint(chain, body) {
                        Some(checkpoint) => copies.push((stored_field(&checkpoint), body)),
                        None => {
                            unreadable = unreadable.into_iter().chain(field_height(height)).min();
                        }
                    }
                }
                if !copies.is_empty() {
                    conn.hset_multiple::<_, _, _, ()>(&stored, &copies)
                        .await
                        .context("failed to copy checkpoints")?;
                }
                // An unreadable base counts as missing: the node rebases on the settled checkpoint.
                if latest.is_some() {
                    return Ok(base.map(|base| (resets.or(Some(0)), base)));
                }
                let fields: Vec<String> = conn
                    .hkeys(&stored)
                    .await
                    .context("failed to list checkpoints")?;
                let lowest = fields
                    .iter()
                    .filter_map(|field| Some((field_height(field)?, field)))
                    .min();
                // Without a base, the node starts from the lowest, so that one must be readable.
                anyhow::ensure!(
                    unreadable.is_none_or(|bad| lowest.is_some_and(|(height, _)| height <= bad)),
                    "cannot read where to start from"
                );
                let Some((_, lowest)) = lowest else {
                    return Ok(None);
                };
                let body: Body = conn
                    .hget(&stored, lowest)
                    .await
                    .context("failed to load the lowest checkpoint")?;
                Ok(Some((None, decode_checkpoint(&body)?)))
            }
            CheckpointStorage::InMemory { checkpoints, .. } => {
                #[cfg(test)]
                self.take_injected_failure()?;
                let checkpoints = checkpoints.read().await;
                let Some((latest, stored)) = checkpoints.get(&chain) else {
                    return Ok(None);
                };
                if let Some((resets, base)) = latest {
                    return Ok(Some((Some(*resets), base.clone())));
                }
                Ok(stored.values().next().map(|lowest| (None, lowest.clone())))
            }
            #[cfg(test)]
            CheckpointStorage::Failing => anyhow::bail!("failing storage"),
        }
    }

    /// The stored checkpoint with this digest.
    pub async fn find_checkpoint(
        &self,
        chain: Chain,
        digest: [u8; 32],
    ) -> anyhow::Result<Option<Checkpoint>> {
        match self {
            CheckpointStorage::Redis(pool, _) => {
                let mut conn = pool.get().await.context("failed to get redis connection")?;
                let key = self.stored_key(chain);
                let fields: Vec<String> = conn
                    .hkeys(&key)
                    .await
                    .context("failed to list checkpoints")?;
                let suffix = format!(":{}", hex::encode(digest));
                let Some(field) = fields.iter().find(|field| field.ends_with(&suffix)) else {
                    return Ok(None);
                };
                let body: Option<Vec<u8>> = conn
                    .hget(&key, field)
                    .await
                    .context("failed to load a checkpoint")?;
                let found = body.and_then(|body| read_checkpoint(chain, &body));
                if found.as_ref().is_some_and(|found| found.digest() != digest) {
                    tracing::error!(%chain, %field, "skipping checkpoint with another digest");
                    return Ok(None);
                }
                Ok(found)
            }
            CheckpointStorage::InMemory { checkpoints, .. } => {
                #[cfg(test)]
                self.take_injected_failure()?;
                let checkpoints = checkpoints.read().await;
                let mut stored = checkpoints
                    .get(&chain)
                    .into_iter()
                    .flat_map(|(_, stored)| stored);
                let found = stored.find(|((_, stored_digest), _)| *stored_digest == digest);
                Ok(found.map(|(_, checkpoint)| checkpoint.clone()))
            }
            #[cfg(test)]
            CheckpointStorage::Failing => anyhow::bail!("failing storage"),
        }
    }

    /// Stores a checkpoint before the node votes for it.
    pub async fn put_checkpoint(&self, checkpoint: &Checkpoint) -> anyhow::Result<()> {
        let chain = checkpoint.chain;
        match self {
            CheckpointStorage::Redis(pool, _) => {
                let body = encode_checkpoint(checkpoint)?;
                let mut conn = pool.get().await.context("failed to get redis connection")?;
                conn.hset(self.stored_key(chain), stored_field(checkpoint), body)
                    .await
                    .context("failed to store checkpoint")
            }
            CheckpointStorage::InMemory { checkpoints, .. } => {
                let mut checkpoints = checkpoints.write().await;
                let (_, stored) = checkpoints.entry(chain).or_default();
                let key = (checkpoint.block_height, checkpoint.digest());
                stored.insert(key, checkpoint.clone());
                #[cfg(test)]
                self.take_injected_failure()?;
                Ok(())
            }
            #[cfg(test)]
            CheckpointStorage::Failing => anyhow::bail!("failing storage"),
        }
    }

    /// Stores a settled checkpoint as the base, with the reset count it settled under, and
    /// deletes every other one at or below its height and the `pending` keys of earlier versions.
    pub async fn store_base(&self, resets: u64, base: &Checkpoint) -> anyhow::Result<()> {
        let chain = base.chain;
        match self {
            CheckpointStorage::Redis(pool, _) => {
                let body = encode_checkpoint(base)?;
                let base_field = stored_field(base);
                let mut conn = pool.get().await.context("failed to get redis connection")?;
                // A process still on an earlier reset count must not undo a later reset. Nor may an
                // earlier version after a rollback, so the keys it would resume from are deleted.
                const STORE_BASE: &str = r#"
                    if tonumber(redis.call('GET', KEYS[2]) or 0) > tonumber(ARGV[1]) then
                        return false
                    end
                    redis.call('SET', KEYS[1], ARGV[2])
                    redis.call('SET', KEYS[2], ARGV[1])
                    for _, field in ipairs(redis.call('HKEYS', KEYS[3])) do
                        local height = tonumber(string.match(field, '^%d+'))
                        if not height or height <= tonumber(ARGV[3]) then
                            redis.call('HDEL', KEYS[3], field)
                        end
                    end
                    redis.call('HSET', KEYS[3], ARGV[4], ARGV[2])
                    redis.call('DEL', KEYS[4], KEYS[5])
                    return true
                "#;
                let stored: bool = redis::Script::new(STORE_BASE)
                    .key(self.base_key(chain))
                    .key(self.resets_key(chain))
                    .key(self.stored_key(chain))
                    .key(self.pending_key(chain))
                    .key(self.key("pending_digest", chain))
                    .arg(resets)
                    .arg(body)
                    .arg(base.block_height)
                    .arg(base_field)
                    .invoke_async(&mut conn)
                    .await
                    .context("failed to store the base checkpoint")?;
                if !stored {
                    tracing::warn!(%chain, resets, "not storing a base from before a stored reset");
                }
            }
            CheckpointStorage::InMemory { checkpoints, .. } => {
                #[cfg(test)]
                self.take_injected_failure()?;
                let mut checkpoints = checkpoints.write().await;
                let (latest, stored) = checkpoints.entry(chain).or_default();
                if latest.as_ref().is_some_and(|(newest, _)| *newest > resets) {
                    tracing::warn!(%chain, resets, "not storing a base from before a stored reset");
                    return Ok(());
                }
                *latest = Some((resets, base.clone()));
                stored.retain(|(height, _), _| *height > base.block_height);
                stored.insert((base.block_height, base.digest()), base.clone());
            }
            #[cfg(test)]
            CheckpointStorage::Failing => anyhow::bail!("failing storage"),
        }
        Ok(())
    }

    /// Persist a checkpoint as the latest consensus checkpoint.
    ///
    /// Only consensus-confirmed checkpoints should be persisted.
    /// Overwrites the previous latest entry.
    pub async fn persist(&self, checkpoint: &Checkpoint) -> anyhow::Result<()> {
        match self {
            CheckpointStorage::Redis(pool, _) => {
                let mut conn = pool.get().await.context("failed to get redis connection")?;
                let value = encode_checkpoint(checkpoint)
                    .context("failed to serialize checkpoint persistence")?;
                conn.set::<_, _, ()>(self.checkpoint_key(checkpoint.chain), value)
                    .await
                    .context("failed to persist checkpoint to redis")?;
            }
            CheckpointStorage::InMemory { latest, .. } => {
                latest
                    .write()
                    .await
                    .insert(checkpoint.chain, checkpoint.clone());
            }
            #[cfg(test)]
            CheckpointStorage::Failing => {
                anyhow::bail!("failing storage")
            }
        }
        Ok(())
    }

    /// Persist an unconfirmed checkpoint before its digest is submitted for consensus.
    /// Returns the number of pending checkpoints afterwards, or `None` if a
    /// different checkpoint is already stored at that height.
    pub async fn persist_pending(&self, checkpoint: &Checkpoint) -> anyhow::Result<Option<usize>> {
        match self {
            CheckpointStorage::Redis(pool, _) => {
                let mut conn = pool.get().await.context("failed to get redis connection")?;
                let value = encode_checkpoint(checkpoint)
                    .context("failed to serialize pending checkpoint")?;
                let digest = hex::encode(checkpoint.digest());
                // Atomically inserts a pending checkpoint and its reverse digest index
                // while checking for height collisions:
                // - If an entry already exists at `block_height`:
                //   - If its digest is different, return -1 (a body can differ in this node's
                //     progress alone; conflicting checkpoint).
                //   - If identical, it is an idempotent no-op.
                // - If new, write `height -> body` to pending and `digest -> height` to index.
                // Returns the pending count unless conflicting.
                const PERSIST: &str = r#"
                    local existing = redis.call('HGET', KEYS[1], ARGV[1])
                    if existing then
                        if redis.call('HGET', KEYS[2], ARGV[3]) ~= ARGV[1] then
                            return -1
                        end
                    else
                        redis.call('HSET', KEYS[1], ARGV[1], ARGV[2])
                        redis.call('HSET', KEYS[2], ARGV[3], ARGV[1])
                    end
                    return redis.call('HLEN', KEYS[1])
                "#;
                let count: i64 = redis::Script::new(PERSIST)
                    .key(self.pending_checkpoint_key(checkpoint.chain))
                    .key(self.pending_digest_key(checkpoint.chain))
                    .arg(checkpoint.block_height)
                    .arg(value)
                    .arg(digest)
                    .invoke_async(&mut conn)
                    .await
                    .context("failed to persist pending checkpoint to redis")?;
                Ok(usize::try_from(count).ok())
            }
            CheckpointStorage::InMemory { pending, .. } => {
                let mut pending = pending.write().await;
                let checkpoints = pending.entry(checkpoint.chain).or_default();
                match checkpoints.get(&checkpoint.block_height) {
                    Some(existing) if existing.digest() != checkpoint.digest() => return Ok(None),
                    Some(_) => {}
                    None => {
                        checkpoints.insert(checkpoint.block_height, checkpoint.clone());
                    }
                }
                #[cfg(test)]
                if self.take_injected_persist_pending_failure() {
                    anyhow::bail!("injected persist_pending failure");
                }
                Ok(Some(checkpoints.len()))
            }
            #[cfg(test)]
            CheckpointStorage::Failing => {
                anyhow::bail!("failing storage")
            }
        }
    }

    /// Load unconfirmed checkpoints ordered by block height.
    pub async fn load_pending(&self, chain: Chain) -> anyhow::Result<Vec<Checkpoint>> {
        #[cfg(test)]
        if self.take_injected_load_pending_failure() {
            anyhow::bail!("injected load_pending failure");
        }
        match self {
            CheckpointStorage::Redis(pool, _) => {
                let mut conn = pool.get().await.context("failed to get redis connection")?;
                let values: HashMap<String, Vec<u8>> = conn
                    .hgetall(self.pending_checkpoint_key(chain))
                    .await
                    .context("failed to load pending checkpoints from redis")?;
                let mut checkpoints = values
                    .into_values()
                    .map(|value| {
                        decode_checkpoint(&value)
                            .context("failed to deserialize pending checkpoint")
                    })
                    .collect::<anyhow::Result<Vec<Checkpoint>>>()?;
                checkpoints.sort_by_key(|checkpoint| checkpoint.block_height);
                Ok(checkpoints)
            }
            CheckpointStorage::InMemory { pending, .. } => Ok(pending
                .read()
                .await
                .get(&chain)
                .map(|checkpoints| checkpoints.values().cloned().collect())
                .unwrap_or_default()),
            #[cfg(test)]
            CheckpointStorage::Failing => {
                anyhow::bail!("failing storage")
            }
        }
    }

    /// Promote the durable pending checkpoint identified by its digest, or confirm
    /// it if already the latest checkpoint.
    /// Returns `Some(remaining_pending_count)` if confirmed, or `None` if not found.
    pub async fn promote_pending(
        &self,
        chain: Chain,
        digest: [u8; 32],
    ) -> anyhow::Result<Option<usize>> {
        match self {
            CheckpointStorage::Redis(pool, _) => {
                let mut conn = pool.get().await.context("failed to get redis connection")?;
                // Atomically promotes a pending checkpoint to canonical latest and trims
                // obsolete pending entries, or falls back to checking the existing latest:
                // 1. Looks up `height` from the digest index (`KEYS[2]`) and fetches the `pending` body.
                // 2. If present in pending:
                //    - Overwrites canonical latest (`KEYS[3]`).
                //    - Scans `KEYS[2]` and trims all entries with `height <= num` from both
                //      the pending hash (`KEYS[1]`) and the index hash (`KEYS[2]`).
                //    - Returns `{ true, remaining_count, false }`.
                // 3. If absent from pending:
                //    - Returns `{ false, remaining_count, latest_body }` so caller can verify
                //      if the checkpoint was already promoted.
                const PROMOTE: &str = r#"
                    local height = redis.call('HGET', KEYS[2], ARGV[1])
                    local pending = height and redis.call('HGET', KEYS[1], height)
                    if pending then
                        redis.call('SET', KEYS[3], pending)
                        local num = tonumber(height)
                        local index = redis.call('HGETALL', KEYS[2])
                        for i = 1, #index, 2 do
                            if tonumber(index[i+1]) <= num then
                                redis.call('HDEL', KEYS[1], index[i+1])
                                redis.call('HDEL', KEYS[2], index[i])
                            end
                        end
                        return { true, redis.call('HLEN', KEYS[1]), false }
                    end
                    return { false, redis.call('HLEN', KEYS[1]), redis.call('GET', KEYS[3]) }
                "#;
                let (promoted, remaining, maybe_latest): (bool, usize, Option<Vec<u8>>) =
                    redis::Script::new(PROMOTE)
                        .key(self.pending_checkpoint_key(chain))
                        .key(self.pending_digest_key(chain))
                        .key(self.checkpoint_key(chain))
                        .arg(hex::encode(digest))
                        .invoke_async(&mut conn)
                        .await
                        .context("failed to promote pending checkpoint")?;

                if promoted {
                    return Ok(Some(remaining));
                }

                let is_confirmed = maybe_latest
                    .map(|bytes| decode_checkpoint(&bytes))
                    .transpose()
                    .context("failed to deserialize latest checkpoint")?
                    .is_some_and(|cp| cp.digest() == digest);

                Ok(is_confirmed.then_some(remaining))
            }
            CheckpointStorage::InMemory {
                latest, pending, ..
            } => {
                let mut pending = pending.write().await;
                let checkpoints = pending.entry(chain).or_default();

                if let Some((&height, _)) = checkpoints.iter().find(|(_, cp)| cp.digest() == digest)
                {
                    // Lock before any change: a caller's `select!` can drop this at an await.
                    let mut latest = latest.write().await;
                    let promoted = checkpoints.remove(&height).unwrap();
                    checkpoints.retain(|h, _| *h > height);
                    let remaining = checkpoints.len();
                    drop(pending);

                    latest.insert(chain, promoted);
                    return Ok(Some(remaining));
                }

                let remaining = checkpoints.len();
                drop(pending);

                let is_confirmed = latest
                    .read()
                    .await
                    .get(&chain)
                    .is_some_and(|cp| cp.digest() == digest);

                Ok(is_confirmed.then_some(remaining))
            }
            #[cfg(test)]
            CheckpointStorage::Failing => anyhow::bail!("failing storage"),
        }
    }

    /// Replace the confirmed checkpoint and discard obsolete pending checkpoints.
    pub async fn reset_to_latest(&self, checkpoint: &Checkpoint) -> anyhow::Result<()> {
        let value =
            encode_checkpoint(checkpoint).context("failed to serialize checkpoint persistence")?;
        match self {
            CheckpointStorage::Redis(pool, _) => {
                let mut conn = pool.get().await.context("failed to get redis connection")?;
                // Atomically replaces the canonical latest checkpoint with the consensus
                // checkpoint and wipes both pending storage hashes, clearing diverged history.
                const RESET: &str = r#"
                    redis.call('SET', KEYS[1], ARGV[1])
                    redis.call('UNLINK', KEYS[2])
                    redis.call('UNLINK', KEYS[3])
                "#;
                let _: () = redis::Script::new(RESET)
                    .key(self.checkpoint_key(checkpoint.chain))
                    .key(self.pending_checkpoint_key(checkpoint.chain))
                    .key(self.pending_digest_key(checkpoint.chain))
                    .arg(value)
                    .invoke_async(&mut conn)
                    .await
                    .context("failed to reset checkpoint state")?;
            }
            CheckpointStorage::InMemory {
                latest, pending, ..
            } => {
                pending.write().await.remove(&checkpoint.chain);
                latest
                    .write()
                    .await
                    .insert(checkpoint.chain, checkpoint.clone());
            }
            #[cfg(test)]
            CheckpointStorage::Failing => anyhow::bail!("failing storage"),
        }
        Ok(())
    }

    /// Returns the number of pending checkpoints for `chain`.
    pub async fn pending_count(&self, chain: Chain) -> anyhow::Result<usize> {
        match self {
            CheckpointStorage::Redis(pool, _) => {
                let mut conn = pool.get().await.context("failed to get redis connection")?;
                let count: usize = conn
                    .hlen(self.pending_checkpoint_key(chain))
                    .await
                    .context("failed to get pending checkpoint count from redis")?;
                Ok(count)
            }
            CheckpointStorage::InMemory { pending, .. } => Ok(pending
                .read()
                .await
                .get(&chain)
                .map(|p| p.len())
                .unwrap_or(0)),
            #[cfg(test)]
            CheckpointStorage::Failing => anyhow::bail!("failing storage"),
        }
    }

    /// Returns the newest pending checkpoint or the latest confirmed checkpoint.
    pub async fn latest(&self, chain: Chain) -> anyhow::Result<Option<Checkpoint>> {
        match self {
            CheckpointStorage::Redis(pool, _) => {
                let mut conn = pool.get().await.context("failed to get redis connection")?;
                // Redis Hashes (`HSET`) store unordered key-value pairs (block_height -> checkpoint body).
                // Redis does not support ordering or range queries on hash keys.
                // Because the pending checkpoint set is strictly bounded by MAX_PENDING_CHECKPOINTS,
                // walking the entire list of pending entries in Lua via `HGETALL` is effectively O(1).
                // This linear scan is instantaneous (< 1 microsecond) and avoids the operational complexity
                // and dual-write maintenance of an auxiliary Redis Sorted Set (ZSET).
                const LATEST: &str = r#"
                    local entries = redis.call('HGETALL', KEYS[1])
                    local max_height = -1
                    local newest_body = nil
                    for i = 1, #entries, 2 do
                        local height = tonumber(entries[i])
                        if height and height > max_height then
                            max_height = height
                            newest_body = entries[i+1]
                        end
                    end
                    if newest_body then
                        return newest_body
                    end
                    return redis.call('GET', KEYS[2])
                "#;
                let body: Option<Vec<u8>> = redis::Script::new(LATEST)
                    .key(self.pending_checkpoint_key(chain))
                    .key(self.checkpoint_key(chain))
                    .invoke_async(&mut conn)
                    .await
                    .context("failed to load latest or newest pending checkpoint from redis")?;
                let Some(body) = body else {
                    return Ok(None);
                };
                let checkpoint =
                    decode_checkpoint(&body).context("failed to deserialize checkpoint")?;
                Ok(Some(checkpoint))
            }
            CheckpointStorage::InMemory {
                latest, pending, ..
            } => {
                let newest_pending = pending
                    .read()
                    .await
                    .get(&chain)
                    .and_then(|checkpoints| checkpoints.values().next_back().cloned());
                let confirmed = latest.read().await.get(&chain).cloned();
                Ok(match (newest_pending, confirmed) {
                    (Some(p), Some(c)) => Some(if p.block_height >= c.block_height {
                        p
                    } else {
                        c
                    }),
                    (p, c) => p.or(c),
                })
            }
            #[cfg(test)]
            CheckpointStorage::Failing => anyhow::bail!("failing storage"),
        }
    }

    /// Returns whether a pending or confirmed checkpoint exists for `chain`,
    /// without reading its body. Mirrors [`Self::latest`]'s key selection, so it
    /// answers `true` whenever `latest` would return a body, and may also answer
    /// `true` for stored state `latest` cannot read back.
    pub async fn has_checkpoint(&self, chain: Chain) -> anyhow::Result<bool> {
        match self {
            CheckpointStorage::Redis(pool, _) => {
                let mut conn = pool.get().await.context("failed to get redis connection")?;
                // An empty hash does not exist in Redis, so these two keys cover
                // exactly the pending-or-confirmed states `latest` looks at.
                let found: usize = conn
                    .exists((
                        self.pending_checkpoint_key(chain),
                        self.checkpoint_key(chain),
                    ))
                    .await
                    .context("failed to check for a stored checkpoint in redis")?;
                Ok(found > 0)
            }
            CheckpointStorage::InMemory {
                latest, pending, ..
            } => {
                let has_pending = pending
                    .read()
                    .await
                    .get(&chain)
                    .is_some_and(|checkpoints| !checkpoints.is_empty());
                Ok(has_pending || latest.read().await.contains_key(&chain))
            }
            #[cfg(test)]
            CheckpointStorage::Failing => anyhow::bail!("failing storage"),
        }
    }

    /// Finds a checkpoint by digest, searching durable latest and pending storage.
    pub async fn find(&self, chain: Chain, digest: [u8; 32]) -> anyhow::Result<Option<Checkpoint>> {
        match self {
            CheckpointStorage::Redis(pool, _) => {
                let mut conn = pool.get().await.context("failed to get redis connection")?;
                // Resolves a checkpoint by digest across pending and latest storage:
                // - Checks the digest index (`KEYS[2]`); if present in pending, returns `{ true, pending_body }`.
                // - Otherwise returns `{ false, latest_body }` for latest checkpoint comparison.
                const FIND: &str = r#"
                    local height = redis.call('HGET', KEYS[2], ARGV[1])
                    local pending = height and redis.call('HGET', KEYS[1], height)
                    if pending then
                        return { true, pending }
                    end
                    return { false, redis.call('GET', KEYS[3]) }
                "#;
                let (is_pending, maybe_body): (bool, Option<Vec<u8>>) = redis::Script::new(FIND)
                    .key(self.pending_checkpoint_key(chain))
                    .key(self.pending_digest_key(chain))
                    .key(self.checkpoint_key(chain))
                    .arg(hex::encode(digest))
                    .invoke_async(&mut conn)
                    .await
                    .context("failed to find checkpoint by digest")?;
                let Some(body) = maybe_body else {
                    return Ok(None);
                };
                let checkpoint =
                    decode_checkpoint(&body).context("failed to deserialize checkpoint")?;
                if is_pending || checkpoint.digest() == digest {
                    Ok(Some(checkpoint))
                } else {
                    Ok(None)
                }
            }
            CheckpointStorage::InMemory {
                latest, pending, ..
            } => {
                if let Some(cp) = pending.read().await.get(&chain).and_then(|checkpoints| {
                    checkpoints
                        .values()
                        .find(|cp| cp.digest() == digest)
                        .cloned()
                }) {
                    return Ok(Some(cp));
                }
                let confirmed = latest.read().await.get(&chain).cloned();
                Ok(confirmed.filter(|cp| cp.digest() == digest))
            }
            #[cfg(test)]
            CheckpointStorage::Failing => anyhow::bail!("failing storage"),
        }
    }

    pub async fn load_latest(&self, chain: Chain) -> anyhow::Result<Option<Checkpoint>> {
        match self {
            CheckpointStorage::Redis(pool, _) => {
                let mut conn = pool.get().await.context("failed to get redis connection")?;
                let value: Option<Vec<u8>> = conn
                    .get(self.checkpoint_key(chain))
                    .await
                    .context("failed to get checkpoint from redis")?;
                let Some(v) = value else {
                    return Ok(None);
                };
                let checkpoint: Checkpoint =
                    decode_checkpoint(&v).context("failed to deserialize checkpoint")?;
                Ok(Some(checkpoint))
            }
            CheckpointStorage::InMemory { latest, .. } => {
                Ok(latest.read().await.get(&chain).cloned())
            }
            #[cfg(test)]
            CheckpointStorage::Failing => anyhow::bail!("failing storage"),
        }
    }
}

/// A body that cannot be read counts as missing, so that a peer's copy replaces it.
fn read_checkpoint(chain: Chain, body: &[u8]) -> Option<Checkpoint> {
    decode_checkpoint(body)
        .inspect_err(|err| tracing::error!(%chain, ?err, "skipping unreadable checkpoint"))
        .ok()
}

/// A checkpoint's field in `stored`. It has the height, so a rebase deletes without decoding.
fn stored_field(checkpoint: &Checkpoint) -> String {
    format!(
        "{}:{}",
        checkpoint.block_height,
        hex::encode(checkpoint.digest())
    )
}

/// The height of a field in `stored`.
fn field_height(field: &str) -> Option<u64> {
    field.split(':').next()?.parse().ok()
}

/// The base with its reset count, and every stored checkpoint by height and digest.
type InMemoryCheckpoints = (
    Option<(u64, Checkpoint)>,
    BTreeMap<(u64, [u8; 32]), Checkpoint>,
);

/// In-memory records, by request and leg.
#[derive(Debug, Default)]
pub struct InMemoryLocalStorage {
    signatures: RwLock<HashMap<Chain, LocalRecords>>,
    delay_decisions: RwLock<DecisionRecords>,
    #[cfg(test)]
    delay_writes: std::sync::atomic::AtomicUsize,
}

type LocalRecords = HashMap<(SignId, Leg), SignStatus>;

/// The byte after the request id in a record's field, so the values are part of the format.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Leg {
    First = 0,
    Attestation = 1,
}

const LEGS: [Leg; 2] = [Leg::First, Leg::Attestation];

/// The leg a record belongs to, so an attestation never replaces the first leg's signature.
fn leg(status: &SignStatus) -> Leg {
    match status {
        SignStatus::Bidirectional(BidirectionalProgress::Final { .. }) => Leg::Attestation,
        _ => Leg::First,
    }
}

fn delay_decisions_key(account_id: &AccountId) -> String {
    format!("{account_id}:response-sli:v1")
}

fn local_field(id: SignId, leg: Leg) -> Vec<u8> {
    [id.request_id.as_slice(), &[leg as u8]].concat()
}

fn encode_local(status: &SignStatus) -> anyhow::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    ciborium::into_writer(status, &mut bytes).context("failed to encode local record")?;
    Ok(bytes)
}

fn decode_local(bytes: &[u8]) -> anyhow::Result<SignStatus> {
    ciborium::from_reader(bytes).context("failed to decode local record")
}

fn encode_checkpoint(checkpoint: &Checkpoint) -> anyhow::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    ciborium::into_writer(checkpoint, &mut bytes).context("failed to encode checkpoint CBOR")?;
    Ok(bytes)
}

fn decode_checkpoint(bytes: &[u8]) -> anyhow::Result<Checkpoint> {
    ciborium::from_reader(bytes).context("failed to decode checkpoint CBOR")
}

/// Per-operation counts of upcoming calls to fail.
#[cfg(test)]
#[derive(Debug, Default)]
pub struct InjectedFailures {
    load_pending: std::sync::atomic::AtomicUsize,
    persist_pending: std::sync::atomic::AtomicUsize,
}

/// Consumes one injected failure from `remaining`, if any is left.
#[cfg(test)]
fn take_injected_failure(remaining: &std::sync::atomic::AtomicUsize) -> bool {
    remaining
        .try_update(
            std::sync::atomic::Ordering::SeqCst,
            std::sync::atomic::Ordering::SeqCst,
            |remaining| remaining.checked_sub(1),
        )
        .is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures_util::FutureExt as _;
    use mpc_primitives::Chain;

    #[tokio::test]
    async fn test_in_memory_checkpoint_storage() -> anyhow::Result<()> {
        let storage = CheckpointStorage::in_memory();

        // 1. Clean storage returns None
        assert!(storage.load_latest(Chain::Solana).await?.is_none());

        // 2. Persist first checkpoint
        let cp1 = Checkpoint {
            chain: Chain::Solana,
            block_height: 10,
            pending_requests: vec![],
            legacy_digest: None,
        };
        storage.persist(&cp1).await?;

        // 3. Verify latest
        let latest = storage.load_latest(Chain::Solana).await?.unwrap();
        assert_eq!(latest.block_height, 10);

        // 4. Persist second checkpoint at higher height
        let cp2 = Checkpoint {
            chain: Chain::Solana,
            block_height: 20,
            pending_requests: vec![],
            legacy_digest: None,
        };
        storage.persist(&cp2).await?;

        // 5. Verify latest is updated
        let latest = storage.load_latest(Chain::Solana).await?.unwrap();
        assert_eq!(latest.block_height, 20);

        Ok(())
    }

    #[tokio::test]
    async fn pending_checkpoints_promote_and_reset() -> anyhow::Result<()> {
        let storage = CheckpointStorage::in_memory();
        let chain = Chain::Solana;
        let checkpoint = |block_height| Checkpoint {
            chain,
            block_height,
            pending_requests: vec![],
            legacy_digest: None,
        };

        let first = checkpoint(10);
        let second = checkpoint(20);
        storage.persist_pending(&first).await?;
        storage.persist_pending(&second).await?;
        assert_eq!(
            storage.load_pending(chain).await?,
            vec![first.clone(), second.clone()]
        );

        assert_eq!(
            storage.promote_pending(chain, first.digest()).await?,
            Some(1)
        );
        assert_eq!(storage.load_latest(chain).await?, Some(first.clone()));
        assert_eq!(storage.load_pending(chain).await?, vec![second.clone()]);
        assert_eq!(storage.latest(chain).await?, Some(second));
        assert_eq!(storage.find(chain, first.digest()).await?, Some(first));

        let replacement = checkpoint(5);
        storage.reset_to_latest(&replacement).await?;
        assert_eq!(storage.load_latest(chain).await?, Some(replacement.clone()));
        assert_eq!(storage.latest(chain).await?, Some(replacement.clone()));
        assert_eq!(
            storage.find(chain, replacement.digest()).await?,
            Some(replacement)
        );
        assert!(storage.load_pending(chain).await?.is_empty());
        assert_eq!(storage.pending_count(chain).await?, 0);
        Ok(())
    }

    /// The supervisor confirms inside a `select!`, which can drop the promotion at any await.
    #[tokio::test]
    async fn dropped_promotion_keeps_the_checkpoint() -> anyhow::Result<()> {
        let storage = CheckpointStorage::in_memory();
        let checkpoint = Checkpoint::reset(Chain::Solana, 10);
        storage.persist_pending(&checkpoint).await?;

        let CheckpointStorage::InMemory { latest, .. } = &storage else {
            unreachable!("in_memory() builds the in-memory storage");
        };
        let reader = latest.read().await;
        let promotion = storage.promote_pending(checkpoint.chain, checkpoint.digest());
        assert!(promotion.now_or_never().is_none(), "the reader blocks it");
        drop(reader);

        assert_eq!(
            storage
                .promote_pending(checkpoint.chain, checkpoint.digest())
                .await?,
            Some(0)
        );
        Ok(())
    }

    #[tokio::test]
    async fn pending_checkpoint_rejects_conflicting_height() -> anyhow::Result<()> {
        let storage = CheckpointStorage::in_memory();
        let checkpoint = Checkpoint {
            chain: Chain::Solana,
            block_height: 10,
            pending_requests: vec![],
            legacy_digest: None,
        };
        let mut conflicting = checkpoint.clone();
        conflicting
            .pending_requests
            .push(crate::backlog::BacklogEntry::new(
                crate::backlog::mock::mock_sign_request(
                    mpc_primitives::SignId::new([1; 32]),
                    conflicting.chain,
                ),
            ));

        assert_eq!(storage.persist_pending(&checkpoint).await?, Some(1));
        assert_eq!(storage.persist_pending(&checkpoint).await?, Some(1));
        assert_eq!(storage.persist_pending(&conflicting).await?, None);
        assert!(
            storage
                .promote_pending(Chain::Solana, [99; 32])
                .await?
                .is_none()
        );
        assert_eq!(storage.load_pending(Chain::Solana).await?, vec![checkpoint]);
        Ok(())
    }

    #[test]
    fn test_checkpoint_cbor_encoding_roundtrip() {
        let checkpoint = Checkpoint {
            chain: Chain::Ethereum,
            block_height: 100,
            pending_requests: vec![],
            legacy_digest: None,
        };
        let encoded = encode_checkpoint(&checkpoint).unwrap();
        let decoded = decode_checkpoint(&encoded).unwrap();
        assert_eq!(checkpoint, decoded);
    }

    /// `promote_pending` leaves an empty map behind for a chain that has no
    /// checkpoints, so "pending is present" must not be read as "non-empty".
    /// The Redis arm is covered in integration-tests/tests/cases/store.rs.
    #[tokio::test]
    async fn has_checkpoint_ignores_an_empty_pending_map() -> anyhow::Result<()> {
        let chain = Chain::Solana;
        let storage = CheckpointStorage::in_memory();
        storage.promote_pending(chain, [0u8; 32]).await?;

        assert!(!storage.has_checkpoint(chain).await?);
        assert!(storage.latest(chain).await?.is_none());
        Ok(())
    }
}
