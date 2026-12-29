use backon::{ExponentialBuilder, Retryable};
use cait_sith::protocol::Participant;
use deadpool_redis::{Connection, Pool};
use near_sdk::AccountId;
use redis::{AsyncCommands, FromRedisValue, ToRedisArgs};
use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::{
    fmt,
    time::{Duration, Instant},
};
use tokio::sync::RwLock;
use tracing;

use super::{ARTIFACT_STORAGE_VERSION, owner_key};

/// Unspent artifact counts: owned by one node, and stored under any owner.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct StockCounts {
    pub mine: usize,
    pub generated: usize,
}

// Backoff for taking a Redis connection from the pool. A single attempt
// failed too often on a stale connection.
const REDIS_CONNECT_MIN_DELAY_MS: u64 = 100;
const REDIS_CONNECT_MAX_DELAY_SECS: u64 = 2;
const REDIS_CONNECT_MAX_TIMES: usize = 3;

#[derive(Debug, thiserror::Error)]
pub enum StorageError {
    #[error("failed to connect to redis")]
    ConnectionFailed,
    #[error("redis operation failed: {0}")]
    RedisFailed(String),
}

#[derive(Debug, Clone)]
pub struct RemoveOutdatedResult<Id> {
    pub removed: Vec<Id>,
    pub not_found: Vec<Id>,
}

impl<Id> RemoveOutdatedResult<Id> {
    pub fn new(removed: Vec<Id>, not_found: Vec<Id>) -> Self {
        Self { removed, not_found }
    }
}

/// The owner's ids for a sync request, and the subset still generating.
pub struct OwnedSnapshot<Id> {
    pub ids: Vec<Id>,
    pub generating: HashSet<Id>,
}

struct OwnedReserved<Id> {
    generating: HashSet<Id>,
    using: HashSet<Id>,
}

impl<Id> Default for RemoveOutdatedResult<Id> {
    fn default() -> Self {
        Self {
            removed: Vec::new(),
            not_found: Vec::new(),
        }
    }
}

/// Trait for protocol artifacts that can be stored in Redis.
pub trait ProtocolArtifact:
    ToRedisArgs + FromRedisValue + fmt::Debug + Send + Sync + 'static
{
    const METRIC_LABEL: &'static str;
    type Id: Copy
        + Eq
        + std::hash::Hash
        + ToRedisArgs
        + FromRedisValue
        + fmt::Display
        + fmt::Debug
        + Send
        + Sync
        + tracing::Value
        + 'static;

    fn id(&self) -> Self::Id;

    /// Original protocol participants (immutable)
    fn participants(&self) -> &[Participant];

    /// Nodes that still hold their share of the artifact
    fn holders(&self) -> Option<&[Participant]>;

    fn set_holders(&mut self, holders: Vec<Participant>);
}

/// A handle for inserting a generated artifact into storage.
/// Tracks the artifact ID in the `generating` set until insertion or drop.
pub struct ArtifactSlot<A: ProtocolArtifact> {
    id: A::Id,
    storage: ProtocolStorage<A>,
}

impl<A: ProtocolArtifact> ArtifactSlot<A> {
    pub async fn insert(&mut self, artifact: A, owner: Participant) -> bool {
        self.storage.insert(artifact, owner).await
    }
}

impl<A: ProtocolArtifact> Drop for ArtifactSlot<A> {
    fn drop(&mut self) {
        self.storage
            .remove_reserved(self.id, ReservedKind::Generating);
    }
}

pub struct ArtifactTaken<A: ProtocolArtifact> {
    pub artifact: A,
    storage: ArtifactTakenDropper<A>,
}

pub struct ArtifactTakenDropper<A: ProtocolArtifact> {
    pub id: A::Id,
    pub(crate) dropper: Option<ProtocolStorage<A>>,
}

impl<A: ProtocolArtifact> Drop for ArtifactTakenDropper<A> {
    fn drop(&mut self) {
        if let Some(storage) = self.dropper.take() {
            storage.remove_reserved(self.id, ReservedKind::Using);
        }
    }
}

impl<A: ProtocolArtifact> ArtifactTaken<A> {
    pub(crate) fn new(artifact: A, storage: ProtocolStorage<A>) -> Self {
        Self {
            storage: ArtifactTakenDropper {
                id: artifact.id(),
                dropper: Some(storage),
            },
            artifact,
        }
    }

    pub fn take(self) -> (A, ArtifactTakenDropper<A>) {
        (self.artifact, self.storage)
    }
}

/// A peeked artifact ID that is reserved in memory but still physically present in Redis.
pub struct ArtifactReservation<A: ProtocolArtifact> {
    pub id: A::Id,
    holders: Vec<Participant>,
    /// `None` after `commit()` has consumed the storage handle to suppress Drop cleanup.
    storage: Option<ProtocolStorage<A>>,
}

impl<A: ProtocolArtifact> ArtifactReservation<A> {
    pub fn holders(&self) -> &[Participant] {
        &self.holders
    }

    /// Transitions from `pending` to `using` and remove the artifact from Redis.
    /// Returns `None` on a Redis failure.
    pub async fn commit(mut self) -> Option<ArtifactTaken<A>> {
        let storage = self.storage.take()?;
        let id = self.id;
        // Because storage is `None`, dropping does nothing.
        drop(self);
        storage.commit_reserved(id).await
    }
}

impl<A: ProtocolArtifact> Drop for ArtifactReservation<A> {
    fn drop(&mut self) {
        if let Some(storage) = self.storage.take() {
            storage.remove_reserved(self.id, ReservedKind::Pending);
        }
    }
}

#[derive(Debug, Clone, Copy)]
enum ReservedKind {
    /// Artifact is being generated
    Generating,
    /// Artifact is about to be used but not removed from Redis, yet
    Pending,
    /// Artifact is in use, no longer stored in Redis
    Using,
}

/// Tracks artifact IDs that are in-flight but not yet in Redis.
/// Protected by a single `RwLock` to avoid multi-lock ordering issues.
#[derive(Debug)]
struct ReservedState<Id> {
    /// IDs currently being generated. Value is `true` if this node is the owner/proposer.
    generating: HashMap<Id, bool>,
    /// IDs taken from Redis and actively consumed by a protocol.
    /// Value is `true` if this node is the owner of the artifact.
    using: HashMap<Id, bool>,
    /// IDs peeked by this node for the posit round. The artifact is still in
    /// Redis but reserved in memory to prevent conflicts due ti concurrent
    /// tasks. This node is always the owner for pending IDs.
    pending: HashSet<Id>,
}

impl<Id: Eq + std::hash::Hash> ReservedState<Id> {
    fn new() -> Self {
        Self {
            generating: HashMap::new(),
            using: HashMap::new(),
            pending: HashSet::new(),
        }
    }

    fn contains_generating(&self, id: &Id) -> bool {
        self.generating.contains_key(id)
    }

    fn contains_reserved(&self, id: &Id) -> bool {
        self.generating.contains_key(id) || self.using.contains_key(id)
    }

    fn contains_pending_or_using(&self, id: &Id) -> bool {
        self.pending.contains(id) || self.using.contains_key(id)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Initializing;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ready {
    pub me: Participant,
}

#[derive(Debug)]
pub struct ProtocolStorage<A: ProtocolArtifact, Phase = Ready> {
    redis_pool: Pool,
    artifact_key: String,
    reserved: Arc<RwLock<ReservedState<A::Id>>>,
    owner_keys: String,
    account_id: AccountId,
    phase: Phase,
    _phantom: std::marker::PhantomData<A>,
}

impl<A: ProtocolArtifact, Phase: Clone> Clone for ProtocolStorage<A, Phase> {
    fn clone(&self) -> Self {
        Self {
            redis_pool: self.redis_pool.clone(),
            artifact_key: self.artifact_key.clone(),
            reserved: self.reserved.clone(),
            owner_keys: self.owner_keys.clone(),
            account_id: self.account_id.clone(),
            phase: self.phase.clone(),
            _phantom: std::marker::PhantomData,
        }
    }
}

impl<A: ProtocolArtifact, Phase> ProtocolStorage<A, Phase> {
    fn with_phase(pool: &Pool, account_id: &AccountId, base_prefix: &str, phase: Phase) -> Self {
        let artifact_key = format!("{base_prefix}:{ARTIFACT_STORAGE_VERSION}:{account_id}");
        let state = Arc::new(RwLock::new(ReservedState::new()));
        let owner_keys = format!("{base_prefix}_owners:{ARTIFACT_STORAGE_VERSION}:{account_id}");

        Self {
            redis_pool: pool.clone(),
            artifact_key,
            reserved: state,
            owner_keys,
            account_id: account_id.clone(),
            phase,
            _phantom: std::marker::PhantomData,
        }
    }

    fn transition<NewPhase>(&self, phase: NewPhase) -> ProtocolStorage<A, NewPhase> {
        ProtocolStorage {
            redis_pool: self.redis_pool.clone(),
            artifact_key: self.artifact_key.clone(),
            reserved: self.reserved.clone(),
            owner_keys: self.owner_keys.clone(),
            account_id: self.account_id.clone(),
            phase,
            _phantom: std::marker::PhantomData,
        }
    }

    /// Derive an uninitialized storage handle that shares the underlying Redis
    /// connection pool and in-memory reservations with this storage.
    pub fn to_initializing(&self) -> ProtocolStorage<A, Initializing> {
        self.transition(Initializing)
    }

    /// Transition this storage handle to a ready state with participant `me`,
    /// sharing the underlying Redis connection pool and in-memory reservations.
    pub fn to_ready(&self, me: Participant) -> ProtocolStorage<A, Ready> {
        self.transition(Ready { me })
    }
}

impl<A: ProtocolArtifact> ProtocolStorage<A, Initializing> {
    pub fn new(pool: &Pool, account_id: &AccountId, base_prefix: &str) -> Self {
        Self::with_phase(pool, account_id, base_prefix, Initializing)
    }
}

impl<A: ProtocolArtifact> ProtocolStorage<A, Ready> {
    pub fn ready(pool: &Pool, account_id: &AccountId, base_prefix: &str, me: Participant) -> Self {
        Self::with_phase(pool, account_id, base_prefix, Ready { me })
    }

    #[inline]
    pub fn me(&self) -> Participant {
        self.phase.me
    }

    pub async fn fetch_owned(&self) -> Result<Vec<A::Id>, StorageError> {
        self.fetch_owned_by(self.me()).await
    }

    /// Owned artifacts in Redis plus owned using and owned generating.
    /// This is the full set that should be advertised during state sync to prevent
    /// peers from pruning artifacts that are still actively in use.
    pub async fn fetch_owned_with_reserved(&self) -> Result<Vec<A::Id>, StorageError> {
        Ok(self.fetch_owned_snapshot().await?.ids)
    }

    /// The ids to advertise during state sync, and those of them still generating.
    pub async fn fetch_owned_snapshot(&self) -> Result<OwnedSnapshot<A::Id>, StorageError> {
        // Reservations are read before and after Redis, so an artifact moving between
        // memory and Redis meanwhile is in one of the three reads.
        let before = self.owned_reserved().await;
        let stored = self.fetch_owned().await?;
        let after = self.owned_reserved().await;
        let generating = &before.generating | &after.generating;
        let ids: HashSet<A::Id> = stored
            .into_iter()
            .chain(generating.iter().copied())
            .chain(before.using)
            .chain(after.using)
            .collect();
        Ok(OwnedSnapshot {
            ids: ids.into_iter().collect(),
            generating,
        })
    }

    async fn owned_reserved(&self) -> OwnedReserved<A::Id> {
        let state = self.reserved.read().await;
        let mine = |map: &HashMap<A::Id, bool>| {
            map.iter()
                .filter_map(|(&id, &mine)| mine.then_some(id))
                .collect()
        };
        OwnedReserved {
            generating: mine(&state.generating),
            using: mine(&state.using),
        }
    }

    /// Create a slot for generating an artifact with the given ID.
    /// Tracks the ID in the `generating` set until the slot is inserted or dropped.
    /// Returns `None` if the ID is already generating or in use.
    pub async fn create_slot(&self, id: A::Id, owner: Participant) -> Option<ArtifactSlot<A>> {
        {
            let mut state = self.reserved.write().await;
            if state.using.contains_key(&id) {
                tracing::error!(id, "cannot create slot: artifact is currently in use");
                return None;
            }
            if state.contains_generating(&id) {
                tracing::error!(
                    id,
                    "cannot create slot: artifact is already being generated"
                );
                return None;
            }
            let me = self.me();
            state.generating.insert(id, owner == me);
        }
        Some(ArtifactSlot {
            id,
            storage: self.clone(),
        })
    }

    pub async fn take(&self, id: A::Id, owner: Participant) -> Option<ArtifactTaken<A>> {
        const SCRIPT: &str = r#"
            local artifact_key = KEYS[1]
            local owner_key = KEYS[2]
            local artifact_id = ARGV[1]

            if redis.call("SREM", owner_key, artifact_id) == 0 then
                return {err = "WARN artifact " .. artifact_id .. " is not owned by this owner"}
            end

            local artifact = redis.call("HGET", artifact_key, artifact_id)
            if not artifact then
                return {err = "WARN artifact " .. artifact_id .. " not found"}
            end
            redis.call("HDEL", artifact_key, artifact_id)

            -- Read and delete the holders set
            local holders_key = artifact_key .. ':holders:' .. artifact_id
            local holders = redis.call("SMEMBERS", holders_key)
            redis.call("UNLINK", holders_key)

            return {artifact, holders}
        "#;

        let start = Instant::now();
        let mine = owner == self.me();
        if self.reserved.write().await.using.insert(id, mine).is_some() {
            tracing::warn!(id, "taking artifact that is already in use");
            return None;
        }

        let Some(mut conn) = self.connect().await else {
            tracing::warn!(id, "failed to take artifact: connection failed");
            self.reserved.write().await.using.remove(&id);
            return None;
        };
        let result: Result<(A, Vec<u32>), _> = redis::Script::new(SCRIPT)
            .key(&self.artifact_key)
            .key(owner_key(&self.owner_keys, owner))
            .arg(id)
            .invoke_async(&mut conn)
            .await;

        let elapsed = start.elapsed();
        crate::metrics::storage::REDIS_LATENCY
            .with_label_values(&[A::METRIC_LABEL, "take"])
            .observe(elapsed.as_millis() as f64);

        match result {
            Ok((mut artifact, holders)) => {
                let holders = holders.into_iter().map(Participant::from).collect();
                artifact.set_holders(holders);
                tracing::info!(id, ?elapsed, "took artifact");
                Some(ArtifactTaken::new(artifact, self.clone()))
            }
            Err(err) => {
                self.reserved.write().await.using.remove(&id);
                tracing::warn!(id, ?err, ?elapsed, "failed to take artifact");
                None
            }
        }
    }

    /// Peek the oldest available artifact owned by this node and reserve it in memory.
    ///
    /// The returned `ArtifactReservation` holds the artifact ID in `pending` until
    /// dropped (releases the reservation) or committed (transitions to `using` and
    /// deletes the artifact from Redis).
    ///
    /// Callers can inspect the artifact's original participants via `.holders()` and
    /// actually consume it when generation starts, or just drop it to release the
    /// reservation without touching Redis.
    ///
    /// `local_excluded` lets the caller skip IDs that were already tried (and found
    /// unsuitable) within the current organizing round.
    ///
    /// For Redis, this is a read-only operation.
    pub async fn peek_mine(&self, local_excluded: &[A::Id]) -> Option<ArtifactReservation<A>> {
        const SCRIPT: &str = r#"
            local artifact_key = KEYS[1]
            local mine_key = KEYS[2]

            if redis.call("SCARD", mine_key) < 1 then
                return nil
            end

            -- Build exclusion lookup from caller-supplied IDs
            local excluded = {}
            for i = 1, #ARGV do
                excluded[ARGV[i]] = true
            end

            -- Fast path: sample a small random batch first before pulling entire set
            local sample = redis.call("SRANDMEMBER", mine_key, 20)
            for _, id in ipairs(sample) do
                if not excluded[id] then
                    local holders_key = artifact_key .. ':holders:' .. id
                    if redis.call("SCARD", holders_key) > 0 then
                        return {id, redis.call("SMEMBERS", holders_key)}
                    end
                end
            end

            -- Fallback if random sample was fully excluded: full scan
            local members = redis.call("SMEMBERS", mine_key)
            for _, id in ipairs(members) do
                if not excluded[id] then
                    local holders_key = artifact_key .. ':holders:' .. id
                    if redis.call("SCARD", holders_key) > 0 then
                        return {id, redis.call("SMEMBERS", holders_key)}
                    end
                end
            end
            return nil
        "#;

        let me = self.me();

        // Build exclusion list: in-memory pending + using + caller-supplied local_excluded
        let excluded: Vec<A::Id> = {
            let state = self.reserved.read().await;
            state
                .pending
                .iter()
                .chain(state.using.keys())
                .copied()
                .chain(local_excluded.iter().copied())
                .collect()
        };

        let start = Instant::now();
        let mut conn = self.connect().await?;
        let result: Result<Option<(A::Id, Vec<u32>)>, _> = redis::Script::new(SCRIPT)
            .key(&self.artifact_key)
            .key(owner_key(&self.owner_keys, me))
            .arg(excluded.as_slice())
            .invoke_async(&mut conn)
            .await;

        crate::metrics::storage::REDIS_LATENCY
            .with_label_values(&[A::METRIC_LABEL, "peek_mine"])
            .observe(start.elapsed().as_millis() as f64);

        let (id, holders_raw) = match result {
            Ok(Some(val)) => val,
            Ok(None) => return None,
            Err(err) => {
                tracing::warn!(?err, "failed to peek mine artifact from storage");
                return None;
            }
        };
        let holders: Vec<Participant> = holders_raw.into_iter().map(Participant::from).collect();

        // Atomically mark as pending in memory.
        // Retry once if another task raced us to this ID.
        // Give up on further retries and treat it the same way as "artifact unavailable".
        for _ in 0..2 {
            let mut state = self.reserved.write().await;
            if !state.contains_pending_or_using(&id) {
                state.pending.insert(id);
                return Some(ArtifactReservation {
                    id,
                    holders,
                    storage: Some(self.clone()),
                });
            }
        }

        tracing::debug!(id, "peek_mine: lost reservation race, caller should retry");
        None
    }

    /// Transitions an artifact from `pending` to `using` and takes it from Redis.
    /// Returns `None` on a Redis failure.
    pub(crate) async fn commit_reserved(&self, id: A::Id) -> Option<ArtifactTaken<A>> {
        const SCRIPT: &str = r#"
            local artifact_key = KEYS[1]
            local owner_key = KEYS[2]
            local artifact_id = ARGV[1]

            if redis.call("SREM", owner_key, artifact_id) == 0 then
                return {err = "WARN artifact " .. artifact_id .. " is not owned by this owner"}
            end

            local artifact = redis.call("HGET", artifact_key, artifact_id)
            if not artifact then
                return {err = "WARN artifact " .. artifact_id .. " not found"}
            end
            redis.call("HDEL", artifact_key, artifact_id)

            local holders_key = artifact_key .. ':holders:' .. artifact_id
            local holders = redis.call("SMEMBERS", holders_key)
            redis.call("UNLINK", holders_key)

            return {artifact, holders}
        "#;

        // Atomically transition from pending to using in memory.
        // The guard must be released before invoking Redis: failure paths
        // re-acquire `reserved` to roll `using` back, and `RwLock` is not reentrant.
        {
            let mut guard = self.reserved.write().await;
            guard.pending.remove(&id);
            guard.using.insert(id, true);
        }

        let start = Instant::now();
        let Some(mut conn) = self.connect().await else {
            tracing::warn!(id, "failed to commit reservation: connection failed");
            self.reserved.write().await.using.remove(&id);
            return None;
        };
        let result: Result<(A, Vec<u32>), _> = redis::Script::new(SCRIPT)
            .key(&self.artifact_key)
            .key(owner_key(&self.owner_keys, self.me()))
            .arg(id)
            .invoke_async(&mut conn)
            .await;

        let elapsed = start.elapsed();
        crate::metrics::storage::REDIS_LATENCY
            .with_label_values(&[A::METRIC_LABEL, "take_reserved"])
            .observe(elapsed.as_millis() as f64);

        match result {
            Ok((mut artifact, holders)) => {
                let holders = holders.into_iter().map(Participant::from).collect();
                artifact.set_holders(holders);
                tracing::info!(id, ?elapsed, "committed reservation, took artifact");
                Some(ArtifactTaken::new(artifact, self.clone()))
            }
            Err(err) => {
                self.reserved.write().await.using.remove(&id);
                tracing::warn!(id, ?err, ?elapsed, "failed to commit reservation");
                None
            }
        }
    }

    /// Batch remove a peer from holders for a set of artifact IDs, and prune
    /// artifacts that fall below the holder threshold.
    /// Assumes the given IDs are owned by this node for ownership-set cleanup.
    /// Returns (Vec<removed>, Vec<updated>)
    pub async fn remove_holder_and_prune(
        &self,
        peer: Participant,
        threshold: usize,
        ids: &[A::Id],
    ) -> Result<(Vec<A::Id>, Vec<A::Id>), StorageError> {
        if ids.is_empty() {
            return Ok((vec![], vec![]));
        }

        // Lua script expects: KEYS[1]=artifact_key, KEYS[2]=owner_key,
        // ARGV[1]=peer, ARGV[2]=threshold, ARGV[3...]=ids
        const SCRIPT: &str = r#"
            local artifact_key = KEYS[1]
            local owner_key = KEYS[2]
            local peer = ARGV[1]
            local threshold = tonumber(ARGV[2])
            local removed = {}
            local updated = {}
            for i = 3, #ARGV do
                local id = ARGV[i]
                -- Skip if not owned by me (defense against malicious/buggy peer responses)
                if redis.call('SISMEMBER', owner_key, id) == 0 then
                    -- noop: not our artifact
                else
                    local holders_key = artifact_key .. ':holders:' .. id
                    if redis.call('EXISTS', holders_key) == 0 then
                        redis.call('HDEL', artifact_key, id)
                        redis.call('SREM', owner_key, id)
                        table.insert(removed, id)
                    else
                        redis.call('SREM', holders_key, peer)
                        local count = redis.call('SCARD', holders_key)
                        if count < threshold then
                            redis.call('HDEL', artifact_key, id)
                            redis.call('UNLINK', holders_key)
                            redis.call('SREM', owner_key, id)
                            table.insert(removed, id)
                        else
                            table.insert(updated, id)
                        end
                    end
                end
            end
            return {removed, updated}
        "#;

        let Some(mut conn) = self.connect().await else {
            return Err(StorageError::ConnectionFailed);
        };
        type SyncResult<Id> = Result<(Vec<Id>, Vec<Id>), redis::RedisError>;
        let result: SyncResult<A::Id> = redis::Script::new(SCRIPT)
            .key(&self.artifact_key)
            .key(owner_key(&self.owner_keys, self.me()))
            .arg(Into::<u32>::into(peer))
            .arg(threshold as i64)
            .arg(ids)
            .invoke_async(&mut conn)
            .await;
        match result {
            Ok((removed, updated)) => Ok((removed, updated)),
            Err(err) => Err(StorageError::RedisFailed(err.to_string())),
        }
    }
}

impl<A: ProtocolArtifact, Phase> ProtocolStorage<A, Phase> {
    /// Remove an ID from the reserved state, trying synchronous lock first.
    /// Falls back to spawning an async task if the lock is contended.
    fn remove_reserved(&self, id: A::Id, kind: ReservedKind) {
        let reserved = self.reserved.clone();
        if let Ok(mut state) = reserved.try_write() {
            match kind {
                ReservedKind::Generating => state.generating.remove(&id),
                ReservedKind::Using => state.using.remove(&id),
                ReservedKind::Pending => {
                    state.pending.remove(&id);
                    None
                }
            };
            return;
        }
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn(async move {
                let mut state = reserved.write().await;
                match kind {
                    ReservedKind::Generating => state.generating.remove(&id),
                    ReservedKind::Using => state.using.remove(&id),
                    ReservedKind::Pending => {
                        state.pending.remove(&id);
                        None
                    }
                };
            });
        } else {
            tracing::warn!(
                id,
                ?kind,
                "dropped with contended lock outside tokio runtime; id may remain reserved"
            );
        }
    }

    /// Returns a backoff builder for retrying Redis connections.
    fn connect_backoff() -> ExponentialBuilder {
        ExponentialBuilder::default()
            .with_min_delay(Duration::from_millis(REDIS_CONNECT_MIN_DELAY_MS))
            .with_max_delay(Duration::from_secs(REDIS_CONNECT_MAX_DELAY_SECS))
            .with_max_times(REDIS_CONNECT_MAX_TIMES)
    }

    async fn connect(&self) -> Option<Connection> {
        let mut attempt = 0;
        let op = || self.redis_pool.get();
        op.retry(&Self::connect_backoff())
            .notify(move |err: &deadpool_redis::PoolError, sleep: Duration| {
                attempt += 1;
                tracing::warn!(attempt, ?err, retry_in = ?sleep, "failed to connect to redis");
            })
            .await
            .ok()
    }

    pub async fn fetch_owned_by(&self, owner: Participant) -> Result<Vec<A::Id>, StorageError> {
        let Some(mut conn) = self.connect().await else {
            return Err(StorageError::ConnectionFailed);
        };

        let owned: Vec<A::Id> = conn
            .smembers(owner_key(&self.owner_keys, owner))
            .await
            .map_err(|err| {
                tracing::warn!(?err, "failed to fetch my owned artifacts");
                StorageError::RedisFailed(err.to_string())
            })?;

        Ok(owned)
    }

    /// Check if an artifact is currently being generated (mine or peer).
    pub async fn contains_generating(&self, id: A::Id) -> bool {
        self.reserved.read().await.contains_generating(&id)
    }

    pub async fn contains_reserved(&self, id: A::Id) -> bool {
        self.reserved.read().await.contains_reserved(&id)
    }

    pub async fn remove_outdated(
        &self,
        owner: Participant,
        owner_shares: &[A::Id],
    ) -> Result<RemoveOutdatedResult<A::Id>, StorageError> {
        const SCRIPT: &str = r#"
            local artifact_key = KEYS[1]
            local owner_key = KEYS[2]

            -- convert the list of ids to a table for easy lookup
            local owner_shares = {}
            for _, value in ipairs(ARGV) do
                owner_shares[value] = true
            end

            -- find all shares that the owner no longer tracks
            local outdated = {}
            local our_shares = redis.call("SMEMBERS", owner_key)
            for _, id in ipairs(our_shares) do
                if not owner_shares[id] then
                    table.insert(outdated, id)
                end

                -- remove the outdated shares from our node if we have too many
                -- already to be able to process them in one go.
                if #outdated >= 4096 then
                    redis.call("SREM", owner_key, unpack(outdated))
                    redis.call("HDEL", artifact_key, unpack(outdated))
                    -- also delete holders sets for each outdated artifact
                    for _, oid in ipairs(outdated) do
                        redis.call("UNLINK", artifact_key .. ':holders:' .. oid)
                    end
                    -- clear the outdated list for the next batch
                    outdated = {}
                end
            end

            -- remove the remaining outdated shares from our node
            if #outdated > 0 then
                redis.call("SREM", owner_key, unpack(outdated))
                redis.call("HDEL", artifact_key, unpack(outdated))
                -- also delete holders sets for each outdated artifact
                for _, oid in ipairs(outdated) do
                    redis.call("UNLINK", artifact_key .. ':holders:' .. oid)
                end
            end

            local our_shares_check = {}
            for _, id in ipairs(our_shares) do
                our_shares_check[id] = 1
            end

            -- find shares that were shared with us but not found in our storage
            local not_found = {}
            for _, id in ipairs(ARGV) do
                local holders_key = artifact_key .. ':holders:' .. id
                local owner_has = our_shares_check[id] == 1
                local artifact_exists = redis.call("HEXISTS", artifact_key, id) == 1
                local holders_exist = redis.call("EXISTS", holders_key) == 1
                if not owner_has or not artifact_exists or not holders_exist then
                    -- only clean up the sender's own records
                    if owner_has then
                        redis.call("HDEL", artifact_key, id)
                        redis.call("SREM", owner_key, id)
                        redis.call("UNLINK", holders_key)
                    end
                    table.insert(not_found, id)
                end
            end

            -- return both outdated and not_found
            return {outdated, not_found}
        "#;

        let reserved_before: HashSet<A::Id> = {
            let state = self.reserved.read().await;
            owner_shares
                .iter()
                .copied()
                .filter(|id| state.contains_reserved(id))
                .collect()
        };
        let start = Instant::now();
        let Some(mut conn) = self.connect().await else {
            return Err(StorageError::ConnectionFailed);
        };
        type RemoveOutdatedScriptResult<T> = Result<(Vec<T>, Vec<T>), redis::RedisError>;
        let result: RemoveOutdatedScriptResult<A::Id> = redis::Script::new(SCRIPT)
            .key(&self.artifact_key)
            .key(owner_key(&self.owner_keys, owner))
            // NOTE: this encodes each entry of owner_shares as a separate ARGV[index] entry.
            .arg(owner_shares)
            .invoke_async(&mut conn)
            .await;

        let elapsed = start.elapsed();
        crate::metrics::storage::REDIS_LATENCY
            .with_label_values(&[A::METRIC_LABEL, "remove_outdated"])
            .observe(elapsed.as_millis() as f64);

        match result {
            Ok((outdated, not_found)) => {
                // Leave out ids generating or in use, before or after the script, so a
                // share stored while the script ran is not reported missing.
                let state = self.reserved.read().await;
                let not_found: Vec<_> = not_found
                    .into_iter()
                    .filter(|id| !reserved_before.contains(id) && !state.contains_reserved(id))
                    .collect();
                Ok(RemoveOutdatedResult::new(outdated, not_found))
            }
            Err(err) => {
                tracing::error!(?err, ?elapsed, "failed to remove outdated artifacts");
                Err(StorageError::RedisFailed(err.to_string()))
            }
        }
    }

    /// Delete this node's shares of artifacts that `owner` has spent, and return the ids
    /// that need no retry. An id still generating does, since its share may yet be stored.
    pub async fn remove_spent(
        &self,
        owner: Participant,
        mut ids: Vec<A::Id>,
    ) -> Result<Vec<A::Id>, StorageError> {
        const SCRIPT: &str = r#"
            local artifact_key = KEYS[1]
            local owner_key = KEYS[2]
            local removed = 0
            for _, id in ipairs(ARGV) do
                if redis.call("SREM", owner_key, id) == 1 then
                    redis.call("HDEL", artifact_key, id)
                    redis.call("UNLINK", artifact_key .. ':holders:' .. id)
                    removed = removed + 1
                end
            end
            return removed
        "#;

        // Read before the script: a share is stored before its generation ends.
        {
            let state = self.reserved.read().await;
            ids.retain(|id| !state.contains_generating(id));
        }
        if ids.is_empty() {
            return Ok(ids);
        }

        let start = Instant::now();
        let Some(mut conn) = self.connect().await else {
            return Err(StorageError::ConnectionFailed);
        };
        let removed: usize = redis::Script::new(SCRIPT)
            .key(&self.artifact_key)
            .key(owner_key(&self.owner_keys, owner))
            .arg(&ids)
            .invoke_async(&mut conn)
            .await
            .map_err(|err| StorageError::RedisFailed(err.to_string()))?;

        let elapsed = start.elapsed();
        crate::metrics::storage::REDIS_LATENCY
            .with_label_values(&[A::METRIC_LABEL, "remove_spent"])
            .observe(elapsed.as_millis() as f64);
        if removed > 0 {
            tracing::info!(
                ?owner,
                removed,
                ?elapsed,
                "deleted shares of spent artifacts"
            );
        }
        Ok(ids)
    }

    /// Insert an artifact into storage under `owner`'s ownership set.
    /// Holders must be set on the artifact before calling this; they are
    /// persisted as a dedicated Redis set for later holder-tracking.
    /// Private: callers must use `create_slot()` + `ArtifactSlot::insert()`.
    async fn insert(&self, artifact: A, owner: Participant) -> bool {
        const SCRIPT: &str = r#"
            local artifact_key = KEYS[1]
            local owner_keys = KEYS[2]
            local owner_key = KEYS[3]
            local artifact_id = ARGV[1]
            local artifact = ARGV[2]
            local num_holders = tonumber(ARGV[3])

            redis.call("SADD", owner_key, artifact_id)
            redis.call("SADD", owner_keys, owner_key)
            redis.call("HSET", artifact_key, artifact_id, artifact)

            -- Store holders in a dedicated Redis set
            local holders_key = artifact_key .. ':holders:' .. artifact_id
            redis.call("UNLINK", holders_key)
            if num_holders > 0 then
                redis.call("SADD", holders_key, unpack(ARGV, 4, 3 + num_holders))
            end
        "#;

        let start = Instant::now();
        let id = artifact.id();

        let holders: Vec<u32> = artifact
            .holders()
            .expect("holders must be set before insert")
            .iter()
            .map(|p| Into::<u32>::into(*p))
            .collect();

        let Some(mut conn) = self.connect().await else {
            tracing::warn!(id, "failed to insert artifact: connection failed");
            return false;
        };
        let outcome = redis::Script::new(SCRIPT)
            .key(&self.artifact_key)
            .key(&self.owner_keys)
            .key(owner_key(&self.owner_keys, owner))
            .arg(id)
            .arg(&artifact)
            .arg(holders.len() as i64)
            .arg(holders.as_slice())
            .invoke_async(&mut conn)
            .await;

        let elapsed = start.elapsed();
        crate::metrics::storage::REDIS_LATENCY
            .with_label_values(&[A::METRIC_LABEL, "insert"])
            .observe(elapsed.as_millis() as f64);

        match outcome {
            Ok(()) => true,
            Err(err) => {
                tracing::warn!(id, ?err, ?elapsed, "failed to insert artifact");
                false
            }
        }
    }

    pub async fn contains(&self, id: A::Id) -> bool {
        let Some(mut conn) = self.connect().await else {
            return false;
        };
        match conn.hexists(&self.artifact_key, id).await {
            Ok(exists) => exists,
            Err(err) => {
                tracing::warn!(id, ?err, "failed to check if artifact is stored");
                false
            }
        }
    }

    pub async fn contains_by_owner(&self, id: A::Id, owner: Participant) -> bool {
        let Some(mut conn) = self.connect().await else {
            return false;
        };
        match conn.sismember(owner_key(&self.owner_keys, owner), id).await {
            Ok(exists) => exists,
            Err(err) => {
                tracing::warn!(
                    id,
                    ?owner,
                    ?err,
                    "failed to check if artifact is stored by foreign owner"
                );
                false
            }
        }
    }

    /// Check if an artifact is currently being consumed by an active protocol.
    pub async fn contains_using(&self, id: A::Id) -> bool {
        self.reserved.read().await.using.contains_key(&id)
    }

    /// Get the number of unspent artifacts that were generated by this node.
    pub async fn len_generated(&self) -> usize {
        let Some(mut conn) = self.connect().await else {
            return 0;
        };
        conn.hlen(&self.artifact_key)
            .await
            .inspect_err(|err| {
                tracing::warn!(?err, "failed to get length of generated artifacts");
            })
            .unwrap_or(0)
    }

    /// Unspent artifact counts in one round trip: owned by `owner`, and stored
    /// under any owner. Zero on a storage error, like the single counts.
    pub async fn stock_counts(&self, owner: Participant) -> StockCounts {
        let Some(mut conn) = self.connect().await else {
            return StockCounts::default();
        };
        let counts: Result<(usize, usize), _> = redis::pipe()
            .scard(owner_key(&self.owner_keys, owner))
            .hlen(&self.artifact_key)
            .query_async(&mut conn)
            .await;
        match counts {
            Ok((mine, generated)) => StockCounts { mine, generated },
            Err(err) => {
                tracing::warn!(?err, "failed to read stock counts");
                StockCounts::default()
            }
        }
    }

    /// Get the number of unspent artifacts by a specific owner.
    pub async fn len_by_owner(&self, owner: Participant) -> usize {
        let Some(mut conn) = self.connect().await else {
            return 0;
        };
        conn.scard(owner_key(&self.owner_keys, owner))
            .await
            .inspect_err(|err| {
                tracing::warn!(?err, "failed to get length of my artifacts");
            })
            .unwrap_or(0)
    }

    /// Return true when there are no generated artifacts left in storage.
    pub async fn is_empty(&self) -> bool {
        self.len_generated().await == 0
    }

    /// Clear all artifact storage, including used, reserved, and owned keys.
    /// Return true if successful, false otherwise.
    pub async fn clear(&self) -> bool {
        const SCRIPT: &str = r#"
            local artifact_key = KEYS[2]
            local owner_keys = redis.call("SMEMBERS", KEYS[1])
            local artifact_ids = redis.call("HKEYS", artifact_key)

            -- The owners registry, the artifact hash and the per-owner sets are
            -- few keys, so they can be unlinked directly.
            redis.call("UNLINK", KEYS[1], KEYS[2])
            if #owner_keys > 0 then
                redis.call("UNLINK", unpack(owner_keys))
            end

            -- Holder sets are one key per artifact. Delete them in bounded
            -- batches: unpack() of a large table fails in Redis Lua.
            local BATCH = 1024
            local batch = {}
            for _, id in ipairs(artifact_ids) do
                batch[#batch + 1] = artifact_key .. ':holders:' .. id
                if #batch >= BATCH then
                    redis.call("UNLINK", unpack(batch))
                    batch = {}
                end
            end
            if #batch > 0 then
                redis.call("UNLINK", unpack(batch))
            end
        "#;

        let start = Instant::now();
        let Some(mut conn) = self.connect().await else {
            return false;
        };
        let outcome: Option<()> = redis::Script::new(SCRIPT)
            .key(&self.owner_keys)
            .key(&self.artifact_key)
            .invoke_async(&mut conn)
            .await
            .inspect_err(|err| {
                let elapsed = start.elapsed();
                tracing::warn!(?err, ?elapsed, "failed to clear artifact storage");
            })
            .ok();

        let elapsed = start.elapsed();
        crate::metrics::storage::REDIS_LATENCY
            .with_label_values(&[A::METRIC_LABEL, "clear"])
            .observe(elapsed.as_millis() as f64);

        let mut state = self.reserved.write().await;
        state.generating.clear();
        state.using.clear();
        state.pending.clear();

        // if the outcome is None, it means the script failed or there was an error.
        outcome.is_some()
    }

    pub fn artifact_key(&self) -> &str {
        &self.artifact_key
    }

    pub fn owner_keys(&self) -> &str {
        &self.owner_keys
    }

    pub fn pool(&self) -> &Pool {
        &self.redis_pool
    }

    #[cfg(feature = "test-feature")]
    pub async fn fetch_holders(&self, id: A::Id) -> Vec<Participant> {
        use deadpool_redis::redis::AsyncCommands;
        let mut conn = self.redis_pool.get().await.unwrap();
        let holders_key = format!("{}:holders:{}", self.artifact_key, id);
        let members: Vec<u32> = conn.smembers(&holders_key).await.unwrap();
        let mut holders: Vec<Participant> = members.into_iter().map(Participant::from).collect();
        holders.sort();
        holders
    }

    #[cfg(feature = "test-feature")]
    pub async fn fetch_participants(&self, id: A::Id) -> Vec<Participant> {
        use deadpool_redis::redis::AsyncCommands;
        let mut conn = self.redis_pool.get().await.unwrap();
        let artifact: A = conn.hget(&self.artifact_key, id).await.unwrap();
        let mut participants = artifact.participants().to_vec();
        participants.sort();
        participants
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use deadpool_redis::Runtime;
    use redis::{RedisResult, RedisWrite, Value};
    use std::time::Duration;

    /// Minimal artifact so these tests do not depend on cait_sith protocol types.
    #[derive(Debug)]
    struct FakeArtifact {
        id: u64,
        participants: Vec<Participant>,
        holders: Option<Vec<Participant>>,
    }

    impl ProtocolArtifact for FakeArtifact {
        const METRIC_LABEL: &'static str = "fake";
        type Id = u64;

        fn id(&self) -> Self::Id {
            self.id
        }

        fn participants(&self) -> &[Participant] {
            &self.participants
        }

        fn holders(&self) -> Option<&[Participant]> {
            self.holders.as_deref()
        }

        fn set_holders(&mut self, holders: Vec<Participant>) {
            self.holders = Some(holders);
        }
    }

    impl ToRedisArgs for FakeArtifact {
        fn write_redis_args<W>(&self, out: &mut W)
        where
            W: ?Sized + RedisWrite,
        {
            // Decimal, so this round-trips through the `FromRedisValue` impl below.
            out.write_arg(self.id.to_string().as_bytes());
        }
    }

    impl FromRedisValue for FakeArtifact {
        fn from_redis_value(v: &Value) -> RedisResult<Self> {
            Ok(Self {
                id: u64::from_redis_value(v)?,
                participants: Vec::new(),
                holders: None,
            })
        }
    }

    /// Storage pointed at a port with nothing listening, so `connect()` always
    /// fails and every Redis-touching call takes its error path.
    fn unreachable_storage() -> ProtocolStorage<FakeArtifact> {
        // Port 1 is privileged and unused: connections are refused immediately.
        let pool = deadpool_redis::Config::from_url("redis://127.0.0.1:1/")
            .create_pool(Some(Runtime::Tokio1))
            .unwrap();
        ProtocolStorage::<FakeArtifact>::ready(
            &pool,
            &"node.near".parse().unwrap(),
            "fake",
            Participant::from(0u32),
        )
    }

    /// Regression test: `commit_reserved()` used to hold the `reserved` write guard across
    /// the Redis call, which re-acquires the same non-reentrant lock on its failure paths.
    /// A Redis failure therefore hung the task forever, wedging every other task waiting on `reserved`.
    #[tokio::test]
    async fn commit_does_not_deadlock_when_redis_is_unreachable() {
        let storage = unreachable_storage();
        let id = 42u64;
        storage.reserved.write().await.pending.insert(id);

        let reservation = ArtifactReservation {
            id,
            holders: vec![Participant::from(1u32)],
            storage: Some(storage.clone()),
        };

        let taken = tokio::time::timeout(Duration::from_secs(5), reservation.commit())
            .await
            .expect("commit() deadlocked instead of returning on redis failure");
        assert!(
            taken.is_none(),
            "commit() must fail when redis is unreachable"
        );

        // The lock is released and the bookkeeping is rolled back, so the ID is
        // neither stuck pending nor leaked as in-use.
        let state = tokio::time::timeout(Duration::from_secs(5), storage.reserved.read())
            .await
            .expect("reserved lock still held after commit()");
        assert!(!state.pending.contains(&id));
        assert!(!state.using.contains_key(&id));
    }

    #[tokio::test]
    async fn transitions_share_reserved_state() {
        let storage = unreachable_storage();
        let initializing = storage.to_initializing();

        let id = 100u64;
        storage.reserved.write().await.generating.insert(id, true);

        // Initializing derived from ready shares the same reservation state.
        let state = initializing.reserved.read().await;
        assert!(state.contains_reserved(&id));
        drop(state);

        // Re-transitioning to ready preserves identity and shares reservation state.
        let ready = initializing.to_ready(Participant::from(1u32));
        assert_eq!(ready.me(), Participant::from(1u32));
        assert!(ready.reserved.read().await.contains_reserved(&id));

        // Transitioning ready to another ready preserves shared reservations.
        let ready2 = ready.to_ready(Participant::from(2u32));
        assert_eq!(ready2.me(), Participant::from(2u32));
        assert!(ready2.reserved.read().await.contains_reserved(&id));
    }

    /// A Redis stand-in that runs `hook` before answering `command` with `reply`.
    async fn redis_with_hook(
        command: &'static str,
        reply: &'static str,
        hook: impl Fn() -> futures_util::future::BoxFuture<'static, ()> + Send + Sync + 'static,
    ) -> Pool {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("redis://{}/", listener.local_addr().unwrap());
        let hook = Arc::new(hook);
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let hook = hook.clone();
                tokio::spawn(async move {
                    let mut buf = [0u8; 1024];
                    while let Ok(n) = stream.read(&mut buf).await {
                        if n == 0 {
                            break;
                        }
                        let data = String::from_utf8_lossy(&buf[..n]).to_string();
                        let resp = if data.contains(command) {
                            hook().await;
                            reply.to_string()
                        } else if data.contains("PING") {
                            "+PONG\r\n".to_string()
                        } else {
                            "+OK\r\n".repeat(data.matches("*").count().max(1))
                        };
                        if stream.write_all(resp.as_bytes()).await.is_err() {
                            break;
                        }
                    }
                });
            }
        });
        deadpool_redis::Config::from_url(url)
            .create_pool(Some(Runtime::Tokio1))
            .unwrap()
    }

    /// A generated artifact moves from the `generating` reservation into Redis while
    /// the owned set is read; it must still be listed.
    #[tokio::test]
    async fn owned_ids_keep_an_artifact_stored_during_the_read() {
        let id = 42u64;
        let cell: Arc<std::sync::OnceLock<ProtocolStorage<FakeArtifact>>> = Arc::default();
        let hook_cell = cell.clone();
        let pool = redis_with_hook("SMEMBERS", "*0\r\n", move || {
            let storage = hook_cell.get().cloned();
            Box::pin(async move {
                // The read missed the artifact in Redis; it is stored and its slot
                // released before the reservations are read again.
                if let Some(storage) = storage {
                    storage.reserved.write().await.generating.remove(&id);
                }
            })
        })
        .await;
        let storage = ProtocolStorage::<FakeArtifact>::ready(
            &pool,
            &"node.near".parse().unwrap(),
            "fake",
            Participant::from(0u32),
        );
        storage.reserved.write().await.generating.insert(id, true);
        cell.set(storage.clone()).ok();

        let snapshot = tokio::time::timeout(Duration::from_secs(5), storage.fetch_owned_snapshot())
            .await
            .expect("fetch_owned_snapshot hung")
            .expect("fetch_owned_snapshot failed");
        assert_eq!(snapshot.ids, vec![id]);
        assert!(snapshot.generating.contains(&id));
    }

    /// A peer's share leaves the `generating` reservation for Redis while its
    /// script runs; the reply must not report it missing.
    #[tokio::test]
    async fn sync_reply_skips_an_artifact_stored_during_the_script() {
        let id = 42u64;
        let cell: Arc<std::sync::OnceLock<ProtocolStorage<FakeArtifact>>> = Arc::default();
        let hook_cell = cell.clone();
        // The script ran before the share was stored, so it reports the id not found.
        let pool = redis_with_hook("EVALSHA", "*2\r\n*0\r\n*1\r\n:42\r\n", move || {
            let storage = hook_cell.get().cloned();
            Box::pin(async move {
                if let Some(storage) = storage {
                    storage.reserved.write().await.generating.remove(&id);
                }
            })
        })
        .await;
        let storage = ProtocolStorage::<FakeArtifact>::ready(
            &pool,
            &"node.near".parse().unwrap(),
            "fake",
            Participant::from(1u32),
        );
        storage.reserved.write().await.generating.insert(id, false);
        cell.set(storage.clone()).ok();

        let result = tokio::time::timeout(
            Duration::from_secs(5),
            storage.remove_outdated(Participant::from(0u32), &[id]),
        )
        .await
        .expect("remove_outdated hung")
        .expect("remove_outdated failed");
        assert!(result.not_found.is_empty());
    }
}
