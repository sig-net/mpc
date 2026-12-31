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
        checkpoints: Arc<RwLock<HashMap<Chain, InMemoryCheckpoints>>>,
        local: Arc<InMemoryLocalStorage>,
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
            checkpoints: Arc::default(),
            local: Arc::default(),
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

#[cfg(test)]
mod tests {
    use super::*;
    use mpc_primitives::Chain;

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
}
