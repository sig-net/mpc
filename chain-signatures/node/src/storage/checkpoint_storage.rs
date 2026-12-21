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
        injected_failures: Arc<InjectedFailures>,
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
            injected_failures: Arc::default(),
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

    /// Makes the next `times` calls to `load_checkpoints` fail; in-memory storage only.
    #[cfg(test)]
    pub fn fail_next_load(&self, times: usize) {
        if let Self::InMemory {
            injected_failures, ..
        } = self
        {
            injected_failures
                .load
                .store(times, std::sync::atomic::Ordering::SeqCst);
        }
    }

    /// Makes the next `times` checkpoint writes fail: `put_checkpoint` after the write, as when
    /// the reply is lost, `rebase_checkpoints` before it; in-memory storage only.
    #[cfg(test)]
    pub fn fail_next_put(&self, times: usize) {
        if let Self::InMemory {
            injected_failures, ..
        } = self
        {
            injected_failures
                .put
                .store(times, std::sync::atomic::Ordering::SeqCst);
        }
    }

    #[cfg(test)]
    fn take_injected_load_failure(&self) -> bool {
        matches!(self, Self::InMemory { injected_failures, .. }
            if take_injected_failure(&injected_failures.load))
    }

    #[cfg(test)]
    fn take_injected_put_failure(&self) -> bool {
        matches!(self, Self::InMemory { injected_failures, .. }
            if take_injected_failure(&injected_failures.put))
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

    fn voted_key(&self, chain: Chain) -> String {
        self.key("voted", chain)
    }

    /// Where earlier versions store the checkpoints they voted for, by height.
    // TODO: delete it and `pending_digest` once every network runs a version that writes `voted`.
    fn pending_key(&self, chain: Chain) -> String {
        self.key("pending", chain)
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

    /// The base and the checkpoints voted for, in no particular order.
    pub async fn load_checkpoints(
        &self,
        chain: Chain,
    ) -> anyhow::Result<(Option<Checkpoint>, Vec<Checkpoint>)> {
        match self {
            CheckpointStorage::Redis(pool, _) => {
                let mut conn = pool.get().await.context("failed to get redis connection")?;
                type Bodies = Vec<Vec<u8>>;
                let (latest, voted, pending): (Option<Vec<u8>>, Bodies, Bodies) = redis::pipe()
                    .atomic()
                    .get(self.checkpoint_key(chain))
                    .hvals(self.voted_key(chain))
                    .hvals(self.pending_key(chain))
                    .query_async(&mut conn)
                    .await
                    .context("failed to load checkpoints")?;
                let latest = latest.as_deref().map(decode_checkpoint).transpose()?;
                let voted: anyhow::Result<_> = voted
                    .iter()
                    .chain(&pending)
                    .map(|body| decode_checkpoint(body))
                    .collect();
                Ok((latest, voted?))
            }
            CheckpointStorage::InMemory { checkpoints, .. } => {
                #[cfg(test)]
                anyhow::ensure!(!self.take_injected_load_failure(), "injected failure");
                let checkpoints = checkpoints.read().await;
                let Some((latest, voted)) = checkpoints.get(&chain) else {
                    return Ok((None, Vec::new()));
                };
                Ok((latest.clone(), voted.values().cloned().collect()))
            }
            #[cfg(test)]
            CheckpointStorage::Failing => anyhow::bail!("failing storage"),
        }
    }

    /// Stores a checkpoint before the node votes for it. Returns how many it stores at that height.
    pub async fn put_checkpoint(&self, checkpoint: &Checkpoint) -> anyhow::Result<usize> {
        let (chain, height) = (checkpoint.chain, checkpoint.block_height);
        match self {
            CheckpointStorage::Redis(pool, _) => {
                let body = encode_checkpoint(checkpoint)?;
                let mut conn = pool.get().await.context("failed to get redis connection")?;
                let key = self.voted_key(chain);
                let (fields,): (Vec<String>,) = redis::pipe()
                    .atomic()
                    .hset(&key, voted_field(checkpoint), body)
                    .ignore()
                    .hkeys(&key)
                    .query_async(&mut conn)
                    .await
                    .context("failed to store checkpoint")?;
                let prefix = format!("{height}:");
                let at_height = fields.iter().filter(|field| field.starts_with(&prefix));
                Ok(at_height.count())
            }
            CheckpointStorage::InMemory { checkpoints, .. } => {
                let mut checkpoints = checkpoints.write().await;
                let (_, voted) = checkpoints.entry(chain).or_default();
                voted.insert((height, checkpoint.digest()), checkpoint.clone());
                #[cfg(test)]
                anyhow::ensure!(!self.take_injected_put_failure(), "injected failure");
                Ok(voted.keys().filter(|(voted, _)| *voted == height).count())
            }
            #[cfg(test)]
            CheckpointStorage::Failing => anyhow::bail!("failing storage"),
        }
    }

    /// Stores a settled checkpoint as the base and deletes the voted ones at or below it.
    pub async fn rebase_checkpoints(&self, base: &Checkpoint) -> anyhow::Result<()> {
        let chain = base.chain;
        match self {
            CheckpointStorage::Redis(pool, _) => {
                let body = encode_checkpoint(base)?;
                let mut conn = pool.get().await.context("failed to get redis connection")?;
                let mut pipe = redis::pipe();
                pipe.atomic();
                pipe.set(self.checkpoint_key(chain), body).ignore();
                for key in [self.voted_key(chain), self.pending_key(chain)] {
                    let fields: Vec<String> = conn.hkeys(&key).await?;
                    for field in fields {
                        let height = field.split(':').next().and_then(|h| h.parse().ok());
                        if height.is_none_or(|height: u64| height <= base.block_height) {
                            pipe.hdel(&key, field).ignore();
                        }
                    }
                }
                pipe.query_async::<()>(&mut conn)
                    .await
                    .context("failed to store the base checkpoint")?;
            }
            CheckpointStorage::InMemory { checkpoints, .. } => {
                #[cfg(test)]
                anyhow::ensure!(!self.take_injected_put_failure(), "injected failure");
                let mut checkpoints = checkpoints.write().await;
                let (latest, voted) = checkpoints.entry(chain).or_default();
                *latest = Some(base.clone());
                voted.retain(|(height, _), _| *height > base.block_height);
            }
            #[cfg(test)]
            CheckpointStorage::Failing => anyhow::bail!("failing storage"),
        }
        Ok(())
    }
}

/// The height comes first, so a rebase can drop bodies without reading them.
fn voted_field(checkpoint: &Checkpoint) -> String {
    format!(
        "{}:{}",
        checkpoint.block_height,
        hex::encode(checkpoint.digest())
    )
}

/// The base and the voted checkpoints by height and digest.
type InMemoryCheckpoints = (Option<Checkpoint>, BTreeMap<(u64, [u8; 32]), Checkpoint>);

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
    load: std::sync::atomic::AtomicUsize,
    put: std::sync::atomic::AtomicUsize,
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
    use mpc_primitives::Chain;

    #[tokio::test]
    async fn a_rebase_drops_the_voted_checkpoints_at_or_below_the_base() -> anyhow::Result<()> {
        let storage = CheckpointStorage::in_memory();
        let chain = Chain::Solana;
        assert_eq!(storage.load_checkpoints(chain).await?, (None, vec![]));

        let [first, second, third] = [10, 20, 30].map(|height| Checkpoint::reset(chain, height));
        for checkpoint in [&first, &second, &third] {
            assert_eq!(storage.put_checkpoint(checkpoint).await?, 1);
        }
        storage.rebase_checkpoints(&second).await?;

        assert_eq!(
            storage.load_checkpoints(chain).await?,
            (Some(second), vec![third])
        );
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
}
