//! The Midnight integration's checkpoints, each at its own key in this node's Redis
//! namespace.

use anyhow::Context;
use deadpool_redis::Pool;
use mpc_chain_midnight::CheckpointStore;
use near_account_id::AccountId;
use redis::AsyncCommands;

use super::STORAGE_VERSION;

pub struct MidnightCheckpointStorage {
    pool: Pool,
    key: String,
}

impl MidnightCheckpointStorage {
    /// The funding wallet's DUST replay.
    pub fn dust(pool: Pool, account_id: &AccountId) -> Self {
        Self {
            pool,
            key: format!("midnight_dust_checkpoint:{STORAGE_VERSION}:{account_id}"),
        }
    }

    /// The indexer's verified finality.
    pub fn finality(pool: Pool, account_id: &AccountId) -> Self {
        Self {
            pool,
            key: format!("midnight_finality_checkpoint:{STORAGE_VERSION}:{account_id}"),
        }
    }
}

#[async_trait::async_trait]
impl CheckpointStore for MidnightCheckpointStorage {
    async fn load(&self) -> anyhow::Result<Option<Vec<u8>>> {
        let mut conn = self
            .pool
            .get()
            .await
            .context("failed to get redis connection")?;
        conn.get(&self.key)
            .await
            .with_context(|| format!("failed to load {} from redis", self.key))
    }

    async fn save(&self, checkpoint: &[u8]) -> anyhow::Result<()> {
        let mut conn = self
            .pool
            .get()
            .await
            .context("failed to get redis connection")?;
        conn.set::<_, _, ()>(&self.key, checkpoint)
            .await
            .with_context(|| format!("failed to save {} to redis", self.key))
    }

    async fn clear(&self) -> anyhow::Result<()> {
        let mut conn = self
            .pool
            .get()
            .await
            .context("failed to get redis connection")?;
        conn.del::<_, ()>(&self.key)
            .await
            .with_context(|| format!("failed to clear {} in redis", self.key))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use deadpool_redis::Runtime;

    fn unreachable_pool() -> Pool {
        // Port 1 is privileged and unused: connections are refused immediately.
        deadpool_redis::Config::from_url("redis://127.0.0.1:1/")
            .create_pool(Some(Runtime::Tokio1))
            .unwrap()
    }

    #[test]
    fn each_checkpoint_has_its_own_key() {
        // Renaming the DUST key would replay the wallet from the first event.
        let account_id = "node.near".parse().unwrap();
        let dust = MidnightCheckpointStorage::dust(unreachable_pool(), &account_id);
        let finality = MidnightCheckpointStorage::finality(unreachable_pool(), &account_id);
        assert_eq!(
            dust.key,
            format!("midnight_dust_checkpoint:{STORAGE_VERSION}:node.near")
        );
        assert_eq!(
            finality.key,
            format!("midnight_finality_checkpoint:{STORAGE_VERSION}:node.near")
        );
    }

    #[tokio::test]
    async fn an_unreachable_redis_is_an_error() {
        let storage =
            MidnightCheckpointStorage::finality(unreachable_pool(), &"node.near".parse().unwrap());

        assert!(storage.load().await.is_err());
        assert!(storage.save(b"checkpoint").await.is_err());
        assert!(storage.clear().await.is_err());
    }
}
