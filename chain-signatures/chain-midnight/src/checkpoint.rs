//! Where the node keeps this crate's progress across restarts.

use std::time::Duration;

/// The least time between two checkpoints of one kind. The first after a start is kept at
/// once, and so is the funding wallet's after a forget or a replay from the first event.
pub(crate) const CHECKPOINT_INTERVAL: Duration = Duration::from_secs(300);
/// How long loading or keeping a checkpoint may take.
pub(crate) const CHECKPOINT_TIMEOUT: Duration = Duration::from_secs(30);

/// Keeps one opaque checkpoint across restarts. It never holds a secret.
#[async_trait::async_trait]
pub trait CheckpointStore: Send + Sync {
    async fn load(&self) -> anyhow::Result<Option<Vec<u8>>>;
    async fn save(&self, checkpoint: &[u8]) -> anyhow::Result<()>;
    async fn clear(&self) -> anyhow::Result<()>;
}
