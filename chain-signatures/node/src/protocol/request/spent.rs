use crate::protocol::presignature::PresignatureId;
use crate::storage::{Initializing, PresignatureStorage};

use std::collections::HashMap;
use std::num::NonZeroUsize;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use cait_sith::protocol::Participant;
use lru::LruCache;
use tokio::time::{Instant, MissedTickBehavior};

/// Flood cap per owner. When full, the owner's oldest entry goes and state sync has to
/// delete that share, so it must exceed the STARTs one owner sends within the delay.
const SPENT_SHARES_PER_OWNER: usize = 4096;

/// Pause between sweeps: short against the stock's growth, and one script per owner is cheap.
const SWEEP_INTERVAL: Duration = Duration::from_secs(1);

/// Per owner, the presignatures it has spent and when this node's share is due for deletion.
#[derive(Clone, Default)]
pub(super) struct SpentShares(
    // using std Mutex here, do not hold across .await
    Arc<Mutex<HashMap<Participant, LruCache<PresignatureId, Instant>>>>,
);

impl SpentShares {
    pub(super) fn record(&self, owner: Participant, id: PresignatureId, delay: Duration) {
        let mut spent = self.0.lock().unwrap();
        spent
            .entry(owner)
            .or_insert_with(|| LruCache::new(NonZeroUsize::new(SPENT_SHARES_PER_OWNER).unwrap()))
            .put(id, Instant::now() + delay);
    }

    /// Keep deleting shares that are still stored when they are due.
    pub(super) async fn run_sweeps(self, presignatures: PresignatureStorage<Initializing>) {
        let mut interval = tokio::time::interval(SWEEP_INTERVAL);
        interval.set_missed_tick_behavior(MissedTickBehavior::Delay);
        loop {
            interval.tick().await;
            self.sweep(&presignatures).await;
        }
    }

    /// A share still generating, or not deleted because Redis failed, stays for the next sweep.
    async fn sweep(&self, presignatures: &PresignatureStorage<Initializing>) {
        for (owner, ids) in self.due() {
            match presignatures.remove_spent(owner, ids).await {
                Ok(done) => {
                    if let Some(shares) = self.0.lock().unwrap().get_mut(&owner) {
                        for id in done {
                            shares.pop(&id);
                        }
                    }
                }
                Err(err) => {
                    if let Some(count) = mpc_utils::throttle::check("sign:spent-shares") {
                        tracing::warn!(count, ?owner, ?err, "failed to delete spent shares");
                    }
                }
            }
        }
    }

    fn due(&self) -> Vec<(Participant, Vec<PresignatureId>)> {
        let now = Instant::now();
        let spent = self.0.lock().unwrap();
        let due = spent.iter().map(|(&owner, shares)| {
            let ids = shares.iter().filter(|(_, due)| **due <= now);
            (owner, ids.map(|(&id, _)| id).collect())
        });
        due.collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::presignature::Presignature;

    #[test]
    fn an_owner_only_pushes_out_its_own_shares() {
        let (flooding, other) = (Participant::from(1), Participant::from(2));
        let spent = SpentShares::default();
        spent.record(other, 0, Duration::ZERO);
        for id in 0..=SPENT_SHARES_PER_OWNER as u64 {
            spent.record(flooding, id, Duration::ZERO);
        }
        let spent = spent.0.lock().unwrap();
        assert_eq!(spent[&flooding].len(), SPENT_SHARES_PER_OWNER);
        assert!(!spent[&flooding].contains(&0));
        assert!(spent[&other].contains(&0));
    }

    #[tokio::test]
    async fn a_failed_deletion_is_retried() {
        // Port 1 is privileged and unused: connections are refused immediately.
        let pool = deadpool_redis::Config::from_url("redis://127.0.0.1:1/")
            .create_pool(Some(deadpool_redis::Runtime::Tokio1))
            .unwrap();
        let presignatures = Presignature::storage(&pool, &"node.near".parse().unwrap());
        let owner = Participant::from(1);
        let spent = SpentShares::default();
        spent.record(owner, 7, Duration::ZERO);

        spent.sweep(&presignatures).await;
        assert!(spent.0.lock().unwrap()[&owner].contains(&7));
    }
}
