//! One writer loads decisions and coalesces changes by leg. A timer never wakes it
//! unless the leg actually becomes delayed.
use std::collections::HashSet;
use std::sync::Arc;
use std::time::Duration;

use enum_map::EnumMap;
use mpc_primitives::{Chain, RequestKind};
use serde::Serialize;
use tokio::sync::{Notify, oneshot};
use tokio::task::JoinHandle;

use crate::backlog::Backlog;
use crate::storage::checkpoint_storage::{CheckpointStorage, DecisionRecords};

use super::{DelayMonitor, Leg, Recovery, Remembered, State};

const RETRY_INTERVAL: Duration = Duration::from_secs(5);
const STORAGE_TIMEOUT: Duration = Duration::from_secs(5);
/// A long outage can produce many deletions for requests already gone from memory.
pub(super) const MAX_CHANGED_LEGS: usize = 8192;

#[derive(Debug, Default)]
pub(super) struct Changes {
    wake: Option<Arc<Notify>>,
    legs: HashSet<Leg>,
    rescan: bool,
}

impl Changes {
    pub(super) fn mark(&mut self, leg: Leg) {
        let Some(wake) = &self.wake else { return };
        if self.rescan {
            return;
        }
        if self.legs.is_empty() {
            wake.notify_one();
        }
        self.legs.insert(leg);
        if self.legs.len() > MAX_CHANGED_LEGS {
            self.rescan();
        }
    }

    fn rescan(&mut self) {
        self.legs.clear();
        self.rescan = true;
        if let Some(wake) = &self.wake {
            wake.notify_one();
        }
    }
}

pub(crate) struct MonitorWriter {
    stop: oneshot::Sender<()>,
    task: JoinHandle<()>,
}

impl MonitorWriter {
    /// Called once the streams have stopped.
    pub(crate) async fn shutdown(self) {
        let _ = self.stop.send(());
        if let Err(error) = self.task.await {
            tracing::warn!(%error, "response monitor writer failed");
        }
    }
}

fn encode(value: &impl Serialize) -> anyhow::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    ciborium::into_writer(value, &mut bytes)?;
    Ok(bytes)
}

fn decode(field: &[u8], mut value: &[u8]) -> anyhow::Result<(Leg, Remembered)> {
    let leg: Leg = ciborium::from_reader(field)?;
    let decision: Remembered = ciborium::from_reader(&mut value)?;
    // Only accept fields we can address again with HDEL.
    anyhow::ensure!(
        encode(&leg)? == field && value.is_empty(),
        "invalid response record"
    );
    anyhow::ensure!(
        !matches!(decision, Remembered::Superseded { .. })
            || leg.2 == RequestKind::SignBidirectional,
        "only a bidirectional first leg can be superseded"
    );
    Ok((leg, decision))
}

impl DelayMonitor {
    /// Try once before starting the streams. An unavailable store pauses only the
    /// response SLI. No queue is needed for responses that finish during the gap.
    pub(crate) async fn recover(
        backlog: Backlog,
        configured: EnumMap<Chain, bool>,
    ) -> (Self, MonitorWriter) {
        let (monitor, changed) = Self::new();
        let wake = Arc::new(Notify::new());
        {
            let mut state = monitor.state.lock().unwrap();
            state.changes.wake = Some(wake.clone());
            state.recovery = Recovery::WaitingForDecisions;
            state.replaying = EnumMap::from_fn(|_| true);
        }
        let mut deadlines = tokio::spawn(Self::run(Arc::clone(&monitor.state), changed));
        let writer = monitor.clone();
        writer.load(&backlog, &configured).await;
        let (stop, mut stopped) = oneshot::channel();
        let task = tokio::spawn(async move {
            let storage = backlog.checkpoints().storage();
            let mut retry = !writer.ready();
            loop {
                tokio::select! {
                    _ = &mut stopped => break,
                    result = &mut deadlines => {
                        tracing::error!(?result, "response deadline task exited unexpectedly");
                        return;
                    }
                    _ = tokio::time::sleep(RETRY_INTERVAL), if retry => {}
                    _ = wake.notified(), if !retry => {}
                }
                if !writer.ready() {
                    // A late read can wait on a backlog lock. Shutdown can
                    // interrupt this scan, but always awaits an in-flight write.
                    tokio::select! {
                        _ = &mut stopped => break,
                        _ = writer.load(&backlog, &configured) => {}
                    }
                    if !writer.ready() {
                        continue;
                    }
                }
                retry = !writer.flush(storage, &configured).await;
            }
            deadlines.abort();
            if let Err(error) = deadlines.await
                && !error.is_cancelled()
            {
                tracing::error!(%error, "response deadline task failed");
            }
            writer.flush(storage, &configured).await;
        });
        (monitor, MonitorWriter { stop, task })
    }

    async fn load(&self, backlog: &Backlog, configured: &EnumMap<Chain, bool>) {
        let storage = backlog.checkpoints().storage();
        let read =
            async { tokio::time::timeout(STORAGE_TIMEOUT, storage.load_delay_decisions()).await? };
        let records = match read.await {
            Err(error) => {
                if let Some(count) = mpc_utils::throttle::check("response-monitor:load") {
                    tracing::warn!(count, error = %format_args!("{error:#}"), "response SLI paused until decisions are available");
                }
                return;
            }
            Ok(records) => records,
        };
        self.restore(records, configured);
        for (chain, &enabled) in configured {
            if enabled {
                self.reconcile_chain(backlog, chain).await;
            }
        }
        self.state.lock().unwrap().recovery = Recovery::Ready;
        tracing::info!("response SLI recovery completed");
    }

    fn restore(&self, records: DecisionRecords, configured: &EnumMap<Chain, bool>) {
        let mut invalid = 0;
        let mut saved = Vec::with_capacity(records.len());
        for (field, value) in records {
            match decode(&field, &value) {
                Ok(record) => saved.push(record),
                Err(_) => invalid += 1,
            }
        }
        if invalid > 0 {
            tracing::warn!(invalid, "discarding corrupt response SLI decisions");
        }
        let mut state = self.state.lock().unwrap();
        if invalid > 0 {
            state.changes.rescan();
        }
        for ((chain, id, kind), decision) in saved {
            if configured[chain] {
                // A nonce taken during the outage wins over a saved delay.
                state.remembered[chain]
                    .entry((id, kind))
                    .or_insert(decision);
            }
        }
        state.recovery = Recovery::Reconciling;
    }

    async fn flush(&self, storage: &CheckpointStorage, configured: &EnumMap<Chain, bool>) -> bool {
        let result =
            tokio::time::timeout(STORAGE_TIMEOUT, self.write_changes(storage, configured)).await;
        if let Err(error) = result.map_err(anyhow::Error::from).and_then(|r| r) {
            // The server may have applied any subset of the commands.
            self.state.lock().unwrap().changes.rescan();
            if let Some(count) = mpc_utils::throttle::check("response-monitor:save") {
                tracing::warn!(count, error = %format_args!("{error:#}"), "failed to persist response SLI decisions");
            }
            return false;
        }
        true
    }

    async fn write_changes(
        &self,
        storage: &CheckpointStorage,
        configured: &EnumMap<Chain, bool>,
    ) -> anyhow::Result<()> {
        let changes = {
            let mut state = self.state.lock().unwrap();
            if state.recovery == Recovery::WaitingForDecisions {
                return Ok(());
            }
            state.take_changes()
        };
        let mut stored = DecisionRecords::new();
        let updates = match changes {
            Some(changes) => changes,
            None => {
                // On overflow or after a partial write, wait for Redis before
                // scanning memory. An ongoing outage costs only a read attempt.
                stored = storage.load_delay_decisions().await?;
                let mut state = self.state.lock().unwrap();
                state.changes.rescan = false;
                let mut updates = Vec::new();
                for (chain, entries) in &state.remembered {
                    updates.extend(
                        entries
                            .iter()
                            .map(|(&(id, kind), &decision)| ((chain, id, kind), Some(decision))),
                    );
                }
                updates
            }
        };
        let mut batch = Vec::with_capacity(updates.len());
        for (leg, decision) in updates {
            let field = encode(&leg)?;
            let value = decision.as_ref().map(encode).transpose()?;
            if value.is_none() || stored.remove(&field) != value {
                batch.push((field, value));
            }
        }
        // An unconfigured chain has no reconciled backlog. Keep its valid decisions
        // until a startup that can determine which requests are still pending.
        batch.extend(stored.into_iter().filter_map(|(field, value)| {
            match decode(&field, &value) {
                Ok(((chain, _, _), _)) if !configured[chain] => None,
                _ => Some((field, None)),
            }
        }));
        if !batch.is_empty() {
            storage.update_delay_decisions(&batch).await?;
        }
        Ok(())
    }
}

impl State {
    /// Capture the latest value for each changed key. Further changes wake the
    /// writer again, including a deletion racing an in-flight insert.
    fn take_changes(&mut self) -> Option<Vec<(Leg, Option<Remembered>)>> {
        if self.changes.rescan {
            return None;
        }
        Some(
            self.changes
                .legs
                .drain()
                .map(|leg @ (chain, id, kind)| {
                    (leg, self.remembered[chain].get(&(id, kind)).copied())
                })
                .collect(),
        )
    }
}
