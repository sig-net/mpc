//! Tasks running for the MPC network fixture, simulating things like message
//! passing between nodes and updates to the governance smart contract.

use crate::mpc_fixture::fixture_interface::SharedOutput;
use crate::mpc_fixture::mock_chain::MockChain;
use crate::mpc_fixture::mock_stream::{MockIndexer, MockStream};
use cait_sith::protocol::Participant;
use mpc_chain_integration_core::{ChainIndexer, NoopChainTelemetry};
use mpc_keys::hpke::Ciphered;
use mpc_node::mesh::MeshState;
use mpc_node::protocol::message::{MessageOutbox, SendMessage, SignedMessage};
use mpc_node::rpc::RpcAction;
use mpc_node::stream::{StreamContext, supervisor::run_supervised};
use mpc_primitives::CheckpointDigest;
use rand::Rng;
use rand::SeedableRng;
use rand::rngs::StdRng;
use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use tokio::sync::mpsc::{Receiver, Sender};
use tokio::sync::watch;
use tokio::task::JoinHandle;

pub type MessageFilter = Box<dyn FnMut(&SendMessage) -> bool + Send>;

/// Chaos phase 1: a seeded, per-message drop decision for the mock network.
///
/// The same `seed` and the same call sequence always produce the same
/// decisions (and the same `seen`/`dropped` counters), so a failing run is
/// replayable from its seed. This is the *drop* fault only: delay, reorder,
/// duplicate and partition are documented follow-ups in
/// `doc/fuzzing-and-chaos-testing.md` and are deliberately not implemented.
///
/// `drop_percent` is validated in the constructor: values above 100 are a
/// test-fixture programmer error (not runtime input), so they panic rather
/// than silently clamp to a rate the test author did not ask for.
pub struct SeededDropFilter {
    rng: StdRng,
    drop_percent: u8,
    seen: u64,
    dropped: u64,
}

impl SeededDropFilter {
    /// Create a filter dropping approximately `drop_percent`% of messages.
    ///
    /// # Panics
    ///
    /// Panics if `drop_percent > 100` (test-fixture programmer error).
    pub fn new(seed: u64, drop_percent: u8) -> Self {
        assert!(
            drop_percent <= 100,
            "drop_percent must be <= 100, got {drop_percent}"
        );
        Self {
            rng: StdRng::seed_from_u64(seed),
            drop_percent,
            seen: 0,
            dropped: 0,
        }
    }

    /// Decide one message: `true` passes (is delivered), `false` drops it.
    pub fn decide(&mut self) -> bool {
        self.seen += 1;
        // Always draw, including at 0% and 100%, so the decision sequence for
        // a seed is defined by a single rule (`draw < drop_percent` drops)
        // rather than by special-cased edges.
        let draw: u8 = self.rng.gen_range(0..100);
        let passes = draw >= self.drop_percent;
        if !passes {
            self.dropped += 1;
        }
        passes
    }

    /// Number of decisions made so far.
    pub fn seen(&self) -> u64 {
        self.seen
    }

    /// Number of decisions that dropped the message so far.
    pub fn dropped(&self) -> u64 {
        self.dropped
    }

    /// Consume this filter into the [`MessageFilter`] closure the mock
    /// network applies at send time (`true` = pass, as in `decide`).
    pub fn into_message_filter(mut self) -> MessageFilter {
        Box::new(move |_: &SendMessage| self.decide())
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn test_mock_network(
    checkpoint_tx: watch::Sender<Option<CheckpointDigest>>,
    routing_table: HashMap<Participant, Sender<Ciphered>>,
    shared_output: &SharedOutput,
    mut outbox: MessageOutbox,
    mut rpc_rx: Receiver<RpcAction>,
    mesh: watch::Sender<MeshState>,
    sign_sk: near_crypto::SecretKey,
    mut filter: MessageFilter,
    mock_chain: Option<MockChain>,
) -> JoinHandle<()> {
    let msg_log = Arc::clone(&shared_output.msg_log);
    let rpc_actions = Arc::clone(&shared_output.rpc_actions);
    let actions_changed = Arc::clone(&shared_output.actions_changed);
    let publishes = Arc::clone(&shared_output.publishes);
    // Participant info as of network start, consulted for recipient's encryption key
    let initial_participants = mesh.borrow().active().clone();

    tokio::spawn(async move {
        tracing::debug!(target: "mock_network", "Test message executor started");
        loop {
            tokio::select! {
                Some(send_message) = outbox.intercept_outgoing_messages().recv() => {
                    let passes_filter = filter(&send_message);
                    msg_log.lock().await.observe_message(&send_message, passes_filter);
                    if !passes_filter {
                        continue;
                    }

                    // directly send out single message, no batching
                    // (might want to add MessageOutbox, too, but for now this is easier)
                    let participants = mesh.borrow().active().clone();
                    let SendMessage { message: msg, from, to, .. } = &send_message;
                    let receiver_info = participants
                        .get(to)
                        .or_else(|| initial_participants.get(to))
                        .unwrap_or_else(|| panic!("no participant info for recipient {to:?}"));
                    match SignedMessage::encrypt(
                        &[msg],
                        *from,
                        &sign_sk,
                        &receiver_info.cipher_pk,
                    ) {
                        Ok(ciphered) => {
                            if let Some(tx) = routing_table.get(to) {
                                if let Err(e) = tx.send(ciphered).await {
                                    tracing::warn!(target: "mock_network", ?e, "Failed to forward encrypted message to {to:?}");
                                }
                            } else {
                                tracing::error!(target: "mock_network", "Test setup bug: No route to participant {:?}", to);
                            }
                        }
                        Err(e) => {
                            tracing::error!(target: "mock_network", ?e, "Encryption failed");
                        }
                    }
                }

                Some(rpc) = rpc_rx.recv() => {
                    // `None` for anything that is not an action on a chain: the log is
                    // what tests count responses with, so bookkeeping must stay out of it.
                    let action_str = match &rpc {
                        RpcAction::Publish(publish_action) => {
                            publishes.fetch_add(1, Ordering::Relaxed);
                            Some(format!(
                                "RpcAction::Publish({:?})",
                                publish_action.request,
                            ))
                        },
                        RpcAction::VoteCheckpoint { checkpoint, .. } => {
                            Some(format!("RpcAction::VoteCheckpoint({checkpoint:?})"))
                        },
                        RpcAction::AbortCheckpoints(chain) => {
                            Some(format!("RpcAction::AbortCheckpoints({chain:?})"))
                        }
                    };
                    if let Some(action_str) = action_str {
                        tracing::info!(target: "mock_network", ?action_str, "Received RPC action");
                        let mut actions_log = rpc_actions.lock().await;
                        actions_log.insert(action_str);
                        drop(actions_log);
                        actions_changed.notify_one();
                    }

                    // Stand in for the contract: settle each node's own vote so the
                    // backlog base advances instead of filling the pending cap.
                    if let RpcAction::VoteCheckpoint { checkpoint, .. } = &rpc
                        && checkpoint.chain == MockIndexer::CHAIN
                    {
                        checkpoint_tx.send_if_modified(|old| {
                            if *old == Some(*checkpoint) {
                                return false;
                            }
                            *old = Some(*checkpoint);
                            true
                        });
                    }
                    if let Some(chain) = &mock_chain {
                        chain.on_rpc_publish(&rpc).await;
                    }
                }

                else => {
                    tracing::info!(target: "mock_network", "All channels closed, exiting handler loop for one node");
                    break;
                }
            }
        }
        tracing::info!(target: "mock_network", "Test mock network task exited");
    })
}

/// Supervise one chain indexer per mock stream. `make_ctx` builds a fresh
/// [`StreamContext`] per stream, so the caller decides what the streams share
/// without every dependency travelling through this signature.
pub(super) fn start_mock_stream_tasks(
    mock_streams: &[MockStream],
    make_ctx: impl Fn() -> StreamContext,
) {
    for stream in mock_streams {
        tokio::spawn(run_supervised(
            MockIndexer::from_stream(stream),
            make_ctx(),
            NoopChainTelemetry,
        ));
    }
}

#[cfg(test)]
mod tests {
    use super::SeededDropFilter;

    #[test]
    fn same_seed_replays_same_decision_sequence() {
        let mut a = SeededDropFilter::new(42, 30);
        let mut b = SeededDropFilter::new(42, 30);
        let decisions_a: Vec<bool> = (0..1000).map(|_| a.decide()).collect();
        let decisions_b: Vec<bool> = (0..1000).map(|_| b.decide()).collect();
        assert_eq!(decisions_a, decisions_b);
        assert_eq!(a.seen(), 1000);
        assert_eq!(b.seen(), 1000);
        assert_eq!(a.dropped(), b.dropped());
        assert_eq!(
            a.dropped(),
            decisions_a.iter().filter(|&&p| !p).count() as u64
        );
    }

    #[test]
    fn different_seed_gives_different_sequence() {
        let mut a = SeededDropFilter::new(42, 30);
        let mut b = SeededDropFilter::new(43, 30);
        let decisions_a: Vec<bool> = (0..1000).map(|_| a.decide()).collect();
        let decisions_b: Vec<bool> = (0..1000).map(|_| b.decide()).collect();
        assert_ne!(decisions_a, decisions_b);
    }

    #[test]
    fn zero_percent_drops_none_and_hundred_drops_all() {
        let mut none = SeededDropFilter::new(42, 0);
        assert!((0..1000).all(|_| none.decide()));
        assert_eq!(none.seen(), 1000);
        assert_eq!(none.dropped(), 0);

        let mut all = SeededDropFilter::new(42, 100);
        assert!((0..1000).all(|_| !all.decide()));
        assert_eq!(all.seen(), 1000);
        assert_eq!(all.dropped(), 1000);
    }

    #[test]
    fn counters_track_decisions() {
        let mut f = SeededDropFilter::new(7, 50);
        let mut expected_dropped = 0u64;
        for _ in 0..500 {
            if !f.decide() {
                expected_dropped += 1;
            }
        }
        assert_eq!(f.seen(), 500);
        assert_eq!(f.dropped(), expected_dropped);
    }

    #[test]
    fn exact_drop_count_for_seed_42_at_fifty_percent() {
        let mut f = SeededDropFilter::new(42, 50);
        for _ in 0..10_000 {
            f.decide();
        }
        assert_eq!(f.seen(), 10_000);
        // Pinned exact count (deterministic StdRng stream): stronger than a
        // tolerance band, and any change here means the drawing rule changed.
        assert_eq!(f.dropped(), 4962);
    }

    #[test]
    #[should_panic(expected = "drop_percent must be <= 100")]
    fn drop_percent_over_100_panics() {
        let _ = SeededDropFilter::new(42, 101);
    }
}
