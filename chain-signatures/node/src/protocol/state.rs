use super::contract::{ResharingContractState, primitives::Participants};
use super::triple::TripleSpawnerTask;
use crate::protocol::presignature::PresignatureSpawnerTask;
use crate::types::{KeygenProtocol, ReshareProtocol, SecretKeyShare};

use cait_sith::protocol::Participant;
use mpc_crypto::PublicKey;
use serde::{Deserialize, Serialize};
use tokio::sync::watch;

use rand::random;
use std::collections::HashMap;
use std::fmt;
use std::fmt::{Display, Formatter};
use std::time::{Duration, Instant};

/// Delay between repeats of this node's Ready broadcast while a resharing
/// waits for every participant. The repeats cover lost messages.
pub const RESHARING_READY_BROADCAST_INTERVAL: Duration = Duration::from_secs(10);

// Compile-time guards (secret-management rules 2 and 5). The keystore and
// Redis still need `Serialize` on `KeyShare`, `Triple`, `TriplePair` and
// `Presignature` (rule 5 exception), so those assert only that they cannot be
// displayed. Every other secret-bearing state must implement neither trait.
static_assertions::assert_not_impl_any!(KeyShare: std::fmt::Display);
static_assertions::assert_not_impl_any!(StartedState: std::fmt::Display, serde::Serialize);
static_assertions::assert_not_impl_any!(GeneratingState: std::fmt::Display, serde::Serialize);
static_assertions::assert_not_impl_any!(WaitingForConsensusState: std::fmt::Display, serde::Serialize);
static_assertions::assert_not_impl_any!(RunningState: std::fmt::Display, serde::Serialize);
static_assertions::assert_not_impl_any!(ResharingState: std::fmt::Display, serde::Serialize);
static_assertions::assert_not_impl_any!(ReshareRunning: std::fmt::Display, serde::Serialize);

#[derive(Clone, Serialize, Deserialize, PartialEq)]
pub struct KeyShare {
    pub epoch: u64,
    pub private_share: SecretKeyShare,
    pub public_key: PublicKey,
}

impl fmt::Debug for KeyShare {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KeyShare")
            .field("epoch", &self.epoch)
            .field("public_key", &self.public_key)
            .finish()
    }
}

#[derive(Debug)]
pub struct StartedState {
    pub key_share: Option<KeyShare>,
}

pub struct GeneratingState {
    pub me: Participant,
    pub participants: Participants,
    pub threshold: usize,
    pub protocol: KeygenProtocol,

    /// If the generating state fails to store data after generating, it gets temporarily
    /// stored here and retried later.
    pub failed_store: Option<(PublicKey, SecretKeyShare)>,
}

pub struct WaitingForConsensusState {
    pub epoch: u64,
    pub participants: Participants,
    pub threshold: usize,
    pub private_share: SecretKeyShare,
    pub public_key: PublicKey,
}

impl fmt::Debug for WaitingForConsensusState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WaitingForConsensusState")
            .field("epoch", &self.epoch)
            .field("threshold", &self.threshold)
            .field("public_key", &self.public_key)
            .field("participants", &self.participants)
            .finish()
    }
}

pub struct RunningState {
    pub epoch: u64,
    pub me: Participant,
    pub participants: Participants,
    pub threshold: usize,
    pub private_share: SecretKeyShare,
    pub public_key: PublicKey,
    pub triple_task: TripleSpawnerTask,
    pub presign_task: PresignatureSpawnerTask,
}

pub struct ResharingState {
    pub me: Participant,
    pub contract: ResharingContractState,
    pub local_private_share: Option<SecretKeyShare>,
    pub phase: ResharingPhase,
    pub ready_nonce: u64,
}

pub struct ReshareAwaiting {
    pub ready_tokens: HashMap<Participant, u64>,
    pub my_token: u64,
    /// Interval to control broadcasting readiness messages.
    // NOTE: this is an Instant for now since generating/resharing tasks are not async
    // and happen in main protocol loop. once it becomes async we can make this an interval.
    pub broadcast_interval: Instant,
}

pub struct ReshareRunning {
    pub protocol: ReshareProtocol,

    /// Participants that have sent readiness messages along with their tokens. These
    /// are retained for the duration of the resharing protocol until either completion
    /// or restart. They will be combined to form the singular token for all resharing
    /// messages.
    pub ready_tokens: HashMap<Participant, u64>,

    /// Unique identifier for the current resharing attempt. Messages that do not match
    /// this token are discarded and ignored from processing.
    pub token: u64,

    /// If the resharing state fails to store data after generating, it gets temporarily
    /// stored here and retried later.
    pub failed_store: Option<SecretKeyShare>,
    pub started_at: Instant,
    pub last_activity: Instant,
}

#[allow(clippy::large_enum_variant)]
pub enum ResharingPhase {
    Awaiting(ReshareAwaiting),
    Resharing(ReshareRunning),
}

impl ResharingPhase {
    pub fn awaiting(me: Participant) -> Self {
        let my_token = random::<u64>();
        Self::Awaiting(ReshareAwaiting {
            ready_tokens: std::iter::once((me, my_token)).collect(),
            my_token,
            // ready to broadcast immediately
            broadcast_interval: Instant::now() - RESHARING_READY_BROADCAST_INTERVAL,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResharingStatus {
    Awaiting,
    Running,
}

pub struct JoiningState {
    pub participants: Participants,
    pub public_key: PublicKey,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type")]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum NodeStatus {
    Started,
    Generating {
        participants: Vec<Participant>,
    },
    WaitingForConsensus {
        participants: Vec<Participant>,
    },
    Running {
        me: Participant,
        participants: Vec<Participant>,
        ongoing_triple_gen: usize,
        ongoing_presignature_gen: usize,
    },
    Resharing {
        old_participants: Vec<Participant>,
        new_participants: Vec<Participant>,
        phase: ResharingStatus,
    },
    Joining {
        participants: Vec<Participant>,
    },
}

#[allow(clippy::large_enum_variant)]
pub enum NodeState {
    Started(StartedState),
    Generating(GeneratingState),
    WaitingForConsensus(WaitingForConsensusState),
    Running(RunningState),
    Resharing(ResharingState),
    Joining(JoiningState),
}

impl Display for NodeState {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match *self {
            NodeState::Started(_) => write!(f, "Started"),
            NodeState::Generating(_) => write!(f, "Generating"),
            NodeState::WaitingForConsensus(_) => write!(f, "WaitingForConsensus"),
            NodeState::Running(_) => write!(f, "Running"),
            NodeState::Resharing(_) => write!(f, "Resharing"),
            NodeState::Joining(_) => write!(f, "Joining"),
        }
    }
}

pub struct Node {
    pub watcher_tx: watch::Sender<NodeStatus>,
    pub watcher: NodeStateWatcher,
    #[cfg(feature = "test-feature")]
    test_key_info_watcher_tx: watch::Sender<Option<NodeKeyInfo>>,
}

impl Default for Node {
    fn default() -> Self {
        Self::new()
    }
}

impl Node {
    pub fn new() -> Self {
        let (watcher_tx, watcher_rx) = watch::channel(NodeStatus::Started);
        #[cfg(feature = "test-feature")]
        let (test_key_info_watcher_tx, test_key_info_watcher) = watch::channel(None);
        let watcher = NodeStateWatcher {
            watcher: watcher_rx,
            #[cfg(feature = "test-feature")]
            test_key_info_watcher,
        };
        Self {
            watcher_tx,
            watcher,
            #[cfg(feature = "test-feature")]
            test_key_info_watcher_tx,
        }
    }

    pub fn watch(&self) -> NodeStateWatcher {
        self.watcher.clone()
    }

    pub async fn update_watchers(&mut self, state: &NodeState) {
        match state {
            NodeState::Started(_) => {
                let _ = self.watcher_tx.send(NodeStatus::Started);
            }
            NodeState::Generating(state) => {
                let _ = self.watcher_tx.send(NodeStatus::Generating {
                    participants: state.participants.keys_vec(),
                });
            }
            NodeState::WaitingForConsensus(state) => {
                let _ = self.watcher_tx.send(NodeStatus::WaitingForConsensus {
                    participants: state.participants.keys_vec(),
                });
            }
            NodeState::Running(state) => {
                let _ = self.watcher_tx.send(NodeStatus::Running {
                    me: state.me,
                    participants: state.participants.keys_vec(),
                    ongoing_triple_gen: state.triple_task.len_ongoing(),
                    ongoing_presignature_gen: state.presign_task.len_ongoing(),
                });
            }
            NodeState::Resharing(state) => {
                let phase = match &state.phase {
                    ResharingPhase::Awaiting(_) => ResharingStatus::Awaiting,
                    ResharingPhase::Resharing(_) => ResharingStatus::Running,
                };
                let _ = self.watcher_tx.send(NodeStatus::Resharing {
                    old_participants: state.contract.old_participants.keys_vec(),
                    new_participants: state.contract.new_participants.keys_vec(),
                    phase,
                });
            }
            NodeState::Joining(state) => {
                let _ = self.watcher_tx.send(NodeStatus::Joining {
                    participants: state.participants.keys_vec(),
                });
            }
        }

        #[cfg(feature = "test-feature")]
        let _ = self.test_key_info_watcher_tx.send(state.key_info());
    }
}

#[derive(Clone)]
pub struct NodeStateWatcher {
    watcher: watch::Receiver<NodeStatus>,
    // Note: this gives access to the private key share and should not be
    // exposed to other code outside of tests
    #[cfg(feature = "test-feature")]
    pub test_key_info_watcher: watch::Receiver<Option<NodeKeyInfo>>,
}

impl NodeStateWatcher {
    pub async fn changed(&mut self) -> Result<(), watch::error::RecvError> {
        self.watcher.changed().await
    }

    pub fn status(&self) -> NodeStatus {
        self.watcher.borrow().clone()
    }

    pub fn participants(&self) -> Vec<Participant> {
        match self.status() {
            NodeStatus::Generating { participants } => participants,
            NodeStatus::WaitingForConsensus { participants } => participants,
            NodeStatus::Running { participants, .. } => participants,
            NodeStatus::Resharing {
                new_participants, ..
            } => new_participants,
            NodeStatus::Joining { participants } => participants,
            _ => Vec::new(),
        }
    }
}

#[cfg(feature = "test-feature")]
#[derive(Clone, Serialize, Deserialize)]
pub struct NodeKeyInfo {
    pub private_share: SecretKeyShare,
    pub public_key: PublicKey,
}

#[cfg(feature = "test-feature")]
impl NodeState {
    fn key_info(&self) -> Option<NodeKeyInfo> {
        match &self {
            NodeState::Started(state) => state.key_share.as_ref().map(|stored| NodeKeyInfo {
                private_share: stored.private_share,
                public_key: stored.public_key,
            }),
            NodeState::Generating(_state) => None,
            NodeState::WaitingForConsensus(state) => Some(NodeKeyInfo {
                private_share: state.private_share,
                public_key: state.public_key,
            }),
            NodeState::Running(state) => Some(NodeKeyInfo {
                private_share: state.private_share,
                public_key: state.public_key,
            }),
            NodeState::Resharing(_state) => None,
            NodeState::Joining(_state) => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use k256::elliptic_curve::group::GroupEncoding as _;
    use mpc_primitives::ScalarExt as _;

    // 0x2a repeated 32 times: base58 = 3qbR1eZRqXUWroWKKYhbDmR3FfqTHfqSU8zZSxtANzYh
    fn secret_share() -> SecretKeyShare {
        SecretKeyShare::from_bytes([0x2a; 32]).unwrap()
    }

    fn public_key() -> PublicKey {
        PublicKey::from_bytes((&[0u8; 33]).into()).unwrap()
    }

    fn assert_secret_absent(rendered: &str, share: &SecretKeyShare) {
        assert!(
            !rendered.contains(&hex::encode(share.to_bytes())),
            "secret share appeared as hex"
        );
        assert!(
            !rendered.contains("3qbR1eZRqXUWroWKKYhbDmR3FfqTHfqSU8zZSxtANzYh"),
            "secret share appeared as base58"
        );
    }

    /// `KeyShare`'s manual `Debug` shows epoch and public key only.
    #[test]
    fn key_share_debug_omits_the_private_share() {
        let share = secret_share();
        let key_share = KeyShare {
            epoch: 7,
            private_share: share,
            public_key: public_key(),
        };

        let rendered = format!("{key_share:?}");
        assert!(
            rendered.contains("KeyShare"),
            "expected KeyShare in Debug output"
        );
        assert!(
            rendered.contains("epoch: 7"),
            "expected epoch in Debug output"
        );
        assert_secret_absent(&rendered, &share);
    }

    #[test]
    fn started_state_debug_omits_the_key_share() {
        let share = secret_share();
        let state = StartedState {
            key_share: Some(KeyShare {
                epoch: 7,
                private_share: share,
                public_key: public_key(),
            }),
        };

        let rendered = format!("{state:?}");
        assert!(
            rendered.contains("StartedState"),
            "expected StartedState in Debug output"
        );
        assert_secret_absent(&rendered, &share);
    }

    #[test]
    fn waiting_for_consensus_debug_omits_the_private_share() {
        let share = secret_share();
        let state = WaitingForConsensusState {
            epoch: 7,
            participants: Participants::default(),
            threshold: 1,
            private_share: share,
            public_key: public_key(),
        };

        let rendered = format!("{state:?}");
        assert!(
            rendered.contains("WaitingForConsensusState"),
            "expected WaitingForConsensusState in Debug output"
        );
        assert_secret_absent(&rendered, &share);
    }
}
