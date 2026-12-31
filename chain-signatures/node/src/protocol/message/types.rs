use std::collections::HashMap;

use cait_sith::protocol::{MessageData, Participant};
use serde::{Deserialize, Serialize};

use crate::protocol::posit::{PositAction, PositRejectReason};
use crate::protocol::presignature::{FullPresignatureId, PresignatureId};
use crate::protocol::triple::TripleId;
use crate::types::Epoch;
use mpc_keys::hpke;
use mpc_primitives::{RequestKind, SignId};

pub type Round = usize;

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub enum PositProtocolId {
    Triple(TripleId),
    Presignature(FullPresignatureId),
    Signature(SignId, PresignatureId, Round, #[serde(default)] RequestKind),
}

impl PositProtocolId {
    pub const fn signature(
        sign_id: SignId,
        kind: RequestKind,
        presignature_id: PresignatureId,
        round: Round,
    ) -> Self {
        Self::Signature(sign_id, presignature_id, round, kind)
    }
}

/// The message associated with positing a new protocol.
#[derive(Debug, PartialEq, Serialize, Deserialize)]
pub struct PositMessage {
    pub id: PositProtocolId,
    /// Absent from older nodes' messages.
    pub epoch: Option<Epoch>,
    pub from: Participant,
    pub action: PositAction,
}

impl PositMessage {
    pub fn data_len(&self) -> usize {
        match &self.action {
            PositAction::Propose => 0,
            PositAction::Start(participants) => {
                participants.len() * std::mem::size_of::<Participant>()
            }
            PositAction::Accept => 0,
            PositAction::RejectWithReason(_reason) => std::mem::size_of::<PositRejectReason>(),
        }
    }
}

impl From<PositMessage> for Message {
    fn from(msg: PositMessage) -> Self {
        Message::Posit(msg)
    }
}

#[derive(Serialize, Deserialize, Debug, PartialEq)]
pub struct GeneratingMessage {
    pub from: Participant,
    #[serde(with = "serde_bytes")]
    pub data: MessageData,
}

impl From<GeneratingMessage> for Message {
    fn from(msg: GeneratingMessage) -> Self {
        Message::Generating(msg)
    }
}

#[derive(Serialize, Deserialize, Debug, PartialEq)]
pub struct ResharingMessage {
    pub epoch: Epoch,
    pub from: Participant,
    /// Unique identifier for the current resharing attempt. Messages belonging to earlier
    /// attempts are discarded so nodes can safely restart readiness.
    #[serde(default)]
    pub token: u64,
    #[serde(with = "serde_bytes")]
    pub data: MessageData,
}

impl From<ResharingMessage> for Message {
    fn from(msg: ResharingMessage) -> Self {
        Message::Resharing(msg)
    }
}

// TODO: make it work alongside generating
#[derive(Serialize, Deserialize, Debug, PartialEq)]
pub struct ReadyMessage {
    pub epoch: Epoch,
    pub from: Participant,
    /// Monotonic nonce attached by the sender so repeated ready broadcasts have distinct
    /// ciphertexts/signatures and aren’t removed by the inbox idempotent filter.
    pub nonce: u64,
    /// Participant-scoped random identifier combined into a cluster-wide attempt identifier.
    #[serde(default)]
    pub token: u64,
}

impl From<ReadyMessage> for Message {
    fn from(msg: ReadyMessage) -> Self {
        Message::Ready(msg)
    }
}

#[derive(Serialize, Deserialize, Debug, PartialEq)]
pub struct TripleMessage {
    pub id: u64,
    pub epoch: Epoch,
    pub from: Participant,
    #[serde(with = "serde_bytes")]
    pub data: MessageData,
    // UNIX timestamp as seconds since the epoch
    pub timestamp: u64,
}

impl From<TripleMessage> for Message {
    fn from(msg: TripleMessage) -> Self {
        Message::Triple(msg)
    }
}

#[derive(Serialize, Deserialize, Debug, PartialEq)]
pub struct PresignatureMessage {
    pub id: u64,
    pub pair_id: TripleId,
    pub epoch: Epoch,
    pub from: Participant,
    #[serde(with = "serde_bytes")]
    pub data: MessageData,
    // UNIX timestamp as seconds since the epoch
    pub timestamp: u64,
}

impl From<PresignatureMessage> for Message {
    fn from(msg: PresignatureMessage) -> Self {
        Message::Presignature(msg)
    }
}

#[derive(Serialize, Deserialize, Debug, PartialEq)]
pub struct SignatureMessage {
    pub id: SignId,
    pub proposer: Participant,
    pub presignature_id: PresignatureId,
    pub epoch: u64,
    pub from: Participant,
    #[serde(with = "serde_bytes")]
    pub data: MessageData,
    // UNIX timestamp as seconds since the epoch
    pub timestamp: u64,
}

impl From<SignatureMessage> for Message {
    fn from(msg: SignatureMessage) -> Self {
        Message::Signature(msg)
    }
}

#[derive(Serialize, Deserialize, Debug, PartialEq)]
pub enum Message {
    Posit(PositMessage),
    Generating(GeneratingMessage),
    Resharing(ResharingMessage),
    Ready(ReadyMessage),
    Triple(TripleMessage),
    Presignature(PresignatureMessage),
    Signature(SignatureMessage),

    /// Future compatibility with other messages. If in the future, we were to add a new
    /// enum variant here, we can still deserialize the message as Unknown.
    #[serde(untagged)]
    Unknown(HashMap<String, ciborium::Value>),
}

impl Message {
    pub const fn typename(&self) -> &'static str {
        match self {
            Message::Posit(_) => "Posit",
            Message::Generating(_) => "Generating",
            Message::Resharing(_) => "Resharing",
            Message::Ready(_) => "Ready",
            Message::Triple(_) => "Triple",
            Message::Presignature(_) => "Presignature",
            Message::Signature(_) => "Signature",
            Message::Unknown(_) => "Unknown",
        }
    }

    /// The participant this message claims to come from — unverified data;
    /// the inbox checks it against the authenticated envelope sender.
    pub fn claimed_sender(&self) -> Option<Participant> {
        match self {
            Message::Posit(msg) => Some(msg.from),
            Message::Generating(msg) => Some(msg.from),
            Message::Resharing(msg) => Some(msg.from),
            Message::Ready(msg) => Some(msg.from),
            Message::Triple(msg) => Some(msg.from),
            Message::Presignature(msg) => Some(msg.from),
            Message::Signature(msg) => Some(msg.from),
            Message::Unknown(_) => None,
        }
    }

    /// The size of the message in bytes.
    pub fn size(&self) -> usize {
        match self {
            Message::Posit(proposal) => std::mem::size_of::<PositMessage>() + proposal.data_len(),
            Message::Generating(msg) => std::mem::size_of::<GeneratingMessage>() + msg.data.len(),
            Message::Resharing(msg) => std::mem::size_of::<ResharingMessage>() + msg.data.len(),
            Message::Ready(_) => std::mem::size_of::<ReadyMessage>(),
            Message::Triple(msg) => std::mem::size_of::<TripleMessage>() + msg.data.len(),
            Message::Presignature(msg) => {
                std::mem::size_of::<PresignatureMessage>() + msg.data.len()
            }
            Message::Signature(msg) => std::mem::size_of::<SignatureMessage>() + msg.data.len(),
            Message::Unknown(_msg) => usize::MAX,
        }
    }
}

#[derive(thiserror::Error, Debug)]
pub enum MessageError {
    #[error("unknown participant: {0:?}")]
    UnknownParticipant(Participant),
    #[error(transparent)]
    JsonConversion(#[from] serde_json::Error),
    #[error("cbor: {0:?}")]
    CborConversion(String),
    #[error("encryption failed: {0}")]
    Encryption(#[from] hpke::Error),
    #[error("verify failed: {0}")]
    Verification(&'static str),
    #[error("idempotent check failed")]
    Idempotent,
}
