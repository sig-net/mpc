//! The receiving actor: decrypts, dedups, and routes incoming messages.

use super::crypto::{SignedMessage, cbor_name};
use crate::metrics::messaging::{set_channel_capacity_tx, set_inbox_count};
use crate::protocol::ProtocolState;
use crate::protocol::contract::primitives::ParticipantMap;
use crate::protocol::message::sub::{
    self, SubscribeId, SubscribeRequest, SubscribeRequestAction, SubscribeResponse, Subscriber,
};
use crate::protocol::presignature::PresignatureId;
use crate::protocol::triple::TripleId;
use crate::rpc::ContractStateWatcher;
use crate::types::Epoch;

use crate::protocol::message::types::{
    GeneratingMessage, Message, MessageError, PositProtocolId, PresignatureMessage, ReadyMessage,
    ResharingMessage, SignatureMessage, TripleMessage,
};

use cait_sith::protocol::Participant;
use mpc_keys::hpke::{self, Ciphered};
use mpc_primitives::SignId;
use near_account_id::AccountId;
use near_crypto::Signature;
use tokio::sync::mpsc;

use std::collections::HashMap;
use std::num::NonZeroUsize;

/// Size of the dedup caches. This is roughly determined by the max number of
/// protocols that can be within our system. It's not an upper bound but merely
/// to serve as a good enough amount to maintain the IDs of protocols long
/// enough on the case that they make it back into the system somehow after
/// being erased.
const MAX_CACHE_SIZE: NonZeroUsize = NonZeroUsize::new(64 * 1024).unwrap();

/// A protocol instance whose subscriber has gone away, keyed the same way as
/// its subscription.
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
enum FinishedId {
    Triple(TripleId),
    Presignature(PresignatureId),
    Signature(SignId, PresignatureId),
}

/// Metric labels for the per-generation subscriber maps
const TRIPLE_TASK_LABEL: &str = "triple_task";
const PRESIGNATURE_TASK_LABEL: &str = "presign_task";
const SIGNATURE_TASK_LABEL: &str = "sign_task";

/// Receiving half of the message system: accepts encrypted messages from peers,
/// decrypts and dedups them, and routes each to its subscriber channel.
pub struct MessageInbox {
    /// This idempotent checker is used to check that the same batch of messages does not make
    /// it back in the system somehow. Uses the signature to make this check.
    idempotent: lru::LruCache<Signature, ()>,

    /// Kill-list of finished protocol instances, fed by their unsubscribe.
    /// Late messages for these ids are dropped so they can't recreate orphan
    /// subscriber entries in the maps below.
    finished: lru::LruCache<FinishedId, ()>,

    /// Sender half of the incoming channel; kept to report capacity metrics.
    inbox_tx: mpsc::Sender<Ciphered>,
    /// Encrypted, signed messages from peers, awaiting decryption and routing.
    inbox_rx: mpsc::Receiver<Ciphered>,

    /// Sender half of the subscription channel; kept to report capacity metrics.
    subscribe_tx: mpsc::Sender<SubscribeRequest>,
    /// Subscribe/unsubscribe requests from `MessageChannel`.
    subscribe_rx: mpsc::Receiver<SubscribeRequest>,

    generating: Subscriber<GeneratingMessage>,
    resharing: Subscriber<ResharingMessage>,
    ready: Subscriber<ReadyMessage>,

    /// Protocol messages per running triple generation; entries created on
    /// demand and removed on unsubscribe.
    triple: HashMap<TripleId, Subscriber<TripleMessage>>,
    /// Posit conversations for all triples; demuxed per-id by the TripleSpawner.
    triple_posit: Subscriber<sub::TriplePosit>,
    /// Protocol messages per running presignature generation.
    presignature: HashMap<PresignatureId, Subscriber<PresignatureMessage>>,
    /// Posit conversations for all presignatures; demuxed by the PresignatureSpawner.
    presignature_posit: Subscriber<sub::PresignaturePosit>,
    /// Protocol messages per running signature generation.
    signature: HashMap<(SignId, PresignatureId), Subscriber<SignatureMessage>>,
    /// Posit conversations for all sign requests; demuxed per sign_id by the SignatureSpawner.
    signature_posit: Subscriber<sub::SignaturePosit>,
}

impl MessageInbox {
    pub fn new(
        inbox_tx: mpsc::Sender<Ciphered>,
        inbox_rx: mpsc::Receiver<Ciphered>,
        subscribe_tx: mpsc::Sender<SubscribeRequest>,
        subscribe_rx: mpsc::Receiver<SubscribeRequest>,
    ) -> Self {
        Self {
            idempotent: lru::LruCache::new(MAX_CACHE_SIZE),
            finished: lru::LruCache::new(MAX_CACHE_SIZE),
            inbox_tx,
            inbox_rx,
            subscribe_tx,
            subscribe_rx,
            generating: Subscriber::unsubscribed("generating"),
            resharing: Subscriber::unsubscribed("resharing"),
            ready: Subscriber::unsubscribed("ready"),
            triple: HashMap::new(),
            triple_posit: Subscriber::unsubscribed_with_capacity(
                "triple_posit",
                sub::MAX_MESSAGE_POSIT_SUB_CHANNEL_SIZE,
            ),
            presignature: HashMap::new(),
            presignature_posit: Subscriber::unsubscribed_with_capacity(
                "presignature_posit",
                sub::MAX_MESSAGE_POSIT_SUB_CHANNEL_SIZE,
            ),
            signature: HashMap::new(),
            signature_posit: Subscriber::unsubscribed_with_capacity(
                "signature_posit",
                sub::MAX_MESSAGE_POSIT_SUB_CHANNEL_SIZE,
            ),
        }
    }

    fn send(&mut self, message: Message) {
        match message {
            Message::Posit(message) => match message.id {
                PositProtocolId::Triple(id) => {
                    let _ = self
                        .triple_posit
                        .try_send_lossy((id, message.from, message.action));
                    self.triple_posit.report_capacity_global();
                }
                PositProtocolId::Presignature(id) => {
                    let _ =
                        self.presignature_posit
                            .try_send_lossy((id, message.from, message.action));
                    self.presignature_posit.report_capacity_global();
                }
                PositProtocolId::Signature(sign_id, presignature_id, round, kind) => {
                    let _ = self.signature_posit.try_send_lossy((
                        sign_id,
                        kind,
                        presignature_id,
                        round,
                        message.from,
                        message.action,
                    ));
                    self.signature_posit.report_capacity_global();
                }
            },
            Message::Generating(message) => {
                let _ = self.generating.try_send_lossy(message);
                self.generating.report_capacity_global();
            }
            Message::Resharing(message) => {
                let _ = self.resharing.try_send_lossy(message);
                self.resharing.report_capacity_global();
            }
            Message::Ready(message) => {
                let _ = self.ready.try_send_lossy(message);
                self.ready.report_capacity_global();
            }
            Message::Triple(message) => {
                let sub = self
                    .triple
                    .entry(message.id)
                    .or_insert_with(|| Subscriber::unsubscribed(TRIPLE_TASK_LABEL));
                let _ = sub.try_send_lossy(message);
                sub.report_capacity();
                set_inbox_count(TRIPLE_TASK_LABEL, self.triple.len());
            }
            Message::Presignature(message) => {
                let sub = self
                    .presignature
                    .entry(message.id)
                    .or_insert_with(|| Subscriber::unsubscribed(PRESIGNATURE_TASK_LABEL));
                let _ = sub.try_send_lossy(message);
                sub.report_capacity();
                set_inbox_count(PRESIGNATURE_TASK_LABEL, self.presignature.len());
            }
            Message::Signature(message) => {
                let sub = self
                    .signature
                    .entry((message.id, message.presignature_id))
                    .or_insert_with(|| Subscriber::unsubscribed(SIGNATURE_TASK_LABEL));
                let _ = sub.try_send_lossy(message);
                sub.report_capacity();
                set_inbox_count(SIGNATURE_TASK_LABEL, self.signature.len());
            }
            Message::Unknown(entries) => {
                tracing::warn!(
                    entries = ?entries.iter().map(|(k, v)| (k, cbor_name(v))).collect::<Vec<_>>(),
                    "inbox: received unknown message type",
                );
            }
        }
    }

    /// Decrypt and dedup a batch, returning it alongside its authenticated
    /// sender.
    fn decrypt(
        &mut self,
        encrypted: &Ciphered,
        my_account: &AccountId,
        cipher_sk: &hpke::SecretKey,
        participants: &ParticipantMap,
    ) -> Option<(Participant, Vec<Message>)> {
        let decrypted =
            SignedMessage::decrypt_with(encrypted, my_account, cipher_sk, participants, |sig| {
                if self.idempotent.put(sig.clone(), ()).is_some() {
                    Err(MessageError::Idempotent)
                } else {
                    Ok(())
                }
            });

        match decrypted {
            Ok(batch) => return Some(batch),
            // Unverifiable, so dropped. An honest sender is unknown only if it is
            // a new resharing participant, which resends Ready every 10 seconds,
            // or if our contract view went back to an older epoch, which already
            // takes this node out of Running.
            Err(MessageError::UnknownParticipant(from)) => {
                tracing::debug!(?from, "inbox: dropped batch from unknown participant");
            }
            // A batch we have already ingested, resent because the peer's
            // outbox retried a send that had in fact landed.
            Err(MessageError::Idempotent) => {
                tracing::debug!("inbox: dropped duplicate message batch");
            }
            Err(err) => tracing::warn!(?err, "inbox: failed to decrypt/verify messages"),
        };
        None
    }

    /// Drop messages whose claimed sender differs from the authenticated
    /// envelope sender, and whole batches we sent to ourselves.
    fn verify_senders(
        batches: impl IntoIterator<Item = (Participant, Vec<Message>)>,
        me: Option<Participant>,
    ) -> Vec<Message> {
        let mut messages = Vec::new();
        for (authenticated_from, batch) in batches {
            // Only our key signs as us: a local send bug or a peer
            // echoing our own traffic back.
            if Some(authenticated_from) == me {
                tracing::error!("inbox: dropping a batch we sent to ourselves");
                continue;
            }
            messages.extend(batch.into_iter().filter(|msg| match msg.claimed_sender() {
                Some(claimed_from) if claimed_from != authenticated_from => {
                    tracing::error!(
                        ?authenticated_from,
                        ?claimed_from,
                        typename = msg.typename(),
                        "inbox: dropping message with spoofed sender"
                    );
                    false
                }
                _ => true,
            }));
        }
        messages
    }

    /// Drop posit and generation messages from an epoch other than `epoch`, if
    /// given, and messages for protocol instances that already unsubscribed.
    pub fn filter(&mut self, mut messages: Vec<Message>, epoch: Option<Epoch>) -> Vec<Message> {
        messages.retain(|msg| {
            let (id, msg_epoch) = match msg {
                Message::Posit(msg) => (None, msg.epoch),
                Message::Triple(msg) => (Some(FinishedId::Triple(msg.id)), Some(msg.epoch)),
                Message::Presignature(msg) => {
                    (Some(FinishedId::Presignature(msg.id)), Some(msg.epoch))
                }
                Message::Signature(msg) => (
                    Some(FinishedId::Signature(msg.id, msg.presignature_id)),
                    Some(msg.epoch),
                ),
                _ => return true,
            };
            if epoch.is_some() && msg_epoch.is_some() && epoch != msg_epoch {
                if let Some(count) = mpc_utils::throttle::check("inbox:other-epoch") {
                    tracing::warn!(
                        count,
                        from = ?msg.claimed_sender(),
                        typename = msg.typename(),
                        ?msg_epoch,
                        ?epoch,
                        "inbox: dropping messages from another epoch"
                    );
                }
                return false;
            }
            // `get` also promotes the id to most recently used.
            id.is_none_or(|id| self.finished.get(&id).is_none())
        });
        messages
    }

    /// Publish messages to subscribers
    fn publish(&mut self, messages: Vec<Message>) {
        for message in messages {
            self.send(message);
        }
    }

    pub fn process_subscribe(&mut self, sub: SubscribeRequest) {
        match sub.id {
            SubscribeId::Generating => match sub.action {
                SubscribeRequestAction::Subscribe(resp) => {
                    let rx = self.generating.subscribe();
                    let _ = resp.send(SubscribeResponse::Generating(rx));
                }
                SubscribeRequestAction::Unsubscribe => {
                    tracing::warn!("unsubscribing from generation not supported");
                }
            },
            SubscribeId::Resharing => match sub.action {
                SubscribeRequestAction::Subscribe(resp) => {
                    let rx = self.resharing.subscribe();
                    let _ = resp.send(SubscribeResponse::Resharing(rx));
                }
                SubscribeRequestAction::Unsubscribe => {
                    tracing::warn!("unsubscribing from resharing not supported");
                }
            },
            SubscribeId::Triple(id) => match sub.action {
                SubscribeRequestAction::Subscribe(resp) => {
                    let sub = self
                        .triple
                        .entry(id)
                        .or_insert_with(|| Subscriber::unsubscribed(TRIPLE_TASK_LABEL));
                    let rx = sub.subscribe();
                    let _ = resp.send(SubscribeResponse::Triple(rx));
                }
                SubscribeRequestAction::Unsubscribe => {
                    self.finished.put(FinishedId::Triple(id), ());
                    if let Some(sub) = self.triple.remove(&id) {
                        sub.clear_capacity_global();
                    } else {
                        tracing::warn!(id, "trying to unsub from an unknown triple subscription");
                    }
                    set_inbox_count(TRIPLE_TASK_LABEL, self.triple.len());
                }
            },
            SubscribeId::Presignature(id) => match sub.action {
                SubscribeRequestAction::Subscribe(resp) => {
                    let sub = self
                        .presignature
                        .entry(id)
                        .or_insert_with(|| Subscriber::unsubscribed(PRESIGNATURE_TASK_LABEL));
                    let rx = sub.subscribe();
                    let _ = resp.send(SubscribeResponse::Presignature(rx));
                }
                SubscribeRequestAction::Unsubscribe => {
                    self.finished.put(FinishedId::Presignature(id), ());
                    if let Some(sub) = self.presignature.remove(&id) {
                        sub.clear_capacity_global();
                    } else {
                        tracing::warn!(
                            id,
                            "trying to unsub from an unknown presignature subscription"
                        );
                    }
                    set_inbox_count(PRESIGNATURE_TASK_LABEL, self.presignature.len());
                }
            },
            SubscribeId::Signature(sign_id, presignature_id) => match sub.action {
                SubscribeRequestAction::Subscribe(resp) => {
                    let sub = self
                        .signature
                        .entry((sign_id, presignature_id))
                        .or_insert_with(|| Subscriber::unsubscribed(SIGNATURE_TASK_LABEL));
                    let rx = sub.subscribe();
                    let _ = resp.send(SubscribeResponse::Signature(rx));
                }
                SubscribeRequestAction::Unsubscribe => {
                    self.finished
                        .put(FinishedId::Signature(sign_id, presignature_id), ());
                    if let Some(sub) = self.signature.remove(&(sign_id, presignature_id)) {
                        sub.clear_capacity_global();
                    } else {
                        tracing::warn!(
                            ?sign_id,
                            ?presignature_id,
                            "trying to unsub from an unknown signature subscription"
                        );
                    }
                    set_inbox_count(SIGNATURE_TASK_LABEL, self.signature.len());
                }
            },
            SubscribeId::Ready => match sub.action {
                SubscribeRequestAction::Subscribe(resp) => {
                    let rx = self.ready.subscribe();
                    let _ = resp.send(SubscribeResponse::Ready(rx));
                }
                SubscribeRequestAction::Unsubscribe => {
                    self.ready.unsubscribe();
                    self.ready.clear_capacity_global();
                }
            },
            SubscribeId::TriplePosit => match sub.action {
                SubscribeRequestAction::Subscribe(resp) => {
                    let rx = self.triple_posit.subscribe();
                    let _ = resp.send(SubscribeResponse::TriplePosit(rx));
                }
                SubscribeRequestAction::Unsubscribe => {
                    self.triple_posit.unsubscribe();
                }
            },
            SubscribeId::PresignaturePosit => match sub.action {
                SubscribeRequestAction::Subscribe(resp) => {
                    let rx = self.presignature_posit.subscribe();
                    let _ = resp.send(SubscribeResponse::PresignaturePosit(rx));
                }
                SubscribeRequestAction::Unsubscribe => {
                    self.presignature_posit.unsubscribe();
                }
            },
            SubscribeId::SignaturePosit => match sub.action {
                SubscribeRequestAction::Subscribe(resp) => {
                    let rx = self.signature_posit.subscribe();
                    let _ = resp.send(SubscribeResponse::SignaturePosit(rx));
                }
                SubscribeRequestAction::Unsubscribe => {
                    self.signature_posit.unsubscribe();
                }
            },
        }
    }

    pub async fn run(mut self, cipher_sk: hpke::SecretKey, mut contract: ContractStateWatcher) {
        loop {
            // Without a contract state we know no participant and could verify
            // nothing. Messages wait in the channel until the first one arrives,
            // since key generation sends each of its messages only once.
            let has_state = contract.borrow_state().is_some();
            tokio::select! {
                Some(sub) = self.subscribe_rx.recv() => {
                    set_channel_capacity_tx("subscribe", &self.subscribe_tx);
                    self.process_subscribe(sub);
                }
                _ = contract.next_state(), if !has_state => {}
                Some(encrypted) = self.inbox_rx.recv(), if has_state => {
                    set_channel_capacity_tx("incoming", &self.inbox_tx);
                    let participants = contract.participant_map().await;
                    let me = contract.me().await;

                    let batch = self.decrypt(&encrypted, contract.account_id(), &cipher_sk, &participants);
                    let messages = Self::verify_senders(batch, me);

                    // Apply queued (un)subscribes before fanning out, so a
                    // message for an instance that just finished is dropped
                    // instead of recreating its subscriber entry.
                    while let Ok(sub) = self.subscribe_rx.try_recv() {
                        self.process_subscribe(sub);
                    }

                    let epoch = generation_epoch(contract.borrow_state().as_ref());
                    let messages = self.filter(messages, epoch);
                    let messages_len = messages.len();
                    self.publish(messages);

                    crate::metrics::messaging::NUM_RECEIVED_ENCRYPTED_TOTAL
                        .inc_by(messages_len as f64);
                }
            }
        }
    }
}

/// The epoch generation runs use; a resharing keeps the old one until it ends.
/// None (initializing) skips the check, so a stale read stalls no live run.
fn generation_epoch(state: Option<&ProtocolState>) -> Option<Epoch> {
    match state? {
        ProtocolState::Initializing(_) => None,
        ProtocolState::Running(state) => Some(state.epoch),
        ProtocolState::Resharing(state) => Some(state.old_epoch),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::ParticipantInfo;
    use crate::protocol::contract::primitives::Participants;
    use crate::protocol::message::{MessageChannel, PositMessage, SignedMessage};
    use crate::protocol::posit::PositAction;
    use crate::rpc::ContractStateWatcher;
    use crate::util::NearPublicKeyExt;

    use mpc_keys::hpke;
    use std::time::Duration;
    use tokio::sync::watch;

    struct InboxTestSetup {
        epoch: u64,
        from: Participant,
        sign_sk: near_crypto::SecretKey,
        /// The inbox's own node.
        to: ParticipantInfo,
        channel: MessageChannel,
        inbox: tokio::task::JoinHandle<()>,
        _contract_tx: watch::Sender<Option<crate::protocol::ProtocolState>>,
    }

    fn recipient(cipher_pk: &hpke::PublicKey) -> ParticipantInfo {
        ParticipantInfo {
            cipher_pk: cipher_pk.clone(),
            account_id: "node0".parse().unwrap(),
            ..ParticipantInfo::new(0)
        }
    }

    fn inbox_setup() -> InboxTestSetup {
        // Matches the epoch of the running contract state below.
        let epoch = 0;
        let from = Participant::from(0);
        let (cipher_sk, cipher_pk) = hpke::generate();
        let root_sk = near_crypto::SecretKey::from_seed(near_crypto::KeyType::SECP256K1, "root");
        let sign_sk =
            near_crypto::SecretKey::from_seed(near_crypto::KeyType::ED25519, "sign-encrypt0");
        let node_id = "node0".parse().unwrap();
        let participants = {
            let mut map = Participants::default();
            for i in 0..2 {
                map.insert(
                    &Participant::from(i),
                    ParticipantInfo {
                        sign_pk: sign_sk.public_key(),
                        cipher_pk: cipher_pk.clone(),
                        id: from.into(),
                        url: "http://localhost:3030".to_string(),
                        account_id: "test.near".parse().unwrap(),
                    },
                );
            }
            map
        };
        let (contract_watcher, _contract_tx) = ContractStateWatcher::with_running(
            &node_id,
            root_sk.public_key().into_affine_point(),
            2,
            participants,
        );
        let (inbox, _outbox, channel) = MessageChannel::new();
        let inbox = tokio::spawn(inbox.run(cipher_sk, contract_watcher));

        InboxTestSetup {
            epoch,
            from,
            sign_sk,
            to: recipient(&cipher_pk),
            channel,
            inbox,
            _contract_tx,
        }
    }

    fn triple_batch(epoch: u64, from: Participant) -> Vec<Message> {
        vec![
            Message::Triple(TripleMessage {
                id: 1,
                epoch,
                from,
                data: vec![128u8; 1024],
                timestamp: 1,
            }),
            Message::Triple(TripleMessage {
                id: 2,
                epoch,
                from,
                data: vec![255u8; 2048],
                timestamp: 2,
            }),
            Message::Triple(TripleMessage {
                id: 3,
                epoch,
                from,
                data: vec![101u8; 1337],
                timestamp: 3,
            }),
        ]
    }

    /// Check that the inbox receives our messages correctly.
    #[tokio::test]
    async fn test_inbox_receives_messages() {
        let setup = inbox_setup();
        let batch = triple_batch(setup.epoch, setup.from);
        let encrypted =
            SignedMessage::encrypt(&batch, setup.from, &setup.sign_sk, &setup.to).unwrap();
        setup.channel.send_inbox(encrypted).await;

        let mut recv1 = setup.channel.subscribe_triple(1).await;
        let mut recv2 = setup.channel.subscribe_triple(2).await;
        let mut recv3 = setup.channel.subscribe_triple(3).await;

        let (m1, m2, m3) = match tokio::join!(recv1.recv(), recv2.recv(), recv3.recv()) {
            (Some(m1), Some(m2), Some(m3)) => (m1, m2, m3),
            _ => panic!("failed to join on inbox"),
        };

        assert_eq!(m1.id, 1);
        assert_eq!(m2.id, 2);
        assert_eq!(m3.id, 3);

        setup.inbox.abort();
    }

    /// Messages for an instance that unsubscribed are dropped, and the other
    /// subscribers still get theirs.
    #[tokio::test]
    async fn test_inbox_filters_messages() {
        let setup = inbox_setup();
        let finished_id = 2;
        let batch = triple_batch(setup.epoch, setup.from);
        let encrypted =
            SignedMessage::encrypt(&batch, setup.from, &setup.sign_sk, &setup.to).unwrap();

        let mut recv1 = setup.channel.subscribe_triple(1).await;
        let mut recv2 = setup.channel.subscribe_triple(finished_id).await;
        let mut recv3 = setup.channel.subscribe_triple(3).await;

        setup.channel.unsubscribe_triple(finished_id).await;
        setup.channel.send_inbox(encrypted).await;

        let (m1, m3) = match tokio::join!(recv1.recv(), recv3.recv()) {
            (Some(m1), Some(m3)) => (m1, m3),
            _ => panic!("failed to join on inbox"),
        };

        assert_eq!(m1.id, 1);
        assert_eq!(m3.id, 3);

        // The unsubscribed receiver is closed and never sees the message.
        assert!(recv2.recv().await.is_none());

        setup.inbox.abort();
    }

    /// An unsubscribe puts the id on the finished list, so a late message for
    /// it is dropped instead of recreating a buffered subscriber entry.
    #[tokio::test]
    async fn test_unsubscribe_drops_late_messages_without_recreating_subscriber() {
        use tokio::sync::mpsc;

        let (inbox_tx, inbox_rx) = mpsc::channel(1);
        let (subscribe_tx, subscribe_rx) = mpsc::channel(1);
        let mut inbox = MessageInbox::new(inbox_tx, inbox_rx, subscribe_tx, subscribe_rx);
        let from = Participant::from(1);

        let (req, resp) = sub::SubscribeRequest::subscribe(sub::SubscribeId::Triple(2));
        inbox.process_subscribe(req);
        let _rx = resp.await.unwrap();
        inbox.process_subscribe(sub::SubscribeRequest::unsubscribe(
            sub::SubscribeId::Triple(2),
        ));
        assert!(!inbox.triple.contains_key(&2));

        let kept = inbox.filter(triple_batch(0, from), None);
        let kept_ids = kept
            .iter()
            .map(|msg| match msg {
                Message::Triple(msg) => msg.id,
                _ => unreachable!(),
            })
            .collect::<Vec<_>>();
        assert_eq!(kept_ids, vec![1, 3]);

        inbox.publish(kept);
        assert!(inbox.triple.contains_key(&1));
        assert!(!inbox.triple.contains_key(&2));
        assert!(inbox.triple.contains_key(&3));
    }

    /// Posit and generation messages from another epoch are dropped, and a resharing
    /// keeps the old epoch.
    #[tokio::test]
    async fn test_inbox_drops_other_epoch_messages() {
        let setup = inbox_setup();
        for epoch in [setup.epoch + 1, setup.epoch] {
            let batch = triple_batch(epoch, setup.from);
            let encrypted =
                SignedMessage::encrypt(&batch, setup.from, &setup.sign_sk, &setup.to).unwrap();
            setup.channel.send_inbox(encrypted).await;
        }
        let mut recv = setup.channel.subscribe_triple(1).await;
        assert_eq!(recv.recv().await.unwrap().epoch, setup.epoch);
        setup.inbox.abort();

        let posits = [Some(0), Some(1), None].map(|epoch| {
            Message::Posit(PositMessage {
                id: PositProtocolId::Triple(1),
                epoch,
                from: setup.from,
                action: PositAction::Propose,
            })
        });
        let (mut inbox, _outbox, _channel) = MessageChannel::new();
        let kept = inbox.filter(posits.into(), Some(1));
        assert!(
            matches!(&kept[..], [Message::Posit(a), Message::Posit(b)] if a.epoch == Some(1) && b.epoch.is_none())
        );

        let resharing =
            ProtocolState::Resharing(crate::protocol::contract::ResharingContractState {
                old_epoch: 1,
                old_participants: Participants::default(),
                new_participants: Participants::default(),
                threshold: 1,
                new_threshold: 1,
                public_key: k256::AffinePoint::default(),
                finished_votes: Default::default(),
                cancel_votes: Default::default(),
            });
        assert_eq!(generation_epoch(Some(&resharing)), Some(1));
    }

    /// Check idempotency. The same set of messages encrypted and signed again
    /// should produce the same signature. Thus sending the same encrypted
    /// message should be idempotent and no new messages should be received by
    /// the subscribers.
    #[tokio::test]
    async fn test_inbox_idempotency() {
        let setup = inbox_setup();
        let batch = triple_batch(setup.epoch, setup.from);
        let encrypted =
            SignedMessage::encrypt(&batch, setup.from, &setup.sign_sk, &setup.to).unwrap();
        setup.channel.send_inbox(encrypted).await;

        let mut recv1 = setup.channel.subscribe_triple(1).await;
        let mut recv2 = setup.channel.subscribe_triple(2).await;
        let mut recv3 = setup.channel.subscribe_triple(3).await;

        match tokio::join!(recv1.recv(), recv2.recv(), recv3.recv()) {
            (Some(_), Some(_), Some(_)) => {}
            _ => panic!("failed to join on inbox"),
        }

        setup.channel.unsubscribe_triple(1).await;
        setup.channel.unsubscribe_triple(2).await;
        setup.channel.unsubscribe_triple(3).await;

        // Encrypting the same batch again produces the same signature, so the
        // inbox should drop it as a duplicate.
        let encrypted =
            SignedMessage::encrypt(&batch, setup.from, &setup.sign_sk, &setup.to).unwrap();
        setup.channel.send_inbox(encrypted).await;
        let mut recv1 = tokio::time::timeout(
            Duration::from_millis(300),
            setup.channel.subscribe_triple(1),
        )
        .await
        .unwrap();
        let mut recv2 = tokio::time::timeout(
            Duration::from_millis(300),
            setup.channel.subscribe_triple(2),
        )
        .await
        .unwrap();
        let mut recv3 = tokio::time::timeout(
            Duration::from_millis(300),
            setup.channel.subscribe_triple(3),
        )
        .await
        .unwrap();

        let result1 = tokio::time::timeout(Duration::from_millis(100), recv1.recv()).await;
        let result2 = tokio::time::timeout(Duration::from_millis(100), recv2.recv()).await;
        let result3 = tokio::time::timeout(Duration::from_millis(100), recv3.recv()).await;

        assert!(result1.is_err());
        assert!(result2.is_err());
        assert!(result3.is_err());

        setup.inbox.abort();
    }

    /// Forged inner senders and self-sent batches are dropped.
    #[test]
    fn test_inbox_drops_spoofed_and_self_sent_messages() {
        let me = Participant::from(0);
        let peer = Participant::from(1);
        let (cipher_sk, cipher_pk) = hpke::generate();
        let my_sign_sk =
            near_crypto::SecretKey::from_seed(near_crypto::KeyType::ED25519, "sign-encrypt0");
        let peer_sign_sk =
            near_crypto::SecretKey::from_seed(near_crypto::KeyType::ED25519, "sign-encrypt1");
        let mut participants = Participants::default();
        for (p, sign_sk) in [(me, &my_sign_sk), (peer, &peer_sign_sk)] {
            participants.insert(
                &p,
                ParticipantInfo {
                    sign_pk: sign_sk.public_key(),
                    cipher_pk: cipher_pk.clone(),
                    id: p.into(),
                    url: "http://localhost:3030".to_string(),
                    account_id: "test.near".parse().unwrap(),
                },
            );
        }
        let participants = ParticipantMap::One(participants);
        let (mut inbox, _outbox, _channel) = MessageChannel::new();
        let to = recipient(&cipher_pk);

        // Envelope signed by `peer`, inner messages claiming `me`: forged.
        let spoofed = triple_batch(0, me);
        let encrypted = SignedMessage::encrypt(&spoofed, peer, &peer_sign_sk, &to).unwrap();
        let batches = inbox.decrypt(&encrypted, &to.account_id, &cipher_sk, &participants);
        assert!(MessageInbox::verify_senders(batches, Some(me)).is_empty());

        // Mixed batch: only the forged message is dropped.
        let mixed = vec![
            Message::Triple(TripleMessage {
                id: 4,
                epoch: 0,
                from: me, // forged: envelope is signed by `peer`
                data: vec![1u8; 8],
                timestamp: 1,
            }),
            Message::Triple(TripleMessage {
                id: 5,
                epoch: 0,
                from: peer,
                data: vec![2u8; 8],
                timestamp: 2,
            }),
            Message::Unknown(HashMap::new()),
        ];
        let encrypted = SignedMessage::encrypt(&mixed, peer, &peer_sign_sk, &to).unwrap();
        let batches = inbox.decrypt(&encrypted, &to.account_id, &cipher_sk, &participants);
        let survivors = MessageInbox::verify_senders(batches, Some(me));
        assert_eq!(survivors.len(), 2);
        assert!(matches!(&survivors[0], Message::Triple(msg) if msg.id == 5));
        assert!(matches!(&survivors[1], Message::Unknown(_)));

        // Self-signed batch: dropped whole.
        let self_sent = triple_batch(1, me);
        let encrypted = SignedMessage::encrypt(&self_sent, me, &my_sign_sk, &to).unwrap();
        let batches = inbox.decrypt(&encrypted, &to.account_id, &cipher_sk, &participants);
        assert!(MessageInbox::verify_senders(batches, Some(me)).is_empty());

        // Wrong signing key: rejected at signature verification already, and it
        // must not reach the dedup cache on the way out. That cache is keyed on
        // the signature, and our cipher key is public, so anyone able to reach
        // the node could otherwise flood it with signatures of their choosing
        // and evict the entries that make real duplicates detectable.
        let forged_envelope = triple_batch(3, peer);
        let encrypted = SignedMessage::encrypt(&forged_envelope, peer, &my_sign_sk, &to).unwrap();
        let cached = inbox.idempotent.len();
        assert!(
            inbox
                .decrypt(&encrypted, &to.account_id, &cipher_sk, &participants)
                .is_none()
        );
        assert_eq!(
            inbox.idempotent.len(),
            cached,
            "unverified signature entered the dedup cache",
        );

        // Control: consistent sender passes through.
        let valid = triple_batch(2, peer);
        let encrypted = SignedMessage::encrypt(&valid, peer, &peer_sign_sk, &to).unwrap();
        let batches = inbox.decrypt(&encrypted, &to.account_id, &cipher_sk, &participants);
        assert_eq!(MessageInbox::verify_senders(batches, Some(me)).len(), 3);

        // Unknown sender: dropped at once, leaving nothing behind.
        let unknown = triple_batch(4, peer);
        let encrypted = SignedMessage::encrypt(&unknown, peer, &peer_sign_sk, &to).unwrap();
        let cached = inbox.idempotent.len();
        assert!(
            inbox
                .decrypt(
                    &encrypted,
                    &to.account_id,
                    &cipher_sk,
                    &ParticipantMap::Zero
                )
                .is_none()
        );
        assert_eq!(inbox.idempotent.len(), cached);
    }

    /// Messages that arrive before the first contract state are not lost: they
    /// wait and are delivered once the participants are known. Key generation
    /// depends on it, as it sends each message only once.
    #[tokio::test]
    async fn test_inbox_waits_for_first_contract_state() {
        let peer = Participant::from(1);
        let (cipher_sk, cipher_pk) = hpke::generate();
        let root_sk = near_crypto::SecretKey::from_seed(near_crypto::KeyType::SECP256K1, "root");
        let sign_sk =
            near_crypto::SecretKey::from_seed(near_crypto::KeyType::ED25519, "sign-encrypt1");
        let mut participants = Participants::default();
        participants.insert(
            &peer,
            ParticipantInfo {
                sign_pk: sign_sk.public_key(),
                cipher_pk: cipher_pk.clone(),
                id: peer.into(),
                url: "http://localhost:3030".to_string(),
                account_id: "node1".parse().unwrap(),
            },
        );
        let (contract_watcher, contract_tx) = ContractStateWatcher::new(&"node0".parse().unwrap());
        let (inbox, _outbox, channel) = MessageChannel::new();
        let inbox = tokio::spawn(inbox.run(cipher_sk, contract_watcher));

        let batch = triple_batch(0, peer);
        let to = recipient(&cipher_pk);
        let encrypted = SignedMessage::encrypt(&batch, peer, &sign_sk, &to).unwrap();
        channel.send_inbox(encrypted).await;
        // Subscriptions are served while messages wait.
        let mut recv = channel.subscribe_triple(1).await;
        let early = tokio::time::timeout(Duration::from_millis(200), recv.recv()).await;
        assert!(early.is_err(), "delivered without a contract state");

        let (_, state) = ContractStateWatcher::with_running(
            &"node0".parse().unwrap(),
            root_sk.public_key().into_affine_point(),
            2,
            participants,
        );
        contract_tx.send(state.borrow().clone()).unwrap();
        let message = tokio::time::timeout(Duration::from_secs(2), recv.recv())
            .await
            .expect("not delivered after the first contract state")
            .unwrap();
        assert_eq!(message.id, 1);

        inbox.abort();
    }

    #[tokio::test]
    async fn test_signature_posit_backpressure_does_not_block_ready_messages() {
        use crate::protocol::message::{MessageInbox, PositProtocolId, ReadyMessage, sub};
        use tokio::sync::mpsc;

        let (inbox_tx, inbox_rx) = mpsc::channel(1);
        let (subscribe_tx, subscribe_rx) = mpsc::channel(1);
        let mut inbox = MessageInbox::new(inbox_tx, inbox_rx, subscribe_tx, subscribe_rx);

        // Override to a small capacity so we can easily fill it
        inbox.signature_posit = sub::Subscriber::unsubscribed_with_capacity("signature_posit", 1);

        let (signature_req, signature_resp) =
            sub::SubscribeRequest::subscribe(sub::SubscribeId::SignaturePosit);
        inbox.process_subscribe(signature_req);
        let mut signature_posit_rx = match signature_resp.await.unwrap() {
            sub::SubscribeResponse::SignaturePosit(rx) => rx,
            _ => panic!("expected signature posit subscription"),
        };

        let (ready_req, ready_resp) = sub::SubscribeRequest::subscribe(sub::SubscribeId::Ready);
        inbox.process_subscribe(ready_req);
        let mut ready_rx = match ready_resp.await.unwrap() {
            sub::SubscribeResponse::Ready(rx) => rx,
            _ => panic!("expected ready subscription"),
        };

        let sign_id = SignId::new([9; 32]);
        let from = Participant::from(0);
        // Flood the signature posit channel beyond its capacity
        let mut messages = Vec::with_capacity(sub::MAX_MESSAGE_SUB_CHANNEL_SIZE + 2);
        for round in 0..=sub::MAX_MESSAGE_SUB_CHANNEL_SIZE {
            messages.push(Message::Posit(PositMessage {
                id: PositProtocolId::signature(
                    sign_id,
                    mpc_primitives::RequestKind::Sign,
                    77,
                    round,
                ),
                epoch: Some(1),
                from,
                action: PositAction::Accept,
            }));
        }
        messages.push(Message::Ready(ReadyMessage {
            epoch: 1,
            from,
            nonce: 1,
            token: 1,
        }));

        inbox.publish(messages);
        let ready_message = tokio::time::timeout(Duration::from_millis(100), ready_rx.recv())
            .await
            .expect("ready message should not be blocked by signature posit backlog")
            .expect("ready subscription unexpectedly closed");
        assert_eq!(ready_message.epoch, 1);

        let first_signature_posit = signature_posit_rx
            .recv()
            .await
            .expect("signature posit subscription unexpectedly closed");
        assert_eq!(first_signature_posit.0, sign_id);
        assert_eq!(first_signature_posit.1, mpc_primitives::RequestKind::Sign);
    }
}
