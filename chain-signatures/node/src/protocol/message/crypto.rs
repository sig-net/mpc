//! Encryption and wire serialization for peer messages.

use crate::protocol::contract::primitives::{ParticipantInfo, ParticipantMap};

use crate::protocol::message::types::{Message, MessageError};

use cait_sith::protocol::Participant;
use mpc_keys::hpke::{self, Ciphered};
use near_account_id::AccountId;
use near_crypto::Signature;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

/// What a [`SignedMessage`] can carry. The signature covers `KIND`, so a
/// payload of one kind can't pass as another.
pub trait SignedPayload: Serialize {
    const KIND: &'static str;
}

impl SignedPayload for Vec<Message> {
    const KIND: &'static str = "message";
}

/// A signed message that can be encrypted. Note that the message's signature is included
/// in the encrypted message to avoid from it being tampered with without first decrypting.
#[derive(Serialize, Deserialize)]
pub struct SignedMessage {
    /// The payload, followed by [`Self::address`]; both in CBOR.
    #[serde(with = "serde_bytes")]
    pub msg: Vec<u8>,
    /// Signature by `from` over `msg`.
    pub sig: Signature,
    /// From which particpant the message was sent.
    pub from: Participant,
}

impl SignedMessage {
    pub const ASSOCIATED_DATA: &'static [u8] = b"";

    /// What the payload is and for whom. Names the recipient by account, since
    /// the contract can reuse a participant id.
    fn address<T: SignedPayload>(to: &AccountId) -> Result<Vec<u8>, MessageError> {
        cbor_to_bytes(&(T::KIND, to))
    }

    pub fn encrypt<T: SignedPayload>(
        msg: &T,
        from: Participant,
        sign_sk: &near_crypto::SecretKey,
        to: &ParticipantInfo,
    ) -> Result<Ciphered, MessageError> {
        let mut msg = cbor_to_bytes(msg)?;
        msg.extend(Self::address::<T>(&to.account_id)?);
        let sig = sign_sk.sign(&msg);
        let msg = Self { msg, sig, from };
        let msg = cbor_to_bytes(&msg)?;
        let ciphered = to
            .cipher_pk
            .encrypt(&msg, Self::ASSOCIATED_DATA)
            .inspect_err(|err| {
                tracing::error!(?err, "failed to encrypt message");
            })?;
        Ok(ciphered)
    }

    pub fn decrypt<T: SignedPayload + DeserializeOwned>(
        encrypted: &Ciphered,
        me: &AccountId,
        cipher_sk: &hpke::SecretKey,
        participants: &ParticipantMap,
    ) -> Result<T, MessageError> {
        Self::decrypt_with(encrypted, me, cipher_sk, participants, |_| Ok(())).map(|(_, msg)| msg)
    }

    /// Decrypt, verify that the sender signed this for `me`, and return the sender
    /// with the payload. Sender fields inside the payload are unverified claims.
    pub fn decrypt_with<
        T: SignedPayload + DeserializeOwned,
        F: FnMut(&Signature) -> Result<(), MessageError>,
    >(
        encrypted: &Ciphered,
        me: &AccountId,
        cipher_sk: &hpke::SecretKey,
        participants: &ParticipantMap,
        mut check: F,
    ) -> Result<(Participant, T), MessageError> {
        let msg = cipher_sk
            .decrypt(encrypted, Self::ASSOCIATED_DATA)
            .inspect_err(|err| {
                tracing::error!(?err, "failed to decrypt message");
            })?;
        let Self { msg, sig, from } = cbor_from_bytes(&msg)?;
        let info = participants
            .get(&from)
            .ok_or(MessageError::UnknownParticipant(from))?;

        if !sig.verify(&msg, &info.sign_pk) {
            tracing::error!(?from, "signed message erred out with invalid signature");
            return Err(MessageError::Verification(
                "invalid signature while verifying authenticity of encrypted protocol message",
            ));
        }

        // The payload's decoder stops at its end. Older nodes send no address, and
        // ignore ours.
        let mut address = msg.as_slice();
        let payload = cbor_from_reader(&mut address)?;
        if !address.is_empty() && address != Self::address::<T>(me)? {
            return Err(MessageError::Verification(
                "signed message is for another recipient or of another kind",
            ));
        }

        // Only after verifying: the caller dedups on this signature, so letting
        // an unverified batch through would hand anyone able to reach us a way
        // to fill or evict that cache with signatures of their choosing.
        check(&sig)?;

        Ok((from, payload))
    }
}

pub fn cbor_to_bytes<T: Serialize + ?Sized>(value: &T) -> Result<Vec<u8>, MessageError> {
    let mut buf = Vec::new();
    ciborium::into_writer(value, &mut buf)
        .map_err(|err| MessageError::CborConversion(err.to_string()))?;
    Ok(buf)
}

pub(crate) fn cbor_from_bytes<T: DeserializeOwned>(mut bytes: &[u8]) -> Result<T, MessageError> {
    cbor_from_reader(&mut bytes)
}

/// Decode one value and leave the rest in `bytes`.
fn cbor_from_reader<T: DeserializeOwned>(bytes: &mut &[u8]) -> Result<T, MessageError> {
    ciborium::from_reader(bytes).map_err(|err| MessageError::CborConversion(err.to_string()))
}

pub(crate) const fn cbor_name(value: &ciborium::Value) -> &'static str {
    match value {
        ciborium::Value::Integer(_) => "integer",
        ciborium::Value::Bytes(_) => "bytes",
        ciborium::Value::Text(_) => "text",
        ciborium::Value::Float(_) => "float",
        ciborium::Value::Null => "null",
        ciborium::Value::Bool(_) => "bool",
        ciborium::Value::Array(_) => "array",
        ciborium::Value::Map(_) => "map",
        ciborium::Value::Tag(_, _) => "tag",
        _ => "unknown",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::ParticipantInfo;
    use crate::protocol::contract::primitives::{ParticipantMap, Participants};
    use crate::protocol::message::{
        GeneratingMessage, Message, PositMessage, PositProtocolId, SignatureMessage, TripleMessage,
    };
    use crate::protocol::posit::PositAction;

    use cait_sith::protocol::Participant;
    use mpc_keys::hpke::{self, Ciphered};
    use mpc_primitives::SignId;
    use serde::{Deserialize, Serialize, de::DeserializeOwned};
    use std::collections::BTreeMap;

    #[test]
    fn test_sending_encrypted_message() {
        let associated_data = b"";
        let (cipher_sk, cipher_pk) = mpc_keys::hpke::generate();
        let starting_message = Message::Generating(GeneratingMessage {
            from: Participant::from(0),
            data: vec![],
        });

        let message = serde_json::to_vec(&starting_message).unwrap();
        let message = cipher_pk.encrypt(&message, associated_data).unwrap();

        let message = serde_json::to_vec(&message).unwrap();
        let cipher = serde_json::from_slice(&message).unwrap();
        let message = cipher_sk.decrypt(&cipher, associated_data).unwrap();
        let message: Message = serde_json::from_slice(&message).unwrap();

        assert_eq!(starting_message, message);
    }

    #[test]
    fn test_encrypt_then_decrypt() {
        let (cipher_sk, cipher_pk) = mpc_keys::hpke::generate();
        let sign_sk =
            near_crypto::SecretKey::from_seed(near_crypto::KeyType::ED25519, "sign-encrypt0");
        let from = Participant::from(7);
        let info = ParticipantInfo {
            sign_pk: sign_sk.public_key(),
            cipher_pk,
            ..ParticipantInfo::new(7)
        };
        let mut participants = Participants::default();
        participants.insert(&from, info.clone());
        let participants = ParticipantMap::One(participants);

        let batch = vec![Message::Triple(TripleMessage {
            id: 1234,
            epoch: 0,
            from,
            data: vec![128u8; 1024],
            timestamp: 1234567,
        })];
        let encrypted = SignedMessage::encrypt(&batch, from, &sign_sk, &info).unwrap();
        let decrypted_batch: Vec<Message> =
            SignedMessage::decrypt(&encrypted, &info.account_id, &cipher_sk, &participants)
                .unwrap();

        assert_eq!(
            batch, decrypted_batch,
            "batch messages did not get encrypted and decrypted correctly"
        );

        // Signed for another recipient, or as another kind of payload.
        #[derive(Debug, Serialize, Deserialize)]
        struct OtherKind(Vec<Message>);
        impl SignedPayload for OtherKind {
            const KIND: &'static str = "other";
        }
        let other = "other.near".parse().unwrap();
        let result =
            SignedMessage::decrypt::<Vec<Message>>(&encrypted, &other, &cipher_sk, &participants);
        assert!(matches!(result, Err(MessageError::Verification(_))));
        let result = SignedMessage::decrypt::<OtherKind>(
            &encrypted,
            &info.account_id,
            &cipher_sk,
            &participants,
        );
        assert!(matches!(result, Err(MessageError::Verification(_))));
    }

    /// Nodes must agree on these bytes.
    #[test]
    fn test_address_is_stable() {
        let address = SignedMessage::address::<Vec<Message>>(&"a.near".parse().unwrap());
        assert_eq!(address.unwrap(), b"\x82\x67message\x66a.near");
    }

    /// Nodes read a posit without this key as one from an older node.
    #[test]
    fn test_posit_epoch_on_the_wire() {
        let posit = |epoch| PositMessage {
            id: PositProtocolId::Triple(1),
            epoch,
            from: Participant::from(7),
            action: PositAction::Propose,
        };
        let encoded = cbor_to_bytes(&posit(Some(3))).unwrap();
        let mut fields: BTreeMap<String, ciborium::Value> = cbor_from_bytes(&encoded).unwrap();
        assert_eq!(fields.remove("epoch"), Some(3.into()));

        let older = cbor_to_bytes(&fields).unwrap();
        assert_eq!(
            cbor_from_bytes::<PositMessage>(&older).unwrap(),
            posit(None)
        );
    }

    #[test]
    fn test_serialization_change() {
        #[derive(Serialize, Deserialize)]
        struct NewSignedMessage {
            #[serde(with = "serde_bytes")]
            msg: Vec<u8>,
            sig: near_crypto::Signature,
            from: Participant,

            // default will call Default::default() if missing in serialized bytes.
            #[serde(default)]
            added_field: Vec<u32>,
        }

        impl NewSignedMessage {
            const ASSOCIATED_DATA: &'static [u8] = SignedMessage::ASSOCIATED_DATA;

            fn encrypt<T: Serialize>(
                batch: &T,
                from: Participant,
                sign_sk: &near_crypto::SecretKey,
                cipher_pk: &hpke::PublicKey,
            ) -> Ciphered {
                let msg = super::cbor_to_bytes(batch).unwrap();
                let sig = sign_sk.sign(&msg);
                let msg = Self {
                    msg,
                    sig,
                    from,
                    added_field: vec![127; 1024],
                };
                let msg = super::cbor_to_bytes(&msg).unwrap();
                cipher_pk.encrypt(&msg, Self::ASSOCIATED_DATA).unwrap()
            }

            fn decrypt<T: DeserializeOwned>(
                encrypted: &Ciphered,
                cipher_sk: &hpke::SecretKey,
            ) -> T {
                let msg = cipher_sk.decrypt(encrypted, Self::ASSOCIATED_DATA).unwrap();
                let Self { msg, .. } = super::cbor_from_bytes(&msg).unwrap();
                super::cbor_from_bytes(&msg).unwrap()
            }
        }

        #[derive(Debug, Serialize, Deserialize)]
        enum NewMessage {
            Triple(NewTripleMessage),
            NewVariant(String),
            #[serde(untagged)]
            Unknown(ciborium::Value),
        }

        impl PartialEq<Message> for NewMessage {
            fn eq(&self, other: &Message) -> bool {
                match (self, other) {
                    (NewMessage::Triple(a), Message::Triple(b)) => a == b,
                    // ignore the unknowns for comparison since we don't care about them here.
                    _ => true,
                }
            }
        }

        #[derive(Debug, Serialize, Deserialize)]
        struct NewTripleMessage {
            id: u64,
            epoch: u64,
            from: Participant,
            #[serde(with = "serde_bytes")]
            data: Vec<u8>,
            timestamp: u64,
            // added this new timestamp in the future:
            #[serde(default)]
            new_timestamp: Option<u64>,
        }

        impl PartialEq<TripleMessage> for NewTripleMessage {
            fn eq(&self, other: &TripleMessage) -> bool {
                self.id == other.id
                    && self.epoch == other.epoch
                    && self.from == other.from
                    && self.data == other.data
                    && self.timestamp == other.timestamp
            }
        }

        let from = Participant::from(1337);
        let (cipher_sk, cipher_pk) = mpc_keys::hpke::generate();
        let sign_sk =
            near_crypto::SecretKey::from_seed(near_crypto::KeyType::ED25519, "sign-encrypt1");
        let info = ParticipantInfo {
            sign_pk: sign_sk.public_key(),
            cipher_pk,
            ..ParticipantInfo::new(from.into())
        };
        let mut participants = Participants::default();
        participants.insert(&from, info.clone());
        let participants = ParticipantMap::One(participants);

        // Test forward compatibility
        let old_batch = vec![
            Message::Triple(TripleMessage {
                id: 1234,
                epoch: 0,
                from,
                data: vec![128; 1024],
                timestamp: 1234567,
            }),
            Message::Generating(GeneratingMessage {
                from,
                data: vec![8; 512],
            }),
            Message::Signature(SignatureMessage {
                id: SignId::new([7; 32]),
                proposer: from,
                presignature_id: 1234,
                epoch: 0,
                from,
                data: vec![78; 1222],
                timestamp: 1234567,
            }),
        ];
        let encrypted = SignedMessage::encrypt(&old_batch, from, &sign_sk, &info).unwrap();
        let new_batch: Vec<NewMessage> = NewSignedMessage::decrypt(&encrypted, &cipher_sk);
        assert_eq!(
            new_batch, old_batch,
            "encrypt/decrypt failed forward compatibility"
        );

        // Test backward compatibility
        let new_batch = vec![
            NewMessage::Triple(NewTripleMessage {
                id: 1234,
                epoch: 0,
                from,
                data: vec![128u8; 1024],
                timestamp: 1234567,
                new_timestamp: Some(777),
            }),
            NewMessage::NewVariant("hello".to_string()),
        ];
        let new_ciphered = NewSignedMessage::encrypt(&new_batch, from, &sign_sk, &info.cipher_pk);
        let old_batch: Vec<Message> =
            SignedMessage::decrypt(&new_ciphered, &info.account_id, &cipher_sk, &participants)
                .unwrap();
        assert_eq!(
            new_batch, old_batch,
            "encrypt/decrypt failed backward compatibility"
        );
    }

    #[test]
    fn test_encrypt_size() {
        let epoch = 1;
        let from = Participant::from(0);
        let batch = vec![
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
        ];

        let batch_bytesize = batch.iter().map(|msg| msg.size()).sum::<usize>();

        let (_cipher_sk, cipher_pk) = hpke::generate();
        let sign_sk =
            near_crypto::SecretKey::from_seed(near_crypto::KeyType::ED25519, "sign-encrypt0");
        let to = ParticipantInfo {
            cipher_pk,
            ..ParticipantInfo::new(1)
        };
        let ciphered = SignedMessage::encrypt(&batch, from, &sign_sk, &to).unwrap();
        let ciphered_bytesize = ciphered.text.len();

        let margin_percent = 0.05;
        let margin_of_err = (batch_bytesize as f64 * margin_percent) as usize;
        assert!(
            ((batch_bytesize - margin_of_err)..(batch_bytesize + margin_of_err))
                .contains(&ciphered_bytesize),
            "ciphered message size is not within 5% of the original message size"
        );
    }
}
