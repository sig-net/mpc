use deadpool_redis::Pool;
use near_sdk::AccountId;
use redis::{FromRedisValue, RedisError, RedisWrite, ToRedisArgs};
use serde::{Deserialize, Serialize};

use cait_sith::protocol::Participant;

use crate::protocol::triple::{Triple, TripleId};

use super::protocol_storage::{
    ArtifactReservation, ArtifactSlot, ArtifactTaken, ArtifactTakenDropper, Initializing,
    ProtocolArtifact, ProtocolStorage, Ready,
};

pub type TripleStorage<Phase = Ready> = ProtocolStorage<TriplePair, Phase>;
pub type TriplePairSlot = ArtifactSlot<TriplePair>;
pub type TriplesTaken = ArtifactTaken<TriplePair>;
pub type TriplesTakenDropper = ArtifactTakenDropper<TriplePair>;
pub type TriplesReserved = ArtifactReservation<TriplePair>;

/// A pair of completed triples.
#[derive(Debug, Serialize, Deserialize)]
pub struct TriplePair {
    pub id: TripleId,
    pub triple0: Triple,
    pub triple1: Triple,
    /// Nodes still holding this artifact
    #[serde(skip, default)]
    pub holders: Option<Vec<Participant>>,
}

// TODO(#1269): assert !Serialize once Rule 5 removes Redis secret serialization.
static_assertions::assert_not_impl_any!(TriplePair: std::fmt::Display);

impl TriplePair {
    pub fn storage(pool: &Pool, account_id: &AccountId) -> TripleStorage<Initializing> {
        ProtocolStorage::new(pool, account_id, "triples")
    }

    pub fn ready_storage(pool: &Pool, account_id: &AccountId, me: Participant) -> TripleStorage {
        ProtocolStorage::ready(pool, account_id, "triples", me)
    }
}

impl ProtocolArtifact for TriplePair {
    const METRIC_LABEL: &'static str = "triple";
    type Id = TripleId;

    fn id(&self) -> Self::Id {
        self.id
    }

    fn participants(&self) -> &[Participant] {
        &self.triple0.public.participants
    }

    fn holders(&self) -> Option<&[Participant]> {
        self.holders.as_deref()
    }

    fn set_holders(&mut self, holders: Vec<Participant>) {
        self.holders = Some(holders);
    }
}

impl ToRedisArgs for TriplePair {
    fn write_redis_args<W>(&self, out: &mut W)
    where
        W: ?Sized + RedisWrite,
    {
        match serde_json::to_string(self) {
            Ok(json) => out.write_arg(json.as_bytes()),
            Err(e) => {
                tracing::error!("Failed to serialize TriplePair: {}", e);
                out.write_arg("failed_to_serialize".as_bytes())
            }
        }
    }
}

impl FromRedisValue for TriplePair {
    fn from_redis_value(v: &redis::Value) -> redis::RedisResult<Self> {
        let json = String::from_redis_value(v)?;

        serde_json::from_str(&json).map_err(|e| {
            RedisError::from((
                redis::ErrorKind::TypeError,
                "Failed to deserialize TriplePair",
                e.to_string(),
            ))
        })
    }
}

#[cfg(feature = "test-feature")]
impl<Phase> ProtocolStorage<TriplePair, Phase> {
    pub fn triple_key(&self) -> &str {
        self.artifact_key()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::triple::Triple;
    use cait_sith::triples::{TriplePub, TripleShare};
    use mpc_primitives::ScalarExt as _;

    fn triple() -> Triple {
        #[allow(clippy::disallowed_types)] // constructing a test secret scalar share
        let share = TripleShare {
            a: Secp256k1Scalar::from_bytes([0x2a; 32]).unwrap(),
            b: Secp256k1Scalar::from_bytes([0x2a; 32]).unwrap(),
            c: Secp256k1Scalar::from_bytes([0x2a; 32]).unwrap(),
        };
        Triple {
            share,
            public: TriplePub {
                big_a: Secp256k1Affine::default(),
                big_b: Secp256k1Affine::default(),
                big_c: Secp256k1Affine::default(),
                participants: vec![],
                threshold: 1,
            },
        }
    }

    type Secp256k1Scalar = <k256::Secp256k1 as k256::elliptic_curve::CurveArithmetic>::Scalar;
    type Secp256k1Affine = <k256::Secp256k1 as k256::elliptic_curve::CurveArithmetic>::AffinePoint;

    /// `TriplePair`'s derived `Debug` delegates to `Triple`'s redacting impl,
    /// so neither of its two shares can leak.
    #[test]
    fn triple_pair_debug_redacts_both_shares() {
        let pair = TriplePair {
            id: 42,
            triple0: triple(),
            triple1: triple(),
            holders: None,
        };

        let rendered = format!("{pair:?}");
        assert_eq!(
            rendered.matches("[REDACTED]").count(),
            2,
            "expected two redaction markers in Debug output"
        );
        let secret_hex = hex::encode(Secp256k1Scalar::from_bytes([0x2a; 32]).unwrap().to_bytes());
        assert!(
            !rendered.contains(&secret_hex),
            "secret share leaked in Debug output"
        );
        assert!(
            !rendered.contains("3qbR1eZRqXUWroWKKYhbDmR3FfqTHfqSU8zZSxtANzYh"),
            "secret share leaked as base58"
        );
    }
}
