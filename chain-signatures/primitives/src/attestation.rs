//! Outcome metadata and `(H, E)` hashing shared by V1 attestation response signing,
//! persistence, and event settlement.

use crate::{IndexedSignRequest, KeyVersion, SignKind};

/// Variant indices of the SDK Compact `OutputKind` enum.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
#[repr(u8)]
pub enum AttestationOutcomeKind {
    Executed = 0,
    Failed = 1,
    Unviable = 2,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AttestationError {
    InvalidOutcome(u8),
    NonemptyFailureOutput,
    NotAResponseRequest,
    MissingMetadata,
    KeyVersionMismatch,
    PayloadMismatch,
}

impl std::fmt::Display for AttestationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidOutcome(kind) => write!(f, "invalid attestation outcome kind {kind}"),
            Self::NonemptyFailureOutput => {
                f.write_str("Failed and Unviable attestations require empty output")
            }
            Self::NotAResponseRequest => {
                f.write_str("V1 attestation requires a RespondBidirectional request")
            }
            Self::MissingMetadata => f.write_str("attestation metadata is missing"),
            Self::KeyVersionMismatch => {
                f.write_str("attestation key version does not match the signing request")
            }
            Self::PayloadMismatch => {
                f.write_str("attestation digest does not match the signed payload")
            }
        }
    }
}

impl std::error::Error for AttestationError {}

impl TryFrom<u8> for AttestationOutcomeKind {
    type Error = AttestationError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            0 => Ok(Self::Executed),
            1 => Ok(Self::Failed),
            2 => Ok(Self::Unviable),
            other => Err(AttestationError::InvalidOutcome(other)),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub struct AttestationMetadata {
    /// The request's key version. The digest does not hash it (the request ID binds it); it stays
    /// because checkpoints encode this struct, so removing it changes their digests.
    pub key_version: KeyVersion,
    pub block_height: u64,
    pub outcome_kind: AttestationOutcomeKind,
}

impl AttestationMetadata {
    pub fn validate_output(&self, output: &[u8]) -> Result<(), AttestationError> {
        if self.outcome_kind != AttestationOutcomeKind::Executed && !output.is_empty() {
            return Err(AttestationError::NonemptyFailureOutput);
        }
        Ok(())
    }
}

/// Metadata carried by a canonical V1 `RespondBidirectionalEvent`.
/// The output itself travels off chain; its length, hash and the digest
/// over them travel here, so the event alone determines the signed digest.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PublishedAttestation {
    pub block_height: u64,
    pub outcome_kind: AttestationOutcomeKind,
    pub serialized_output_length: u64,
    pub output_hash: [u8; 32],
    pub digest: [u8; 32],
}

/// A source chain's `(H, E)` hash binding for V1 `RespondBidirectionalEventV1`
/// attestations (`doc/bidirectional-wire.md` §3.2.1).
#[derive(Clone, Copy, Debug)]
pub struct AttestationHasher {
    output_hash: fn(output: &[u8]) -> [u8; 32],
    attestation_digest: fn(
        request_id: &[u8; 32],
        metadata: &AttestationMetadata,
        serialized_output_length: u64,
        output_hash: &[u8; 32],
    ) -> [u8; 32],
}

impl AttestationHasher {
    pub const fn new(
        output_hash: fn(output: &[u8]) -> [u8; 32],
        attestation_digest: fn(
            request_id: &[u8; 32],
            metadata: &AttestationMetadata,
            serialized_output_length: u64,
            output_hash: &[u8; 32],
        ) -> [u8; 32],
    ) -> Self {
        Self {
            output_hash,
            attestation_digest,
        }
    }

    pub fn compute_output_hash(&self, output: &[u8]) -> [u8; 32] {
        (self.output_hash)(output)
    }

    pub fn compute_digest(
        &self,
        request_id: &[u8; 32],
        metadata: &AttestationMetadata,
        serialized_output_length: u64,
        output_hash: &[u8; 32],
    ) -> [u8; 32] {
        (self.attestation_digest)(request_id, metadata, serialized_output_length, output_hash)
    }

    pub fn compute_hash(
        &self,
        request_id: &[u8; 32],
        metadata: &AttestationMetadata,
        output: &[u8],
    ) -> Result<[u8; 32], AttestationError> {
        metadata.validate_output(output)?;
        Ok(self.compute_digest(
            request_id,
            metadata,
            output.len() as u64,
            &self.compute_output_hash(output),
        ))
    }

    /// Derive the [`PublishedAttestation`] for a `RespondBidirectional` request after
    /// verifying that its stored metadata and output bind to its signed payload.
    pub fn validate_response(
        &self,
        request: &IndexedSignRequest,
    ) -> Result<PublishedAttestation, AttestationError> {
        let SignKind::RespondBidirectional(response) = &request.kind else {
            return Err(AttestationError::NotAResponseRequest);
        };
        let metadata = response
            .attestation
            .as_ref()
            .ok_or(AttestationError::MissingMetadata)?;
        if metadata.key_version != request.args.key_version {
            return Err(AttestationError::KeyVersionMismatch);
        }
        metadata.validate_output(&response.output)?;
        let serialized_output_length = response.output.len() as u64;
        let output_hash = self.compute_output_hash(&response.output);
        let digest = self.compute_digest(
            &request.id.request_id,
            metadata,
            serialized_output_length,
            &output_hash,
        );
        if request.args.payload.to_bytes().as_slice() != digest {
            return Err(AttestationError::PayloadMismatch);
        }
        Ok(PublishedAttestation {
            block_height: metadata.block_height,
            outcome_kind: metadata.outcome_kind,
            serialized_output_length,
            output_hash,
            digest,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn attestation_metadata_preserves_checkpoint_encoding() {
        for (outcome, fixture) in [
            (
                AttestationOutcomeKind::Executed,
                "a36b6b65795f76657273696f6e016c626c6f636b5f686569676874182a6c6f7574636f6d655f6b696e64684578656375746564",
            ),
            (
                AttestationOutcomeKind::Failed,
                "a36b6b65795f76657273696f6e016c626c6f636b5f686569676874182a6c6f7574636f6d655f6b696e64664661696c6564",
            ),
            (
                AttestationOutcomeKind::Unviable,
                "a36b6b65795f76657273696f6e016c626c6f636b5f686569676874182a6c6f7574636f6d655f6b696e6468556e766961626c65",
            ),
        ] {
            let metadata = AttestationMetadata {
                key_version: crate::LEGACY_MPC_KEY_VERSION_1,
                block_height: 42,
                outcome_kind: outcome,
            };
            let fixture = hex::decode(fixture).unwrap();
            let mut encoded = Vec::new();
            ciborium::into_writer(&metadata, &mut encoded).unwrap();
            assert_eq!(encoded, fixture);
            let recovered: AttestationMetadata = ciborium::from_reader(fixture.as_slice()).unwrap();
            assert_eq!(recovered, metadata);
        }
    }

    #[test]
    fn outcome_tags_match_the_sdk_enum() {
        for (kind, tag) in [
            (AttestationOutcomeKind::Executed, 0),
            (AttestationOutcomeKind::Failed, 1),
            (AttestationOutcomeKind::Unviable, 2),
        ] {
            assert_eq!(kind as u8, tag);
            assert_eq!(AttestationOutcomeKind::try_from(tag), Ok(kind));
        }
        for tag in 3..=255 {
            assert_eq!(
                AttestationOutcomeKind::try_from(tag),
                Err(AttestationError::InvalidOutcome(tag))
            );
        }
    }

    #[test]
    fn only_executed_can_carry_output() {
        for outcome in [
            AttestationOutcomeKind::Executed,
            AttestationOutcomeKind::Failed,
            AttestationOutcomeKind::Unviable,
        ] {
            let metadata = AttestationMetadata {
                key_version: crate::LATEST_MPC_KEY_VERSION,
                block_height: 42,
                outcome_kind: outcome,
            };
            assert!(metadata.validate_output(&[]).is_ok());
            assert_eq!(
                metadata.validate_output(&[1]).is_ok(),
                outcome == AttestationOutcomeKind::Executed
            );
        }
    }

    #[test]
    fn attestation_hasher_validates_response_and_rejects_mismatches() {
        use crate::{
            BidirectionalTxId, Chain, LATEST_MPC_KEY_VERSION, RespondBidirectionalTx, ScalarExt,
            SignArgs, SignId,
        };
        use sha3::{Digest as _, Sha3_256};

        fn test_output_hash(output: &[u8]) -> [u8; 32] {
            Sha3_256::new()
                .chain_update([6u8])
                .chain_update(output)
                .finalize()
                .into()
        }

        fn test_digest(
            request_id: &[u8; 32],
            metadata: &AttestationMetadata,
            serialized_output_length: u64,
            output_hash: &[u8; 32],
        ) -> [u8; 32] {
            Sha3_256::new()
                .chain_update([1u8])
                .chain_update(request_id)
                .chain_update(metadata.block_height.to_le_bytes())
                .chain_update([metadata.outcome_kind as u8])
                .chain_update(serialized_output_length.to_le_bytes())
                .chain_update(output_hash)
                .finalize()
                .into()
        }

        const HASHER: AttestationHasher = AttestationHasher::new(test_output_hash, test_digest);

        let request_id = [0x42; 32];
        let metadata = AttestationMetadata {
            key_version: LATEST_MPC_KEY_VERSION,
            block_height: 99,
            outcome_kind: AttestationOutcomeKind::Executed,
        };
        let output = vec![1, 2, 3];
        let digest = HASHER
            .compute_hash(&request_id, &metadata, &output)
            .unwrap();
        let payload = k256::Scalar::from_bytes(digest).unwrap();
        let valid = IndexedSignRequest::respond_bidirectional(
            SignId::new(request_id),
            SignArgs {
                entropy: [0; 32],
                epsilon: k256::Scalar::ONE,
                payload,
                path: String::new(),
                key_version: LATEST_MPC_KEY_VERSION,
            },
            Chain::Midnight,
            0,
            RespondBidirectionalTx {
                tx_id: BidirectionalTxId([0xab; 32]),
                output: output.clone(),
                attestation: Some(metadata),
                outcome_kind: Some(AttestationOutcomeKind::Executed),
                origin_indexed_at: None,
                chain_ctx: None,
            },
        );
        let published = HASHER.validate_response(&valid).unwrap();
        assert_eq!(published.block_height, 99);
        assert_eq!(published.outcome_kind, AttestationOutcomeKind::Executed);
        assert_eq!(published.serialized_output_length, 3);
        assert_eq!(published.digest, digest);

        let mut non_response = valid.clone();
        non_response.kind = SignKind::Sign;
        assert_eq!(
            HASHER.validate_response(&non_response),
            Err(AttestationError::NotAResponseRequest)
        );

        let mut missing_meta = valid.clone();
        let SignKind::RespondBidirectional(tx) = &mut missing_meta.kind else {
            unreachable!()
        };
        tx.attestation = None;
        assert_eq!(
            HASHER.validate_response(&missing_meta),
            Err(AttestationError::MissingMetadata)
        );

        let mut wrong_kv = valid.clone();
        wrong_kv.args.key_version += 1;
        assert_eq!(
            HASHER.validate_response(&wrong_kv),
            Err(AttestationError::KeyVersionMismatch)
        );

        let mut nonempty_failed = valid.clone();
        let SignKind::RespondBidirectional(tx) = &mut nonempty_failed.kind else {
            unreachable!()
        };
        tx.attestation.as_mut().unwrap().outcome_kind = AttestationOutcomeKind::Failed;
        assert_eq!(
            HASHER.validate_response(&nonempty_failed),
            Err(AttestationError::NonemptyFailureOutput)
        );

        let mut wrong_payload = valid;
        wrong_payload.args.payload += k256::Scalar::ONE;
        assert_eq!(
            HASHER.validate_response(&wrong_payload),
            Err(AttestationError::PayloadMismatch)
        );
    }
}
