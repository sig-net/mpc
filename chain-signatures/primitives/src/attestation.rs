//! Outcome metadata shared by response signing, persistence and Midnight events.

use crate::KeyVersion;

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
}

impl std::fmt::Display for AttestationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidOutcome(kind) => write!(f, "invalid attestation outcome kind {kind}"),
            Self::NonemptyFailureOutput => {
                f.write_str("Failed and Unviable attestations require empty output")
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
}
