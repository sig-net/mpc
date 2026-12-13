//! Property tests for Compact hashing (see
//! `doc/fuzzing-and-chaos-testing.md` §3.5): the attested-output hash is
//! deterministic and invariant under trailing-zero padding only while the
//! padding stays inside the last field-element chunk, `compute_attestation_hash`
//! agrees with `compute_attestation_digest` over the output's hash and length,
//! non-Executed outcomes refuse output, and the digest is sensitive to every
//! input it commits to.

use mpc_compact_hashing::{
    compute_attestation_digest, compute_attestation_hash, compute_attested_output_hash,
};
use mpc_primitives::{AttestationError, AttestationMetadata, AttestationOutcomeKind};
use proptest::prelude::*;

/// Bytes per field element in `midnight-transient-crypto`'s
/// `FieldRepr for [u8]`: chunks are taken from the end of the slice, so
/// appending zero bytes leaves the repr unchanged exactly while no new
/// field element is created -- i.e. while `len` and `len + k` have the same
/// `div_ceil(31)` chunk count. Crossing a 31-byte boundary prepends a zero
/// field element to the hash preimage, so the doc comment's blanket
/// "outputs that differ only in trailing zero bytes hash alike" does not
/// hold at those lengths (nor for the empty output, which has no field
/// elements at all while `[0]` has one zero element).
const FIELD_BYTES: usize = 31;

fn outcome(index: u8) -> AttestationOutcomeKind {
    match index % 3 {
        0 => AttestationOutcomeKind::Executed,
        1 => AttestationOutcomeKind::Failed,
        _ => AttestationOutcomeKind::Unviable,
    }
}

fn metadata(key_version: u32, block_height: u64, outcome_index: u8) -> AttestationMetadata {
    AttestationMetadata {
        key_version,
        block_height,
        outcome_kind: outcome(outcome_index),
    }
}

proptest! {
    /// (a) Arbitrary bounded output bytes hash deterministically, and
    /// appending `k` zero bytes preserves the hash exactly while the padded
    /// length stays in the same 31-byte field-chunk count (see
    /// `FIELD_BYTES` -- the weakened form of the lib.rs doc comment).
    #[test]
    fn attested_output_hash_deterministic_and_trailing_zero_within_chunk(
        output in prop::collection::vec(any::<u8>(), 0..=4096),
        zeros in 0..8usize,
    ) {
        let hash = compute_attested_output_hash(&output);
        prop_assert_eq!(hash, compute_attested_output_hash(&output));

        let same_chunk_count = output.len().div_ceil(FIELD_BYTES)
            == output.len().saturating_add(zeros).div_ceil(FIELD_BYTES);
        if same_chunk_count {
            let mut padded = output.clone();
            padded.resize(padded.len() + zeros, 0);
            prop_assert_eq!(hash, compute_attested_output_hash(&padded));
        }
    }

    /// (b) `compute_attestation_hash` is the digest over the output's
    /// length and hash; its only error is the typed `AttestationError`
    /// (never a panic), exactly when a non-Executed outcome carries output.
    #[test]
    fn attestation_hash_matches_digest_or_typed_error(
        request_id in any::<[u8; 32]>(),
        key_version in any::<u32>(),
        block_height in any::<u64>(),
        outcome_index in 0..3u8,
        output in prop::collection::vec(any::<u8>(), 0..=512),
    ) {
        let metadata = metadata(key_version, block_height, outcome_index);
        let expected = compute_attestation_digest(
            &request_id,
            &metadata,
            output.len() as u64,
            &compute_attested_output_hash(&output),
        );
        match compute_attestation_hash(&request_id, &metadata, &output) {
            Ok(digest) => prop_assert_eq!(digest, expected),
            Err(error) => {
                prop_assert_eq!(error, AttestationError::NonemptyFailureOutput);
                prop_assert_ne!(metadata.outcome_kind, AttestationOutcomeKind::Executed);
                prop_assert!(!output.is_empty());
            }
        }
    }

    /// (b) A non-Executed outcome with non-empty output is refused; with
    /// empty output it attests normally.
    #[test]
    fn non_executed_outcome_refuses_nonempty_output(
        request_id in any::<[u8; 32]>(),
        key_version in any::<u32>(),
        block_height in any::<u64>(),
        outcome_index in 1..3u8,
        output in prop::collection::vec(any::<u8>(), 1..=64),
    ) {
        let metadata = metadata(key_version, block_height, outcome_index);
        prop_assert_eq!(
            compute_attestation_hash(&request_id, &metadata, &output),
            Err(AttestationError::NonemptyFailureOutput)
        );
        prop_assert!(compute_attestation_hash(&request_id, &metadata, &[]).is_ok());
    }

    /// (c) The digest never panics on arbitrary inputs and is deterministic.
    /// (`key_version` is deliberately not a digest input -- the SDK digest
    /// binds it through the request ID -- so it is not varied for
    /// sensitivity below.)
    #[test]
    fn attestation_digest_deterministic(
        request_id in any::<[u8; 32]>(),
        key_version in any::<u32>(),
        block_height in any::<u64>(),
        outcome_index in 0..3u8,
        length in any::<u64>(),
        output_hash in any::<[u8; 32]>(),
    ) {
        let metadata = metadata(key_version, block_height, outcome_index);
        let digest = compute_attestation_digest(
            &request_id,
            &metadata,
            length,
            &output_hash,
        );
        prop_assert_eq!(
            digest,
            compute_attestation_digest(&request_id, &metadata, length, &output_hash)
        );
    }

    /// (c) Sensitivity: changing exactly one committed input -- a request
    /// ID byte, the block height, the outcome, the serialized length, or an
    /// output-hash byte -- changes the digest. A collision between two
    /// distinct preimages under the transient (Poseidon-style) hash is
    /// cryptographically negligible, the same assumption the inline
    /// `attestation_hash_binds_every_field_and_output_length` test makes.
    #[test]
    fn attestation_digest_sensitive_to_every_input(
        request_id in any::<[u8; 32]>(),
        key_version in any::<u32>(),
        block_height in any::<u64>(),
        outcome_index in 0..3u8,
        length in any::<u64>(),
        output_hash in any::<[u8; 32]>(),
        selector in 0..5u8,
        byte_index in 0..32usize,
        bit in 0..8u8,
    ) {
        let metadata = metadata(key_version, block_height, outcome_index);
        let baseline = compute_attestation_digest(
            &request_id,
            &metadata,
            length,
            &output_hash,
        );

        let mask = 1u8 << bit;
        let (request_id, metadata, length, output_hash) = match selector {
            0 => {
                let mut request_id = request_id;
                request_id[byte_index] ^= mask;
                (request_id, metadata, length, output_hash)
            }
            1 => (
                request_id,
                AttestationMetadata {
                    block_height: block_height.wrapping_add(1),
                    ..metadata
                },
                length,
                output_hash,
            ),
            2 => (
                request_id,
                AttestationMetadata {
                    outcome_kind: outcome(outcome_index + 1),
                    ..metadata
                },
                length,
                output_hash,
            ),
            3 => (request_id, metadata, length.wrapping_add(1), output_hash),
            _ => {
                let mut output_hash = output_hash;
                output_hash[byte_index] ^= mask;
                (request_id, metadata, length, output_hash)
            }
        };
        let mutated = compute_attestation_digest(
            &request_id,
            &metadata,
            length,
            &output_hash,
        );
        prop_assert_ne!(mutated, baseline);
    }
}

/// Deterministic sweep of every residue around the first field-chunk
/// boundaries, which random lengths only rarely cross: padding preserves
/// the hash inside a chunk count and changes it across one (the differing
/// preimages collide only with negligible probability).
#[test]
fn trailing_zero_invariance_holds_exactly_within_a_chunk() {
    for length in 0..=130usize {
        let output: Vec<u8> = (0..length).map(|byte| byte as u8).collect();
        let hash = compute_attested_output_hash(&output);
        for zeros in 1..8usize {
            let mut padded = output.clone();
            padded.resize(padded.len() + zeros, 0);
            let padded_hash = compute_attested_output_hash(&padded);
            if length.div_ceil(FIELD_BYTES) == (length + zeros).div_ceil(FIELD_BYTES) {
                assert_eq!(hash, padded_hash, "length {length} + {zeros} zeros");
            } else {
                assert_ne!(hash, padded_hash, "length {length} + {zeros} zeros");
            }
        }
    }
}
