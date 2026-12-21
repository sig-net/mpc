//! Consistency checks for canonical Midnight response requests at external boundaries.

use anyhow::Context as _;
use mpc_primitives::{AttestationHasher, IndexedSignRequest, PublishedAttestation};

/// Midnight's Compact `(H, E)` attestation hash binding (`doc/bidirectional-wire.md` §3.2.1).
pub const ATTESTATION_HASHER: AttestationHasher = AttestationHasher::new(
    mpc_compact_hashing::compute_attested_output_hash,
    mpc_compact_hashing::compute_attestation_digest,
);

/// Derive the published metadata after checking a final response against its signed payload.
/// Callers route Midnight requests here; initial signature responses have no attestation.
pub fn validate_attestation_response(
    request: &IndexedSignRequest,
) -> anyhow::Result<PublishedAttestation> {
    ATTESTATION_HASHER
        .validate_response(request)
        .context("invalid Midnight attestation response")
}
