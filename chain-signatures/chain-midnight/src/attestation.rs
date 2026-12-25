//! Consistency checks for canonical Midnight response requests at external boundaries.

use anyhow::Context as _;
pub use mpc_compact_hashing::ATTESTATION_HASHER;
use mpc_primitives::{IndexedSignRequest, PublishedAttestation};

/// Derive the published metadata after checking a final response against its signed payload.
/// Callers route Midnight requests here; initial signature responses have no attestation.
pub fn validate_attestation_response(
    request: &IndexedSignRequest,
) -> anyhow::Result<PublishedAttestation> {
    ATTESTATION_HASHER
        .validate_response(request)
        .context("invalid Midnight attestation response")
}
