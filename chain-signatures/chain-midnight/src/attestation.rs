//! Consistency checks for canonical Midnight response requests at external boundaries.

use anyhow::Context as _;
use mpc_primitives::{AttestationHasher, IndexedSignRequest, PublishedAttestation, SignKind};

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
    let SignKind::RespondBidirectional(response) = &request.kind else {
        anyhow::bail!("Midnight attestation requires a RespondBidirectional request");
    };
    let metadata = response
        .attestation
        .as_ref()
        .context("Midnight attestation metadata is missing")?;
    anyhow::ensure!(
        metadata.key_version == request.args.key_version,
        "Midnight attestation key version does not match the signing request"
    );
    metadata.validate_output(&response.output)?;
    let serialized_output_length = response.output.len() as u64;
    let output_hash = ATTESTATION_HASHER.compute_output_hash(&response.output);
    let digest = ATTESTATION_HASHER.compute_digest(
        &request.id.request_id,
        metadata,
        serialized_output_length,
        &output_hash,
    );
    anyhow::ensure!(
        request.args.payload.to_bytes().as_slice() == digest,
        "Midnight attestation digest does not match the signed payload"
    );
    Ok(PublishedAttestation {
        block_height: metadata.block_height,
        outcome_kind: metadata.outcome_kind,
        serialized_output_length,
        output_hash,
        digest,
    })
}
