use crate::sign_bidirectional::BidirectionalTxExt;
use anyhow::Context as _;
use k256::Scalar;
use mpc_crypto::ScalarExt;
use mpc_primitives::{
    AttestationError, AttestationHasher, AttestationMetadata, AttestationOutcomeKind,
    BidirectionalTx, Chain, ChainConfig as _, IndexedSignRequest, KeyVersion, PublicKey,
    PublishedAttestation, RespondBidirectionalEvent, RespondBidirectionalSerializedOutput,
    RespondBidirectionalTx, RespondEncoding, SerDeserFormat, SignArgs, SignId, SignKind,
};
use mpc_utils::time::current_unix_timestamp;
use sha3::{Digest as _, Sha3_256};
use std::sync::Arc;

const MAGIC_ERROR_PREFIX: [u8; 4] = [0xde, 0xad, 0xbe, 0xef];

/// How a source chain signs and verifies bidirectional responses.
#[derive(Clone, Copy)]
pub(crate) enum ResponsePolicy {
    /// Legacy response signed over `keccak256(request_id || output)`.
    InlineOutput,
    /// V1 attestation signed over the source chain's `(H, E)` attestation digest
    /// (`doc/bidirectional-wire.md` §3.2.1).
    AttestedDigest(AttestationHasher),
}

pub(crate) fn response_policy(source_chain: Chain) -> anyhow::Result<ResponsePolicy> {
    match source_chain {
        Chain::Midnight => Ok(ResponsePolicy::AttestedDigest(
            mpc_chain_midnight::ATTESTATION_HASHER,
        )),
        Chain::NEAR | Chain::Ethereum | Chain::Solana | Chain::Bitcoin | Chain::Canton => {
            Ok(ResponsePolicy::InlineOutput)
        }
        Chain::Tron | Chain::Zcash => {
            anyhow::bail!("{source_chain} is not a supported source chain")
        }
    }
}

/// Recovered final responses must match their source chain's [`ResponsePolicy`]:
/// attested-digest chains bind stored metadata and output to the signed payload,
/// while inline-output chains carry no attestation metadata.
pub(crate) fn validate_response_signing_request(
    request: &IndexedSignRequest,
) -> anyhow::Result<()> {
    let SignKind::RespondBidirectional(response) = &request.kind else {
        return Ok(());
    };
    match response_policy(request.chain)? {
        ResponsePolicy::AttestedDigest(hasher) => {
            hasher
                .validate_response(request)
                .with_context(|| format!("invalid {} attestation response", request.chain))?;
            Ok(())
        }
        ResponsePolicy::InlineOutput => {
            anyhow::ensure!(
                response.attestation.is_none(),
                "{} inline-output response carries unexpected attestation metadata",
                request.chain
            );
            Ok(())
        }
    }
}

fn is_failed_execution_response(response: &RespondBidirectionalTx) -> bool {
    let outcome_kind = response
        .outcome_kind
        .or(response.attestation.map(|metadata| metadata.outcome_kind));
    match outcome_kind {
        Some(outcome_kind) => outcome_kind != AttestationOutcomeKind::Executed,
        None => is_failed_output(&response.output),
    }
}

/// Whether an inline-output response whose outcome is not recorded reports a failed
/// execution. A successful output may also begin with the prefix.
fn is_failed_output(output: &[u8]) -> bool {
    output.starts_with(&MAGIC_ERROR_PREFIX)
}

/// Whether the response `event` publishes reports a failed execution. On inline-output
/// chains the event carries only the output, so an output equal to this node's `own`
/// takes its recorded outcome.
pub(crate) fn published_failure(
    event: &RespondBidirectionalEvent,
    own: &RespondBidirectionalTx,
) -> bool {
    match (&event.attestation, &event.output) {
        (Some(published), _) => published.outcome_kind != AttestationOutcomeKind::Executed,
        (None, Some(output)) if *output != own.output => is_failed_output(output),
        (None, _) => is_failed_execution_response(own),
    }
}
/// The key tweak and payload a genuine published V1 attestation response for `tx` is signed with.
pub(crate) fn published_attested_signing_args(
    hasher: AttestationHasher,
    tx: &BidirectionalTx,
    published: &PublishedAttestation,
) -> anyhow::Result<(Scalar, Scalar)> {
    let payload = published_attested_payload(hasher, &tx.request_id, tx.key_version, published)?;
    let epsilon = response_key(tx)?;
    Ok((epsilon, payload))
}

/// The payload a genuine published V1 attestation response for `request_id` is signed with,
/// recomputed from the event alone: the digest covers the output's length and hash, both
/// carried by the event, so a node that never observed the outcome still binds the response
/// to this request. The digest does not cover the key version; epsilon binds it.
fn published_attested_payload(
    hasher: AttestationHasher,
    request_id: &[u8; 32],
    key_version: KeyVersion,
    published: &PublishedAttestation,
) -> Result<Scalar, AttestationError> {
    if published.outcome_kind != AttestationOutcomeKind::Executed
        && published.serialized_output_length != 0
    {
        return Err(AttestationError::NonemptyFailureOutput);
    }
    let metadata = AttestationMetadata {
        key_version,
        block_height: published.block_height,
        outcome_kind: published.outcome_kind,
    };
    let digest = hasher.compute_digest(
        request_id,
        &metadata,
        published.serialized_output_length,
        &published.output_hash,
    );
    if digest != published.digest {
        return Err(AttestationError::DigestMismatch);
    }
    Scalar::from_bytes(digest).ok_or(AttestationError::DigestNotScalar)
}

/// Recomputed signing payload of a `RespondBidirectionalEvent` under its source chain's
/// [`ResponsePolicy`].
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum PublishedEventPayload {
    /// V1 attestation event whose `published` digest was recomputed and matched.
    Attested {
        payload: Scalar,
        published: PublishedAttestation,
    },
    /// Legacy inline-output event carrying `output`.
    Inline(Scalar),
    /// Legacy inline-output event omitting `output`.
    Omitted,
}

/// Recompute the signed payload a `RespondBidirectionalEvent` publishes under its source
/// chain's [`ResponsePolicy`].
pub(crate) fn published_event_payload(
    event: &RespondBidirectionalEvent,
    key_version: KeyVersion,
) -> anyhow::Result<PublishedEventPayload> {
    match response_policy(event.chain)? {
        ResponsePolicy::AttestedDigest(hasher) => {
            let published = event
                .attestation
                .with_context(|| format!("{} response lacks attestation metadata", event.chain))?;
            let payload =
                published_attested_payload(hasher, &event.request_id, key_version, &published)?;
            Ok(PublishedEventPayload::Attested { payload, published })
        }
        ResponsePolicy::InlineOutput => match event.output.as_deref() {
            Some(output) => Ok(PublishedEventPayload::Inline(published_output_payload(
                event.chain,
                &event.request_id,
                output,
            )?)),
            None => Ok(PublishedEventPayload::Omitted),
        },
    }
}

/// Outcome of verifying a `RespondBidirectionalEvent` for a request whose execution
/// this node has not observed yet.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum UnobservedResponse {
    /// V1 attestation signature verified against the recomputed digest.
    Attested(PublishedAttestation),
    /// Legacy inline-output signature verified against the carried output.
    InlineVerified,
    /// Event omits inline output or fails legacy verification; keep the request pending.
    KeepPending,
}

pub(crate) fn verify_unobserved_published_response(
    tx: &BidirectionalTx,
    event: &RespondBidirectionalEvent,
    root_pk: PublicKey,
) -> anyhow::Result<UnobservedResponse> {
    anyhow::ensure!(
        event.chain == tx.source_chain,
        "response event chain {} does not match request source chain {}",
        event.chain,
        tx.source_chain
    );
    let sign_id = tx.sign_id();
    match response_policy(tx.source_chain)? {
        ResponsePolicy::AttestedDigest(hasher) => {
            let published = event
                .attestation
                .with_context(|| format!("{} response lacks attestation metadata", event.chain))?;
            let (epsilon, payload) = published_attested_signing_args(hasher, tx, &published)?;
            mpc_crypto::verify_signature(root_pk, epsilon, payload, &event.signature)
                .with_context(|| {
                    format!("respond event carried invalid signature for sign id {sign_id:?}")
                })?;
            Ok(UnobservedResponse::Attested(published))
        }
        ResponsePolicy::InlineOutput => {
            let Some(output) = &event.output else {
                tracing::warn!(
                    ?sign_id,
                    "response carries no output to check; keeping the request"
                );
                return Ok(UnobservedResponse::KeepPending);
            };
            let (epsilon, payload) = published_output_signing_args(tx, output)?;
            if mpc_crypto::verify_signature(root_pk, epsilon, payload, &event.signature).is_err() {
                tracing::warn!(?sign_id, "response does not verify; keeping the request");
                return Ok(UnobservedResponse::KeepPending);
            }
            Ok(UnobservedResponse::InlineVerified)
        }
    }
}

/// The entropy of a response: `delta` then moves with the first leg's entropy, the message signed
/// and the key's tweak, and every node signing that message under that key derives the same value.
pub(crate) fn response_entropy(
    first_leg_entropy: &[u8; 32],
    payload: &Scalar,
    epsilon: &Scalar,
) -> [u8; 32] {
    Sha3_256::new()
        .chain_update(first_leg_entropy)
        .chain_update(payload.to_bytes())
        .chain_update(epsilon.to_bytes())
        .finalize()
        .into()
}

pub struct CompletedTx {
    tx: Arc<BidirectionalTx>,
    chain_ctx: Option<Vec<u8>>,
    origin_indexed_at: Option<u64>,
    block_height: u64,
    first_leg_entropy: [u8; 32],
}

impl CompletedTx {
    pub fn new(
        tx: Arc<BidirectionalTx>,
        chain_ctx: Option<Vec<u8>>,
        origin_indexed_at: Option<u64>,
        block_height: u64,
        first_leg_entropy: [u8; 32],
    ) -> Self {
        Self {
            tx,
            chain_ctx,
            origin_indexed_at,
            block_height,
            first_leg_entropy,
        }
    }

    pub(crate) async fn create_failed_sign_request(&self) -> anyhow::Result<IndexedSignRequest> {
        self.process_failed_tx().await
    }

    pub(crate) fn create_unviable_sign_request(&self) -> anyhow::Result<IndexedSignRequest> {
        anyhow::ensure!(
            self.tx.source_chain.encodes_unviable(),
            "unviable attestations are only supported for sources that encode them"
        );
        self.create_respond_bidirectional_sign_request(Vec::new(), AttestationOutcomeKind::Unviable)
    }

    pub(crate) fn create_sign_request_from_serialized_output(
        &self,
        serialized_output: RespondBidirectionalSerializedOutput,
    ) -> anyhow::Result<IndexedSignRequest> {
        self.create_respond_bidirectional_sign_request(
            serialized_output,
            AttestationOutcomeKind::Executed,
        )
    }

    async fn process_failed_tx(&self) -> anyhow::Result<IndexedSignRequest> {
        let serialized_output: Vec<u8> = match self.tx.source_chain.respond_encoding() {
            RespondEncoding::OutputSchemaMidnight => Vec::new(),
            RespondEncoding::RespondSchema(format) => {
                let mut output = Vec::from(MAGIC_ERROR_PREFIX);
                match format {
                    SerDeserFormat::Borsh => output.push(1u8),
                    SerDeserFormat::Abi => {
                        let mut encoded = [0u8; 32];
                        encoded[31] = 1;
                        output.extend_from_slice(&encoded);
                    }
                }
                output
            }
        };
        self.create_respond_bidirectional_sign_request(
            serialized_output,
            AttestationOutcomeKind::Failed,
        )
    }

    fn create_respond_bidirectional_sign_request(
        &self,
        serialized_output: RespondBidirectionalSerializedOutput,
        outcome_kind: AttestationOutcomeKind,
    ) -> anyhow::Result<IndexedSignRequest> {
        let source_chain = self.tx.source_chain;
        let request_id_bytes = self.tx.request_id;
        tracing::info!(
            "Respond bidirectional serialized output: {:?}",
            serialized_output
        );
        let attestation = matches!(
            response_policy(source_chain)?,
            ResponsePolicy::AttestedDigest(_)
        )
        .then_some(AttestationMetadata {
            key_version: self.tx.key_version,
            block_height: self.block_height,
            outcome_kind,
        });
        let payload = response_payload(
            source_chain,
            &request_id_bytes,
            &serialized_output,
            attestation.as_ref(),
        )?;
        tracing::info!(
            "Respond bidirectional message hash: {:?}",
            hex::encode(payload.to_bytes())
        );
        let epsilon = response_key(&self.tx)?;
        let entropy = response_entropy(&self.first_leg_entropy, &payload, &epsilon);
        Ok(IndexedSignRequest::respond_bidirectional(
            SignId::new(request_id_bytes),
            SignArgs {
                entropy,
                epsilon,
                payload,
                path: String::new(),
                key_version: self.tx.key_version,
            },
            source_chain,
            current_unix_timestamp(),
            RespondBidirectionalTx {
                tx_id: self.tx.id,
                output: serialized_output,
                attestation,
                outcome_kind: Some(outcome_kind),
                origin_indexed_at: self.origin_indexed_at,
                chain_ctx: self.chain_ctx.clone(),
            },
        ))
    }
}

/// The payload a response with `output` is signed with.
fn response_payload(
    chain: Chain,
    request_id: &[u8; 32],
    output: &[u8],
    attestation: Option<&AttestationMetadata>,
) -> anyhow::Result<Scalar> {
    let message = calculate_respond_bidirectional_hash_message_for_chain(
        chain,
        request_id,
        output,
        attestation,
    )?;
    Scalar::from_bytes(message).ok_or_else(|| {
        anyhow::anyhow!("Failed to convert respond bidirectional message to scalar: {message:?}")
    })
}

/// The epsilon a response for `tx` is signed with: the requester's attestation key.
fn response_key(tx: &BidirectionalTx) -> anyhow::Result<Scalar> {
    let purpose = mpc_crypto::KeyPurpose::Attestation {
        sender: &tx.sender_string()?,
    };
    Ok(mpc_crypto::derive_epsilon(
        tx.key_version,
        tx.source_chain,
        purpose,
    )?)
}

/// The payload an inline-output response with `output` is signed with.
/// This won't be necessary once those chains sign the digest of
/// `doc/bidirectional-wire.md` and no request signed the old way is left.
pub(crate) fn published_output_payload(
    chain: Chain,
    request_id: &[u8; 32],
    output: &[u8],
) -> anyhow::Result<Scalar> {
    response_payload(chain, request_id, output, None)
}

/// The epsilon and payload an inline-output response for `tx` with `output` is signed with.
fn published_output_signing_args(
    tx: &BidirectionalTx,
    output: &[u8],
) -> anyhow::Result<(Scalar, Scalar)> {
    let epsilon = response_key(tx)?;
    let payload = published_output_payload(tx.source_chain, &tx.request_id, output)?;
    Ok((epsilon, payload))
}

pub fn calculate_respond_bidirectional_hash_message(
    request_id: &[u8],
    serialized_output: &[u8],
) -> [u8; 32] {
    let mut combined = Vec::with_capacity(request_id.len() + serialized_output.len());
    combined.extend_from_slice(request_id);
    combined.extend_from_slice(serialized_output);

    // Compute keccak256 hash
    alloy::primitives::keccak256(&combined).into()
}

fn calculate_respond_bidirectional_hash_message_for_chain(
    source_chain: Chain,
    request_id: &[u8; 32],
    serialized_output: &[u8],
    attestation: Option<&AttestationMetadata>,
) -> anyhow::Result<[u8; 32]> {
    match response_policy(source_chain)? {
        ResponsePolicy::AttestedDigest(hasher) => {
            let attestation = attestation.ok_or_else(|| {
                anyhow::anyhow!("{source_chain} attestation metadata is required")
            })?;
            Ok(hasher.compute_hash(request_id, attestation, serialized_output)?)
        }
        ResponsePolicy::InlineOutput => Ok(calculate_respond_bidirectional_hash_message(
            request_id,
            serialized_output,
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy::primitives::{Address, B256};
    use mpc_primitives::{BidirectionalTxId, SignKind};

    const UINT256_SCHEMA: &[u8] = br#"[{"name":"amount","type":"uint256"}]"#;

    fn sample_bidirectional_tx(source_chain: Chain, request_id: [u8; 32]) -> Arc<BidirectionalTx> {
        Arc::new(BidirectionalTx {
            id: BidirectionalTxId(B256::repeat_byte(0xab).0),
            sender: [0x11; 32],
            serialized_transaction: Vec::new(),
            source_chain,
            target_chain: Chain::Ethereum,
            caip2_id: "eip155:1".to_string(),
            key_version: mpc_primitives::LATEST_MPC_KEY_VERSION,
            deposit: 0,
            path: "test".to_string(),
            algo: String::new(),
            dest: String::new(),
            params: String::new(),
            output_deserialization_schema: UINT256_SCHEMA.to_vec(),
            respond_serialization_schema: UINT256_SCHEMA.to_vec(),
            request_id,
            from_address: **Address::ZERO,
            nonce: 0,
        })
    }

    /// A response is signed with the requester's attestation key and names no path.
    #[test]
    fn a_response_is_signed_with_the_attestation_key() {
        for chain in [Chain::Solana, Chain::Canton, Chain::Midnight] {
            let tx = sample_bidirectional_tx(chain, [0x32; 32]);
            let sender = tx.sender_string().unwrap();
            let request = CompletedTx::new(Arc::clone(&tx), None, None, 456, [0; 32])
                .create_sign_request_from_serialized_output(vec![1; 32])
                .unwrap();
            let attestation = mpc_crypto::derive_epsilon(
                tx.key_version,
                chain,
                mpc_crypto::KeyPurpose::Attestation { sender: &sender },
            )
            .unwrap();
            assert_eq!(request.args.epsilon, attestation, "{chain:?}");
            assert_eq!(request.args.path, "", "{chain:?}");
        }
    }

    #[tokio::test]
    async fn create_failed_sign_request_emits_error_prefix() {
        // Solana (Borsh).
        let borsh = CompletedTx::new(
            sample_bidirectional_tx(Chain::Solana, [0x22; 32]),
            None,
            Some(100),
            456,
            [0; 32],
        )
        .create_failed_sign_request()
        .await
        .unwrap();
        let SignKind::RespondBidirectional(respond) = borsh.kind else {
            panic!("expected RespondBidirectional kind");
        };
        assert_eq!(respond.output, [&MAGIC_ERROR_PREFIX[..], &[1u8]].concat());

        // Canton (ABI).
        let abi = CompletedTx::new(
            sample_bidirectional_tx(Chain::Canton, [0x22; 32]),
            None,
            Some(100),
            456,
            [0; 32],
        )
        .create_failed_sign_request()
        .await
        .unwrap();
        let SignKind::RespondBidirectional(respond) = abi.kind else {
            panic!("expected RespondBidirectional kind");
        };
        let mut expected = MAGIC_ERROR_PREFIX.to_vec();
        expected.extend_from_slice(&[0u8; 32]);
        *expected.last_mut().unwrap() = 1;
        assert_eq!(respond.output, expected);
    }

    #[tokio::test]
    async fn failed_midnight_request_attests_an_empty_output() {
        let midnight = CompletedTx::new(
            sample_bidirectional_tx(Chain::Midnight, [0x22; 32]),
            None,
            Some(100),
            456,
            [0; 32],
        )
        .create_failed_sign_request()
        .await
        .unwrap();
        let SignKind::RespondBidirectional(respond) = midnight.kind else {
            panic!("expected RespondBidirectional kind");
        };
        assert!(respond.output.is_empty());
        assert_eq!(
            respond.attestation.unwrap(),
            AttestationMetadata {
                key_version: mpc_primitives::LATEST_MPC_KEY_VERSION,
                block_height: 456,
                outcome_kind: AttestationOutcomeKind::Failed
            }
        );
    }

    #[test]
    fn create_sign_request_carries_output_and_context() {
        let tx = sample_bidirectional_tx(Chain::Solana, [0x22; 32]);
        let output = vec![1, 2, 3, 4];
        let chain_ctx = Some(vec![9, 9]);
        let completed = CompletedTx::new(tx.clone(), chain_ctx.clone(), Some(100), 456, [0; 32]);

        let req = completed
            .create_sign_request_from_serialized_output(output.clone())
            .unwrap();

        assert_eq!(req.chain, Chain::Solana);
        let SignKind::RespondBidirectional(respond) = req.kind else {
            panic!("expected RespondBidirectional kind");
        };
        assert_eq!(respond.tx_id, tx.id);
        assert_eq!(respond.output, output);
        assert_eq!(respond.origin_indexed_at, Some(100));
        assert_eq!(respond.chain_ctx, chain_ctx);
        assert_eq!(respond.outcome_kind, Some(AttestationOutcomeKind::Executed));
    }

    /// The metric status for a round trip is derived from the recorded outcome, so the
    /// failed and successful paths must stay distinguishable.
    #[tokio::test]
    async fn failed_execution_output_is_detectable() {
        let failed = CompletedTx::new(
            sample_bidirectional_tx(Chain::Solana, [0x31; 32]),
            None,
            Some(100),
            456,
            [0; 32],
        )
        .create_failed_sign_request()
        .await
        .unwrap();
        let SignKind::RespondBidirectional(failed) = failed.kind else {
            panic!("expected RespondBidirectional");
        };
        assert!(is_failed_execution_response(&failed));

        let succeeded = CompletedTx::new(
            sample_bidirectional_tx(Chain::Solana, [0x32; 32]),
            None,
            Some(100),
            456,
            [0; 32],
        )
        .create_sign_request_from_serialized_output(vec![1, 2, 3, 4, 5])
        .unwrap();
        let SignKind::RespondBidirectional(succeeded) = succeeded.kind else {
            panic!("expected RespondBidirectional");
        };
        assert!(!is_failed_execution_response(&succeeded));
    }

    #[test]
    fn a_response_entropy_moves_with_the_first_leg_the_message_and_the_key() {
        let (message, other_message) = (Scalar::from(1u64), Scalar::from(2u64));
        let (key, other_key) = (Scalar::from(3u64), Scalar::from(4u64));
        let leg = [1; 32];
        let entropy = response_entropy(&leg, &message, &key);
        assert_eq!(entropy, response_entropy(&leg, &message, &key));
        assert_ne!(entropy, response_entropy(&[2; 32], &message, &key));
        assert_ne!(entropy, response_entropy(&leg, &other_message, &key));
        assert_ne!(entropy, response_entropy(&leg, &message, &other_key));
    }

    /// A successful output may itself begin with the error prefix.
    #[test]
    fn success_with_error_prefix_remains_success() {
        for chain in [Chain::Solana, Chain::Canton] {
            let request = CompletedTx::new(
                sample_bidirectional_tx(chain, [0x33; 32]),
                None,
                None,
                0,
                [0; 32],
            )
            .create_sign_request_from_serialized_output([&MAGIC_ERROR_PREFIX[..], &[1]].concat())
            .unwrap();
            let SignKind::RespondBidirectional(response) = request.kind else {
                panic!("expected RespondBidirectional");
            };
            assert!(!is_failed_execution_response(&response), "{chain}");
        }
    }

    /// The metric status follows the published response, read through this node's recorded
    /// outcome wherever the event carries the same output. Legacy records keep the prefix.
    #[test]
    fn published_failure_reads_the_recorded_outcome() {
        use AttestationOutcomeKind::{Executed, Failed};
        let prefixed = [&MAGIC_ERROR_PREFIX[..], &[1]].concat();
        let published_failed = mpc_primitives::PublishedAttestation {
            block_height: 1,
            outcome_kind: Failed,
            serialized_output_length: 0,
            output_hash: [0; 32],
            digest: [0; 32],
        };
        for (case, own_outcome, published_output, attestation, failed) in [
            (
                "same output, executed",
                Some(Executed),
                Some(prefixed.clone()),
                None,
                false,
            ),
            (
                "same output, failed",
                Some(Failed),
                Some(prefixed.clone()),
                None,
                true,
            ),
            ("no output, executed", Some(Executed), None, None, false),
            (
                "other output, prefixed",
                Some(Executed),
                Some(MAGIC_ERROR_PREFIX.to_vec()),
                None,
                true,
            ),
            (
                "other output, plain",
                Some(Failed),
                Some(vec![7]),
                None,
                false,
            ),
            ("legacy, prefixed", None, Some(prefixed.clone()), None, true),
            (
                "Midnight attestation",
                Some(Executed),
                None,
                Some(published_failed),
                true,
            ),
        ] {
            let own = RespondBidirectionalTx {
                tx_id: mpc_primitives::BidirectionalTxId([1; 32]),
                output: prefixed.clone(),
                attestation: None,
                outcome_kind: own_outcome,
                origin_indexed_at: None,
                chain_ctx: None,
            };
            let event = RespondBidirectionalEvent {
                request_id: [1; 32],
                signature: crate::backlog::mock::mock_signature(),
                chain: Chain::Solana,
                attestation,
                output: published_output,
            };
            assert_eq!(published_failure(&event, &own), failed, "{case}");
        }
    }

    #[test]
    fn respond_bidirectional_tx_defaults_missing_origin() {
        let response = RespondBidirectionalTx {
            tx_id: mpc_primitives::BidirectionalTxId([1; 32]),
            output: vec![],
            attestation: None,
            outcome_kind: None,
            origin_indexed_at: Some(100),
            chain_ctx: None,
        };
        let mut encoded = serde_json::to_value(response).unwrap();
        encoded.as_object_mut().unwrap().remove("origin_indexed_at");

        let decoded: RespondBidirectionalTx = serde_json::from_value(encoded).unwrap();
        assert_eq!(decoded.origin_indexed_at, None);
        assert_eq!(decoded.attestation, None);
    }

    #[test]
    fn midnight_success_with_legacy_error_bytes_remains_success() {
        let request = CompletedTx::new(
            sample_bidirectional_tx(Chain::Midnight, [3; 32]),
            None,
            None,
            456,
            [0; 32],
        )
        .create_sign_request_from_serialized_output(MAGIC_ERROR_PREFIX.to_vec())
        .unwrap();
        let SignKind::RespondBidirectional(response) = request.kind else {
            panic!("expected response")
        };
        assert!(!is_failed_execution_response(&response));
        let roundtrip: RespondBidirectionalTx =
            serde_json::from_value(serde_json::to_value(&response).unwrap()).unwrap();
        assert_eq!(roundtrip.attestation, response.attestation);
        assert_eq!(
            roundtrip.outcome_kind,
            Some(AttestationOutcomeKind::Executed)
        );
        assert_eq!(roundtrip.output, MAGIC_ERROR_PREFIX);
    }

    #[tokio::test]
    async fn midnight_failure_payload_differs_from_zero_byte_success() {
        let completed = CompletedTx::new(
            sample_bidirectional_tx(Chain::Midnight, [0x2f; 32]),
            None,
            Some(100),
            456,
            [0; 32],
        );
        let failure = completed.create_failed_sign_request().await.unwrap();
        let SignKind::RespondBidirectional(response) = &failure.kind else {
            panic!("expected RespondBidirectional kind");
        };

        for length in [8, 9] {
            let mut output = response.output.clone();
            output.resize(length, 0);
            let success = completed
                .create_sign_request_from_serialized_output(output)
                .unwrap();
            assert_ne!(failure.args.payload, success.args.payload);
        }
    }

    #[test]
    fn response_hash_policy_preserves_legacy_keccak_for_non_midnight_chains() {
        let request_id = [0x2f; 32];
        let serialized_output = (1..=32).collect::<Vec<_>>();
        let expected = "c19dbe87b89aa45fdd7be361ae98513371d19c015b591ba1194ee6d356f0e8dc";
        assert_eq!(
            hex::encode(calculate_respond_bidirectional_hash_message(
                &request_id,
                &serialized_output
            )),
            expected
        );
        for source_chain in [Chain::Solana, Chain::Canton] {
            let request = CompletedTx::new(
                sample_bidirectional_tx(source_chain, request_id),
                None,
                None,
                456,
                [0; 32],
            )
            .create_sign_request_from_serialized_output(serialized_output.clone())
            .unwrap();
            assert_eq!(
                hex::encode(request.args.payload.to_bytes()),
                expected,
                "{source_chain}"
            );
            let SignKind::RespondBidirectional(response) = request.kind else {
                unreachable!()
            };
            assert!(response.attestation.is_none());
        }
    }

    #[test]
    fn response_hash_policy_requires_midnight_metadata() {
        let rid = [0x2f; 32];
        assert!(
            calculate_respond_bidirectional_hash_message_for_chain(
                Chain::Midnight,
                &rid,
                &[],
                None
            )
            .is_err()
        );
        let metadata = AttestationMetadata {
            key_version: mpc_primitives::LATEST_MPC_KEY_VERSION,
            block_height: 456,
            outcome_kind: AttestationOutcomeKind::Executed,
        };
        let hash = calculate_respond_bidirectional_hash_message_for_chain(
            Chain::Midnight,
            &rid,
            &[],
            Some(&metadata),
        )
        .unwrap();
        let failed = AttestationMetadata {
            outcome_kind: AttestationOutcomeKind::Failed,
            ..metadata
        };
        assert_ne!(
            hash,
            calculate_respond_bidirectional_hash_message_for_chain(
                Chain::Midnight,
                &rid,
                &[],
                Some(&failed)
            )
            .unwrap()
        );
    }

    #[test]
    fn completed_tx_uses_source_chain_for_midnight_response() {
        let request_id = [0x2f; 32];
        let serialized_output = (1..=32).collect::<Vec<_>>();
        let tx = sample_bidirectional_tx(Chain::Midnight, request_id);
        assert_eq!(tx.target_chain, Chain::Ethereum);

        let request = CompletedTx::new(tx, None, Some(100), 456, [0; 32])
            .create_sign_request_from_serialized_output(serialized_output)
            .unwrap();
        let expected_payload = Scalar::from_bytes(
            mpc_chain_midnight::ATTESTATION_HASHER
                .compute_hash(
                    &request_id,
                    &AttestationMetadata {
                        key_version: request.args.key_version,
                        block_height: 456,
                        outcome_kind: AttestationOutcomeKind::Executed,
                    },
                    &(1..=32).collect::<Vec<_>>(),
                )
                .unwrap(),
        )
        .unwrap();

        assert_eq!(request.chain, Chain::Midnight);
        assert_eq!(
            request.args.key_version,
            mpc_primitives::LATEST_MPC_KEY_VERSION
        );
        assert_eq!(request.args.payload, expected_payload);
        assert_eq!(request.args.path, "");
    }

    #[test]
    fn unviable_midnight_request_attests_an_empty_output() {
        let request = CompletedTx::new(
            sample_bidirectional_tx(Chain::Midnight, [0x2f; 32]),
            None,
            Some(100),
            456,
            [0; 32],
        )
        .create_unviable_sign_request()
        .unwrap();
        let SignKind::RespondBidirectional(response) = &request.kind else {
            panic!("expected a response");
        };
        assert!(response.output.is_empty());
    }

    #[tokio::test]
    async fn midnight_unviable_binds_replacement_height() {
        let request_id = [0x2f; 32];
        let tx = sample_bidirectional_tx(Chain::Midnight, request_id);
        let completed = CompletedTx::new(tx, None, Some(100), 456, [0; 32]);
        let request = completed.create_unviable_sign_request().unwrap();
        let SignKind::RespondBidirectional(response) = &request.kind else {
            panic!("expected a response");
        };
        let metadata = AttestationMetadata {
            key_version: request.args.key_version,
            block_height: 456,
            outcome_kind: AttestationOutcomeKind::Unviable,
        };
        assert_eq!(response.attestation, Some(metadata));
        assert_eq!(response.origin_indexed_at, Some(100));
        assert_eq!(request.args.path, "");
        assert_eq!(
            request.args.payload,
            Scalar::from_bytes(
                mpc_chain_midnight::ATTESTATION_HASHER
                    .compute_hash(&request_id, &metadata, &[])
                    .unwrap()
            )
            .unwrap()
        );
        assert_ne!(
            request.args.payload,
            completed
                .create_failed_sign_request()
                .await
                .unwrap()
                .args
                .payload
        );
        assert_ne!(
            request.args.payload,
            completed
                .create_sign_request_from_serialized_output(vec![])
                .unwrap()
                .args
                .payload
        );
        assert!(is_failed_execution_response(response));

        for chain in [Chain::Solana, Chain::Canton] {
            assert!(
                CompletedTx::new(
                    sample_bidirectional_tx(chain, request_id),
                    None,
                    None,
                    456,
                    [0; 32]
                )
                .create_unviable_sign_request()
                .is_err(),
                "{chain}"
            );
        }
    }

    /// A node that missed the outcome must verify against exactly what the signing
    /// node signed, for every outcome.
    #[tokio::test]
    async fn published_midnight_signing_args_match_the_signed_response() {
        let tx = sample_bidirectional_tx(Chain::Midnight, [0x2f; 32]);
        let completed = CompletedTx::new(Arc::clone(&tx), None, None, 456, [0; 32]);
        for request in [
            completed
                .create_sign_request_from_serialized_output((1..=32).collect())
                .unwrap(),
            completed.create_failed_sign_request().await.unwrap(),
            completed.create_unviable_sign_request().unwrap(),
        ] {
            let published = mpc_chain_midnight::validate_attestation_response(&request).unwrap();
            assert_eq!(
                published_attested_signing_args(
                    mpc_chain_midnight::ATTESTATION_HASHER,
                    &tx,
                    &published
                )
                .unwrap(),
                (request.args.epsilon, request.args.payload),
                "{:?}",
                published.outcome_kind
            );
        }
    }

    #[test]
    fn published_midnight_signing_args_reject_a_digest_for_another_response() {
        let hasher = mpc_chain_midnight::ATTESTATION_HASHER;
        let tx = sample_bidirectional_tx(Chain::Midnight, [0x2f; 32]);
        let request = CompletedTx::new(Arc::clone(&tx), None, None, 456, [0; 32])
            .create_sign_request_from_serialized_output((1..=32).collect())
            .unwrap();
        let published = mpc_chain_midnight::validate_attestation_response(&request).unwrap();
        let other_request = sample_bidirectional_tx(Chain::Midnight, [0x30; 32]);
        assert_eq!(
            published_attested_payload(
                hasher,
                &other_request.request_id,
                other_request.key_version,
                &published,
            ),
            Err(AttestationError::DigestMismatch)
        );
        for tampered in [
            PublishedAttestation {
                block_height: 457,
                ..published
            },
            PublishedAttestation {
                serialized_output_length: 31,
                ..published
            },
            PublishedAttestation {
                output_hash: [0; 32],
                ..published
            },
            PublishedAttestation {
                digest: [0; 32],
                ..published
            },
        ] {
            assert_eq!(
                published_attested_payload(hasher, &tx.request_id, tx.key_version, &tampered),
                Err(AttestationError::DigestMismatch),
                "{tampered:?}"
            );
            assert!(
                published_attested_signing_args(hasher, &tx, &tampered).is_err(),
                "{tampered:?}"
            );
        }

        const NON_SCALAR: [u8; 32] = [0xff; 32];
        let overflow_hasher = AttestationHasher::new(|_| [0; 32], |_, _, _, _| NON_SCALAR);
        let non_scalar_published = PublishedAttestation {
            digest: NON_SCALAR,
            ..published
        };
        assert_eq!(
            published_attested_payload(
                overflow_hasher,
                &tx.request_id,
                tx.key_version,
                &non_scalar_published,
            ),
            Err(AttestationError::DigestNotScalar)
        );
    }

    /// The digest is consistent with the claimed fields, so only the output rule rejects it.
    #[test]
    fn published_midnight_signing_args_reject_output_on_a_failure() {
        let hasher = mpc_chain_midnight::ATTESTATION_HASHER;
        let tx = sample_bidirectional_tx(Chain::Midnight, [0x2f; 32]);
        let output_hash = hasher.compute_output_hash(&[1]);
        for outcome_kind in [
            AttestationOutcomeKind::Failed,
            AttestationOutcomeKind::Unviable,
        ] {
            let metadata = AttestationMetadata {
                key_version: tx.key_version,
                block_height: 456,
                outcome_kind,
            };
            let published = PublishedAttestation {
                block_height: 456,
                outcome_kind,
                serialized_output_length: 1,
                output_hash,
                digest: hasher.compute_digest(&tx.request_id, &metadata, 1, &output_hash),
            };
            assert_eq!(
                published_attested_payload(hasher, &tx.request_id, tx.key_version, &published),
                Err(AttestationError::NonemptyFailureOutput),
                "{outcome_kind:?}"
            );
            assert!(
                published_attested_signing_args(hasher, &tx, &published).is_err(),
                "{outcome_kind:?}"
            );
        }
    }

    #[test]
    fn response_policy_enforces_attestation_invariants_across_source_chains() {
        let tx_solana = sample_bidirectional_tx(Chain::Solana, [0x31; 32]);
        let mut solana_req = CompletedTx::new(Arc::clone(&tx_solana), None, None, 100, [0; 32])
            .create_sign_request_from_serialized_output(vec![1])
            .unwrap();
        assert!(validate_response_signing_request(&solana_req).is_ok());

        // An inline-output request carrying unexpected attestation metadata is refused.
        let SignKind::RespondBidirectional(resp) = &mut solana_req.kind else {
            unreachable!()
        };
        resp.attestation = Some(AttestationMetadata {
            key_version: solana_req.args.key_version,
            block_height: 100,
            outcome_kind: AttestationOutcomeKind::Executed,
        });
        assert!(validate_response_signing_request(&solana_req).is_err());

        // Tron is not a valid source chain.
        let mut tron_req = solana_req;
        tron_req.chain = Chain::Tron;
        assert!(validate_response_signing_request(&tron_req).is_err());

        // Inline-output events never yield an unverified PublishedAttestation, even if
        // `event.attestation` is populated.
        let bogus_attestation = PublishedAttestation {
            block_height: 999,
            outcome_kind: AttestationOutcomeKind::Executed,
            serialized_output_length: 1,
            output_hash: [0xaa; 32],
            digest: [0xbb; 32],
        };
        let solana_event = RespondBidirectionalEvent {
            request_id: tx_solana.request_id,
            output: Some(vec![1]),
            signature: mpc_primitives::Signature::new(
                k256::AffinePoint::GENERATOR,
                k256::Scalar::ONE,
                0,
            ),
            chain: Chain::Solana,
            attestation: Some(bogus_attestation),
        };
        assert!(matches!(
            published_event_payload(&solana_event, tx_solana.key_version).unwrap(),
            PublishedEventPayload::Inline(_)
        ));
        let omitted_event = RespondBidirectionalEvent {
            output: None,
            ..solana_event.clone()
        };
        assert_eq!(
            published_event_payload(&omitted_event, tx_solana.key_version).unwrap(),
            PublishedEventPayload::Omitted
        );

        // Mismatched `event.chain` and `tx.source_chain` are rejected before signature checks.
        let tx_midnight = sample_bidirectional_tx(Chain::Midnight, tx_solana.request_id);
        assert!(
            verify_unobserved_published_response(
                &tx_midnight,
                &solana_event,
                k256::AffinePoint::GENERATOR
            )
            .is_err()
        );
    }
}
