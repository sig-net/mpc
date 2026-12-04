use crate::sign_bidirectional::BidirectionalTxExt;
use alloy::primitives::Bytes;
use k256::Scalar;
use mpc_crypto::ScalarExt;
use mpc_primitives::{
    AttestationError, AttestationMetadata, AttestationOutcomeKind, BidirectionalTx, Chain,
    ChainConfig as _, IndexedSignRequest, PublishedAttestation, RespondBidirectionalEvent,
    RespondBidirectionalSerializedOutput, RespondBidirectionalTx, SerDeserFormat, SignArgs, SignId,
    SignKind,
};
use mpc_utils::time::current_unix_timestamp;
use sha3::{Digest as _, Sha3_256};
use std::sync::Arc;

const MAGIC_ERROR_PREFIX: [u8; 4] = [0xde, 0xad, 0xbe, 0xef];

fn is_failed_execution_response(response: &RespondBidirectionalTx) -> bool {
    let outcome_kind = response
        .outcome_kind
        .or(response.attestation.map(|metadata| metadata.outcome_kind));
    match outcome_kind {
        Some(outcome_kind) => outcome_kind != AttestationOutcomeKind::Executed,
        None => is_failed_output(&response.output),
    }
}

/// Whether a non-Midnight response output whose outcome is not recorded reports a failed
/// execution. A successful output may also begin with the prefix.
fn is_failed_output(output: &[u8]) -> bool {
    output.starts_with(&MAGIC_ERROR_PREFIX)
}

/// Whether the response `event` publishes reports a failed execution. Outside Midnight the
/// event carries only the output, so an output equal to this node's `own` takes its outcome.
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
/// Whether `request` asks for its chain's attestation key without being the network's
/// own response, which is signed with it.
pub(crate) fn claims_attestation_key(request: &IndexedSignRequest) -> bool {
    !matches!(request.kind, SignKind::RespondBidirectional(_))
        && mpc_crypto::kdf::reserved_path(request.args.key_version, request.chain)
            == Some(request.args.path.as_str())
}

/// The key tweak and payload a genuine published Midnight response for `tx` is signed with.
pub(crate) fn published_midnight_signing_args(
    tx: &BidirectionalTx,
    published: &PublishedAttestation,
) -> anyhow::Result<(Scalar, Scalar)> {
    let payload = published_midnight_payload(&tx.request_id, published)?;
    let epsilon = response_key(tx)?;
    Ok((epsilon, payload))
}

/// The payload a genuine published Midnight response for `request_id` is signed with,
/// recomputed from the event alone: the digest covers the output's length and hash, both
/// carried by the event, so a node that never observed the outcome still binds the response
/// to this request. The digest does not cover the key version; epsilon binds it.
pub(crate) fn published_midnight_payload(
    request_id: &[u8; 32],
    published: &PublishedAttestation,
) -> anyhow::Result<Scalar> {
    anyhow::ensure!(
        published.outcome_kind == AttestationOutcomeKind::Executed
            || published.serialized_output_length == 0,
        AttestationError::NonemptyFailureOutput
    );
    let metadata = AttestationMetadata {
        key_version: mpc_primitives::LEGACY_MPC_KEY_VERSION_0,
        block_height: published.block_height,
        outcome_kind: published.outcome_kind,
    };
    let digest = mpc_compact_hashing::compute_attestation_digest(
        request_id,
        &metadata,
        published.serialized_output_length,
        &published.output_hash,
    );
    anyhow::ensure!(
        digest == published.digest,
        "Midnight event digest differs from the response it names"
    );
    Scalar::from_bytes(digest)
        .ok_or_else(|| anyhow::anyhow!("Midnight attestation digest is not a scalar"))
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
        let source_chain = self.tx.source_chain;
        if source_chain == Chain::Midnight {
            return self.create_respond_bidirectional_sign_request(
                Vec::new(),
                AttestationOutcomeKind::Failed,
            );
        }
        let respond_serialization_format = source_chain.respond_serialization_format();
        let mut output = Vec::new();
        output.extend_from_slice(&MAGIC_ERROR_PREFIX);
        let serialized_output: Vec<u8> = match respond_serialization_format {
            SerDeserFormat::Borsh => {
                let borsh_data = [1u8]; // Simple serialization: 1 = true
                output.extend_from_slice(&borsh_data);
                Bytes::from(output).into()
            }
            SerDeserFormat::Fab => {
                anyhow::bail!("Midnight failures attest an empty output without the error prefix")
            }
            SerDeserFormat::Abi => {
                // Encode boolean as ABI: true = 0x0000000000000000000000000000000000000000000000000000000000000001
                let abi_encoded = [0u8; 32];
                let mut encoded = abi_encoded;
                encoded[31] = 1; // Set last byte to 1 for true
                output.extend_from_slice(&encoded);
                Bytes::from(output).into()
            }
        };
        let sign_request = self.create_respond_bidirectional_sign_request(
            serialized_output,
            AttestationOutcomeKind::Failed,
        )?;
        Ok(sign_request)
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
        let attestation = (source_chain == Chain::Midnight).then_some(AttestationMetadata {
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
                // Below key version 2 the path stays the reserved one, as checkpoint
                // digests cover it; the key comes from the purpose either way.
                path: mpc_crypto::kdf::reserved_path(self.tx.key_version, source_chain)
                    .unwrap_or_default()
                    .to_string(),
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

/// The payload a response with `output` is signed with, on source chains other than Midnight.
/// This won't be necessary once those chains sign the Section 7 digest of
/// bidirectional-calls.md and no request signed the old way is left.
pub(crate) fn published_output_payload(
    chain: Chain,
    request_id: &[u8; 32],
    output: &[u8],
) -> anyhow::Result<Scalar> {
    response_payload(chain, request_id, output, None)
}

/// The epsilon and payload a response for `tx` with `output` is signed with, on source
/// chains other than Midnight.
pub(crate) fn published_output_signing_args(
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
    match source_chain {
        Chain::Midnight => {
            let attestation = attestation
                .ok_or_else(|| anyhow::anyhow!("Midnight attestation metadata is required"))?;
            Ok(mpc_compact_hashing::compute_attestation_hash(
                request_id,
                attestation,
                serialized_output,
            )?)
        }
        Chain::NEAR
        | Chain::Ethereum
        | Chain::Solana
        | Chain::Bitcoin
        | Chain::Hydration
        | Chain::Canton => Ok(calculate_respond_bidirectional_hash_message(
            request_id,
            serialized_output,
        )),
        Chain::Tron => anyhow::bail!("Tron is not a supported source chain"),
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

    /// A response is signed with the requester's attestation key. Below key version 2 it
    /// names the reserved path, which checkpoint digests of pending responses cover.
    #[test]
    fn a_response_is_signed_with_the_attestation_key() {
        for (chain, reserved) in [
            (Chain::Solana, "solana response key"),
            (Chain::Canton, "canton response key"),
            (Chain::Midnight, "midnight response key"),
        ] {
            for key_version in
                mpc_primitives::LEGACY_MPC_KEY_VERSION_1..=mpc_primitives::LATEST_MPC_KEY_VERSION
            {
                let mut tx = (*sample_bidirectional_tx(chain, [0x32; 32])).clone();
                tx.key_version = key_version;
                let sender = tx.sender_string().unwrap();
                let request = CompletedTx::new(Arc::new(tx), None, None, 456, [0; 32])
                    .create_sign_request_from_serialized_output(vec![1; 32])
                    .unwrap();
                let attestation = mpc_crypto::derive_epsilon(
                    key_version,
                    chain,
                    mpc_crypto::KeyPurpose::Attestation { sender: &sender },
                )
                .unwrap();
                assert_eq!(
                    request.args.epsilon, attestation,
                    "{chain:?} v{key_version}"
                );
                let path = if key_version < mpc_primitives::MPC_KEY_VERSION_2 {
                    reserved
                } else {
                    ""
                };
                assert_eq!(request.args.path, path, "{chain:?} v{key_version}");
            }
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

        // Midnight (FAB).
        let fab = CompletedTx::new(
            sample_bidirectional_tx(Chain::Midnight, [0x22; 32]),
            None,
            Some(100),
            456,
            [0; 32],
        )
        .create_failed_sign_request()
        .await
        .unwrap();
        let SignKind::RespondBidirectional(respond) = fab.kind else {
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
            mpc_compact_hashing::compute_attestation_hash(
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
        let path = if request.args.key_version < mpc_primitives::MPC_KEY_VERSION_2 {
            "midnight response key"
        } else {
            ""
        };
        assert_eq!(request.args.path, path);
    }

    #[tokio::test]
    async fn midnight_unviable_binds_replacement_height_and_empty_output() {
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
        assert!(response.output.is_empty());
        assert_eq!(response.origin_indexed_at, Some(100));
        let path = if request.args.key_version < mpc_primitives::MPC_KEY_VERSION_2 {
            "midnight response key"
        } else {
            ""
        };
        assert_eq!(request.args.path, path);
        assert_eq!(
            request.args.payload,
            Scalar::from_bytes(
                mpc_compact_hashing::compute_attestation_hash(&request_id, &metadata, &[]).unwrap()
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
                published_midnight_signing_args(&tx, &published).unwrap(),
                (request.args.epsilon, request.args.payload),
                "{:?}",
                published.outcome_kind
            );
        }
    }

    #[test]
    fn published_midnight_signing_args_reject_a_digest_for_another_response() {
        let tx = sample_bidirectional_tx(Chain::Midnight, [0x2f; 32]);
        let request = CompletedTx::new(Arc::clone(&tx), None, None, 456, [0; 32])
            .create_sign_request_from_serialized_output((1..=32).collect())
            .unwrap();
        let published = mpc_chain_midnight::validate_attestation_response(&request).unwrap();
        let other_request = sample_bidirectional_tx(Chain::Midnight, [0x30; 32]);
        assert!(published_midnight_signing_args(&other_request, &published).is_err());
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
            assert!(
                published_midnight_signing_args(&tx, &tampered).is_err(),
                "{tampered:?}"
            );
        }
    }

    /// The digest is consistent with the claimed fields, so only the output rule rejects it.
    #[test]
    fn published_midnight_signing_args_reject_output_on_a_failure() {
        let tx = sample_bidirectional_tx(Chain::Midnight, [0x2f; 32]);
        let output_hash = mpc_compact_hashing::compute_attested_output_hash(&[1]);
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
                digest: mpc_compact_hashing::compute_attestation_digest(
                    &tx.request_id,
                    &metadata,
                    1,
                    &output_hash,
                ),
            };
            assert!(
                published_midnight_signing_args(&tx, &published).is_err(),
                "{outcome_kind:?}"
            );
        }
    }

    /// Below key version 2 a request naming the reserved path asks for the attestation
    /// key; the network's own response is signed with it and passes.
    #[test]
    fn claims_attestation_key_refuses_requests_on_the_reserved_path() {
        let mut tx = (*sample_bidirectional_tx(Chain::Solana, [0x30; 32])).clone();
        tx.key_version = mpc_primitives::LEGACY_MPC_KEY_VERSION_1;
        let mut response = CompletedTx::new(Arc::new(tx), None, None, 456, [0; 32])
            .create_sign_request_from_serialized_output(vec![1; 32])
            .unwrap();
        assert!(!claims_attestation_key(&response));
        // As a response built before responses named no path.
        response.args.path = "solana response key".to_string();
        assert!(!claims_attestation_key(&response));

        let mut attack = response.clone();
        attack.kind = SignKind::Sign;
        assert!(claims_attestation_key(&attack));

        // Canton has no plain `sign`, so a first leg is its only way to ask.
        let mut leg_one =
            (*crate::backlog::mock::mock_bidi_request(SignId::new([0x31; 32]), Chain::Solana))
                .clone();
        leg_one.args.path = "solana response key".to_string();
        leg_one.args.key_version = mpc_primitives::LEGACY_MPC_KEY_VERSION_1;
        assert!(claims_attestation_key(&leg_one));

        let mut v2 = attack.clone();
        v2.args.key_version = mpc_primitives::MPC_KEY_VERSION_2;
        assert!(
            !claims_attestation_key(&v2),
            "from key version 2 the path is ordinary"
        );

        attack.chain = Chain::Ethereum;
        assert!(
            !claims_attestation_key(&attack),
            "only the request's own chain's path is reserved"
        );
    }
}
