use std::sync::Arc;

use alloy::sol_types::SolValue;
use anchor_client::anchor_lang::AnchorDeserialize;
use anchor_lang::Discriminator;
use anyhow::Context as _;
use k256::elliptic_curve::sec1::FromEncodedPoint;
use k256::{AffinePoint, Scalar};
use mpc_chain_integration_core::utils::hashing::{compute_request_id, hash_payload};
use mpc_chain_integration_core::utils::payload::bidirectional_payload_scalar;
use mpc_primitives::{
    Chain, ChainEvent, IndexedSignRequest, MAX_SECP256K1_SCALAR, SignArgs, SignId, SignKind,
};
use mpc_utils::time::current_unix_timestamp;
use sha3::Digest as _;
use signet_crypto::{KeyPurpose, ScalarExt as _, derive_epsilon};
use solana_sdk::pubkey::Pubkey;
use solana_sdk::signature::Signature;
use solana_sdk::transaction::VersionedTransaction;
use solana_transaction_status_client_types::option_serializer::OptionSerializer;
use solana_transaction_status_client_types::{
    EncodedTransactionWithStatusMeta, UiInstruction, UiTransactionStatusMeta,
};

use crate::solana_signet_program::events::{
    RespondBidirectionalEvent, SignBidirectionalEvent, SignatureRequestedEvent,
    SignatureRespondedEvent,
};

pub enum SolanaSignEvent {
    SignatureRequested(SignatureRequestedEvent),
    SignBidirectional(SignBidirectionalEvent),
}

impl SolanaSignEvent {
    pub fn generate_request_id(&self) -> [u8; 32] {
        match self {
            SolanaSignEvent::SignatureRequested(ev) => compute_request_id(
                &ev.sender.to_string(),
                &ev.payload,
                &ev.path,
                ev.key_version,
                &ev.chain_id,
                &ev.algo,
                &ev.dest,
                &ev.params,
            ),
            SolanaSignEvent::SignBidirectional(ev) => {
                let encoded = (
                    ev.sender.to_string(),
                    ev.serialized_transaction.clone(),
                    ev.caip2_id.clone(),
                    ev.key_version,
                    ev.path.clone(),
                    ev.algo.clone(),
                    ev.dest.clone(),
                    ev.params.clone(),
                )
                    .abi_encode_packed();

                sha3::Keccak256::digest(&encoded).into()
            }
        }
    }

    pub fn generate_sign_request(&self, block_entropy: [u8; 32]) -> Option<IndexedSignRequest> {
        let request_id = self.generate_request_id();
        let sign_id = SignId::new(request_id);
        // Requests in one block share block entropy. Bind the request ID here
        // so the existing entropy-based proposer election still spreads them
        // across different starting proposers.
        let entropy = hash_payload(&[block_entropy, request_id].concat());

        match self {
            SolanaSignEvent::SignatureRequested(ev) => {
                let payload = Scalar::from_bytes(ev.payload).or_else(|| {
                    tracing::warn!(
                        ?sign_id,
                        "solana `sign` did not produce payload hash correctly: {:?}",
                        ev.payload,
                    );
                    None
                })?;

                if payload > *MAX_SECP256K1_SCALAR {
                    tracing::warn!(?sign_id, ?payload, "payload exceeds secp256k1 curve order");
                    return None;
                }

                let epsilon = derive_epsilon(
                    ev.key_version,
                    Chain::Solana,
                    KeyPurpose::Plain {
                        sender: &ev.sender.to_string(),
                        path: &ev.path,
                    },
                )
                .inspect_err(|err| {
                    tracing::info!(
                        ?sign_id,
                        sender = %ev.sender,
                        key_version = ev.key_version,
                        %err,
                        "dropping sign request"
                    )
                })
                .ok()?;
                Some(IndexedSignRequest::sign(
                    sign_id,
                    SignArgs {
                        entropy,
                        epsilon,
                        payload,
                        path: ev.path.clone(),
                        key_version: ev.key_version,
                    },
                    Chain::Solana,
                    current_unix_timestamp(),
                ))
            }
            SolanaSignEvent::SignBidirectional(ev) => {
                let epsilon = derive_epsilon(
                    ev.key_version,
                    Chain::Solana,
                    KeyPurpose::Bidirectional {
                        sender: &ev.sender.to_string(),
                        path: &ev.path,
                    },
                )
                .inspect_err(|err| tracing::info!(?sign_id, %err, "dropping sign request"))
                .ok()?;
                let target = Chain::from_caip2_chain_id(&ev.caip2_id).ok()?;
                let payload = match bidirectional_payload_scalar(target, &ev.serialized_transaction)
                {
                    Ok(payload) => payload,
                    Err(err) => {
                        tracing::info!(?sign_id, ?target, "dropping: {err:#}");
                        return None;
                    }
                };

                Some(IndexedSignRequest::sign_bidirectional(
                    sign_id,
                    SignArgs {
                        entropy,
                        epsilon,
                        payload,
                        path: ev.path.clone(),
                        key_version: ev.key_version,
                    },
                    Chain::Solana,
                    current_unix_timestamp(),
                    mpc_primitives::SignBidirectionalEvent {
                        sender: ev.sender.to_bytes(),
                        serialized_transaction: ev.serialized_transaction.clone(),
                        caip2_id: ev.caip2_id.clone(),
                        key_version: ev.key_version,
                        deposit: ev.deposit,
                        path: ev.path.clone(),
                        algo: ev.algo.clone(),
                        dest: ev.dest.clone(),
                        params: ev.params.clone(),
                        output_deserialization_schema: ev.output_deserialization_schema.clone(),
                        respond_serialization_schema: ev.respond_serialization_schema.clone(),
                        chain: Chain::Solana,
                        chain_ctx: None,
                    },
                ))
            }
        }
    }
}

/// Split an Anchor `emit_cpi!` event instruction payload into its 8-byte event
/// discriminator and the trailing borsh-encoded event bytes.
///
/// Returns `None` when the data should not be parsed as an event: either it
/// lacks the 8-byte Anchor event tag, or it is too short to also contain the
/// discriminator. The length guard is what prevents an out-of-bounds panic on
/// malformed (e.g. attacker-crafted) instruction data — `starts_with` only
/// guarantees the first 8 bytes, but the split needs at least 16.
fn split_cpi_event(ix_data: &[u8]) -> Option<(&[u8], &[u8])> {
    if !ix_data.starts_with(anchor_lang::event::EVENT_IX_TAG_LE) {
        return None;
    }
    if ix_data.len() < 16 {
        tracing::warn!(
            len = ix_data.len(),
            "CPI event instruction data too short; skipping"
        );
        return None;
    }
    Some((&ix_data[8..16], &ix_data[16..]))
}

enum CpiEvent {
    Sign(SolanaSignEvent),
    RespondBidirectional(RespondBidirectionalEvent),
    Responded(SignatureRespondedEvent),
}

/// Decodes the program's `emit_cpi!` events from the tx's inner instructions, in order,
/// with the tx signature. `None` when the tx carries no event of the program.
fn parse_cpi_events(
    tx: &EncodedTransactionWithStatusMeta,
    program_id: &Pubkey,
) -> anyhow::Result<Option<(Signature, Vec<CpiEvent>)>> {
    let Some(meta) = tx.meta.as_ref() else {
        return Ok(None);
    };
    let OptionSerializer::Some(inner_ixs) = &meta.inner_instructions else {
        return Ok(None);
    };
    if inner_ixs.is_empty() {
        return Ok(None);
    }
    // Skipping a tx that can't be read could drop a request, so the block holds.
    let decoded = tx
        .transaction
        .decode()
        .context("block transaction is not a decodable binary transaction")?;
    let mut keys = TxKeys::new(&decoded, meta, program_id);
    let mut events = Vec::new();
    for ix in inner_ixs.iter().flat_map(|set| &set.instructions) {
        let UiInstruction::Compiled(ix) = ix else {
            anyhow::bail!("inner instruction of a block transaction is not compiled");
        };
        if keys.is_program(ix.program_id_index)?
            && let Some(event) = parse_cpi_event(&ix.data)
        {
            events.push(event);
        }
    }
    if events.is_empty() {
        return Ok(None);
    }
    let signature = *decoded
        .signatures
        .first()
        .context("missing signature in block transaction")?;
    Ok(Some((signature, events)))
}

/// The accounts of a tx as its instructions index them: the static keys, then the keys
/// loaded from lookup tables. The loaded keys are resolved on first use.
struct TxKeys<'a> {
    tx: &'a VersionedTransaction,
    meta: &'a UiTransactionStatusMeta,
    program_id: &'a Pubkey,
    program_key: String,
    loaded: Option<Vec<&'a String>>,
}

impl<'a> TxKeys<'a> {
    fn new(
        tx: &'a VersionedTransaction,
        meta: &'a UiTransactionStatusMeta,
        program_id: &'a Pubkey,
    ) -> Self {
        Self {
            tx,
            meta,
            program_id,
            program_key: program_id.to_string(),
            loaded: None,
        }
    }

    /// Whether the account at `index` is the program.
    fn is_program(&mut self, index: u8) -> anyhow::Result<bool> {
        let index = usize::from(index);
        let static_keys = self.tx.message.static_account_keys();
        if let Some(key) = static_keys.get(index) {
            return Ok(key == self.program_id);
        }
        if self.loaded.is_none() {
            self.loaded = Some(loaded_keys(self.tx, self.meta)?);
        }
        let loaded = self.loaded.as_deref().unwrap_or_default();
        let key = loaded
            .get(index - static_keys.len())
            .context("inner instruction names an account outside the transaction")?;
        Ok(**key == self.program_key)
    }
}

/// The keys `tx` loads from lookup tables, writable then readonly, as the block serves
/// them. Errors unless the block serves as many of each as the tx's lookups declare.
fn loaded_keys<'a>(
    tx: &VersionedTransaction,
    meta: &'a UiTransactionStatusMeta,
) -> anyhow::Result<Vec<&'a String>> {
    let lookups = tx.message.address_table_lookups().unwrap_or_default();
    let writable: usize = lookups.iter().map(|l| l.writable_indexes.len()).sum();
    let readonly: usize = lookups.iter().map(|l| l.readonly_indexes.len()).sum();
    let (served_writable, served_readonly) = match &meta.loaded_addresses {
        OptionSerializer::Some(loaded) => (&loaded.writable[..], &loaded.readonly[..]),
        _ => (&[][..], &[][..]),
    };
    anyhow::ensure!(
        served_writable.len() == writable && served_readonly.len() == readonly,
        "block transaction is missing a loaded address"
    );
    Ok(served_writable.iter().chain(served_readonly).collect())
}

fn parse_cpi_event(data: &str) -> Option<CpiEvent> {
    let Ok(ix_data) = solana_sdk::bs58::decode(data).into_vec() else {
        tracing::warn!("Failed to decode instruction data for target program");
        return None;
    };
    let (discriminator, event_data) = split_cpi_event(&ix_data)?;
    match discriminator {
        SignatureRequestedEvent::DISCRIMINATOR => {
            decode(event_data).map(|ev| CpiEvent::Sign(SolanaSignEvent::SignatureRequested(ev)))
        }
        SignBidirectionalEvent::DISCRIMINATOR => {
            let ev: SignBidirectionalEvent = decode(event_data)?;
            // An invalid target chain can't be handled downstream.
            if let Err(e) = Chain::from_caip2_chain_id(&ev.caip2_id) {
                tracing::warn!("invalid caip2 chain id in sign bidirectional event: {e:?}");
                return None;
            }
            Some(CpiEvent::Sign(SolanaSignEvent::SignBidirectional(ev)))
        }
        RespondBidirectionalEvent::DISCRIMINATOR => {
            decode(event_data).map(CpiEvent::RespondBidirectional)
        }
        SignatureRespondedEvent::DISCRIMINATOR => decode(event_data).map(CpiEvent::Responded),
        _ => None,
    }
}

fn decode<T: AnchorDeserialize>(mut data: &[u8]) -> Option<T> {
    T::deserialize(&mut data)
        .inspect_err(|e| {
            tracing::warn!("Failed to deserialize {}: {e}", std::any::type_name::<T>())
        })
        .ok()
}

/// The chain events of the program's CPI events in `tx`, in order.
pub fn chain_events(
    program_id: &Pubkey,
    block_time: Option<u64>,
    block_entropy: [u8; 32],
    tx: &EncodedTransactionWithStatusMeta,
) -> anyhow::Result<Vec<ChainEvent>> {
    let Some((signature, events)) = parse_cpi_events(tx, program_id)? else {
        return Ok(Vec::new());
    };
    let mut chain_events = Vec::with_capacity(events.len());
    for event in events {
        let event = match event {
            CpiEvent::Sign(ev) => {
                let Some(request) = ev.generate_sign_request(block_entropy) else {
                    continue;
                };
                let bidirectional = matches!(request.kind, SignKind::SignBidirectional(_));
                // `signature` is the Solana transaction signature, i.e. the tx hash
                // shown in explorers and used as the getTransaction lookup key. Log it
                // next to the sign_id so a given tx can be matched to its request.
                tracing::info!(
                    tx_hash = %signature,
                    sign_id = ?request.id,
                    bidirectional,
                    "solana sign request parsed",
                );
                ChainEvent::SignRequest {
                    request: Arc::new(request),
                    block_timestamp: block_time,
                }
            }
            CpiEvent::RespondBidirectional(ev) => {
                let Ok(signature) = to_mpc_signature(&ev.signature).inspect_err(|err| {
                    tracing::warn!(
                        ?err,
                        ?ev.request_id,
                        "ignoring malformed signature in RespondBidirectional event"
                    )
                }) else {
                    continue;
                };
                ChainEvent::RespondBidirectional(mpc_primitives::RespondBidirectionalEvent {
                    attestation: None,
                    output: Some(ev.serialized_output),
                    request_id: ev.request_id,
                    signature,
                    chain: Chain::Solana,
                })
            }
            CpiEvent::Responded(ev) => {
                let Ok(signature) = to_mpc_signature(&ev.signature).inspect_err(|err| {
                    tracing::warn!(
                        ?err,
                        ?ev.request_id,
                        "ignoring malformed signature in SignatureResponded event"
                    )
                }) else {
                    continue;
                };
                ChainEvent::Respond(mpc_primitives::SignatureRespondedEvent {
                    request_id: ev.request_id,
                    signature,
                    chain: Chain::Solana,
                })
            }
        };
        chain_events.push(event);
    }
    Ok(chain_events)
}

pub fn to_mpc_signature(
    sig: &crate::solana_signet_program::types::Signature,
) -> anyhow::Result<mpc_primitives::Signature> {
    // Create a 65-byte uncompressed point representation (0x04 || x || y)
    let mut big_r = [0u8; 65];
    big_r[0] = 0x04;
    big_r[1..33].copy_from_slice(&sig.big_r.x);
    big_r[33..65].copy_from_slice(&sig.big_r.y);

    let big_r = k256::EncodedPoint::from_bytes(big_r)
        .map_err(|err| anyhow::anyhow!("unable to parse big_r for encoded point: {err}"))?;
    let big_r_ct_opt = AffinePoint::from_encoded_point(&big_r);
    let big_r = big_r_ct_opt
        .into_option()
        .ok_or_else(|| anyhow::anyhow!("failed to create AffinePoint from encoded point"))?;

    let s = Scalar::from_bytes(sig.s)
        .ok_or_else(|| anyhow::anyhow!("failed to create Scalar from s bytes"))?;

    Ok(mpc_primitives::Signature {
        big_r,
        s,
        recovery_id: sig.recovery_id,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_utils::sign_bidirectional_ix_data;
    use solana_sdk::pubkey::Pubkey;

    #[test]
    fn split_cpi_event_handles_short_and_valid_data() {
        let tag = anchor_lang::event::EVENT_IX_TAG_LE;

        // No event tag -> not an event instruction.
        assert!(split_cpi_event(b"not-an-event").is_none());

        // Tag present but too short for the 8-byte discriminator. This is the
        // regression case: previously `&ix_data[8..16]` panicked here.
        for extra in 0..8usize {
            let mut data = tag.to_vec();
            data.extend(std::iter::repeat_n(0u8, extra));
            assert!(
                split_cpi_event(&data).is_none(),
                "tag + {extra} bytes ({} total) should be skipped, not panic",
                data.len()
            );
        }

        // Tag + 8-byte discriminator + payload -> split correctly.
        let mut data = tag.to_vec();
        data.extend_from_slice(&[9u8; 8]); // discriminator
        data.extend_from_slice(&[1, 2, 3]); // event payload
        let (disc, payload) = split_cpi_event(&data).expect("well-formed event should split");
        assert_eq!(disc, [9u8; 8]);
        assert_eq!(payload, [1, 2, 3]);
    }

    /// The key version the ethabi reference request id was computed with.
    const ETHABI_VECTOR_KEY_VERSION: mpc_primitives::KeyVersion = 7;

    #[test]
    fn request_id_matches_ethabi() {
        let event = SignatureRequestedEvent {
            sender: Pubkey::new_from_array([0x11; 32]),
            payload: [0x22; 32],
            key_version: ETHABI_VECTOR_KEY_VERSION,
            deposit: 12345,
            chain_id: "solana-test-chain".to_string(),
            path: "m/44'/501'/0'/0'".to_string(),
            algo: "secp256k1".to_string(),
            dest: "destination-address".to_string(),
            params: "params-json".to_string(),
            fee_payer: None,
        };

        assert_eq!(
            hex::encode(SolanaSignEvent::SignatureRequested(event).generate_request_id()),
            "7f7aee49c2a994cc17f85058f7e0b19a44603d619a7e738522f9aa329e457879"
        );
    }

    #[test]
    fn sign_requests_below_the_minimum_key_version_are_dropped() {
        let event_at = |key_version| {
            SolanaSignEvent::SignatureRequested(SignatureRequestedEvent {
                sender: Pubkey::new_from_array([0x11; 32]),
                payload: [0x22; 32],
                key_version,
                deposit: 12345,
                chain_id: "solana-test-chain".to_string(),
                path: "path".to_string(),
                algo: "secp256k1".to_string(),
                dest: String::new(),
                params: "{}".to_string(),
                fee_payer: None,
            })
        };

        let refused = event_at(mpc_primitives::MIN_MPC_KEY_VERSION - 1);
        assert!(refused.generate_sign_request([0; 32]).is_none());
        let accepted = event_at(mpc_primitives::MIN_MPC_KEY_VERSION);
        assert!(accepted.generate_sign_request([0; 32]).is_some());
    }

    #[test]
    fn emits_sign_bidirectional_cpi_event() {
        let data = sign_bidirectional_ix_data("eip155:1");
        assert!(matches!(
            parse_cpi_event(&data),
            Some(CpiEvent::Sign(SolanaSignEvent::SignBidirectional(ev))) if ev.caip2_id == "eip155:1"
        ));
    }

    #[test]
    fn skips_sign_bidirectional_event_with_invalid_caip2() {
        let data = sign_bidirectional_ix_data("not-a-chain");
        assert!(parse_cpi_event(&data).is_none());
    }

    #[test]
    fn to_mpc_signature_rejects_invalid_curve_point() {
        let sig = crate::solana_signet_program::types::Signature {
            big_r: crate::solana_signet_program::types::AffinePoint {
                x: [0x11; 32],
                y: [0x22; 32],
            },
            s: [0x33; 32],
            recovery_id: 0,
        };
        assert!(to_mpc_signature(&sig).is_err());
    }
}
