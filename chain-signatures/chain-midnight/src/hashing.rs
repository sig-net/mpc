//! Compact-compatible request hashing for decoded Midnight records.

use midnight_transient_crypto::curve::Fr;
use midnight_transient_crypto::hash::{transient_hash, upgrade_from_transient};
use midnight_transient_crypto::repr::FieldRepr as _;
use mpc_compact_hashing::HashDomain;

use crate::records::SignBidirectionalRecord;
use mpc_primitives::{
    Calldata, CompactMaybe, EvmType2TxParams, TronTriggerSmartContractTxParams, TxParams,
};

/// Hash `RequestIdPreimageV1`, after its domain tag, from an already decoded
/// record. The transaction enters as its type's digest of used entries,
/// independent of capacity.
pub(crate) fn compute_request_id(record: &SignBidirectionalRecord) -> anyhow::Result<[u8; 32]> {
    let tx_params_digest = match &record.tx_params {
        TxParams::EvmType2(tx) => compute_evm_type2_tx_params_digest_v1(tx)?,
        TxParams::TronTriggerSmartContract(tx) => compute_tron_tx_params_digest(tx)?,
    };
    let preimage = (
        HashDomain::RequestId as u8,
        record.key_version,
        *record.sender.as_bytes(),
        record.path,
        record.algo as u8,
        record.tx_params.ty() as u8,
        tx_params_digest,
        record.execution_dest,
    )
        .field_vec();
    Ok(upgrade_from_transient(transient_hash(&preimage)).0)
}

/// Mirror `calculateEvmType2TxParamsDigestV1`: hash the scalar/count head, then
/// fold used words and access-list entries. Inner storage-key folds start at zero.
/// Every hash input starts with its domain tag. Running hashes stay Fields until
/// the final upgrade to Bytes<32>.
fn compute_evm_type2_tx_params_digest_v1(tx: &EvmType2TxParams) -> anyhow::Result<[u8; 32]> {
    let selector = if tx.calldata.is_some {
        tx.calldata.value.selector
    } else {
        [0; 4]
    };
    // Compact increments the fold counters across the entire declared vector,
    // including unused slots. Reject capacities that overflow those counters.
    anyhow::ensure!(
        tx.calldata.value.words.len() <= usize::from(u16::MAX),
        "calldata capacity exceeds the Compact Uint<16> fold counter"
    );
    anyhow::ensure!(
        tx.access_list.len() <= usize::from(u8::MAX),
        "access-list capacity exceeds the Compact Uint<8> fold counter"
    );
    anyhow::ensure!(
        usize::from(tx.access_list_entry_count) <= tx.access_list.len(),
        "access_list_entry_count exceeds capacity"
    );
    let entries = &tx.access_list[..usize::from(tx.access_list_entry_count)];
    for entry in entries {
        // The inner fold runs only for used entries, even at zero used keys.
        anyhow::ensure!(
            entry.storage_keys.len() <= usize::from(u8::MAX),
            "a used entry's storage-key capacity exceeds the Compact Uint<8> fold counter"
        );
        anyhow::ensure!(
            usize::from(entry.storage_key_count) <= entry.storage_keys.len(),
            "a used entry's storage_key_count exceeds capacity"
        );
    }

    let used = folded_words(&tx.calldata)?;
    let no_words = used.len() as u16;
    let mut hash = transient_hash(
        &(
            HashDomain::EvmType2TxHeader as u8,
            tx.chain_id,
            tx.nonce,
            tx.max_priority_fee_per_gas,
            tx.max_fee_per_gas,
            tx.gas_limit,
            tx.to,
            tx.value,
            tx.calldata.is_some,
            selector,
            no_words,
            tx.access_list_entry_count,
        )
            .field_vec(),
    );
    for word in used {
        hash = transient_hash(&(HashDomain::EvmType2TxWord as u8, hash, *word).field_vec());
    }
    for entry in entries {
        let mut keys_hash = Fr::from(0u64);
        for key in &entry.storage_keys[..usize::from(entry.storage_key_count)] {
            keys_hash = transient_hash(
                &(HashDomain::EvmType2TxStorageKey as u8, keys_hash, *key).field_vec(),
            );
        }
        hash = transient_hash(
            &(
                HashDomain::EvmType2TxAccessEntry as u8,
                hash,
                entry.address,
                entry.storage_key_count,
                keys_hash,
            )
                .field_vec(),
        );
    }
    Ok(upgrade_from_transient(hash).0)
}

/// Mirror `calculateTronTriggerSmartContractTxParamsDigestV1` (bidirectional-tron §3): one header
/// fold, then one fold per used calldata word, the evmType2 shape over the
/// TriggerSmartContract fields.
/// There is no access list, so the fold chain ends with the words.
fn compute_tron_tx_params_digest(
    tx: &TronTriggerSmartContractTxParams,
) -> anyhow::Result<[u8; 32]> {
    let selector = if tx.calldata.is_some {
        tx.calldata.value.selector
    } else {
        [0; 4]
    };
    anyhow::ensure!(
        tx.calldata.value.words.len() <= usize::from(u16::MAX),
        "calldata capacity exceeds the Compact Uint<16> fold counter"
    );
    let used = folded_words(&tx.calldata)?;
    let no_words = used.len() as u16;
    let mut hash = transient_hash(
        &(
            HashDomain::TronTriggerSmartContractTxHeader as u8,
            tx.ref_block_bytes,
            tx.ref_block_hash,
            tx.timestamp,
            tx.expiration,
            tx.fee_limit,
            tx.contract_address,
            tx.call_value,
            tx.calldata.is_some,
            selector,
            no_words,
        )
            .field_vec(),
    );
    for word in used {
        hash = transient_hash(
            &(
                HashDomain::TronTriggerSmartContractTxWord as u8,
                hash,
                *word,
            )
                .field_vec(),
        );
    }
    Ok(upgrade_from_transient(hash).0)
}

/// The calldata words a digest folds: none when absent, the used prefix
/// otherwise — both digests read the no_words ≤ capacity invariant here only.
fn folded_words(calldata: &CompactMaybe<Calldata>) -> anyhow::Result<&[[u8; 32]]> {
    if !calldata.is_some {
        return Ok(&[]);
    }
    Ok(calldata.value.used_words()?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::records::{MpcDestination, MpcSignatureAlgorithm};
    use crate::test_utils::{
        golden_sample_record, sample_evm_params, sample_record,
        sample_record_with_partial_access_list, sample_tron_params, tron_record,
    };
    use crate::tx::serialized_evm_tx;
    use crate::types::MidnightAddress;
    use mpc_tron_wire::pb::RawTransaction;
    use mpc_tron_wire::{TronAddress, parse_hex, to_unsigned_tron_tx};

    #[derive(serde::Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct ApiParityVectors {
        request_vectors: Vec<EvmRequestVector>,
        tron_request_vectors: Vec<TronRequestVector>,
    }

    #[derive(serde::Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct EvmRequestVector {
        name: String,
        request_id: String,
        tx_params_digest: String,
        serialized_transaction: String,
        transaction_oracle: String,
        atoms: Vec<String>,
        widths: Vec<u32>,
    }

    #[derive(serde::Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct TronRequestVector {
        name: String,
        request_id: String,
        tx_params_digest: String,
        owner_address: String,
        raw_transaction: String,
        tx_id: String,
        atoms: Vec<String>,
        widths: Vec<u32>,
    }

    fn reference_cell(atoms: &[String], widths: &[u32]) -> crate::reader::Node {
        crate::test_utils::cell_from_atoms(
            &atoms
                .iter()
                .map(|atom| hex::decode(atom).unwrap())
                .collect::<Vec<_>>(),
            widths,
        )
    }

    #[test]
    fn request_id_matches_compact_golden() {
        let (cell, expected) = crate::test_utils::api_reference_cell();
        let record =
            crate::reader::decode_record(&midnight_onchain_state::state::StateValue::from(cell))
                .expect("compiled Compact record decodes");
        assert_eq!(compute_request_id(&record).unwrap(), expected);
        assert_eq!(
            compute_request_id(&golden_sample_record()).unwrap(),
            expected
        );
    }

    #[test]
    fn tron_request_id_digest_and_transaction_match_reference_vectors() {
        let fixture: ApiParityVectors =
            serde_json::from_str(include_str!("../fixtures/api-parity-vectors.json")).unwrap();
        assert_eq!(
            fixture
                .tron_request_vectors
                .iter()
                .map(|vector| vector.name.as_str())
                .collect::<Vec<_>>(),
            [
                "sample",
                "unused-slots",
                "absent-calldata",
                "empty-calldata",
                "zero-values",
                "integer-boundaries"
            ],
        );
        for vector in &fixture.tron_request_vectors {
            let record =
                crate::reader::decode_record(&reference_cell(&vector.atoms, &vector.widths))
                    .unwrap();
            assert_eq!(
                hex::encode(compute_request_id(&record).unwrap()),
                vector.request_id,
                "{}",
                vector.name
            );
            let TxParams::TronTriggerSmartContract(params) = &record.tx_params else {
                panic!("expected tron params in {}", vector.name);
            };
            assert_eq!(
                hex::encode(compute_tron_tx_params_digest(params).unwrap()),
                vector.tx_params_digest,
                "{}",
                vector.name
            );
            let owner = TronAddress::from(parse_hex(&vector.owner_address).unwrap());
            let raw = to_unsigned_tron_tx(params, owner).unwrap();
            assert_eq!(hex::encode(&raw), vector.raw_transaction, "{}", vector.name);
            assert_eq!(
                hex::encode(RawTransaction::parse(&raw).unwrap().txid()),
                vector.tx_id,
                "{}",
                vector.name
            );
        }
    }

    #[test]
    fn tron_request_identity_ignores_unused_calldata_capacity() {
        let mut params = sample_tron_params();
        let original = compute_request_id(&tron_record(params.clone())).unwrap();
        params.calldata.value.words.push([0xa5; 32]);
        assert_eq!(compute_request_id(&tron_record(params)).unwrap(), original);
    }

    #[test]
    fn tron_request_identity_rejects_used_counts_beyond_capacity() {
        let mut params = sample_tron_params();
        params.calldata.value.no_words = 2; // capacity is 1
        let err = compute_request_id(&tron_record(params))
            .unwrap_err()
            .to_string();
        assert!(err.contains("calldata no_words"), "{err}");
    }

    #[test]
    fn tron_request_identity_binds_every_header_field_and_word() {
        let base = sample_tron_params();
        let original = compute_request_id(&tron_record(base.clone())).unwrap();
        let mut changes = vec![base.clone(); 10];
        changes[0].ref_block_bytes[0] ^= 1;
        changes[1].ref_block_hash[7] ^= 1;
        changes[2].timestamp += 1;
        changes[3].expiration += 1;
        changes[4].fee_limit += 1;
        changes[5].contract_address[20] ^= 1;
        changes[6].call_value += 1;
        changes[7].calldata.value.selector[0] ^= 1;
        changes[8].calldata.value.words[0][31] ^= 1;
        changes[9].calldata.is_some = false;
        for (index, changed) in changes.iter().enumerate() {
            assert_ne!(
                compute_request_id(&tron_record(changed.clone())).unwrap(),
                original,
                "case {index}"
            );
        }
    }

    #[test]
    fn request_identity_excludes_reserved_fields_and_schema_bytes_and_widths() {
        let mut record = sample_record();
        let original = compute_request_id(&record).unwrap();
        record.signature_dest = MpcDestination::Reserved;
        record.params = [0x73; 64];
        record.output_deserialization_schema = b"different-output-schema".to_vec();
        record.respond_serialization_schema = b"[]".to_vec();
        assert_eq!(compute_request_id(&record).unwrap(), original);
    }

    #[test]
    fn request_identity_binds_transaction_key_sender_and_destination() {
        let record = sample_record_with_partial_access_list();
        let original = compute_request_id(&record).unwrap();
        let mut changes = vec![record.clone(); 15];
        changes[0].evm_mut().nonce += 1;
        changes[1].evm_mut().max_fee_per_gas += 1;
        changes[2].key_version += 1;
        changes[3].path[0] ^= 1;
        let mut sender = *changes[4].sender.as_bytes();
        sender[0] ^= 1;
        changes[4].sender = MidnightAddress::from_bytes(sender);
        changes[5].execution_dest[0] ^= 1;
        changes[6].algo = MpcSignatureAlgorithm::Reserved;
        changes[7].evm_mut().calldata.value.selector[0] ^= 1;
        changes[8].evm_mut().calldata.value.words[1][31] ^= 1;
        changes[9].evm_mut().access_list[0].address[0] ^= 1;
        changes[10].evm_mut().access_list[0].storage_keys[2][31] ^= 1;
        changes[11].evm_mut().calldata.value.no_words -= 1;
        changes[12].evm_mut().access_list_entry_count = 0;
        changes[13].evm_mut().access_list[0].storage_key_count -= 1;
        changes[14].evm_mut().calldata.is_some = false;
        for (index, changed) in changes.iter().enumerate() {
            assert_ne!(
                compute_request_id(changed).unwrap(),
                original,
                "case {index}"
            );
        }
    }

    #[test]
    fn request_identity_ignores_unused_capacity_and_absent_calldata_body() {
        let mut record = sample_record_with_partial_access_list();
        record.evm_mut().calldata.value.no_words = 1;
        record.evm_mut().access_list[0].storage_key_count = 1;
        let mut changes = vec![record.clone(); 7];
        changes[0].evm_mut().calldata.value.words[1][31] ^= 1;
        changes[1].evm_mut().access_list[1].address[0] = 1;
        changes[2].evm_mut().access_list[1].storage_key_count = u8::MAX;
        changes[3].evm_mut().access_list[1].storage_keys[1][31] = 1;
        changes[4].evm_mut().access_list[0].storage_keys[2][31] = 1;
        changes[5].evm_mut().calldata.value.words.push([0xa5; 32]);
        changes[6]
            .evm_mut()
            .access_list
            .push(record.evm().access_list[0].clone());
        let original = compute_request_id(&record).unwrap();
        let transaction = serialized_evm_tx(&record).unwrap();
        for (index, changed) in changes.iter().enumerate() {
            assert_eq!(
                compute_request_id(changed).unwrap(),
                original,
                "case {index}"
            );
            assert_eq!(serialized_evm_tx(changed).unwrap(), transaction);
        }
        let mut compact = record.clone();
        {
            let tx = compact.evm_mut();
            tx.calldata.value.words.truncate(1);
            tx.access_list.truncate(1);
            tx.access_list[0].storage_keys.truncate(1);
        }
        assert_eq!(compute_request_id(&compact).unwrap(), original);
        assert_eq!(serialized_evm_tx(&compact).unwrap(), transaction);

        record.evm_mut().calldata.is_some = false;
        let original = compute_request_id(&record).unwrap();
        let transaction = serialized_evm_tx(&record).unwrap();
        {
            let tx = record.evm_mut();
            tx.calldata.value.selector = [0xff; 4];
            tx.calldata.value.no_words = u16::MAX;
            tx.calldata.value.words.clear();
        }
        assert_eq!(compute_request_id(&record).unwrap(), original);
        assert_eq!(serialized_evm_tx(&record).unwrap(), transaction);
    }

    #[test]
    fn request_identity_rejects_used_counts_beyond_capacity() {
        let record = sample_record_with_partial_access_list();
        let mut changes = vec![record; 3];
        changes[0].evm_mut().calldata.value.no_words = 3;
        changes[1].evm_mut().access_list_entry_count = 3;
        changes[2].evm_mut().access_list[0].storage_key_count = 4;
        for (changed, expected) in changes.iter().zip([
            "calldata no_words",
            "access_list_entry_count",
            "storage_key_count",
        ]) {
            let err = compute_request_id(changed).unwrap_err().to_string();
            assert!(err.contains(expected), "{expected}: {err}");
        }
    }

    // Boundary digests come from Compact 0.33.0-rc.2 compiling the unmodified
    // @sig-net/midnight 0.24.0-rc.4 Signet.compact, published from
    // f3c3e3906d193db903430f101bdf56aea9713dcf, with the capacities exercised
    // below. The folds increment their counters even for unused slots, but skip
    // the key fold for an unused access entry.
    #[test]
    fn calldata_capacity_matches_compact_counter_boundaries() {
        for (is_some, no_words, expected) in [
            (
                false,
                0,
                "236eb84cf68556327107473b32c37c130c61ba97a1e83b851474462da098ce00",
            ),
            (
                true,
                0,
                "8c4dfa0baf04ba0904f359020156ad4d5d63f39eea74104b82bc2c17e39a5000",
            ),
            (
                true,
                1,
                "2e2f17aed8b2b6618dd3219fe2904343964140b0681d73cf5c1494884379db00",
            ),
        ] {
            let mut tx = sample_evm_params();
            tx.calldata.is_some = is_some;
            tx.calldata.value.no_words = no_words;
            tx.calldata.value.words = vec![[0x11; 32]; usize::from(u16::MAX)];
            assert_eq!(
                hex::encode(compute_evm_type2_tx_params_digest_v1(&tx).unwrap()),
                expected
            );
            tx.calldata.value.words.push([0x11; 32]);
            assert!(
                compute_evm_type2_tx_params_digest_v1(&tx)
                    .unwrap_err()
                    .to_string()
                    .contains("calldata capacity")
            );
        }
    }

    #[test]
    fn access_list_capacity_matches_compact_counter_boundaries() {
        for (used, expected) in [
            (
                0,
                "8c4dfa0baf04ba0904f359020156ad4d5d63f39eea74104b82bc2c17e39a5000",
            ),
            (
                1,
                "6c422c71b692207849e9dd1a0884dd5156df03ee40eaee964696966b41e1a600",
            ),
            (
                u8::MAX,
                "47664bbc1405de0d88af438901c6161ad88d246db61fe72c7ef1288164427000",
            ),
        ] {
            let mut tx = sample_evm_params();
            tx.calldata.value.no_words = 0;
            tx.calldata.value.words.clear();
            tx.access_list_entry_count = used;
            let entry = mpc_primitives::EvmAccessListEntry {
                address: [0xef; 20],
                storage_key_count: 0,
                storage_keys: Vec::new(),
            };
            tx.access_list = vec![entry.clone(); usize::from(u8::MAX)];
            assert_eq!(
                hex::encode(compute_evm_type2_tx_params_digest_v1(&tx).unwrap()),
                expected
            );
            tx.access_list.push(entry);
            assert!(
                compute_evm_type2_tx_params_digest_v1(&tx)
                    .unwrap_err()
                    .to_string()
                    .contains("access-list capacity")
            );
        }
    }

    #[test]
    fn storage_key_capacity_matches_compact_counter_boundaries() {
        for (used_keys, expected) in [
            (
                0,
                "6c422c71b692207849e9dd1a0884dd5156df03ee40eaee964696966b41e1a600",
            ),
            (
                1,
                "653423539b015d0adbb73c5d2b269798bef56a38f403a67684fec1e557d76f00",
            ),
            (
                u8::MAX,
                "1a3c3cc6eb756cb0beb291facb7c5704a6fc0731c854e231af4323a8555d9900",
            ),
        ] {
            let mut tx = sample_evm_params();
            tx.calldata.value.no_words = 0;
            tx.calldata.value.words.clear();
            tx.access_list_entry_count = 1;
            tx.access_list = vec![mpc_primitives::EvmAccessListEntry {
                address: [0xef; 20],
                storage_key_count: used_keys,
                storage_keys: vec![[0x22; 32]; usize::from(u8::MAX)],
            }];
            assert_eq!(
                hex::encode(compute_evm_type2_tx_params_digest_v1(&tx).unwrap()),
                expected
            );
            tx.access_list[0].storage_keys.push([0x22; 32]);
            assert!(
                compute_evm_type2_tx_params_digest_v1(&tx)
                    .unwrap_err()
                    .to_string()
                    .contains("storage-key capacity")
            );
            tx.access_list_entry_count = 0;
            assert_eq!(
                hex::encode(compute_evm_type2_tx_params_digest_v1(&tx).unwrap()),
                "8c4dfa0baf04ba0904f359020156ad4d5d63f39eea74104b82bc2c17e39a5000",
                "unused entries do not evaluate the storage-key fold",
            );
        }
    }

    #[test]
    fn request_id_digest_and_transaction_match_reference_capacity_vectors() {
        let fixture: ApiParityVectors =
            serde_json::from_str(include_str!("../fixtures/api-parity-vectors.json")).unwrap();
        assert_eq!(
            fixture
                .request_vectors
                .iter()
                .map(|vector| vector.name.as_str())
                .collect::<Vec<_>>(),
            [
                "sample",
                "minimal",
                "unused-access-list",
                "partial-access-list",
                "unused-slots",
                "absent-calldata",
                "empty-calldata",
                "full-access-list",
                "integer-boundaries"
            ],
        );
        for vector in &fixture.request_vectors {
            let record =
                crate::reader::decode_record(&reference_cell(&vector.atoms, &vector.widths))
                    .unwrap();
            assert_eq!(
                hex::encode(compute_request_id(&record).unwrap()),
                vector.request_id,
                "{}",
                vector.name
            );
            assert_eq!(
                hex::encode(compute_evm_type2_tx_params_digest_v1(record.evm()).unwrap()),
                vector.tx_params_digest,
                "{}",
                vector.name
            );
            assert_eq!(
                hex::encode(crate::tx::serialized_evm_tx(&record).unwrap()),
                vector.serialized_transaction,
                "{} ({})",
                vector.name,
                vector.transaction_oracle
            );
        }
    }
}
