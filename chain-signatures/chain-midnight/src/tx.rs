//! Unsigned signing payloads for evmType2, tronTriggerSmartContract and
//! zcashUnshielded records. Tron and Zcash bind the request key into the
//! payload, so only evmType2 assembles from the record alone.

use alloy::consensus::{SignableTransaction as _, TxEip1559};
use alloy::eips::eip2930::{AccessList, AccessListItem};
use alloy::primitives::{Address, B256, Bytes, TxKind, U256};

use crate::records::SignBidirectionalRecord;
use k256::Scalar;
use mpc_chain_integration_core::utils::payload::{derive_user_address, derive_user_p2pkh_script};
use mpc_primitives::{Calldata, CompactMaybe, EvmType2TxParams, TxParams, ZcashTxParams};
use mpc_tron_wire::{TronAddress, to_unsigned_tron_tx};
use mpc_zcash_wire::{
    ConsensusBranchId, Tx as ZcashTx, TxId, TxIn, TxOut, ZcashCarrier, p2pkh_script,
};

fn to_eip1559(params: &EvmType2TxParams) -> anyhow::Result<TxEip1559> {
    Ok(TxEip1559 {
        chain_id: params.chain_id,
        nonce: params.nonce,
        gas_limit: params.gas_limit,
        max_fee_per_gas: params.max_fee_per_gas,
        max_priority_fee_per_gas: params.max_priority_fee_per_gas,
        to: TxKind::Call(Address::from(params.to)),
        value: U256::from(params.value),
        access_list: assemble_access_list(params),
        input: assemble_calldata(&params.calldata)?,
    })
}

/// Assembles the unsigned EIP-1559 transaction a verified record describes.
pub fn to_unsigned_tx(record: &SignBidirectionalRecord) -> anyhow::Result<TxEip1559> {
    match &record.tx_params {
        TxParams::EvmType2(params) => to_eip1559(params),
        TxParams::TronTriggerSmartContract(_) => anyhow::bail!(
            "tx_params is tronTriggerSmartContract, which assembles a TriggerSmartContract raw, not an EVM transaction"
        ),
        TxParams::ZcashUnshielded(_) => anyhow::bail!(
            "tx_params is zcashUnshielded, which assembles a Zcash carrier, not an EVM transaction"
        ),
    }
}

/// The RLP-encoded unsigned signing payload (`0x02 ‖ rlp(fields)`) of an
/// evmType2 record.
pub fn serialized_evm_tx(record: &SignBidirectionalRecord) -> anyhow::Result<Vec<u8>> {
    Ok(to_unsigned_tx(record)?.encoded_for_signing())
}

/// Serializes the unsigned transaction the record describes, dispatching on the
/// record's params:
/// - evmType2 assembles the EIP-1559 RLP signing payload.
/// - tron assembles the protobuf raw with `owner_address` derived from the
///   request's key (bidirectional-tron §3).
/// - zcash assembles the carrier with its input script derived from the
///   request's key (bidirectional-zcash §2).
pub fn serialized_transaction(
    record: &SignBidirectionalRecord,
    root_pk: mpc_primitives::PublicKey,
    epsilon: Scalar,
) -> anyhow::Result<Vec<u8>> {
    match &record.tx_params {
        TxParams::EvmType2(_) => serialized_evm_tx(record),
        TxParams::TronTriggerSmartContract(params) => {
            let owner = TronAddress::from_evm(derive_user_address(root_pk, epsilon));
            to_unsigned_tron_tx(params, owner)
        }
        TxParams::ZcashUnshielded(params) => {
            to_unsigned_zcash_tx(params, derive_user_p2pkh_script(root_pk, epsilon))
        }
    }
}

/// Assembles the carrier a zcashUnshielded record describes
/// (doc/bidirectional-zcash.md §2).
pub(crate) fn to_unsigned_zcash_tx(
    params: &ZcashTxParams,
    input_script_pubkey: [u8; 25],
) -> anyhow::Result<Vec<u8>> {
    anyhow::ensure!(
        usize::from(params.no_outputs) <= params.outputs.len(),
        "no_outputs {} overruns the record's {} output slots",
        params.no_outputs,
        params.outputs.len()
    );

    let tx = ZcashTx {
        consensus_branch_id: ConsensusBranchId::new(params.consensus_branch_id),
        lock_time: 0,
        expiry_height: params.expiry_height,
        inputs: vec![TxIn {
            prevout_txid: TxId::new(params.input.prevout_txid),
            prevout_n: params.input.prevout_n,
            script_sig: Vec::new(),
            sequence: u32::MAX,
        }],
        outputs: params.outputs[..usize::from(params.no_outputs)]
            .iter()
            .map(|output| TxOut {
                value: output.value,
                script_pubkey: p2pkh_script(&output.address).to_vec(),
            })
            .collect(),
    };

    Ok(ZcashCarrier::new(tx, params.input.amount, input_script_pubkey)?.unsigned_bytes())
}

/// `data = selector || words[..no_words]` when present, empty otherwise.
fn assemble_calldata(calldata: &CompactMaybe<Calldata>) -> anyhow::Result<Bytes> {
    if !calldata.is_some {
        return Ok(Bytes::new());
    }
    Ok(Bytes::from(calldata.value.data()?))
}

/// The count-trimmed access list, per `decodeAccessList`.
fn assemble_access_list(params: &EvmType2TxParams) -> AccessList {
    AccessList(
        params
            .access_list
            .iter()
            .take(usize::from(params.access_list_entry_count))
            .map(|entry| AccessListItem {
                address: Address::from(entry.address),
                storage_keys: entry
                    .storage_keys
                    .iter()
                    .take(usize::from(entry.storage_key_count))
                    .map(|key| B256::from(*key))
                    .collect(),
            })
            .collect(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_utils::{
        sample_record_with_partial_access_list, sample_tron_record, sample_zcash_params,
        sample_zcash_record,
    };

    #[test]
    fn to_unsigned_tx_rejects_non_evm_params() {
        for (record, family) in [
            (sample_tron_record(), "tron"),
            (sample_zcash_record(), "zcash"),
        ] {
            let err = to_unsigned_tx(&record)
                .expect_err("non-EVM params must not assemble as an EVM transaction")
                .to_string();
            assert!(err.contains(family), "err: {err}");
        }
    }

    #[test]
    fn to_unsigned_zcash_tx_refuses_no_outputs_above_the_stored_slots() {
        let mut params = sample_zcash_params();
        params.no_outputs = 3; // two stored slots
        let err = to_unsigned_zcash_tx(&params, [0; 25])
            .expect_err("a used count past capacity cannot assemble")
            .to_string();
        assert!(err.contains("overruns"), "err: {err}");
    }

    #[test]
    fn assemble_calldata_errors_on_overrun_access_list_clamps() {
        // The reference is asymmetric and the port preserves it: assembleCalldata
        // indexes words[i] and throws past capacity, while decodeAccessList slices at
        // both levels, which clamps.
        let mut record = sample_record_with_partial_access_list();

        record.evm_mut().calldata.value.no_words = 3; // capacity is 2
        let err = serialized_evm_tx(&record)
            .expect_err("a word count past capacity must error, matching the reference throw")
            .to_string();
        assert!(err.contains("no_words"), "err: {err}");
        record.evm_mut().calldata.value.no_words = 2;

        record.evm_mut().access_list_entry_count = 9; // capacity is 2
        let tx = to_unsigned_tx(&record).expect("an entry count past capacity clamps");
        assert_eq!(
            tx.access_list.0.len(),
            2,
            "slice semantics: every present entry, no invented ones"
        );

        record.evm_mut().access_list_entry_count = 1;
        record.evm_mut().access_list[0].storage_key_count = 9; // capacity is 3
        let tx = to_unsigned_tx(&record).expect("a key count past capacity clamps");
        assert_eq!(
            tx.access_list.0[0].storage_keys.len(),
            3,
            "slice semantics one level down: every present key, no invented ones"
        );
    }

    #[test]
    fn assemble_access_list_emits_no_keys_at_zero_count() {
        // With an entry count of 0 no entry is emitted, so the key-level slice never
        // runs there.
        let mut record = sample_record_with_partial_access_list();
        record.evm_mut().access_list[0].storage_key_count = 0; // key capacity is 3
        let tx = to_unsigned_tx(&record).expect("assembles");
        assert_eq!(
            tx.access_list.0.len(),
            1,
            "the entry itself is still emitted (entry count is 1)"
        );
        assert!(
            tx.access_list.0[0].storage_keys.is_empty(),
            "zero key count means zero keys, never all keys at capacity"
        );
    }
}
