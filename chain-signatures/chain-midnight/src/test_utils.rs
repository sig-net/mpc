//! Test-only record builders shared by the unit tests.

use crate::records::{MpcDestination, MpcSignatureAlgorithm, SignBidirectionalRecord};
use crate::types::MidnightAddress;
use jsonrpsee::core::client::Error as JsonrpseeClientError;
use midnight_base_crypto::fab::{
    AlignedValue, Alignment, AlignmentAtom, AlignmentSegment, Value, ValueAtom,
};
use midnight_onchain_state::state::StateValue;
use midnight_storage::DefaultDB;
use midnight_storage::storage::{Array, HashMap};
use mpc_primitives::{
    Calldata, Chain, CompactMaybe, EvmAccessListEntry, EvmType2TxParams, KeyVersion,
    TronTriggerSmartContractTxParams, TxParams, ZcashTxInput, ZcashTxOutput, ZcashTxParams,
};
use subxt::ext::subxt_rpcs::Error as RawRpcError;

use crate::reader::Node;

/// `version` as a record's key version, which the Compact contract stores in one byte.
pub(crate) fn record_key_version(version: KeyVersion) -> u8 {
    u8::try_from(version).expect("a key version a record can carry")
}

/// jsonrpsee's `Rejected` wire shape (jsonrpsee-http-client 0.24.10
/// transport.rs:376), as the node boundary returns it. Callers attach their
/// own context or read carrier.
pub(crate) fn rejected(status: u16) -> RawRpcError {
    let transport = jsonrpsee::http_client::transport::Error::Rejected {
        status_code: status,
    };
    RawRpcError::Client(Box::new(JsonrpseeClientError::Transport(Box::new(
        transport,
    ))))
}

/// `rejected` as the error type the submit and read paths carry.
pub(crate) fn rejected_http(status: u16) -> anyhow::Error {
    anyhow::Error::new(rejected(status))
}

pub(crate) fn hex_32(value: &str) -> [u8; 32] {
    let mut decoded = [0u8; 32];
    hex::decode_to_slice(value, &mut decoded).expect("fixture constant is 32-byte hex");
    decoded
}

pub(crate) fn notification_payload(
    version: u8,
    request_id: [u8; 32],
    caller_address: [u8; 32],
    requests_path: &[u8],
) -> [u8; crate::emissions::MISC_PAYLOAD_LEN] {
    assert!(
        requests_path.len() <= 4,
        "notification path exceeds V1 capacity"
    );
    let mut payload = [0u8; crate::emissions::MISC_PAYLOAD_LEN];
    payload[0] = version;
    payload[1..33].copy_from_slice(&request_id);
    payload[33..65].copy_from_slice(&caller_address);
    payload[65] = requests_path.len() as u8;
    payload[66..66 + requests_path.len()].copy_from_slice(requests_path);
    payload
}

pub(crate) fn response_payload(
    request_id: [u8; 32],
    x: [u8; 32],
    y: [u8; 32],
    s: [u8; 32],
    recovery_id: u8,
) -> [u8; crate::emissions::MISC_PAYLOAD_LEN] {
    let mut payload = [0u8; crate::emissions::MISC_PAYLOAD_LEN];
    payload[..32].copy_from_slice(&request_id);
    payload[32..64].copy_from_slice(&x);
    payload[64..96].copy_from_slice(&y);
    payload[96..128].copy_from_slice(&s);
    payload[128] = recovery_id;
    payload
}

pub(crate) fn bidirectional_response_payload(
    request_id: [u8; 32],
    attestation: mpc_primitives::PublishedAttestation,
    x: [u8; 32],
    y: [u8; 32],
    s: [u8; 32],
    recovery_id: u8,
) -> [u8; crate::emissions::MISC_PAYLOAD_LEN] {
    let mut payload = [0; crate::emissions::MISC_PAYLOAD_LEN];
    payload[..32].copy_from_slice(&request_id);
    payload[32..40].copy_from_slice(&attestation.block_height.to_le_bytes());
    payload[40] = attestation.outcome_kind as u8;
    payload[41..49].copy_from_slice(&attestation.serialized_output_length.to_le_bytes());
    payload[49..81].copy_from_slice(&attestation.output_hash);
    payload[81..113].copy_from_slice(&attestation.digest);
    payload[113..145].copy_from_slice(&x);
    payload[145..177].copy_from_slice(&y);
    payload[177..209].copy_from_slice(&s);
    payload[209] = recovery_id;
    payload
}

/// The `[1; 32]` test secret's public key — the same root key the node
/// test suites use.
pub(crate) fn test_root_pk() -> mpc_primitives::PublicKey {
    k256::SecretKey::from_slice(&[1; 32])
        .unwrap()
        .public_key()
        .into()
}

/// Trailing-zero trim, the form the state layer stores every atom in.
pub(crate) fn trim(bytes: &[u8]) -> Vec<u8> {
    let end = bytes.iter().rposition(|b| *b != 0).map_or(0, |i| i + 1);
    bytes[..end].to_vec()
}

/// Wire-form atoms of a record, each field trimmed as the state layer stores it:
/// trailing zeros dropped, a false Boolean the empty atom and a true one `[1]`,
/// integers little-endian trimmed.
pub(crate) fn atoms_from_record(record: &SignBidirectionalRecord) -> Vec<Vec<u8>> {
    let mut atoms: Vec<Vec<u8>> = vec![
        trim(&[record.key_version]),
        trim(record.sender.as_bytes()),
        trim(&record.path),
        trim(&[record.algo as u8]),
        trim(&[record.tx_params.ty() as u8]),
    ];
    match &record.tx_params {
        TxParams::EvmType2(tx) => {
            atoms.push(trim(&tx.chain_id.to_le_bytes()));
            atoms.push(trim(&tx.nonce.to_le_bytes()));
            atoms.push(trim(&tx.max_priority_fee_per_gas.to_le_bytes()));
            atoms.push(trim(&tx.max_fee_per_gas.to_le_bytes()));
            atoms.push(trim(&tx.gas_limit.to_le_bytes()));
            atoms.push(trim(&tx.to));
            atoms.push(trim(&tx.value.to_le_bytes()));
            push_calldata_atoms(&mut atoms, &tx.calldata);
            atoms.push(trim(&[tx.access_list_entry_count]));
            for entry in &tx.access_list {
                atoms.push(trim(&entry.address));
                atoms.push(trim(&[entry.storage_key_count]));
                for key in &entry.storage_keys {
                    atoms.push(trim(key));
                }
            }
        }
        TxParams::TronTriggerSmartContract(tx) => {
            atoms.push(trim(&tx.ref_block_bytes));
            atoms.push(trim(&tx.ref_block_hash));
            atoms.push(trim(&tx.timestamp.to_le_bytes()));
            atoms.push(trim(&tx.expiration.to_le_bytes()));
            atoms.push(trim(&tx.fee_limit.to_le_bytes()));
            atoms.push(trim(&tx.contract_address));
            atoms.push(trim(&tx.call_value.to_le_bytes()));
            push_calldata_atoms(&mut atoms, &tx.calldata);
        }
        TxParams::ZcashUnshielded(tx) => {
            atoms.push(trim(&tx.consensus_branch_id.to_le_bytes()));
            atoms.push(trim(&tx.expiry_height.to_le_bytes()));
            atoms.push(trim(&tx.input.prevout_txid));
            atoms.push(trim(&tx.input.prevout_n.to_le_bytes()));
            atoms.push(trim(&tx.input.amount.to_le_bytes()));
            atoms.push(trim(&tx.no_outputs.to_le_bytes()));
            for output in &tx.outputs {
                atoms.push(trim(&output.address));
                atoms.push(trim(&output.value.to_le_bytes()));
            }
        }
    }
    atoms.push(trim(&record.execution_dest));
    atoms.push(trim(&[record.signature_dest as u8]));
    atoms.push(trim(&record.params));
    atoms.push(trim(&record.output_deserialization_schema));
    atoms.push(trim(&record.respond_serialization_schema));
    atoms
}

fn push_calldata_atoms(atoms: &mut Vec<Vec<u8>>, calldata: &CompactMaybe<Calldata>) {
    atoms.push(if calldata.is_some {
        vec![1]
    } else {
        Vec::new()
    });
    atoms.push(trim(&calldata.value.selector));
    atoms.push(trim(&calldata.value.no_words.to_le_bytes()));
    for word in &calldata.value.words {
        atoms.push(trim(word));
    }
}

/// The width the contract declares for each atom of a record, in atom order. The wire
/// carries this beside the atoms, so a fixture without it is not a record cell.
pub(crate) fn widths_from_record(record: &SignBidirectionalRecord) -> Vec<u32> {
    let mut widths: Vec<u32> = vec![
        1,  // key_version
        32, // sender
        32, // path
        1,  // algo
        1,  // tx_param_type
    ];
    match &record.tx_params {
        TxParams::EvmType2(tx) => {
            widths.extend([
                8,  // chain_id
                8,  // nonce
                16, // max_priority_fee_per_gas
                16, // max_fee_per_gas
                8,  // gas_limit
                20, // to
                16, // value
            ]);
            push_calldata_widths(&mut widths, &tx.calldata);
            widths.push(1); // access_list_entry_count
            for entry in &tx.access_list {
                widths.push(20);
                widths.push(1);
                widths.extend(std::iter::repeat_n(32, entry.storage_keys.len()));
            }
        }
        TxParams::TronTriggerSmartContract(tx) => {
            widths.extend([
                2,  // ref_block_bytes
                8,  // ref_block_hash
                8,  // timestamp
                8,  // expiration
                8,  // fee_limit
                21, // contract_address
                8,  // call_value
            ]);
            push_calldata_widths(&mut widths, &tx.calldata);
        }
        TxParams::ZcashUnshielded(tx) => {
            widths.extend([
                4,  // consensus_branch_id
                4,  // expiry_height
                32, // input.prevout_txid
                4,  // input.prevout_n
                8,  // input.amount
                2,  // no_outputs
            ]);

            for _ in &tx.outputs {
                widths.push(20); // output.address
                widths.push(8); // output.value
            }
        }
    }
    widths.push(64); // execution_dest
    widths.push(1); // signature_dest
    widths.push(64); // params
    widths.push(record.output_deserialization_schema.len() as u32);
    widths.push(record.respond_serialization_schema.len() as u32);
    widths
}

fn push_calldata_widths(widths: &mut Vec<u32>, calldata: &CompactMaybe<Calldata>) {
    widths.extend([
        1, // calldata.is_some
        4, // calldata.selector
        2, // calldata.no_words
    ]);
    widths.extend(std::iter::repeat_n(32, calldata.value.words.len()));
}

pub(crate) fn cell_from_atoms(atoms: &[Vec<u8>], widths: &[u32]) -> Node {
    aligned_cell(atoms, alignment_of(widths))
}

/// A cell at an explicit alignment, for the cases that need a segment `alignment_of`
/// cannot express.
pub(crate) fn aligned_cell(atoms: &[Vec<u8>], alignment: Alignment) -> Node {
    StateValue::from(AlignedValue {
        value: Value(atoms.iter().map(|a| ValueAtom(a.clone())).collect()),
        alignment,
    })
}

/// `Bytes<width>` segments, the only alignment a signet record or notification uses.
pub(crate) fn alignment_of(widths: &[u32]) -> Alignment {
    Alignment(
        widths
            .iter()
            .map(|length| AlignmentSegment::Atom(AlignmentAtom::Bytes { length: *length }))
            .collect(),
    )
}

/// The stored cell for `record`: its trimmed atoms beside the widths it declares.
pub(crate) fn cell_from_record(record: &SignBidirectionalRecord) -> Node {
    StateValue::from(aligned_value_from_record(record))
}

/// The aligned cell value for `record`, before it is wrapped as ledger state.
pub(crate) fn aligned_value_from_record(record: &SignBidirectionalRecord) -> AlignedValue {
    AlignedValue {
        value: Value(
            atoms_from_record(record)
                .into_iter()
                .map(ValueAtom)
                .collect(),
        ),
        alignment: alignment_of(&widths_from_record(record)),
    }
}

/// Cell emitted by the compiled Compact reference constructor, not a Rust codec.
pub(crate) fn api_reference_cell() -> (AlignedValue, [u8; 32]) {
    #[derive(serde::Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct Request {
        request_id: String,
        atoms: Vec<String>,
        widths: Vec<u32>,
    }
    #[derive(serde::Deserialize)]
    struct Fixture {
        request: Request,
    }
    let fixture: Fixture =
        serde_json::from_str(include_str!("../fixtures/api-parity-vectors.json"))
            .expect("generated Compact reference fixture");
    let value = Value(
        fixture
            .request
            .atoms
            .iter()
            .map(|atom| ValueAtom(hex::decode(atom).unwrap()))
            .collect(),
    );
    (
        AlignedValue {
            value,
            alignment: alignment_of(&fixture.request.widths),
        },
        hex_32(&fixture.request.request_id),
    )
}

/// A `Bytes<32>` map key, the shape both counter maps and a caller's request index use.
pub(crate) fn key_of(bytes: [u8; 32]) -> AlignedValue {
    AlignedValue::from(bytes)
}

/// A ledger map from key/value pairs.
pub(crate) fn map_of(entries: Vec<(AlignedValue, Node)>) -> Node {
    let mut map: HashMap<AlignedValue, StateValue<DefaultDB>, DefaultDB> = HashMap::new();
    for (key, value) in entries {
        map = map.insert(key, value);
    }
    StateValue::Map(map)
}

/// A ledger array of fields.
pub(crate) fn array_of(children: Vec<Node>) -> Node {
    StateValue::Array(Array::new_from_slice(&children))
}

/// `text` left-aligned in an all-NUL `[u8; N]`, the `pad(N, "text")` convention.
pub(crate) fn ascii_padded<const N: usize>(text: &[u8]) -> [u8; N] {
    let mut out = [0u8; N];
    out[..text.len()].copy_from_slice(text);
    out
}

fn ascii_padded_vec(text: &[u8], width: usize) -> Vec<u8> {
    let mut out = vec![0u8; width];
    out[..text.len()].copy_from_slice(text);
    out
}

/// The canonical evmType2 payload the unit tests build on: chain id 31337,
/// nonce 3, one used calldata word, no access list. The smallest shape that still
/// exercises every capacity-scaled vector.
pub(crate) fn sample_evm_params() -> EvmType2TxParams {
    EvmType2TxParams {
        chain_id: 31337,
        nonce: 3,
        max_priority_fee_per_gas: 1,
        max_fee_per_gas: 2,
        gas_limit: 21000,
        to: [0xcd; 20],
        value: 5,
        calldata: CompactMaybe {
            is_some: true,
            value: Calldata {
                selector: [0xca, 0x11, 0xab, 0x1e],
                no_words: 1,
                words: vec![[0x11; 32]],
            },
        },
        access_list_entry_count: 0,
        access_list: Vec::new(),
    }
}

/// The canonical record the unit tests build on: [`sample_evm_params`] lifted
/// into the record container.
pub(crate) fn sample_record() -> SignBidirectionalRecord {
    SignBidirectionalRecord {
        sender: MidnightAddress::from_bytes([0xab; 32]),
        key_version: record_key_version(mpc_primitives::LATEST_MPC_KEY_VERSION),
        path: ascii_padded(b"caller-path"),
        algo: MpcSignatureAlgorithm::Ecdsa,
        signature_dest: MpcDestination::Unused,
        params: [0u8; 64],
        tx_params: TxParams::EvmType2(sample_evm_params()),
        execution_dest: ascii_padded(b"eip155:31337"),
        output_deserialization_schema: ascii_padded_vec(b"uint256", 34),
        respond_serialization_schema: Vec::new(),
    }
}

/// The canonical Tron transaction parameters the unit tests build on.
pub(crate) fn sample_tron_params() -> TronTriggerSmartContractTxParams {
    TronTriggerSmartContractTxParams {
        ref_block_bytes: [0x27, 0x10],
        ref_block_hash: [0x42; 8],
        timestamp: 1_728_000_000_000,
        expiration: 1_728_000_000_000 + 60_000,
        fee_limit: 1_000_000_000,
        contract_address: {
            let mut address = [0xcd; 21];
            address[0] = 0x41;
            address
        },
        call_value: 0,
        calldata: CompactMaybe {
            is_some: true,
            value: Calldata {
                selector: [0xa9, 0x05, 0x9c, 0xbb],
                no_words: 1,
                words: vec![[0x33; 32]],
            },
        },
    }
}

/// [`sample_record`] at key version 2, as the compiled Compact golden vectors
/// were generated.
pub(crate) fn golden_sample_record() -> SignBidirectionalRecord {
    SignBidirectionalRecord {
        key_version: record_key_version(mpc_primitives::MPC_KEY_VERSION_2),
        ..sample_record()
    }
}

/// The tron counterpart of [`sample_record`], with `execution_dest` naming
/// Tron and empty schemas.
pub(crate) fn tron_record(params: TronTriggerSmartContractTxParams) -> SignBidirectionalRecord {
    SignBidirectionalRecord {
        sender: MidnightAddress::from_bytes([0xab; 32]),
        key_version: record_key_version(mpc_primitives::LATEST_MPC_KEY_VERSION),
        path: ascii_padded(b"caller-path"),
        algo: MpcSignatureAlgorithm::Ecdsa,
        signature_dest: MpcDestination::Unused,
        params: [0u8; 64],
        tx_params: TxParams::TronTriggerSmartContract(params),
        execution_dest: ascii_padded(b"tron:728126428"),
        output_deserialization_schema: Vec::new(),
        respond_serialization_schema: Vec::new(),
    }
}

/// The tron counterpart of `sample_record`.
pub(crate) fn sample_tron_record() -> SignBidirectionalRecord {
    tron_record(sample_tron_params())
}

/// The canonical Zcash transaction parameters the unit tests build on.
pub(crate) fn sample_zcash_params() -> ZcashTxParams {
    ZcashTxParams {
        consensus_branch_id: 0x7719_0ad9,
        expiry_height: 3_600_000,
        input: ZcashTxInput {
            prevout_txid: [0x5a; 32],
            prevout_n: 0,
            amount: 100_000_000,
        },
        no_outputs: 1,
        outputs: vec![
            ZcashTxOutput {
                address: [0x11; 20],
                value: 100_000_000 - 2_000,
            },
            ZcashTxOutput {
                address: [0; 20],
                value: 0,
            },
        ],
    }
}

/// The zcash counterpart of [`tron_record`].
pub(crate) fn zcash_record(params: ZcashTxParams) -> SignBidirectionalRecord {
    SignBidirectionalRecord {
        sender: MidnightAddress::from_bytes([0xab; 32]),
        key_version: record_key_version(mpc_primitives::LATEST_MPC_KEY_VERSION),
        path: ascii_padded(b"caller-path"),
        algo: MpcSignatureAlgorithm::Ecdsa,
        signature_dest: MpcDestination::Unused,
        params: [0u8; 64],
        tx_params: TxParams::ZcashUnshielded(params),
        execution_dest: ascii_padded(Chain::Zcash.caip2_chain_id().as_bytes()),
        output_deserialization_schema: Vec::new(),
        respond_serialization_schema: Vec::new(),
    }
}

/// The zcash counterpart of `sample_record`.
pub(crate) fn sample_zcash_record() -> SignBidirectionalRecord {
    zcash_record(sample_zcash_params())
}

/// Test-only typed access to a record's evmType2 payload. Panics on a tron
/// or zcash record, which no evm-shape test builds.
#[cfg(test)]
impl SignBidirectionalRecord {
    pub(crate) fn evm(&self) -> &EvmType2TxParams {
        let TxParams::EvmType2(params) = &self.tx_params else {
            panic!("expected an evmType2 record")
        };
        params
    }

    pub(crate) fn evm_mut(&mut self) -> &mut EvmType2TxParams {
        let TxParams::EvmType2(params) = &mut self.tx_params else {
            panic!("expected an evmType2 record")
        };
        params
    }
}

/// The smallest legal record: both scaled vectors empty, so the cell sits exactly on
/// `REQUEST_FIXED_VALUE_ATOMS`. This is the plain-transfer shape.
pub(crate) fn minimal_record() -> SignBidirectionalRecord {
    let mut record = sample_record();
    record.evm_mut().calldata = CompactMaybe {
        is_some: false,
        value: Calldata {
            selector: [0; 4],
            no_words: 0,
            words: Vec::new(),
        },
    };
    record.evm_mut().access_list_entry_count = 0;
    record.evm_mut().access_list = Vec::new();
    record
}

/// `sample_record` carrying an access list at capacity with every slot unused.
pub(crate) fn sample_record_with_unused_access_list() -> SignBidirectionalRecord {
    let mut record = sample_record();
    record.evm_mut().access_list_entry_count = 0;
    record.evm_mut().access_list = vec![
        EvmAccessListEntry {
            address: [0u8; 20],
            storage_key_count: 0,
            storage_keys: vec![[0u8; 32]; 2],
        };
        2
    ];
    record
}

/// A record at capacity on every scaled vector, with one access-list entry in use:
/// 2 calldata words, 2 access-list entries, 3 storage keys each.
pub(crate) fn sample_record_with_partial_access_list() -> SignBidirectionalRecord {
    let mut record = sample_record();
    let tx = record.evm_mut();
    tx.calldata.value.no_words = 2;
    tx.calldata.value.words = vec![[0x11; 32], [0x22; 32]];
    tx.access_list_entry_count = 1;
    tx.access_list = vec![
        EvmAccessListEntry {
            address: [0xef; 20],
            storage_key_count: 3,
            storage_keys: vec![[0x01; 32], [0x02; 32], [0x03; 32]],
        },
        EvmAccessListEntry {
            address: [0u8; 20],
            storage_key_count: 0,
            storage_keys: vec![[0u8; 32]; 3],
        },
    ];
    record
}

pub(crate) type RecordedFields = std::collections::HashMap<&'static str, String>;

/// A tracing layer that keeps every event's fields, each formatted with `Debug`.
#[derive(Clone, Default)]
pub(crate) struct EventRecorder {
    events: std::sync::Arc<std::sync::Mutex<Vec<RecordedFields>>>,
}

impl EventRecorder {
    pub(crate) fn snapshot(&self) -> Vec<RecordedFields> {
        self.events.lock().expect("recorded events").clone()
    }
}

struct FieldRecorder<'a> {
    fields: &'a mut RecordedFields,
}

impl tracing::field::Visit for FieldRecorder<'_> {
    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        self.fields.insert(field.name(), format!("{value:?}"));
    }
}

impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for EventRecorder {
    fn on_event(
        &self,
        event: &tracing::Event<'_>,
        _context: tracing_subscriber::layer::Context<'_, S>,
    ) {
        let mut fields = RecordedFields::new();
        event.record(&mut FieldRecorder {
            fields: &mut fields,
        });
        self.events.lock().expect("recorded events").push(fields);
    }
}
