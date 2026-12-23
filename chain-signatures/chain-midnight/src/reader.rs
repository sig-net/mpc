//! Ledger-tree path walk, record decode, and emitted-payload decode over the ledger's
//! own `StateValue`.

use midnight_base_crypto::fab::{AlignedValue, AlignmentAtom, AlignmentSegment, ValueAtom};
use midnight_onchain_state::state::StateValue;
use midnight_storage::DefaultDB;

use crate::hashing::compute_request_id;
use crate::records::{SignBidirectionalEventNotification, SignBidirectionalRecord};
use crate::types::MidnightAddress;
use mpc_primitives::{
    Calldata, CompactMaybe, EvmAccessListEntry, EvmType2TxParams, TronTriggerSmartContractTxParams,
    TxParamType, TxParams, ZcashTxInput, ZcashTxOutput, ZcashTxParams,
};

/// Atoms of an evmType2 record excluding its capacity-scaled vectors. The calldata
/// `Maybe`'s three atoms count even when `is_some` is false.
const EVM_TYPE2_FIXED_ATOMS: usize = 21;

/// `key_version` through `calldata.no_words`; the calldata words begin here.
const EVM_TYPE2_HEAD_ATOMS: usize = 15;

/// `execution_dest`, reserved destination/params, and the two schemas.
const EVM_TYPE2_TAIL_ATOMS: usize = 5;

/// Atoms of a tron record excluding its capacity-scaled calldata words.
const TRON_FIXED_ATOMS: usize = 20;

/// `key_version` through `calldata.no_words`; the same head shape as evmType2's,
/// by a different route: five record atoms and ten `TronTriggerSmartContractTxParams` atoms.
const TRON_HEAD_ATOMS: usize = 15;

/// `execution_dest`, reserved destination/params, and the two schemas.
const TRON_TAIL_ATOMS: usize = 5;

/// Counts zcash record atoms excluding capacity-scaled output slots.
const ZCASH_FIXED_ATOMS: usize = 16;

/// `key_version` through `no_outputs`: five record atoms and six params atoms.
const ZCASH_HEAD_ATOMS: usize = 11;

/// `execution_dest`, reserved destination/params, and the two schemas.
const ZCASH_TAIL_ATOMS: usize = 5;

/// `tx_param_type`'s fixed position: fifth field of `SignBidirectionalEventV1`.
const TX_PARAM_TYPE_ATOM: usize = 4;

pub type Node = StateValue<DefaultDB>;

/// Follow a resolved ledger-tree path to its node, exactly as the generated `ledger()`
/// accessor does. The path is what compactc records for the field in the caller's own
/// `contract-info.json` (`"index"`): `[4]` for a flat contract, `[1, 14]` once the
/// compiler chunks past 15 fields. Nothing here re-derives the chunk structure.
pub fn signet_field_node_by_path<'a>(root: &'a Node, path: &[u8]) -> anyhow::Result<&'a Node> {
    anyhow::ensure!(!path.is_empty(), "ledger field path is empty");
    let mut node = root;
    for (level, &index) in path.iter().enumerate() {
        let StateValue::Array(children) = node else {
            // A one-field contract stores its field as the bare root, addressable only
            // as the whole state at a final [0].
            if index == 0 && level == path.len() - 1 {
                return Ok(node);
            }
            anyhow::bail!("ledger field path {path:?} steps into a non-array at level {level}");
        };
        node = children.get(usize::from(index)).ok_or_else(|| {
            anyhow::anyhow!(
                "ledger field path {path:?} index {index} out of range at level {level}"
            )
        })?;
    }
    Ok(node)
}

/// The declared width of each atom. Signet declares only `Bytes` atoms, so a widthless
/// or nested segment is refused rather than assigned a width.
fn declared_widths(cell: &AlignedValue, what: &str) -> anyhow::Result<Vec<u32>> {
    anyhow::ensure!(
        cell.alignment.0.len() == cell.value.0.len(),
        "{what} declares {} alignment segments for {} atoms",
        cell.alignment.0.len(),
        cell.value.0.len()
    );
    cell.alignment
        .0
        .iter()
        .enumerate()
        .map(|(index, segment)| match segment {
            AlignmentSegment::Atom(AlignmentAtom::Bytes { length }) => Ok(*length),
            AlignmentSegment::Atom(atom) => anyhow::bail!(
                "{what} atom {index} is aligned {atom:?}, which carries no byte width"
            ),
            AlignmentSegment::Option(_) => anyhow::bail!(
                "{what} atom {index} is an alignment option, which no signet type declares"
            ),
        })
        .collect()
}

fn cell_of<'a>(node: &'a Node, what: &str) -> anyhow::Result<&'a AlignedValue> {
    let StateValue::Cell(cell) = node else {
        anyhow::bail!("{what} node is not a cell");
    };
    Ok(cell)
}

struct EvmType2Capacities {
    max_calldata_words: usize,
    max_access_list_entries: usize,
    max_storage_keys_per_entry: usize,
}

/// Recover the sizing parameters the caller's contract was compiled with
/// (`#maxCalldataWords`, `#maxAccessListEntries`, `#maxStorageKeysPerEntry`) from the
/// declared widths alone. The tail anchors from the end: calldata words and storage
/// keys are both `Bytes<32>`, so no forward scan can find the boundaries.
fn evm_type2_capacities(widths: &[u32]) -> anyhow::Result<EvmType2Capacities> {
    anyhow::ensure!(
        widths.len() >= EVM_TYPE2_FIXED_ATOMS,
        "request record has {} value atoms, fewer than the {EVM_TYPE2_FIXED_ATOMS} its \
         fixed fields need",
        widths.len()
    );
    let tail = widths.len() - EVM_TYPE2_TAIL_ATOMS;

    let mut index = EVM_TYPE2_HEAD_ATOMS;
    while index < tail && widths[index] == 32 {
        index += 1;
    }
    let max_calldata_words = index - EVM_TYPE2_HEAD_ATOMS;

    anyhow::ensure!(
        index < tail && widths[index] == 1,
        "expected the Bytes<1> access-list entry count after {max_calldata_words} calldata \
         words, found {}",
        widths
            .get(index)
            .map_or("the record's tail".to_string(), |w| format!("Bytes<{w}>"))
    );
    index += 1;

    let region = &widths[index..tail];
    let max_access_list_entries = region.iter().filter(|width| **width == 20).count();
    let max_storage_keys_per_entry = if max_access_list_entries == 0 {
        anyhow::ensure!(
            region.is_empty(),
            "the access-list region holds {} atoms but declares no Bytes<20> entry address",
            region.len()
        );
        0
    } else {
        anyhow::ensure!(
            region.len().is_multiple_of(max_access_list_entries),
            "the access-list region's {} atoms do not divide evenly across \
             {max_access_list_entries} entries",
            region.len()
        );
        let per_entry = region.len() / max_access_list_entries;
        anyhow::ensure!(
            per_entry >= 2,
            "each access-list entry needs at least an address and a key count, got {per_entry} atoms"
        );
        per_entry - 2
    };
    Ok(EvmType2Capacities {
        max_calldata_words,
        max_access_list_entries,
        max_storage_keys_per_entry,
    })
}

/// The sizing a `tx_params` decoder needs, recovered from the declared widths of
/// the discriminant the record names.
enum ParamsLayout {
    EvmType2(EvmType2Capacities),
    TronTriggerSmartContract { max_calldata_words: usize },
    ZcashUnshielded { max_outputs: usize },
}

/// Read `tx_param_type` before capacity recovery, which is param-type specific:
/// an unknown type must fail by name here, not as capacity arithmetic.
fn read_tx_param_type(cell: &AlignedValue) -> anyhow::Result<TxParamType> {
    let atom = cell
        .value
        .0
        .get(TX_PARAM_TYPE_ATOM)
        .ok_or_else(|| anyhow::anyhow!("request record ends before tx_param_type"))?;
    let byte = u8::try_from(atom).map_err(|err| anyhow::anyhow!("tx_param_type: {err}"))?;
    TxParamType::try_from(byte).map_err(|err| anyhow::anyhow!("{err}"))
}

/// Recover a tron record's one capacity (`#maxCalldataWords`) from the declared
/// widths: every atom between the fixed head and the fixed tail is a `Bytes<32>`
/// calldata-word slot, so the tail anchor alone pins the boundary.
fn tron_max_calldata_words(widths: &[u32]) -> anyhow::Result<usize> {
    anyhow::ensure!(
        widths.len() >= TRON_FIXED_ATOMS,
        "request record has {} value atoms, fewer than the {TRON_FIXED_ATOMS} its \
         fixed fields need",
        widths.len()
    );
    let tail = widths.len() - TRON_TAIL_ATOMS;
    anyhow::ensure!(
        widths[TRON_HEAD_ATOMS..tail]
            .iter()
            .all(|width| *width == 32),
        "the tron record's calldata-word region holds a non-Bytes<32> atom"
    );
    Ok(tail - TRON_HEAD_ATOMS)
}

/// Recover `#maxOutputs` from the declared widths.
fn zcash_max_outputs(widths: &[u32]) -> anyhow::Result<usize> {
    anyhow::ensure!(
        widths.len() >= ZCASH_FIXED_ATOMS,
        "request record has {} value atoms, fewer than the {ZCASH_FIXED_ATOMS} its \
         fixed fields need",
        widths.len()
    );

    let slots = &widths[ZCASH_HEAD_ATOMS..widths.len() - ZCASH_TAIL_ATOMS];

    anyhow::ensure!(
        !slots.is_empty()
            && slots.len().is_multiple_of(2)
            && slots.chunks(2).all(|slot| matches!(slot, [20, 8])),
        "the zcash record's output region does not hold address/value slots"
    );

    Ok(slots.len() / 2)
}

/// Decode a borrowed request-record cell in one pass, refusing declared widths that
/// do not describe a signet record.
fn decode_record_cell(cell: &AlignedValue) -> anyhow::Result<SignBidirectionalRecord> {
    let tx_param_type = read_tx_param_type(cell)?;
    let widths = declared_widths(cell, "request record")?;
    let layout = match tx_param_type {
        TxParamType::EvmType2 => ParamsLayout::EvmType2(evm_type2_capacities(&widths)?),
        TxParamType::TronTriggerSmartContract => ParamsLayout::TronTriggerSmartContract {
            max_calldata_words: tron_max_calldata_words(&widths)?,
        },
        TxParamType::ZcashUnshielded => ParamsLayout::ZcashUnshielded {
            max_outputs: zcash_max_outputs(&widths)?,
        },
    };
    decode_sign_bidirectional(cell, &widths, &layout)
}

/// Decode a stored request record in one pass, refusing a cell whose declared widths
/// are not a signet record's.
#[cfg(test)]
pub(crate) fn decode_record(node: &Node) -> anyhow::Result<SignBidirectionalRecord> {
    decode_record_cell(cell_of(node, "request record")?)
}

/// The recompute-and-drop gate. The decode never sees `request_id`, so this comparison
/// is the only thing binding a record's contents to the key it was filed under.
pub fn resolve_verified_record(map: &Node, request_id: [u8; 32]) -> Resolved {
    let StateValue::Map(entries) = map else {
        return Resolved::Dropped {
            reason: "request-index-not-a-map",
            detail: "the caller's requests field is not a map".to_string(),
        };
    };
    // The ledger's own keyed lookup on the ledger's own key type: no scan, and no
    // re-padding of a trimmed wire key.
    let Some(entry) = entries.get(&AlignedValue::from(request_id)) else {
        return Resolved::Absent;
    };
    let cell = match cell_of(&entry, "request record") {
        Ok(cell) => cell,
        Err(err) => {
            return Resolved::Dropped {
                reason: "record-undecodable",
                detail: format!("{err:#}"),
            };
        }
    };
    let record = match decode_record_cell(cell) {
        Ok(record) => record,
        Err(err) => {
            return Resolved::Dropped {
                reason: "record-undecodable",
                detail: format!("{err:#}"),
            };
        }
    };
    let recomputed = match compute_request_id(&record) {
        Ok(request_id) => request_id,
        Err(err) => {
            return Resolved::Dropped {
                reason: "record-undecodable",
                detail: format!("{err:#}"),
            };
        }
    };
    if recomputed != request_id {
        return Resolved::Dropped {
            reason: "rid-mismatch",
            detail: format!(
                "recomputed {}, so this is a spoofed or wrongly filed record",
                hex::encode(recomputed)
            ),
        };
    }
    Resolved::Found(Box::new(record))
}

/// The outcome of resolving a filed request id against a caller's request index.
#[derive(Debug, PartialEq)]
pub enum Resolved {
    /// The record, verified: it hashes to the id it was filed under.
    Found(Box<SignBidirectionalRecord>),
    /// The id is not in the caller's index.
    Absent,
    /// The entry exists and must not be signed.
    Dropped {
        reason: &'static str,
        detail: String,
    },
}

pub(crate) struct DecodedResponse {
    pub request_id: [u8; 32],
    pub signature: anyhow::Result<mpc_primitives::Signature>,
}

pub(crate) struct DecodedBidirectionalResponse {
    pub request_id: [u8; 32],
    pub response: anyhow::Result<(
        mpc_primitives::PublishedAttestation,
        mpc_primitives::Signature,
    )>,
}

fn decode_response_signature(
    x: [u8; 32],
    y: [u8; 32],
    s: [u8; 32],
    recovery_id: u8,
) -> anyhow::Result<mpc_primitives::Signature> {
    use k256::elliptic_curve::sec1::FromEncodedPoint as _;
    use mpc_primitives::ScalarExt as _;

    let encoded = k256::EncodedPoint::from_affine_coordinates(
        &k256::FieldBytes::from(x),
        &k256::FieldBytes::from(y),
        false,
    );
    let big_r = Option::<k256::AffinePoint>::from(k256::AffinePoint::from_encoded_point(&encoded))
        .ok_or_else(|| anyhow::anyhow!("response bigR is not a secp256k1 point"))?;
    let s = k256::Scalar::from_bytes(s)
        .ok_or_else(|| anyhow::anyhow!("response s is not a secp256k1 scalar"))?;
    anyhow::ensure!(
        recovery_id <= 1,
        "response recovery_id: {recovery_id} exceeds the maximum 1"
    );
    Ok(mpc_primitives::Signature::new(big_r, s, recovery_id))
}

/// Decode the fields at the front of a `SignatureRespondedEvent` payload. The fixed
/// 256-byte input has already been recovered from the VM's `Misc` log item.
pub(crate) fn decode_response_payload(
    emitted: &[u8; crate::emissions::MISC_PAYLOAD_LEN],
) -> DecodedResponse {
    let mut request_id = [0u8; 32];
    request_id.copy_from_slice(&emitted[..32]);
    let mut x = [0u8; 32];
    x.copy_from_slice(&emitted[32..64]);
    let mut y = [0u8; 32];
    y.copy_from_slice(&emitted[64..96]);
    let mut s = [0u8; 32];
    s.copy_from_slice(&emitted[96..128]);
    DecodedResponse {
        request_id,
        signature: decode_response_signature(x, y, s, emitted[128]),
    }
}

/// Decode the `RespondBidirectionalEvent` layout. Metadata is an
/// unverified claim until the node compares it with its stored attestation and
/// verifies the signature against the expected digest.
pub(crate) fn decode_bidirectional_response_payload(
    emitted: &[u8; crate::emissions::MISC_PAYLOAD_LEN],
) -> DecodedBidirectionalResponse {
    let request_id = emitted[..32].try_into().expect("fixed request id width");
    let response = (|| {
        anyhow::ensure!(
            emitted[210..].iter().all(|byte| *byte == 0),
            "respondBidirectional padding must be zero"
        );
        let attestation = mpc_primitives::PublishedAttestation {
            block_height: u64::from_le_bytes(
                emitted[32..40].try_into().expect("fixed height width"),
            ),
            outcome_kind: emitted[40].try_into()?,
            serialized_output_length: u64::from_le_bytes(
                emitted[41..49]
                    .try_into()
                    .expect("fixed output length width"),
            ),
            output_hash: emitted[49..81].try_into().expect("fixed output hash width"),
            digest: emitted[81..113].try_into().expect("fixed digest width"),
        };
        anyhow::ensure!(
            attestation.outcome_kind == mpc_primitives::AttestationOutcomeKind::Executed
                || attestation.serialized_output_length == 0,
            "failed and unviable responses require zero output length"
        );
        let signature = decode_response_signature(
            emitted[113..145].try_into().expect("fixed x width"),
            emitted[145..177].try_into().expect("fixed y width"),
            emitted[177..209].try_into().expect("fixed scalar width"),
            emitted[209],
        )?;
        Ok((attestation, signature))
    })();
    DecodedBidirectionalResponse {
        request_id,
        response,
    }
}

/// Decode the version, request id, and packed notification from a singleton event
/// payload. Interpretation and version validation remain in [`unpack_notification_v1`].
pub(crate) fn decode_notification(
    emitted: &[u8; crate::emissions::MISC_PAYLOAD_LEN],
) -> SignBidirectionalEventNotification {
    let mut request_id = [0u8; 32];
    request_id.copy_from_slice(&emitted[1..33]);
    let mut payload = [0u8; 128];
    payload.copy_from_slice(&emitted[33..161]);
    SignBidirectionalEventNotification {
        version: emitted[0],
        request_id,
        payload,
    }
}

/// Maximum ledger-tree path depth the V1 payload carries, matching the
/// `Vector<4, Uint<8>>` the contract's `constructSignBidirectionalEventNotificationV1`
/// circuit packs. Depth 1 addresses up to 15 fields, depth 4 up to 15^4.
const MAX_LEDGER_PATH_DEPTH: u8 = 4;

/// The V1 notification payload, unpacked per its fixed offsets: `caller_address(32) ||
/// requests_path_depth(1) || requests_path(4) || zeros(91)`, where only the first
/// `requests_path_depth` path bytes are meaningful.
#[derive(Debug, Clone, PartialEq)]
pub struct NotificationV1 {
    pub caller_address: [u8; 32],
    /// The resolved ledger-tree path of the caller's request index, as compactc records
    /// it in the caller's `contract-info.json`: a per-integrator value the notification
    /// carries, never assumed. Trimmed to its declared depth.
    pub requests_path: Vec<u8>,
}

/// Unpack the caller-supplied payload bytes, so a failure here is a per-entry data
/// fault: fails closed on an unsupported version, a depth of zero, or one past
/// [`MAX_LEDGER_PATH_DEPTH`], the width the circuit packs.
pub fn unpack_notification_v1(
    notification: &SignBidirectionalEventNotification,
) -> anyhow::Result<NotificationV1> {
    anyhow::ensure!(
        notification.version == 1,
        "notification version {} is not supported (this decoder understands version 1)",
        notification.version
    );
    let mut caller_address = [0u8; 32];
    caller_address.copy_from_slice(&notification.payload[..32]);
    let depth = notification.payload[32];
    anyhow::ensure!(
        (1..=MAX_LEDGER_PATH_DEPTH).contains(&depth),
        "notification requests_path_depth {depth} is out of range (expected 1 to {MAX_LEDGER_PATH_DEPTH})"
    );
    let requests_path = notification.payload[33..33 + usize::from(depth)].to_vec();
    Ok(NotificationV1 {
        caller_address,
        requests_path,
    })
}

struct AtomCursor<'a> {
    atoms: &'a [ValueAtom],
    widths: &'a [u32],
    pos: usize,
}

impl<'a> AtomCursor<'a> {
    /// Consume one atom, asserting the width the ledger declared for it. That assertion
    /// is the type check: stored bytes that merely fit prove nothing.
    fn shift(&mut self, declared: u32, what: &'static str) -> anyhow::Result<&'a ValueAtom> {
        let atom = self
            .atoms
            .get(self.pos)
            .ok_or_else(|| anyhow::anyhow!("atom {} missing: expected {what}", self.pos))?;
        let found = self.widths[self.pos];
        anyhow::ensure!(
            found == declared,
            "{what}: atom {} is declared Bytes<{found}>, expected Bytes<{declared}>",
            self.pos
        );
        self.pos += 1;
        Ok(atom)
    }

    fn peek_width(&self) -> anyhow::Result<u32> {
        self.widths
            .get(self.pos)
            .copied()
            .ok_or_else(|| anyhow::anyhow!("atom {} missing: the record ends early", self.pos))
    }
}

/// `Bytes<N>`, re-padded from its trimmed stored form by the ledger's own conversion.
fn bytes_n<const N: usize>(cursor: &mut AtomCursor, what: &'static str) -> anyhow::Result<[u8; N]> {
    let atom = cursor.shift(N as u32, what)?;
    <[u8; N]>::try_from(atom.clone()).map_err(|err| anyhow::anyhow!("{what}: {err}"))
}

/// `Bytes<Len>` at the per-integrator width the alignment declares.
fn bytes_dyn(cursor: &mut AtomCursor, what: &'static str) -> anyhow::Result<Vec<u8>> {
    let declared = cursor.peek_width()? as usize;
    let atom = cursor.shift(declared as u32, what)?;
    anyhow::ensure!(
        atom.0.len() <= declared,
        "{what}: atom stores {} bytes under a declared Bytes<{declared}>",
        atom.0.len()
    );
    let mut out = atom.0.clone();
    out.resize(declared, 0);
    Ok(out)
}

/// `Uint` and enum atoms, decoded by the ledger's own little-endian conversion.
fn uint<T>(cursor: &mut AtomCursor, declared: u32, what: &'static str) -> anyhow::Result<T>
where
    for<'a> T: TryFrom<&'a ValueAtom>,
    for<'a> <T as TryFrom<&'a ValueAtom>>::Error: std::fmt::Display,
{
    let atom = cursor.shift(declared, what)?;
    T::try_from(atom).map_err(|err| anyhow::anyhow!("{what}: {err}"))
}

/// `Boolean`: the empty atom is false, `[1]` is true.
fn boolean(cursor: &mut AtomCursor, what: &'static str) -> anyhow::Result<bool> {
    let atom = cursor.shift(1, what)?;
    bool::try_from(atom).map_err(|err| anyhow::anyhow!("{what}: {err}"))
}

/// A two-variant Compact enum: one declared byte, and only 0 or 1 is in range.
fn one_byte_enum<T>(cursor: &mut AtomCursor, what: &'static str) -> anyhow::Result<T>
where
    T: TryFrom<u8>,
    T::Error: std::error::Error + Send + Sync + 'static,
{
    let value = uint::<u8>(cursor, 1, what)?;
    T::try_from(value).map_err(anyhow::Error::new)
}

fn decode_sign_bidirectional(
    cell: &AlignedValue,
    widths: &[u32],
    layout: &ParamsLayout,
) -> anyhow::Result<SignBidirectionalRecord> {
    let cursor = &mut AtomCursor {
        atoms: &cell.value.0,
        widths,
        pos: 0,
    };
    // Each call consumes the next atom in Signet.compact's SignBidirectionalEventV1
    // declaration order. Width checks alone cannot detect swapped same-width fields.
    // `decode_tx_params` likewise mirrors the layout the discriminant names.
    let record = SignBidirectionalRecord {
        key_version: uint::<u8>(cursor, 1, "key_version")?,
        sender: MidnightAddress::from_bytes(bytes_n::<32>(cursor, "sender")?),
        path: bytes_n::<32>(cursor, "path")?,
        algo: one_byte_enum(cursor, "algo")?,
        tx_params: {
            // Consume the tx_param_type atom (not used here)
            let _ = uint::<u8>(cursor, 1, "tx_param_type")?;
            decode_tx_params(cursor, layout)?
        },
        execution_dest: bytes_n::<64>(cursor, "execution_dest")?,
        signature_dest: one_byte_enum(cursor, "signature_dest")?,
        params: bytes_n::<64>(cursor, "params")?,
        output_deserialization_schema: bytes_dyn(cursor, "output_deserialization_schema")?,
        respond_serialization_schema: bytes_dyn(cursor, "respond_serialization_schema")?,
    };
    // A leftover atom means the capacities and this pass disagree.
    anyhow::ensure!(
        cursor.pos == cell.value.0.len(),
        "request record decoded {} of {} atoms",
        cursor.pos,
        cell.value.0.len()
    );
    Ok(record)
}

fn decode_tx_params(cursor: &mut AtomCursor, layout: &ParamsLayout) -> anyhow::Result<TxParams> {
    match layout {
        ParamsLayout::EvmType2(capacities) => {
            decode_evm_type2_tx_params(cursor, capacities).map(TxParams::EvmType2)
        }
        ParamsLayout::TronTriggerSmartContract { max_calldata_words } => {
            decode_tron_tx_params(cursor, *max_calldata_words)
                .map(TxParams::TronTriggerSmartContract)
        }
        ParamsLayout::ZcashUnshielded { max_outputs } => {
            decode_zcash_tx_params(cursor, *max_outputs).map(TxParams::ZcashUnshielded)
        }
    }
}

/// The flag does not gate the atoms: selector, no_words and every word slot are
/// consumed either way.
fn decode_calldata(
    cursor: &mut AtomCursor,
    max_calldata_words: usize,
) -> anyhow::Result<CompactMaybe<Calldata>> {
    let is_some = boolean(cursor, "calldata.is_some")?;
    let selector = bytes_n::<4>(cursor, "calldata.selector")?;
    let no_words = uint::<u16>(cursor, 2, "calldata.no_words")?;
    let mut words = Vec::with_capacity(max_calldata_words);
    for _ in 0..max_calldata_words {
        words.push(bytes_n::<32>(cursor, "calldata word")?);
    }
    Ok(CompactMaybe {
        is_some,
        value: Calldata {
            selector,
            no_words,
            words,
        },
    })
}

fn decode_evm_type2_tx_params(
    cursor: &mut AtomCursor,
    &EvmType2Capacities {
        max_calldata_words,
        max_access_list_entries,
        max_storage_keys_per_entry,
    }: &EvmType2Capacities,
) -> anyhow::Result<EvmType2TxParams> {
    let chain_id = uint::<u64>(cursor, 8, "chain_id")?;
    let nonce = uint::<u64>(cursor, 8, "nonce")?;
    let max_priority_fee_per_gas = uint::<u128>(cursor, 16, "max_priority_fee_per_gas")?;
    let max_fee_per_gas = uint::<u128>(cursor, 16, "max_fee_per_gas")?;
    let gas_limit = uint::<u64>(cursor, 8, "gas_limit")?;
    let to = bytes_n::<20>(cursor, "to")?;
    let value = uint::<u128>(cursor, 16, "value")?;
    let calldata = decode_calldata(cursor, max_calldata_words)?;

    let access_list_entry_count = uint::<u8>(cursor, 1, "access_list_entry_count")?;
    let mut access_list = Vec::with_capacity(max_access_list_entries);
    for _ in 0..max_access_list_entries {
        let address = bytes_n::<20>(cursor, "access list address")?;
        let storage_key_count = uint::<u8>(cursor, 1, "storage_key_count")?;
        let mut storage_keys = Vec::with_capacity(max_storage_keys_per_entry);
        for _ in 0..max_storage_keys_per_entry {
            storage_keys.push(bytes_n::<32>(cursor, "storage key")?);
        }
        access_list.push(EvmAccessListEntry {
            address,
            storage_key_count,
            storage_keys,
        });
    }

    Ok(EvmType2TxParams {
        chain_id,
        nonce,
        max_priority_fee_per_gas,
        max_fee_per_gas,
        gas_limit,
        to,
        value,
        calldata,
        access_list_entry_count,
        access_list,
    })
}

fn decode_tron_tx_params(
    cursor: &mut AtomCursor,
    max_calldata_words: usize,
) -> anyhow::Result<TronTriggerSmartContractTxParams> {
    let ref_block_bytes = bytes_n::<2>(cursor, "ref_block_bytes")?;
    let ref_block_hash = bytes_n::<8>(cursor, "ref_block_hash")?;
    let timestamp = uint::<u64>(cursor, 8, "timestamp")?;
    let expiration = uint::<u64>(cursor, 8, "expiration")?;
    let fee_limit = uint::<u64>(cursor, 8, "fee_limit")?;
    let contract_address = bytes_n::<21>(cursor, "contract_address")?;
    let call_value = uint::<u64>(cursor, 8, "call_value")?;
    let calldata = decode_calldata(cursor, max_calldata_words)?;
    Ok(TronTriggerSmartContractTxParams {
        ref_block_bytes,
        ref_block_hash,
        timestamp,
        expiration,
        fee_limit,
        contract_address,
        call_value,
        calldata,
    })
}

fn decode_zcash_tx_params(
    cursor: &mut AtomCursor,
    max_outputs: usize,
) -> anyhow::Result<ZcashTxParams> {
    let consensus_branch_id = uint::<u32>(cursor, 4, "consensus_branch_id")?;
    let expiry_height = uint::<u32>(cursor, 4, "expiry_height")?;
    let input = ZcashTxInput {
        prevout_txid: bytes_n::<32>(cursor, "input.prevout_txid")?,
        prevout_n: uint::<u32>(cursor, 4, "input.prevout_n")?,
        amount: uint::<u64>(cursor, 8, "input.amount")?,
    };
    let no_outputs = uint::<u16>(cursor, 2, "no_outputs")?;
    let mut outputs = Vec::with_capacity(max_outputs);

    for _ in 0..max_outputs {
        outputs.push(ZcashTxOutput {
            address: bytes_n::<20>(cursor, "output.address")?,
            value: uint::<u64>(cursor, 8, "output.value")?,
        });
    }

    Ok(ZcashTxParams {
        consensus_branch_id,
        expiry_height,
        input,
        no_outputs,
        outputs,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::emissions::{DecodedTransaction, Emission, EmissionKind, emissions_in};
    use crate::records::{RecordDiscriminantError, SignBidirectionalEventNotification};
    use crate::test_utils::{
        aligned_cell, alignment_of, array_of, atoms_from_record, cell_from_atoms, cell_from_record,
        golden_sample_record, hex_32, key_of, map_of, minimal_record, sample_record,
        sample_record_with_partial_access_list, sample_record_with_unused_access_list,
        sample_tron_record, sample_zcash_record, widths_from_record,
    };
    use midnight_base_crypto::fab::Alignment;

    const CAPTURE_SINGLETON: &str =
        "b116cd0482b84922e761278a25d1ee2305fd6d630f0d48954d2af6537f8e214e";
    const CAPTURE_CALLER: &str = "e4ae041a1c3f1538902c6a8f5aedb1e791b66cef7a715114153f3bba44a87eb6";
    const CAPTURE_REQUEST_ID: &str =
        "1cd10eb1f4fa5c665084d24a7982b09aa321886dce77d85b5f6feee0687a414b";
    const NOTIFY_TX_156: &[u8] = include_bytes!("../fixtures/notify-tx-156.mn");
    const RESPOND_TX_161: &[u8] = include_bytes!("../fixtures/respond-tx-161.mn");
    const RESPOND_BIDIRECTIONAL_TX_181: &[u8] =
        include_bytes!("../fixtures/respond-bidirectional-tx-181.mn");

    fn captured_emission(bytes: &[u8], expected_kind: EmissionKind) -> Emission {
        let tx: DecodedTransaction = midnight_serialize::tagged_deserialize(&mut &bytes[..])
            .expect("captured transaction must decode");
        let singleton = hex_32(CAPTURE_SINGLETON);
        let calls = emissions_in(&tx, &singleton).expect("captured emissions must decode");
        let [call] = calls.as_slice() else {
            panic!("expected exactly one captured singleton call, got {calls:?}");
        };
        let [emission] = call.emissions.as_slice() else {
            panic!(
                "expected exactly one captured singleton emission, got {:?}",
                call.emissions
            );
        };
        assert_eq!(emission.kind, expected_kind);
        emission.clone()
    }

    fn response_payload(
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

    fn leaf(marker: u8) -> Node {
        cell_from_atoms(&[vec![marker]], &[1])
    }

    fn marker_of(node: &Node) -> u8 {
        let StateValue::Cell(cell) = node else {
            panic!("expected a leaf cell")
        };
        cell.value.0[0].0[0]
    }

    #[test]
    fn signet_field_node_by_path_threads_levels_and_maps_edges() {
        // Over the ledger's own `Array::get`, this function adds only a path
        // loop, an empty-path guard, leaf/non-array handling, and mapping a
        // missing index to our error. Only that glue is tested here; that
        // `Array::get` indexes correctly at any position or depth is the ledger
        // library's to test, not ours.
        let nested = array_of(vec![
            array_of(vec![leaf(0), leaf(1)]),
            array_of(vec![leaf(2), leaf(3)]),
        ]);

        // The loop threads `node` through each level to the addressed leaf.
        assert_eq!(
            marker_of(signet_field_node_by_path(&nested, &[1, 0]).unwrap()),
            2
        );

        // A missing index at any level becomes our error rather than a panic.
        assert!(
            signet_field_node_by_path(&nested, &[1, 9])
                .unwrap_err()
                .to_string()
                .contains("out of range")
        );

        // An empty path resolves nothing.
        assert!(
            signet_field_node_by_path(&nested, &[])
                .unwrap_err()
                .to_string()
                .contains("empty")
        );

        // A leaf (non-array) node is addressable only as the whole state at a
        // final [0]; any other step into it is refused.
        let single = leaf(9);
        assert_eq!(
            marker_of(signet_field_node_by_path(&single, &[0]).unwrap()),
            9
        );
        assert!(
            signet_field_node_by_path(&single, &[1])
                .unwrap_err()
                .to_string()
                .contains("non-array")
        );
    }

    #[test]
    fn decode_notification_reads_the_emitted_layout() {
        let request_id = [0x5a; 32];
        let caller_address = [0xab; 32];
        let mut notification_payload = [0u8; 128];
        notification_payload[..32].copy_from_slice(&caller_address);
        notification_payload[32] = 1;
        notification_payload[33] = 4;

        let mut emitted = [0u8; crate::emissions::MISC_PAYLOAD_LEN];
        emitted[0] = 1;
        emitted[1..33].copy_from_slice(&request_id);
        emitted[33..161].copy_from_slice(&notification_payload);

        let decoded = decode_notification(&emitted);
        assert_eq!(decoded.version, 1);
        assert_eq!(decoded.request_id, request_id);
        assert_eq!(decoded.payload, notification_payload);

        let unpacked =
            unpack_notification_v1(&decoded).expect("the V1 notification payload unpacks");
        assert_eq!(unpacked.caller_address, caller_address);
        assert_eq!(unpacked.requests_path, vec![4]);
    }

    #[test]
    fn decode_notification_reads_the_captured_emission() {
        let emission = captured_emission(NOTIFY_TX_156, EmissionKind::SignBidirectional);
        let decoded = decode_notification(&emission.payload);

        assert_eq!(decoded.version, 1);
        assert_eq!(decoded.request_id, hex_32(CAPTURE_REQUEST_ID));
        let unpacked = unpack_notification_v1(&decoded).expect("captured V1 notification unpacks");
        assert_eq!(unpacked.caller_address, hex_32(CAPTURE_CALLER));
        assert_eq!(unpacked.requests_path, vec![4]);
    }

    #[test]
    fn decode_response_payload_reads_initial_signatures() {
        use k256::elliptic_curve::sec1::ToEncodedPoint as _;

        let encoded = k256::AffinePoint::GENERATOR.to_encoded_point(false);
        let mut x = [0u8; 32];
        x.copy_from_slice(encoded.x().expect("generator x"));
        let mut y = [0u8; 32];
        y.copy_from_slice(encoded.y().expect("generator y"));

        for (request_id, scalar, recovery_id) in [([0x31; 32], 7u64, 0u8), ([0x42; 32], 11u64, 1u8)]
        {
            let s: [u8; 32] = k256::Scalar::from(scalar).to_bytes().into();
            let decoded =
                decode_response_payload(&response_payload(request_id, x, y, s, recovery_id));
            assert_eq!(decoded.request_id, request_id);
            let signature = decoded.signature.expect("the signature values are valid");
            assert_eq!(signature.big_r, k256::AffinePoint::GENERATOR);
            assert_eq!(signature.s, k256::Scalar::from(scalar));
            assert_eq!(signature.recovery_id, recovery_id);
        }
    }

    #[test]
    fn decode_response_payload_reads_initial_and_legacy_captured_emissions() {
        for (name, bytes, kind) in [
            (
                "respond-tx-161",
                RESPOND_TX_161,
                EmissionKind::SignatureResponded,
            ),
            (
                "respond-bidirectional-tx-181",
                RESPOND_BIDIRECTIONAL_TX_181,
                EmissionKind::RespondBidirectional,
            ),
        ] {
            let emission = captured_emission(bytes, kind);
            let decoded = decode_response_payload(&emission.payload);
            assert_eq!(decoded.request_id, hex_32(CAPTURE_REQUEST_ID), "{name}");
            decoded
                .signature
                .unwrap_or_else(|err| panic!("{name}: captured signature must be valid: {err:#}"));
            if kind == EmissionKind::RespondBidirectional {
                assert!(
                    decode_bidirectional_response_payload(&emission.payload)
                        .response
                        .is_err(),
                    "the pre-attestation legacy layout cannot be a current response"
                );
            }
        }
    }

    #[test]
    fn decode_response_payload_rejects_invalid_signature_values() {
        use k256::elliptic_curve::sec1::ToEncodedPoint as _;

        let request_id = [0x5a; 32];
        let encoded = k256::AffinePoint::GENERATOR.to_encoded_point(false);
        let mut x = [0u8; 32];
        x.copy_from_slice(encoded.x().expect("generator x"));
        let mut y = [0u8; 32];
        y.copy_from_slice(encoded.y().expect("generator y"));
        let s: [u8; 32] = k256::Scalar::from(9u64).to_bytes().into();

        for (name, payload) in [
            (
                "point",
                response_payload(request_id, [0xff; 32], [0xff; 32], s, 1),
            ),
            ("scalar", response_payload(request_id, x, y, [0xff; 32], 1)),
            ("recovery id", response_payload(request_id, x, y, s, 2)),
        ] {
            assert!(
                decode_response_payload(&payload).signature.is_err(),
                "invalid {name} must be rejected"
            );
        }
    }

    #[test]
    fn bidirectional_response_preserves_compact_producer_metadata_and_signature() {
        let fixture: serde_json::Value =
            serde_json::from_str(include_str!("../fixtures/api-parity-vectors.json"))
                .expect("Compact producer fixture");
        let event = &fixture["responseEvent"];
        let payload: [u8; crate::emissions::MISC_PAYLOAD_LEN] =
            hex::decode(event["payload"].as_str().expect("emitted payload"))
                .unwrap()
                .try_into()
                .expect("singleton emits 256 bytes");
        let decoded = decode_bidirectional_response_payload(&payload);
        assert_eq!(
            decoded.request_id,
            hex_32(event["requestId"].as_str().unwrap())
        );
        let (attestation, signature) = decoded.response.expect("canonical response decodes");
        assert_eq!(
            attestation.block_height.to_string(),
            event["blockHeight"].as_str().unwrap()
        );
        assert_eq!(
            attestation.outcome_kind as u64,
            event["outputKind"].as_u64().unwrap()
        );
        assert_eq!(
            attestation.serialized_output_length.to_string(),
            event["serializedOutputLength"].as_str().unwrap()
        );
        assert_eq!(
            attestation.output_hash,
            hex_32(event["outputHash"].as_str().unwrap())
        );
        assert_eq!(
            attestation.digest,
            hex_32(event["digest"].as_str().unwrap())
        );
        let expected = &event["signature"];
        let expected_signature = decode_response_signature(
            hex_32(expected["bigR"]["x"].as_str().unwrap()),
            hex_32(expected["bigR"]["y"].as_str().unwrap()),
            hex_32(expected["s"].as_str().unwrap()),
            expected["recoveryId"].as_u64().unwrap() as u8,
        )
        .unwrap();
        assert_eq!(signature, expected_signature);

        // The emitter's metadata is only decoded here. A changed digest remains a
        // claim for the node's stored-digest verification, not a decoder failure.
        let mut changed_digest = payload;
        changed_digest[81] ^= 1;
        assert_ne!(
            decode_bidirectional_response_payload(&changed_digest)
                .response
                .unwrap()
                .0
                .digest,
            attestation.digest
        );
    }

    #[test]
    fn bidirectional_response_rejects_malformed_fields() {
        use k256::elliptic_curve::sec1::ToEncodedPoint as _;
        use mpc_primitives::{AttestationOutcomeKind, PublishedAttestation};

        let point = k256::AffinePoint::GENERATOR.to_encoded_point(false);
        let payload = crate::test_utils::bidirectional_response_payload(
            [0x31; 32],
            PublishedAttestation {
                block_height: u64::MAX,
                outcome_kind: AttestationOutcomeKind::Executed,
                serialized_output_length: 0,
                output_hash: [0x40; 32],
                digest: [0x41; 32],
            },
            (*point.x().unwrap()).into(),
            (*point.y().unwrap()).into(),
            k256::Scalar::from(7u64).to_bytes().into(),
            1,
        );
        for tag in 0..=2 {
            let mut valid = payload;
            valid[40] = tag;
            assert!(
                decode_bidirectional_response_payload(&valid)
                    .response
                    .is_ok()
            );
        }
        for (name, start, end, byte) in [
            ("output kind", 40, 41, 3),
            ("point", 113, 177, 0xff),
            ("scalar", 177, 209, 0xff),
            ("recovery id", 209, 210, 2),
            ("first padding byte", 210, 211, 1),
            ("last padding byte", 255, 256, 1),
        ] {
            let mut invalid = payload;
            invalid[start..end].fill(byte);
            assert!(
                decode_bidirectional_response_payload(&invalid)
                    .response
                    .is_err(),
                "{name}"
            );
        }
        for tag in [1, 2] {
            let mut invalid = payload;
            invalid[40] = tag;
            invalid[41] = 1;
            assert!(
                decode_bidirectional_response_payload(&invalid)
                    .response
                    .is_err(),
                "failure output must be empty"
            );
        }
    }

    #[test]
    fn decode_record_matches_compiled_v1_layout_and_rejects_previous_order() {
        let (reference_cell, _) = crate::test_utils::api_reference_cell();
        assert_eq!(
            decode_record(&StateValue::from(reference_cell.clone())).unwrap(),
            golden_sample_record()
        );
        assert_eq!(
            reference_cell,
            crate::test_utils::aligned_value_from_record(&golden_sample_record()),
            "test cells must use the compiled constructor's layout and trimmed atoms"
        );

        // Recreate the previous field order from the real current constructor cell.
        let tail = reference_cell.value.0.len() - EVM_TYPE2_TAIL_ATOMS;
        let order: Vec<_> = [1, 0, 2, 3, tail + 1, tail + 2]
            .into_iter()
            .chain(4..=tail)
            .chain(tail + 3..reference_cell.value.0.len())
            .collect();
        let old_cell = AlignedValue {
            value: midnight_base_crypto::fab::Value(
                order
                    .iter()
                    .map(|index| reference_cell.value.0[*index].clone())
                    .collect(),
            ),
            alignment: midnight_base_crypto::fab::Alignment(
                order
                    .iter()
                    .map(|index| reference_cell.alignment.0[*index].clone())
                    .collect(),
            ),
        };
        assert!(decode_record(&StateValue::from(old_cell)).is_err());
    }

    #[test]
    fn decode_record_reads_capacities_from_declared_widths() {
        // Counts below capacity throughout, so a decode inferring the split from
        // anything but the widths would misread it.
        for record in [
            minimal_record(),
            sample_record(),
            sample_record_with_unused_access_list(),
            sample_record_with_partial_access_list(),
        ] {
            let decoded = decode_record(&cell_from_record(&record))
                .unwrap_or_else(|err| panic!("the record must decode: {err:#}"));
            assert_eq!(decoded, record, "the decode must round-trip the record");
        }

        assert_eq!(
            widths_from_record(&minimal_record()).len(),
            EVM_TYPE2_FIXED_ATOMS
        );

        // One atom below the boundary is refused rather than underflowing the tail.
        // Zero the discriminator so its gate passes and the count check fires.
        let mut atoms = vec![vec![0xab]; 20];
        atoms[TX_PARAM_TYPE_ATOM] = Vec::new();
        let err = decode_record(&cell_from_atoms(&atoms, &[1u32; 20]))
            .expect_err("20 atoms cannot hold the fixed fields")
            .to_string();
        assert!(err.contains("20") && err.contains("21"), "err: {err}");
    }

    #[test]
    fn decode_record_rejects_a_foreign_tx_param_type_by_name() {
        let record = sample_record();
        let mut atoms = atoms_from_record(&record);
        atoms[TX_PARAM_TYPE_ATOM] = vec![3];
        let err = decode_record(&cell_from_atoms(&atoms, &widths_from_record(&record)))
            .expect_err("an unknown tx_param_type must fail by name, not as capacity arithmetic")
            .to_string();
        assert!(err.contains("tx_param_type 3"), "err: {err}");
    }

    /// The refusal keeps its type in the chain: the field names the atom, the typed
    /// error carries the byte, and both survive the composition.
    #[test]
    fn decode_record_refuses_unknown_discriminants_with_the_typed_cause_intact() {
        let record = sample_record();
        for (atom, field, typed) in [
            (3usize, "algo", RecordDiscriminantError::Algo(2)),
            (
                atoms_from_record(&record).len() - 4,
                "signature_dest",
                RecordDiscriminantError::Destination(2),
            ),
        ] {
            let mut atoms = atoms_from_record(&record);
            atoms[atom] = vec![2];
            let err = decode_record(&cell_from_atoms(&atoms, &widths_from_record(&record)))
                .expect_err("an out-of-family discriminant must not decode");
            let rendered = format!("{err:#}");
            assert!(rendered.contains(field), "{rendered}");
            assert!(rendered.contains("unsupported"), "{rendered}");
            assert!(
                err.chain()
                    .any(|cause| cause.downcast_ref::<RecordDiscriminantError>() == Some(&typed)),
                "the typed refusal must survive as a cause: {rendered}"
            );
        }
    }

    #[test]
    fn decode_record_round_trips_a_tron_record() {
        let record = sample_tron_record();
        assert_eq!(decode_record(&cell_from_record(&record)).unwrap(), record);
    }

    #[test]
    fn decode_record_recovers_the_tron_calldata_capacity() {
        // One extra unused word slot: the decode must consume it and the record must
        // carry it, or the trailing atoms would shift under the fixed tail.
        let mut record = sample_tron_record();
        let TxParams::TronTriggerSmartContract(tx) = &mut record.tx_params else {
            panic!("expected a tron record")
        };
        tx.calldata.value.words.push([0x77; 32]);
        let decoded = decode_record(&cell_from_record(&record)).unwrap();
        let TxParams::TronTriggerSmartContract(decoded_tx) = &decoded.tx_params else {
            panic!("expected a tron record")
        };
        assert_eq!(decoded_tx.calldata.value.words.len(), 2);
        assert_eq!(decoded, record);
    }

    #[test]
    fn decode_record_rejects_a_non_word_atom_between_tron_head_and_tail() {
        let record = sample_tron_record();
        let mut widths = widths_from_record(&record);
        let word_region = TRON_HEAD_ATOMS..widths.len() - TRON_TAIL_ATOMS;
        widths[word_region.clone()].fill(31);
        let err = decode_record(&cell_from_atoms(&atoms_from_record(&record), &widths))
            .expect_err("the word region is all Bytes<32>")
            .to_string();
        assert!(err.contains("calldata-word region"), "err: {err}");
    }

    #[test]
    fn decode_record_round_trips_a_zcash_record() {
        let record = sample_zcash_record();
        assert_eq!(decode_record(&cell_from_record(&record)).unwrap(), record);
    }

    #[test]
    fn decode_record_recovers_the_zcash_output_capacity() {
        // A mis-recovered capacity would shift every tail atom.
        let mut record = sample_zcash_record();
        let TxParams::ZcashUnshielded(tx) = &mut record.tx_params else {
            panic!("expected a zcash record")
        };

        tx.outputs.push(ZcashTxOutput {
            address: [0x77; 20],
            value: 0,
        });

        let decoded = decode_record(&cell_from_record(&record)).unwrap();
        let TxParams::ZcashUnshielded(decoded_tx) = &decoded.tx_params else {
            panic!("expected a zcash record")
        };

        assert_eq!(decoded_tx.outputs.len(), 3);
        assert_eq!(decoded, record);
    }

    #[test]
    fn decode_record_rejects_a_zcash_record_whose_output_region_is_not_slots() {
        let record = sample_zcash_record();
        let mut widths = widths_from_record(&record);
        let slot_region = ZCASH_HEAD_ATOMS..widths.len() - ZCASH_TAIL_ATOMS;

        widths[slot_region.start + 1] = 21; // a value atom that is not Uint<64>

        let err = decode_record(&cell_from_atoms(&atoms_from_record(&record), &widths))
            .expect_err("the output region is address/value pairs")
            .to_string();

        assert!(err.contains("output region"), "err: {err}");

        // Zero slots would otherwise decode as a capacity-0 record.
        let mut record = sample_zcash_record();
        let TxParams::ZcashUnshielded(tx) = &mut record.tx_params else {
            panic!("expected a zcash record")
        };

        tx.outputs.clear();

        let mut widths = widths_from_record(&record);
        let slot_region = ZCASH_HEAD_ATOMS..widths.len() - ZCASH_TAIL_ATOMS;

        widths.drain(slot_region);

        let err = decode_record(&cell_from_atoms(&atoms_from_record(&record), &widths))
            .expect_err("a record without output slots is not a record")
            .to_string();

        assert!(err.contains("output region"), "err: {err}");
    }

    #[test]
    fn decode_record_checks_the_v1_discriminators_declared_width() {
        let record = sample_record();
        let mut widths = widths_from_record(&record);
        widths[TX_PARAM_TYPE_ATOM] = 8;
        let err = decode_record(&cell_from_atoms(&atoms_from_record(&record), &widths))
            .unwrap_err()
            .to_string();
        assert!(err.contains("tx_param_type"), "{err}");
        assert!(
            err.contains("Bytes<8>") && err.contains("Bytes<1>"),
            "{err}"
        );
    }

    #[test]
    fn decode_record_rejects_a_width_the_layout_does_not_declare() {
        // A sender stored in 20 bytes fits a Bytes<20> perfectly well, so only the
        // alignment catches this.
        let record = sample_record();
        let mut widths = widths_from_record(&record);
        widths[1] = 20;
        let err = decode_record(&cell_from_atoms(&atoms_from_record(&record), &widths))
            .expect_err("a sender declared Bytes<20> is not a signet record")
            .to_string();
        assert!(
            err.contains("Bytes<20>") && err.contains("Bytes<32>"),
            "the error must name both widths: {err}"
        );
    }

    #[test]
    fn decode_record_rejects_an_alignment_that_does_not_cover_the_atoms() {
        let record = sample_record();
        let mut widths = widths_from_record(&record);
        widths.pop();
        let err = decode_record(&cell_from_atoms(&atoms_from_record(&record), &widths))
            .expect_err("one segment per atom, or the pairing is a guess")
            .to_string();
        assert!(err.contains("alignment segments"), "err: {err}");
    }

    #[test]
    fn decode_record_rejects_widthless_alignment_atoms() {
        // Assert the REASON, not merely that it failed: an implementation that invented
        // a width for these would also fail, just with a width mismatch further down.
        let record = sample_record();
        let atoms = atoms_from_record(&record);
        let widths = widths_from_record(&record);
        for (name, segment, expected) in [
            (
                "compress",
                AlignmentSegment::Atom(AlignmentAtom::Compress),
                "carries no byte width",
            ),
            (
                "field",
                AlignmentSegment::Atom(AlignmentAtom::Field),
                "carries no byte width",
            ),
            (
                "option",
                AlignmentSegment::Option(vec![alignment_of(&[32])]),
                "alignment option",
            ),
        ] {
            let Alignment(mut segments) = alignment_of(&widths);
            segments[0] = segment;
            let err = decode_record(&aligned_cell(&atoms, Alignment(segments)))
                .unwrap_err()
                .to_string();
            assert!(
                err.contains("atom 0") && err.contains(expected),
                "the {name} segment must be refused as a widthless alignment, got: {err}"
            );
        }
    }

    #[test]
    fn decode_record_rejects_a_malformed_access_list_region() {
        // A region whose arithmetic works out but whose layout is wrong must still die
        // in the per-atom pass rather than decode into some other record.
        let record = sample_record_with_partial_access_list();
        let mut widths = widths_from_record(&record);
        // The SECOND Bytes<20>: the first is `to` in the fixed head. Swapping an
        // entry's address with its key count leaves the capacity arithmetic unchanged.
        let entry = widths
            .iter()
            .enumerate()
            .filter(|(_, w)| **w == 20)
            .map(|(i, _)| i)
            .nth(1)
            .expect("an entry address after `to`");
        widths.swap(entry, entry + 1);
        let err = decode_record(&cell_from_atoms(&atoms_from_record(&record), &widths))
            .expect_err("a permuted access-list entry must not decode")
            .to_string();
        assert!(err.contains("access list address"), "err: {err}");
    }

    #[test]
    fn decode_record_type_checks_wire_atoms() {
        // Every atom originates in a CALLER's own contract state, so a decode that
        // coerces instead of rejecting lets the caller choose which record is built.
        let record = sample_record();
        let widths = widths_from_record(&record);

        let mut not_boolean = atoms_from_record(&record);
        not_boolean[12] = vec![2];
        let err = decode_record(&cell_from_atoms(&not_boolean, &widths))
            .expect_err("a non-Boolean calldata.is_some atom must reject")
            .to_string();
        assert!(err.contains("calldata.is_some"), "err: {err}");

        let mut over_wide = atoms_from_record(&record);
        over_wide[1] = vec![0xab; 33];
        assert!(
            decode_record(&cell_from_atoms(&over_wide, &widths)).is_err(),
            "a 33-byte sender atom must reject"
        );
    }

    #[test]
    fn resolve_verified_record_accepts_v1_id_and_rejects_previous_ids() {
        let record = golden_sample_record();
        let (reference_cell, rid) = crate::test_utils::api_reference_cell();
        let cell = StateValue::from(reference_cell);

        let map = map_of(vec![(key_of(rid), cell.clone())]);
        assert_eq!(
            resolve_verified_record(&map, rid),
            Resolved::Found(Box::new(record))
        );

        assert!(
            decode_record(&cell).is_ok(),
            "the decode never sees the id, so only the gate can drop this"
        );
        for previous in [
            "b3d7090a8236265efcbf6be5021de3c49961f85ed6339eaa0a4e83c4510e91bf",
            "b599c1e0876e270ff0b1418e957f0e7c613868c38934dc08696feb784bc29000",
            "39b32903564569dc2f6f3b7a5c8ca35b4bc57ace5b0c25054a5ca862528c0300",
        ] {
            let previous = hex_32(previous);
            let map = map_of(vec![(key_of(previous), cell.clone())]);
            assert!(matches!(
                resolve_verified_record(&map, previous),
                Resolved::Dropped {
                    reason: "rid-mismatch",
                    ..
                }
            ));
        }
    }

    #[test]
    fn resolve_verified_record_reports_absent_and_dropped() {
        let record = sample_record();
        let rid = compute_request_id(&record).unwrap();
        let poisoned = [0x55; 32];
        let map = map_of(vec![
            (
                key_of(poisoned),
                cell_from_atoms(&[vec![1], vec![2], vec![3]], &[1, 1, 1]),
            ),
            (key_of(rid), cell_from_record(&record)),
        ]);

        // The undecodable cell drops without panicking...
        assert!(matches!(
            resolve_verified_record(&map, poisoned),
            Resolved::Dropped {
                reason: "record-undecodable",
                ..
            }
        ));
        // ...and does not block the sibling genuine entry.
        assert_eq!(
            resolve_verified_record(&map, rid),
            Resolved::Found(Box::new(record))
        );
        // An id absent from the index is the ordinary negative, distinct from a drop.
        assert_eq!(resolve_verified_record(&map, [0x44; 32]), Resolved::Absent);
        assert!(matches!(
            resolve_verified_record(&StateValue::Null, rid),
            Resolved::Dropped {
                reason: "request-index-not-a-map",
                ..
            }
        ));
    }

    #[test]
    fn resolve_verified_record_drops_over_capacity_used_counts() {
        let record = sample_record_with_partial_access_list();
        let rid = compute_request_id(&record).unwrap();
        let mut invalid_records = vec![record.clone(); 3];
        invalid_records[0].evm_mut().calldata.value.no_words = 3;
        invalid_records[1].evm_mut().access_list_entry_count = 3;
        invalid_records[2].evm_mut().access_list[0].storage_key_count = 4;
        for invalid in invalid_records {
            let cell = cell_from_record(&invalid);
            assert!(decode_record(&cell).is_ok(), "the field types remain valid");
            let map = map_of(vec![(key_of(rid), cell)]);
            assert!(matches!(
                resolve_verified_record(&map, rid),
                Resolved::Dropped {
                    reason: "record-undecodable",
                    ..
                }
            ));
        }
    }

    #[test]
    fn resolve_verified_record_ignores_absent_body_and_unused_entries() {
        let mut record = sample_record_with_partial_access_list();
        record.evm_mut().calldata.is_some = false;
        let rid = compute_request_id(&record).unwrap();
        let tx = record.evm_mut();
        tx.calldata.value.no_words = u16::MAX;
        tx.calldata.value.selector = [0xff; 4];
        tx.calldata.value.words.fill([0xee; 32]);
        tx.access_list[1].storage_key_count = u8::MAX;
        tx.access_list[1].address = [0xdd; 20];
        tx.access_list[1].storage_keys.fill([0xcc; 32]);
        let map = map_of(vec![(key_of(rid), cell_from_record(&record))]);
        assert_eq!(
            resolve_verified_record(&map, rid),
            Resolved::Found(Box::new(record))
        );
    }

    #[test]
    fn unpack_notification_v1_rejects_an_unsupported_version() {
        let notification = SignBidirectionalEventNotification {
            version: 2,
            request_id: [0u8; 32],
            payload: [0u8; 128],
        };
        let err = unpack_notification_v1(&notification)
            .expect_err("the V1 unpacker must reject version 2")
            .to_string();
        assert!(err.contains("version 2"), "err: {err}");
    }

    #[test]
    fn unpack_notification_v1_decodes_path_and_fails_closed() {
        // A depth-2 path [1, 14], with a non-zero byte past the depth to prove
        // the decode trims to the declared depth rather than reading padding.
        let mut payload = [0u8; 128];
        payload[..32].copy_from_slice(&[0xab; 32]);
        payload[32] = 2; // requests_path_depth
        payload[33] = 1; // path[0]
        payload[34] = 14; // path[1]
        payload[35] = 99; // past the depth: must not appear in requests_path

        let notification = SignBidirectionalEventNotification {
            version: 1,
            request_id: [0u8; 32],
            payload,
        };
        let unpacked = unpack_notification_v1(&notification).expect("v1 payload unpacks");
        assert_eq!(unpacked.caller_address, [0xab; 32]);
        assert_eq!(unpacked.requests_path, vec![1, 14]);

        // A depth of zero or one past the packed width fails closed.
        for bad_depth in [0u8, MAX_LEDGER_PATH_DEPTH + 1] {
            let mut p = [0u8; 128];
            p[..32].copy_from_slice(&[0xab; 32]);
            p[32] = bad_depth;
            let bad = SignBidirectionalEventNotification {
                version: 1,
                request_id: [0u8; 32],
                payload: p,
            };
            let err = unpack_notification_v1(&bad)
                .expect_err("an out-of-range depth must fail closed")
                .to_string();
            assert!(err.contains("requests_path_depth"), "err: {err}");
        }
    }
}
