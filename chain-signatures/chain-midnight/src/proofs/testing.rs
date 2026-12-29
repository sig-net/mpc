//! States and runtime code for the tests, as a Midnight node holds them.

use std::collections::BTreeMap;

use serde_json::Value;
use sp_core::Blake2Hasher;
use sp_trie::trie_types::TrieDBMutBuilderV1;
use sp_trie::{StorageProof, TrieMut as _};
use subxt::ext::codec::Encode as _;
use subxt::utils::H256;

pub(crate) const CAPTURED_METADATA: &[u8] =
    include_bytes!("../../fixtures/fallible-block-432-metadata.scale");
/// The runtime version in [`CAPTURED_METADATA`].
pub(crate) const CAPTURED_SPEC: u32 = 2_000_000;

/// The captured metadata as another runtime's: `spec` is its version and `call_index` the
/// index of its `Midnight.send_mn_transaction`, which the capture has at 0.
pub(crate) fn metadata_of(spec: u32, call_index: u8) -> Vec<u8> {
    let mut metadata = CAPTURED_METADATA.to_vec();
    let mut patch = |marker: &[u8], skip: usize, bytes: &[u8]| {
        let found: Vec<_> = memchr::memmem::find_iter(CAPTURED_METADATA, marker).collect();
        let [at] = found[..] else {
            panic!("the marker is not unique: {found:?}");
        };
        let at = at + marker.len() + skip;
        metadata[at..at + bytes.len()].copy_from_slice(bytes);
    };
    // `System.Version`: two names and the authoring version, then the spec version.
    patch(b"\x20midnight\x20midnight", 4, &spec.to_le_bytes());
    // The call's one field ends with its type name and no docs.
    patch(
        b"\x4csend_mn_transaction\x04\x01\x2cmidnight_tx\x30\x01\x1cVec<u8>\x00",
        0,
        &[call_index],
    );
    metadata
}

/// Runtime code whose `Metadata_metadata` answers `metadata`, compressed as on chain.
pub(crate) fn runtime_code(metadata: &[u8]) -> Vec<u8> {
    let compressed = zstd::encode_all(runtime_wasm(metadata, &[]).as_slice(), 0).unwrap();
    [&super::runtime::COMPRESSED_PREFIX[..], &compressed].concat()
}

/// A wasm module whose `Metadata_metadata` runs `prologue`, then answers `metadata`.
pub(crate) fn runtime_wasm(metadata: &[u8], prologue: &[u8]) -> Vec<u8> {
    runtime_wasm_with(metadata, prologue, WasmParts::default())
}

/// What a module of [`runtime_wasm_with`] has besides one imported memory.
#[derive(Default)]
pub(crate) struct WasmParts<'a> {
    /// Imported from one `i64` to another, as function 0.
    pub host_function: Option<&'a str>,
    /// The memory is the module's own, exported instead of imported.
    pub exports_memory: bool,
    pub extra_memories: u8,
    pub tables: u8,
}

/// [`runtime_wasm`] with other `parts`. The prologue may use local 2, an `i64`.
pub(crate) fn runtime_wasm_with(metadata: &[u8], prologue: &[u8], parts: WasmParts<'_>) -> Vec<u8> {
    const ANSWER_AT: u32 = 1024;
    let answer = metadata.to_vec().encode();
    let heap_base = ANSWER_AT + answer.len() as u32;
    let answer_at = (answer.len() as u64) << 32 | u64::from(ANSWER_AT);

    fn unsigned(mut value: u64) -> Vec<u8> {
        let mut bytes = Vec::new();
        while value >= 0x80 {
            bytes.push(value as u8 | 0x80);
            value >>= 7;
        }
        bytes.push(value as u8);
        bytes
    }
    fn signed(value: u64) -> Vec<u8> {
        // Positive, so one more group keeps the sign bit clear.
        let mut bytes = unsigned(value);
        if bytes.last().is_some_and(|last| last & 0x40 != 0) {
            *bytes.last_mut().unwrap() |= 0x80;
            bytes.push(0);
        }
        bytes
    }
    fn sized(bytes: &[u8]) -> Vec<u8> {
        [unsigned(bytes.len() as u64), bytes.to_vec()].concat()
    }
    fn section(id: u8, items: u8, content: &[u8]) -> Vec<u8> {
        [vec![id], sized(&[&[items], content].concat())].concat()
    }
    let i32_const = |value: u32| [vec![0x41], signed(value.into()), vec![0x0b]].concat();

    let body = [
        &[1, 1, 0x7e],
        prologue,
        &[0x42],
        &signed(answer_at),
        &[0x0b],
    ]
    .concat();
    let imported = u8::from(parts.host_function.is_some());
    let host_function = parts.host_function.map_or(Vec::new(), |name| {
        [sized(b"env"), sized(name.as_bytes()), vec![0, 1]].concat()
    });
    let exported = u8::from(parts.exports_memory);
    let pages = unsigned(u64::from(heap_base).div_ceil(65536));
    let memory = [vec![0], pages].concat();
    let (memory_import, own_memory, memory_export) = if parts.exports_memory {
        (Vec::new(), memory, [sized(b"memory"), vec![2, 0]].concat())
    } else {
        let import = [sized(b"env"), sized(b"memory"), vec![2], memory].concat();
        (import, Vec::new(), Vec::new())
    };
    let extra_memories = [0, 1].repeat(parts.extra_memories.into());
    [
        b"\0asm\x01\0\0\0".to_vec(),
        section(
            1,
            2,
            &[0x60, 2, 0x7f, 0x7f, 1, 0x7e, 0x60, 1, 0x7e, 1, 0x7e],
        ),
        section(
            2,
            1 - exported + imported,
            &[host_function, memory_import].concat(),
        ),
        section(3, 1, &[0]),
        section(4, parts.tables, &[0x70, 0, 1].repeat(parts.tables.into())),
        section(
            5,
            exported + parts.extra_memories,
            &[own_memory, extra_memories].concat(),
        ),
        section(6, 1, &[vec![0x7f, 0], i32_const(heap_base)].concat()),
        section(
            7,
            2 + exported,
            &[
                sized(b"Metadata_metadata"),
                vec![0, imported],
                sized(b"__heap_base"),
                vec![3, 0],
                memory_export,
            ]
            .concat(),
        ),
        section(10, 1, &sized(&body)),
        section(
            11,
            1,
            &[vec![0], i32_const(ANSWER_AT), sized(&answer)].concat(),
        ),
    ]
    .concat()
}

/// A state as the trie nodes of a node's database.
pub(crate) fn state_nodes(entries: &BTreeMap<Vec<u8>, Vec<u8>>) -> (H256, Vec<Vec<u8>>) {
    let mut db = StorageProof::empty().into_memory_db::<Blake2Hasher>();
    let mut root = Default::default();
    {
        let mut trie = TrieDBMutBuilderV1::<Blake2Hasher>::new(&mut db, &mut root).build();
        for (key, value) in entries {
            trie.insert(key, value).unwrap();
        }
    }
    let nodes = db
        .drain()
        .into_values()
        .filter(|(_, references)| *references > 0)
        .map(|(node, _)| node)
        .collect();
    (root.0.into(), nodes)
}

pub(crate) fn unhex(value: &Value) -> Vec<u8> {
    hex::decode(value.as_str().unwrap().trim_start_matches("0x")).unwrap()
}
