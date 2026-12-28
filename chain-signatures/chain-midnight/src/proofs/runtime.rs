//! The metadata of a runtime, from its own code. Bytes of a block only mean what the
//! runtime that produced it says, and the RPC could describe another one: decoding with
//! its metadata would let it turn an unrelated call into a request. The code is in the
//! chain's state, so it is proven like any entry and asked for its metadata here.

use std::io::Read as _;

use anyhow::Context as _;
use subxt::Metadata;
use subxt::ext::codec::{Compact, Decode, DecodeAll as _};
use wasmi::{
    Caller, Config, Engine, Error as WasmError, ExternType, Linker, Memory, Module, Store,
    StoreLimits, StoreLimitsBuilder, Val,
};

use super::{DecodeError, ProofError};

/// Starts compressed code (`sp-maybe-compressed-blob`).
pub(super) const COMPRESSED_PREFIX: [u8; 8] = [82, 188, 83, 118, 70, 219, 142, 5];
/// The nodes' own limit on decompressed code (`CODE_BLOB_BOMB_LIMIT`).
const MAX_CODE_BYTES: usize = 50 * 1024 * 1024;
/// Building the metadata takes about 1 MiB of heap.
const MAX_MEMORY_BYTES: usize = 128 * 1024 * 1024;
/// The table holds the functions a runtime calls through a pointer, about a thousand.
const MAX_TABLE_ELEMENTS: usize = 65_536;
/// Building the metadata takes about 20 million.
const MAX_FUEL: u64 = 1_000_000_000;
const WASM_PAGE_BYTES: u64 = 65536;
/// Kept free before every allocation. The runtime writes there, because Substrate's host
/// keeps an 8-byte header in front of what it allocates (`RuntimeAllocator` in `sp-io`).
const ALLOCATION_HEADER_BYTES: u32 = 8;

/// The name and version that identify a runtime.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct RuntimeSpec {
    pub name: String,
    pub version: u32,
}

impl std::fmt::Display for RuntimeSpec {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "{}/{}", self.name, self.version)
    }
}

impl RuntimeSpec {
    /// Decodes `System.LastRuntimeUpgrade`, which names the runtime that executed the
    /// block: one of a higher version, or another name, writes it while its first block
    /// starts. One of a lower version leaves it as it was.
    pub(crate) fn from_last_upgrade(mut value: &[u8]) -> Result<Self, ProofError> {
        let (Compact(version), name) = <(Compact<u32>, String)>::decode_all(&mut value)
            .map_err(DecodeError)
            .context("last runtime upgrade")
            .map_err(ProofError::StateProofInvalid)?;
        Ok(Self { name, version })
    }
}

/// A runtime's metadata, with the spec it names itself.
#[derive(Debug)]
pub(crate) struct Runtime {
    pub spec: RuntimeSpec,
    pub metadata: Metadata,
}

impl Runtime {
    /// Runs `code`, the bytes stored in the chain's state, for its metadata. It takes a
    /// fraction of a second of CPU in a release build.
    pub(crate) fn from_code(code: &[u8]) -> Result<Self, ProofError> {
        encoded_metadata(code)
            .and_then(|encoded| Self::from_metadata(&encoded))
            .map_err(ProofError::RuntimeUnusable)
    }

    fn from_metadata(mut encoded: &[u8]) -> anyhow::Result<Self> {
        let metadata = Metadata::decode_all(&mut encoded)
            .map_err(DecodeError)
            .context("its metadata")?;
        let spec = spec_of(&metadata)?;
        Ok(Self { spec, metadata })
    }
}

fn encoded_metadata(code: &[u8]) -> anyhow::Result<Vec<u8>> {
    let answer = call_metadata(&decompress(code)?, MAX_MEMORY_BYTES, MAX_FUEL)?;
    // `OpaqueMetadata`: the metadata with a length in front.
    Vec::decode_all(&mut answer.as_slice())
        .map_err(DecodeError)
        .context("its answer")
}

/// The spec in the `System.Version` constant, the start of a `RuntimeVersion`.
fn spec_of(metadata: &Metadata) -> anyhow::Result<RuntimeSpec> {
    let version = metadata
        .pallet_by_name("System")
        .and_then(|system| system.constant_by_name("Version"))
        .context("its metadata names no version")?;
    let (name, _impl_name, _authoring_version, version) =
        <(String, String, u32, u32)>::decode(&mut &version.value()[..])
            .map_err(DecodeError)
            .context("the version in its metadata")?;
    Ok(RuntimeSpec { name, version })
}

fn decompress(code: &[u8]) -> anyhow::Result<Vec<u8>> {
    let Some(compressed) = code.strip_prefix(&COMPRESSED_PREFIX) else {
        return Ok(code.to_vec());
    };
    let mut wasm = Vec::new();
    zstd::Decoder::new(compressed)
        .and_then(|decoder| {
            decoder
                .take(MAX_CODE_BYTES as u64 + 1)
                .read_to_end(&mut wasm)
        })
        .context("decompression")?;
    anyhow::ensure!(wasm.len() <= MAX_CODE_BYTES, "over {MAX_CODE_BYTES} bytes");
    Ok(wasm)
}

struct Host {
    memory: Option<Memory>,
    /// Where the next allocation goes. Nothing is freed: the instance answers one call.
    next_free: u32,
    limits: StoreLimits,
}

/// The answer of the runtime's `Metadata_metadata`. Of the host functions a runtime can
/// import it gets the allocator, a silent log and an empty state; calling any other one is
/// an error, and so is needing more than `memory` bytes or `fuel`, or more than one memory
/// or table. A runtime only reads its state for the value of a constant it computes, and
/// none of those is used here.
fn call_metadata(wasm: &[u8], memory: usize, fuel: u64) -> Result<Vec<u8>, WasmError> {
    let mut config = Config::default();
    config.consume_fuel(true);
    let engine = Engine::new(&config);
    let module = Module::new(&engine, wasm)?;
    let mut store = Store::new(
        &engine,
        Host {
            memory: None,
            next_free: 0,
            limits: StoreLimitsBuilder::new()
                .memory_size(memory)
                .memories(1)
                .tables(1)
                .table_elements(MAX_TABLE_ELEMENTS)
                .build(),
        },
    );
    store.limiter(|host| &mut host.limits);
    store.set_fuel(fuel)?;

    let mut linker = Linker::<Host>::new(&engine);
    for import in module.imports() {
        match import.ty() {
            ExternType::Memory(memory) => {
                let memory = Memory::new(&mut store, *memory)?;
                store.data_mut().memory = Some(memory);
                linker.define(import.module(), import.name(), memory)?;
            }
            ExternType::Func(signature) => {
                let name = import.name().to_owned();
                linker.func_new(
                    import.module(),
                    import.name(),
                    signature.clone(),
                    move |caller, args, results| host_call(&name, caller, args, results),
                )?;
            }
            _ => {}
        }
    }
    let instance = linker.instantiate_and_start(&mut store, &module)?;
    let memory = store
        .data()
        .memory
        // A runtime linked without `--import-memory` exports its own.
        .or_else(|| instance.get_memory(&store, "memory"))
        .ok_or_else(|| WasmError::new("it has no memory"))?;
    store.data_mut().memory = Some(memory);
    let heap_base = instance
        .get_global(&store, "__heap_base")
        .and_then(|global| global.get(&store).i32())
        .ok_or_else(|| WasmError::new("it has no __heap_base"))?;
    store.data_mut().next_free = heap_base as u32;

    let answer = instance
        .get_typed_func::<(i32, i32), i64>(&store, "Metadata_metadata")?
        .call(&mut store, (0, 0))? as u64;
    // Runtime calls return a pointer in the low half and a length in the high half.
    let (start, len) = (answer as u32 as usize, (answer >> 32) as usize);
    memory
        .data(&store)
        .get(start..start.saturating_add(len))
        .map(<[u8]>::to_vec)
        .ok_or_else(|| WasmError::new("its answer is outside its memory"))
}

fn host_call(
    name: &str,
    mut caller: Caller<'_, Host>,
    args: &[Val],
    results: &mut [Val],
) -> Result<(), WasmError> {
    match (name, args, results) {
        ("ext_allocator_malloc_version_1", [Val::I32(size)], [pointer]) => {
            *pointer = Val::I32(allocate(&mut caller, *size as u32)? as i32);
            Ok(())
        }
        // `None`, in SCALE: every entry is unset.
        ("ext_storage_get_version_1", [Val::I64(_)], [value]) => {
            let pointer = allocate(&mut caller, 1)?;
            let memory = caller
                .data()
                .memory
                .ok_or_else(|| WasmError::new("no memory"))?;
            memory.write(&mut caller, pointer as usize, &[0])?;
            *value = Val::I64(1 << 32 | i64::from(pointer));
            Ok(())
        }
        ("ext_allocator_free_version_1", _, []) | ("ext_logging_log_version_1", _, []) => Ok(()),
        // The level is `Off`.
        ("ext_logging_max_level_version_1", [], [level]) => {
            *level = Val::I32(0);
            Ok(())
        }
        _ => Err(WasmError::new(format!("it called {name}"))),
    }
}

fn allocate(caller: &mut Caller<'_, Host>, size: u32) -> Result<u32, WasmError> {
    let full = || WasmError::new("it ran out of memory");
    let memory = caller.data().memory.ok_or_else(full)?;
    let start = caller
        .data()
        .next_free
        .checked_add(ALLOCATION_HEADER_BYTES)
        .and_then(|start| start.checked_next_multiple_of(8))
        .ok_or_else(full)?;
    let end = start.checked_add(size).ok_or_else(full)?;
    let missing = u64::from(end)
        .saturating_sub(memory.size(&*caller) * WASM_PAGE_BYTES)
        .div_ceil(WASM_PAGE_BYTES);
    if missing > 0 {
        memory.grow(&mut *caller, missing)?;
    }
    caller.data_mut().next_free = end;
    Ok(start)
}

#[cfg(test)]
mod tests {
    use super::super::state::StateProof;
    use super::super::testing::{
        CAPTURED_METADATA, CAPTURED_SPEC, WasmParts, metadata_of, runtime_code, runtime_wasm,
        runtime_wasm_with,
    };
    use super::*;
    use sha2::Digest as _;
    use subxt::ext::codec::Encode as _;
    use subxt::utils::H256;

    #[track_caller]
    fn unusable(code: &[u8], detail: &str) -> anyhow::Error {
        let error = Runtime::from_code(code).unwrap_err();
        assert_eq!(error.reason(), "runtime-unusable");
        let error = anyhow::Error::from(error);
        assert!(format!("{error:#}").contains(detail), "{error:#}");
        error
    }

    /// Whether the library's own error is still behind `error`.
    fn comes_from<E: std::error::Error + 'static>(error: &anyhow::Error) -> bool {
        error.chain().any(|cause| cause.is::<E>())
    }

    /// The code Preview held at block 669140, proven under that block's state root, gives
    /// the metadata its node served for `state_getMetadata`.
    #[test]
    fn preview_code_gives_the_metadata_preview_serves() {
        let root = "a91d065059c08b7ecf8797d007d768adfdae6f65a4a3580424c2af2c3f9aea1b";
        let root = H256(crate::test_utils::hex_32(root));
        let proof = include_bytes!("../../fixtures/preview-runtime-2001100-code-proof.scale");
        let nodes = Vec::<Vec<u8>>::decode_all(&mut proof.as_slice()).unwrap();
        let state = StateProof::new(root, nodes).unwrap();
        assert_eq!(state.read(b":pending_code").unwrap(), None);
        let code = state.read(b":code").unwrap().expect("the runtime code");
        assert_eq!(code.len(), 561_573);

        let metadata = encoded_metadata(&code).unwrap();
        assert_eq!(
            hex::encode(sha2::Sha256::digest(&metadata)),
            "452359103e3598e3720d28b0537f0bb89f1b8614de816928f4a3fc8732650afb"
        );
        let runtime = Runtime::from_metadata(&metadata).unwrap();
        assert_eq!(runtime.spec.to_string(), "midnight/2001100");
    }

    #[test]
    fn test_code_gives_the_metadata_it_was_built_with() {
        let code = runtime_code(CAPTURED_METADATA);
        let runtime = Runtime::from_code(&code).unwrap();
        assert_eq!(runtime.spec.version, CAPTURED_SPEC);
        let plain = decompress(&code).unwrap();
        assert_eq!(Runtime::from_code(&plain).unwrap().spec, runtime.spec);

        let newer = Runtime::from_code(&runtime_code(&metadata_of(2_100_000, 99))).unwrap();
        assert_eq!(newer.spec.version, 2_100_000);
        let call = |runtime: &Runtime| {
            runtime
                .metadata
                .pallet_by_name("Midnight")
                .and_then(|pallet| pallet.call_variant_by_name("send_mn_transaction"))
                .map(|call| call.index)
        };
        assert_eq!((call(&runtime), call(&newer)), (Some(0), Some(99)));
    }

    #[test]
    fn code_that_gives_no_metadata_is_unusable() {
        assert!(comes_from::<WasmError>(&unusable(b"not wasm", "")));
        let error = unusable(
            &[&COMPRESSED_PREFIX[..], b"not zstd"].concat(),
            "decompression",
        );
        assert!(comes_from::<std::io::Error>(&error));
        let bomb = zstd::encode_all(std::io::repeat(0).take(MAX_CODE_BYTES as u64 + 1), 0).unwrap();
        unusable(&[&COMPRESSED_PREFIX[..], &bomb].concat(), "over");
        unusable(b"\0asm\x01\0\0\0", "has no memory");

        let error = unusable(&runtime_code(b"not metadata"), "its metadata");
        assert!(comes_from::<DecodeError>(&error));
        // The error is a nested one, and each level is printed once.
        let printed = format!("{error:#}");
        assert_eq!(printed.matches("Could not decode").count(), 2, "{printed}");
        // `i64.const 0, return`: no bytes at all.
        let silent = runtime_wasm(CAPTURED_METADATA, &[0x42, 0, 0x0f]);
        assert!(comes_from::<DecodeError>(&unusable(&silent, "its answer")));
        let mut unversioned = CAPTURED_METADATA.to_vec();
        let version = memchr::memmem::find(&unversioned, b"\x20midnight\x20midnight").unwrap();
        unversioned[version] = 0xfc;
        let error = unusable(&runtime_code(&unversioned), "the version in its metadata");
        assert!(comes_from::<DecodeError>(&error));
    }

    /// A 3.0 runtime reads its epoch length while it builds the metadata.
    #[test]
    fn a_runtime_that_reads_its_state_finds_it_empty() {
        // `i64.const 0, call 0`, then a trap unless the answer is one zero byte: its length
        // is the high half, its address the low one.
        let reads_nothing = [
            &[0x42, 0, 0x10, 0, 0x22, 2][..],
            &[0x42, 0x20, 0x88, 0xa7, 0x41, 1, 0x47],
            &[0x20, 2, 0xa7, 0x2d, 0, 0, 0x72],
            &[0x04, 0x40, 0x00, 0x0b],
        ]
        .concat();
        let code = |import, exports_memory| {
            let parts = WasmParts {
                host_function: Some(import),
                exports_memory,
                ..Default::default()
            };
            runtime_wasm_with(CAPTURED_METADATA, &reads_nothing, parts)
        };
        // The host writes its answer to the runtime's memory, whichever side made it.
        for exports_memory in [false, true] {
            let code = code("ext_storage_get_version_1", exports_memory);
            let runtime = Runtime::from_code(&code).unwrap();
            assert_eq!(runtime.spec.version, CAPTURED_SPEC);
        }
        unusable(
            &code("ext_storage_root_version_2", false),
            "it called ext_storage_root_version_2",
        );
    }

    /// The limits on size are for each memory and each table.
    #[test]
    fn a_runtime_has_one_memory_and_one_table() {
        let code = |exports_memory, extra_memories, tables| {
            let parts = WasmParts {
                exports_memory,
                extra_memories,
                tables,
                ..Default::default()
            };
            runtime_wasm_with(CAPTURED_METADATA, &[], parts)
        };
        for exports_memory in [false, true] {
            Runtime::from_code(&code(exports_memory, 0, 1)).unwrap();
            unusable(&code(exports_memory, 1, 0), "too many linear memories");
            unusable(&code(exports_memory, 0, 2), "too many tables");
        }
    }

    #[test]
    fn a_table_grows_up_to_the_limit() {
        // Grows the table of one element, and traps when it could not.
        let growing = |by: [u8; 3]| {
            let prologue = [
                &[0xd0, 0x70, 0x41][..],
                &by,
                &[0xfc, 0x0f, 0, 0x41, 0x7f, 0x46, 0x04, 0x40, 0x00, 0x0b],
            ]
            .concat();
            let parts = WasmParts {
                tables: 1,
                ..Default::default()
            };
            runtime_wasm_with(CAPTURED_METADATA, &prologue, parts)
        };
        // 65535 and 65536, as LEB128.
        assert_eq!(MAX_TABLE_ELEMENTS, 65_536);
        Runtime::from_code(&growing([0xff, 0xff, 0x03])).unwrap();
        unusable(&growing([0x80, 0x80, 0x04]), "unreachable");
    }

    #[test]
    fn a_runtime_runs_within_its_memory_and_fuel() {
        let wasm = runtime_wasm(CAPTURED_METADATA, &[]);
        let answer = |memory, fuel| call_metadata(&wasm, memory, fuel).is_ok();
        assert!(answer(MAX_MEMORY_BYTES, 1_000));
        // The metadata alone fills more than one page.
        assert!(!answer(WASM_PAGE_BYTES as usize, 1_000));

        // `loop br 0 end`
        let endless = runtime_wasm(CAPTURED_METADATA, &[0x03, 0x40, 0x0c, 0, 0x0b]);
        assert!(call_metadata(&endless, MAX_MEMORY_BYTES, 1_000_000).is_err());
    }

    #[test]
    fn the_last_upgrade_names_a_runtime() {
        let value = (Compact(2_001_100u32), "midnight").encode();
        let spec = RuntimeSpec::from_last_upgrade(&value).unwrap();
        assert_eq!(spec.to_string(), "midnight/2001100");
        let trailing = [value, vec![0]].concat();
        let error = RuntimeSpec::from_last_upgrade(&trailing).unwrap_err();
        assert_eq!(error.reason(), "state-proof-invalid");
        let error = anyhow::Error::from(error);
        assert!(comes_from::<DecodeError>(&error), "{error:#}");
        assert!(format!("{error:#}").contains("last runtime upgrade"));
    }
}
