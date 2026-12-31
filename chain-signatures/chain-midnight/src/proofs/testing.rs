//! A chain finalized by test keys, with real headers, state tries, justifications and
//! runtime code, and a JSON-RPC node that serves it and can be told to lie.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::sync::{Arc, Mutex};

use ed25519_zebra::{SigningKey, VerificationKey};
use finality_grandpa::{Commit, Message, Precommit, SignedPrecommit};
use serde_json::{Value, json};
use sp_core::Blake2Hasher;
use sp_trie::trie_types::TrieDBMutBuilderV1;
use sp_trie::{LayoutV1, StorageProof, TrieConfiguration as _, TrieMut as _};
use subxt::config::substrate::{Digest, DigestItem};
use subxt::ext::codec::{Compact, Encode};
use subxt::utils::H256;
use tokio::io::AsyncWriteExt as _;
use tokio::net::TcpListener;
use tokio_util::task::AbortOnDropHandle;

use super::finality::{AuthoritySet, ConsensusLog, GRANDPA_ENGINE_ID, ScheduledChange};
use super::state::storage_key;
use super::{Header, header_hash};
use crate::rpc::reader::BlockRef;
use crate::rpc::support::{http_json, read_request_body};

pub(crate) const CAPTURED_METADATA: &[u8] =
    include_bytes!("../../fixtures/fallible-block-432-metadata.scale");
/// The runtime version in [`CAPTURED_METADATA`].
pub(crate) const CAPTURED_SPEC: u32 = 2_000_000;

/// An authority: its key, named by one byte, and its weight.
pub(crate) type Voter = (u8, u64);

pub(crate) fn set_of(id: u64, voters: &[Voter]) -> AuthoritySet {
    AuthoritySet {
        id,
        authorities: voters
            .iter()
            .map(|&(voter, weight)| (authority_id(voter), weight))
            .collect(),
    }
}

fn signing_key(voter: u8) -> SigningKey {
    SigningKey::from([voter; 32])
}

pub(crate) fn sign(voter: u8, payload: &[u8]) -> [u8; 64] {
    signing_key(voter).sign(payload).into()
}

pub(crate) fn authority_id(voter: u8) -> [u8; 32] {
    VerificationKey::from(&signing_key(voter)).into()
}

pub(crate) fn grandpa_log(log: ConsensusLog) -> DigestItem {
    DigestItem::Consensus(GRANDPA_ENGINE_ID, log.encode())
}

pub(crate) fn change_to(voters: &[Voter], delay: u32) -> ScheduledChange {
    ScheduledChange {
        next_authorities: set_of(0, voters).authorities,
        delay,
    }
}

/// `sc-consensus-grandpa`'s `GrandpaJustification`, as a node encodes it.
#[derive(Encode)]
#[codec(crate = subxt::ext::codec)]
pub(crate) struct Justification {
    pub round: u64,
    pub commit: Commit<H256, u32, [u8; 64], [u8; 32]>,
    pub votes_ancestries: Vec<Header>,
}

/// A commit for `target` in which each voter signs for its own block.
pub(crate) fn sign_commit(
    target: &Header,
    votes: &[(u8, &Header)],
    round: u64,
    set_id: u64,
    votes_ancestries: Vec<Header>,
) -> Justification {
    let precommits = votes
        .iter()
        .map(|(voter, block)| {
            let precommit = Precommit::new(header_hash(block), block.number);
            let payload = (Message::Precommit(precommit.clone()), round, set_id).encode();
            SignedPrecommit {
                precommit,
                signature: sign(*voter, &payload),
                id: authority_id(*voter),
            }
        })
        .collect();
    Justification {
        round,
        commit: Commit {
            target_hash: header_hash(target),
            target_number: target.number,
            precommits,
        },
        votes_ancestries,
    }
}

pub(crate) fn encode_proof(justification: &Justification, headers: &[Header]) -> Vec<u8> {
    (
        justification.commit.target_hash,
        justification.encode(),
        headers,
    )
        .encode()
}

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

fn upgrade(spec: u32) -> Vec<u8> {
    (Compact(spec), "midnight").encode()
}

fn header(
    parent_hash: H256,
    number: u32,
    state_root: H256,
    extrinsics: &[Vec<u8>],
    logs: Vec<DigestItem>,
) -> Header {
    Header {
        parent_hash,
        number,
        state_root,
        extrinsics_root: LayoutV1::<Blake2Hasher>::ordered_trie_root(extrinsics)
            .0
            .into(),
        digest: Digest { logs },
    }
}

#[derive(Clone)]
pub(crate) struct TestBlock {
    pub header: Header,
    pub extrinsics: Vec<Vec<u8>>,
    pub state: BTreeMap<Vec<u8>, Vec<u8>>,
    /// The set that finalizes this block, and its voters.
    pub set: (u64, Vec<Voter>),
}

impl TestBlock {
    pub(crate) fn hash(&self) -> H256 {
        header_hash(&self.header)
    }

    pub(crate) fn state_proof(&self) -> Vec<Vec<u8>> {
        state_nodes(&self.state).1
    }
}

/// What a block does besides existing.
#[derive(Default)]
pub(crate) struct Contents {
    pub extrinsics: Vec<Vec<u8>>,
    pub events: Option<Vec<u8>>,
    /// Hands over to these voters after this block.
    pub next_voters: Option<Vec<Voter>>,
    /// Sets this runtime, which the next block already runs, with its version.
    pub new_runtime: Option<(Vec<u8>, u32)>,
    pub logs: Vec<DigestItem>,
}

/// A chain from genesis, where every block can be finalized.
#[derive(Clone)]
pub(crate) struct TestChain {
    pub blocks: Vec<TestBlock>,
    /// The set that finalizes the next block.
    next_set: (u64, Vec<Voter>),
    /// The version of the runtime the next block runs.
    next_spec: u32,
    /// A runtime set by the last block: it waits in `:pending_code` through the next one.
    pending: Option<Vec<u8>>,
}

impl TestChain {
    pub(crate) fn new(voters: &[Voter]) -> Self {
        let set = set_of(0, voters);
        let state = BTreeMap::from([
            (
                storage_key("Grandpa", "Authorities"),
                set.authorities.encode(),
            ),
            (
                storage_key("System", "LastRuntimeUpgrade"),
                upgrade(CAPTURED_SPEC),
            ),
            (b":code".to_vec(), runtime_code(CAPTURED_METADATA)),
        ]);
        let set = (0, voters.to_vec());
        Self {
            blocks: vec![TestBlock {
                header: header(H256::zero(), 0, state_nodes(&state).0, &[], Vec::new()),
                extrinsics: Vec::new(),
                state,
                set: set.clone(),
            }],
            next_set: set,
            next_spec: CAPTURED_SPEC,
            pending: None,
        }
    }

    pub(crate) fn tip(&self) -> &TestBlock {
        self.blocks.last().expect("a chain has its genesis")
    }

    pub(crate) fn hash(&self, number: usize) -> H256 {
        self.blocks[number].hash()
    }

    fn numbers(&self) -> HashMap<String, usize> {
        let hashes = self.blocks.iter().map(|block| hex_of(&block.hash().0));
        hashes.zip(0..).collect()
    }

    pub(crate) fn push_empty(&mut self, count: usize) {
        for _ in 0..count {
            self.push(Contents::default());
        }
    }

    pub(crate) fn push(&mut self, contents: Contents) {
        let parent = self.tip();
        let (parent_hash, number) = (parent.hash(), parent.header.number + 1);
        let mut state = parent.state.clone();
        let mut logs = contents.logs;
        state.insert(
            storage_key("System", "LastRuntimeUpgrade"),
            upgrade(self.next_spec),
        );
        let events_key = storage_key("System", "Events");
        match contents.events {
            Some(events) => state.insert(events_key, events),
            None => state.remove(&events_key),
        };
        // `:pending_code` becomes `:code` at the end of the first block that runs it.
        if let Some(code) = self.pending.take() {
            state.remove(b":pending_code".as_slice());
            state.insert(b":code".to_vec(), code);
        }
        if let Some((code, spec)) = contents.new_runtime {
            state.insert(b":pending_code".to_vec(), code.clone());
            self.pending = Some(code);
            self.next_spec = spec;
            logs.push(DigestItem::RuntimeEnvironmentUpdated);
        }
        let set = self.next_set.clone();
        if let Some(voters) = contents.next_voters {
            let next = set_of(set.0 + 1, &voters);
            logs.push(grandpa_log(ConsensusLog::ScheduledChange(change_to(
                &voters, 0,
            ))));
            state.insert(
                storage_key("Grandpa", "Authorities"),
                next.authorities.encode(),
            );
            state.insert(storage_key("Grandpa", "CurrentSetId"), next.id.encode());
            self.next_set = (next.id, voters);
        }
        let parent = self.tip();
        let state_root = if state == parent.state {
            parent.header.state_root
        } else {
            state_nodes(&state).0
        };
        self.blocks.push(TestBlock {
            header: header(parent_hash, number, state_root, &contents.extrinsics, logs),
            extrinsics: contents.extrinsics,
            state,
            set,
        });
    }

    /// The justification every voter of the block's set signs for block `number`.
    pub(crate) fn justification(&self, number: usize) -> Justification {
        let block = &self.blocks[number];
        let votes: Vec<_> = block
            .set
            .1
            .iter()
            .map(|(voter, _)| (*voter, &block.header))
            .collect();
        sign_commit(&block.header, &votes, 7, block.set.0, Vec::new())
    }

    /// What a node that finalized `finalized` answers to `grandpa_proveFinality(first)`:
    /// the last block of the set of `first`, or the newest of the current set.
    pub(crate) fn finality_proof(&self, first: usize, finalized: usize) -> Vec<u8> {
        let set = self.blocks[first].set.0;
        let target = (first..=finalized)
            .take_while(|number| self.blocks[*number].set.0 == set)
            .last()
            .expect("the first block is finalized");
        self.proof_between(first, target)
    }

    /// A proof for block `target` with the headers after `first`.
    pub(crate) fn proof_between(&self, first: usize, target: usize) -> Vec<u8> {
        encode_proof(
            &self.justification(target),
            &self.headers(first + 1..=target),
        )
    }

    pub(crate) fn headers(&self, numbers: std::ops::RangeInclusive<usize>) -> Vec<Header> {
        self.blocks[numbers]
            .iter()
            .map(|block| block.header.clone())
            .collect()
    }
}

/// Replaces the honest answer to one method, given its parameters. An object with an
/// `error` is the error the node answers with.
type Lie = Arc<dyn Fn(&TestChain, &Value, Value) -> Value + Send + Sync>;

struct NodeState {
    chain: TestChain,
    /// The number of each block by the hash a request names, hex.
    numbers: HashMap<String, usize>,
    finalized: usize,
    lies: HashMap<&'static str, Lie>,
    /// HTTP statuses the next calls of a method are refused with.
    refusals: HashMap<&'static str, VecDeque<u16>>,
    /// The longest finality proof served, in bytes.
    proof_cap: usize,
    calls: Vec<String>,
}

/// A JSON-RPC node over HTTP that serves a [`TestChain`]. It stops when dropped.
pub(crate) struct TestNode {
    pub address: std::net::SocketAddr,
    state: Arc<Mutex<NodeState>>,
    _server: AbortOnDropHandle<()>,
}

impl TestNode {
    pub(crate) async fn start(chain: TestChain) -> Self {
        let state = Arc::new(Mutex::new(NodeState {
            finalized: chain.blocks.len() - 1,
            numbers: chain.numbers(),
            chain,
            lies: HashMap::new(),
            refusals: HashMap::new(),
            proof_cap: usize::MAX,
            calls: Vec::new(),
        }));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn({
            let state = state.clone();
            async move {
                loop {
                    let (mut stream, _) = listener.accept().await.unwrap();
                    // A client that gave up on its request is no failure of the node.
                    let Ok(body) = read_request_body(&mut stream).await else {
                        continue;
                    };
                    let request: Value = serde_json::from_slice(&body).unwrap();
                    let response = state.lock().unwrap().respond(&request);
                    let _ = stream.write_all(response.as_bytes()).await;
                }
            }
        });
        Self {
            address,
            state,
            _server: AbortOnDropHandle::new(server),
        }
    }

    /// Answers `method` with what `lie` makes of the parameters and the honest answer.
    pub(crate) fn lie(
        &self,
        method: &'static str,
        lie: impl Fn(&TestChain, &Value, Value) -> Value + Send + Sync + 'static,
    ) {
        self.state
            .lock()
            .unwrap()
            .lies
            .insert(method, Arc::new(lie));
    }

    /// Refuses the next calls of `method` with these HTTP statuses.
    pub(crate) fn refuse(&self, method: &'static str, statuses: &[u16]) {
        let statuses = statuses.iter().copied().collect();
        self.state.lock().unwrap().refusals.insert(method, statuses);
    }

    /// Makes `number` the finalized head; the blocks after it stay in the chain.
    pub(crate) fn finalize(&self, number: usize) {
        self.state.lock().unwrap().finalized = number;
    }

    /// Refuses finality proofs over `bytes`, as a node does whose response cap they exceed.
    pub(crate) fn cap_proofs(&self, bytes: usize) {
        self.state.lock().unwrap().proof_cap = bytes;
    }

    pub(crate) fn be_honest(&self) {
        self.state.lock().unwrap().lies.clear();
    }

    /// Changes the chain; every block it then has is final.
    pub(crate) fn update(&self, update: impl FnOnce(&mut TestChain)) {
        let mut state = self.state.lock().unwrap();
        update(&mut state.chain);
        state.numbers = state.chain.numbers();
        state.finalized = state.chain.blocks.len() - 1;
    }

    /// Block `number` as the indexer names it.
    pub(crate) fn block(&self, number: usize) -> BlockRef {
        let state = self.state.lock().unwrap();
        let header = &state.chain.blocks[number].header;
        BlockRef {
            number: header.number.into(),
            hash: header_hash(header).into(),
            parent_hash: header.parent_hash.into(),
        }
    }

    /// The methods called since the last time, in order.
    pub(crate) fn take_calls(&self) -> Vec<String> {
        std::mem::take(&mut self.state.lock().unwrap().calls)
    }
}

impl NodeState {
    /// The HTTP response to one JSON-RPC request.
    fn respond(&mut self, request: &Value) -> String {
        let method = request["method"].as_str().unwrap();
        self.calls.push(method.to_owned());
        if let Some(status) = self.refusals.get_mut(method).and_then(VecDeque::pop_front) {
            return format!(
                "HTTP/1.1 {status} Refused\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            );
        }
        let params = &request["params"];
        let mut answer = self.answer(method, params).unwrap_or_else(
            |(code, message)| json!({ "error": { "code": code, "message": message } }),
        );
        if let Some(lie) = self.lies.get(method) {
            answer = lie(&self.chain, params, answer);
        }
        let mut reply = json!({ "jsonrpc": "2.0", "id": request["id"] });
        match answer.get_mut("error") {
            Some(error) => reply["error"] = error.take(),
            None => reply["result"] = answer,
        }
        http_json(reply.to_string())
    }

    /// What an honest node answers, errors with their codes included.
    fn answer(&self, method: &str, params: &Value) -> Result<Value, (i32, &'static str)> {
        let block_at = |hash: &Value| {
            let number = self.numbers.get(hash.as_str()?)?;
            self.chain.blocks.get(*number)
        };
        Ok(match method {
            "chain_getFinalizedHead" => json!(self.chain.hash(self.finalized)),
            "chain_getHeader" => json!(block_at(&params[0]).map(|block| &block.header)),
            "chain_getBlock" => json!(block_at(&params[0]).map(|block| json!({
                "block": { "header": block.header, "extrinsics": hex_list(&block.extrinsics) },
                "justifications": null,
            }))),
            "grandpa_proveFinality" => {
                let first = params[0].as_u64().unwrap() as usize;
                if first > self.finalized {
                    return Err((
                        4,
                        "GRANDPA prove finality rpc failed: Block not yet finalized",
                    ));
                }
                let proof = self.chain.finality_proof(first, self.finalized);
                if proof.len() > self.proof_cap {
                    return Err((-32008, "Response is too big"));
                }
                json!(hex_of(&proof))
            }
            "state_getReadProof" => {
                let block = block_at(&params[1]).ok_or((4003, "State already discarded"))?;
                json!({ "at": params[1], "proof": hex_list(&block.state_proof()) })
            }
            "midnight_contractState" => {
                return Err((-32602, "Contract not present at the requested address"));
            }
            _ => return Err((-32601, "Method not found")),
        })
    }
}

pub(crate) fn hex_of(bytes: &[u8]) -> String {
    format!("0x{}", hex::encode(bytes))
}

pub(crate) fn hex_list(items: &[Vec<u8>]) -> Vec<String> {
    items.iter().map(|item| hex_of(item)).collect()
}

pub(crate) fn unhex(value: &Value) -> Vec<u8> {
    hex::decode(value.as_str().unwrap().trim_start_matches("0x")).unwrap()
}
