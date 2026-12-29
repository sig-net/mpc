//! `MidnightIndexer::run` over the real client, against a node that serves a signed test
//! chain honestly or lies about one thing.

use super::*;
use crate::proofs::chain::FinalizedPoint;
use crate::proofs::finality::ConsensusLog;
use crate::proofs::state::storage_key;
use crate::proofs::testing::{
    CAPTURED_METADATA, CAPTURED_SPEC, Contents, TestChain, TestNode, Voter, change_to,
    encode_proof, grandpa_log, hex_list, hex_of, metadata_of, runtime_code, state_nodes,
};
use crate::proofs::{DecodeError, header_hash};
use crate::rpc::support::{
    FixtureTimestamp, attempts, captured_applied_status_record, encode_status_records,
    fallible_block_body, http_config, remark_extrinsic,
};
use crate::test_utils::{EventRecorder, hex_32, test_root_pk};
use mpc_chain_integration_core::MockStateManager;
use mpc_chain_integration_core::utils::stream::chain_event_channel;
use mpc_primitives::RequestKind;
use serde_json::{Value, json};
use std::sync::Mutex;
use subxt::ext::codec::DecodeAll as _;
use tracing_subscriber::layer::SubscriberExt as _;

const HEAD: &str = "chain_getFinalizedHead";
const HEADER: &str = "chain_getHeader";
const BLOCK: &str = "chain_getBlock";
const FINALITY: &str = "grandpa_proveFinality";
const STATE: &str = "state_getReadProof";

const VOTERS: &[Voter] = &[(1, 1), (2, 1), (3, 1), (4, 1)];
const ATTACKERS: &[Voter] = &[(21, 1), (22, 1), (23, 1), (24, 1)];

/// A captured transaction that posts one signature to [`RESPONDER`], and its ledger hash.
const RESPOND_TX: &[u8] = include_bytes!("../fixtures/respond-tx-161.mn");
const RESPOND_TX_HASH: &str = "9444aa6304257d0ae278531a3c70ee0baa508c197369024fb14463f987b06745";
const RESPONDER: &str = "b116cd0482b84922e761278a25d1ee2305fd6d630f0d48954d2af6537f8e214e";
/// Records' event index of `TxPartialSuccess`, where `TxApplied` has 2.
const PARTIAL_SUCCESS: u8 = 7;

#[derive(Clone, Default)]
struct RecordedHolds(Arc<Mutex<Vec<&'static str>>>);

impl ChainTelemetry for RecordedHolds {
    fn block_indexed(&self, _: u64) {}
    fn block_finalized(&self, _: u64) {}
    fn checkpoint_created(&self, _: u64) {}
    fn request_indexed_at(&self, _: u64, _: RequestKind) {}
    fn request_indexed(&self, _: RequestKind) {}
    fn bidirectional_extraction_failed(
        &self,
        _: mpc_chain_integration_core::ExtractionFailureKind,
    ) {
    }
    fn block_held(&self, reason: &'static str) {
        self.0.lock().unwrap().push(reason);
    }
}

#[derive(Default)]
struct MemoryStore {
    kept: Mutex<Option<Vec<u8>>>,
    fails: bool,
}

#[async_trait]
impl CheckpointStore for MemoryStore {
    async fn load(&self) -> anyhow::Result<Option<Vec<u8>>> {
        anyhow::ensure!(!self.fails, "the store is down");
        Ok(self.kept.lock().unwrap().clone())
    }
    async fn save(&self, checkpoint: &[u8]) -> anyhow::Result<()> {
        anyhow::ensure!(!self.fails, "the store is down");
        *self.kept.lock().unwrap() = Some(checkpoint.to_vec());
        Ok(())
    }
    async fn clear(&self) -> anyhow::Result<()> {
        unreachable!("nothing clears the finality checkpoint")
    }
}

/// An indexer, and the node side that consumes its events and advances the height.
struct Harness {
    indexer: MidnightIndexer<MockStateManager, RecordedHolds>,
    height: MockStateManager,
    holds: RecordedHolds,
}

impl Harness {
    async fn new(node: &TestNode, trusted: usize, processed: u64) -> Self {
        let mut config = http_config(node.address);
        config.trusted_block_hash = node.block(trusted).hash;
        config.responder_address = MidnightAddress::from_bytes(hex_32(RESPONDER));
        config.publisher.funding_seed = "ab".repeat(32).into();
        config.publisher.indexer_ws_url = "ws://127.0.0.1:1/api/v3/graphql/ws".parse().unwrap();
        config.rpc.retry = attempts(1);
        config.indexer.poll_interval = Duration::from_millis(20);
        let (height, holds) = (MockStateManager::new(), RecordedHolds::default());
        if processed > 0 {
            height.set_processed_block(Chain::Midnight, processed).await;
        }
        let indexer = MidnightIndexer::new(
            config,
            height.clone(),
            holds.clone(),
            test_root_pk(),
            SharedBackoff::new(),
        )
        .await
        .unwrap();
        Self {
            indexer,
            height,
            holds,
        }
    }

    fn with_store(mut self, store: &Arc<MemoryStore>) -> Self {
        self.indexer = self.indexer.with_checkpoints(store.clone());
        self
    }

    /// Runs the indexer until it emitted the event `last` or failed. Returns the events and
    /// the failure.
    async fn run_until(&self, last: &str) -> (Vec<String>, Option<anyhow::Error>) {
        let (events_tx, mut events_rx) = chain_event_channel();
        let cancel = CancellationToken::new();
        let run = self.indexer.run(events_tx, cancel.clone());
        let mut seen = Vec::new();
        let consume = async {
            while let Some(event) = events_rx.recv().await {
                seen.push(match event {
                    ChainEvent::Block(number) => {
                        self.height
                            .set_processed_block(Chain::Midnight, number)
                            .await;
                        format!("block {number}")
                    }
                    ChainEvent::Respond(_) => "response".to_owned(),
                    ChainEvent::CatchupCompleted => "caught up".to_owned(),
                    other => panic!("unexpected event {other:?}"),
                });
                if seen.last().is_some_and(|event| event == last) {
                    cancel.cancel();
                }
            }
        };
        let (result, ()) = tokio::time::timeout(Duration::from_secs(20), async {
            tokio::join!(run, consume)
        })
        .await
        .expect("the run neither reached the event nor failed");
        (seen, result.err())
    }

    /// Runs until `last` and expects exactly `events`.
    #[track_caller]
    fn emits(&self, events: &[&str]) -> impl Future<Output = ()> {
        let at = std::panic::Location::caller();
        async move {
            let last = events.last().unwrap();
            let (seen, error) = self.run_until(last).await;
            assert!(error.is_none(), "{at}: {:#}", error.unwrap());
            assert_eq!(seen, events, "{at}");
        }
    }

    /// Runs into a hold for `reason` before anything is emitted.
    async fn holds_for(&self, reason: &str) -> anyhow::Error {
        let (seen, error) = self.run_until("never").await;
        let error = error.expect("the run fails");
        assert_eq!(seen, [""; 0], "{error:#}");
        let Some(hold) = error.downcast_ref::<BlockHold>() else {
            panic!("not a hold: {error:#}");
        };
        assert_eq!(hold.reason, reason, "{error:#}");
        assert_eq!(*self.holds.0.lock().unwrap(), [reason]);
        self.holds.0.lock().unwrap().clear();
        error
    }
}

fn status(event_index: u8) -> Vec<u8> {
    let mut record = captured_applied_status_record();
    record[6] = event_index;
    record[7..39].copy_from_slice(&hex_32(RESPOND_TX_HASH));
    encode_status_records(&[record])
}

/// A block with the captured response, encoded for the runtime of `metadata`.
fn response(metadata: &[u8]) -> Contents {
    let metadata = subxt::Metadata::decode_all(&mut &metadata[..]).unwrap();
    Contents {
        extrinsics: fallible_block_body(metadata, RESPOND_TX, FixtureTimestamp::Set).unwrap(),
        events: Some(status(2)),
        ..Default::default()
    }
}

/// Genesis, an empty block, the response in block 2 and two empty blocks.
fn traffic_chain() -> TestChain {
    let mut chain = TestChain::new(VOTERS);
    chain.push_empty(1);
    chain.push(response(CAPTURED_METADATA));
    chain.push_empty(2);
    chain
}

#[tokio::test]
async fn an_honest_node_is_followed_from_genesis() {
    let node = TestNode::start(traffic_chain()).await;
    let harness = Harness::new(&node, 0, 1).await;
    harness
        .emits(&["response", "block 2", "block 3", "block 4", "caught up"])
        .await;
    assert!(harness.holds.0.lock().unwrap().is_empty());
}

/// Each lie holds the block with its reason: no event leaves the indexer and the height
/// stays. Once the node answers honestly the next run emits everything, so a lie costs a
/// delay and no request.
#[tokio::test]
async fn a_lying_node_is_held_and_costs_no_event() {
    type Tell = fn(&TestNode);
    fn lie_about_block_2(node: &TestNode, lie: fn(&TestChain, Value) -> Value) {
        node.lie(BLOCK, move |chain, params, answer| {
            if params[0] != json!(chain.hash(2)) {
                return answer;
            }
            lie(chain, answer)
        })
    }

    let lies: &[(&str, &str, Tell)] = &[
        ("another block's header", "header-mismatch", |node| {
            lie_about_block_2(node, |chain, mut answer| {
                answer["block"]["header"] = json!(chain.blocks[3].header);
                answer
            })
        }),
        ("another valid block", "header-mismatch", |node| {
            lie_about_block_2(node, |chain, mut answer| {
                answer["block"]["header"] = json!(chain.blocks[3].header);
                answer["block"]["extrinsics"] = json!([]);
                answer
            })
        }),
        ("a made-up header", "header-mismatch", |node| {
            lie_about_block_2(node, |chain, mut answer| {
                let mut header = chain.blocks[2].header.clone();
                header.extrinsics_root = chain.blocks[1].header.extrinsics_root;
                answer["block"]["header"] = json!(header);
                answer["block"]["extrinsics"] = json!([]);
                answer
            })
        }),
        ("an altered call", "body-mismatch", |node| {
            lie_about_block_2(node, |_, mut answer| {
                let call = answer["block"]["extrinsics"][4].as_str().unwrap();
                let last = if call.ends_with('0') { "1" } else { "0" };
                answer["block"]["extrinsics"][4] =
                    json!(format!("{}{last}", &call[..call.len() - 1]));
                answer
            })
        }),
        ("a body without the call", "body-mismatch", |node| {
            lie_about_block_2(node, |_, mut answer| {
                let extrinsics = answer["block"]["extrinsics"].as_array_mut().unwrap();
                extrinsics.remove(4);
                answer
            })
        }),
        ("an empty body", "body-mismatch", |node| {
            lie_about_block_2(node, |_, mut answer| {
                answer["block"]["extrinsics"] = json!([]);
                answer
            })
        }),
        (
            "another status in the events",
            "state-proof-invalid",
            |node| {
                node.lie(STATE, |chain, params, answer| {
                    if params[1] != json!(chain.hash(2)) {
                        return answer;
                    }
                    let mut state = chain.blocks[2].state.clone();
                    state.insert(storage_key("System", "Events"), status(PARTIAL_SUCCESS));
                    json!({ "at": params[1], "proof": hex_list(&state_nodes(&state).1) })
                })
            },
        ),
        (
            "the events of another block",
            "state-proof-invalid",
            |node| {
                node.lie(STATE, |chain, params, answer| {
                    if params[1] != json!(chain.hash(2)) {
                        return answer;
                    }
                    json!({ "at": params[1], "proof": hex_list(&chain.blocks[1].state_proof()) })
                })
            },
        ),
        ("no state proof", "state-proof-invalid", |node| {
            node.lie(STATE, |chain, params, answer| {
                if params[1] != json!(chain.hash(2)) {
                    return answer;
                }
                json!({ "at": params[1], "proof": [] })
            })
        }),
        ("a trimmed state proof", "state-proof-invalid", |node| {
            node.lie(STATE, |chain, params, mut answer| {
                if params[1] == json!(chain.hash(2)) {
                    // The events' own node, found by the transaction they name.
                    let nodes = answer["proof"].as_array_mut().unwrap();
                    nodes.retain(|node| !node.as_str().unwrap().contains(RESPOND_TX_HASH));
                }
                answer
            })
        }),
        (
            "runtime code with another call",
            "state-proof-invalid",
            |node| {
                node.lie(STATE, |chain, params, answer| {
                    if params[1] != json!(chain.hash(1)) {
                        return answer;
                    }
                    let mut state = chain.blocks[1].state.clone();
                    let code = runtime_code(&metadata_of(CAPTURED_SPEC, 99));
                    state.insert(b":code".to_vec(), code);
                    json!({ "at": params[1], "proof": hex_list(&state_nodes(&state).1) })
                })
            },
        ),
        ("another parent for the code", "header-mismatch", |node| {
            node.lie(HEADER, |chain, params, answer| {
                if params[0] != json!(chain.hash(1)) {
                    return answer;
                }
                json!(chain.blocks[3].header)
            })
        }),
        (
            "votes of its own authorities",
            "finality-proof-invalid",
            |node| {
                node.lie(FINALITY, |chain, params, _| {
                    let mut chain = chain.clone();
                    for block in &mut chain.blocks {
                        block.set.1 = ATTACKERS.to_vec();
                    }
                    json!(hex_of(
                        &chain.finality_proof(params[0].as_u64().unwrap() as usize, 4)
                    ))
                })
            },
        ),
        ("a chain of its own", "finality-proof-invalid", |node| {
            let mut own = TestChain::new(VOTERS);
            own.push(Contents {
                next_voters: Some(ATTACKERS.to_vec()),
                ..response(CAPTURED_METADATA)
            });
            own.push(response(CAPTURED_METADATA));
            for block in &mut own.blocks {
                block.set.1 = ATTACKERS.to_vec();
            }
            let proof = hex_of(&own.finality_proof(1, 2));
            node.lie(FINALITY, move |_, _, _| json!(proof));
            let head = own.hash(2);
            node.lie(HEAD, move |_, _, _| json!(head));
            let blocks = own.blocks;
            node.lie(BLOCK, move |_, _, _| {
                json!({ "block": {
                    "header": blocks[1].header,
                    "extrinsics": hex_list(&blocks[1].extrinsics),
                }, "justifications": null })
            });
        }),
        ("too few votes", "finality-proof-invalid", |node| {
            node.lie(FINALITY, |chain, _, _| {
                let mut justification = chain.justification(4);
                justification.commit.precommits.truncate(2);
                json!(hex_of(&encode_proof(&justification, &chain.headers(2..=4))))
            })
        }),
        ("no finality proof", "finality-proof-missing", |node| {
            node.lie(FINALITY, |_, _, _| Value::Null)
        }),
        (
            "a trimmed finality proof",
            "finality-proof-malformed",
            |node| {
                node.lie(FINALITY, |_, _, answer| {
                    let proof = answer.as_str().unwrap();
                    json!(proof[..proof.len() - 2])
                })
            },
        ),
        (
            "a header missing from the proof",
            "finality-proof-malformed",
            |node| {
                node.lie(FINALITY, |chain, _, _| {
                    let headers = [chain.headers(2..=2), chain.headers(4..=4)].concat();
                    json!(hex_of(&encode_proof(&chain.justification(4), &headers)))
                })
            },
        ),
        (
            "other authorities at the trusted block",
            "state-proof-invalid",
            |node| {
                node.lie(STATE, |_, params, _| {
                json!({ "at": params[1], "proof": hex_list(&TestChain::new(ATTACKERS).blocks[0].state_proof()) })
            })
            },
        ),
        ("another trusted block", "header-mismatch", |node| {
            node.lie(HEADER, |_, _, _| {
                json!(TestChain::new(ATTACKERS).blocks[0].header)
            })
        }),
        ("no trusted block", "trusted-block-missing", |node| {
            node.lie(HEADER, |_, _, _| Value::Null)
        }),
    ];
    for (lie, reason, tell) in lies {
        println!("the node serves {lie}");
        let node = TestNode::start(traffic_chain()).await;
        let harness = Harness::new(&node, 0, 1).await;
        tell(&node);
        // Twice, as the supervisor restarts it: the second run is held the same way.
        harness.holds_for(reason).await;
        harness.holds_for(reason).await;

        node.be_honest();
        harness
            .emits(&["response", "block 2", "block 3", "block 4", "caught up"])
            .await;
    }
}

/// The head the RPC names moves on, and the proof it serves is an older block's.
#[tokio::test]
async fn an_old_justification_does_not_cover_a_new_head() {
    let node = TestNode::start(traffic_chain()).await;
    let harness = Harness::new(&node, 1, 1).await;
    node.lie(FINALITY, |chain, _, _| {
        json!(hex_of(&chain.proof_between(1, 1)))
    });
    harness.holds_for("finality-proof-stale").await;
    node.be_honest();
    harness
        .emits(&["response", "block 2", "block 3", "block 4", "caught up"])
        .await;
}

/// The events up to `last`, which a few runs reach while the chain grows. Which heads they
/// catch up to depends on the answers, so that is left out.
async fn seen_within_some_runs(node: &TestNode, harness: &Harness, last: &str) -> Vec<String> {
    let mut seen = Vec::new();
    for _ in 0..4 {
        seen.extend(harness.run_until(last).await.0);
        if let Some(at) = seen.iter().position(|event| event == last) {
            seen.truncate(at + 1);
            break;
        }
        node.update(|chain| chain.push_empty(1));
    }
    seen.retain(|event| event != "caught up");
    seen
}

/// Two nodes behind one endpoint that answer in turn, one of them with nonsense or without
/// the newer blocks, delay the indexer and do not stop it, whichever calls reach that one.
#[tokio::test]
async fn every_second_answer_wrong_is_no_standstill() {
    let long = long_sets();
    // The proof of a whole set does not fit, so the reader goes header by header.
    let cap = long.proof_between(1, 17).len();
    let chains = [
        (many_sets(), usize::MAX, events_of_many_sets(2)),
        (long, cap, events_of_long_sets()),
    ];
    let cases = [(0, false), (1, false), (0, true), (1, true)];
    let cases = cases.map(|(bad, lags)| chains.clone().map(|chain| (bad, lags, chain)));
    for (bad, lags, (chain, cap, mut events)) in cases.into_iter().flatten() {
        let node = TestNode::start(chain).await;
        node.cap_proofs(cap);
        let harness = Harness::new(&node, 0, 1).await;
        let calls = Arc::new(AtomicU64::new(0));
        for method in [HEAD, HEADER, BLOCK, FINALITY, STATE] {
            let calls = calls.clone();
            node.lie(method, move |chain, _, answer| {
                if calls.fetch_add(1, Ordering::SeqCst) % 2 != bad {
                    return answer;
                }
                match method {
                    HEAD if lags => json!(chain.hash(3)),
                    HEADER | BLOCK if lags => Value::Null,
                    FINALITY | STATE if lags => answer,
                    FINALITY if cap < usize::MAX => {
                        json!({ "error": { "code": -32008, "message": "Response is too big" } })
                    }
                    HEAD => json!(BlockHash::from_bytes([9; 32]).to_string()),
                    HEADER => json!(chain.blocks[5].header),
                    BLOCK => json!({
                        "block": { "header": chain.blocks[5].header, "extrinsics": [] },
                        "justifications": null,
                    }),
                    FINALITY => json!("0x00"),
                    _ => json!({ "at": chain.hash(0), "proof": [] }),
                }
            });
        }
        // After the last block comes only that the run caught up.
        let last = events[events.len() - 2].clone();
        let seen = seen_within_some_runs(&node, &harness, &last).await;
        events.pop();
        assert_eq!(seen, events, "{bad} {lags} {cap}");
    }
}

/// `chain` with another state root in block 2, so other hashes from there on.
fn forked(chain: &TestChain) -> TestChain {
    let mut fork = chain.clone();
    fork.blocks[2].header.state_root = Default::default();
    for number in 3..fork.blocks.len() {
        fork.blocks[number].header.parent_hash = fork.hash(number - 1);
    }
    fork
}

/// The same with a second node on another chain of the same authorities, which parted from
/// this one before the trusted block. Its proofs all verify, and do not lead to the blocks
/// verified here from either side.
#[tokio::test]
async fn every_second_answer_from_another_chain_is_no_standstill() {
    for (root, processed) in [(9, 1), (9, 7), (5, 5)] {
        for bad in [0, 1] {
            let fork = forked(&many_sets());
            let node = TestNode::start(many_sets()).await;
            let harness = Harness::new(&node, root, processed).await;
            let calls = Arc::new(AtomicU64::new(0));
            for method in [HEAD, HEADER, BLOCK, FINALITY] {
                let (fork, calls) = (fork.clone(), calls.clone());
                node.lie(method, move |_, params, answer| {
                    if calls.fetch_add(1, Ordering::SeqCst) % 2 != bad {
                        return answer;
                    }
                    let mut blocks = fork.blocks.iter();
                    let block = blocks.find(|block| json!(block.hash()) == params[0]);
                    match method {
                        HEAD => json!(fork.hash(12)),
                        HEADER => json!(block.map(|block| &block.header)),
                        BLOCK => json!(block.map(|block| json!({
                            "block": {
                                "header": block.header,
                                "extrinsics": hex_list(&block.extrinsics),
                            },
                            "justifications": null,
                        }))),
                        _ => {
                            let first = params[0].as_u64().unwrap() as usize;
                            json!(hex_of(&fork.finality_proof(first, 12)))
                        }
                    }
                });
            }
            let seen = seen_within_some_runs(&node, &harness, "block 12").await;
            let mut events = events_of_many_sets(processed + 1);
            events.pop();
            assert_eq!(seen, events, "{root} {processed} {bad}");
        }
    }
}

/// A head that goes back, as a lagging node behind a load balancer names one, is no news
/// and no fault; neither is asking for a proof again.
#[tokio::test]
async fn a_head_that_goes_back_is_ignored() {
    let node = TestNode::start(traffic_chain()).await;
    let harness = Harness::new(&node, 0, 1).await;
    harness
        .emits(&["response", "block 2", "block 3", "block 4", "caught up"])
        .await;

    let polls = Arc::new(AtomicU64::new(0));
    let counted = polls.clone();
    node.lie(HEAD, move |chain, _, _| {
        counted.fetch_add(1, Ordering::SeqCst);
        json!(chain.hash(1))
    });
    let waited = async {
        while polls.load(Ordering::SeqCst) < 5 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert!(!node.take_calls().contains(&FINALITY.to_owned()));
        node.update(|chain| chain.push(response(CAPTURED_METADATA)));
        node.be_honest();
    };
    node.take_calls();
    tokio::join!(harness.emits(&["caught up", "response", "block 5"]), waited);
}

/// A head the node knows nothing of does not hide that a proof could not be read.
#[tokio::test]
async fn a_failing_proof_beside_an_unknown_head_ends_the_run() {
    let node = TestNode::start(traffic_chain()).await;
    let harness = Harness::new(&node, 0, 1).await;
    node.lie(HEAD, |_, _, _| {
        json!(BlockHash::from_bytes([9; 32]).to_string())
    });
    node.lie(
        FINALITY,
        |_, _, _| json!({ "error": { "code": 1, "message": "no" } }),
    );
    let (seen, error) = harness.run_until("never").await;
    assert_eq!(seen, [""; 0]);
    assert!(error.unwrap().downcast_ref::<BlockHold>().is_none());
}

/// Only a head below the newest verified block is an old one. One as high is of another
/// chain when it is not that block.
#[tokio::test]
async fn another_head_as_high_as_the_verified_one_ends_the_run() {
    let node = TestNode::start(traffic_chain()).await;
    let harness = Harness::new(&node, 0, 1).await;
    harness
        .emits(&["response", "block 2", "block 3", "block 4", "caught up"])
        .await;
    let other = forked(&traffic_chain()).blocks[4].header.clone();
    let head = header_hash(&other);
    node.lie(HEAD, move |_, _, _| json!(head));
    node.lie(HEADER, move |_, params, answer| {
        if params[0] == json!(head) {
            return json!(other);
        }
        answer
    });
    let (seen, error) = harness.run_until("never").await;
    assert_eq!(seen, [""; 0]);
    assert!(error.is_some());
}

/// Naming an old head is no excuse for a proof that does not verify.
#[tokio::test]
async fn a_bad_proof_beside_an_old_head_is_held() {
    let node = TestNode::start(many_sets()).await;
    let harness = Harness::new(&node, 9, 9).await;
    node.lie(HEAD, |chain, _, _| json!(chain.hash(3)));
    node.lie(FINALITY, |_, _, _| json!("0x00"));
    harness.holds_for("finality-proof-malformed").await;
}

/// An RPC that fails is no liar: the run ends with its error and no hold.
#[tokio::test]
async fn a_failing_read_is_not_a_hold() {
    for method in [HEADER, STATE, HEAD, FINALITY] {
        let node = TestNode::start(traffic_chain()).await;
        let harness = Harness::new(&node, 0, 1).await;
        node.refuse(method, &[500; 2]);
        let (seen, error) = harness.run_until("never").await;
        assert_eq!(seen, [""; 0], "{method}");
        let error = error.expect("the retries run out");
        assert!(error.downcast_ref::<BlockHold>().is_none(), "{error:#}");
        assert!(harness.holds.0.lock().unwrap().is_empty());
        harness
            .emits(&["response", "block 2", "block 3", "block 4", "caught up"])
            .await;
    }
}

/// An authority change that cannot be followed holds the chain, whichever block has it.
#[tokio::test]
async fn an_unsupported_authority_change_holds_the_chain() {
    for (log, reason) in [
        (
            ConsensusLog::ForcedChange(0, change_to(ATTACKERS, 0)),
            "authority-change-forced",
        ),
        (
            ConsensusLog::ScheduledChange(change_to(ATTACKERS, 2)),
            "authority-change-delayed",
        ),
        (ConsensusLog::Pause(0), "authority-set-paused"),
    ] {
        let mut chain = TestChain::new(VOTERS);
        chain.push_empty(1);
        chain.push(Contents {
            logs: vec![grandpa_log(log)],
            ..Default::default()
        });
        chain.push_empty(1);
        let node = TestNode::start(chain).await;
        // Block 2 is within the first proof, or its first block, whose header it lacks.
        for trusted in [0, 1] {
            let harness = Harness::new(&node, trusted, 1).await;
            harness.holds_for(reason).await;
        }
    }
}

/// Four sets of three blocks, whose members come, go and change weight, with a response
/// in the second block of each.
fn many_sets() -> TestChain {
    let sets: [&[Voter]; 4] = [
        &[(1, 1), (2, 1), (3, 1), (4, 1)],
        &[(3, 1), (4, 1), (5, 1), (6, 1), (7, 1)],
        &[(7, 5), (8, 1)],
        &[(9, 1)],
    ];
    let mut chain = TestChain::new(sets[0]);
    for next in 1..=4 {
        chain.push_empty(1);
        chain.push(response(CAPTURED_METADATA));
        chain.push(Contents {
            next_voters: sets.get(next).map(|voters| voters.to_vec()),
            ..Default::default()
        });
    }
    chain
}

fn events_of_many_sets(first: u64) -> Vec<String> {
    let mut events: Vec<_> = (first..=12)
        .flat_map(|number| {
            let response = (number % 3 == 2).then(|| "response".to_owned());
            response.into_iter().chain([format!("block {number}")])
        })
        .collect();
    events.push("caught up".to_owned());
    events
}

fn refs(events: &[String]) -> Vec<&str> {
    events.iter().map(String::as_str).collect()
}

fn count(calls: &[String], method: &str) -> usize {
    calls.iter().filter(|call| *call == method).count()
}

/// A catchup over several sets asks one finality proof per set and one read per block,
/// and reads the first block of each set while following them, which only the last keeps.
#[tokio::test]
async fn a_catchup_follows_every_change_of_authorities() {
    let node = TestNode::start(many_sets()).await;
    let harness = Harness::new(&node, 0, 1).await;
    harness.emits(&refs(&events_of_many_sets(2))).await;
    let calls = node.take_calls();
    assert_eq!(count(&calls, FINALITY), 4);
    assert_eq!(count(&calls, BLOCK), 11 + 3);
    // The trusted block's authorities, four responses, and the runtime once.
    assert_eq!(count(&calls, STATE), 6);
    assert_eq!(count(&calls, HEADER), 2);
}

/// A state that proves to lack what every Midnight block has, or to hold it in another
/// form, gives no reader to go on with.
#[tokio::test]
async fn a_state_without_a_needed_entry_is_held() {
    for (block, key, held, detail) in [
        (
            0,
            storage_key("Grandpa", "Authorities"),
            None,
            "has no authorities",
        ),
        (
            0,
            storage_key("Grandpa", "Authorities"),
            Some(vec![4, 1]),
            "the GRANDPA authorities",
        ),
        (
            2,
            storage_key("System", "LastRuntimeUpgrade"),
            None,
            "names no runtime",
        ),
    ] {
        let mut chain = TestChain::new(VOTERS);
        chain.push_empty(1);
        chain.push(response(CAPTURED_METADATA));
        chain.blocks[block].state.remove(&key);
        let undecodable = held.is_some();
        chain.blocks[block]
            .state
            .extend(held.map(|value| (key, value)));
        for number in block..chain.blocks.len() {
            if number == block {
                let root = state_nodes(&chain.blocks[number].state).0;
                chain.blocks[number].header.state_root = root;
            } else {
                chain.blocks[number].header.parent_hash = chain.hash(number - 1);
            }
        }
        let node = TestNode::start(chain).await;
        let harness = Harness::new(&node, 0, 1).await;
        let error = harness.holds_for("state-proof-invalid").await;
        assert!(format!("{error:#}").contains(detail), "{error:#}");
        let sourced = error.chain().any(|cause| cause.is::<DecodeError>());
        assert_eq!(sourced, undecodable, "{error:#}");
    }
}

/// An old set cannot finalize blocks after it handed over, even with all its votes.
#[tokio::test]
async fn a_former_set_finalizes_nothing() {
    let node = TestNode::start(many_sets()).await;
    let harness = Harness::new(&node, 0, 1).await;
    node.lie(FINALITY, |chain, params, answer| {
        if params[0].as_u64() < Some(4) {
            return answer;
        }
        let mut chain = chain.clone();
        chain.blocks[4].set = (1, VOTERS.to_vec());
        json!(hex_of(&chain.proof_between(4, 4)))
    });
    let (seen, error) = harness.run_until("never").await;
    let error = error.expect("the run fails");
    assert_eq!(seen, [""; 0]);
    let hold = error.downcast_ref::<BlockHold>().unwrap();
    assert_eq!((hold.reason, hold.height), ("finality-proof-invalid", 4));
}

/// GRANDPA votes name no chain. The same authorities, as set 0 of another network, sign its
/// blocks with votes that also verify here; the chain they belong to must be this one.
/// Nothing of the other chain is kept, in memory or in the store, so an honest node is
/// followed again at once.
#[tokio::test]
async fn votes_of_the_same_authorities_for_another_chain_are_refused() {
    let mut other = TestChain::new(VOTERS);
    other.blocks[0].header.state_root = [5; 32].into();
    other.push(response(CAPTURED_METADATA));
    other.push_empty(2);
    for (processed, trusted, last) in [(0, 0, 3), (1, 0, 3), (0, 0, 1)] {
        let node = TestNode::start(traffic_chain()).await;
        let store = Arc::new(MemoryStore::default());
        let harness = Harness::new(&node, trusted, processed).await;
        let harness = harness.with_store(&store);
        let head = other.hash(last);
        node.lie(HEAD, move |_, _, _| json!(head));
        let proof = hex_of(&other.finality_proof(1, last));
        node.lie(FINALITY, move |_, _, _| json!(proof));
        let blocks = other.blocks.clone();
        node.lie(BLOCK, move |_, params, _| {
            let block = blocks.iter().find(|block| json!(block.hash()) == params[0]);
            json!(block.map(|block| json!({
                "block": { "header": block.header, "extrinsics": hex_list(&block.extrinsics) },
                "justifications": null,
            })))
        });
        harness.holds_for("header-mismatch").await;
        assert!(store.kept.lock().unwrap().is_none());

        node.be_honest();
        let restarted = Harness::new(&node, trusted, processed).await;
        for harness in [harness, restarted.with_store(&store)] {
            let (seen, error) = harness.run_until("caught up").await;
            assert!(error.is_none(), "{error:?}");
            assert_eq!(seen.contains(&"response".to_owned()), processed > 0);
        }
    }
}

/// Waits for the second poll, which a run only makes once it is caught up.
async fn until_caught_up(node: &TestNode) {
    let mut polls = 0;
    while polls < 2 {
        tokio::time::sleep(Duration::from_millis(5)).await;
        polls += count(&node.take_calls(), HEAD);
    }
}

/// A run held at the first block after a fresh start does not start further on.
#[tokio::test]
async fn a_fresh_node_does_not_skip_the_block_it_was_held_at() {
    let node = TestNode::start(traffic_chain()).await;
    let harness = Harness::new(&node, 0, 0).await;
    let traffic = async {
        until_caught_up(&node).await;
        node.lie(BLOCK, |_, _, mut answer| {
            answer["block"]["extrinsics"] = json!([]);
            answer
        });
        node.update(|chain| chain.push(response(CAPTURED_METADATA)));
    };
    let recorder = EventRecorder::default();
    // Keep a second scoped dispatch registered so callsites first reached by a
    // parallel test register against the live dispatches, not that thread's default.
    let registration = tracing::subscriber::set_default(tracing_subscriber::registry());
    let capture =
        tracing::subscriber::set_default(tracing_subscriber::registry().with(recorder.clone()));
    let ((seen, error), ()) = tokio::join!(harness.run_until("never"), traffic);
    drop(capture);
    drop(registration);
    assert_eq!(seen, ["caught up"]);
    // Finality was checked up to the block whose body is wrong.
    let recorded = recorder.snapshot();
    let held = recorded
        .iter()
        .find(|line| {
            line.get("reason")
                .is_some_and(|reason| reason == "\"body-mismatch\"")
        })
        .unwrap();
    assert_eq!(held["height"], "5");
    assert_eq!(held["verified_height"], "5");
    assert_eq!(
        held["block_hash"],
        format!("{:?}", node.block(5).hash.to_string())
    );
    let error = error.expect("the run is held");
    assert_eq!(
        error.downcast_ref::<BlockHold>().unwrap().reason,
        "body-mismatch"
    );
    node.update(|chain| chain.push_empty(2));
    node.be_honest();
    harness
        .emits(&["response", "block 5", "block 6", "block 7", "caught up"])
        .await;
}

/// Nor does one that started at genesis, on a chain too young to prove its first blocks.
#[tokio::test]
async fn a_node_started_at_genesis_waits_for_the_first_proof() {
    let node = TestNode::start(TestChain::new(VOTERS)).await;
    let harness = Harness::new(&node, 0, 0).await;
    let traffic = async {
        until_caught_up(&node).await;
        node.lie(FINALITY, |_, _, _| Value::Null);
        node.update(|chain| chain.push(response(CAPTURED_METADATA)));
    };
    let ((seen, error), ()) = tokio::join!(harness.run_until("never"), traffic);
    assert_eq!(seen, ["caught up"]);
    let error = error.expect("the run is held");
    assert_eq!(
        error.downcast_ref::<BlockHold>().unwrap().reason,
        "finality-proof-missing"
    );
    node.update(|chain| chain.push_empty(1));
    node.be_honest();
    harness
        .emits(&["response", "block 1", "block 2", "caught up"])
        .await;
}

/// A reset to block 1 leaves height 0 processed, which is not a fresh start.
#[tokio::test]
async fn a_reset_to_block_1_catches_up_from_there() {
    let node = TestNode::start(traffic_chain()).await;
    let harness = Harness::new(&node, 0, 0).await;
    let more = async {
        until_caught_up(&node).await;
        node.update(|chain| chain.push(response(CAPTURED_METADATA)));
    };
    tokio::join!(harness.emits(&["caught up", "response", "block 5"]), more);
    harness.height.set_processed_block(Chain::Midnight, 0).await;
    harness
        .emits(&[
            "block 1",
            "response",
            "block 2",
            "block 3",
            "block 4",
            "response",
            "block 5",
            "caught up",
        ])
        .await;
}

/// With nothing processed yet the indexer starts at the head it verified.
#[tokio::test]
async fn a_fresh_node_starts_at_the_verified_head() {
    let node = TestNode::start(many_sets()).await;
    let harness = Harness::new(&node, 0, 0).await;
    let more = async {
        until_caught_up(&node).await;
        node.update(|chain| chain.push(response(CAPTURED_METADATA)));
    };
    tokio::join!(harness.emits(&["caught up", "response", "block 13"]), more);
}

/// Blocks at or below the trusted one are ancestors of it, so they are processed too.
#[tokio::test]
async fn blocks_below_the_trusted_one_are_linked_to_it() {
    for (trusted, processed) in [(9, 1), (6, 5), (7, 5), (12, 2), (2, 1)] {
        let node = TestNode::start(many_sets()).await;
        let harness = Harness::new(&node, trusted, processed).await;
        harness
            .emits(&refs(&events_of_many_sets(processed + 1)))
            .await;
    }
}

/// Two sets of forty blocks, each with a response in its middle.
fn long_sets() -> TestChain {
    let mut chain = TestChain::new(VOTERS);
    for _ in 0..2 {
        chain.push_empty(20);
        chain.push(response(CAPTURED_METADATA));
        chain.push_empty(18);
        chain.push(Contents {
            next_voters: Some(VOTERS.to_vec()),
            ..Default::default()
        });
    }
    chain
}

fn events_of_long_sets() -> Vec<String> {
    let mut events: Vec<_> = (2..=80).map(|number| format!("block {number}")).collect();
    events.insert(60 - 1, "response".to_owned());
    events.insert(21 - 2, "response".to_owned());
    events.push("caught up".to_owned());
    events
}

/// A set whose headers do not fit one proof is read header by header, up from the verified
/// tip and down from the verified block, and gives the same events.
#[tokio::test]
async fn a_set_too_large_for_one_proof_is_followed() {
    let chain = long_sets();
    let events = events_of_long_sets();
    // Room for the headers between two blocks that are asked for, and for twice as many.
    for others in [15, 30] {
        let cap = chain.proof_between(1, 1 + others).len();
        for root in [0, 80, 50] {
            let node = TestNode::start(chain.clone()).await;
            node.cap_proofs(cap);
            let harness = Harness::new(&node, root, 1).await;
            harness.emits(&refs(&events)).await;
            let calls = node.take_calls();
            assert!(count(&calls, HEADER) >= 9, "{others} {root}");
        }
    }
}

/// The same in a set that has not ended, whose head can lie anywhere between two proofs. The
/// node has newer blocks, and no proof for them.
#[tokio::test]
async fn an_open_set_too_large_for_one_proof_is_followed_to_the_head() {
    for head in [17, 18, 32, 33, 34, 37] {
        let mut chain = TestChain::new(VOTERS);
        chain.push_empty(head + 3);
        let cap = chain.proof_between(1, 16).len();
        let node = TestNode::start(chain).await;
        node.cap_proofs(cap);
        node.finalize(head);
        let harness = Harness::new(&node, 0, 1).await;
        let blocks = (2..=head).map(|number| format!("block {number}"));
        let events: Vec<_> = blocks.chain(["caught up".to_owned()]).collect();
        harness.emits(&refs(&events)).await;
    }
}

/// Of two nodes that answer in turn, one calls every proof too large. The other has them
/// all, whatever the length of the set makes of who is asked when.
#[tokio::test]
async fn every_second_proof_too_large_is_no_standstill() {
    for (length, bad) in [1, 2, 3, 4, 15, 16, 17, 18, 40]
        .map(|length| [(length, 0), (length, 1)])
        .concat()
    {
        let mut chain = TestChain::new(VOTERS);
        for _ in 0..2 {
            chain.push_empty(length - 1);
            chain.push(Contents {
                next_voters: Some(VOTERS.to_vec()),
                ..Default::default()
            });
        }
        chain.push_empty(1);
        let last = chain.blocks.len() - 1;
        let node = TestNode::start(chain).await;
        let harness = Harness::new(&node, 0, 1).await;
        let calls = Arc::new(AtomicU64::new(0));
        for method in [HEAD, HEADER, BLOCK, FINALITY, STATE] {
            let calls = calls.clone();
            node.lie(method, move |_, _, answer| {
                if calls.fetch_add(1, Ordering::SeqCst) % 2 == bad && method == FINALITY {
                    return json!({ "error": { "code": -32008, "message": "Response is too big" } });
                }
                answer
            });
        }
        let (seen, error) = harness.run_until(&format!("block {last}")).await;
        assert!(error.is_none(), "{length} {bad}: {:#}", error.unwrap());
        let blocks = seen.iter().filter(|event| event.starts_with("block"));
        assert_eq!(blocks.count(), last - 1, "{length} {bad}: {seen:?}");
    }
}

/// As many headers as fit a run's time are read below the first proof that is small enough.
#[tokio::test]
async fn the_longest_set_of_too_large_proofs_is_followed() {
    for (length, last) in [(480, Some("block 480")), (500, None)] {
        let mut chain = TestChain::new(VOTERS);
        chain.push_empty(length);
        let cap = chain.proof_between(length - 15, length).len();
        let node = TestNode::start(chain).await;
        node.cap_proofs(cap);
        let harness = Harness::new(&node, 0, length as u64 - 1).await;
        match last {
            Some(last) => harness.emits(&[last, "caught up"]).await,
            None => {
                harness.holds_for("finality-proof-too-large").await;
            }
        }
    }
}

/// The last proof of a set can be too large by itself, as a peer can pad it. Those of the
/// next set do not change the reason.
#[tokio::test]
async fn a_set_that_ends_with_too_large_a_proof_is_held() {
    for (length, after) in [(3, 5), (3, 20), (12, 40), (40, 40)] {
        let mut chain = TestChain::new(VOTERS);
        chain.push_empty(length - 1);
        chain.push(Contents {
            next_voters: Some(ATTACKERS.to_vec()),
            ..Default::default()
        });
        chain.push_empty(after);
        let node = TestNode::start(chain).await;
        node.lie(FINALITY, move |_, params, answer| {
            if params[0].as_u64() <= Some(length as u64) {
                return json!({ "error": { "code": -32008, "message": "Response is too big" } });
            }
            answer
        });
        let harness = Harness::new(&node, 0, 1).await;
        harness.holds_for("finality-proof-too-large").await;
    }
}

/// Of two nodes that answer in turn, one finds the proof too large and the other sends
/// nonsense. A proof that is small enough is still looked for.
#[tokio::test]
async fn a_bad_answer_does_not_hide_that_a_proof_is_too_large() {
    let chain = long_sets();
    let cap = chain.proof_between(1, 17).len();
    for bad in [0, 1] {
        let node = TestNode::start(chain.clone()).await;
        node.cap_proofs(cap);
        let harness = Harness::new(&node, 0, 1).await;
        let calls = AtomicU64::new(0);
        node.lie(FINALITY, move |_, _, answer| {
            if calls.fetch_add(1, Ordering::SeqCst) % 2 == bad {
                return json!("0x00");
            }
            answer
        });
        harness.emits(&refs(&events_of_long_sets())).await;
    }
}

/// A header read alone below a verified block must be the one its child names.
#[tokio::test]
async fn a_lie_in_a_single_header_below_is_held() {
    let chain = long_sets();
    let alone = chain.finality_proof(40, 40).len();
    let node = TestNode::start(chain).await;
    node.cap_proofs(alone);
    let harness = Harness::new(&node, 80, 60).await;
    node.lie(HEADER, |chain, params, mut answer| {
        if params[0] == json!(chain.hash(70)) {
            answer["parentHash"] = json!(hex_of(&[9; 32]));
        }
        answer
    });
    harness.holds_for("header-mismatch").await;
    node.be_honest();
    harness.emits(&["response", "block 61"]).await;
}

/// A change that is not supported is also seen in headers read one at a time.
#[tokio::test]
async fn an_unsupported_change_among_single_headers_holds() {
    for (log, reason) in [
        (
            ConsensusLog::ForcedChange(0, change_to(ATTACKERS, 0)),
            "authority-change-forced",
        ),
        (
            ConsensusLog::ScheduledChange(change_to(ATTACKERS, 2)),
            "authority-change-delayed",
        ),
        (ConsensusLog::Pause(0), "authority-set-paused"),
    ] {
        let mut chain = TestChain::new(VOTERS);
        chain.push_empty(4);
        chain.push(Contents {
            logs: vec![grandpa_log(log)],
            ..Default::default()
        });
        chain.push_empty(30);
        // Room for the proof of the block with the change, but not of the first one.
        let cap = chain.proof_between(5, 35).len();
        let node = TestNode::start(chain).await;
        node.cap_proofs(cap);
        let harness = Harness::new(&node, 0, 1).await;
        harness.holds_for(reason).await;
    }
}

/// The head can move while the headers up to it are read, and its proof grow over the cap.
/// The node has newer blocks, which are not final.
#[tokio::test]
async fn a_head_that_moves_during_the_walk_is_no_end() {
    let mut chain = TestChain::new(VOTERS);
    chain.push_empty(60);
    let cap = chain.proof_between(1, 16).len();
    for (named, last) in [(20, 24), (17, 32), (33, 36)] {
        let node = TestNode::start(chain.clone()).await;
        node.cap_proofs(cap);
        node.finalize(last);
        let harness = Harness::new(&node, 0, 1).await;
        // The head of some blocks ago, as it was when the run asked for it.
        node.lie(HEAD, move |chain, _, _| json!(chain.hash(named)));
        let (seen, error) = harness.run_until(&format!("block {named}")).await;
        assert!(error.is_none(), "{named} {last}: {:#}", error.unwrap());
        assert_eq!(seen.len(), named - 1, "{named} {last}: {seen:?}");
    }
}

/// An RPC that calls every proof too large is held after a bounded number of questions,
/// however long or short the set is, and has not ended.
#[tokio::test]
async fn a_lie_about_the_size_of_a_proof_is_held() {
    for length in [1, 2, 16, 17, 40, 600] {
        let mut chain = TestChain::new(VOTERS);
        chain.push_empty(length + 3);
        let node = TestNode::start(chain).await;
        node.finalize(length);
        node.cap_proofs(0);
        let harness = Harness::new(&node, 0, 0).await;
        harness.holds_for("finality-proof-too-large").await;
        let calls = node.take_calls();
        assert!(count(&calls, FINALITY) <= 2 * 480 / 16);
        // Nothing vouches for a header before a proof does.
        assert!(count(&calls, HEADER) <= 6, "{calls:?}");
    }
}

/// A long gap is linked down in parts, by proofs or by single headers, and the blocks on
/// either side of where two parts meet follow each other.
#[tokio::test]
async fn a_long_gap_is_linked_in_parts() {
    let mut chain = TestChain::new(VOTERS);
    for _ in 0..4 {
        chain.push_empty(299);
        chain.push(Contents {
            next_voters: Some(VOTERS.to_vec()),
            ..Default::default()
        });
    }
    let few_headers = chain.proof_between(1, 40).len();
    for (trusted, parts_meet_at, cap) in [(1200, 1200 - 1024, usize::MAX), (590, 334, few_headers)]
    {
        let node = TestNode::start(chain.clone()).await;
        node.cap_proofs(cap);
        let harness = Harness::new(&node, trusted, parts_meet_at - 4).await;
        let last = format!("block {}", parts_meet_at + 4);
        let (seen, error) = harness.run_until(&last).await;
        assert!(error.is_none(), "{:#}", error.unwrap());
        let blocks = parts_meet_at - 3..=parts_meet_at + 4;
        let expected: Vec<_> = blocks.map(|number| format!("block {number}")).collect();
        assert_eq!(seen, expected);
    }
}

/// What was linked of a long gap is kept when the run ends before the rest.
#[tokio::test]
async fn a_long_gap_is_not_started_over() {
    let mut chain = TestChain::new(VOTERS);
    for _ in 0..11 {
        chain.push_empty(99);
        chain.push(Contents {
            next_voters: Some(VOTERS.to_vec()),
            ..Default::default()
        });
    }
    chain.push_empty(50);
    let node = TestNode::start(chain).await;
    let harness = Harness::new(&node, 1150, 1).await;
    let fail = || json!({ "error": { "code": 1, "message": "no" } });
    node.lie(FINALITY, move |_, params, answer| {
        if params[0].as_u64().unwrap() < 50 {
            return fail();
        }
        answer
    });
    node.lie(HEADER, move |chain, params, answer| {
        if params[0] == json!(chain.hash(50)) {
            return fail();
        }
        answer
    });
    let (seen, error) = harness.run_until("never").await;
    assert_eq!(seen, [""; 0]);
    assert!(error.is_some());
    // Only the second part, below block 126, needed single headers.
    assert!(count(&node.take_calls(), HEADER) < 150);
    node.be_honest();
    let (seen, error) = harness.run_until("block 3").await;
    assert!(error.is_none(), "{:#}", error.unwrap());
    assert_eq!(seen, ["block 2", "block 3"]);
    // The twelve sets take a proof each, of which only the first was left.
    assert_eq!(count(&node.take_calls(), FINALITY), 1);
}

/// The same where the headers are read one at a time.
#[tokio::test]
async fn a_long_gap_of_single_headers_is_not_started_over() {
    let mut chain = TestChain::new(VOTERS);
    chain.push_empty(700);
    let alone = chain.proof_between(700, 700).len();
    let node = TestNode::start(chain).await;
    node.cap_proofs(alone);
    let harness = Harness::new(&node, 700, 1).await;
    node.lie(HEADER, |chain, params, answer| {
        if params[0] == json!(chain.hash(100)) {
            return json!({ "error": { "code": 1, "message": "no" } });
        }
        answer
    });
    let (seen, error) = harness.run_until("never").await;
    assert_eq!(seen, [""; 0]);
    assert!(error.is_some());
    node.be_honest();
    node.take_calls();
    let (seen, error) = harness.run_until("block 3").await;
    assert!(error.is_none(), "{:#}", error.unwrap());
    assert_eq!(seen, ["block 2", "block 3"]);
    // The first run read 600 of the 699 headers, and lost less than one part of them.
    assert!(count(&node.take_calls(), HEADER) <= 99 + 64);
}

/// The headers that link old blocks to a verified one come without votes to check. Proofs
/// of another chain are passed over, and a header of one is refused.
#[tokio::test]
async fn a_lie_below_the_verified_block_is_held() {
    /// The fork's proofs for blocks up to `last`; honest ones above.
    fn fork_proofs(node: &TestNode, last: u64) {
        node.lie(FINALITY, move |chain, params, answer| {
            let first = params[0].as_u64().unwrap();
            if first > last {
                return answer;
            }
            json!(hex_of(&forked(chain).finality_proof(first as usize, 12)))
        });
    }
    type Tell = fn(&TestNode, u64);
    let lies: [(&str, bool, Tell); 5] = [
        ("a fork with its headers", false, |node, trusted| {
            fork_proofs(node, trusted);
            node.lie(HEADER, |chain, params, answer| {
                let fork = forked(chain);
                let mut blocks = fork.blocks.iter();
                let block = blocks.find(|block| json!(block.hash()) == params[0]);
                block.map_or(answer, |block| json!(block.header))
            });
        }),
        ("a fork of the first set alone", false, |node, _| {
            fork_proofs(node, 1)
        }),
        ("no proof", false, |node, trusted| {
            node.lie(FINALITY, move |_, params, answer| {
                if params[0].as_u64() > Some(trusted) {
                    return answer;
                }
                Value::Null
            })
        }),
        ("an error for a proof", false, |node, trusted| {
            node.lie(FINALITY, move |_, params, answer| {
                if params[0].as_u64() > Some(trusted) {
                    return answer;
                }
                json!({ "error": { "code": 4, "message": "Block not covered by authority set changes" } })
            })
        }),
        ("another first header of the second set", true, |node, _| {
            node.lie(HEADER, |chain, params, answer| {
                if params[0] != json!(chain.hash(4)) {
                    return answer;
                }
                json!(forked(chain).blocks[4].header)
            })
        }),
    ];
    // The links end at the parent of the trusted block. Block 8 is inside a set and block 7
    // starts one, so each kind of link is made.
    for root in [9, 8] {
        for (lie, held, tell) in lies {
            println!("below block {root} the node serves {lie}");
            let node = TestNode::start(many_sets()).await;
            let harness = Harness::new(&node, root, 1).await;
            tell(&node, root as u64);
            if held {
                harness.holds_for("header-mismatch").await;
                node.be_honest();
            }
            harness.emits(&refs(&events_of_many_sets(2))).await;
        }
    }
}

/// A supervised restart goes on from what the last run verified, twice over.
#[tokio::test]
async fn a_restarted_run_keeps_its_verified_progress() {
    let node = TestNode::start(many_sets()).await;
    let harness = Harness::new(&node, 0, 1).await;
    harness.run_until("block 5").await;
    for first in [6, 9] {
        node.take_calls();
        let processed = harness
            .height
            .get_processed_block(Chain::Midnight)
            .await
            .unwrap();
        assert!(processed >= first - 1);
        harness.run_until(&format!("block {}", first + 2)).await;
        let calls = node.take_calls();
        assert_eq!(count(&calls, FINALITY), 0, "{calls:?}");
        assert_eq!(count(&calls, HEADER), 0, "{calls:?}");
    }
    // A height set back, as a checkpoint regression does, is served from memory too.
    harness.height.set_processed_block(Chain::Midnight, 1).await;
    node.take_calls();
    harness.emits(&refs(&events_of_many_sets(2))).await;
    assert_eq!(count(&node.take_calls(), FINALITY), 0);
}

/// The point is also stored inside a set, which can be the one a node follows for long.
#[tokio::test]
async fn a_point_inside_a_set_is_stored() {
    let node = TestNode::start(traffic_chain()).await;
    let store = Arc::new(MemoryStore::default());
    let harness = Harness::new(&node, 0, 3).await.with_store(&store);
    harness.emits(&["block 4", "caught up"]).await;
    let kept = store.kept.lock().unwrap().clone().expect("a stored point");
    let point = FinalizedPoint::decode_for(&kept, node.block(0).hash).unwrap();
    assert_eq!(point.unwrap().number, 4);
}

/// A new process goes on from the stored point: it reads neither the trusted block nor
/// the sets before the point, and links the unprocessed blocks below it.
#[tokio::test]
async fn a_new_process_resumes_from_the_stored_point() {
    let store = Arc::new(MemoryStore::default());
    let mut chain = many_sets();
    chain.blocks.truncate(8);
    let node = TestNode::start(chain).await;
    let first = Harness::new(&node, 0, 6).await.with_store(&store);
    first.emits(&["block 7", "caught up"]).await;

    // The first point is stored at once: the end of the first set, block 3.
    let kept = store.kept.lock().unwrap().clone().expect("a stored point");
    let trusted = node.block(0).hash;
    let point = FinalizedPoint::decode_for(&kept, trusted).unwrap().unwrap();
    assert_eq!((point.number, point.authorities.id), (3, 1));

    for processed in [2, 7] {
        *store.kept.lock().unwrap() = Some(kept.clone());
        // A new node, which no call of an earlier run can still reach.
        let node = TestNode::start(many_sets()).await;
        let second = Harness::new(&node, 0, processed).await.with_store(&store);
        second
            .emits(&refs(&events_of_many_sets(processed + 1)))
            .await;
        let calls = node.take_calls();
        // The three sets after the point; block 3's parent is stored with it.
        assert_eq!(count(&calls, FINALITY), 3, "{calls:?}");
        assert_eq!(calls[..2], [HEAD, FINALITY]);
    }
}

/// After a restart the RPC may be a node that does not have the stored point yet. There is
/// nothing new to index, so the run waits for it instead of failing.
#[tokio::test]
async fn a_new_process_waits_for_a_node_that_lags() {
    for behind in 1..=4 {
        let store = Arc::new(MemoryStore::default());
        let node = TestNode::start(traffic_chain()).await;
        let first = Harness::new(&node, 0, 1).await.with_store(&store);
        let events = ["response", "block 2", "block 3", "block 4", "caught up"];
        first.emits(&events).await;

        let mut missing = Vec::new();
        node.update(|chain| missing = chain.blocks.split_off(chain.blocks.len() - behind));
        let second = Harness::new(&node, 0, 4).await.with_store(&store);
        second.emits(&["caught up"]).await;
        node.update(|chain| {
            chain.blocks.extend(missing);
            chain.push(response(CAPTURED_METADATA));
        });
        second.emits(&["response", "block 5", "caught up"]).await;
    }
}

/// The same for an older head named once blocks were added to the stored point.
#[tokio::test]
async fn an_older_head_after_a_process_restart_is_ignored() {
    let store = Arc::new(MemoryStore::default());
    let node = TestNode::start(traffic_chain()).await;
    let first = Harness::new(&node, 0, 1).await.with_store(&store);
    let events = ["response", "block 2", "block 3", "block 4", "caught up"];
    first.emits(&events).await;

    node.update(|chain| chain.push_empty(1));
    let second = Harness::new(&node, 0, 4).await.with_store(&store);
    let polls = Arc::new(AtomicU64::new(0));
    let lags = async {
        until_caught_up(&node).await;
        let counted = polls.clone();
        node.lie(HEAD, move |chain, _, _| {
            counted.fetch_add(1, Ordering::SeqCst);
            json!(chain.hash(2))
        });
        while polls.load(Ordering::SeqCst) < 3 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        node.update(|chain| chain.push_empty(1));
        node.be_honest();
    };
    tokio::join!(second.emits(&["block 5", "caught up", "block 6"]), lags);
}

/// A point reached from another trusted block, garbage, and a store that fails all lead
/// to a walk from the trusted block.
#[tokio::test]
async fn an_unusable_stored_point_is_ignored() {
    let node = TestNode::start(many_sets()).await;
    let elsewhere = Arc::new(MemoryStore::default());
    let from_block_3 = Harness::new(&node, 3, 1).await.with_store(&elsewhere);
    from_block_3.run_until("block 2").await;
    assert!(elsewhere.kept.lock().unwrap().is_some());

    let garbage = Arc::new(MemoryStore::default());
    *garbage.kept.lock().unwrap() = Some(b"garbage".to_vec());
    let failing = Arc::new(MemoryStore {
        fails: true,
        ..Default::default()
    });
    for store in [elsewhere, garbage, failing] {
        // A new node, which no call of an earlier run can still reach.
        let node = TestNode::start(many_sets()).await;
        let harness = Harness::new(&node, 0, 1).await.with_store(&store);
        harness.emits(&refs(&events_of_many_sets(2))).await;
        assert_eq!(node.take_calls()[..4], [HEADER, STATE, HEAD, FINALITY]);
    }
}

/// Blocks before and after a runtime upgrade are decoded with the runtime that ran them.
/// The first block of the new runtime runs it while the state still has the old `:code`.
#[tokio::test]
async fn a_catchup_decodes_each_block_with_its_own_runtime() {
    let newer = metadata_of(CAPTURED_SPEC + 1, 99);
    let mut chain = TestChain::new(VOTERS);
    chain.push(response(CAPTURED_METADATA));
    chain.push(Contents {
        new_runtime: Some((runtime_code(&newer), CAPTURED_SPEC + 1)),
        ..response(CAPTURED_METADATA)
    });
    chain.push(response(&newer));
    chain.push(response(&newer));
    chain.push(response(&newer));
    let events: Vec<_> = (2..=5)
        .flat_map(|number| ["response".to_owned(), format!("block {number}")])
        .chain(["caught up".to_owned()])
        .collect();

    let node = TestNode::start(chain).await;
    let harness = Harness::new(&node, 0, 1).await;
    harness.emits(&refs(&events)).await;
    // Genesis, four responses, and the code of each runtime once.
    assert_eq!(count(&node.take_calls(), STATE), 1 + 4 + 2);

    // Going back over the upgrade does not reuse the newer runtime.
    harness.height.set_processed_block(Chain::Midnight, 1).await;
    harness.emits(&refs(&events)).await;

    // Starting at either side of it does not matter.
    for processed in [2, 3, 4] {
        let harness = Harness::new(&node, 0, processed).await;
        harness
            .emits(&refs(&events[2 * (processed as usize - 1)..]))
            .await;
    }
}

/// A runtime replaced without a new version, as governance can do, is still noticed.
#[tokio::test]
async fn code_replaced_under_the_same_version_is_read_again() {
    let other = metadata_of(CAPTURED_SPEC, 99);
    let mut chain = TestChain::new(VOTERS);
    chain.push_empty(1);
    chain.push(Contents {
        new_runtime: Some((runtime_code(&other), CAPTURED_SPEC)),
        ..response(CAPTURED_METADATA)
    });
    chain.push(response(&other));
    let node = TestNode::start(chain).await;
    let harness = Harness::new(&node, 0, 1).await;
    for _ in 0..2 {
        harness
            .emits(&["response", "block 2", "response", "block 3", "caught up"])
            .await;
        harness.height.set_processed_block(Chain::Midnight, 1).await;
    }
}

/// A runtime that calls a transaction or its outcome by another name would hide them.
#[tokio::test]
async fn a_runtime_without_the_names_read_here_is_held() {
    for name in ["send_mn_transaction", "TxApplied", "TxPartialSuccess"] {
        let mut renamed = metadata_of(CAPTURED_SPEC + 1, 0);
        let found: Vec<_> = memchr::memmem::find_iter(&renamed, name).collect();
        for at in found {
            renamed[at] = b'x';
        }
        let mut chain = TestChain::new(VOTERS);
        chain.push(Contents {
            new_runtime: Some((runtime_code(&renamed), CAPTURED_SPEC + 1)),
            ..Default::default()
        });
        chain.push(response(CAPTURED_METADATA));
        let node = TestNode::start(chain).await;
        let harness = Harness::new(&node, 0, 1).await;
        println!("without {name}");
        harness.holds_for("runtime-unusable").await;
    }
}

/// Anyone may get an address into a block, so it alone neither makes a request nor holds.
#[tokio::test]
async fn an_address_outside_a_transaction_is_passed() {
    let metadata = subxt::Metadata::decode_all(&mut &CAPTURED_METADATA[..]).unwrap();
    let remark = remark_extrinsic(metadata, &hex_32(RESPONDER));
    let mut chain = TestChain::new(VOTERS);
    chain.push_empty(1);
    chain.push(Contents {
        extrinsics: vec![remark],
        ..Default::default()
    });
    chain.push(response(CAPTURED_METADATA));
    let node = TestNode::start(chain).await;
    let harness = Harness::new(&node, 0, 1).await;
    harness
        .emits(&["block 2", "response", "block 3", "caught up"])
        .await;
    // Both blocks were decoded.
    assert_eq!(count(&node.take_calls(), STATE), 1 + 2 + 1);
}

/// A transaction of other contracts next to a protocol call is not decoded, and a protocol
/// call that left no event behind is passed.
#[tokio::test]
async fn only_applied_protocol_calls_are_decoded() {
    let metadata = subxt::Metadata::decode_all(&mut &CAPTURED_METADATA[..]).unwrap();
    let foreign = fallible_block_body(metadata, b"undecodable", FixtureTimestamp::Absent).unwrap();
    let mut both = response(CAPTURED_METADATA);
    let index = (both.extrinsics.len() + foreign.len() - 1) as u32;
    both.extrinsics.extend(foreign);
    let mut applied = captured_applied_status_record();
    applied[7..39].copy_from_slice(&hex_32(RESPOND_TX_HASH));
    let at = |index: u32| {
        let mut record = applied.clone();
        record[1..5].copy_from_slice(&index.to_le_bytes());
        record
    };
    both.events = Some(encode_status_records(&[applied.clone(), at(index)]));
    // Two protocol calls, of which the first failed.
    let mut failed_first = response(CAPTURED_METADATA);
    failed_first
        .extrinsics
        .push(failed_first.extrinsics[4].clone());
    failed_first.events = Some(encode_status_records(&[at(6)]));

    let mut chain = TestChain::new(VOTERS);
    chain.push_empty(1);
    chain.push(both);
    chain.push(Contents {
        events: None,
        ..response(CAPTURED_METADATA)
    });
    chain.push(failed_first);
    let node = TestNode::start(chain).await;
    let harness = Harness::new(&node, 0, 1).await;
    let events = [
        "response",
        "block 2",
        "block 3",
        "response",
        "block 4",
        "caught up",
    ];
    harness.emits(&events).await;
}

/// The height can move past the block that replaced the code, as adopting the network's
/// checkpoint does. The runtime from before it is not used again.
#[tokio::test]
async fn a_height_moved_past_a_code_change_does_not_reuse_the_runtime() {
    let other = metadata_of(CAPTURED_SPEC, 99);
    let mut chain = TestChain::new(VOTERS);
    chain.push_empty(1);
    chain.push(response(CAPTURED_METADATA));
    let node = TestNode::start(chain).await;
    let harness = Harness::new(&node, 0, 1).await;
    harness.emits(&["response", "block 2", "caught up"]).await;

    node.update(|chain| {
        chain.push(Contents {
            new_runtime: Some((runtime_code(&other), CAPTURED_SPEC)),
            ..Default::default()
        });
        chain.push(response(&other));
    });
    harness.height.set_processed_block(Chain::Midnight, 3).await;
    harness.emits(&["response", "block 4", "caught up"]).await;
}

/// The proven code must be the runtime the block's state says it ran.
#[tokio::test]
async fn a_runtime_that_did_not_run_the_block_is_held() {
    // Each code waits for the next block, whose state names another version: a higher one,
    // or still the parent's although a higher version of the code would be recorded.
    // One of another name would be recorded whatever its version is.
    let higher = metadata_of(CAPTURED_SPEC + 1, 91);
    let mut renamed = metadata_of(CAPTURED_SPEC - 1, 91);
    let at = memchr::memmem::find(&renamed, b"\x20midnight\x20midnight").unwrap();
    renamed[at..at + 9].copy_from_slice(b"\x20daylight");
    for (code, named) in [
        (CAPTURED_METADATA, CAPTURED_SPEC + 1),
        (&higher[..], CAPTURED_SPEC),
        (&renamed[..], CAPTURED_SPEC),
    ] {
        let mut chain = TestChain::new(VOTERS);
        chain.push_empty(1);
        chain.push(Contents {
            new_runtime: Some((runtime_code(code), named)),
            ..Default::default()
        });
        chain.push(response(code));
        let node = TestNode::start(chain).await;
        let harness = Harness::new(&node, 0, 2).await;
        harness.holds_for("runtime-mismatch").await;
    }
}

/// Two upgrades in consecutive blocks: each block runs what the one before it left.
#[tokio::test]
async fn upgrades_in_a_row_are_followed() {
    let (one, other) = (
        metadata_of(CAPTURED_SPEC + 1, 91),
        metadata_of(CAPTURED_SPEC + 2, 92),
    );
    let mut chain = TestChain::new(VOTERS);
    chain.push(Contents {
        new_runtime: Some((runtime_code(&one), CAPTURED_SPEC + 1)),
        ..response(CAPTURED_METADATA)
    });
    chain.push(Contents {
        new_runtime: Some((runtime_code(&other), CAPTURED_SPEC + 2)),
        ..response(&one)
    });
    chain.push(response(&other));
    chain.push_empty(1);
    let node = TestNode::start(chain).await;
    let harness = Harness::new(&node, 0, 1).await;
    let events = [
        "response",
        "block 2",
        "response",
        "block 3",
        "block 4",
        "caught up",
    ];
    harness.emits(&events).await;
}

/// A step back to code of a lower version is not recorded in the state, and is followed.
#[tokio::test]
async fn code_of_a_lower_version_is_used() {
    let lower = metadata_of(CAPTURED_SPEC - 1, 91);
    let mut chain = TestChain::new(VOTERS);
    chain.push_empty(1);
    chain.push(Contents {
        new_runtime: Some((runtime_code(&lower), CAPTURED_SPEC)),
        ..Default::default()
    });
    chain.push(response(&lower));
    chain.push(response(&lower));
    let node = TestNode::start(chain).await;
    let harness = Harness::new(&node, 0, 1).await;
    harness
        .emits(&[
            "block 2",
            "response",
            "block 3",
            "response",
            "block 4",
            "caught up",
        ])
        .await;
    // The trusted block, the events of blocks 3 and 4, and the code they share.
    assert_eq!(count(&node.take_calls(), STATE), 4);
}

/// Follows a deployed network and prints what the indexer emits. The addresses are the
/// network's protocol contracts, and the run starts after the processed block.
#[tokio::test]
#[ignore = "live: MIDNIGHT_NODE_URL, MIDNIGHT_TRUSTED_BLOCK_HASH, MIDNIGHT_PROCESSED_BLOCK, MIDNIGHT_LAST_BLOCK, MIDNIGHT_SINGLETON, MIDNIGHT_RESPONDER"]
async fn follow_a_deployed_network() {
    let var = |name: &str| std::env::var(name).unwrap_or_else(|_| panic!("{name} is unset"));
    let number = |name: &str| var(name).parse::<u64>().unwrap();
    let _ = tracing_subscriber::fmt().with_test_writer().try_init();
    let mut config = http_config("127.0.0.1:1".parse().unwrap());
    config.node_url = var("MIDNIGHT_NODE_URL").parse().unwrap();
    config.trusted_block_hash =
        BlockHash::from_0x_hex(&var("MIDNIGHT_TRUSTED_BLOCK_HASH")).unwrap();
    config.central_address = MidnightAddress::from_hex(&var("MIDNIGHT_SINGLETON")).unwrap();
    config.responder_address = MidnightAddress::from_hex(&var("MIDNIGHT_RESPONDER")).unwrap();
    config.publisher.funding_seed = "ab".repeat(32).into();
    let height = MockStateManager::new();
    let processed = number("MIDNIGHT_PROCESSED_BLOCK");
    height.set_processed_block(Chain::Midnight, processed).await;
    let holds = RecordedHolds::default();
    let (pk, gate) = (test_root_pk(), SharedBackoff::new());
    let indexer = MidnightIndexer::new(config, height, holds.clone(), pk, gate)
        .await
        .unwrap();

    let last = number("MIDNIGHT_LAST_BLOCK");
    let (events_tx, mut events_rx) = chain_event_channel();
    let cancel = CancellationToken::new();
    let run = indexer.run(events_tx, cancel.clone());
    let print = async {
        let mut next = processed + 1;
        while let Some(event) = events_rx.recv().await {
            println!("{event:?}");
            if let ChainEvent::Block(number) = event {
                assert_eq!(number, next, "blocks come in order");
                next += 1;
                if number >= last {
                    cancel.cancel();
                }
            }
        }
        next
    };
    let (result, next) = tokio::join!(run, print);
    result.unwrap();
    assert!(next > last, "the run stopped at block {}", next - 1);
    assert!(holds.0.lock().unwrap().is_empty());
}
