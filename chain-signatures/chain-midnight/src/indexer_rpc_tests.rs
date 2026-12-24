//! `MidnightIndexer::run` over the real client, against a node that serves a signed test
//! chain honestly or lies about one thing.

use super::*;
use crate::proofs::finality::ConsensusLog;
use crate::proofs::state::storage_key;
use crate::proofs::testing::{
    CAPTURED_METADATA, CAPTURED_SPEC, Contents, TestChain, TestNode, Voter, change_to,
    encode_proof, grandpa_log, hex_list, hex_of, metadata_of, runtime_code, state_nodes,
};
use crate::rpc::support::{
    FixtureTimestamp, attempts, captured_applied_status_record, encode_status_records,
    fallible_block_body, http_config,
};
use crate::test_utils::{hex_32, test_root_pk};
use mpc_chain_integration_core::MockStateManager;
use mpc_chain_integration_core::utils::stream::chain_event_channel;
use mpc_primitives::RequestKind;
use serde_json::{Value, json};
use std::sync::Mutex;
use subxt::ext::codec::DecodeAll as _;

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
    async fn holds_for(&self, reason: &str) {
        let (seen, error) = self.run_until("never").await;
        let error = error.expect("the run fails");
        assert_eq!(seen, [""; 0], "{error:#}");
        let Some(hold) = error.downcast_ref::<BlockHold>() else {
            panic!("not a hold: {error:#}");
        };
        assert_eq!(hold.reason, reason, "{error:#}");
        assert_eq!(*self.holds.0.lock().unwrap(), [reason]);
        self.holds.0.lock().unwrap().clear();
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
