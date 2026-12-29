use cait_sith::protocol::Participant;
use deadpool_redis::redis::AsyncCommands;
use integration_tests::mpc_fixture::fixture_interface::MpcFixtureNode;
use integration_tests::mpc_fixture::fixture_tasks::MessageFilter;
use integration_tests::mpc_fixture::message_collector::MessageCounter;
use integration_tests::mpc_fixture::{MpcFixture, MpcFixtureBuilder};
use mpc_node::backlog::{Backlog, SignEntry};
use mpc_node::protocol::ProtocolState;
use mpc_node::protocol::message::{Message, PositProtocolId, SendMessage};
use mpc_node::protocol::posit::PositAction;
use mpc_node::protocol::presignature::Presignature;
use mpc_node::storage::protocol_storage::{ProtocolArtifact, ProtocolStorage};
use mpc_node::storage::triple_storage::TriplePair;
use mpc_node::types::SignCommand;
use mpc_primitives::{Chain, IndexedSignRequest, RequestKind};
use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::sync::Arc;
use std::time::Duration;
use test_log::test;
use tokio::sync::Mutex;
use tokio::sync::oneshot;

/// Use this toggle locally to regenerate hard-coded inputs such as key shares,
/// triples, and presignatures.
/// You might have to create the directory `integration-tests/tmp` first.
const WRITE_OUTPUT_TO_FILES: bool = false;
const KEY_SHARE_FILE: &str = "tmp/key_shares.json";
const TRIPLES_FILE: &str = "tmp/triples.json";
const PRESIGNATURES_FILE: &str = "tmp/presignatures.json";
/// Exact number of triple pairs / presignatures per owner in the output fixture.
/// We generate more than this and truncate after filtering to guarantee exact counts.
const TRIPLE_PAIRS_PER_OWNER: usize = 50;
const PRESIGNATURES_PER_OWNER: usize = 25;

#[test(tokio::test(flavor = "multi_thread"))]
async fn test_basic_generate_keys() {
    let network = MpcFixtureBuilder::new(5, 4).build().await;

    let result = tokio::time::timeout(Duration::from_secs(10), async {
        let mut contract_state_watcher = network.shared_contract_state.subscribe();
        contract_state_watcher
            .wait_for(|protocol_state| {
                tracing::info!("new protocol state: {protocol_state:?}");
                protocol_state
                    .as_ref()
                    .is_some_and(|state| matches!(state, ProtocolState::Running(_)))
            })
            .await
            .unwrap();
    })
    .await;

    if result.is_err() {
        let protocol_state = network.shared_contract_state.borrow();
        panic!("should reach running state eventually, final state was {protocol_state:?}");
    }

    tokio::time::timeout(Duration::from_secs(1), async {
        loop {
            if network
                .nodes
                .iter()
                .all(|node| node.state.test_key_info_watcher.borrow().is_some())
            {
                break;
            }

            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("all nodes should publish generated key info");

    let mut data = BTreeMap::new();
    for node in &network.nodes {
        let id = node.me;
        match &*node.state.test_key_info_watcher.borrow() {
            Some(key) => {
                data.insert(id, key.clone());
            }
            None => {
                panic!("No key generated for node {id:?}")
            }
        }
    }

    if WRITE_OUTPUT_TO_FILES {
        write_json(KEY_SHARE_FILE, &data);
    }
}

#[test(tokio::test(flavor = "multi_thread"))]
async fn test_basic_generate_triples() {
    const N: u32 = if WRITE_OUTPUT_TO_FILES {
        TRIPLE_PAIRS_PER_OWNER as u32 * 2 // generate more to have room for filtering
    } else {
        1
    };
    let network = MpcFixtureBuilder::default()
        .only_generate_triples()
        .with_min_mine_triple_pairs(N)
        .build()
        .await;

    network
        .assert_triples(N as usize, Duration::from_secs(180)) // adjust timeout based on N of Ts
        .await;

    if WRITE_OUTPUT_TO_FILES {
        dump_triples(&network).await;
    }
}

#[test(tokio::test(flavor = "multi_thread"))]
async fn test_basic_generate_presignature() {
    const N: u32 = if WRITE_OUTPUT_TO_FILES {
        PRESIGNATURES_PER_OWNER as u32 * 2 // generate more to have room for filtering
    } else {
        1
    };
    let network = MpcFixtureBuilder::default()
        .only_generate_presignatures()
        .with_min_mine_presignatures(N)
        .build()
        .await;

    network
        .assert_presignatures(N as usize, Duration::from_secs(180)) // adjust timeout based on N of Ps
        .await;

    if WRITE_OUTPUT_TO_FILES {
        dump_presignatures(&network).await;
    }
}

#[test(tokio::test(flavor = "multi_thread"))]
async fn test_basic_sign() {
    let network = MpcFixtureBuilder::default()
        .only_generate_signatures()
        .build()
        .await;

    network
        .assert_presignatures(2, Duration::from_millis(300))
        .await;

    tracing::info!("sending requests now");
    network.broadcast(&sign_request(0)).await;

    let timeout = Duration::from_secs(10);

    let actions = network.assert_publish_actions(1, timeout).await;

    assert_eq!(actions.len(), 1);
}

#[test(tokio::test(flavor = "multi_thread"))]
async fn test_sign_task_survives_resharing() {
    let network = MpcFixtureBuilder::default()
        .only_generate_signatures()
        .build()
        .await;

    tokio::time::timeout(Duration::from_secs(5), network.wait_for_running())
        .await
        .expect("nodes should reach running state");

    network
        .assert_presignatures(1, Duration::from_secs(5))
        .await;

    network.broadcast(&sign_request(7)).await;

    network.trigger_resharing();
    tokio::time::sleep(Duration::from_millis(200)).await;
    network.complete_resharing();

    network
        .assert_publish_actions(1, Duration::from_secs(15))
        .await;
}

#[test(tokio::test(flavor = "multi_thread"))]
async fn test_sign_request_during_resharing() {
    let network = MpcFixtureBuilder::default()
        .only_generate_signatures()
        .build()
        .await;

    tokio::time::timeout(Duration::from_secs(5), network.wait_for_running())
        .await
        .expect("nodes should reach running state");

    network.trigger_resharing();
    tokio::time::sleep(Duration::from_millis(100)).await;

    network.broadcast(&sign_request(8)).await;

    tokio::time::sleep(Duration::from_millis(100)).await;
    network.complete_resharing();

    network
        .assert_publish_actions(1, Duration::from_secs(15))
        .await;
}

fn sign_request(seed: u32) -> SignCommand {
    let req = Arc::new(super::helpers::sign_request(seed, Chain::NEAR));
    SignCommand::Request(SignEntry::generating(req, &Backlog::new()))
}

/// Drive the network through a threshold-change resharing via the real
/// [`MockGovernance::vote_new_threshold`] path on every node.
///
/// Steps:
///   1. Build a 3-node fixture (computed threshold = 2).
///   2. Wait for nodes to be running.
///   3. Drive the [`MockGovernance::vote_new_threshold`] call on every
///      node concurrently. The first call observes the running state and
///      tallies the vote; once the running threshold is met the contract
///      flips into `Resharing`. The remaining nodes see `Resharing` and
///      gracefully no-op.
///   4. Wait for every node to enter the resharing phase (the consensus
///      loop should pick up the new state).
///   5. Use the existing helper to mark the cryptographic resharing done
///      and the contract flips back to `Running` with `new_threshold`.
///   6. Assert the running threshold was actually changed and that the
///      network still produces signatures end-to-end.
///
/// This replaces an earlier test that poked the contract state directly; the
/// goal is to exercise the actual governance path (`MockGovernance::vote_new_
/// threshold`) so the new code path is covered by an end-to-end test.
#[test(tokio::test(flavor = "multi_thread"))]
async fn test_threshold_change_via_mpc_governance() {
    const NEW_THRESHOLD: usize = 3;

    let network = MpcFixtureBuilder::default()
        .with_preshared_key()
        .with_preshared_triples()
        .with_preshared_presignatures()
        .with_min_mine_triple_pairs(1)
        .with_min_mine_presignatures(1)
        // One proposal per node at a time: the post-resharing restock would
        // otherwise start up to the cap in parallel and starve the sign posit.
        .with_max_mine_generations(1)
        .build()
        .await;

    tokio::time::timeout(Duration::from_secs(5), network.wait_for_running())
        .await
        .expect("nodes should reach running state");

    let initial_threshold = match network.shared_contract_state.borrow().clone() {
        Some(ProtocolState::Running(state)) => state.threshold,
        other => panic!("expected running state, got {other:?}"),
    };
    assert_eq!(initial_threshold, 2, "fixture default threshold");

    // Drive every node's MockGovernance.vote_threshold concurrently.
    // Only the first vote that crosses the running threshold flips the
    // contract into Resharing; the rest see Resharing and gracefully no-op.
    tokio::time::timeout(
        Duration::from_secs(5),
        network.vote_threshold(NEW_THRESHOLD),
    )
    .await
    .expect("vote_threshold helper should finish")
    .expect("vote_threshold should succeed");

    // The shared contract state must now be Resharing.
    let resharing_threshold = match network.shared_contract_state.borrow().clone() {
        Some(ProtocolState::Resharing(state)) => (state.threshold, state.new_threshold),
        other => panic!("expected resharing state after governance vote, got {other:?}"),
    };
    assert_eq!(
        resharing_threshold,
        (2, NEW_THRESHOLD),
        "resharing state must keep the old threshold and adopt the new one"
    );

    // Wait for every node to enter the resharing phase via the consensus loop.
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let all_resharing = network.nodes.iter().all(|node| {
                matches!(
                    node.state.status(),
                    mpc_node::protocol::state::NodeStatus::Resharing { .. }
                )
            });
            if all_resharing {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .expect("nodes should reach resharing state via the consensus loop");

    // Simulate the cryptographic resharing completing on every node. This
    // helper mirrors what the contract would do after threshold-many nodes
    // called `vote_reshared` (the mock's `MockGovernance::vote_reshared`
    // does not tally, so we still hop the state forward here).
    network.complete_resharing();

    tokio::time::timeout(Duration::from_secs(15), network.wait_for_running())
        .await
        .expect("nodes should return to running with the new threshold");

    let new_threshold = match network.shared_contract_state.borrow().clone() {
        Some(ProtocolState::Running(state)) => state.threshold,
        other => panic!("expected running state after complete_resharing, got {other:?}"),
    };
    assert_eq!(
        new_threshold, NEW_THRESHOLD,
        "running state must adopt the reshared threshold"
    );
    // Sign a request end-to-end to prove the network still produces valid
    // signatures after the threshold-change resharing.
    network
        .assert_presignatures(1, Duration::from_secs(120))
        .await;
    network.broadcast(&sign_request(88)).await;
    let actions = network
        .assert_publish_actions(1, Duration::from_secs(30))
        .await;
    assert_eq!(actions.len(), 1);
}

/// drop the first 20 presignature messages on each node and see if the system
/// can recover
#[test(tokio::test(flavor = "multi_thread"))]
async fn test_presignature_timeout() {
    fn create_filter() -> MessageFilter {
        let mut drop_counter = 20;
        Box::new(move |SendMessage { message: msg, .. }| {
            let pass = match msg {
                mpc_node::protocol::Message::Presignature(_) => drop_counter == 0,
                _ => true,
            };

            if !pass {
                drop_counter -= 1;
            }
            pass
        })
    }

    let network = MpcFixtureBuilder::default()
        // configure network ready to generate presignatures immediately
        .only_generate_presignatures()
        // set presignature generation target (each node generates at least 5)
        .with_min_mine_presignatures(5)
        // apply message filter to all nodes
        .with_outgoing_message_filter(0, create_filter())
        .with_outgoing_message_filter(1, create_filter())
        .with_outgoing_message_filter(2, create_filter())
        // speed up timeout
        .with_timeouts(|t| t.presignature_generation = Duration::from_secs(2))
        .build()
        .await;

    network
        .assert_presignatures(1, Duration::from_secs(300))
        .await;
}

/// Test that with adequate presignature stockpile, sign requests complete
/// without burning extra presignatures. Each signature should consume exactly
/// one presignature. This test verifies that the sign task organization
/// (proposer selection) works correctly and doesn't cause presignature waste.
#[test(tokio::test(flavor = "multi_thread"))]
async fn test_sign_adequate_stockpile() {
    // We have ~15 presignatures in the fixture (5 mine + 10 foreign per node approx).
    // This test sends fewer requests than available presignatures to verify
    // that each signature consumes exactly one presignature.
    const NUM_SIGN_REQUESTS: u32 = 10;

    let network = MpcFixtureBuilder::default()
        .only_generate_signatures()
        .build()
        .await;

    // Wait for presignatures to be loaded
    network
        .assert_presignatures(1, Duration::from_millis(500))
        .await;

    // Count initial presignatures from first node (all nodes share same Redis)
    let initial_presignatures = network[0].presignature_storage.len_generated().await;
    tracing::info!(initial_presignatures, "starting presignature count");

    // Send sign requests to all nodes concurrently
    tracing::info!(NUM_SIGN_REQUESTS, "sending sign requests");
    for seed in 0..NUM_SIGN_REQUESTS {
        network.broadcast(&sign_request(seed)).await;
    }

    // Wait for all signatures to be produced
    let timeout = Duration::from_secs(60);
    let actions = network
        .assert_publish_actions(NUM_SIGN_REQUESTS as usize, timeout)
        .await;

    assert_eq!(
        actions.len(),
        NUM_SIGN_REQUESTS as usize,
        "should have exactly {NUM_SIGN_REQUESTS} signatures"
    );

    // Count final presignatures to verify consumption
    let final_presignatures = network[0].presignature_storage.len_generated().await;
    tracing::info!(final_presignatures, "ending presignature count");

    // Each signature should consume exactly one presignature
    let presignatures_consumed = initial_presignatures.saturating_sub(final_presignatures);
    tracing::info!(
        presignatures_consumed,
        signatures_produced = NUM_SIGN_REQUESTS,
        "presignature consumption"
    );

    // We expect presignatures consumed to equal signatures produced.
    // If presignatures are being "burned" (wasted), we'd see more consumption.
    assert!(
        presignatures_consumed <= NUM_SIGN_REQUESTS as usize + 2, // small tolerance for edge cases
        "too many presignatures consumed ({presignatures_consumed}) for {NUM_SIGN_REQUESTS} signatures - possible presignature burning issue"
    );
}

/// Test sign request behavior under presignature contention. When there are
/// fewer presignatures than sign requests, tasks must wait and coordinate.
/// This test verifies that sign tasks don't get stuck in infinite loops
/// choosing new proposers and burning presignatures.
#[test(tokio::test(flavor = "multi_thread"))]
async fn test_sign_limited_stockpile_contention() {
    // Send more sign requests than presignatures to trigger contention.
    // We have ~15 presignatures in fixture, send 12 requests.
    // All should complete since we have enough presignatures.
    const NUM_SIGN_REQUESTS: u32 = 12;

    let network = MpcFixtureBuilder::default()
        .only_generate_signatures()
        .build()
        .await;

    // Wait for presignatures to be loaded
    network
        .assert_presignatures(1, Duration::from_millis(500))
        .await;

    // Get initial count from first node (all nodes share same Redis pool)
    let initial_presignatures = network[0].presignature_storage.len_generated().await;
    tracing::info!(
        initial_presignatures,
        num_requests = NUM_SIGN_REQUESTS,
        "starting contention test"
    );

    // Send all requests at once to maximize contention
    tracing::info!(NUM_SIGN_REQUESTS, "sending sign requests simultaneously");
    for seed in 0..NUM_SIGN_REQUESTS {
        network.broadcast(&sign_request(seed)).await;
    }

    // We expect to complete at least as many signatures as we have presignatures.
    // With contention, this tests that tasks properly coordinate and don't get
    // stuck in reorganization loops burning presignatures.
    let min_expected_signatures = initial_presignatures.min(NUM_SIGN_REQUESTS as usize);

    // Use a generous timeout since contention may slow things down
    let timeout = Duration::from_secs(90);
    let actions = network
        .assert_publish_actions(min_expected_signatures, timeout)
        .await;

    // Count final presignatures
    let final_presignatures = network[0].presignature_storage.len_generated().await;
    let presignatures_consumed = initial_presignatures.saturating_sub(final_presignatures);

    tracing::info!(
        signatures_produced = actions.len(),
        min_expected = min_expected_signatures,
        presignatures_consumed,
        "contention test completed"
    );

    // Verify no excessive presignature burning
    // Consumed should be <= signatures produced + small margin for contention
    assert!(
        presignatures_consumed <= actions.len() + 3,
        "too many presignatures consumed ({presignatures_consumed}) for {} signatures - possible presignature burning",
        actions.len()
    );
}

/// Test that sign requests wait for presignatures and complete when more become available.
/// This verifies:
/// 1. Sign requests don't fail when there aren't enough presignatures
/// 2. Sign requests complete as presignatures become available
/// 3. No presignature burning during the waiting period
#[test(tokio::test(flavor = "multi_thread"))]
async fn test_sign_requests_wait_for_presignatures() {
    // We'll send 20 sign requests but start with only enough presignatures for ~10.
    // The first batch should complete, then we generate more presignatures to
    // complete the remaining requests.
    const TOTAL_SIGN_REQUESTS: u32 = 20;
    const FIRST_BATCH_SIZE: usize = 10;

    // Use a network that can generate presignatures (has preshared triples)
    // but starts with the stockpiled presignatures from fixture
    let network = MpcFixtureBuilder::default()
        .with_preshared_key()
        .with_preshared_triples()
        .with_preshared_presignatures()
        // Disable triple generation since we're using preshared triples
        .with_min_mine_triple_pairs(0)
        // Enable presignature generation for second batch
        .with_min_mine_presignatures(5)
        .build()
        .await;

    // Wait for initial presignatures to be loaded
    network
        .assert_presignatures(1, Duration::from_millis(500))
        .await;

    let initial_presignatures = network[0].presignature_storage.len_generated().await;
    tracing::info!(
        initial_presignatures,
        total_requests = TOTAL_SIGN_REQUESTS,
        "starting presignature wait test"
    );

    // Send ALL sign requests at once - more than we have presignatures for
    tracing::info!(TOTAL_SIGN_REQUESTS, "sending all sign requests");
    for seed in 0..TOTAL_SIGN_REQUESTS {
        network.broadcast(&sign_request(seed)).await;
    }

    // First batch: wait for as many signatures as we initially have presignatures
    let first_batch_expected = initial_presignatures.min(FIRST_BATCH_SIZE);
    tracing::info!(first_batch_expected, "waiting for first batch");

    let first_batch_timeout = Duration::from_secs(30);
    let first_actions = network
        .assert_publish_actions(first_batch_expected, first_batch_timeout)
        .await;

    tracing::info!(
        first_batch_completed = first_actions.len(),
        "first batch completed"
    );

    // Check presignatures after first batch
    let after_first_batch = network[0].presignature_storage.len_generated().await;
    tracing::info!(
        after_first_batch,
        consumed = initial_presignatures.saturating_sub(after_first_batch),
        "presignatures after first batch"
    );

    // Now wait for more presignatures to be generated
    // The remaining sign requests should be waiting
    tracing::info!("waiting for presignature generation to catch up");
    network
        .assert_presignatures(3, Duration::from_secs(120))
        .await;

    let after_generation = network[0].presignature_storage.len_generated().await;
    tracing::info!(after_generation, "presignatures after generation");

    // Now wait for remaining signatures to complete
    tracing::info!("waiting for remaining signatures");
    let final_timeout = Duration::from_secs(60);
    let final_actions = network
        .assert_publish_actions(TOTAL_SIGN_REQUESTS as usize, final_timeout)
        .await;

    tracing::info!(
        total_signatures = final_actions.len(),
        "all signatures completed"
    );

    assert_eq!(
        final_actions.len(),
        TOTAL_SIGN_REQUESTS as usize,
        "should complete all {} sign requests",
        TOTAL_SIGN_REQUESTS
    );
}

/// Test sign request contention with 5 nodes.
/// This test generates triples and presignatures on-the-fly (slower but more realistic).
/// Uses 5_nodes.json fixture for pre-shared keys only.
#[test(tokio::test(flavor = "multi_thread"))]
#[ignore]
async fn test_sign_contention_5_nodes() {
    const NUM_NODES: u32 = 5;
    const THRESHOLD: usize = 4;
    const NUM_SIGN_REQUESTS: u32 = 5; // Reduced from 10 to match presignature availability
    const MIN_PRESIGNATURES_PER_OWNER: usize = 3;
    const NODE_MIN_ARTIFACTS: u32 = 8;

    tracing::info!(
        num_nodes = NUM_NODES,
        threshold = THRESHOLD,
        num_requests = NUM_SIGN_REQUESTS,
        "starting 5-node contention test with on-the-fly generation"
    );

    // Build network with pre-shared keys, generate triples/presignatures on the fly.
    // Use low concurrency limits to stress contention with 5 nodes.
    let network = MpcFixtureBuilder::new(NUM_NODES, THRESHOLD)
        .with_preshared_key()
        .with_min_mine_triple_pairs(NODE_MIN_ARTIFACTS)
        .with_min_mine_presignatures(NODE_MIN_ARTIFACTS)
        .with_max_mine_generations(8)
        .build()
        .await;

    // Wait for presignatures to be generated - 5-node triple generation takes ~3-4 minutes
    // We wait for a modest per-owner count since distribution is not uniform
    tracing::info!("waiting for presignatures to be generated (triple gen takes ~3-4 min)...");
    let timeout = Duration::from_secs(600); // 10 minutes for triple + presignature generation
    network
        .assert_presignatures(MIN_PRESIGNATURES_PER_OWNER, timeout)
        .await;

    let initial_presignatures = network[0].presignature_storage.len_generated().await;
    tracing::info!(
        initial_presignatures,
        "presignatures ready, sending sign requests"
    );

    // Send sign requests to all nodes concurrently (simulates real network conditions)
    for seed in 0..NUM_SIGN_REQUESTS {
        network.broadcast(&sign_request(seed)).await;
    }

    // Wait for all signatures - allow more time for 5-node consensus
    let timeout = Duration::from_secs(120);
    let actions = network
        .assert_publish_actions(NUM_SIGN_REQUESTS as usize, timeout)
        .await;

    let final_presignatures = network[0].presignature_storage.len_generated().await;
    let presignatures_consumed = initial_presignatures.saturating_sub(final_presignatures);

    tracing::info!(
        signatures_produced = actions.len(),
        initial_presignatures,
        final_presignatures,
        presignatures_consumed,
        "5-node contention test completed"
    );

    assert_eq!(
        actions.len(),
        NUM_SIGN_REQUESTS as usize,
        "should have exactly {} signatures",
        NUM_SIGN_REQUESTS
    );

    // Verify 1:1 presignature consumption (with small tolerance for timing)
    assert!(
        presignatures_consumed <= actions.len() + 2,
        "too many presignatures consumed ({presignatures_consumed}) for {} signatures - potential burning issue",
        actions.len()
    );

    tracing::info!(
        "5-node test passed: {} signatures with {} presignatures consumed",
        actions.len(),
        presignatures_consumed
    );
}

async fn dump_triples(network: &MpcFixture) {
    let mut conn = network.redis_container.pool().get().await.unwrap();
    let mut data = BTreeMap::new();
    for node in &network.nodes {
        let mut nodes_shares = BTreeMap::new();
        for peer in &network.nodes {
            let triple_ids = node.triple_storage.fetch_owned_by(peer.me).await.unwrap();
            let mut peer_triples = Vec::with_capacity(triple_ids.len());
            for triple_id in triple_ids {
                let pair = conn
                    .hget::<&str, u64, TriplePair>(node.triple_storage.triple_key(), triple_id)
                    .await;
                if let Ok(pair) = pair {
                    peer_triples.push(pair);
                } else {
                    tracing::error!("missing triple pair in redis {triple_id}");
                }
            }
            nodes_shares.insert(peer.me, peer_triples);
        }
        data.insert(node.me, nodes_shares);
    }

    let data = filter_artifacts_on_all_nodes(data);
    let data = truncate_per_owner(data, TRIPLE_PAIRS_PER_OWNER);
    write_json(TRIPLES_FILE, &data);
}

async fn dump_presignatures(network: &MpcFixture) {
    let mut conn = network.redis_container.pool().get().await.unwrap();
    let mut data = BTreeMap::new();
    for node in &network.nodes {
        let mut nodes_shares = BTreeMap::new();
        for peer in &network.nodes {
            let presignature_ids = node
                .presignature_storage
                .fetch_owned_by(peer.me)
                .await
                .unwrap();
            let mut peer_presignatures = Vec::with_capacity(presignature_ids.len());
            for presignature_id in presignature_ids {
                let t = conn
                    .hget::<&str, u64, Presignature>(
                        node.presignature_storage.presignature_key(),
                        presignature_id,
                    )
                    .await;
                if let Ok(t) = t {
                    peer_presignatures.push(t);
                } else {
                    tracing::error!("missing presignature in redis {presignature_id}");
                }
            }
            nodes_shares.insert(peer.me, peer_presignatures);
        }
        data.insert(node.me, nodes_shares);
    }

    let data = filter_artifacts_on_all_nodes(data);
    let data = truncate_per_owner(data, PRESIGNATURES_PER_OWNER);
    write_json(PRESIGNATURES_FILE, &data);
}

fn write_json(path: &str, data: &impl serde::Serialize) {
    let abs_path = std::env::current_dir().unwrap().join(path);
    tracing::info!("Writing output to {}", abs_path.display());
    let mut file = fs::File::create(path).unwrap();
    serde_json::to_writer_pretty(&mut file, data).unwrap();
}

/// Truncate each owner's artifact list to exactly N items, keeping the same
/// IDs across all nodes. Uses the first node's ordering to determine which IDs
/// to keep per owner, then filters all nodes to that consistent set.
/// Panics if any owner has fewer than `n` artifacts.
fn truncate_per_owner<A: mpc_node::storage::protocol_storage::ProtocolArtifact>(
    mut data: BTreeMap<Participant, BTreeMap<Participant, Vec<A>>>,
    n: usize,
) -> BTreeMap<Participant, BTreeMap<Participant, Vec<A>>>
where
    A::Id: Ord,
{
    use std::collections::BTreeSet;

    // Determine which IDs to keep per owner using the first node's ordering.
    let mut keep_ids_per_owner: BTreeMap<Participant, BTreeSet<A::Id>> = BTreeMap::new();
    if let Some((first_node, first_owners)) = data.iter().next() {
        for (owner, artifacts) in first_owners {
            assert!(
                artifacts.len() >= n,
                "node {first_node:?} owner {owner:?} has {} artifacts, need {n}",
                artifacts.len()
            );
            let ids: BTreeSet<_> = artifacts.iter().take(n).map(|a| a.id()).collect();
            keep_ids_per_owner.insert(*owner, ids);
        }
    }

    // Filter all nodes to keep only the chosen IDs per owner.
    for (node, owners) in &mut data {
        for (owner, artifacts) in owners.iter_mut() {
            if let Some(keep_ids) = keep_ids_per_owner.get(owner) {
                artifacts.retain(|a| keep_ids.contains(&a.id()));
                assert!(
                    artifacts.len() == n,
                    "node {node:?} owner {owner:?} has {} artifacts after filtering, expected {n}",
                    artifacts.len()
                );
            }
        }
    }
    data
}

/// Filter artifact data to keep only artifacts that exist on ALL nodes.
fn filter_artifacts_on_all_nodes<A: mpc_node::storage::protocol_storage::ProtocolArtifact>(
    mut data: BTreeMap<Participant, BTreeMap<Participant, Vec<A>>>,
) -> BTreeMap<Participant, BTreeMap<Participant, Vec<A>>>
where
    A::Id: Ord,
{
    use std::collections::BTreeSet;

    let ids_per_node: Vec<BTreeSet<_>> = data
        .values()
        .map(|owners| owners.values().flatten().map(|a| a.id()).collect())
        .collect();

    let Some((first, rest)) = ids_per_node.split_first() else {
        return data;
    };
    let mut common = first.clone();
    for ids in rest {
        common.retain(|id| ids.contains(id));
    }

    let total = ids_per_node.iter().map(|s| s.len()).max().unwrap_or(0);
    let discarded = total.saturating_sub(common.len());
    let pct = if total > 0 {
        discarded as f64 / total as f64 * 100.0
    } else {
        0.0
    };
    tracing::info!(
        total,
        kept = common.len(),
        discarded,
        pct_discarded = format_args!("{pct:.1}%"),
        nodes = data.len(),
        "filtered artifacts to those on all nodes"
    );

    for owners in data.values_mut() {
        for artifacts in owners.values_mut() {
            artifacts.retain(|a| common.contains(&a.id()));
        }
        owners.retain(|_, v| !v.is_empty());
    }
    data
}

/// Verify 1:1 presignature-to-signature consumption with threshold=3 (no waste).
/// Sends exactly as many sign requests as there are pregenerated presignatures
/// and asserts that zero presignatures remain.
#[test(tokio::test(flavor = "multi_thread"))]
async fn test_sign_no_presignature_waste() {
    let network = MpcFixtureBuilder::default()
        .only_generate_signatures()
        .build()
        .await;

    // Wait for pre-signatures to be added to Redis.
    // Check threshold=1 per node since ownership is distributed across nodes.
    network
        .assert_presignatures(1, Duration::from_millis(500))
        .await;

    let initial_presignatures = network[0].presignature_storage.len_generated().await;
    assert!(
        initial_presignatures > 0,
        "fixture should contain pregenerated presignatures"
    );
    tracing::info!(
        initial_presignatures,
        "sending exactly this many sign requests"
    );

    for seed in 0..initial_presignatures {
        network.broadcast(&sign_request(seed as u32)).await;
    }

    let actions = network
        .assert_publish_actions(initial_presignatures, Duration::from_secs(120))
        .await;

    assert_eq!(
        actions.len(),
        initial_presignatures,
        "should have exactly {initial_presignatures} signatures"
    );

    // Verify every node has zero presignatures remaining.
    for node in &network.nodes {
        let remaining = node.presignature_storage.len_by_owner(node.me).await;

        tracing::info!(
            node = ?node.me,
            remaining,
            "node presignature stats"
        );

        assert_eq!(
            remaining, 0,
            "node {:?} still has {remaining} presignatures remaining",
            node.me
        );
    }
}

/// A holder that START leaves out drops its share, with or without a task for
/// the request, and a task that was left out still signs in a later round.
#[test(tokio::test(flavor = "multi_thread"))]
async fn test_sign_left_out_holder_drops_share() {
    let accepted = Arc::new(tokio::sync::Notify::new());
    let on_accept = Arc::clone(&accepted);
    let network = MpcFixtureBuilder::default()
        .only_generate_signatures()
        // Longer than the test waits, so a node that wrongly joins fails it.
        .with_timeouts(|t| t.signature_generation = Duration::from_secs(120))
        .with_outgoing_message_filter(
            0,
            Box::new(move |SendMessage { message, .. }| {
                if matches!(message, Message::Posit(posit) if posit.action == PositAction::Accept) {
                    on_accept.notify_one();
                }
                true
            }),
        )
        .build()
        .await;
    network
        .assert_presignatures(1, Duration::from_millis(500))
        .await;

    // Round 0 elects node 1 for both requests, so node 0 does not propose in it.
    let left_out = &network[0];
    let stocked = left_out.presignature_storage.len_generated().await;
    let request = Arc::new(super::helpers::sign_request(0, Chain::NEAR));
    for node in &network.nodes[1..] {
        request_from(node, &request).await;
    }
    network
        .assert_publish_actions(1, Duration::from_secs(30))
        .await;
    wait_for_stock(left_out, stocked - 1).await;

    // Node 1 leaves node 0 out after its Accept. Node 2 never gets this request,
    // so it takes nodes 0 and 1 to sign it.
    let request = Arc::new(super::helpers::sign_request(2, Chain::NEAR));
    let (proposer, absent) = (&network[1], &network[2]);
    let spent = proposer.owned_presignatures().await[0];
    let kept = absent.owned_presignatures().await[0];
    let taken = proposer.presignature_storage.take(spent, proposer.me).await;
    assert!(taken.is_some());
    let send = async |presignature_id, action| {
        let id = PositProtocolId::signature(request.id, RequestKind::Sign, presignature_id, 0);
        proposer
            .msg_channel
            .send_posit(proposer.me, left_out.me, id, action)
            .await;
    };
    request_from(left_out, &request).await;
    send(spent, PositAction::Propose).await;
    tokio::time::timeout(Duration::from_secs(10), accepted.notified())
        .await
        .expect("node 0 should accept");
    let start = PositAction::Start(vec![proposer.me, absent.me]);
    send(kept, start.clone()).await;
    send(spent, start).await;
    wait_for_stock(left_out, stocked - 2).await;

    request_from(proposer, &request).await;
    network
        .assert_publish_actions(2, Duration::from_secs(60))
        .await;
    // Node 1 does not own this one, so its START deleted nothing.
    assert!(left_out.presignature_storage.contains(kept).await);
}

/// A listed holder that gets START too late to sign drops its share too, and so does
/// one that is still generating the share when START arrives.
#[test(tokio::test(flavor = "multi_thread"))]
async fn test_sign_start_drops_late_shares() {
    let network = MpcFixtureBuilder::default()
        .only_generate_signatures()
        .with_timeouts(|t| t.signature_generation = Duration::from_secs(3))
        .build()
        .await;
    network
        .assert_presignatures(1, Duration::from_millis(500))
        .await;

    let (holder, owner) = (&network[0], &network[1]);
    let storage = &holder.presignature_storage;
    let stocked = storage.len_generated().await;
    let late = owner.owned_presignatures().await[0];
    let generating = u64::MAX;
    let mut slot = storage.create_slot(generating, owner.me).await.unwrap();

    // Node 0 has no task for this request, as when it has already ended there.
    let sign_id = super::helpers::sign_request(0, Chain::NEAR).id;
    for (presignature_id, listed) in [
        (late, vec![holder.me, owner.me]),
        (generating, vec![owner.me]),
    ] {
        let id = PositProtocolId::signature(sign_id, RequestKind::Sign, presignature_id, 0);
        owner
            .msg_channel
            .send_posit(owner.me, holder.me, id, PositAction::Start(listed))
            .await;
    }

    // Long enough for a deletion to run, but too short for the listed node's.
    tokio::time::sleep(Duration::from_millis(1500)).await;
    assert!(storage.contains(late).await);
    let share =
        super::helpers::dummy_presignature_with_holders(generating, vec![holder.me, owner.me]);
    assert!(slot.insert(share, owner.me).await);
    drop(slot);
    wait_for_stock(holder, stocked - 1).await;
    assert!(!storage.contains(late).await);
    assert!(!storage.contains(generating).await);
}

/// Send a sign request to one node only.
async fn request_from(node: &MpcFixtureNode, request: &Arc<IndexedSignRequest>) {
    let (entry, _) = node.backlog.insert(Arc::clone(request)).await;
    node.sign_tx
        .send(SignCommand::Request(entry))
        .await
        .unwrap();
}

async fn wait_for_stock(node: &MpcFixtureNode, expected: usize) {
    let reached = tokio::time::timeout(Duration::from_secs(10), async {
        while node.presignature_storage.len_generated().await != expected {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    });
    if reached.await.is_err() {
        let stocked = node.presignature_storage.len_generated().await;
        panic!(
            "node {:?} holds {stocked} presignatures, expected {expected}",
            node.me
        );
    }
}

/// Verify 1:1 triple-pair-to-presignature consumption with no waste.
#[test(tokio::test(flavor = "multi_thread"))]
async fn test_presignature_no_triple_waste() {
    let network = MpcFixtureBuilder::default()
        .only_generate_presignatures()
        // Set a high target so nodes keep generating until triple pairs run out
        .with_min_mine_presignatures(1000)
        .build()
        .await;

    // len_generated() counts triple pairs (each storing two triples).
    let initial_triple_pairs = network[0].triple_storage.len_generated().await;
    assert!(
        initial_triple_pairs > 0,
        "fixture should contain pregenerated triple pairs"
    );
    tracing::info!(
        initial_triple_pairs,
        "starting triple-pair-to-presignature test"
    );

    // Each presignature consumes exactly one triple pair, so ratio is 1:1.
    let expected_presignatures = initial_triple_pairs;
    // assert_presignatures checks per-node ownership count, so divide by number of nodes.
    let expected_per_node = expected_presignatures / network.nodes.len();
    // Wait for all presignatures to be generated from all available triple pairs.
    // assert_presignatures waits until EVERY node owns >= expected_per_node,
    // which means all triple pairs have been consumed (each owner has exactly
    // expected_per_node triple pairs to convert).
    network
        .assert_presignatures(expected_per_node, Duration::from_secs(180))
        .await;

    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let mut all_drained = true;

            for node in &network.nodes {
                if node.triple_storage.len_by_owner(node.me).await != 0 {
                    all_drained = false;
                    break;
                }
            }

            if all_drained {
                break;
            }

            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("triple pairs should drain after presignatures are generated");

    // Verify every node consumed all its triple pairs and produced the expected presignatures.
    for node in &network.nodes {
        let remaining_triples = node.triple_storage.len_by_owner(node.me).await;
        let owned_presignatures = node.presignature_storage.len_by_owner(node.me).await;

        tracing::info!(
            node = ?node.me,
            remaining_triples,
            owned_presignatures,
            expected_per_node,
            "node stats"
        );

        assert_eq!(
            remaining_triples, 0,
            "node {:?} still has {remaining_triples} triple pairs remaining",
            node.me
        );

        assert!(
            owned_presignatures >= expected_per_node,
            "node {:?} expected at least {expected_per_node} presignatures, got {owned_presignatures}",
            node.me
        );
    }
}

/// Test that a node losing their presignatures locally doesn't prevent
/// signatures from going through.
#[test(tokio::test(flavor = "multi_thread"))]
async fn test_sign_missing_presignature() {
    // 3 nodes, threshold 2, should be possible to generate a signature with one
    // node missing their presignatures
    let network = MpcFixtureBuilder::new(3, 2)
        .only_generate_signatures()
        .build()
        .await;

    network
        .assert_presignatures(2, Duration::from_millis(300))
        .await;

    // Now delete presignatures of one node
    let bad_node = 0;
    let success = network.nodes[bad_node].presignature_storage.clear().await;
    assert!(success, "failed to clear presignature storage");
    // give some time for redis to fully delete state
    // (the test is flaky without this delay)
    tokio::time::sleep(Duration::from_secs(1)).await;

    // Now we submit the request
    tracing::info!("sending requests now");
    network.broadcast(&sign_request(0)).await;

    // give 2 minutes to resolve the problem
    // expectation: the node without the presignature will reject a posit, or if
    // they are proposer, a timeout will let the next proposer take over
    let timeout = Duration::from_secs(120);
    let actions = network.assert_publish_actions(1, timeout).await;

    let msg_log = network.output.msg_log.lock().await;
    msg_log.print_summary();

    assert_eq!(actions.len(), 1);
}

/// Test that a node losing their presignatures locally doesn't prevent
/// signatures from going through, even if it happens after the posits were
/// accepted.
#[test(tokio::test(flavor = "multi_thread"))]
async fn test_sign_missing_presignature_after_posits() {
    // never send signature messages and trigger presignature deletion when this
    // node would be involved in signing the first time
    fn create_filter(tx: oneshot::Sender<()>) -> MessageFilter {
        let mut maybe_tx = Some(tx);
        Box::new(move |SendMessage { message: msg, .. }| match msg {
            mpc_node::protocol::Message::Signature(_signature_message) => {
                if let Some(tx) = maybe_tx.take() {
                    tx.send(()).unwrap();
                };
                false
            }
            _ => true,
        })
    }

    // trigger deletion of presignatures when signature messages start
    let (tx, rx) = oneshot::channel();

    // 3 nodes, threshold 2, should be possible to generate a signature with one
    // node missing their presignatures
    // note: bad node must not be the first proposer for this test to work as intended
    let bad_node = 1;
    let network = MpcFixtureBuilder::new(3, 2)
        .only_generate_signatures()
        .with_outgoing_message_filter(bad_node, create_filter(tx))
        .build()
        .await;

    network
        .assert_presignatures(2, Duration::from_millis(300))
        .await;

    // Now we submit the request
    tracing::info!("sending requests now");
    network.broadcast(&sign_request(0)).await;

    // Wait for first round of posits to go through.
    tokio::time::timeout(Duration::from_millis(5000), rx)
        .await
        .expect("should quickly start signing")
        .unwrap();

    // Now delete presignatures of one node, which will make it reject future posits
    let success = network.nodes[bad_node].presignature_storage.clear().await;
    assert!(success, "failed to clear presignature storage");
    // give some time for redis to fully delete state
    // (the test is flaky without this delay)
    tokio::time::sleep(Duration::from_secs(1)).await;

    // give 2 minutes to resolve the problem
    // expectation: The current signature fails and eventually a new round of
    // posits starts. Then, the node without the presignature will reject a
    // posit, or if they are proposer, a timeout will let the next
    // proposer take over.
    let timeout = Duration::from_secs(120);
    let actions = network.assert_publish_actions(1, timeout).await;

    let msg_log = network.output.msg_log.lock().await;
    msg_log.print_summary();

    assert_eq!(actions.len(), 1);
}

#[test(tokio::test(flavor = "multi_thread"))]
async fn test_triples_message_count() {
    let network = MpcFixtureBuilder::default()
        .only_generate_triples()
        .with_message_collector(Arc::new(Mutex::new(MessageCounter::default())))
        .build()
        .await;

    network.assert_triples(1, Duration::from_secs(120)).await;

    // This prints a summary of all sent message counts for debugging
    let msg_log = network.output.msg_log.lock().await;
    msg_log.print_summary();

    // Check there are not too many sent messages.
    //
    // Per triple, a pair's multiplication receiver sends at most 16 messages and its sender
    // at most 141; which node is the sender alternates with the session id.
    //
    // Note: We don't actually care about these specific numbers. But we want to
    // understand what the numbers are and check they do not increase unexpectedly.
    let counter = msg_log.clone_as_message_counter().unwrap();
    let counts: HashMap<_, u64> = counter
        .link_stats()
        .flat_map(|(from, to, link_stats)| {
            link_stats
                .message_counts
                .iter()
                .filter(|(key, _)| key.contains("Triple"))
                .map(move |(key, num)| ((from, to, key.clone()), *num))
        })
        .collect();
    for ((from, to, key), num) in &counts {
        assert!(
            *num <= 141,
            "{from:?} -> {to:?} sent {num} messages for {key}"
        );
        let back = counts.get(&(*to, *from, key.clone())).copied().unwrap_or(0);
        assert!(
            (*num).min(back) <= 16,
            "{from:?} <-> {to:?} both sent more than 16 messages for {key}"
        );
    }
}

#[test(tokio::test(flavor = "multi_thread"))]
async fn test_presignature_message_count() {
    let network = MpcFixtureBuilder::default()
        .only_generate_presignatures()
        .with_message_collector(Arc::new(Mutex::new(MessageCounter::default())))
        .build()
        .await;

    network
        .assert_presignatures(1, Duration::from_secs(10))
        .await;

    // This prints a summary of all sent message counts for debugging
    let msg_log = network.output.msg_log.lock().await;
    msg_log.print_summary();

    // Check there are not too many sent messages.
    // There should be exactly 2 messages per link for finished protocols.
    // But fewer messages are observed for ongoing protocols that already
    // started but got interrupted.
    for (from, to, link_stats) in msg_log.clone_as_message_counter().unwrap().link_stats() {
        for (key, num) in &link_stats.message_counts {
            if key.contains("Presignature") {
                assert!(*num <= 2, "{from:?} -> {to:?} sent {num} messages");
            }
        }
    }
}

#[test(tokio::test(flavor = "multi_thread"))]
async fn test_signature_message_count() {
    let network = MpcFixtureBuilder::default()
        .only_generate_signatures()
        .with_message_collector(Arc::new(Mutex::new(MessageCounter::default())))
        .build()
        .await;

    network
        .assert_presignatures(2, Duration::from_millis(300))
        .await;

    tracing::info!("sending requests now");
    network.broadcast(&sign_request(0)).await;

    network
        .assert_publish_actions(1, Duration::from_secs(10))
        .await;

    // This prints a summary of all sent message counts for debugging
    let msg_log = network.output.msg_log.lock().await;
    msg_log.print_summary();

    // Check message counts are as expected. Right now, the expectation is:
    // Exactly 1 message per link
    for (from, to, link_stats) in msg_log.clone_as_message_counter().unwrap().link_stats() {
        for (key, num) in &link_stats.message_counts {
            if key.contains("Signature") {
                assert_eq!(1, *num, "{from:?} -> {to:?} sent {num} messages");
            }
        }
    }
}

#[test]
fn test_filter_artifacts_on_all_nodes() {
    use super::helpers::dummy_pair;
    use cait_sith::protocol::Participant;

    let p0 = Participant::from(0);
    let p1 = Participant::from(1);
    let p2 = Participant::from(2);

    // Artifact 1 on all nodes, artifact 2 only on p0 and p1, artifact 3 only on p0
    let mut data = BTreeMap::new();
    data.insert(
        p0,
        BTreeMap::from([(p0, vec![dummy_pair(1), dummy_pair(2), dummy_pair(3)])]),
    );
    data.insert(
        p1,
        BTreeMap::from([(p1, vec![dummy_pair(1), dummy_pair(2)])]),
    );
    data.insert(p2, BTreeMap::from([(p2, vec![dummy_pair(1)])]));

    let filtered = filter_artifacts_on_all_nodes(data);

    // Only artifact 1 should survive
    for owners in filtered.values() {
        let ids: Vec<_> = owners.values().flatten().map(|a| a.id).collect();
        assert_eq!(ids, vec![1]);
    }
}

#[test]
fn test_truncate_per_owner() {
    use super::helpers::dummy_pair;
    use cait_sith::protocol::Participant;

    let p0 = Participant::from(0);
    let p1 = Participant::from(1);

    // Two nodes, each with 3 items for the same owner, truncated to 2.
    // Both nodes should keep the same 2 IDs.
    let mut data = BTreeMap::new();
    data.insert(
        p0,
        BTreeMap::from([(p0, vec![dummy_pair(1), dummy_pair(2), dummy_pair(3)])]),
    );
    data.insert(
        p1,
        BTreeMap::from([(p0, vec![dummy_pair(1), dummy_pair(2), dummy_pair(3)])]),
    );
    let result = truncate_per_owner(data, 2);
    assert_eq!(result[&p0][&p0].len(), 2);
    assert_eq!(result[&p1][&p0].len(), 2);
    // Same IDs on both nodes
    let ids0: Vec<_> = result[&p0][&p0].iter().map(|a| a.id).collect();
    let ids1: Vec<_> = result[&p1][&p0].iter().map(|a| a.id).collect();
    assert_eq!(ids0, ids1);
}

#[test]
#[should_panic]
fn test_truncate_per_owner_insufficient() {
    use super::helpers::dummy_pair;
    use cait_sith::protocol::Participant;

    let p = Participant::from(0);

    // 1 item but need 2
    let mut data = BTreeMap::new();
    data.insert(p, BTreeMap::from([(p, vec![dummy_pair(1)])]));
    truncate_per_owner(data, 2);
}

/// Assert that every artifact owned by any node lists all nodes as holders and
/// participants, and that every other node stores it too.
async fn assert_full_participation<A: ProtocolArtifact>(
    network: &MpcFixture,
    label: &str,
    storage: impl Fn(&MpcFixtureNode) -> &ProtocolStorage<A>,
) {
    let all_participants = network.sorted_participants();

    for node in &network.nodes {
        let owned = storage(node).fetch_owned().await.unwrap();
        for id in owned {
            let holders = storage(node).fetch_holders(id).await;
            assert_eq!(
                holders, all_participants,
                "{label} {id} on {:?} should have all participants as holders",
                node.me
            );

            let participants = storage(node).fetch_participants(id).await;
            assert_eq!(
                participants, all_participants,
                "{label} {id} on {:?} should list all nodes as participants",
                node.me
            );

            // Peers finish the protocol independently of the owner, so give them time.
            for peer in network.nodes.iter().filter(|peer| peer.me != node.me) {
                tokio::time::timeout(Duration::from_secs(20), async {
                    while !storage(peer).contains_by_owner(id, node.me).await {
                        tokio::time::sleep(Duration::from_millis(50)).await;
                    }
                })
                .await
                .unwrap_or_else(|_| {
                    panic!(
                        "{label} {id} owned by {:?} should be present on {:?}",
                        node.me, peer.me
                    )
                });
            }
        }
    }
}

/// Generate triples with all nodes available and verify everybody participated.
#[test(tokio::test(flavor = "multi_thread"))]
async fn test_everybody_participate_triple_protocol() {
    let network = MpcFixtureBuilder::default()
        .only_generate_triples()
        .with_min_mine_triple_pairs(1)
        // One proposal per node at a time keeps nodes responsive enough that every
        // posit is accepted by all peers before the proposer stops waiting.
        .with_max_mine_generations(1)
        .build()
        .await;

    network.assert_triples(1, Duration::from_secs(180)).await;
    assert_full_participation(&network, "triple", |node| &node.triple_storage).await;
}

/// Generate presignatures with all nodes available and verify everybody participated.
#[test(tokio::test(flavor = "multi_thread"))]
async fn test_everybody_participate_presignature_protocol() {
    let network = MpcFixtureBuilder::default()
        .only_generate_presignatures()
        .with_min_mine_presignatures(1)
        // One proposal per node at a time keeps nodes responsive enough that every
        // posit is accepted by all peers before the proposer stops waiting.
        .with_max_mine_generations(1)
        .build()
        .await;

    network
        .assert_presignatures(1, Duration::from_secs(180))
        .await;
    assert_full_participation(&network, "presignature", |node| &node.presignature_storage).await;
}
