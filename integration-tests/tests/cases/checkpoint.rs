//! Tests checkpoint consensus alignment via peer-to-peer HTTP fetch.

use integration_tests::mpc_fixture::{MpcFixtureBuilder, mock_stream::MockStream};
use mpc_chain_integration_core::StateManager;
use mpc_node::backlog::Backlog;
use mpc_node::backlog::consensus::fetch_settled;
use mpc_node::backlog::mock::{BacklogTestExt, mock_root_pk};
use mpc_node::mesh::MeshState;
use mpc_node::mesh::connection::NodeStatus;
use mpc_node::node_client::NodeClient;
use mpc_node::protocol::ParticipantInfo;
use mpc_node::storage::CheckpointStorage;
use mpc_primitives::{Chain, CheckpointDigest, CheckpointWithResets, SignId};
use near_sdk::AccountId;
use std::collections::HashSet;
use std::time::Duration;
use test_log::test;

/// Rebases `backlog` onto `settled`, as the indexer's supervisor does.
async fn follow(backlog: &Backlog, settled: CheckpointDigest, mesh_state: MeshState) {
    let (_mesh_tx, mesh_rx) = tokio::sync::watch::channel(mesh_state);
    let client = NodeClient::new();
    let me = "following.near".parse().unwrap();
    let settled = CheckpointWithResets::new(0, settled);
    let wanted = backlog.checkpoints().on_settled(Some(settled)).await;
    let wanted = wanted.expect("the node should rebase");
    let checkpoint = fetch_settled(wanted.checkpoint, backlog, &mesh_rx, &client, &me).await;
    backlog.rebase(0, &checkpoint, mock_root_pk()).await;
}

#[test(tokio::test(flavor = "multi_thread"))]
async fn test_web_server_serves_checkpoint() {
    let mut network = MpcFixtureBuilder::default()
        .only_generate_signatures()
        .with_mock_stream(Chain::Ethereum, MockStream::default())
        .await
        .build()
        .await;

    network.wait_for_running().await;
    network.assert_triples(4, Duration::from_secs(30)).await;
    network
        .assert_presignatures(4, Duration::from_secs(30))
        .await;

    let chain = Chain::Ethereum;
    let interval = mpc_node::backlog::checkpoint_interval(chain).unwrap();

    // Create checkpoint on node 0
    let cp = network.nodes[0]
        .backlog
        .set_processed_block(chain, interval)
        .await
        .expect("auto-checkpoint");
    let digest = cp.digest();
    let hex_digest = hex::encode(digest);

    // Start web interface on node 0
    let account_id0: AccountId = "peer0.near".parse().unwrap();
    let port = network.nodes[0]
        .start_web_interface(account_id0)
        .await
        .expect("web interface");
    let url = format!("http://127.0.0.1:{port}");

    tokio::time::sleep(Duration::from_millis(100)).await;

    // Query the checkpoint endpoint directly
    let client = reqwest::Client::new();
    let query_url = format!("{url}/checkpoint?query=Ethereum:0x{hex_digest}");
    let resp = client
        .get(&query_url)
        .timeout(Duration::from_secs(5))
        .send()
        .await
        .expect("HTTP request should succeed");

    assert!(
        resp.status().is_success(),
        "checkpoint endpoint should return 200, got {}",
        resp.status()
    );

    let body = resp.bytes().await.unwrap();
    let response: mpc_node::web::CheckpointResponse =
        ciborium::from_reader(body.as_ref()).expect("should deserialize checkpoint");
    assert_eq!(response.version, mpc_node::CHECKPOINT_VERSION);
    let checkpoints = response.facts;

    let retrieved = checkpoints
        .get(&chain)
        .expect("should have ethereum checkpoint");
    assert_eq!(
        retrieved.block_height, interval,
        "retrieved checkpoint height should match"
    );
    assert_eq!(
        mpc_node::backlog::Checkpoint::from(retrieved.clone()).digest(),
        digest,
        "retrieved checkpoint digest should match"
    );
}

#[test(tokio::test(flavor = "multi_thread"))]
async fn test_consensus_alignment_peer_fetch() {
    let mut network = MpcFixtureBuilder::default()
        .only_generate_signatures()
        .with_mock_stream(Chain::Ethereum, MockStream::default())
        .await
        .build()
        .await;

    network.wait_for_running().await;
    network.assert_triples(4, Duration::from_secs(30)).await;
    network
        .assert_presignatures(4, Duration::from_secs(30))
        .await;

    let chain = Chain::Ethereum;
    let interval = mpc_node::backlog::checkpoint_interval(chain).unwrap();

    // Node 0: create checkpoint
    let cp = network.nodes[0]
        .backlog
        .set_processed_block(chain, interval)
        .await
        .expect("auto-checkpoint");
    let digest = cp.digest();
    let expected_height = cp.block_height;

    // Start web interface on node 0
    let account_id0: AccountId = "peer0.near".parse().unwrap();
    let port = network.nodes[0]
        .start_web_interface(account_id0.clone())
        .await
        .expect("web interface");
    let url = format!("http://127.0.0.1:{port}");
    tokio::time::sleep(Duration::from_millis(100)).await;

    // Sanity check: web server can serve the checkpoint
    {
        let client = reqwest::Client::new();
        let hex_digest = hex::encode(digest);
        let query_url = format!("{url}/checkpoint?query=Ethereum:0x{hex_digest}");
        let resp = client.get(&query_url).send().await.unwrap();
        let body = resp.bytes().await.unwrap();
        let response: mpc_node::web::CheckpointResponse =
            ciborium::from_reader(body.as_ref()).unwrap();
        assert_eq!(response.version, mpc_node::CHECKPOINT_VERSION);
        assert!(
            response.facts.contains_key(&chain),
            "web server should serve the checkpoint"
        );
    }

    // Build MeshState with node 0 as active participant
    let mut mesh_state = MeshState::default();
    let mut info = ParticipantInfo::new(0);
    info.url = url;
    info.account_id = account_id0;
    mesh_state.update(
        cait_sith::protocol::Participant::from(0u32),
        NodeStatus::Active,
        info,
    );

    // Fresh persisted backlog (simulates a node that just started)
    let fresh_storage = CheckpointStorage::in_memory();
    let fresh_backlog = Backlog::persisted(fresh_storage.clone());
    let settled = CheckpointDigest::new(chain, expected_height, digest);
    follow(&fresh_backlog, settled, mesh_state).await;

    assert_eq!(
        fresh_backlog.get_processed_block(chain).await,
        Some(expected_height)
    );
    let base = fresh_storage.load_start(chain).await.unwrap();
    assert_eq!(base.map(|(_, base)| base.digest()), Some(digest));
}

/// A reset must converge divergent nodes on byte-identical local state.
///
/// This is the property the canonical reset checkpoint buys. Every node
/// rebuilds the same checkpoint from `(chain, height)` alone, so no node's
/// pre-reset backlog can survive into the state it restarts from. A reset that
/// merely rewound the cursor would leave each node holding whatever it had,
/// and their first post-reset checkpoints would not agree.
///
/// The mesh is left empty throughout: no peer has ever held this checkpoint,
/// so convergence must not depend on fetching it from one.
#[test(tokio::test(flavor = "multi_thread"))]
async fn test_reset_converges_divergent_nodes() {
    let chain = Chain::Ethereum;
    let interval = mpc_node::backlog::checkpoint_interval(chain).unwrap();
    let resume_after = interval * 20;

    let network = MpcFixtureBuilder::default()
        .only_generate_signatures()
        .with_mock_stream(chain, MockStream::default())
        .await
        .build()
        .await;
    network.wait_for_running().await;

    // Diverge every node: a different pending request and a different cursor,
    // which is exactly the state that makes post-reset digests disagree if a
    // reset preserves it.
    for (index, node) in network.nodes.iter().enumerate() {
        let sign_id = SignId::new([index as u8 + 1; 32]);
        node.backlog.insert_mock_sign(sign_id, chain).await;
        node.backlog
            .set_processed_block(chain, interval * (index as u64 + 3))
            .await;
    }

    let digests_before: HashSet<[u8; 32]> = {
        let mut digests = HashSet::new();
        for node in &network.nodes {
            digests.insert(node.backlog.checkpoint(chain).await.unwrap().digest());
        }
        digests
    };
    assert_eq!(
        digests_before.len(),
        network.nodes.len(),
        "every node must produce a distinct checkpoint digest before reset"
    );

    // Governance settles the canonical reset checkpoint. Each node rebases
    // onto it with no peer reachable.
    let settled = CheckpointDigest {
        chain,
        height: resume_after,
        digest: mpc_primitives::reset_checkpoint_digest(chain, resume_after),
    };
    for node in &network.nodes {
        follow(&node.backlog, settled, MeshState::default()).await;
        assert_eq!(
            node.backlog.get_processed_block(chain).await,
            Some(resume_after)
        );
    }

    // Every node now holds the same checkpoint, byte for byte, with an empty
    // backlog and the same cursor.
    let mut checkpoints_after = Vec::new();
    for node in &network.nodes {
        checkpoints_after.push(
            node.backlog
                .checkpoints()
                .highest(chain)
                .await
                .unwrap()
                .expect("every node should hold the reset checkpoint"),
        );
    }
    assert_eq!(
        checkpoints_after
            .iter()
            .map(|checkpoint| checkpoint.digest())
            .collect::<HashSet<_>>(),
        HashSet::from([mpc_primitives::reset_checkpoint_digest(chain, resume_after)]),
        "all nodes must converge on the canonical reset checkpoint"
    );
    for checkpoint in &checkpoints_after {
        assert_eq!(checkpoint.block_height, resume_after);
        assert!(
            checkpoint.pending_requests.is_empty(),
            "a node's pre-reset backlog must not survive the reset"
        );
    }

    // And the next checkpoint each produces agrees too, which is what lets
    // consensus settle again after a reset.
    let mut next_digests = HashSet::new();
    for node in &network.nodes {
        node.backlog
            .set_processed_block(chain, resume_after + interval)
            .await;
        next_digests.insert(node.backlog.checkpoint(chain).await.unwrap().digest());
    }
    assert_eq!(
        next_digests.len(),
        1,
        "post-reset checkpoints must agree across nodes"
    );
}
