use super::supervisor::run_supervised;
use crate::backlog::mock::{BacklogTestExt, mock_sign_request, mock_signature_output};
use crate::backlog::{Backlog, Bidirectional, Executing};
use crate::mesh::MeshState;
use crate::node_client::NodeClient;
use crate::rpc::{ContractStateWatcher, RpcAction};
use crate::sign_bidirectional::{SDK_ALGO, SDK_DEST, SDK_PARAMS};
use crate::storage::checkpoint_storage::CheckpointStorage;
use crate::stream::StreamContext;
use crate::stream::test_utils::{
    run_stream_with_two_node_mesh, signature_responded_event, test_bidirectional_tx,
    test_rpc_channel, test_sign_args,
};
use crate::types::SignCommand;
use async_trait::async_trait;
use cait_sith::protocol::Participant;
use mpc_chain_integration_core::utils::retry::SharedBackoff;
use mpc_chain_integration_core::{ChainIndexer, StateManager};
use mpc_chain_solana::Pubkey;
use mpc_primitives::{Chain, ChainEvent, IndexedSignRequest, SignArgs, SignId};
use mpc_utils::time::current_unix_timestamp;
use near_primitives::types::AccountId;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{mpsc, watch};
use tokio::time::timeout;
use tokio_util::sync::CancellationToken;

/// A mock `ChainIndexer` that emits a scripted sequence of `ChainEvent`s, then
/// exits `Ok` (shutting the supervisor down). A `None` entry terminates early.
macro_rules! impl_test_indexer {
    ($indexer:ident, $chain:expr) => {
        pub struct $indexer {
            events: Vec<Option<ChainEvent>>,
        }

        impl $indexer {
            pub fn new(events: Vec<Option<ChainEvent>>) -> Self {
                Self { events }
            }
        }

        #[async_trait]
        impl ChainIndexer for $indexer {
            const CHAIN: Chain = $chain;

            async fn run(
                &self,
                events_tx: mpsc::Sender<ChainEvent>,
                cancel: CancellationToken,
            ) -> anyhow::Result<()> {
                for event in &self.events {
                    let Some(event) = event else {
                        return Ok(());
                    };
                    tokio::select! {
                        _ = cancel.cancelled() => return Ok(()),
                        res = events_tx.send(event.clone()) => {
                            if res.is_err() {
                                return Ok(());
                            }
                        }
                    }
                }
                Ok(())
            }
        }
    };
}

impl_test_indexer!(SolanaTestIndexer, Chain::Solana);
impl_test_indexer!(EthereumTestIndexer, Chain::Ethereum);

/// Through the supervisor's whole recovery: a node restarted with a stored signature publishes
/// it instead of signing again.
#[tokio::test]
async fn a_supervised_restart_publishes_a_stored_signature() {
    let chain = Chain::Solana;
    let storage = crate::storage::checkpoint_storage::CheckpointStorage::in_memory();
    let request = mock_sign_request(SignId::new([1u8; 32]), chain);
    let (root_pk, output) = crate::backlog::mock::mock_signature_output(&request.args);
    Backlog::persisted(storage.clone())
        .insert(Arc::clone(&request))
        .await
        .0
        .advance(
            root_pk,
            &output,
            crate::backlog::mock::mock_participants(),
            true,
        )
        .await
        .unwrap();

    let indexer = SolanaTestIndexer::new(vec![
        Some(ChainEvent::SignRequest {
            request: Arc::clone(&request),
            block_timestamp: None,
        }),
        Some(ChainEvent::CatchupCompleted),
        None,
    ]);
    let (sign_tx, mut sign_rx) = mpsc::channel(4);
    let (contract_watcher, _tx) = ContractStateWatcher::with_running(
        &"test.near".parse::<AccountId>().unwrap(),
        root_pk,
        0,
        Default::default(),
    );
    let (_mesh_state_tx, mesh_state_rx) = watch::channel(MeshState::default());
    let (_cp_tx, cp_rx) = watch::channel(None);
    let (rpc, mut rpc_rx) = test_rpc_channel(4);
    let restarted = Backlog::persisted(storage.clone());

    run_supervised(
        indexer,
        StreamContext::builder()
            .delay_monitor(crate::stream::DelayMonitor::spawn())
            .backlog(restarted.clone())
            .sign_tx(sign_tx)
            .rpc(rpc)
            .contract_watcher(contract_watcher)
            .mesh_state(mesh_state_rx)
            .node_client(NodeClient::new())
            .checkpoints_rx(cp_rx)
            .build(),
        mpc_chain_integration_core::NoopChainTelemetry,
        SharedBackoff::new(),
    )
    .await
    .expect("supervisor should exit cleanly");

    assert!(sign_rx.try_recv().is_err(), "nothing is signed again");
    let published = timeout(Duration::from_secs(1), rpc_rx.recv()).await;
    assert!(
        matches!(published, Ok(Some(RpcAction::Publish(action)))
            if action.request.id == request.id),
        "the proposer publishes it"
    );
    assert_eq!(restarted.publishable_requests(chain).await.len(), 1);
    assert!(
        storage
            .load_local(chain)
            .await
            .unwrap()
            .iter()
            .any(|(id, _)| *id == request.id)
    );
}

#[tokio::test]
async fn test_stream_handles_sign_and_respond() {
    let backlog = Backlog::new();
    let sign_id = SignId::new([1u8; 32]);
    let request = mock_sign_request(sign_id, Chain::Solana);

    let root_sk = k256::SecretKey::random(&mut rand::thread_rng());
    let root_pk = root_sk.public_key().to_projective().to_affine();

    // Prepare a respond event that matches the sign id
    let mpc_sig = mpc_crypto::generate_signature(&root_sk, &request.args);
    let sig_responded = signature_responded_event(sign_id, mpc_sig, Chain::Solana);
    let indexer = SolanaTestIndexer::new(vec![
        Some(ChainEvent::CatchupCompleted),
        Some(ChainEvent::SignRequest {
            request: Arc::clone(&request),
            block_timestamp: None,
        }),
        Some(ChainEvent::Respond(sig_responded)),
        None,
    ]);

    let (sign_tx, mut sign_rx) = mpsc::channel(4);

    let (contract_watcher, _tx) = ContractStateWatcher::with_running(
        &"test.near".parse::<AccountId>().unwrap(),
        root_pk,
        0,
        Default::default(),
    );
    let (_mesh_state_tx, mesh_state_rx) = watch::channel(MeshState::default());
    let (_cp_tx, cp_rx) = watch::channel(None);
    let node_client = NodeClient::new();
    let (rpc, _rpc_rx) = test_rpc_channel(4);

    // Run the indexer
    run_supervised(
        indexer,
        StreamContext::builder()
            .delay_monitor(crate::stream::DelayMonitor::spawn())
            .backlog(backlog.clone())
            .sign_tx(sign_tx.clone())
            .rpc(rpc)
            .contract_watcher(contract_watcher)
            .mesh_state(mesh_state_rx)
            .node_client(node_client)
            .checkpoints_rx(cp_rx)
            .build(),
        mpc_chain_integration_core::NoopChainTelemetry,
        SharedBackoff::new(),
    )
    .await
    .expect("supervisor should exit cleanly");

    // We should have received the Request then Completion
    let msg1 = timeout(Duration::from_secs(1), sign_rx.recv())
        .await
        .unwrap()
        .unwrap();
    match msg1 {
        SignCommand::Request(req) => assert_eq!(req.sign_id(), sign_id),
        _ => panic!("expected request"),
    }

    let msg2 = timeout(Duration::from_secs(1), sign_rx.recv())
        .await
        .unwrap()
        .unwrap();
    match msg2 {
        SignCommand::Completion(id) => assert_eq!(id, sign_id),
        _ => panic!("expected completion"),
    }
}

/// Build a `SignKind::SignBidirectional` request from Solana to Ethereum.
/// Returns `(Arc<IndexedSignRequest>, SignArgs, SecretKey)`
fn build_solana_to_ethereum_bidirectional_request(
    seed: u8,
) -> (Arc<IndexedSignRequest>, SignArgs, k256::SecretKey) {
    use mpc_primitives::SignBidirectionalEvent as SBE;

    let sign_id = SignId::new([seed; 32]);
    let args = test_sign_args(seed);

    // Minimal legacy unsigned Ethereum tx encoded as RLP so sign_and_hash can parse it
    let mut rlp_s = rlp::RlpStream::new_list(9);
    rlp_s.append(&0u64); // nonce
    rlp_s.append(&0u64); // gasPrice
    rlp_s.append(&0u64); // gasLimit
    rlp_s.append(&vec![0x11u8; 20]); // to
    rlp_s.append(&0u64); // value
    rlp_s.append(&Vec::<u8>::new()); // data
    rlp_s.append(&1u64); // chain_id
    rlp_s.append(&0u64);
    rlp_s.append(&0u64);
    let unsigned_rlp = rlp_s.out().to_vec();

    let sign_bidir = SBE {
        sender: Default::default(),
        serialized_transaction: unsigned_rlp,
        caip2_id: Chain::Ethereum.caip2_chain_id().to_string(),
        key_version: mpc_primitives::LATEST_MPC_KEY_VERSION,
        deposit: 0,
        path: "".to_string(),
        algo: SDK_ALGO.to_string(),
        dest: SDK_DEST.to_string(),
        params: SDK_PARAMS.to_string(),
        chain: Chain::Solana,
        chain_ctx: Some(Pubkey::new_unique().to_bytes().to_vec()),
        output_deserialization_schema: vec![],
        respond_serialization_schema: br#"[{"name":"output","type":"bool"}]"#.to_vec(),
    };

    let request = IndexedSignRequest::sign_bidirectional(
        sign_id,
        args.clone(),
        Chain::Solana,
        current_unix_timestamp(),
        sign_bidir,
    );

    let root_sk = k256::SecretKey::random(&mut rand::thread_rng());
    (Arc::new(request), args, root_sk)
}

/// Receiving a `ChainEvent::SignRequest` with a bidirectional event should
/// insert it into the backlog and enqueue a `SignCommand`.
#[tokio::test]
async fn test_bidirectional_sign_request_enqueues_command() {
    let backlog = Backlog::new();
    let (request, _args, root_sk) = build_solana_to_ethereum_bidirectional_request(42);
    let sign_id = request.id;
    let root_pk = root_sk.public_key().to_projective().to_affine();
    let indexer = SolanaTestIndexer::new(vec![
        Some(ChainEvent::CatchupCompleted),
        Some(ChainEvent::SignRequest {
            request: Arc::clone(&request),
            block_timestamp: None,
        }),
        None,
    ]);

    let (sign_tx, mut sign_rx) = mpsc::channel(8);
    let (contract_watcher, _tx) = ContractStateWatcher::with_running(
        &"test.near".parse::<AccountId>().unwrap(),
        root_pk,
        0,
        Default::default(),
    );
    let (_mesh_state_tx, mesh_state_rx) = watch::channel(MeshState::default());
    let (_cp_tx, cp_rx) = watch::channel(None);
    let node_client = NodeClient::new();
    let (rpc, _rpc_rx) = test_rpc_channel(8);

    run_supervised(
        indexer,
        StreamContext::builder()
            .delay_monitor(crate::stream::DelayMonitor::spawn())
            .backlog(backlog.clone())
            .sign_tx(sign_tx)
            .rpc(rpc)
            .contract_watcher(contract_watcher)
            .mesh_state(mesh_state_rx)
            .node_client(node_client)
            .checkpoints_rx(cp_rx)
            .build(),
        mpc_chain_integration_core::NoopChainTelemetry,
        SharedBackoff::new(),
    )
    .await
    .expect("supervisor should exit cleanly");

    // A SignCommand::Request should have been emitted for the bidirectional request
    let msg = timeout(Duration::from_secs(1), sign_rx.recv())
        .await
        .unwrap()
        .unwrap();

    match msg {
        SignCommand::Request(req) => assert_eq!(req.sign_id(), sign_id),
        other => panic!("expected SignCommand::Request, got {other:?}"),
    }

    // The request should be persisted in the backlog after the sign request is processed
    let entry = backlog
        .get(Chain::Solana, &sign_id)
        .await
        .expect("bidirectional sign request should be tracked in the backlog");

    assert_matches!(
        entry.request().kind,
        mpc_primitives::SignKind::SignBidirectional(_)
    );
}

/// A `ChainEvent::Respond` against an entry that is already in `PendingPublish`
/// should advance it to `PendingExecution` and register an execution watcher on
/// the target chain.
#[tokio::test]
async fn test_respond_event_advances_to_pending_execution() {
    let backlog = Backlog::new();
    let (request, args, root_sk) = build_solana_to_ethereum_bidirectional_request(7);
    let sign_id = request.id;
    let root_pk = root_sk.public_key().into();

    // Pre-seed the backlog with the bidirectional entry and mark it as already
    // published so the incoming respond event advances it into execution pending.
    let mpc_sig = mpc_crypto::generate_signature(&root_sk, &args);
    let output = cait_sith::FullSignature {
        big_r: mpc_sig.big_r,
        s: mpc_sig.s,
    };
    backlog
        .insert_bidirectional(request)
        .await
        .advance(root_pk, &output, vec![], true)
        .await
        .unwrap();

    let sig_responded = signature_responded_event(sign_id, mpc_sig, Chain::Solana);
    let indexer = SolanaTestIndexer::new(vec![
        Some(ChainEvent::CatchupCompleted),
        Some(ChainEvent::Respond(sig_responded)),
        None,
    ]);

    let (sign_tx, _sign_rx) = mpsc::channel(8);
    let (contract_watcher, _tx) = ContractStateWatcher::with_running(
        &"test.near".parse::<AccountId>().unwrap(),
        root_pk,
        0,
        Default::default(),
    );
    let (_mesh_state_tx, mesh_state_rx) = watch::channel(MeshState::default());
    let (_cp_tx, cp_rx) = watch::channel(None);
    let node_client = NodeClient::new();
    let (rpc, _rpc_rx) = test_rpc_channel(8);

    run_supervised(
        indexer,
        StreamContext::builder()
            .delay_monitor(crate::stream::DelayMonitor::spawn())
            .backlog(backlog.clone())
            .sign_tx(sign_tx)
            .rpc(rpc)
            .contract_watcher(contract_watcher)
            .mesh_state(mesh_state_rx)
            .node_client(node_client)
            .checkpoints_rx(cp_rx)
            .build(),
        mpc_chain_integration_core::NoopChainTelemetry,
        SharedBackoff::new(),
    )
    .await
    .expect("supervisor should exit cleanly");

    // The respond event should have advanced the entry to PendingExecution and
    // registered an execution watcher for the derived bidirectional tx on the
    // target chain (Ethereum).
    assert!(
        backlog
            .get_by::<Bidirectional<Executing>>(Chain::Solana, &sign_id)
            .await
            .is_some(),
        "expected Bidirectional Executing in backlog"
    );

    let watchers = backlog.get_execution_watchers(Chain::Ethereum).await;
    assert_eq!(watchers.len(), 1, "expected exactly one execution watcher");
    let watched_sign_id = watchers.values().next().unwrap()[0].sign_id;
    assert_eq!(watched_sign_id, sign_id);
}

/// `process_execution_confirmed` on a watched bidirectional tx should advance the
/// source-chain entry into a follow-up `RespondBidirectional` request and enqueue
/// a new `SignCommand::Request` carrying that request.
#[tokio::test]
async fn test_execution_confirmation_advances_to_respond_bidirectional() {
    use mpc_primitives::{ExecutionOutcome, SignKind};

    let backlog = Backlog::new();
    let seed = 42;
    let sign_id = SignId::new([seed; 32]);

    // Pre-seed the backlog with a bidirectional request
    let (request, _args, _root_sk) = build_solana_to_ethereum_bidirectional_request(seed);
    let program_id_bytes = match &request.kind {
        mpc_primitives::SignKind::SignBidirectional(event) => event.chain_ctx.clone(),
        _ => unreachable!("helper always produces a SignBidirectional request"),
    };
    let tx = Arc::new(test_bidirectional_tx(seed, Chain::Solana, Chain::Ethereum));
    let tx_id = tx.id;
    let (pk, output) = mock_signature_output(&request.args);
    backlog
        .insert_bidirectional(request)
        .await
        .advance(pk, &output, vec![], true)
        .await
        .unwrap()
        .advance(Arc::clone(&tx))
        .await
        .unwrap();

    let (sign_tx, mut sign_rx) = mpsc::channel(8);
    let ctx = crate::stream::test_utils::make_test_stream_context_with_generator_pk(
        backlog.clone(),
        sign_tx,
        true,
    );

    crate::stream::ops::process_execution_confirmed(
        tx_id,
        tx.sign_id(),
        tx.source_chain,
        123u64,
        ExecutionOutcome::Success { output: vec![] },
        &ctx,
        Chain::Ethereum,
        crate::backlog::mock::mock_root_pk(),
    )
    .await
    .expect("execution confirmation should advance to a RespondBidirectional request");

    let msg = timeout(Duration::from_secs(1), sign_rx.recv())
        .await
        .unwrap()
        .unwrap();
    match msg {
        SignCommand::Request(req) => {
            assert_eq!(
                req.sign_id(),
                sign_id,
                "follow-up request should reuse the sign id"
            );
            match &req.request().kind {
                SignKind::RespondBidirectional(rb) => {
                    assert_eq!(rb.tx_id, tx_id, "tx_id should match the watched tx");
                    assert_eq!(
                        rb.chain_ctx, program_id_bytes,
                        "chain_ctx should be forwarded from the originating request",
                    );
                }
                other => panic!("expected RespondBidirectional, got {other:?}"),
            }
        }
        other => panic!("expected SignCommand::Request, got {other:?}"),
    }

    // The watcher should have been consumed by the handler.
    assert!(
        ctx.backlog
            .get_execution_watchers(Chain::Ethereum)
            .await
            .is_empty(),
        "execution watcher should be removed after confirmation"
    );
}

/// The completed entry leaves the backlog, so nothing requeues its completion
/// on `CatchupCompleted`; it has to reach the sign loop during catchup.
#[tokio::test]
async fn test_stream_sends_pre_catchup_ethereum_completion() {
    let storage = CheckpointStorage::in_memory();
    let seeded_backlog = Backlog::persisted(storage.clone());
    let sign_id = SignId::new([99u8; 32]);
    let entry = seeded_backlog
        .insert_mock_sign(sign_id, Chain::Ethereum)
        .await;
    seeded_backlog
        .set_processed_block(Chain::Ethereum, 100)
        .await
        .unwrap();
    seeded_backlog.checkpoint(Chain::Ethereum).await.unwrap();

    let root_sk = k256::SecretKey::random(&mut rand::thread_rng());
    let root_pk = root_sk.public_key().to_projective().to_affine();
    let mpc_sig = mpc_crypto::generate_signature(&root_sk, &entry.request().args);

    let respond = signature_responded_event(sign_id, mpc_sig, Chain::Ethereum);

    let indexer = EthereumTestIndexer::new(vec![
        Some(ChainEvent::Respond(respond)),
        Some(ChainEvent::CatchupCompleted),
        None,
    ]);

    let backlog = Backlog::persisted(storage);
    let (sign_tx, mut sign_rx) = mpsc::channel(8);

    run_stream_with_two_node_mesh(indexer, sign_tx, backlog.clone(), root_pk).await;

    match timeout(Duration::from_secs(1), sign_rx.recv()).await {
        Ok(Some(SignCommand::Completion(id))) => assert_eq!(id, sign_id),
        other => panic!("expected the completion during catchup, got {other:?}"),
    }
    assert!(backlog.get(Chain::Ethereum, &sign_id).await.is_none());
}

#[tokio::test]
async fn test_stream_keeps_the_recovered_ethereum_entry_over_a_replay() {
    let storage = CheckpointStorage::in_memory();
    let seeded_backlog = Backlog::persisted(storage.clone());
    let sign_id = SignId::new([100u8; 32]);
    let args = test_sign_args(5);
    let recovered_timestamp = current_unix_timestamp();
    let replayed_timestamp = recovered_timestamp.saturating_add(1);

    seeded_backlog
        .insert(Arc::new(IndexedSignRequest::sign(
            sign_id,
            args.clone(),
            Chain::Ethereum,
            recovered_timestamp,
        )))
        .await;
    seeded_backlog
        .set_processed_block(Chain::Ethereum, 100)
        .await
        .unwrap();
    seeded_backlog.checkpoint(Chain::Ethereum).await.unwrap();

    let replacement =
        IndexedSignRequest::sign(sign_id, args.clone(), Chain::Ethereum, replayed_timestamp);
    let indexer = EthereumTestIndexer::new(vec![
        Some(ChainEvent::SignRequest {
            request: Arc::new(replacement),
            block_timestamp: None,
        }),
        Some(ChainEvent::CatchupCompleted),
        None,
    ]);

    let backlog = Backlog::persisted(storage);
    let (sign_tx, mut sign_rx) = mpsc::channel(8);

    run_stream_with_two_node_mesh(
        indexer,
        sign_tx,
        backlog.clone(),
        k256::ProjectivePoint::GENERATOR.to_affine(),
    )
    .await;

    let msg = timeout(Duration::from_secs(1), sign_rx.recv())
        .await
        .expect("recv should not timeout")
        .expect("the recovered request should be requeued");
    match msg {
        SignCommand::Request(req) => {
            assert_eq!(req.sign_id(), sign_id);
            // The replay does not replace the entry, so the first index time stands.
            assert_eq!(
                req.request().unix_timestamp_indexed,
                Some(recovered_timestamp)
            );
        }
        other => panic!("expected the recovered request after catchup, got {other:?}"),
    }

    let entry = backlog
        .get(Chain::Ethereum, &sign_id)
        .await
        .expect("recovered entry should remain in backlog");
    assert_eq!(
        entry.request().unix_timestamp_indexed,
        Some(recovered_timestamp)
    );
}

#[tokio::test]
async fn test_stream_resumes_pending_publish_after_catchup() {
    let backlog = Backlog::new();
    let sign_id = SignId::new([77u8; 32]);
    let entry = backlog.insert_mock_sign(sign_id, Chain::Solana).await;
    let (pk, output) = mock_signature_output(&entry.request().args);

    let pub_entry = entry
        .advance(pk, &output, vec![Participant::from(0u32)], true)
        .await
        .unwrap();
    let expected_sig = *pub_entry.signature();

    let indexer = SolanaTestIndexer::new(vec![Some(ChainEvent::CatchupCompleted), None]);
    let (sign_tx, mut sign_rx) = mpsc::channel(4);
    let (rpc, mut rpc_rx) = test_rpc_channel(4);
    let (contract_watcher, _tx) = ContractStateWatcher::with_running(
        &"test.near".parse::<AccountId>().unwrap(),
        k256::ProjectivePoint::GENERATOR.to_affine(),
        0,
        Default::default(),
    );
    let (_mesh_state_tx, mesh_state_rx) = watch::channel(MeshState::default());
    let (_cp_tx, cp_rx) = watch::channel(None);
    let node_client = NodeClient::new();

    let run_handle = tokio::spawn(async move {
        run_supervised(
            indexer,
            StreamContext::builder()
                .delay_monitor(crate::stream::DelayMonitor::spawn())
                .backlog(backlog)
                .sign_tx(sign_tx)
                .rpc(rpc)
                .contract_watcher(contract_watcher)
                .mesh_state(mesh_state_rx)
                .node_client(node_client)
                .checkpoints_rx(cp_rx)
                .build(),
            mpc_chain_integration_core::NoopChainTelemetry,
            SharedBackoff::new(),
        )
        .await
    });

    match timeout(Duration::from_millis(100), sign_rx.recv()).await {
        Err(_) | Ok(None) => {}
        Ok(Some(msg)) => panic!("unexpected sign message during publish resume: {msg:?}"),
    }

    let action = timeout(Duration::from_secs(1), rpc_rx.recv())
        .await
        .expect("publish resume should not timeout")
        .expect("publish resume should enqueue an RPC action");
    match action {
        RpcAction::Publish(action) => {
            assert_eq!(action.request.id, sign_id);
            assert_eq!(action.request.chain, Chain::Solana);
            assert_eq!(action.signature, expected_sig);
        }
        RpcAction::VoteCheckpoint { checkpoint, .. } => {
            panic!("unexpected checkpoint vote: {checkpoint:?}");
        }
        RpcAction::AbortCheckpoints(chain) => {
            panic!("unexpected chain abort: {chain:?}");
        }
    }

    run_handle.abort();
}

#[tokio::test]
async fn test_stream_does_not_resume_non_proposer_pending_publish_after_catchup() {
    let backlog = Backlog::new();
    let sign_id = SignId::new([88u8; 32]);
    let entry = backlog.insert_mock_sign(sign_id, Chain::Solana).await;
    let (pk, output) = mock_signature_output(&entry.request().args);

    entry
        .advance(pk, &output, vec![Participant::from(0u32)], false)
        .await
        .unwrap();

    let indexer = SolanaTestIndexer::new(vec![Some(ChainEvent::CatchupCompleted), None]);
    let (sign_tx, _sign_rx) = mpsc::channel(4);
    let (rpc, mut rpc_rx) = test_rpc_channel(4);
    let (contract_watcher, _tx) = ContractStateWatcher::with_running(
        &"test.near".parse::<AccountId>().unwrap(),
        k256::ProjectivePoint::GENERATOR.to_affine(),
        0,
        Default::default(),
    );
    let (_mesh_state_tx, mesh_state_rx) = watch::channel(MeshState::default());
    let (_cp_tx, cp_rx) = watch::channel(None);
    let node_client = NodeClient::new();

    let run_handle = tokio::spawn(async move {
        run_supervised(
            indexer,
            StreamContext::builder()
                .delay_monitor(crate::stream::DelayMonitor::spawn())
                .backlog(backlog)
                .sign_tx(sign_tx)
                .rpc(rpc)
                .contract_watcher(contract_watcher)
                .mesh_state(mesh_state_rx)
                .node_client(node_client)
                .checkpoints_rx(cp_rx)
                .build(),
            mpc_chain_integration_core::NoopChainTelemetry,
            SharedBackoff::new(),
        )
        .await
    });

    let no_publish = timeout(Duration::from_millis(100), rpc_rx.recv()).await;
    assert!(matches!(no_publish, Err(_) | Ok(None)));

    run_handle.abort();
}

/// Same-block `SignatureResponded(rid)` followed by a re-issued
/// `SignatureRequested(rid)` on Ethereum must settle the earlier pending entry
/// first and leave the new request pending in the node backlog.
#[tokio::test]
async fn test_ethereum_same_block_respond_then_rerequest_keeps_new_request_pending() {
    use alloy::eips::BlockNumberOrTag;
    use alloy::primitives::{Address, FixedBytes, Log as PrimitiveLog, U256};
    use alloy::rpc::types::{BlockId, Log};
    use alloy::sol_types::SolEvent as _;
    use k256::elliptic_curve::sec1::ToEncodedPoint as _;
    use mockito::{Matcher, Server};
    use mpc_chain_ethereum::abi::ChainSignatures;
    use mpc_chain_ethereum::{
        CatchupItem, EthConfig, EthNetwork, EthereumIndexer, GasConfig, IndexerConfig,
        PublisherConfig, RpcConfig,
    };
    use mpc_chain_integration_core::NoopChainTelemetry;
    use mpc_chain_integration_core::utils::stream::chain_event_channel;
    use serde_json::json;

    fn eth_block_json(number: u64) -> serde_json::Value {
        json!({
            "number": format!("0x{number:x}"),
            "hash": format!("0x{:064x}", number),
            "parentHash": format!("0x{:064x}", number.saturating_sub(1)),
            "sha3Uncles": format!("0x{:064x}", 1),
            "logsBloom": format!("0x{}", "f".repeat(512)),
            "transactionsRoot": format!("0x{:064x}", 2),
            "stateRoot": format!("0x{:064x}", 3),
            "receiptsRoot": format!("0x{:064x}", 4),
            "miner": format!("0x{:040x}", 5),
            "difficulty": "0x0",
            "totalDifficulty": "0x0",
            "extraData": "0x",
            "size": "0x1",
            "gasLimit": "0x1c9c380",
            "gasUsed": "0x0",
            "timestamp": "0x1",
            "uncles": [],
            "nonce": "0x0000000000000000",
            "mixHash": format!("0x{:064x}", 9),
            "baseFeePerGas": "0x1",
            "transactions": []
        })
    }

    async fn mock_block_and_logs(
        server: &mut Server,
        number: u64,
        logs_json: serde_json::Value,
    ) -> (mockito::Mock, mockito::Mock) {
        let block_json = eth_block_json(number);
        let block_mock = server
            .mock("POST", "/")
            .match_body(Matcher::PartialJson(json!({
                "method": "eth_getBlockByNumber",
                "params": [format!("0x{number:x}"), false]
            })))
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body_from_request(move |req| {
                let body: serde_json::Value =
                    serde_json::from_slice(req.body().expect("request body")).unwrap();
                let id = body["id"].as_u64().unwrap();
                json!({ "jsonrpc": "2.0", "id": id, "result": block_json })
                    .to_string()
                    .into_bytes()
            })
            .expect(1)
            .create_async()
            .await;
        let logs_mock = server
            .mock("POST", "/")
            .match_body(Matcher::AllOf(vec![
                Matcher::Regex("eth_getLogs".to_string()),
                Matcher::Regex(format!(r#""blockHash"\s*:\s*"0x{:064x}""#, number)),
            ]))
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body_from_request(move |req| {
                let body: serde_json::Value =
                    serde_json::from_slice(req.body().expect("request body")).unwrap();
                let id = body["id"].as_u64().unwrap();
                json!({ "jsonrpc": "2.0", "id": id, "result": logs_json })
                    .to_string()
                    .into_bytes()
            })
            .expect(1)
            .create_async()
            .await;
        (block_mock, logs_mock)
    }

    let contract_address = Address::with_last_byte(0x42);
    let requested_event = ChainSignatures::SignatureRequested {
        sender: Address::from([0x11; 20]),
        payload: FixedBytes::from([0x22; 32]),
        keyVersion: mpc_primitives::LATEST_MPC_KEY_VERSION,
        deposit: U256::from(1000u64),
        chainId: U256::from(31337u64),
        path: "m/44'/60'/0'/0/0".to_string(),
        algo: "ecdsa".to_string(),
        dest: String::new(),
        params: "{}".to_string(),
    };
    let make_requested_log = |block_number: u64, tx_index: u64, log_index: u64| Log {
        inner: PrimitiveLog::new_unchecked(
            contract_address,
            vec![ChainSignatures::SignatureRequested::SIGNATURE_HASH],
            requested_event.encode_data().into(),
        ),
        block_hash: Some(alloy::primitives::B256::from(U256::from(block_number))),
        block_number: Some(block_number),
        transaction_index: Some(tx_index),
        log_index: Some(log_index),
        ..Default::default()
    };

    let root_sk = k256::SecretKey::random(&mut rand::thread_rng());
    let root_pk = root_sk.public_key().to_projective().to_affine();
    let backlog = Backlog::new();
    let (sign_tx, mut sign_rx) = mpsc::channel(8);
    let (mut ctx, _rpc_rx) = crate::stream::test_utils::make_test_stream_context_with_rpc(
        backlog, sign_tx, true, root_pk,
    );

    let mut server = Server::new_async().await;
    let eth_config = EthConfig {
        account_sk: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
            .parse()
            .unwrap(),
        execution_rpc_http_url: server.url().parse().unwrap(),
        contract_address,
        network: EthNetwork::Sepolia,
        rpc: RpcConfig::default(),
        gas: GasConfig::default(),
        publisher: PublisherConfig::default(),
        indexer: IndexerConfig::default(),
    };
    let ethereum_indexer = EthereumIndexer::new(
        eth_config,
        ctx.backlog.clone(),
        NoopChainTelemetry,
        SharedBackoff::new(),
    )
    .await
    .expect("construct ethereum indexer");

    let (events_tx, mut events_rx) = chain_event_channel();

    // 1. Index block 100 containing the initial request `rid`.
    let (block_100_mock, logs_100_mock) =
        mock_block_and_logs(&mut server, 100, json!([make_requested_log(100, 0, 0)])).await;
    ethereum_indexer
        .process_catchup_item(
            &events_tx,
            &CatchupItem::Missing(BlockId::Number(BlockNumberOrTag::Number(100))),
        )
        .await
        .expect("block 100 processes");
    block_100_mock.assert_async().await;
    logs_100_mock.assert_async().await;
    while let Ok(event) = events_rx.try_recv() {
        super::handle_chain_event(
            event,
            &mut ctx,
            &NoopChainTelemetry,
            root_pk,
            Chain::Ethereum,
        )
        .await
        .expect("handle block 100 event");
    }

    let initial_entry = match timeout(Duration::from_secs(1), sign_rx.recv()).await {
        Ok(Some(SignCommand::Request(entry))) => entry,
        other => panic!("expected initial SignCommand::Request, got {other:?}"),
    };
    let sign_id = initial_entry.sign_id();
    let initial_entropy = initial_entry.request().args.entropy;

    // 2. Build block 101 where tx 0 / log 0 responds to block 100's `rid` and
    //    tx 1 / log 1 re-issues the identical request `rid`. Supply the logs
    //    in reverse order to exercise intra-block sorting.
    let mpc_sig = mpc_crypto::generate_signature(&root_sk, &initial_entry.request().args);
    let encoded_r = mpc_sig.big_r.to_encoded_point(false);
    let responded_event = ChainSignatures::SignatureResponded {
        requestId: sign_id.request_id.into(),
        responder: Address::from([0x33; 20]),
        signature: ChainSignatures::Signature {
            bigR: ChainSignatures::AffinePoint {
                x: U256::from_be_slice(encoded_r.x().unwrap()),
                y: U256::from_be_slice(encoded_r.y().unwrap()),
            },
            s: U256::from_be_bytes(mpc_sig.s.to_bytes().into()),
            recoveryId: mpc_sig.recovery_id,
        },
    };
    let respond_log_101 = Log {
        inner: PrimitiveLog::new_unchecked(
            contract_address,
            vec![
                ChainSignatures::SignatureResponded::SIGNATURE_HASH,
                sign_id.request_id.into(),
            ],
            responded_event.encode_data().into(),
        ),
        block_hash: Some(alloy::primitives::B256::from(U256::from(101u64))),
        block_number: Some(101),
        transaction_index: Some(0),
        log_index: Some(0),
        ..Default::default()
    };
    let rerequest_log_101 = make_requested_log(101, 1, 1);

    let unordered_logs = json!([rerequest_log_101, respond_log_101]);
    let (block_mock, logs_mock) = mock_block_and_logs(&mut server, 101, unordered_logs).await;

    ethereum_indexer
        .process_catchup_item(
            &events_tx,
            &CatchupItem::Missing(BlockId::Number(BlockNumberOrTag::Number(101))),
        )
        .await
        .expect("block 101 processes");
    block_mock.assert_async().await;
    logs_mock.assert_async().await;
    while let Ok(event) = events_rx.try_recv() {
        super::handle_chain_event(
            event,
            &mut ctx,
            &NoopChainTelemetry,
            root_pk,
            Chain::Ethereum,
        )
        .await
        .expect("handle block 101 event");
    }

    match timeout(Duration::from_secs(1), sign_rx.recv()).await {
        Ok(Some(SignCommand::Completion(id))) => assert_eq!(id, sign_id),
        other => panic!("expected Completion for block-100 request first, got {other:?}"),
    }
    let reissued_entry = match timeout(Duration::from_secs(1), sign_rx.recv()).await {
        Ok(Some(SignCommand::Request(entry))) => entry,
        other => panic!("expected Request for block-101 re-request second, got {other:?}"),
    };
    assert_eq!(reissued_entry.sign_id(), sign_id);
    assert_ne!(
        reissued_entry.request().args.entropy,
        initial_entropy,
        "block-101 re-request must carry block 101 entropy"
    );

    let pending = ctx
        .backlog
        .get(Chain::Ethereum, &sign_id)
        .await
        .expect("re-issued request must remain pending in the node backlog");
    assert_eq!(
        pending.request().args.entropy,
        reissued_entry.request().args.entropy
    );
    assert_eq!(
        ctx.backlog.get_processed_block(Chain::Ethereum).await,
        Some(101)
    );
}
