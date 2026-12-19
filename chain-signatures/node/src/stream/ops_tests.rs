use super::*;
use crate::backlog::mock::{
    BacklogTestExt, mock_bidi_request, mock_bidi_request_at_key_version,
    mock_bidi_response_request, mock_participants, mock_sign_request, mock_signature_output,
    mock_tx,
};
use crate::backlog::{
    Backlog, BacklogEntry, Bidirectional, Executing, ExecutionWatch, Final, Generating,
};
use crate::mesh::connection::NodeStatus;
use crate::mesh::{MeshState, wait_threshold_active};
use crate::metrics::requests::EXECUTION_WAIT_UNMEASURED;
use crate::protocol::contract::primitives::ParticipantInfo;
use crate::rpc::{ContractStateWatcher, RpcAction};
use crate::sign_bidirectional::derive_user_address;
use crate::sign_bidirectional::{BidirectionalProgress, SignProgress, SignStatus};
use crate::sign_bidirectional::{SDK_ALGO, SDK_DEST, SDK_PARAMS};
use crate::storage::checkpoint_storage::CheckpointStorage;
use crate::stream::delay_monitor::Outcome;
use crate::stream::handle_chain_event;
use crate::stream::ops::process_execution_confirmed;
use crate::stream::test_utils::{
    make_test_stream_context, make_test_stream_context_with_generator_pk,
    make_test_stream_context_with_rpc, respond_event, test_bidirectional_tx,
    test_canton_sign_bidirectional_request, test_sign_args,
};
use crate::types::SignCommand;
use alloy::primitives::B256;
use cait_sith::protocol::Participant;
use k256::{ProjectivePoint, Scalar};
use mpc_chain_canton::CantonChainCtx;
use mpc_chain_integration_core::{NoopChainTelemetry, StateManager, WatchKey};
use mpc_primitives::{
    BidirectionalTx, BidirectionalTxId, IndexedSignRequest, SignArgs, SignBidirectionalEvent,
    SignKind, Signature,
};
use mpc_tron_wire::{
    MAX_EXPIRATION_SPAN_MS, TronAddress,
    pb::{Message as _, RawTransaction, TriggerSmartContract},
};
use mpc_utils::time::current_unix_timestamp;
use near_primitives::types::AccountId;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::{mpsc, watch};
use tokio::time::timeout;

/// Returns a test root public key derived from a fixed secret key.
fn test_root_pk() -> mpc_primitives::PublicKey {
    k256::SecretKey::from_slice(&[1; 32])
        .unwrap()
        .public_key()
        .into()
}

/// TRON_RAW_HEX with `owner_address` set to the event's derived key.
fn owned_tron_bytes(root_pk: mpc_primitives::PublicKey, event: &SignBidirectionalEvent) -> Vec<u8> {
    let owner = TronAddress::from_evm(derive_user_address(
        root_pk,
        event.epsilon().expect("a valid event derives its epsilon"),
    ));
    let mut raw = RawTransaction::parse(&hex::decode(TRON_RAW_HEX).unwrap()).unwrap();
    let any = raw.contract[0].parameter.as_mut().unwrap();
    let mut trigger = TriggerSmartContract::decode(any.value.as_slice()).unwrap();
    trigger.owner_address = owner.as_bytes().to_vec();
    any.value = trigger.encode_to_vec();
    raw.encode_to_vec()
}

/// [`owned_tron_bytes`] with the raw message's `expiration` set.
fn owned_tron_bytes_with_expiry(
    root_pk: mpc_primitives::PublicKey,
    event: &SignBidirectionalEvent,
    expiration_ms: i64,
) -> Vec<u8> {
    let mut raw = RawTransaction::parse(&owned_tron_bytes(root_pk, event)).unwrap();
    raw.expiration = expiration_ms;
    raw.encode_to_vec()
}

#[test]
fn signature_respond_event_conversion() {
    let big_r = ProjectivePoint::GENERATOR.to_affine();
    let s_scalar = Scalar::from(5u64);
    let recovery_id: u8 = 1;

    let event = SignatureRespondedEvent {
        request_id: [0u8; 32],
        signature: Signature::new(big_r, s_scalar, recovery_id),
        chain: Chain::Ethereum,
    };

    // check fields
    let sig = event.signature;
    assert_eq!(sig.recovery_id, recovery_id);
    assert_eq!(sig.s, s_scalar);
    assert_eq!(sig.big_r, big_r);
    assert_eq!(event.chain, Chain::Ethereum);
}

#[tokio::test]
async fn recover_backlog_requeues_pending_signs() {
    // Prepare backlog with a single pending sign request on a chain that
    // should be marked for requeue during recovery.
    let backlog = Backlog::new();
    let sign_id = SignId::new([9u8; 32]);
    let entry = backlog.insert_mock_sign(sign_id, Chain::Solana).await;
    let expected_args = entry.request().args.clone();
    let expected_timestamp = entry.request().unix_timestamp_indexed;
    let checkpoint = backlog.checkpoint(Chain::Solana).await.unwrap();

    let threshold = 1;
    let mut mesh_state = MeshState::default();
    let participant = Participant::from(0u32);
    mesh_state.update(participant, NodeStatus::Active, ParticipantInfo::new(0));
    let (_mesh_tx, mut mesh_rx) = watch::channel(mesh_state);
    wait_threshold_active(&mut mesh_rx, threshold)
        .await
        .unwrap();
    let (sign_tx, mut sign_rx) = mpsc::channel(4);
    backlog.recover_by_checkpoint(&checkpoint).await;

    let ctx = make_test_stream_context_with_generator_pk(backlog, sign_tx, false);
    requeue_pending_sign_requests(&ctx, Chain::Solana)
        .await
        .unwrap();

    // We should receive the recovered sign request
    let msg = timeout(Duration::from_secs(1), sign_rx.recv())
        .await
        .expect("recv should not timeout");

    match msg.expect("sign_rx should contain a message") {
        SignCommand::Request(req) => {
            assert_eq!(req.sign_id(), sign_id);
            assert_eq!(req.request().args, expected_args);
            assert_eq!(req.chain(), Chain::Solana);
            assert_eq!(req.request().kind, SignKind::Sign);
            // Verify that the unix_timestamp_indexed is preserved from the original entry
            assert_eq!(req.request().unix_timestamp_indexed, expected_timestamp);
            assert!(req.request().unix_timestamp_indexed.unwrap() <= current_unix_timestamp());
        }
        other => panic!("unexpected message: {:?}", other),
    }
}

#[tokio::test]
async fn recovered_midnight_requests_require_current_attestation_semantics_before_signing() {
    let backlog = Backlog::new();
    let initial = mock_bidi_request(SignId::new([41; 32]), Chain::Midnight);
    let legacy_final = mock_bidi_response_request(
        SignId::new([42; 32]),
        BidirectionalTxId([42; 32]),
        Chain::Midnight,
    );
    let mut current_final = mock_bidi_response_request(
        SignId::new([43; 32]),
        BidirectionalTxId([43; 32]),
        Chain::Midnight,
    );
    let metadata = mpc_primitives::AttestationMetadata {
        key_version: current_final.args.key_version,
        block_height: 456,
        outcome_kind: mpc_primitives::AttestationOutcomeKind::Executed,
    };
    let current = Arc::make_mut(&mut current_final);
    let SignKind::RespondBidirectional(response) = &mut current.kind else {
        unreachable!()
    };
    response.attestation = Some(metadata);
    current.args.payload = <Scalar as mpc_primitives::ScalarExt>::from_bytes(
        mpc_compact_hashing::compute_attestation_hash(
            &current.id.request_id,
            &metadata,
            &response.output,
        )
        .unwrap(),
    )
    .unwrap();
    let mut mixed_final = current_final.as_ref().clone();
    mixed_final.id = SignId::new([44; 32]);
    // Changing rid without changing the payload models a mixed persisted representation.
    let mixed_final = Arc::new(mixed_final);
    for request in [&initial, &legacy_final, &current_final, &mixed_final] {
        backlog.insert(Arc::clone(request)).await;
    }
    let checkpoint = backlog.checkpoint(Chain::Midnight).await.unwrap();
    let mut encoded = Vec::new();
    ciborium::into_writer(&checkpoint, &mut encoded).unwrap();
    let before = ciborium::from_reader(encoded.as_slice()).unwrap();
    let recovered = Backlog::new();
    recovered.recover_by_checkpoint(&before).await;
    let (sign_tx, mut sign_rx) = mpsc::channel(4);
    let ctx = make_test_stream_context_with_generator_pk(recovered, sign_tx, false);
    requeue_pending_sign_requests(&ctx, Chain::Midnight)
        .await
        .unwrap();
    assert_eq!(
        before.digest(),
        ctx.backlog
            .checkpoint(Chain::Midnight)
            .await
            .unwrap()
            .digest()
    );
    let mut queued_ids = Vec::new();
    for _ in 0..2 {
        let SignCommand::Request(queued) = sign_rx.try_recv().expect("valid request is queued")
        else {
            panic!("expected signing command")
        };
        queued_ids.push(queued.sign_id());
    }
    assert!(queued_ids.contains(&initial.id));
    assert!(queued_ids.contains(&current_final.id));
    assert!(
        sign_rx.try_recv().is_err(),
        "inconsistent response reached signer"
    );
    for id in [legacy_final.id, mixed_final.id] {
        let entry = ctx.backlog.get(Chain::Midnight, &id).await.unwrap();
        assert!(entry.state().is_pending_generation());
        assert!(!entry.state().is_pending_execution());
        assert!(entry.state().publishing().is_none());
    }
    assert!(
        ctx.backlog
            .get(Chain::Midnight, &current_final.id)
            .await
            .is_some()
    );
}

fn undecodable_bidi_request(sign_id: SignId) -> Arc<IndexedSignRequest> {
    let mut request = (*mock_bidi_request(sign_id, Chain::Solana)).clone();
    if let SignKind::SignBidirectional(event) = &mut request.kind {
        event.serialized_transaction = vec![1, 2, 3];
    }
    Arc::new(request)
}

async fn seed_executing_entry(
    backlog: &Backlog,
    request: Arc<IndexedSignRequest>,
    tx: Arc<BidirectionalTx>,
) {
    let (pk, output) = mock_signature_output(&request.args);
    backlog
        .insert_bidirectional(request)
        .await
        .advance(pk, &output, vec![], true)
        .await
        .expect("advance to publishing")
        .advance(tx)
        .await
        .expect("advance to executing");
}

/// A deterministic advance failure parks the entry — a retry could never clear it.
#[tokio::test]
async fn process_execution_confirmed_failed_advance_parks_the_entry() {
    let backlog = Backlog::new();
    // Solana does not encode Unviable, so the transition fails.
    let tx = test_bidirectional_tx(10, Chain::Solana, Chain::Ethereum);
    let entry = backlog.insert_mock_executing(&tx).await;
    backlog.watch_execution(&entry).await;

    let (sign_tx, mut sign_rx) = mpsc::channel(4);
    let ctx = make_test_stream_context_with_generator_pk(backlog, sign_tx, true);

    let err = confirm_execution(&tx, 41, ExecutionOutcome::Unviable, &ctx)
        .await
        .unwrap_err();
    assert!(
        format!("{err:#}").contains("only supported for sources that encode them"),
        "{err:#}"
    );

    let entry = ctx
        .backlog
        .get(tx.source_chain, &tx.sign_id())
        .await
        .expect("the entry survives");
    assert_matches!(
        entry.status(),
        SignStatus::Bidirectional(BidirectionalProgress::Parked(_))
    );
    assert!(
        !ctx.backlog
            .get_execution_watchers(tx.target_chain)
            .await
            .contains_key(&tx.id),
        "no watch left to re-emit the failing confirmation"
    );
    assert_matches!(
        sign_rx.try_recv(),
        Ok(SignCommand::Completion(id)) if id == tx.sign_id()
    );
}

#[tokio::test]
async fn process_execution_confirmed_resolves_a_displaced_watch_by_sign_id() {
    let backlog = Backlog::new();
    let tx = test_bidirectional_tx(9, Chain::Midnight, Chain::Tron);
    backlog.insert_mock_executing(&tx).await;
    // A flat Tron id: an earlier confirmation consumed this entry's watch
    // while the entry itself is still Executing.
    backlog.unwatch_execution(WatchKey::of(&tx)).await;

    // No watch, no wait start: the resolution must count as unmeasured.
    let unmeasured = EXECUTION_WAIT_UNMEASURED
        .with_label_values(&[tx.source_chain.as_str()])
        .get();

    let (sign_tx, mut sign_rx) = mpsc::channel(4);
    let ctx = make_test_stream_context_with_generator_pk(backlog, sign_tx, true);

    confirm_execution(&tx, 41u64, ExecutionOutcome::Unviable, &ctx)
        .await
        .unwrap();

    assert!(
        EXECUTION_WAIT_UNMEASURED
            .with_label_values(&[tx.source_chain.as_str()])
            .get()
            > unmeasured,
        "the displaced entry's resolution counts as unmeasured"
    );

    let entry = ctx
        .backlog
        .get(tx.source_chain, &tx.sign_id())
        .await
        .expect("entry survives resolution");
    assert_matches!(
        entry.status(),
        SignStatus::Bidirectional(BidirectionalProgress::Final {
            progress: SignProgress::Generating,
            ..
        })
    );
    assert_matches!(entry.request().kind, SignKind::RespondBidirectional(_));

    let msg = timeout(Duration::from_secs(1), sign_rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert_matches!(
        msg,
        SignCommand::Request(req) if matches!(req.request().kind, SignKind::RespondBidirectional(_))
    );
}

#[tokio::test]
async fn process_execution_confirmed_without_an_entry_warns_and_succeeds() {
    let backlog = Backlog::new();
    let (sign_tx, mut sign_rx) = mpsc::channel(4);
    let ctx = make_test_stream_context_with_generator_pk(backlog, sign_tx, true);
    let tx = test_bidirectional_tx(3, Chain::Solana, Chain::Ethereum);

    confirm_execution(&tx, 1u64, ExecutionOutcome::Unviable, &ctx)
        .await
        .unwrap();

    assert!(sign_rx.try_recv().is_err());
}

/// Drives one execution confirmation for `tx` through the stream handler,
/// deriving every keyed argument the way a watcher's event does.
async fn confirm_execution(
    tx: &BidirectionalTx,
    height: u64,
    outcome: ExecutionOutcome,
    ctx: &StreamContext,
) -> anyhow::Result<()> {
    process_execution_confirmed(
        tx.id,
        tx.sign_id(),
        tx.source_chain,
        height,
        outcome,
        ctx,
        tx.target_chain,
        test_root_pk(),
    )
    .await
}

#[tokio::test]
async fn process_execution_confirmed_success_creates_respond_request() {
    let backlog = Backlog::new();
    let tx = test_bidirectional_tx(1, Chain::Solana, Chain::Ethereum);
    let sign_id = tx.sign_id();
    backlog.insert_mock_executing(&tx).await;

    let (sign_tx, mut sign_rx) = mpsc::channel(4);

    // ensure watcher exists before processing
    let before_watchers = backlog.get_execution_watchers(tx.target_chain).await;
    assert!(before_watchers.contains_key(&tx.id));
    let ctx = make_test_stream_context_with_generator_pk(backlog, sign_tx, true);
    confirm_execution(
        &tx,
        123u64,
        ExecutionOutcome::Success { output: vec![] },
        &ctx,
    )
    .await
    .unwrap();

    // Watcher should be removed
    let watchers = ctx.backlog.get_execution_watchers(tx.target_chain).await;
    tracing::info!(?watchers, "watchers after execution confirmed");
    assert!(watchers.is_empty());

    // Source chain request should now wait for final bidirectional response.
    // inspect the transaction to provide more debugging info on failure
    let maybe_tx = ctx.backlog.get(tx.source_chain, &sign_id).await;
    assert!(maybe_tx.is_some(), "expected sign tx to still exist");
    let tx_after = maybe_tx.unwrap();
    assert_matches!(
        tx_after.status(),
        SignStatus::Bidirectional(BidirectionalProgress::Final {
            progress: SignProgress::Generating,
            ..
        })
    );
    assert_matches!(tx_after.request().kind, SignKind::RespondBidirectional(_));

    // A sign request should have been sent to the sign queue
    let msg = timeout(Duration::from_secs(1), sign_rx.recv())
        .await
        .unwrap()
        .unwrap();
    match msg {
        SignCommand::Request(req) => {
            if let mpc_primitives::SignKind::RespondBidirectional(res) = &req.request().kind {
                assert_eq!(res.tx_id, tx.id);
                assert_eq!(res.origin_indexed_at, Some(0));
            } else {
                panic!("Expected RespondBidirectional request");
            }
        }
        _ => panic!("Expected SignCommand::Request"),
    }
}

/// Request `id` from the test account at `path` on `source_chain`: an unsigned legacy
/// Ethereum transfer at `nonce`, whose `value` sets its bytes apart.
fn nonce_request(
    id: u8,
    source_chain: Chain,
    path: &str,
    nonce: u64,
    value: u64,
) -> Arc<IndexedSignRequest> {
    let mut rlp = rlp::RlpStream::new_list(9);
    rlp.append(&nonce);
    rlp.append(&0u64); // gasPrice
    rlp.append(&0u64); // gasLimit
    rlp.append(&vec![0x11u8; 20]); // to
    rlp.append(&value);
    rlp.append(&Vec::<u8>::new()); // data
    rlp.append(&1u64); // chain id
    rlp.append(&0u64);
    rlp.append(&0u64);
    let event = SignBidirectionalEvent {
        serialized_transaction: rlp.out().to_vec(),
        path: path.to_string(),
        chain: source_chain,
        ..bidirectional_event(Vec::new())
    };
    Arc::new(IndexedSignRequest::sign_bidirectional(
        SignId::from_u8(id),
        test_sign_args(id),
        source_chain,
        0,
        event,
    ))
}

/// `request`'s transaction under some signature, which gives it a tx id other than the
/// request id; the path stands in for the account.
fn signed_tx(request: &IndexedSignRequest, _nonce: u64) -> Arc<BidirectionalTx> {
    let SignKind::SignBidirectional(event) = &request.kind else {
        panic!("expected a first leg");
    };
    let id = BidirectionalTxId([request.id.request_id[0].wrapping_add(100); 32]);
    Arc::new(
        event
            .bidirectional_tx(request.id.request_id, id, test_root_pk())
            .unwrap(),
    )
}

/// The sign ids of the requests `sign_rx` holds.
fn queued_requests(sign_rx: &mut mpsc::Receiver<SignCommand>) -> Vec<SignId> {
    let mut queued = Vec::new();
    while let Ok(command) = sign_rx.try_recv() {
        if let SignCommand::Request(entry) = command {
            queued.push(entry.sign_id());
        }
    }
    queued
}

/// An executed transaction answers every request at its account and nonce with other bytes,
/// signed or not, at its height: Unviable on Midnight, Failed where Unviable is missing, under
/// the request's id.
#[tokio::test]
async fn execution_answers_the_nonce_siblings_of_its_transaction() {
    for source_chain in [Chain::Midnight, Chain::Solana] {
        let backlog = Backlog::new();
        backlog.mark_caught_up(source_chain);
        let taker = nonce_request(1, source_chain, "p", 7, 1);
        let taker_tx = signed_tx(&taker, 7);
        seed_executing_entry(&backlog, taker, Arc::clone(&taker_tx)).await;
        let sibling = nonce_request(2, source_chain, "p", 7, 2);
        let sibling_tx = signed_tx(&sibling, 7);
        seed_executing_entry(&backlog, Arc::clone(&sibling), Arc::clone(&sibling_tx)).await;
        let unsigned = nonce_request(3, source_chain, "p", 7, 3);
        backlog.insert_bidirectional(Arc::clone(&unsigned)).await;
        let untouched = [
            nonce_request(4, source_chain, "p", 7, 1), // the taker's bytes (M3)
            nonce_request(5, source_chain, "p", 8, 2),
            nonce_request(6, source_chain, "q", 7, 2),
        ];
        let mut still_watched = Vec::new();
        for (request, nonce) in untouched.iter().zip([7, 8, 7]) {
            let tx = signed_tx(request, nonce);
            still_watched.push(tx.id);
            seed_executing_entry(&backlog, Arc::clone(request), tx).await;
        }

        let (sign_tx, mut sign_rx) = mpsc::channel(8);
        let ctx = make_test_stream_context_with_generator_pk(backlog, sign_tx, true);
        process_execution_confirmed(
            taker_tx.id,
            taker_tx.sign_id(),
            taker_tx.source_chain,
            123,
            ExecutionOutcome::Failed,
            &ctx,
            Chain::Ethereum,
            test_root_pk(),
        )
        .await
        .unwrap();

        let expected = if source_chain == Chain::Midnight {
            mpc_primitives::AttestationOutcomeKind::Unviable
        } else {
            mpc_primitives::AttestationOutcomeKind::Failed
        };
        for request in [&sibling, &unsigned] {
            let entry = ctx.backlog.get(source_chain, &request.id).await.unwrap();
            let SignStatus::Bidirectional(BidirectionalProgress::Final {
                respond_request,
                progress: SignProgress::Generating,
            }) = entry.status()
            else {
                panic!("{source_chain}: sibling not answered: {:?}", entry.status());
            };
            let SignKind::RespondBidirectional(response) = &respond_request.kind else {
                panic!("{source_chain}: expected a response");
            };
            assert_eq!(response.outcome_kind, Some(expected), "{source_chain}");
            assert_eq!(
                response.tx_id,
                BidirectionalTxId(request.id.request_id),
                "{source_chain}"
            );
            assert_eq!(
                response
                    .attestation
                    .map(|attestation| attestation.block_height),
                (source_chain == Chain::Midnight).then_some(123),
                "{source_chain}"
            );
        }
        for request in &untouched {
            let entry = ctx.backlog.get(source_chain, &request.id).await.unwrap();
            assert_matches!(
                entry.status(),
                SignStatus::Bidirectional(BidirectionalProgress::Executing(_))
            );
        }
        let mut watched = ctx
            .backlog
            .get_execution_watchers(Chain::Ethereum)
            .await
            .into_keys()
            .collect::<Vec<_>>();
        watched.sort_by_key(|id| id.0);
        assert_eq!(watched, still_watched, "{source_chain}");
        let mut queued = queued_requests(&mut sign_rx);
        queued.sort_by_key(|id| id.request_id);
        assert_eq!(
            queued,
            vec![SignId::from_u8(1), sibling.id, unsigned.id],
            "{source_chain}"
        );
    }
}

/// The request's response as a node that observed the execution signs it and publishes it.
fn midnight_response(
    request: &IndexedSignRequest,
    kind: AttestationOutcomeKind,
    height: u64,
) -> RespondBidirectionalEvent {
    let output_hash = mpc_compact_hashing::compute_attested_output_hash(&[]);
    let metadata = mpc_primitives::AttestationMetadata {
        key_version: mpc_primitives::LATEST_MPC_KEY_VERSION,
        block_height: height,
        outcome_kind: kind,
    };
    let attestation = mpc_primitives::PublishedAttestation {
        block_height: height,
        outcome_kind: kind,
        serialized_output_length: 0,
        output_hash,
        digest: mpc_compact_hashing::compute_attestation_digest(
            &request.id.request_id,
            &metadata,
            0,
            &output_hash,
        ),
    };
    let tx = crate::backlog::BacklogEntry::new(Arc::new(request.clone()))
        .named_tx(test_root_pk())
        .unwrap();
    let (epsilon, payload) =
        crate::respond_bidirectional::published_midnight_signing_args(&tx, &attestation).unwrap();
    let root_sk = k256::SecretKey::from_slice(&[1; 32]).unwrap();
    RespondBidirectionalEvent {
        request_id: request.id.request_id,
        signature: mpc_crypto::generate_signature(
            &root_sk,
            &SignArgs {
                epsilon,
                payload,
                ..request.args.clone()
            },
        ),
        chain: request.chain,
        attestation: Some(attestation),
        output: None,
    }
}

/// A Response saying Executed marks its siblings, signed or not, with the height (#1430);
/// checkpoints carry it, and each is answered Unviable at once.
#[tokio::test]
async fn a_response_answers_the_requests_it_left_unexecutable() {
    let backlog = Backlog::new();
    backlog.mark_caught_up(Chain::Midnight);
    let taker = nonce_request(1, Chain::Midnight, "p", 7, 1);
    seed_executing_entry(&backlog, Arc::clone(&taker), signed_tx(&taker, 7)).await;
    let unsigned = nonce_request(2, Chain::Midnight, "p", 7, 2);
    backlog.insert_bidirectional(Arc::clone(&unsigned)).await;
    let signed = nonce_request(3, Chain::Midnight, "p", 7, 3);
    seed_executing_entry(&backlog, Arc::clone(&signed), signed_tx(&signed, 7)).await;
    let other_nonce = nonce_request(4, Chain::Midnight, "p", 8, 2);
    backlog.insert_bidirectional(Arc::clone(&other_nonce)).await;
    let (sign_tx, mut sign_rx) = mpsc::channel(8);
    let (ctx, _cp, _mesh, _rpc_rx) =
        make_test_stream_context(backlog, sign_tx, true, test_root_pk(), 1);

    let response = midnight_response(&taker, AttestationOutcomeKind::Executed, 500);
    process_respond_bidirectional_event(response, &ctx, test_root_pk())
        .await
        .unwrap();
    assert!(ctx.backlog.get(Chain::Midnight, &taker.id).await.is_none());
    for (request, marked) in [(&unsigned, true), (&signed, true), (&other_nonce, false)] {
        let entry = ctx
            .backlog
            .entry(Chain::Midnight, &request.id)
            .await
            .unwrap();
        assert_eq!(entry.unviable_at, marked.then_some(500), "{:?}", request.id);
    }
    let checkpoint = ctx.backlog.checkpoint(Chain::Midnight).await.unwrap();
    let recovered = Backlog::new();
    recovered.recover_by_checkpoint(&checkpoint).await;
    let entry = recovered
        .entry(Chain::Midnight, &unsigned.id)
        .await
        .unwrap();
    assert_eq!(entry.unviable_at, Some(500));

    let mut answered = queued_requests(&mut sign_rx);
    answered.sort_by_key(|id| id.request_id);
    assert_eq!(answered, vec![unsigned.id, signed.id]);
    assert!(
        ctx.backlog
            .unwatch_unviable(Chain::Midnight, test_root_pk())
            .await
            .is_empty()
    );
}

/// Matching needs no key derivation, and picks the requests derivation says share the account.
#[test]
fn a_nonce_sibling_shares_the_derived_account_and_nonce() {
    let named = |request: &Arc<IndexedSignRequest>| {
        BacklogEntry::new(Arc::clone(request))
            .named_tx(test_root_pk())
            .unwrap()
    };
    let taker = named(&nonce_request(1, Chain::Solana, "p", 7, 1));

    let sibling = nonce_request(2, Chain::Solana, "p", 7, 2);
    assert_eq!(named(&sibling).from_address, taker.from_address);
    assert!(BacklogEntry::new(sibling).is_nonce_sibling(&taker));

    let same_bytes = nonce_request(3, Chain::Solana, "p", 7, 1);
    assert!(!BacklogEntry::new(same_bytes).is_nonce_sibling(&taker));

    let other_nonce = nonce_request(4, Chain::Solana, "p", 8, 2);
    assert!(!BacklogEntry::new(other_nonce).is_nonce_sibling(&taker));

    for other_account in [
        nonce_request(5, Chain::Solana, "q", 7, 2),
        nonce_request(6, Chain::Midnight, "p", 7, 2),
    ] {
        assert_ne!(named(&other_account).from_address, taker.from_address);
        assert!(!BacklogEntry::new(other_account).is_nonce_sibling(&taker));
    }
}

/// A node that has not seen a signature removes the request on its Response like any other:
/// another node may have answered it as a sibling.
#[tokio::test]
async fn a_response_removes_an_entry_without_a_signature() {
    let backlog = Backlog::new();
    let request = nonce_request(1, Chain::Midnight, "p", 7, 1);
    backlog.insert_bidirectional(Arc::clone(&request)).await;
    let (sign_tx, _sign_rx) = mpsc::channel(8);
    let ctx = make_test_stream_context_with_generator_pk(backlog, sign_tx, true);
    let response = midnight_response(&request, AttestationOutcomeKind::Unviable, 500);
    process_respond_bidirectional_event(response, &ctx, test_root_pk())
        .await
        .unwrap();
    assert!(
        ctx.backlog
            .get(Chain::Midnight, &request.id)
            .await
            .is_none()
    );
}

/// A signed sibling keeps the time this node started waiting on it, for the latency sample.
#[tokio::test]
async fn a_signed_sibling_keeps_its_observation_time() {
    let backlog = Backlog::new();
    let taker = nonce_request(1, Chain::Midnight, "p", 7, 1);
    let sibling = nonce_request(2, Chain::Midnight, "p", 7, 2);
    seed_executing_entry(&backlog, Arc::clone(&sibling), signed_tx(&sibling, 7)).await;
    backlog
        .mark_unviable(Chain::Midnight, &signed_tx(&taker, 7), 500)
        .await;

    let picked = backlog
        .unwatch_unviable(Chain::Midnight, test_root_pk())
        .await;

    assert!(picked[0].respond_observed_at().is_some());
}

#[tokio::test]
async fn unviable_sweep_consumes_every_watch_of_a_multi_signature_entry() {
    let backlog = Backlog::new();
    let taker = nonce_request(1, Chain::Midnight, "p", 7, 1);
    let request = nonce_request(2, Chain::Midnight, "p", 7, 2);
    let status_tx = signed_tx(&request, 7);
    seed_executing_entry(&backlog, Arc::clone(&request), Arc::clone(&status_tx)).await;

    let backdated = Instant::now() - Duration::from_secs(120);
    let handle = backlog
        .get_by::<Bidirectional<Executing>>(Chain::Midnight, &request.id)
        .await
        .expect("the entry is executing");
    backlog
        .watch_execution(
            &handle
                .with_execution_watch(ExecutionWatch::new(Arc::clone(&status_tx), Some(backdated))),
        )
        .await;

    let replacement = Arc::new(BidirectionalTx {
        id: BidirectionalTxId([request.id.request_id[0].wrapping_add(101); 32]),
        ..(*status_tx).clone()
    });
    backlog.add_published_tx(Arc::clone(&replacement)).await;
    let target = status_tx.target_chain;
    assert_eq!(
        backlog
            .get_execution_watchers(target)
            .await
            .values()
            .map(Vec::len)
            .sum::<usize>(),
        2,
        "the entry is watched under both signatures"
    );

    backlog
        .mark_unviable(Chain::Midnight, &signed_tx(&taker, 7), 500)
        .await;
    let picked = backlog
        .unwatch_unviable(Chain::Midnight, test_root_pk())
        .await;

    assert_eq!(picked.len(), 1);
    assert_eq!(picked[0].respond_observed_at(), Some(backdated));
    assert!(
        backlog.get_execution_watchers(target).await.is_empty(),
        "the sweep took every watch"
    );
    for tx in [&status_tx, &replacement] {
        StateManager::watch_execution(&backlog, Arc::clone(tx)).await;
        let re_watched = backlog
            .unwatch_execution(WatchKey::of(tx))
            .await
            .expect("the re-watched entry resolves");
        assert_eq!(
            re_watched.respond_observed_at(),
            None,
            "the sweep took the clock with the watch"
        );
    }
}

/// Two streams can pick one sibling before either answers it: the second sends nothing and
/// leaves the first's progress alone.
#[tokio::test]
async fn a_second_answer_changes_nothing() {
    let backlog = Backlog::new();
    backlog.mark_caught_up(Chain::Midnight);
    let taker = nonce_request(1, Chain::Midnight, "p", 7, 1);
    let taker_tx = signed_tx(&taker, 7);
    let sibling = nonce_request(2, Chain::Midnight, "p", 7, 2);
    backlog.insert_bidirectional(Arc::clone(&sibling)).await;
    backlog.mark_unviable(Chain::Midnight, &taker_tx, 500).await;
    let (sign_tx, mut sign_rx) = mpsc::channel(8);
    let ctx = make_test_stream_context_with_generator_pk(backlog, sign_tx, true);
    let mut picks = [
        ctx.backlog
            .unwatch_unviable(Chain::Midnight, test_root_pk())
            .await,
        ctx.backlog
            .unwatch_unviable(Chain::Midnight, test_root_pk())
            .await,
    ];
    let first = picks[0].pop().unwrap();
    let second = picks[1].pop().unwrap();
    let tx_id = first.execution_tx().id;

    answer_execution(first, tx_id, 500, ExecutionOutcome::Unviable, &ctx)
        .await
        .unwrap();
    let Ok(SignCommand::Request(queued)) = sign_rx.try_recv() else {
        panic!("the first answer is sent");
    };
    let (pk, output) = mock_signature_output(&queued.request().args);
    queued.advance(pk, &output, vec![], true).await.unwrap();

    answer_execution(second, tx_id, 500, ExecutionOutcome::Unviable, &ctx)
        .await
        .unwrap();

    assert!(queued_requests(&mut sign_rx).is_empty());
    let entry = ctx.backlog.get(Chain::Midnight, &sibling.id).await.unwrap();
    assert!(entry.status().publishing().is_some());
}

/// A node that read the Response while behind, or holds its mark from a checkpoint, answers
/// at catchup, and does not sign the request's own transaction first.
#[tokio::test]
async fn a_marked_request_is_answered_at_catchup() {
    let backlog = Backlog::new();
    let taker = nonce_request(1, Chain::Midnight, "p", 7, 1);
    seed_executing_entry(&backlog, Arc::clone(&taker), signed_tx(&taker, 7)).await;
    let sibling = nonce_request(2, Chain::Midnight, "p", 7, 2);
    backlog.insert_bidirectional(Arc::clone(&sibling)).await;
    let (sign_tx, mut sign_rx) = mpsc::channel(8);
    let (mut ctx, _cp, _mesh, _rpc_rx) =
        make_test_stream_context(backlog, sign_tx, false, test_root_pk(), 1);

    let response = midnight_response(&taker, AttestationOutcomeKind::Executed, 500);
    process_respond_bidirectional_event(response, &ctx, test_root_pk())
        .await
        .unwrap();
    assert!(queued_requests(&mut sign_rx).is_empty());
    let entry = ctx.backlog.get(Chain::Midnight, &sibling.id).await.unwrap();
    assert_matches!(
        entry.status(),
        SignStatus::Bidirectional(BidirectionalProgress::Initial(_))
    );

    handle_chain_event(
        mpc_primitives::ChainEvent::CatchupCompleted,
        &mut ctx,
        &NoopChainTelemetry,
        test_root_pk(),
        Chain::Midnight,
    )
    .await
    .unwrap();

    assert_eq!(queued_requests(&mut sign_rx), vec![sibling.id]);
    let entry = ctx.backlog.get(Chain::Midnight, &sibling.id).await.unwrap();
    assert_matches!(entry.request().kind, SignKind::RespondBidirectional(_));
}

/// A node that found the taker's execution and one that read its Response sign the same thing,
/// whichever signatures of the sibling they know.
#[tokio::test]
async fn both_paths_answer_a_sibling_alike() {
    let answer = |from_execution: bool| async move {
        let backlog = Backlog::new();
        let taker = nonce_request(1, Chain::Midnight, "p", 7, 1);
        let taker_tx = signed_tx(&taker, 7);
        seed_executing_entry(&backlog, Arc::clone(&taker), Arc::clone(&taker_tx)).await;
        let sibling = nonce_request(2, Chain::Midnight, "p", 7, 2);
        if from_execution {
            seed_executing_entry(&backlog, Arc::clone(&sibling), signed_tx(&sibling, 7)).await;
        } else {
            backlog.insert_bidirectional(Arc::clone(&sibling)).await;
        }
        let (sign_tx, _sign_rx) = mpsc::channel(8);
        let ctx = make_test_stream_context_with_generator_pk(backlog, sign_tx, true);
        if from_execution {
            process_execution_confirmed(
                taker_tx.id,
                taker_tx.sign_id(),
                taker_tx.source_chain,
                500,
                ExecutionOutcome::Failed,
                &ctx,
                Chain::Ethereum,
                test_root_pk(),
            )
            .await
            .unwrap();
        } else {
            let response = midnight_response(&taker, AttestationOutcomeKind::Executed, 500);
            process_respond_bidirectional_event(response, &ctx, test_root_pk())
                .await
                .unwrap();
        }
        let entry = ctx.backlog.get(Chain::Midnight, &sibling.id).await.unwrap();
        let SignStatus::Bidirectional(BidirectionalProgress::Final {
            respond_request, ..
        }) = entry.status()
        else {
            panic!("not answered: {:?}", entry.status());
        };
        respond_request.args.clone()
    };
    assert_eq!(answer(true).await, answer(false).await);
}

/// A signature that lands after a request was answered as a sibling records its transaction
/// and keeps the outcome. If it is the first and the entry can never advance, the node
/// quarantines it, like a node that has not answered it.
#[tokio::test]
async fn a_signature_after_a_sibling_answer() {
    let root_sk = k256::SecretKey::from_slice(&[1; 32]).unwrap();
    let taker = nonce_request(1, Chain::Solana, "p", 7, 1);
    let taker_tx = signed_tx(&taker, 7);
    let backlog = Backlog::new();
    seed_executing_entry(&backlog, Arc::clone(&taker), Arc::clone(&taker_tx)).await;
    let late = nonce_request(2, Chain::Solana, "p", 7, 2);
    backlog.insert_bidirectional(Arc::clone(&late)).await;
    let mut poison = (*nonce_request(3, Chain::Solana, "p", 7, 3)).clone();
    let SignKind::SignBidirectional(event) = &mut poison.kind else {
        unreachable!()
    };
    event.respond_serialization_schema = b"not a schema".to_vec();
    assert!(event.validate().is_err());
    let poison = Arc::new(poison);
    backlog.insert_bidirectional(Arc::clone(&poison)).await;
    let (sign_tx, mut sign_rx) = mpsc::channel(8);
    let ctx = make_test_stream_context_with_generator_pk(backlog, sign_tx, true);
    process_execution_confirmed(
        taker_tx.id,
        taker_tx.sign_id(),
        taker_tx.source_chain,
        123,
        ExecutionOutcome::Failed,
        &ctx,
        Chain::Ethereum,
        test_root_pk(),
    )
    .await
    .unwrap();

    for request in [&late, &poison] {
        let event = SignatureRespondedEvent {
            request_id: request.id.request_id,
            signature: mpc_crypto::generate_signature(&root_sk, &request.args),
            chain: Chain::Solana,
        };
        process_respond_event(event, &ctx, test_root_pk())
            .await
            .unwrap();
    }

    assert!(ctx.backlog.get(Chain::Solana, &poison.id).await.is_none());
    let mut completions = Vec::new();
    while let Ok(command) = sign_rx.try_recv() {
        if let SignCommand::Completion(id) = command {
            completions.push(id);
        }
    }
    assert_eq!(
        completions,
        vec![poison.id],
        "only the quarantine stops signing"
    );
    let entry = ctx.backlog.entry(Chain::Solana, &late.id).await.unwrap();
    assert_eq!(entry.tx_ids.len(), 1);
    assert_matches!(
        entry.status,
        SignStatus::Bidirectional(BidirectionalProgress::Final { .. })
    );
    assert!(
        ctx.backlog
            .get_execution_watchers(Chain::Ethereum)
            .await
            .is_empty()
    );
}

/// A later signature's transaction is watched too; finding either ends the wait on both.
#[tokio::test]
async fn an_execution_under_a_later_signature_is_found() {
    let backlog = Backlog::new();
    let request = nonce_request(1, Chain::Solana, "p", 7, 1);
    let first = signed_tx(&request, 7);
    seed_executing_entry(&backlog, Arc::clone(&request), Arc::clone(&first)).await;
    let later = Arc::new(BidirectionalTx {
        id: BidirectionalTxId([9; 32]),
        ..(*first).clone()
    });
    // The time this node first waited on the request carries over to the later signature.
    let observed_at = Instant::now();
    let watched = backlog
        .get_by::<Bidirectional<Executing>>(Chain::Solana, &request.id)
        .await
        .unwrap()
        .with_execution_watch(ExecutionWatch::new(Arc::clone(&first), Some(observed_at)));
    backlog.watch_execution(&watched).await;
    backlog.add_published_tx(Arc::clone(&later)).await;
    assert_eq!(
        backlog.get_execution_watchers(Chain::Ethereum).await.len(),
        2
    );

    let found = backlog
        .unwatch_execution(WatchKey::of(&later))
        .await
        .unwrap();
    assert_eq!(found.execution_tx().id, later.id, "the response names it");
    assert_eq!(found.respond_observed_at(), Some(observed_at));
    assert!(
        backlog
            .get_execution_watchers(Chain::Ethereum)
            .await
            .is_empty()
    );
}

/// A signature read again, as on a replay, is no new source fact: the digest stays.
#[tokio::test]
async fn a_repeated_signature_leaves_the_digest_alone() {
    let root_sk = k256::SecretKey::from_slice(&[1; 32]).unwrap();
    let request = nonce_request(1, Chain::Solana, "p", 7, 1);
    let backlog = Backlog::new();
    backlog.insert_bidirectional(Arc::clone(&request)).await;
    let (sign_tx, _sign_rx) = mpsc::channel(8);
    let ctx = make_test_stream_context_with_generator_pk(backlog, sign_tx, true);
    let event = SignatureRespondedEvent {
        request_id: request.id.request_id,
        signature: mpc_crypto::generate_signature(&root_sk, &request.args),
        chain: Chain::Solana,
    };
    process_respond_event(event.clone(), &ctx, test_root_pk())
        .await
        .unwrap();
    let once = ctx.backlog.checkpoint(Chain::Solana).await.unwrap();
    assert_eq!(once.pending_requests[0].tx_ids.len(), 1);

    process_respond_event(event, &ctx, test_root_pk())
        .await
        .unwrap();

    let twice = ctx.backlog.checkpoint(Chain::Solana).await.unwrap();
    assert_eq!(twice.pending_requests[0].tx_ids.len(), 1);
    assert_eq!(twice.digest(), once.digest());
}

/// The response names the transaction that executed, not the one in the entry's status.
#[tokio::test]
async fn a_response_names_the_later_transaction_it_found() {
    let backlog = Backlog::new();
    backlog.mark_caught_up(Chain::Solana);
    let request = nonce_request(1, Chain::Solana, "p", 7, 1);
    let first = signed_tx(&request, 7);
    seed_executing_entry(&backlog, Arc::clone(&request), Arc::clone(&first)).await;
    let later = Arc::new(BidirectionalTx {
        id: BidirectionalTxId([9; 32]),
        ..(*first).clone()
    });
    backlog.add_published_tx(Arc::clone(&later)).await;
    let (sign_tx, _sign_rx) = mpsc::channel(8);
    let ctx = make_test_stream_context_with_generator_pk(backlog, sign_tx, true);

    process_execution_confirmed(
        later.id,
        later.sign_id(),
        later.source_chain,
        123,
        ExecutionOutcome::Failed,
        &ctx,
        Chain::Ethereum,
        test_root_pk(),
    )
    .await
    .unwrap();

    let entry = ctx.backlog.get(Chain::Solana, &request.id).await.unwrap();
    let SignKind::RespondBidirectional(response) = &entry.request().kind else {
        panic!("not answered: {:?}", entry.status());
    };
    assert_eq!(response.tx_id, later.id);
}

/// Past execution a later signature only adds its transaction ID: the entry keeps its progress,
/// and nothing is watched or queued again.
#[tokio::test]
async fn a_later_signature_past_execution_only_records_its_id() {
    let root_sk = k256::SecretKey::from_slice(&[1; 32]).unwrap();
    for parked in [false, true] {
        let request = nonce_request(1, Chain::Solana, "p", 7, 1);
        let tx = signed_tx(&request, 7);
        let backlog = Backlog::new();
        backlog.mark_caught_up(Chain::Solana);
        seed_executing_entry(&backlog, Arc::clone(&request), Arc::clone(&tx)).await;
        let (sign_tx, mut sign_rx) = mpsc::channel(8);
        let ctx = make_test_stream_context_with_generator_pk(backlog, sign_tx, true);
        let executing = ctx
            .backlog
            .get_by::<Bidirectional<Executing>>(Chain::Solana, &request.id)
            .await
            .unwrap();
        executing.watch_execution().await;
        if parked {
            executing.park().await.unwrap();
            ctx.backlog.unwatch_execution(WatchKey::of(&tx)).await;
        } else {
            process_execution_confirmed(
                tx.id,
                tx.sign_id(),
                tx.source_chain,
                123,
                ExecutionOutcome::Failed,
                &ctx,
                Chain::Ethereum,
                test_root_pk(),
            )
            .await
            .unwrap();
            let generating = ctx
                .backlog
                .get_by::<Bidirectional<Final<Generating>>>(Chain::Solana, &request.id)
                .await
                .unwrap();
            let (pk, output) = mock_signature_output(&generating.respond_request().args);
            generating.advance(pk, &output, vec![], true).await.unwrap();
        }
        queued_requests(&mut sign_rx);
        let entry = ctx.backlog.get(Chain::Solana, &request.id).await.unwrap();
        let status = entry.status().clone();
        assert_matches!(
            (&status, parked),
            (
                SignStatus::Bidirectional(BidirectionalProgress::Parked(_)),
                true
            ) | (
                SignStatus::Bidirectional(BidirectionalProgress::Final {
                    progress: SignProgress::Publishing(_),
                    ..
                }),
                false
            )
        );

        let signature = mpc_crypto::generate_signature(&root_sk, &request.args);
        let SignKind::SignBidirectional(first_leg) = &request.kind else {
            panic!("expected a first leg");
        };
        let later = first_leg
            .to_bidirectional_tx(request.id.request_id, signature, test_root_pk())
            .unwrap();
        assert_ne!(later.id, tx.id);
        process_respond_event(
            SignatureRespondedEvent {
                request_id: request.id.request_id,
                signature,
                chain: Chain::Solana,
            },
            &ctx,
            test_root_pk(),
        )
        .await
        .unwrap();

        let checkpoint = ctx.backlog.checkpoint(Chain::Solana).await.unwrap();
        assert!(
            checkpoint.pending_requests[0].tx_ids.contains(&later.id),
            "parked: {parked}"
        );
        let entry = ctx.backlog.get(Chain::Solana, &request.id).await.unwrap();
        assert_eq!(entry.status(), &status, "parked: {parked}");
        assert!(
            ctx.backlog
                .get_execution_watchers(Chain::Ethereum)
                .await
                .is_empty()
        );
        assert!(queued_requests(&mut sign_rx).is_empty());
    }
}

/// Two first legs alike but for their entropy answer with the same message and key. Without the
/// first leg's entropy in the hash, their responses would share theirs.
#[tokio::test]
async fn a_response_entropy_moves_with_the_first_leg_entropy() {
    let mut entropies = Vec::new();
    for first_leg_entropy in [[1; 32], [2; 32]] {
        let backlog = Backlog::new();
        backlog.mark_caught_up(Chain::Solana);
        let mut request = (*nonce_request(1, Chain::Solana, "p", 7, 1)).clone();
        request.args.entropy = first_leg_entropy;
        let request = Arc::new(request);
        let tx = signed_tx(&request, 7);
        seed_executing_entry(&backlog, Arc::clone(&request), Arc::clone(&tx)).await;
        let (sign_tx, _sign_rx) = mpsc::channel(8);
        let ctx = make_test_stream_context_with_generator_pk(backlog, sign_tx, true);

        process_execution_confirmed(
            tx.id,
            tx.sign_id(),
            tx.source_chain,
            123,
            ExecutionOutcome::Failed,
            &ctx,
            Chain::Ethereum,
            test_root_pk(),
        )
        .await
        .unwrap();

        let entry = ctx.backlog.get(Chain::Solana, &request.id).await.unwrap();
        entropies.push(entry.request().args.entropy);
    }
    assert_ne!(entropies[0], entropies[1]);
}

/// A peer's body cannot give a node its progress: the digest does not cover it. A node
/// adopting one looks for the execution again, under the transactions the digest does cover.
#[tokio::test]
async fn adopting_a_body_ignores_its_progress() {
    let peer = Backlog::new();
    let request = nonce_request(1, Chain::Solana, "p", 7, 1);
    let tx = signed_tx(&request, 7);
    seed_executing_entry(&peer, Arc::clone(&request), Arc::clone(&tx)).await;
    let unanswered = Backlog::new();
    seed_executing_entry(&unanswered, Arc::clone(&request), Arc::clone(&tx)).await;
    let executing = unanswered.checkpoint(Chain::Solana).await.unwrap();
    let (sign_tx, _sign_rx) = mpsc::channel(8);
    let ctx = make_test_stream_context_with_generator_pk(peer, sign_tx, true);
    process_execution_confirmed(
        tx.id,
        tx.sign_id(),
        tx.source_chain,
        123,
        ExecutionOutcome::Failed,
        &ctx,
        Chain::Ethereum,
        test_root_pk(),
    )
    .await
    .unwrap();
    let answered = ctx.backlog.checkpoint(Chain::Solana).await.unwrap();
    assert_eq!(answered.digest(), executing.digest());

    let adopter = Backlog::new();
    let fetched = crate::backlog::Checkpoint::from(answered.facts());
    adopter.regress(&fetched, test_root_pk()).await.unwrap();

    let entry = adopter.get(Chain::Solana, &request.id).await.unwrap();
    assert_matches!(
        entry.status(),
        SignStatus::Bidirectional(BidirectionalProgress::Executing(_))
    );
    assert_eq!(entry.request().unix_timestamp_indexed, None);
    assert!(
        adopter
            .get_execution_watchers(Chain::Ethereum)
            .await
            .contains_key(&tx.id)
    );
}

#[tokio::test]
async fn process_execution_confirmed_is_idempotent_after_first_processing() {
    let backlog = Backlog::new();
    let tx = test_bidirectional_tx(7, Chain::Solana, Chain::Ethereum);
    backlog.insert_mock_executing(&tx).await;

    let (sign_tx, mut sign_rx) = mpsc::channel(4);
    let ctx = make_test_stream_context_with_generator_pk(backlog, sign_tx, true);

    confirm_execution(
        &tx,
        123u64,
        ExecutionOutcome::Success { output: vec![] },
        &ctx,
    )
    .await
    .unwrap();

    confirm_execution(
        &tx,
        124u64,
        ExecutionOutcome::Success { output: vec![] },
        &ctx,
    )
    .await
    .unwrap();

    let first = timeout(Duration::from_secs(1), sign_rx.recv())
        .await
        .unwrap()
        .unwrap();
    match first {
        SignCommand::Request(req) => {
            assert_matches!(req.request().kind, SignKind::RespondBidirectional(_));
        }
        other => panic!("expected one sign request, got {other:?}"),
    }

    let no_second = timeout(Duration::from_millis(100), sign_rx.recv()).await;
    assert_matches!(no_second, Err(_) | Ok(None));

    assert!(
        ctx.backlog
            .get_execution_watchers(tx.target_chain)
            .await
            .is_empty()
    );
}

#[tokio::test]
async fn process_execution_confirmed_recovery_requeues_final_respond_after_send_failure() {
    let storage = CheckpointStorage::in_memory();
    let backlog = Backlog::persisted(storage.clone());
    let tx = test_bidirectional_tx(9, Chain::Solana, Chain::Ethereum);
    let sign_id = tx.sign_id();
    backlog.insert_mock_executing(&tx).await;

    let (sign_tx, sign_rx) = mpsc::channel(4);
    drop(sign_rx);
    let ctx = make_test_stream_context_with_generator_pk(backlog, sign_tx, true);

    confirm_execution(
        &tx,
        444u64,
        ExecutionOutcome::Success { output: vec![] },
        &ctx,
    )
    .await
    .expect_err("send failure should surface as an error");

    ctx.backlog.set_processed_block(tx.source_chain, 10).await;
    let checkpoint = ctx.backlog.checkpoint(tx.source_chain).await.unwrap();

    // Simulate consensus confirmation so storage has the checkpoint
    assert_matches!(
        ctx.backlog
            .checkpoints()
            .confirm(tx.source_chain, checkpoint.digest())
            .await,
        Ok(true)
    );

    let threshold = 1;
    let mut mesh_state = MeshState::default();
    let participant = Participant::from(0u32);
    mesh_state.update(participant, NodeStatus::Active, ParticipantInfo::new(0));
    let (_mesh_tx, mut mesh_rx) = watch::channel(mesh_state);
    wait_threshold_active(&mut mesh_rx, threshold)
        .await
        .unwrap();
    let (sign_tx, mut sign_rx) = mpsc::channel(4);
    let recovered = Backlog::persisted(storage.clone());

    let checkpoint = recovered
        .checkpoints()
        .storage()
        .load_latest(tx.source_chain)
        .await
        .unwrap()
        .unwrap();
    recovered.recover_by_checkpoint(&checkpoint).await;

    let recovered_ctx = make_test_stream_context_with_generator_pk(recovered, sign_tx, false);
    requeue_pending_sign_requests(&recovered_ctx, tx.source_chain)
        .await
        .unwrap();

    let msg = timeout(Duration::from_secs(1), sign_rx.recv())
        .await
        .unwrap()
        .unwrap();
    match msg {
        SignCommand::Request(req) => {
            assert_eq!(req.sign_id(), sign_id);
            assert_matches!(req.request().kind, SignKind::RespondBidirectional(_));
        }
        other => panic!("expected recovered final respond request, got {other:?}"),
    }
}

#[tokio::test]
async fn process_respond_event_quarantines_invalid_bidirectional_target_chain() {
    let backlog = Backlog::new();
    let sign_id = SignId::new([11u8; 32]);
    let args = SignArgs {
        entropy: [11u8; 32],
        epsilon: Scalar::from(1u64),
        payload: Scalar::from(2u64),
        path: "test".to_string(),
        key_version: mpc_primitives::LATEST_MPC_KEY_VERSION,
    };

    let mut rlp_s = rlp::RlpStream::new_list(9);
    rlp_s.append(&0u64);
    rlp_s.append(&0u64);
    rlp_s.append(&0u64);
    rlp_s.append(&vec![0x11u8; 20]);
    rlp_s.append(&0u64);
    rlp_s.append(&Vec::<u8>::new());
    rlp_s.append(&1u64);
    rlp_s.append(&0u64);
    rlp_s.append(&0u64);
    let unsigned_rlp = rlp_s.out().to_vec();

    backlog
        .insert(Arc::new(IndexedSignRequest::sign_bidirectional(
            sign_id,
            args.clone(),
            Chain::Ethereum,
            current_unix_timestamp(),
            SignBidirectionalEvent {
                sender: Default::default(),
                serialized_transaction: unsigned_rlp,
                dest: SDK_DEST.to_string(),
                caip2_id: "not-a-chain".to_string(),
                key_version: mpc_primitives::LATEST_MPC_KEY_VERSION,
                deposit: 0,
                path: "m/0".to_string(),
                algo: SDK_ALGO.to_string(),
                params: SDK_PARAMS.to_string(),
                chain: Chain::Solana,
                chain_ctx: Some(Pubkey::new_unique().to_bytes().to_vec()),
                output_deserialization_schema: vec![],
                respond_serialization_schema: br#"[{"name":"output","type":"bool"}]"#.to_vec(),
            },
        )))
        .await;

    let root_sk = k256::SecretKey::random(&mut rand::thread_rng());
    let event = SignatureRespondedEvent {
        request_id: sign_id.request_id,
        signature: mpc_crypto::generate_signature(&root_sk, &args),
        chain: Chain::Ethereum,
    };

    let account_id: AccountId = "test.near".parse().unwrap();
    let public_key = root_sk.public_key().into();
    let (_contract_watcher, _tx) =
        ContractStateWatcher::with_running(&account_id, public_key, 1, Default::default());

    let (sign_tx, _sign_rx) = mpsc::channel(4);
    let ctx = make_test_stream_context_with_generator_pk(backlog, sign_tx, true);

    // An unknown target chain fails the same deterministic derivation on every
    // node and every replay, so the entry is quarantined rather than errored:
    // leaving it would park it in pending-publish with every node republishing it.
    process_respond_event(event, &ctx, public_key)
        .await
        .expect("quarantining is not an error");
    assert!(
        ctx.backlog.get(Chain::Ethereum, &sign_id).await.is_none(),
        "an entry with an unknown target chain must leave the backlog"
    );
}

#[tokio::test]
async fn process_sign_request_rejects_respond_bidirectional_kind() {
    let backlog = Backlog::new();
    let sign_id = SignId::new([12u8; 32]);
    let tx_id = BidirectionalTxId(B256::from([12u8; 32]).0);
    let request = mock_bidi_response_request(sign_id, tx_id, Chain::Solana);

    let (sign_tx, _sign_rx) = mpsc::channel(4);
    let ctx = make_test_stream_context_with_generator_pk(backlog, sign_tx, true);
    let err = process_sign_request(request, &ctx, test_root_pk())
        .await
        .expect_err("RespondBidirectional should be rejected from the sign queue path");
    assert!(err.to_string().contains("Unexpected sign request kind"));
}

#[tokio::test]
async fn process_sign_request_rejects_an_unsupported_bidirectional_key_version() {
    let backlog = Backlog::new();
    let sign_id = SignId::new([13u8; 32]);
    let request = mock_bidi_request_at_key_version(
        sign_id,
        Chain::Solana,
        mpc_primitives::MIN_MPC_KEY_VERSION - 1,
    );

    let (sign_tx, _sign_rx) = mpsc::channel(4);
    let ctx = make_test_stream_context_with_generator_pk(backlog.clone(), sign_tx, true);
    let err = process_sign_request(request, &ctx, test_root_pk())
        .await
        .expect_err("a bidirectional request below the minimum key version must be rejected");
    assert!(format!("{err:#}").contains("is not supported"));
    assert!(backlog.get(Chain::Solana, &sign_id).await.is_none());
}

/// A first leg below the minimum key version that comes back through checkpoint recovery
/// skipped admission. The spawner refuses it, so no stream watches it.
#[tokio::test]
async fn a_recovered_unsupported_bidirectional_first_leg_is_not_watched() {
    let chain = Chain::Solana;
    let backlog = Backlog::new();
    let sign_id = SignId::new([14u8; 32]);
    let mut request = (*mock_bidi_request_at_key_version(
        sign_id,
        chain,
        mpc_primitives::MIN_MPC_KEY_VERSION - 1,
    ))
    .clone();
    request.unix_timestamp_indexed = Some(current_unix_timestamp());
    backlog.insert(Arc::new(request)).await;

    let (sign_tx, mut sign_rx) = mpsc::channel(4);
    let ctx = make_test_stream_context_with_generator_pk(backlog, sign_tx, false);
    requeue_pending_sign_requests(&ctx, chain).await.unwrap();

    assert!(
        !ctx.delay_monitor
            .is_watched(chain, sign_id, RequestKind::SignBidirectional)
    );
    assert!(matches!(
        sign_rx.try_recv(),
        Ok(SignCommand::Request(entry)) if entry.sign_id() == sign_id
    ));
}

/// Admission cannot be the only gate: checkpoint recovery restores backlog entries
/// wholesale, so a poison entry can exist without ever passing admission. The
/// respond path must then quarantine it (deterministically, on every node), or it
/// parks in pending-publish forever with every node publishing it.
#[tokio::test]
async fn process_respond_event_quarantines_a_bidirectional_entry_that_cannot_advance() {
    let backlog = Backlog::new();
    let sign_id = SignId::new([23u8; 32]);
    let req = undecodable_bidi_request(sign_id);

    // Inserted directly, as checkpoint recovery would: never passed admission.
    backlog.insert(req.clone()).await;

    let root_sk = k256::SecretKey::random(&mut rand::thread_rng());
    let signature = mpc_crypto::generate_signature(&root_sk, &req.args);
    let event = SignatureRespondedEvent {
        request_id: sign_id.request_id,
        signature,
        chain: Chain::Solana,
    };

    let public_key = root_sk.public_key().into();
    let (sign_tx, _sign_rx) = mpsc::channel(4);
    let (ctx, _cp, _mesh, _rpc_rx) =
        make_test_stream_context(backlog, sign_tx, true, public_key, 1);

    process_respond_event(event, &ctx, public_key)
        .await
        .expect("quarantining is not an error");

    assert!(
        ctx.backlog.get(Chain::Solana, &sign_id).await.is_none(),
        "an entry that can never advance must leave the backlog"
    );
}

/// A Solana-sourced bidirectional event targeting Ethereum; `serialized_transaction`
/// is the part the admission tests vary.
fn bidirectional_event(serialized_transaction: Vec<u8>) -> SignBidirectionalEvent {
    SignBidirectionalEvent {
        sender: [0u8; 32],
        serialized_transaction,
        caip2_id: Chain::Ethereum.caip2_chain_id().to_string(),
        key_version: mpc_primitives::LATEST_MPC_KEY_VERSION,
        deposit: 0,
        path: String::new(),
        algo: SDK_ALGO.to_string(),
        dest: SDK_DEST.to_string(),
        params: SDK_PARAMS.to_string(),
        chain: Chain::Solana,
        chain_ctx: None,
        output_deserialization_schema: vec![],
        respond_serialization_schema: br#"[{"name":"output","type":"bool"}]"#.to_vec(),
    }
}

/// Off-spec fields only warn until the applications send the SDK fields.
#[tokio::test]
async fn process_sign_request_admits_off_spec_fields_for_now() {
    let backlog = Backlog::new();
    let (sign_tx, _sign_rx) = mpsc::channel(4);
    let ctx = make_test_stream_context_with_generator_pk(backlog.clone(), sign_tx, true);
    let root_pk = test_root_pk();
    let unowned = SignBidirectionalEvent {
        dest: "ethereum".to_string(),
        ..tron_bidirectional_event(Vec::new())
    };
    let event = SignBidirectionalEvent {
        serialized_transaction: owned_tron_bytes(root_pk, &unowned),
        ..unowned
    };
    let sign_id = SignId::new([24u8; 32]);
    let request = Arc::new(IndexedSignRequest::sign_bidirectional(
        sign_id,
        test_sign_args(24),
        Chain::Solana,
        current_unix_timestamp(),
        event,
    ));

    process_sign_request(request, &ctx, root_pk)
        .await
        .expect("off-spec fields only warn for now");
    assert!(backlog.get(Chain::Solana, &sign_id).await.is_some());
}

/// Respond validates entries restored from a checkpoint too, and off-spec fields
/// only warn there as well: the entry advances instead of being quarantined.
#[tokio::test]
async fn process_respond_event_keeps_an_off_spec_bidirectional_entry() {
    let backlog = Backlog::new();
    let sign_id = SignId::new([25u8; 32]);
    let args = test_sign_args(25);
    backlog
        .insert(Arc::new(IndexedSignRequest::sign_bidirectional(
            sign_id,
            args.clone(),
            Chain::Solana,
            current_unix_timestamp(),
            SignBidirectionalEvent {
                dest: "ethereum".to_string(),
                ..bidirectional_event(legacy_contract_call(1))
            },
        )))
        .await;

    let root_sk = k256::SecretKey::random(&mut rand::thread_rng());
    let event = SignatureRespondedEvent {
        request_id: sign_id.request_id,
        signature: mpc_crypto::generate_signature(&root_sk, &args),
        chain: Chain::Solana,
    };
    let public_key = root_sk.public_key().into();
    let (sign_tx, _sign_rx) = mpsc::channel(4);
    let (ctx, _cp, _mesh, _rpc_rx) =
        make_test_stream_context(backlog, sign_tx, true, public_key, 1);

    process_respond_event(event, &ctx, public_key)
        .await
        .expect("off-spec fields only warn for now");
    assert!(ctx.backlog.get(Chain::Solana, &sign_id).await.is_some());
}

/// Recorded mainnet USDT transfer (chain-tron fixture `usdt-transfer-1.json`),
/// the same bytes the `sign_bidirectional` tests pin.
const TRON_RAW_HEX: &str = "0a02db6f220815ff9c9c504ad4a8409a80f5a491345aae01081f12a9010a31747970652e676f6f676c65617069732e636f6d2f70726f746f636f6c2e54726967676572536d617274436f6e747261637412740a154120eb85916a10d2c6542613e4c9517b5e99b2dee9121541a614f803b6fd780986a42c78ec9c7f77e6ded13c2244a9059cbb000000000000000000000000d9e02baf48ed306afc63cfa816a2b6be8442036a0000000000000000000000000000000000000000000000000000000008f428f870bad8e2a49134900180e1eb17";

fn tron_bidirectional_event(serialized_transaction: Vec<u8>) -> SignBidirectionalEvent {
    SignBidirectionalEvent {
        caip2_id: Chain::Tron.caip2_chain_id().to_string(),
        // The recorded transfer returns `bool` — a schema pair admission
        // accepts and extraction decodes.
        output_deserialization_schema: br#"[{"name":"ok","type":"bool"}]"#.to_vec(),
        respond_serialization_schema: br#"[{"name":"ok","type":"bool"}]"#.to_vec(),
        ..bidirectional_event(serialized_transaction)
    }
}

/// Tron's txID covers neither signature nor derived key, so identical raw
/// bytes from two distinct requests name one destination transaction: the
/// second must be rejected while the first is pending, or its watch
/// silently replaces the first's and neither request can resolve cleanly.
#[tokio::test]
async fn process_sign_request_rejects_a_duplicate_tron_destination_id() {
    let backlog = Backlog::new();
    let (sign_tx, _sign_rx) = mpsc::channel(4);
    let ctx = make_test_stream_context_with_generator_pk(backlog.clone(), sign_tx, true);

    // Create a closure to generate test requests with a given seed; both
    // carry the request's derived key as owner.
    let root_pk = test_root_pk();
    let bytes = owned_tron_bytes(root_pk, &tron_bidirectional_event(Vec::new()));
    let request = |seed: u8| {
        Arc::new(IndexedSignRequest::sign_bidirectional(
            SignId::new([seed; 32]),
            test_sign_args(seed),
            Chain::Solana,
            current_unix_timestamp(),
            tron_bidirectional_event(bytes.clone()),
        ))
    };

    // Process the first request to ensure it is admitted and pending.
    process_sign_request(request(19), &ctx, root_pk)
        .await
        .expect("the first Tron request is admitted");

    assert!(
        backlog
            .get(Chain::Solana, &SignId::new([19; 32]))
            .await
            .is_some()
    );

    // Process the second request, which should be rejected due to a duplicate Tron destination ID.
    let err = process_sign_request(request(20), &ctx, root_pk)
        .await
        .expect_err("identical bytes must be rejected while the first is pending");

    // Check that the error message indicates the request was rejected due to a duplicate Tron destination ID.
    assert!(
        format!("{err:#}").contains("already pending"),
        "unexpected error: {err:#}"
    );

    // Ensure that the second request is not present in the backlog.
    assert!(
        backlog
            .get(Chain::Solana, &SignId::new([20; 32]))
            .await
            .is_none()
    );
}

const SOURCE_BLOCK_S: u64 = 1_700_000_000;

const EXPIRY_SIGN_ID: SignId = SignId::new([0x7e; 32]);

/// Admission reads no clock: every window class is admitted with the
/// event's block time present — the only input that could arm a
/// source-time bound.
#[tokio::test]
async fn handle_chain_event_admits_any_expiry_window_with_a_block_time() {
    for expiration_ms in [
        1,
        SOURCE_BLOCK_S * 1000,
        SOURCE_BLOCK_S * 1000 + 1,
        SOURCE_BLOCK_S * 1000 + MAX_EXPIRATION_SPAN_MS + 1,
        i64::MAX as u64,
    ] {
        let backlog = Backlog::new();
        let (sign_tx, _sign_rx) = mpsc::channel(4);
        let mut ctx = make_test_stream_context_with_generator_pk(backlog.clone(), sign_tx, true);
        let root_pk = test_root_pk();
        let event = tron_bidirectional_event(Vec::new());
        let request = Arc::new(IndexedSignRequest::sign_bidirectional(
            EXPIRY_SIGN_ID,
            test_sign_args(0x7e),
            Chain::Solana,
            current_unix_timestamp(),
            SignBidirectionalEvent {
                serialized_transaction: owned_tron_bytes_with_expiry(
                    root_pk,
                    &event,
                    expiration_ms as i64,
                ),
                ..event
            },
        ));

        handle_chain_event(
            mpc_primitives::ChainEvent::SignRequest {
                request,
                block_timestamp: Some(SOURCE_BLOCK_S),
            },
            &mut ctx,
            &NoopChainTelemetry,
            root_pk,
            Chain::Solana,
        )
        .await
        .unwrap_or_else(|err| panic!("expiration {expiration_ms}: {err:#}"));
        assert!(
            backlog.get(Chain::Solana, &EXPIRY_SIGN_ID).await.is_some(),
            "expiration {expiration_ms}"
        );
    }
}

/// A Tron request must name its own derived key as owner - copied or misbuilt
/// bytes are rejected before they can collide with another requester's
/// pending transaction.
#[tokio::test]
async fn process_sign_request_rejects_unowned_tron_bytes() {
    let backlog = Backlog::new();
    let (sign_tx, _sign_rx) = mpsc::channel(4);
    let ctx = make_test_stream_context_with_generator_pk(backlog.clone(), sign_tx, true);
    let root_pk = test_root_pk();
    let request = |seed: u8, event| {
        Arc::new(IndexedSignRequest::sign_bidirectional(
            SignId::new([seed; 32]),
            test_sign_args(seed),
            Chain::Solana,
            current_unix_timestamp(),
            event,
        ))
    };

    let unowned = tron_bidirectional_event(hex::decode(TRON_RAW_HEX).unwrap());
    let err = process_sign_request(request(21, unowned.clone()), &ctx, root_pk)
        .await
        .expect_err("bytes naming a foreign owner must be rejected");
    assert!(format!("{err:#}").contains("owner_address"));
    assert!(
        backlog
            .get(Chain::Solana, &SignId::new([21; 32]))
            .await
            .is_none()
    );

    let owned = tron_bidirectional_event(owned_tron_bytes(root_pk, &unowned));
    process_sign_request(request(22, owned), &ctx, root_pk)
        .await
        .expect("bytes naming the request's own derived key are admitted");
    assert!(
        backlog
            .get(Chain::Solana, &SignId::new([22; 32]))
            .await
            .is_some()
    );
}

#[test]
fn owned_by_requester_binds_only_tron_targets() {
    let root_pk = test_root_pk();
    let unowned = tron_bidirectional_event(hex::decode(TRON_RAW_HEX).unwrap());
    assert!(
        !owned_by_requester(&unowned, root_pk),
        "recorded mainnet bytes name a foreign owner"
    );

    let owned = tron_bidirectional_event(owned_tron_bytes(root_pk, &unowned));
    assert!(owned_by_requester(&owned, root_pk));

    let ethereum = bidirectional_event(legacy_contract_call(1));
    assert!(
        owned_by_requester(&ethereum, root_pk),
        "ethereum recovers the sender from the signature"
    );
}

/// An unsigned legacy contract call on `chain_id`.
fn legacy_contract_call(chain_id: u64) -> Vec<u8> {
    legacy_contract_call_on(&chain_id)
}

/// An unsigned legacy contract call whose chain id field encodes `chain_id`.
fn legacy_contract_call_on<E: rlp::Encodable>(chain_id: &E) -> Vec<u8> {
    let mut rlp = rlp::RlpStream::new_list(9);
    rlp.append(&0u64); // nonce
    rlp.append(&0u64); // gasPrice
    rlp.append(&0u64); // gasLimit
    rlp.append(&vec![0x11u8; 20]); // to
    rlp.append(&0u64); // value
    rlp.append(&vec![0xa9u8, 0x05, 0x9c, 0xbb]); // data
    rlp.append(chain_id);
    rlp.append(&0u64);
    rlp.append(&0u64);
    rlp.out().to_vec()
}

/// Admitted, a request whose output schema extraction refuses is signed and
/// executed, and only then fails as `ExtractionFailed`.
#[tokio::test]
async fn process_sign_request_rejects_an_unprocessable_output_schema() {
    let backlog = Backlog::new();
    let (sign_tx, _sign_rx) = mpsc::channel(4);
    let ctx = make_test_stream_context_with_generator_pk(backlog.clone(), sign_tx, true);
    let request = |seed: u8, output_schema: &[u8]| {
        Arc::new(IndexedSignRequest::sign_bidirectional(
            SignId::new([seed; 32]),
            test_sign_args(seed),
            Chain::Solana,
            current_unix_timestamp(),
            SignBidirectionalEvent {
                output_deserialization_schema: output_schema.to_vec(),
                ..bidirectional_event(legacy_contract_call(1))
            },
        ))
    };

    let refused = SignId::new([15u8; 32]);
    let err = process_sign_request(request(15, b"{"), &ctx, test_root_pk())
        .await
        .expect_err("a malformed output schema should be rejected at ingestion");
    assert!(format!("{err:#}").contains("unprocessable output schemas"));
    assert!(backlog.get(Chain::Solana, &refused).await.is_none());

    let admitted = SignId::new([16u8; 32]);
    process_sign_request(request(16, b"[]"), &ctx, test_root_pk())
        .await
        .expect("an empty output schema should be admitted");
    assert!(backlog.get(Chain::Solana, &admitted).await.is_some());
}

/// The big-endian chain id 2^64, which `validate` admits and no u64 holds.
const WIDE_CHAIN_ID: [u8; 9] = [1, 0, 0, 0, 0, 0, 0, 0, 0];

/// `eip155:1` names every Ethereum network, so the transaction's own chain id
/// decides where it executes: signed for another network, it never executes here.
#[tokio::test]
async fn process_sign_request_rejects_another_networks_chain_id() {
    let backlog = Backlog::new();
    let (sign_tx, _sign_rx) = mpsc::channel(4);
    let mut ctx = make_test_stream_context_with_generator_pk(backlog.clone(), sign_tx, true);
    let request = |seed: u8, chain_id: u64| {
        Arc::new(IndexedSignRequest::sign_bidirectional(
            SignId::new([seed; 32]),
            test_sign_args(seed),
            Chain::Solana,
            current_unix_timestamp(),
            bidirectional_event(legacy_contract_call(chain_id)),
        ))
    };

    ctx.ethereum_chain_id = None;
    process_sign_request(request(17, 11_155_111), &ctx, test_root_pk())
        .await
        .expect("without Ethereum configured the check is skipped");

    ctx.ethereum_chain_id = Some(1);
    let err = process_sign_request(request(18, 11_155_111), &ctx, test_root_pk())
        .await
        .expect_err("another network's chain id should be rejected at ingestion");
    assert!(format!("{err:#}").contains("this node executes on 1"));
    assert!(
        backlog
            .get(Chain::Solana, &SignId::new([18; 32]))
            .await
            .is_none()
    );

    // 2^64: valid on Ethereum, but no network this node can watch.
    let wide = Arc::new(IndexedSignRequest::sign_bidirectional(
        SignId::new([20; 32]),
        test_sign_args(20),
        Chain::Solana,
        current_unix_timestamp(),
        bidirectional_event(legacy_contract_call_on(&WIDE_CHAIN_ID.to_vec())),
    ));
    let err = process_sign_request(wide, &ctx, test_root_pk())
        .await
        .expect_err("a chain id wider than u64 should be rejected at ingestion");
    assert!(format!("{err:#}").contains("chain id None"), "{err:#}");
    assert!(
        backlog
            .get(Chain::Solana, &SignId::new([20; 32]))
            .await
            .is_none()
    );

    process_sign_request(request(19, 1), &ctx, test_root_pk())
        .await
        .expect("the configured network's chain id should be admitted");
    assert!(
        backlog
            .get(Chain::Solana, &SignId::new([19; 32]))
            .await
            .is_some()
    );
}

/// A non-empty but undecodable transaction is the same poison pill as an empty one,
/// with a worse blast radius: admitted, it signs, publishes leg 1, then fails
/// deterministically in respond processing before the cancel, leaving the entry in
/// pending-publish forever while every node fires into a retry loop that
/// nothing ends. Admission runs the same derivations respond processing will need.
#[tokio::test]
async fn process_sign_request_rejects_undecodable_bidirectional_transaction() {
    let backlog = Backlog::new();
    let sign_id = SignId::new([14u8; 32]);
    let request = undecodable_bidi_request(sign_id);

    let (sign_tx, _sign_rx) = mpsc::channel(4);
    let ctx = make_test_stream_context_with_generator_pk(backlog.clone(), sign_tx, true);
    let err = process_sign_request(request, &ctx, test_root_pk())
        .await
        .expect_err("undecodable serialized_transaction should be rejected at ingestion");
    assert!(format!("{err:#}").contains("undecodable serialized_transaction"));
    assert!(
        backlog.get(Chain::Solana, &sign_id).await.is_none(),
        "rejected request must not be stored in the backlog"
    );
}

#[tokio::test]
async fn process_sign_request_rejects_empty_bidirectional_serialized_transaction() {
    let backlog = Backlog::new();
    let sign_id = SignId::new([13u8; 32]);

    // A bidirectional request with an empty `serialized_transaction`. If accepted
    // it would sit in the backlog and later panic in `sign_and_hash_transaction`
    // (empty RLP) when the respond event advances it to execution.
    let event = bidirectional_event(vec![]);
    let request = Arc::new(IndexedSignRequest::sign_bidirectional(
        sign_id,
        test_sign_args(13),
        Chain::Solana,
        current_unix_timestamp(),
        event,
    ));

    let (sign_tx, _sign_rx) = mpsc::channel(4);
    let ctx = make_test_stream_context_with_generator_pk(backlog.clone(), sign_tx, true);
    let err = process_sign_request(request, &ctx, test_root_pk())
        .await
        .expect_err("empty serialized_transaction should be rejected at ingestion");
    assert!(format!("{err:#}").contains("empty serialized_transaction"));

    // The poison-pill request must not have entered the backlog.
    assert!(
        backlog.get(Chain::Solana, &sign_id).await.is_none(),
        "rejected request must not be stored in the backlog"
    );
}

#[tokio::test]
async fn process_sign_request_duplicate_is_idempotent() {
    let backlog = Backlog::new();
    let sign_id = SignId::new([9u8; 32]);
    let request = mock_sign_request(sign_id, Chain::Ethereum);

    let (sign_tx, mut sign_rx) = mpsc::channel(4);
    let ctx = make_test_stream_context_with_generator_pk(backlog.clone(), sign_tx, false);

    // First emission inserts a new entry.
    let was_new = process_sign_request(Arc::clone(&request), &ctx, test_root_pk())
        .await
        .expect("first sign request should be accepted");
    assert!(was_new, "first insert must report a new entry");
    assert_eq!(backlog.len(), 1);

    // Replay: the indexer re-emitted the same SignId
    // backlog.insert is keyed on SignId, so the replay is absorbed, not duplicated.
    let is_new = process_sign_request(request, &ctx, test_root_pk())
        .await
        .expect("replayed sign request should be accepted");
    assert!(!is_new, "replayed insert must report an existing entry");
    assert_eq!(
        backlog.len(),
        1,
        "replaying the same SignId must not grow the backlog"
    );

    // Same idempotence for a pending Tron request: its own bytes already sit
    // in the backlog, and the duplicate scan must skip them rather than
    // reject the replay as "already pending".
    let root_pk = test_root_pk();
    let bytes = owned_tron_bytes(root_pk, &tron_bidirectional_event(Vec::new()));
    let tron = |seed: u8| {
        Arc::new(IndexedSignRequest::sign_bidirectional(
            SignId::new([seed; 32]),
            test_sign_args(seed),
            Chain::Solana,
            current_unix_timestamp(),
            tron_bidirectional_event(bytes.clone()),
        ))
    };
    assert!(
        process_sign_request(Arc::clone(&tron(41)), &ctx, root_pk)
            .await
            .expect("first Tron request is admitted")
    );
    assert!(
        !process_sign_request(tron(41), &ctx, root_pk)
            .await
            .expect("replaying a pending Tron request is absorbed, not rejected"),
        "the replay must not report a new entry"
    );

    // No sign command was enqueued during catchup
    assert!(
        timeout(Duration::from_millis(100), sign_rx.recv())
            .await
            .is_err(),
        "no sign command should be enqueued during catchup"
    );

    // After catchup, the backlog is re-queued to the sign queue.
    requeue_pending_sign_requests(&ctx, Chain::Ethereum)
        .await
        .expect("requeue should succeed");

    // The re-queued request should be sent to the sign queue.
    match timeout(Duration::from_secs(1), sign_rx.recv())
        .await
        .expect("requeue should enqueue the pending request")
        .expect("sign channel open")
    {
        SignCommand::Request(req) => assert_eq!(req.sign_id(), sign_id),
        other => panic!("expected a single requeued request, got {other:?}"),
    }
    assert!(
        timeout(Duration::from_millis(100), sign_rx.recv())
            .await
            .is_err(),
        "the replayed duplicate must not produce a second command"
    );
}

#[tokio::test]
async fn process_sign_request_replay_keeps_an_advanced_entry() {
    let backlog = Backlog::new();
    let sign_id = SignId::new([21u8; 32]);
    let request = mock_sign_request(sign_id, Chain::Ethereum);
    let (pk, output) = mock_signature_output(&request.args);

    // The entry is past Generating: it holds a signature and waits to publish.
    backlog
        .insert_sign(Arc::clone(&request))
        .await
        .advance(pk, &output, mock_participants(), true)
        .await
        .expect("advance to pending publish");

    let (sign_tx, mut sign_rx) = mpsc::channel(4);
    let ctx = make_test_stream_context_with_generator_pk(backlog.clone(), sign_tx, true);

    // The same request id is emitted again while the first is in flight.
    let is_new = process_sign_request(request, &ctx, test_root_pk())
        .await
        .expect("a replayed sign request is accepted");

    assert!(!is_new, "the replay must not report a new entry");
    assert_eq!(backlog.len(), 1, "the entry must still be there");
    assert!(
        backlog
            .requeueable_requests(Chain::Ethereum)
            .await
            .is_empty(),
        "the replay must not reset the entry to pending generation"
    );
    assert!(
        timeout(Duration::from_millis(100), sign_rx.recv())
            .await
            .is_err(),
        "the replay must not enqueue a second signing task"
    );
}

#[tokio::test]
async fn process_respond_event_rejects_invalid_signature() {
    let backlog = Backlog::new();
    let sign_id = SignId::new([15u8; 32]);
    let entry = backlog.insert_mock_sign(sign_id, Chain::Ethereum).await;

    let root_sk = k256::SecretKey::random(&mut rand::thread_rng());
    let mut invalid_signature = mpc_crypto::generate_signature(&root_sk, &entry.request().args);
    invalid_signature.s += Scalar::ONE;

    let event = SignatureRespondedEvent {
        request_id: sign_id.request_id,
        signature: invalid_signature,
        chain: Chain::Ethereum,
    };

    let account_id: AccountId = "test.near".parse().unwrap();
    let public_key = root_sk.public_key().into();
    let (_contract_watcher, _tx) =
        ContractStateWatcher::with_running(&account_id, public_key, 1, Default::default());

    let (sign_tx, _sign_rx) = mpsc::channel(4);
    let ctx = make_test_stream_context_with_generator_pk(backlog, sign_tx, true);
    watch_as_indexed_now(&ctx, entry.request());

    let err = process_respond_event(event, &ctx, public_key)
        .await
        .expect_err("invalid signature should be rejected");
    assert!(err.to_string().contains("invalid signature"));
    assert!(ctx.backlog.get(Chain::Ethereum, &sign_id).await.is_some());
    // An unverified response leaves the leg watched.
    assert!(
        ctx.delay_monitor
            .is_watched(Chain::Ethereum, sign_id, RequestKind::Sign)
    );
}

/// Watch `request` as if this node indexed it now; mock requests carry no indexing time.
fn watch_as_indexed_now(ctx: &StreamContext, request: &IndexedSignRequest) {
    let mut request = request.clone();
    request.unix_timestamp_indexed = Some(current_unix_timestamp());
    ctx.delay_monitor.watch(&request);
}

#[tokio::test]
async fn process_respond_bidirectional_event_duplicate_is_idempotent() {
    let backlog = Backlog::new();
    let tx = test_bidirectional_tx(13, Chain::Solana, Chain::Ethereum);
    let sign_id = tx.sign_id();
    let entry = backlog.insert_mock_final(&tx).await;

    let root_sk = k256::SecretKey::random(&mut rand::thread_rng());
    let signature = mpc_crypto::generate_signature(&root_sk, &entry.request().args);

    let duplicate_event0 = respond_event(sign_id, signature);
    let duplicate_event1 = respond_event(sign_id, signature);

    let account_id: AccountId = "test.near".parse().unwrap();
    let public_key = root_sk.public_key().into();
    let (_contract_watcher, _tx) =
        ContractStateWatcher::with_running(&account_id, public_key, 1, Default::default());

    let (sign_tx, mut sign_rx) = mpsc::channel(4);
    let ctx = make_test_stream_context_with_generator_pk(backlog, sign_tx, true);

    process_respond_bidirectional_event(duplicate_event0, &ctx, public_key)
        .await
        .expect("first completion should succeed");

    process_respond_bidirectional_event(duplicate_event1, &ctx, public_key)
        .await
        .expect("duplicate completion should be ignored");

    let first = timeout(Duration::from_secs(1), sign_rx.recv())
        .await
        .unwrap()
        .unwrap();
    match first {
        SignCommand::Completion(id) => assert_eq!(id, sign_id),
        other => panic!("expected completion, got {other:?}"),
    }

    let no_second = timeout(Duration::from_millis(100), sign_rx.recv()).await;
    assert_matches!(no_second, Err(_) | Ok(None));
}

#[tokio::test]
async fn process_respond_bidirectional_event_rejects_invalid_signature() {
    let backlog = Backlog::new();
    let tx = test_bidirectional_tx(16, Chain::Solana, Chain::Ethereum);
    let sign_id = tx.sign_id();
    let entry = backlog.insert_mock_final(&tx).await;

    let root_sk = k256::SecretKey::random(&mut rand::thread_rng());
    let mut invalid_signature = mpc_crypto::generate_signature(&root_sk, &entry.request().args);
    invalid_signature.s += Scalar::ONE;

    let event = respond_event(sign_id, invalid_signature);

    let account_id: AccountId = "test.near".parse().unwrap();
    let public_key = root_sk.public_key().into();
    let (_contract_watcher, _tx) =
        ContractStateWatcher::with_running(&account_id, public_key, 1, Default::default());

    let (sign_tx, _sign_rx) = mpsc::channel(4);
    let ctx = make_test_stream_context_with_generator_pk(backlog, sign_tx, true);
    watch_as_indexed_now(&ctx, entry.request());

    let err = process_respond_bidirectional_event(event, &ctx, public_key)
        .await
        .expect_err("invalid signature should be rejected");
    assert!(err.to_string().contains("invalid signature"));
    assert!(ctx.backlog.get(Chain::Solana, &sign_id).await.is_some());
    // An unverified response leaves the leg watched.
    assert!(ctx.delay_monitor.is_watched(
        Chain::Solana,
        sign_id,
        RequestKind::RespondBidirectional
    ));
}

#[tokio::test]
async fn process_respond_event_duplicate_ethereum_is_idempotent() {
    let backlog = Backlog::new();
    let sign_id = SignId::new([3u8; 32]);
    let entry = backlog.insert_mock_sign(sign_id, Chain::Ethereum).await;

    let root_sk = k256::SecretKey::random(&mut rand::thread_rng());
    let event = SignatureRespondedEvent {
        request_id: sign_id.request_id,
        signature: mpc_crypto::generate_signature(&root_sk, &entry.request().args),
        chain: Chain::Ethereum,
    };

    let account_id: AccountId = "test.near".parse().unwrap();
    let public_key = root_sk.public_key().into();
    let (_contract_watcher, _tx) =
        ContractStateWatcher::with_running(&account_id, public_key, 1, Default::default());

    let (sign_tx, mut sign_rx) = mpsc::channel(4);
    let ctx = make_test_stream_context_with_generator_pk(backlog, sign_tx, true);

    // First event should complete the request.
    process_respond_event(event.clone(), &ctx, public_key)
        .await
        .expect("first respond event should succeed");

    let msg = timeout(Duration::from_secs(1), sign_rx.recv())
        .await
        .unwrap()
        .unwrap();
    match msg {
        SignCommand::Completion(id) => assert_eq!(id, sign_id),
        _ => panic!("expected completion"),
    }

    // Duplicate events should be ignored, not treated as an error.
    // This mirrors production behavior where the same respond log can be
    // emitted repeatedly by the Ethereum indexer pipeline.
    for _ in 0..16 {
        process_respond_event(event.clone(), &ctx, public_key)
            .await
            .expect("duplicate respond event should be idempotent");
    }

    let no_extra = timeout(Duration::from_millis(100), sign_rx.recv()).await;
    assert!(
        matches!(no_extra, Err(_) | Ok(None)),
        "expected no additional completion message, got: {no_extra:?}"
    );
}

#[tokio::test]
async fn process_respond_event_advances_bidirectional_from_pending_publish() {
    let backlog = Backlog::new();
    let tx = test_bidirectional_tx(14, Chain::Ethereum, Chain::Ethereum);
    let sign_id = tx.sign_id();
    let args = test_sign_args(14);

    let mut rlp_s = rlp::RlpStream::new_list(9);
    rlp_s.append(&0u64);
    rlp_s.append(&0u64);
    rlp_s.append(&0u64);
    rlp_s.append(&vec![0x11u8; 20]);
    rlp_s.append(&0u64);
    rlp_s.append(&Vec::<u8>::new());
    rlp_s.append(&1u64);
    rlp_s.append(&0u64);
    rlp_s.append(&0u64);
    let unsigned_rlp = rlp_s.out().to_vec();

    let req = Arc::new(IndexedSignRequest::sign_bidirectional(
        sign_id,
        args.clone(),
        Chain::Ethereum,
        current_unix_timestamp(),
        SignBidirectionalEvent {
            sender: Default::default(),
            serialized_transaction: unsigned_rlp,
            dest: String::new(),
            caip2_id: tx.caip2_id.clone(),
            key_version: tx.key_version,
            deposit: tx.deposit,
            path: tx.path.clone(),
            algo: tx.algo.clone(),
            params: String::new(),
            chain: Chain::Solana,
            chain_ctx: Some(Pubkey::new_unique().to_bytes().to_vec()),
            output_deserialization_schema: tx.output_deserialization_schema.clone(),
            respond_serialization_schema: tx.respond_serialization_schema.clone(),
        },
    ));
    let (pk, output) = mock_signature_output(&req.args);
    backlog
        .insert_bidirectional(req)
        .await
        .advance(pk, &output, vec![], true)
        .await
        .unwrap();

    let root_sk = k256::SecretKey::random(&mut rand::thread_rng());
    let event = SignatureRespondedEvent {
        request_id: sign_id.request_id,
        signature: mpc_crypto::generate_signature(&root_sk, &args),
        chain: Chain::Ethereum,
    };

    let account_id: AccountId = "test.near".parse().unwrap();
    let public_key = root_sk.public_key().into();
    let (_contract_watcher, _tx) =
        ContractStateWatcher::with_running(&account_id, public_key, 1, Default::default());

    let (sign_tx, mut sign_rx) = mpsc::channel(4);
    // Not caught up: stop events bypass the gate that holds back new requests.
    let ctx = make_test_stream_context_with_generator_pk(backlog, sign_tx, false);

    process_respond_event(event, &ctx, public_key)
        .await
        .expect("respond event should advance pending publish bidirectional entries");

    // The finished leg holds the sign id the next one reuses.
    match sign_rx
        .try_recv()
        .expect("leg completion should be enqueued")
    {
        SignCommand::LegCompleted { sign_id: id, kind } => {
            assert_eq!(id, sign_id);
            assert_eq!(kind, RequestKind::SignBidirectional);
        }
        other => panic!("unexpected sign command: {other:?}"),
    }

    let entry = ctx
        .backlog
        .get(Chain::Ethereum, &sign_id)
        .await
        .expect("entry should remain in backlog");
    assert_matches!(
        entry.status(),
        SignStatus::Bidirectional(BidirectionalProgress::Executing(_))
    );
    let execution_tx_id = entry
        .execution_tx()
        .expect("pending execution entries should store the execution transaction")
        .id;

    let watchers = ctx.backlog.get_execution_watchers(Chain::Ethereum).await;
    assert_eq!(watchers.len(), 1);
    assert!(watchers.contains_key(&execution_tx_id));
}

#[tokio::test]
async fn process_execution_confirmed_failed_creates_error_respond_request() {
    let backlog = Backlog::new();

    let tx = test_bidirectional_tx(2, Chain::Solana, Chain::Ethereum);
    let sign_id = tx.sign_id();
    backlog.insert_mock_executing(&tx).await;

    let (sign_tx, mut sign_rx) = mpsc::channel(4);
    let ctx = make_test_stream_context_with_generator_pk(backlog, sign_tx, true);

    confirm_execution(&tx, 456u64, ExecutionOutcome::Failed, &ctx)
        .await
        .unwrap();

    // Watcher removed
    let watchers = ctx.backlog.get_execution_watchers(tx.target_chain).await;
    assert!(watchers.is_empty());

    // Source chain should now wait for final bidirectional response.
    assert!(
        ctx.backlog
            .get_by::<Bidirectional<Final<Generating>>>(tx.source_chain, &sign_id)
            .await
            .is_some()
    );

    let tx_after = ctx.backlog.get(tx.source_chain, &sign_id).await.unwrap();
    assert_matches!(tx_after.request().kind, SignKind::RespondBidirectional(_));

    // A sign request should have been sent
    let msg = timeout(Duration::from_secs(1), sign_rx.recv())
        .await
        .unwrap()
        .unwrap();
    match msg {
        SignCommand::Request(req) => {
            if let mpc_primitives::SignKind::RespondBidirectional(res) = &req.request().kind {
                assert_eq!(res.tx_id, tx.id);
                // Expect the serialized output to begin with MAGIC_ERROR_PREFIX
                assert!(res.output.starts_with(&[0xde, 0xad, 0xbe, 0xef]));
            } else {
                panic!("Expected RespondBidirectional request");
            }
        }
        _ => panic!("Expected SignCommand::Request"),
    }
}

#[tokio::test]
async fn process_execution_confirmed_waits_for_source_catchup() {
    let backlog = Backlog::new();

    let tx = test_bidirectional_tx(4, Chain::Solana, Chain::Ethereum);
    backlog.insert_mock_executing(&tx).await;

    // Restarted: caught up on the target chain, still behind on the source chain.
    let (sign_tx, mut sign_rx) = mpsc::channel(4);
    let mut ctx = make_test_stream_context_with_generator_pk(backlog, sign_tx, false);
    ctx.backlog.set_caught_up(Chain::Ethereum, true);
    confirm_execution(&tx, 789u64, ExecutionOutcome::Failed, &ctx)
        .await
        .unwrap();
    assert!(
        sign_rx.try_recv().is_err(),
        "second leg signed before source catchup"
    );

    handle_chain_event(
        mpc_primitives::ChainEvent::CatchupCompleted,
        &mut ctx,
        &NoopChainTelemetry,
        ProjectivePoint::GENERATOR.to_affine(),
        Chain::Solana,
    )
    .await
    .unwrap();

    let msg = timeout(Duration::from_secs(1), sign_rx.recv())
        .await
        .unwrap()
        .unwrap();
    match msg {
        SignCommand::Request(req) => {
            assert_eq!(req.chain(), Chain::Solana);
            assert_matches!(
                req.request().kind,
                mpc_primitives::SignKind::RespondBidirectional(_)
            );
        }
        other => panic!("expected the second leg at source catchup, got {other:?}"),
    }
}

#[tokio::test]
async fn process_execution_confirmed_carries_canton_chain_ctx_to_final_request() {
    let backlog = Backlog::new();
    let mut tx = test_bidirectional_tx(24, Chain::Canton, Chain::Ethereum);
    tx.sender = [7u8; 32];
    let sign_id = tx.sign_id();
    let sign_event_contract_id = "#sign-event-cid";

    let request = test_canton_sign_bidirectional_request(sign_id, sign_event_contract_id);
    seed_executing_entry(&backlog, request, Arc::new(tx.clone())).await;

    let (sign_tx, mut sign_rx) = mpsc::channel(4);
    let ctx = make_test_stream_context_with_generator_pk(backlog, sign_tx, true);

    confirm_execution(
        &tx,
        456u64,
        ExecutionOutcome::Success { output: vec![1] },
        &ctx,
    )
    .await
    .unwrap();

    let assert_canton_ctx = |ctx_bytes: Option<&[u8]>| {
        let bytes = ctx_bytes.expect("chain_ctx present");
        let decoded: CantonChainCtx = borsh::from_slice(bytes).expect("CantonChainCtx decodes");
        assert_eq!(decoded.sign_event_contract_id, sign_event_contract_id);
    };

    assert!(
        ctx.backlog
            .get_execution_watchers(tx.target_chain)
            .await
            .is_empty()
    );
    let tx_after = ctx.backlog.get(tx.source_chain, &sign_id).await.unwrap();
    assert_matches!(
        tx_after.status(),
        SignStatus::Bidirectional(BidirectionalProgress::Final {
            progress: SignProgress::Generating,
            ..
        })
    );
    match &tx_after.request().kind {
        SignKind::RespondBidirectional(res) => {
            assert_eq!(res.tx_id, tx.id);
            assert_eq!(res.output, vec![1]);
            assert_canton_ctx(res.chain_ctx.as_deref());
        }
        other => panic!("Expected RespondBidirectional request, got {other:?}"),
    }

    let msg = timeout(Duration::from_secs(1), sign_rx.recv())
        .await
        .unwrap()
        .unwrap();
    match msg {
        SignCommand::Request(req) => {
            assert_eq!(req.sign_id(), sign_id);
            assert_eq!(req.chain(), tx.source_chain);
            match &req.request().kind {
                SignKind::RespondBidirectional(res) => {
                    assert_eq!(res.tx_id, tx.id);
                    assert_eq!(res.output, vec![1]);
                    assert_canton_ctx(res.chain_ctx.as_deref());
                }
                other => panic!("Expected RespondBidirectional request, got {other:?}"),
            }
        }
        other => panic!("Expected SignCommand::Request, got {other:?}"),
    }
}

#[tokio::test]
async fn requeue_pending_sign_requests_is_chain_scoped() {
    let backlog = Backlog::new();
    let solana_sign_id = SignId::new([7u8; 32]);
    let ethereum_sign_id = SignId::new([8u8; 32]);

    backlog
        .insert_mock_sign(solana_sign_id, Chain::Solana)
        .await;
    backlog
        .insert_mock_sign(ethereum_sign_id, Chain::Ethereum)
        .await;

    let (sign_tx, mut sign_rx) = mpsc::channel(4);
    let ctx = make_test_stream_context_with_generator_pk(backlog, sign_tx, false);

    requeue_pending_sign_requests(&ctx, Chain::Solana)
        .await
        .unwrap();

    let msg = timeout(Duration::from_secs(1), sign_rx.recv())
        .await
        .unwrap()
        .unwrap();
    match msg {
        SignCommand::Request(req) => assert_eq!(req.sign_id(), solana_sign_id),
        other => panic!("unexpected message: {other:?}"),
    }

    let no_extra = timeout(Duration::from_millis(100), sign_rx.recv()).await;
    assert!(
        matches!(no_extra, Err(_) | Ok(None)),
        "expected no cross-chain requeue, got: {no_extra:?}"
    );
}

#[tokio::test]
async fn catchup_blocks_vote_for_checkpoints() {
    let chain = Chain::Ethereum;
    let (sign_tx, _sign_rx) = mpsc::channel(4);
    let telemetry = NoopChainTelemetry;
    let (mut ctx, mut rpc_rx) = make_test_stream_context_with_rpc(
        Backlog::new(),
        sign_tx,
        false,
        ProjectivePoint::GENERATOR.to_affine(),
    );
    let interval = crate::backlog::checkpoint_interval(chain).unwrap();

    process_block_event(chain, interval, &ctx, &telemetry)
        .await
        .unwrap();

    let action = timeout(Duration::from_secs(1), rpc_rx.recv())
        .await
        .expect("a boundary passed while catching up is voted")
        .expect("rpc channel should remain open");
    match action {
        crate::rpc::RpcAction::VoteCheckpoint { checkpoint, .. } => {
            assert_eq!(checkpoint.height, interval);
        }
        _ => panic!("unexpected rpc action"),
    }
    assert_eq!(ctx.backlog.get_processed_block(chain).await, Some(interval));

    // The first live block is inside the interval, so it adds no checkpoint
    // at a height the other nodes do not vote at.
    ctx.caught_up = true;
    process_block_event(chain, interval + 1, &ctx, &telemetry)
        .await
        .unwrap();
    assert!(
        timeout(Duration::from_millis(100), rpc_rx.recv())
            .await
            .is_err()
    );
    assert_eq!(ctx.backlog.checkpoints().count(chain), 1);
}

#[tokio::test]
async fn live_block_votes_for_checkpoint() {
    let chain = Chain::Ethereum;
    let backlog = Backlog::new();
    let (sign_tx, mut sign_rx) = mpsc::channel(4);
    let telemetry = NoopChainTelemetry;
    let (ctx, mut rpc_rx) = make_test_stream_context_with_rpc(
        backlog,
        sign_tx,
        true,
        ProjectivePoint::GENERATOR.to_affine(),
    );
    let interval = crate::backlog::checkpoint_interval(chain).unwrap();

    process_block_event(chain, interval, &ctx, &telemetry)
        .await
        .unwrap();

    let action = timeout(Duration::from_secs(1), rpc_rx.recv())
        .await
        .expect("checkpoint vote should be queued")
        .expect("rpc channel should remain open");
    match action {
        crate::rpc::RpcAction::VoteCheckpoint { checkpoint, .. } => {
            assert_eq!(checkpoint.chain, chain);
            assert_eq!(checkpoint.height, interval);
        }
        _ => panic!("unexpected rpc action"),
    }

    assert!(
        timeout(Duration::from_millis(100), sign_rx.recv())
            .await
            .is_err()
    );
}

/// The sweep fires each entry once, and the two legs share a sign id, so only
/// clearing the dispatch flag on re-entry keeps a fired leg 1 from suppressing
/// leg 2.
#[tokio::test]
async fn publish_failover_fires_once_per_leg() {
    let backlog = Backlog::new();
    let tx = mock_tx(21);
    let sign_id = tx.sign_id();

    let bidi = backlog
        .insert_mock_bidirectional(sign_id, Chain::Solana)
        .await;
    let (pk, output) = mock_signature_output(&bidi.request().args);
    let pub1 = bidi
        .advance(pk, &output, mock_participants(), false)
        .await
        .unwrap();

    let (sign_tx, _sign_rx) = mpsc::channel(4);
    let (ctx, mut rpc_rx) = make_test_stream_context_with_rpc(
        backlog.clone(),
        sign_tx,
        true,
        ProjectivePoint::GENERATOR.to_affine(),
    );
    // No observe lag: this test is about the once-per-leg property, not the gate.
    let mut ctx = ctx;
    ctx.observe_lag = Some(Duration::ZERO);

    publish_failover_due(&ctx, Chain::Solana).await;
    assert!(
        next_publish(&mut rpc_rx).await.is_some(),
        "leg 1 publishes once past its deadline"
    );

    publish_failover_due(&ctx, Chain::Solana).await;
    assert!(
        next_publish(&mut rpc_rx).await.is_none(),
        "the same entry does not fire twice"
    );

    // Advance through execution into final response publishing (leg 2)
    let exec = pub1.advance(Arc::new(tx)).await.unwrap();
    let fin_gen = exec
        .advance(ExecutionOutcome::Success { output: vec![] }, 456)
        .await
        .unwrap();
    let (pk2, output2) = mock_signature_output(&fin_gen.request().args);
    fin_gen
        .advance(pk2, &output2, mock_participants(), false)
        .await
        .unwrap();

    publish_failover_due(&ctx, Chain::Solana).await;
    assert!(
        next_publish(&mut rpc_rx).await.is_some(),
        "leg 2 fires on its own episode, not leg 1's history"
    );
}

/// The rpc channel is fed from a spawned task, so a publish is not visible the
/// instant the sweep returns.
async fn next_publish(rx: &mut mpsc::Receiver<RpcAction>) -> Option<RpcAction> {
    tokio::time::timeout(Duration::from_millis(200), rx.recv())
        .await
        .ok()
        .flatten()
}

/// A restarting proposer republishes from the catchup resume. The resume records what it sent,
/// so the sweep does not put a second copy of the same response on chain.
#[tokio::test]
async fn catchup_resume_suppresses_the_sweep_for_the_same_entry() {
    let backlog = Backlog::new();
    let sign_id = mpc_primitives::SignId::new([22u8; 32]);

    let sign = backlog.insert_mock_sign(sign_id, Chain::Solana).await;
    let (pk, output) = mock_signature_output(&sign.request().args);
    sign.advance(pk, &output, mock_participants(), true)
        .await
        .unwrap();

    let (sign_tx, _sign_rx) = mpsc::channel(4);
    let (ctx, mut rpc_rx) = make_test_stream_context_with_rpc(
        backlog.clone(),
        sign_tx,
        true,
        ProjectivePoint::GENERATOR.to_affine(),
    );
    let mut ctx = ctx;
    ctx.observe_lag = Some(Duration::ZERO);

    resume_pending_publish_requests(&ctx, Chain::Solana).await;
    assert!(
        next_publish(&mut rpc_rx).await.is_some(),
        "the proposer republishes on catchup"
    );

    publish_failover_due(&ctx, Chain::Solana).await;
    assert!(
        next_publish(&mut rpc_rx).await.is_none(),
        "the sweep must not republish what the resume already dispatched"
    );
}

/// Put an entry in pending-publish with a deadline in the past, whatever the draw.
async fn insert_publishable(backlog: &Backlog, seed: u8) {
    let sign_id = mpc_primitives::SignId::new([seed; 32]);
    let sign = backlog.insert_mock_sign(sign_id, Chain::Solana).await;
    let (pk, output) = mock_signature_output(&sign.request().args);
    sign.advance(pk, &output, mock_participants(), false)
        .await
        .unwrap();
}

/// The deadline being past is not enough: a node that has not caught up is not
/// reading its chain, so it holds fire rather than guessing.
#[tokio::test]
async fn publish_failover_needs_catchup() {
    let backlog = Backlog::new();
    insert_publishable(&backlog, 23).await;

    let (sign_tx, _sign_rx) = mpsc::channel(4);
    let (mut ctx, mut rpc_rx) = make_test_stream_context_with_rpc(
        backlog.clone(),
        sign_tx,
        false,
        ProjectivePoint::GENERATOR.to_affine(),
    );
    ctx.observe_lag = Some(Duration::ZERO);

    publish_failover_due(&ctx, Chain::Solana).await;
    assert!(
        next_publish(&mut rpc_rx).await.is_none(),
        "a node that has not caught up does not fail over"
    );

    ctx.caught_up = true;
    publish_failover_due(&ctx, Chain::Solana).await;
    assert!(
        next_publish(&mut rpc_rx).await.is_some(),
        "the deadline was past all along; catchup is what held it back"
    );
}

/// A stream restart clears `caught_up` while the sign loop still runs the
/// request's task, and the completed entry is gone from the backlog, so a
/// completion dropped during replay would leave that task running.
#[tokio::test]
async fn process_respond_bidirectional_event_sends_completion_before_catchup() {
    let backlog = Backlog::new();
    let tx = test_bidirectional_tx(82, Chain::Solana, Chain::Ethereum);
    let sign_id = tx.sign_id();
    let entry = backlog.insert_mock_final(&tx).await;

    let root_sk = k256::SecretKey::random(&mut rand::thread_rng());
    let signature = mpc_crypto::generate_signature(&root_sk, &entry.request().args);
    let public_key = root_sk.public_key().into();

    let (sign_tx, mut sign_rx) = mpsc::channel(4);
    let ctx = make_test_stream_context_with_generator_pk(backlog, sign_tx, false);

    process_respond_bidirectional_event(respond_event(sign_id, signature), &ctx, public_key)
        .await
        .expect("respond event should complete the request");

    let msg = timeout(Duration::from_secs(1), sign_rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert_matches!(msg, SignCommand::Completion(id) if id == sign_id);
}

#[tokio::test]
async fn midnight_execution_response_binds_receipt_height_and_outcome() {
    for (result, kind, expected_output) in [
        (
            ExecutionOutcome::Success {
                output: vec![0xde, 0xad, 0xbe, 0xef],
            },
            mpc_primitives::AttestationOutcomeKind::Executed,
            vec![0xde, 0xad, 0xbe, 0xef],
        ),
        (
            ExecutionOutcome::Failed,
            mpc_primitives::AttestationOutcomeKind::Failed,
            vec![],
        ),
        (
            ExecutionOutcome::Unviable,
            mpc_primitives::AttestationOutcomeKind::Unviable,
            vec![],
        ),
    ] {
        let backlog = Backlog::new();
        let tx = test_bidirectional_tx(92, Chain::Midnight, Chain::Ethereum);
        backlog.insert_mock_executing(&tx).await;
        let (sign_tx, mut sign_rx) = mpsc::channel(4);
        let ctx = make_test_stream_context_with_generator_pk(backlog, sign_tx, true);
        confirm_execution(&tx, 7123, result, &ctx).await.unwrap();
        let SignCommand::Request(entry) = sign_rx.try_recv().unwrap() else {
            panic!("expected signing request")
        };
        let SignKind::RespondBidirectional(response) = &entry.request().kind else {
            panic!("expected response")
        };
        assert_eq!(response.output, expected_output);
        assert_eq!(
            response.attestation,
            Some(mpc_primitives::AttestationMetadata {
                key_version: tx.key_version,
                block_height: 7123,
                outcome_kind: kind,
            })
        );
        assert!(
            ctx.backlog
                .get_execution_watchers(Chain::Ethereum)
                .await
                .is_empty()
        );
    }
}

/// A node that already computed its response settles on the published attestation, even one
/// that differs from its own, as long as the signature covers it under this request's key.
#[tokio::test]
async fn midnight_completion_requires_the_published_metadata_to_match_the_signature() {
    for case in 0..9 {
        let backlog = Backlog::new();
        let tx = test_bidirectional_tx(94, Chain::Midnight, Chain::Ethereum);
        let entry = backlog.insert_mock_final(&tx).await;
        let SignKind::RespondBidirectional(response) = &entry.request().kind else {
            unreachable!()
        };
        let metadata = response.attestation.unwrap();
        let digest = mpc_compact_hashing::compute_attestation_hash(
            &tx.request_id,
            &metadata,
            &response.output,
        )
        .unwrap();
        let root_sk = k256::SecretKey::from_slice(&[1; 32]).unwrap();
        let signature = mpc_crypto::generate_signature(&root_sk, &entry.request().args);
        let mut event = RespondBidirectionalEvent {
            output: None,
            request_id: tx.request_id,
            signature,
            chain: Chain::Midnight,
            attestation: Some(mpc_primitives::PublishedAttestation {
                block_height: metadata.block_height,
                outcome_kind: metadata.outcome_kind,
                serialized_output_length: response.output.len() as u64,
                output_hash: mpc_compact_hashing::compute_attested_output_hash(&response.output),
                digest,
            }),
        };
        match case {
            0 => event.attestation = None,
            1 => event.attestation.as_mut().unwrap().block_height += 1,
            2 => {
                event.attestation.as_mut().unwrap().outcome_kind =
                    mpc_primitives::AttestationOutcomeKind::Failed
            }
            3 => event.attestation.as_mut().unwrap().serialized_output_length += 1,
            4 => event.attestation.as_mut().unwrap().digest[0] ^= 1,
            5 => {}
            6 => event.attestation.as_mut().unwrap().output_hash[0] ^= 1,
            7 => {
                let published = event.attestation.as_mut().unwrap();
                published.block_height += 1;
                let signed = mpc_primitives::AttestationMetadata {
                    block_height: published.block_height,
                    ..metadata
                };
                published.digest = mpc_compact_hashing::compute_attestation_digest(
                    &tx.request_id,
                    &signed,
                    published.serialized_output_length,
                    &published.output_hash,
                );
                let mut args = entry.request().args.clone();
                args.payload =
                    <Scalar as mpc_primitives::ScalarExt>::from_bytes(published.digest).unwrap();
                event.signature = mpc_crypto::generate_signature(&root_sk, &args);
            }
            8 => {
                let mut args = entry.request().args.clone();
                args.epsilon += Scalar::ONE;
                event.signature = mpc_crypto::generate_signature(&root_sk, &args);
            }
            _ => unreachable!(),
        }
        let settles = case == 5 || case == 7;
        let (sign_tx, mut sign_rx) = mpsc::channel(4);
        let ctx = make_test_stream_context_with_generator_pk(backlog, sign_tx, true);
        let result =
            process_respond_bidirectional_event(event, &ctx, root_sk.public_key().into()).await;
        assert_eq!(result.is_ok(), settles, "case {case}");
        assert_eq!(
            ctx.backlog
                .get(Chain::Midnight, &tx.sign_id())
                .await
                .is_none(),
            settles,
            "case {case}"
        );
        assert_eq!(sign_rx.try_recv().is_ok(), settles, "case {case}");
    }
}

#[tokio::test]
async fn recovered_midnight_final_publication_requires_canonical_metadata() {
    for compatible in [false, true] {
        let backlog = Backlog::new();
        let tx = test_bidirectional_tx(96, Chain::Midnight, Chain::Ethereum);
        let request = if compatible {
            backlog.insert_mock_final(&tx).await.request().clone()
        } else {
            mock_bidi_response_request(tx.sign_id(), tx.id, Chain::Midnight)
        };
        let entry = crate::backlog::SignEntry::generating(request.clone(), &backlog);
        if !compatible {
            backlog.insert(request.clone()).await;
        }
        let (pk, output) = mock_signature_output(&request.args);
        entry
            .advance(pk, &output, mock_participants(), true)
            .await
            .unwrap();
        let before = backlog.checkpoint(Chain::Midnight).await.unwrap();
        let restored = Backlog::new();
        restored.recover_by_checkpoint(&before).await;
        let (sign_tx, _sign_rx) = mpsc::channel(4);
        let (ctx, mut rpc_rx) = make_test_stream_context_with_rpc(restored, sign_tx, true, pk);
        let mut ctx = ctx;
        ctx.observe_lag = Some(Duration::ZERO);
        resume_pending_publish_requests(&ctx, Chain::Midnight).await;
        assert_eq!(next_publish(&mut rpc_rx).await.is_some(), compatible);
        publish_failover_due(&ctx, Chain::Midnight).await;
        assert!(next_publish(&mut rpc_rx).await.is_none());
        assert_eq!(
            before.digest(),
            ctx.backlog
                .checkpoint(Chain::Midnight)
                .await
                .unwrap()
                .digest()
        );
    }
}

/// A terminal extraction failure means the transaction executed but its output
/// could not be interpreted. No sign request is queued.
#[tokio::test]
async fn decode_failure_parks_request_and_preserves_source_checkpoint() {
    for source_chain in [Chain::Midnight, Chain::Solana, Chain::Canton] {
        for caught_up in [false, true] {
            let backlog = Backlog::new();
            let tx = test_bidirectional_tx(97, source_chain, Chain::Ethereum);
            backlog.insert_mock_executing(&tx).await;
            backlog
                .set_processed_block_interval(source_chain, 40, 0)
                .await;
            let before = backlog.checkpoint(source_chain).await.unwrap();
            let observer = Backlog::new();
            observer.recover_by_checkpoint(&before).await;
            let (sign_tx, mut sign_rx) = mpsc::channel(4);
            let ctx = make_test_stream_context_with_generator_pk(observer, sign_tx, caught_up);
            confirm_execution(&tx, 7123, ExecutionOutcome::ExtractionFailed, &ctx)
                .await
                .unwrap();
            let after = ctx.backlog.checkpoint(source_chain).await.unwrap();
            assert_eq!(before.block_height, after.block_height);
            assert_eq!(
                before.digest(),
                after.digest(),
                "unequal target progress must not change the same source checkpoint"
            );
            assert_matches!(
                sign_rx.try_recv().expect("parked request must stop its signing task"),
                SignCommand::Completion(id) if id == tx.sign_id()
            );
            assert!(sign_rx.try_recv().is_err(), "no response should be signed");
            assert_matches!(
                ctx.backlog
                    .get(source_chain, &tx.sign_id())
                    .await
                    .unwrap()
                    .state(),
                SignStatus::Bidirectional(BidirectionalProgress::Parked(_))
            );
            assert_eq!(
                ctx.backlog
                    .get_execution_watchers(Chain::Ethereum)
                    .await
                    .len(),
                0,
                "terminal decode failure must stop watching before checkpoint recovery"
            );
            confirm_execution(&tx, 7123, ExecutionOutcome::ExtractionFailed, &ctx)
                .await
                .unwrap();
            assert!(
                sign_rx.try_recv().is_err(),
                "duplicate event must not complete again"
            );
            // Exercise the same CBOR representation used by durable checkpoints.
            let mut encoded = Vec::new();
            ciborium::into_writer(&after, &mut encoded).unwrap();
            let checkpoint: crate::backlog::Checkpoint =
                ciborium::from_reader(encoded.as_slice()).unwrap();
            assert_eq!(after, checkpoint);
            let restored = Backlog::new();
            restored.recover_by_checkpoint(&checkpoint).await;
            assert_eq!(
                restored.get_execution_watchers(Chain::Ethereum).await.len(),
                0
            );
            assert_eq!(
                before.digest(),
                restored.checkpoint(source_chain).await.unwrap().digest()
            );
            assert!(restored.requeueable_requests(source_chain).await.is_empty());

            // Neither repeated target callbacks nor repeated initial signatures may
            // re-enable a parked watch or start final response signing.
            let (sign_tx, mut sign_rx) = mpsc::channel(4);
            let restored_ctx =
                make_test_stream_context_with_generator_pk(restored, sign_tx, caught_up);
            confirm_execution(&tx, 7123, ExecutionOutcome::ExtractionFailed, &restored_ctx)
                .await
                .unwrap();
            let parked = restored_ctx
                .backlog
                .get(source_chain, &tx.sign_id())
                .await
                .unwrap();
            let root_sk = k256::SecretKey::from_slice(&[1; 32]).unwrap();
            process_respond_event(
                SignatureRespondedEvent {
                    request_id: tx.request_id,
                    signature: mpc_crypto::generate_signature(&root_sk, &parked.request().args),
                    chain: source_chain,
                },
                &restored_ctx,
                root_sk.public_key().into(),
            )
            .await
            .unwrap();
            requeue_pending_sign_requests(&restored_ctx, source_chain)
                .await
                .unwrap();
            assert!(sign_rx.try_recv().is_err());
            assert!(
                restored_ctx
                    .backlog
                    .get_execution_watchers(Chain::Ethereum)
                    .await
                    .is_empty()
            );
        }
    }
}

/// Sign `outcome` at `height` the way a node that observed it does, and publish it.
async fn published_midnight_response(
    tx: &BidirectionalTx,
    outcome: ExecutionOutcome,
    height: u64,
    root_sk: &k256::SecretKey,
) -> (Backlog, RespondBidirectionalEvent) {
    let backlog = Backlog::new();
    backlog.insert_mock_executing(tx).await;
    backlog
        .set_processed_block_interval(Chain::Midnight, 40, 0)
        .await;
    let (sign_tx, mut sign_rx) = mpsc::channel(4);
    let ctx = make_test_stream_context_with_generator_pk(backlog.clone(), sign_tx, true);
    confirm_execution(tx, height, outcome, &ctx).await.unwrap();
    let Ok(SignCommand::Request(entry)) = sign_rx.try_recv() else {
        panic!("the observed outcome must be signed");
    };
    let event = RespondBidirectionalEvent {
        output: None,
        request_id: tx.request_id,
        signature: mpc_crypto::generate_signature(root_sk, &entry.request().args),
        chain: Chain::Midnight,
        attestation: Some(
            mpc_chain_midnight::validate_attestation_response(entry.request()).unwrap(),
        ),
    };
    (backlog, event)
}

/// The event carries the output's length and hash, so a response's digest follows from
/// the request and the event alone: a node that never observed the outcome, or attested
/// another one, settles it at the same source event as the nodes that attested it, and their
/// checkpoints agree.
#[tokio::test]
async fn midnight_response_settles_entries_that_missed_the_outcome() {
    let root_sk = k256::SecretKey::from_slice(&[1; 32]).unwrap();
    for (outcome, parked) in [
        (ExecutionOutcome::Unviable, false),
        (ExecutionOutcome::Failed, false),
        (ExecutionOutcome::Success { output: vec![] }, false),
        (ExecutionOutcome::Success { output: vec![1] }, false),
        (
            ExecutionOutcome::Success {
                output: (0..100).collect(),
            },
            false,
        ),
        (ExecutionOutcome::Unviable, true),
        (ExecutionOutcome::Success { output: vec![1] }, true),
    ] {
        let case = format!("{outcome:?}, parked: {parked}");
        let tx = test_bidirectional_tx(101, Chain::Midnight, Chain::Ethereum);
        let (attested, event) = published_midnight_response(&tx, outcome, 7123, &root_sk).await;
        // A node that computed another outcome, at another height.
        let (disagreeing, _) =
            published_midnight_response(&tx, ExecutionOutcome::Failed, 7124, &root_sk).await;

        let lagging = Backlog::new();
        lagging.insert_mock_executing(&tx).await;
        if parked {
            lagging
                .unwatch_execution(WatchKey::of(&tx))
                .await
                .unwrap()
                .park()
                .await
                .unwrap();
        }
        lagging
            .set_processed_block_interval(Chain::Midnight, 40, 0)
            .await;

        let mut digests = Vec::new();
        for (node, backlog) in [
            ("attested", attested),
            ("disagreeing", disagreeing),
            ("lagging", lagging),
        ] {
            let (sign_tx, mut sign_rx) = mpsc::channel(4);
            let ctx = make_test_stream_context_with_generator_pk(backlog, sign_tx, true);
            process_respond_bidirectional_event(event.clone(), &ctx, root_sk.public_key().into())
                .await
                .unwrap_or_else(|error| panic!("{case}, {node}: {error:#}"));
            assert!(
                ctx.backlog
                    .get(Chain::Midnight, &tx.sign_id())
                    .await
                    .is_none(),
                "{case}, {node}"
            );
            assert!(
                ctx.backlog
                    .get_execution_watchers(Chain::Ethereum)
                    .await
                    .is_empty(),
                "{case}, {node}"
            );
            assert!(
                matches!(
                    sign_rx.try_recv(),
                    Ok(SignCommand::Completion(id)) if id == tx.sign_id()
                ),
                "{case}, {node}"
            );
            digests.push(
                ctx.backlog
                    .checkpoint(Chain::Midnight)
                    .await
                    .unwrap()
                    .digest(),
            );
        }
        assert_eq!(digests[0], digests[1], "{case}");
    }
}

/// Every response of one contract and key version is signed by the same attestation key, so
/// only a digest recomputed from this request and the event binds a response to it.
#[tokio::test]
async fn midnight_unobserved_entries_keep_responses_they_cannot_bind() {
    let root_sk = k256::SecretKey::from_slice(&[1; 32]).unwrap();
    let pending = test_bidirectional_tx(103, Chain::Midnight, Chain::Ethereum);
    for case in [
        "another request's response",
        "altered height",
        "altered kind",
        "altered digest",
        "altered output length",
        "altered output hash",
        "forged signature",
        "legacy source chain",
    ] {
        let (tx, event) = match case {
            "another request's response" => {
                let other = test_bidirectional_tx(102, Chain::Midnight, Chain::Ethereum);
                let (_, mut event) =
                    published_midnight_response(&other, ExecutionOutcome::Unviable, 7123, &root_sk)
                        .await;
                event.request_id = pending.request_id;
                (pending.clone(), event)
            }
            "legacy source chain" => {
                let tx = test_bidirectional_tx(104, Chain::Solana, Chain::Ethereum);
                let signature = mpc_crypto::generate_signature(&root_sk, &test_sign_args(104));
                (tx.clone(), respond_event(tx.sign_id(), signature))
            }
            _ => {
                let (_, mut event) = published_midnight_response(
                    &pending,
                    ExecutionOutcome::Unviable,
                    7123,
                    &root_sk,
                )
                .await;
                let attestation = event.attestation.as_mut().unwrap();
                match case {
                    "altered height" => attestation.block_height += 1,
                    "altered kind" => {
                        attestation.outcome_kind = mpc_primitives::AttestationOutcomeKind::Failed
                    }
                    "altered digest" => attestation.digest[0] ^= 1,
                    "altered output length" => attestation.serialized_output_length += 1,
                    "altered output hash" => attestation.output_hash[0] ^= 1,
                    "forged signature" => event.signature.s += Scalar::ONE,
                    _ => unreachable!(),
                }
                (pending.clone(), event)
            }
        };
        let backlog = Backlog::new();
        backlog.insert_mock_executing(&tx).await;
        let (sign_tx, mut sign_rx) = mpsc::channel(4);
        let ctx = make_test_stream_context_with_generator_pk(backlog, sign_tx, true);
        let result =
            process_respond_bidirectional_event(event, &ctx, root_sk.public_key().into()).await;
        assert_eq!(result.is_ok(), case == "legacy source chain", "{case}");
        assert!(
            ctx.backlog
                .get(tx.source_chain, &tx.sign_id())
                .await
                .is_some_and(|entry| entry.state().is_pending_execution()),
            "{case}"
        );
        assert_eq!(
            ctx.backlog
                .get_execution_watchers(Chain::Ethereum)
                .await
                .len(),
            1,
            "{case}"
        );
        assert!(sign_rx.try_recv().is_err(), "{case}");
    }
}

#[test]
fn network_mismatch_reports_only_foreign_chains() {
    let foreign = bidirectional_event(legacy_contract_call(11_155_111));
    assert_eq!(
        network_mismatch(&foreign, Some(1)),
        Some((Some(11_155_111), 1)),
        "a foreign chain id is evidence"
    );
    let wide = bidirectional_event(legacy_contract_call_on(&WIDE_CHAIN_ID.to_vec()));
    assert_eq!(
        network_mismatch(&wide, Some(1)),
        Some((None, 1)),
        "an undecodable chain id names no network this node watches"
    );

    let local = bidirectional_event(legacy_contract_call(1));
    assert_eq!(network_mismatch(&local, Some(1)), None);
    assert_eq!(
        network_mismatch(&foreign, None),
        None,
        "unconfigured: no check"
    );

    let tron = tron_bidirectional_event(hex::decode(TRON_RAW_HEX).unwrap());
    assert_eq!(
        network_mismatch(&tron, Some(1)),
        None,
        "the chain id check is Ethereum-only"
    );
}

/// `duplicate_destination` names the pending flat id, so identical Tron bytes
/// collide and differing bytes never do.
#[tokio::test]
async fn duplicate_destination_keys_on_the_flat_id() {
    let mut different = hex::decode(TRON_RAW_HEX).unwrap();
    different[5] ^= 1; // inside ref_block_hash: still canonical, different txID
    let first = tron_bidirectional_event(hex::decode(TRON_RAW_HEX).unwrap());
    let second = tron_bidirectional_event(hex::decode(TRON_RAW_HEX).unwrap());
    let other = tron_bidirectional_event(different);

    let backlog = Backlog::new();
    assert_eq!(
        duplicate_destination(&first, SignId::new([9; 32]), &backlog).await,
        None,
        "an empty backlog has nothing to collide with"
    );

    let request = |event, seed: u8| {
        Arc::new(IndexedSignRequest::sign_bidirectional(
            SignId::new([seed; 32]),
            test_sign_args(seed),
            Chain::Solana,
            current_unix_timestamp(),
            event,
        ))
    };
    let expected = second.flat_destination_id();
    backlog.insert(request(second, 1)).await;

    assert_eq!(
        duplicate_destination(&first, SignId::new([1; 32]), &backlog).await,
        None,
        "the request's own pending entry is skipped — indexer replays stay idempotent"
    );
    assert_eq!(
        duplicate_destination(&first, SignId::new([9; 32]), &backlog).await,
        expected,
        "identical raw bytes under another request collide"
    );
    assert_eq!(
        duplicate_destination(&other, SignId::new([9; 32]), &backlog).await,
        None,
        "different bytes never collide"
    );
}

/// A node that has not seen the execution yet removes the request when the response checks out.
#[tokio::test]
async fn unobserved_response_settles_when_it_verifies() {
    let root_sk = k256::SecretKey::from_slice(&[1; 32]).unwrap();
    let success = || ExecutionOutcome::Success { output: vec![] };
    for (source_chain, outcome, parked, published, settles) in [
        (
            Chain::Solana,
            ExecutionOutcome::Failed,
            false,
            "none",
            false,
        ),
        (Chain::Solana, success(), false, "none", false),
        (
            Chain::Solana,
            ExecutionOutcome::Failed,
            false,
            "signed",
            true,
        ),
        (
            Chain::Canton,
            ExecutionOutcome::Failed,
            true,
            "signed",
            true,
        ),
        (Chain::Solana, success(), false, "signed", true),
        (Chain::Solana, success(), true, "signed", true),
        (Chain::Canton, success(), false, "signed", true),
        (Chain::Solana, success(), false, "altered", false),
    ] {
        let case = format!("{source_chain} {outcome:?}, parked: {parked}, output: {published}");
        let tx = test_bidirectional_tx(105, source_chain, Chain::Ethereum);

        let attested = Backlog::new();
        attested.insert_mock_executing(&tx).await;
        let (sign_tx, mut sign_rx) = mpsc::channel(4);
        let ctx = make_test_stream_context_with_generator_pk(attested, sign_tx, true);
        confirm_execution(&tx, 7123, outcome, &ctx).await.unwrap();
        let Ok(SignCommand::Request(entry)) = sign_rx.try_recv() else {
            panic!("{case}: the observed outcome must be signed");
        };
        let SignKind::RespondBidirectional(response) = &entry.request().kind else {
            panic!("{case}: the outcome is signed as a response");
        };
        let output = match published {
            "none" => None,
            "signed" => Some(response.output.clone()),
            "altered" => Some([response.output.as_slice(), &[1]].concat()),
            _ => unreachable!(),
        };
        let event = RespondBidirectionalEvent {
            output,
            attestation: None,
            request_id: tx.request_id,
            signature: mpc_crypto::generate_signature(&root_sk, &entry.request().args),
            chain: source_chain,
        };

        let lagging = Backlog::new();
        lagging.insert_mock_executing(&tx).await;
        if parked {
            lagging
                .unwatch_execution(WatchKey::of(&tx))
                .await
                .unwrap()
                .park()
                .await
                .unwrap();
        }
        let (sign_tx, mut sign_rx) = mpsc::channel(4);
        let ctx = make_test_stream_context_with_generator_pk(lagging, sign_tx, true);
        process_respond_bidirectional_event(event, &ctx, root_sk.public_key().into())
            .await
            .unwrap_or_else(|error| panic!("{case}: {error:#}"));

        assert_eq!(
            ctx.backlog.get(source_chain, &tx.sign_id()).await.is_none(),
            settles,
            "{case}"
        );
        assert_eq!(
            ctx.backlog
                .get_execution_watchers(Chain::Ethereum)
                .await
                .is_empty(),
            settles || parked,
            "{case}"
        );
        assert_eq!(
            matches!(sign_rx.try_recv(), Ok(SignCommand::Completion(id)) if id == tx.sign_id()),
            settles,
            "{case}"
        );
    }
}

/// The round trip's latency is labelled from the outcome this node recorded, so a successful
/// output that begins with the failure prefix is still `ok`.
#[tokio::test]
async fn final_response_latency_follows_the_recorded_outcome() {
    let root_sk = k256::SecretKey::from_slice(&[1; 32]).unwrap();
    let count = |status| {
        crate::metrics::requests::request_latency_count(
            Chain::Canton,
            SignRequestStep::BidirectionalTotal,
            status,
            RequestKind::RespondBidirectional,
        )
    };
    // No other test records a Canton `bidirectional_total` latency, so the counts below
    // are this test's. The cases share one test for the same reason.
    for (seed, outcome, status) in [
        (
            107,
            ExecutionOutcome::Success {
                output: vec![0xde, 0xad, 0xbe, 0xef, 1],
            },
            "ok",
        ),
        (108, ExecutionOutcome::Failed, "execution_failed"),
    ] {
        let tx = test_bidirectional_tx(seed, Chain::Canton, Chain::Ethereum);
        let backlog = Backlog::new();
        backlog.insert_mock_executing(&tx).await;
        let (sign_tx, mut sign_rx) = mpsc::channel(4);
        let ctx = make_test_stream_context_with_generator_pk(backlog, sign_tx, true);
        confirm_execution(&tx, 7123, outcome, &ctx).await.unwrap();
        let Ok(SignCommand::Request(entry)) = sign_rx.try_recv() else {
            panic!("{status}: the observed outcome must be signed");
        };
        let SignKind::RespondBidirectional(own) = &entry.request().kind else {
            panic!("{status}: the outcome is signed as a response");
        };
        let event = RespondBidirectionalEvent {
            output: Some(own.output.clone()),
            attestation: None,
            request_id: tx.request_id,
            signature: mpc_crypto::generate_signature(&root_sk, &entry.request().args),
            chain: Chain::Canton,
        };
        let (ok, failed) = (count("ok"), count("execution_failed"));

        process_respond_bidirectional_event(event, &ctx, root_sk.public_key().into())
            .await
            .unwrap();

        let recorded = (count("ok") - ok, count("execution_failed") - failed);
        let expected = if status == "ok" { (1, 0) } else { (0, 1) };
        assert_eq!(recorded, expected, "{status}");
    }
}

/// A node that computed a different output than the network signed settles on the published
/// one, so it removes the request at the same event as the others.
#[tokio::test]
async fn final_response_settles_on_the_published_output() {
    let root_sk = k256::SecretKey::from_slice(&[1; 32]).unwrap();
    for (published, settles) in [("same", true), ("signed", true), ("unsigned", false)] {
        let tx = test_bidirectional_tx(106, Chain::Solana, Chain::Ethereum);
        let backlog = Backlog::new();
        backlog.insert_mock_executing(&tx).await;
        let (sign_tx, mut sign_rx) = mpsc::channel(4);
        let ctx = make_test_stream_context_with_generator_pk(backlog, sign_tx, true);
        let outcome = ExecutionOutcome::Success { output: vec![] };
        confirm_execution(&tx, 7123, outcome, &ctx).await.unwrap();
        let Ok(SignCommand::Request(entry)) = sign_rx.try_recv() else {
            panic!("{published}: the observed outcome must be signed");
        };

        let SignKind::RespondBidirectional(own) = &entry.request().kind else {
            panic!("{published}: the outcome is signed as a response");
        };
        let output = if published == "same" {
            own.output.clone()
        } else {
            vec![7]
        };
        let mut args = entry.request().args.clone();
        if published == "signed" {
            args.payload = crate::respond_bidirectional::published_output_payload(
                Chain::Solana,
                &tx.request_id,
                &output,
            )
            .unwrap();
        }
        let event = RespondBidirectionalEvent {
            output: Some(output),
            attestation: None,
            request_id: tx.request_id,
            signature: mpc_crypto::generate_signature(&root_sk, &args),
            chain: Chain::Solana,
        };
        let result =
            process_respond_bidirectional_event(event, &ctx, root_sk.public_key().into()).await;

        assert_eq!(result.is_ok(), settles, "{published}");
        assert_eq!(
            ctx.backlog
                .get(Chain::Solana, &tx.sign_id())
                .await
                .is_none(),
            settles,
            "{published}"
        );
    }
}

/// Failover counts from the process's first catch-up, so nodes restarting together stay spread
/// over the window however long they were down. A later catch-up moves nothing.
#[tokio::test]
async fn failover_counts_from_the_floor() {
    let chain = Chain::Solana;
    let backlog = Backlog::new();
    let entry = backlog
        .insert_mock_bidirectional(SignId::new([1; 32]), chain)
        .await;
    let (pk, output) = mock_signature_output(&entry.request().args);
    entry
        .advance(pk, &output, mock_participants(), false)
        .await
        .unwrap();
    let (sign_tx, _sign_rx) = mpsc::channel(4);
    let (mut ctx, mut rpc_rx) = make_test_stream_context_with_rpc(
        backlog,
        sign_tx,
        false,
        ProjectivePoint::GENERATOR.to_affine(),
    );
    ctx.observe_lag = Some(Duration::ZERO);
    let before = mpc_utils::time::current_unix_timestamp();
    handle_chain_event(
        mpc_primitives::ChainEvent::CatchupCompleted,
        &mut ctx,
        &NoopChainTelemetry,
        pk,
        chain,
    )
    .await
    .unwrap();
    let floor = ctx.failover_floor.expect("catching up sets the floor");
    assert!((before..=mpc_utils::time::current_unix_timestamp()).contains(&floor));

    ctx.failover_floor = Some(mpc_utils::time::current_unix_timestamp() + 3_600);
    publish_failover_due(&ctx, chain).await;
    assert!(next_publish(&mut rpc_rx).await.is_none(), "just caught up");

    ctx.failover_floor = Some(1);
    ctx.caught_up = false;
    handle_chain_event(
        mpc_primitives::ChainEvent::CatchupCompleted,
        &mut ctx,
        &NoopChainTelemetry,
        pk,
        chain,
    )
    .await
    .unwrap();
    assert_eq!(ctx.failover_floor, Some(1));
    publish_failover_due(&ctx, chain).await;
    assert!(
        next_publish(&mut rpc_rx).await.is_some(),
        "caught up long ago"
    );
}

/// Catching up deletes the records of requests no longer in the backlog, such as one a rebase
/// skipped the `Response` of, and keeps the others.
#[tokio::test]
async fn catching_up_deletes_records_without_an_entry() {
    let chain = Chain::Solana;
    let storage = CheckpointStorage::in_memory();
    let backlog = Backlog::persisted(storage.clone());
    let kept = mock_sign_request(SignId::new([1; 32]), chain);
    backlog.insert(Arc::clone(&kept)).await;
    let record = SignStatus::Sign(SignProgress::Publishing(
        crate::backlog::mock::mock_publishing(),
    ));
    for id in [kept.id, SignId::new([2; 32])] {
        storage.put_local(chain, id, &record).await.unwrap();
    }
    let (sign_tx, _sign_rx) = mpsc::channel(4);
    let mut ctx = make_test_stream_context_with_generator_pk(backlog, sign_tx, false);

    handle_chain_event(
        mpc_primitives::ChainEvent::CatchupCompleted,
        &mut ctx,
        &NoopChainTelemetry,
        test_root_pk(),
        chain,
    )
    .await
    .unwrap();

    let records = storage.load_local(chain).await.unwrap();
    assert_eq!(records, vec![(kept.id, record)]);
}

/// A request adopted from a peer's checkpoint has no indexing time on this node, so catching
/// up watches it from then.
#[tokio::test(start_paused = true)]
async fn catchup_watches_an_adopted_request_from_then() {
    use mpc_primitives::ChainConfig as _;
    let (chain, leg) = (Chain::Solana, RequestKind::Sign);
    let peer = Backlog::new();
    let request = mock_sign_request(SignId::new([96; 32]), chain);
    peer.insert(Arc::clone(&request)).await;
    let body = crate::backlog::Checkpoint::from(peer.checkpoint(chain).await.unwrap().facts());
    let (sign_tx, _sign_rx) = mpsc::channel(8);
    let mut ctx = make_test_stream_context_with_generator_pk(Backlog::new(), sign_tx, false);
    ctx.backlog.regress(&body, test_root_pk()).await.unwrap();
    let adopted = ctx.backlog.get(chain, &request.id).await.unwrap();
    assert_eq!(adopted.request().unix_timestamp_indexed, None);

    crate::stream::handle_chain_event(
        mpc_primitives::ChainEvent::CatchupCompleted,
        &mut ctx,
        &NoopChainTelemetry,
        test_root_pk(),
        chain,
    )
    .await
    .unwrap();

    let deadline = ctx.delay_monitor.deadline_of(chain, request.id, leg);
    let left = deadline.expect("watched") - tokio::time::Instant::now();
    // Whole-second timestamps can put the deadline up to a second early.
    let budget = Duration::from_secs(chain.sli_response_budget_secs());
    assert!(
        left <= budget && left + Duration::from_secs(1) >= budget,
        "{left:?}"
    );
}

#[tokio::test(start_paused = true)]
async fn indexed_leg_counts_delayed_while_sign_queue_is_full() {
    use mpc_primitives::ChainConfig as _;
    let chain = Chain::Bitcoin;
    let (sign_tx, _rx) = mpsc::channel(1);
    let id = SignId::new([81; 32]);
    sign_tx.try_send(SignCommand::Completion(id)).unwrap();
    let ctx = make_test_stream_context_with_generator_pk(Backlog::new(), sign_tx, true);
    let mut req = mock_sign_request(id, chain);
    Arc::make_mut(&mut req).unix_timestamp_indexed = Some(current_unix_timestamp());
    let mut indexing = Box::pin(process_sign_request(req, &ctx, test_root_pk()));
    assert!(futures_util::poll!(&mut indexing).is_pending());
    tokio::time::sleep(Duration::from_secs(chain.sli_response_budget_secs() + 1)).await;
    assert_eq!(
        ctx.delay_monitor.outcomes(chain, id, RequestKind::Sign),
        [Outcome::Delayed]
    );
}

#[tokio::test(start_paused = true)]
async fn observed_response_counts_in_time_while_sign_queue_is_full() {
    let chain = Chain::Bitcoin;
    let (sign_tx, _rx) = mpsc::channel(1);
    let ctx = make_test_stream_context_with_generator_pk(Backlog::new(), sign_tx, true);
    let id = SignId::new([82; 32]);
    let mut req = mock_sign_request(id, chain);
    Arc::make_mut(&mut req).unix_timestamp_indexed = Some(current_unix_timestamp());
    let sk = k256::SecretKey::random(&mut rand::thread_rng());
    let pk = sk.public_key().into();
    let event = SignatureRespondedEvent {
        request_id: id.request_id,
        signature: mpc_crypto::generate_signature(&sk, &req.args),
        chain,
    };
    process_sign_request(req, &ctx, pk).await.unwrap();
    let mut response = Box::pin(process_respond_event(event, &ctx, pk));
    assert!(futures_util::poll!(&mut response).is_pending());
    assert_eq!(
        ctx.delay_monitor.outcomes(chain, id, RequestKind::Sign),
        [Outcome::InTime]
    );
}

#[tokio::test(start_paused = true)]
async fn catchup_watches_all_pending_legs_before_requeue_blocks() {
    use mpc_primitives::ChainConfig as _;
    let chain = Chain::Tron;
    let sk = k256::SecretKey::random(&mut rand::thread_rng());
    let pk = sk.public_key().into();
    let (sign_tx, _rx) = mpsc::channel(1);
    let mut ctx = make_test_stream_context_with_generator_pk(Backlog::new(), sign_tx, false);
    for byte in 1..=4 {
        let id = SignId::new([byte; 32]);
        let mut req = mock_sign_request(id, chain);
        Arc::make_mut(&mut req).unix_timestamp_indexed = Some(current_unix_timestamp());
        process_sign_request(req.clone(), &ctx, pk).await.unwrap();
        if byte == 4 {
            // Another node will publish this signature. This leg never enters the sign queue again.
            let entry = crate::backlog::SignEntry::generating(req.clone(), &ctx.backlog);
            let (public_key, output) = mock_signature_output(&req.args);
            entry
                .advance(public_key, &output, mock_participants(), false)
                .await
                .unwrap();
        }
        if byte == 1 {
            let event = SignatureRespondedEvent {
                request_id: id.request_id,
                signature: mpc_crypto::generate_signature(&sk, &req.args),
                chain,
            };
            // The response command fills the queue while still catching up.
            process_respond_event(event, &ctx, pk).await.unwrap();
        }
    }
    ctx.caught_up = true;
    ctx.backlog.set_caught_up(chain, true);
    let mut replay = Box::pin(requeue_pending_sign_requests(&ctx, chain));
    assert!(futures_util::poll!(&mut replay).is_pending());
    tokio::time::sleep(Duration::from_secs(chain.sli_response_budget_secs() + 1)).await;
    let recorded = |outcome| ctx.delay_monitor.recorded(chain, outcome);
    assert_eq!(
        (recorded(Outcome::InTime), recorded(Outcome::Delayed)),
        (0, 3)
    );
}

/// Sibling marking runs before the watch resolves, so a blocked sibling send delays the
/// report; the report still precedes the leg's own Completion send.
#[tokio::test(start_paused = true)]
async fn midnight_counts_response_after_its_nonce_sibling_is_enqueued() {
    let chain = Chain::Midnight;
    let taker = nonce_request(81, chain, "p", 7, 1);
    let backlog = Backlog::new();
    seed_executing_entry(&backlog, taker.clone(), signed_tx(&taker, 7)).await;
    let entry = backlog
        .get(chain, &taker.id)
        .await
        .unwrap()
        .cast::<Bidirectional<Executing>>()
        .unwrap();
    let (tx, mut rx) = mpsc::channel(1);
    let ctx = make_test_stream_context_with_generator_pk(backlog, tx, true);
    // Creating the taker's final leg fills the queue.
    answer_execution(
        entry,
        signed_tx(&taker, 7).id,
        500,
        ExecutionOutcome::Success { output: vec![] },
        &ctx,
    )
    .await
    .unwrap();
    let sibling = nonce_request(82, chain, "p", 7, 2);
    ctx.backlog.insert_bidirectional(sibling.clone()).await;
    let response = midnight_response(&taker, AttestationOutcomeKind::Executed, 500);
    let outcomes = || {
        ctx.delay_monitor
            .outcomes(chain, taker.id, RequestKind::RespondBidirectional)
    };
    let mut handling = Box::pin(process_respond_bidirectional_event(
        response,
        &ctx,
        test_root_pk(),
    ));
    // Blocked on the sibling's queue send: answered, but not yet reported.
    assert!(futures_util::poll!(&mut handling).is_pending());
    assert!(matches!(
        ctx.backlog
            .get(chain, &sibling.id)
            .await
            .unwrap()
            .request()
            .kind,
        SignKind::RespondBidirectional(_)
    ));
    assert_eq!(outcomes(), []);
    // One free slot takes the sibling; the taker is reported before its own send blocks.
    rx.recv().await.unwrap();
    assert!(futures_util::poll!(&mut handling).is_pending());
    assert_eq!(outcomes(), [Outcome::InTime]);
    assert!(ctx.backlog.get(chain, &taker.id).await.is_none());
}

/// A node that holds the executing taker of a nonce beside `sibling`, an unsigned request at
/// that nonce it indexed now and watches as at admission. The source chain is not caught up,
/// so no second leg is watched.
async fn node_watching_a_sibling(
    chain: Chain,
) -> (
    StreamContext,
    mpsc::Receiver<SignCommand>,
    Arc<BidirectionalTx>,
    Arc<IndexedSignRequest>,
) {
    let backlog = Backlog::new();
    let taker = nonce_request(1, chain, "p", 7, 1);
    let taker_tx = signed_tx(&taker, 7);
    seed_executing_entry(&backlog, taker, Arc::clone(&taker_tx)).await;
    let mut sibling = nonce_request(2, chain, "p", 7, 2);
    Arc::make_mut(&mut sibling).unix_timestamp_indexed = Some(current_unix_timestamp());
    backlog.insert_bidirectional(Arc::clone(&sibling)).await;
    let (sign_tx, sign_rx) = mpsc::channel(8);
    let ctx = make_test_stream_context_with_generator_pk(backlog, sign_tx, true);
    ctx.backlog.set_caught_up(chain, false);
    ctx.delay_monitor.watch(&sibling);
    (ctx, sign_rx, taker_tx, sibling)
}

/// Answering a nonce sibling with no signature of it published supersedes its first leg: not
/// counted, and a signature of it published later counts nothing either.
#[tokio::test(start_paused = true)]
async fn answering_a_nonce_sibling_supersedes_its_unsigned_first_leg() {
    use mpc_primitives::ChainConfig as _;
    let root_sk = k256::SecretKey::from_slice(&[1; 32]).unwrap();
    for chain in [Chain::Solana, Chain::Midnight] {
        let leg = RequestKind::SignBidirectional;
        let (ctx, _sign_rx, taker_tx, sibling) = node_watching_a_sibling(chain).await;
        confirm_execution(&taker_tx, 123, ExecutionOutcome::Failed, &ctx)
            .await
            .unwrap();
        assert!(
            !ctx.delay_monitor.is_watched(chain, sibling.id, leg),
            "{chain}"
        );

        let event = SignatureRespondedEvent {
            request_id: sibling.id.request_id,
            signature: mpc_crypto::generate_signature(&root_sk, &sibling.args),
            chain,
        };
        process_respond_event(event, &ctx, test_root_pk())
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_secs(chain.sli_response_budget_secs() + 1)).await;
        assert_eq!(
            ctx.delay_monitor.outcomes(chain, sibling.id, leg),
            [Outcome::Superseded],
            "{chain}"
        );
    }
}

/// A verified Midnight Response marking a nonce sibling supersedes the sibling's unsigned first
/// leg, though this node never saw the execution.
#[tokio::test]
async fn a_response_marking_a_sibling_supersedes_its_unsigned_first_leg() {
    let (chain, leg) = (Chain::Midnight, RequestKind::SignBidirectional);
    let (ctx, _sign_rx, taker_tx, sibling) = node_watching_a_sibling(chain).await;
    let taker = ctx.backlog.get(chain, &taker_tx.sign_id()).await.unwrap();
    let response = midnight_response(taker.request(), AttestationOutcomeKind::Executed, 123);
    process_respond_bidirectional_event(response, &ctx, test_root_pk())
        .await
        .unwrap();

    assert!(
        ctx.backlog
            .entry(chain, &sibling.id)
            .await
            .unwrap()
            .unviable_at
            .is_some()
    );
    assert_eq!(
        ctx.delay_monitor.outcomes(chain, sibling.id, leg),
        [Outcome::Superseded]
    );
}

/// A sibling whose signature is recorded, though not yet reported, keeps its first leg watched
/// when answered: that signature is the leg's response.
#[tokio::test]
async fn answering_a_signed_sibling_keeps_its_first_leg_watched() {
    let (chain, leg) = (Chain::Solana, RequestKind::SignBidirectional);
    let (ctx, _sign_rx, taker_tx, sibling) = node_watching_a_sibling(chain).await;
    let root_sk = k256::SecretKey::from_slice(&[1; 32]).unwrap();
    let event = SignatureRespondedEvent {
        request_id: sibling.id.request_id,
        signature: mpc_crypto::generate_signature(&root_sk, &sibling.args),
        chain,
    };
    let entry = ctx
        .backlog
        .get(chain, &sibling.id)
        .await
        .unwrap()
        .cast::<Bidirectional<Initial<AnyProgress>>>()
        .unwrap();
    advance_bidirectional_to_execution(entry, event, test_root_pk())
        .await
        .unwrap();

    confirm_execution(&taker_tx, 123, ExecutionOutcome::Failed, &ctx)
        .await
        .unwrap();
    assert!(ctx.delay_monitor.is_watched(chain, sibling.id, leg));
    assert!(
        ctx.delay_monitor
            .outcomes(chain, sibling.id, leg)
            .is_empty()
    );
}

/// After a restart, catching up on a request answered unsigned as a nonce sibling watches and
/// signs only its response.
#[tokio::test]
async fn a_restart_watches_only_the_response_of_an_unsigned_sibling() {
    let chain = Chain::Solana;
    let (ctx, _sign_rx, taker_tx, sibling) = node_watching_a_sibling(chain).await;
    confirm_execution(&taker_tx, 123, ExecutionOutcome::Failed, &ctx)
        .await
        .unwrap();
    ctx.backlog.checkpoint(chain).await.unwrap();

    let restarted = Backlog::persisted(ctx.backlog.checkpoints().storage().clone());
    restarted.hydrate(chain, test_root_pk()).await.unwrap();
    let (sign_tx, mut sign_rx) = mpsc::channel(8);
    let mut ctx = make_test_stream_context_with_generator_pk(restarted, sign_tx, false);
    crate::stream::handle_chain_event(
        mpc_primitives::ChainEvent::CatchupCompleted,
        &mut ctx,
        &NoopChainTelemetry,
        test_root_pk(),
        chain,
    )
    .await
    .unwrap();

    let watched = |leg| ctx.delay_monitor.is_watched(chain, sibling.id, leg);
    assert!(!watched(RequestKind::SignBidirectional));
    assert!(watched(RequestKind::RespondBidirectional));
    let mut signed = Vec::new();
    while let Ok(command) = sign_rx.try_recv() {
        if let SignCommand::Request(entry) = command
            && entry.sign_id() == sibling.id
        {
            signed.push(entry.request().request_kind());
        }
    }
    assert_eq!(signed, [RequestKind::RespondBidirectional]);
}

/// The source can rebuild a first-leg watch before the destination replays the execution
/// that superseded it. A saved decision must cover that interval.
#[tokio::test(start_paused = true)]
async fn a_saved_supersession_prevents_delay_before_destination_replay() {
    use mpc_primitives::ChainConfig as _;

    let (chain, leg) = (Chain::Solana, RequestKind::SignBidirectional);
    for persist_decisions in [true, false] {
        let storage = CheckpointStorage::in_memory();
        let configured = || enum_map::EnumMap::from_fn(|_| true);
        let backlog = Backlog::persisted(storage.clone());
        let nonce = rand::random::<u64>();
        let taker = nonce_request(1, chain, "p", nonce, 1);
        let taker_tx = signed_tx(&taker, nonce);
        seed_executing_entry(&backlog, taker, Arc::clone(&taker_tx)).await;
        let mut sibling = nonce_request(2, chain, "p", nonce, 2);
        Arc::make_mut(&mut sibling).unix_timestamp_indexed = Some(current_unix_timestamp());
        backlog.insert_bidirectional(Arc::clone(&sibling)).await;
        let checkpoint = backlog.checkpoint(chain).await.unwrap();
        let (monitor, writer) =
            crate::stream::DelayMonitor::recover(backlog.clone(), configured()).await;
        let (sign_tx, _sign_rx) = mpsc::channel(8);
        let mut ctx = make_test_stream_context_with_generator_pk(backlog, sign_tx, true);
        ctx.backlog.set_caught_up(chain, true);
        ctx.delay_monitor = monitor;
        ctx.delay_monitor.watch(&sibling);
        confirm_execution(&taker_tx, 123, ExecutionOutcome::Failed, &ctx)
            .await
            .unwrap();
        assert_eq!(
            ctx.delay_monitor.outcomes(chain, sibling.id, leg),
            [Outcome::Superseded],
        );
        writer.shutdown().await;

        // Restore the same checkpoint in both cases, with or without the
        // separately saved monitor decisions.
        let restarted = Backlog::persisted(if persist_decisions {
            storage
        } else {
            CheckpointStorage::in_memory()
        });
        restarted.recover_by_checkpoint(&checkpoint).await;
        let (monitor, writer) =
            crate::stream::DelayMonitor::recover(restarted.clone(), configured()).await;
        let (sign_tx, _sign_rx) = mpsc::channel(8);
        let mut ctx = make_test_stream_context_with_generator_pk(restarted, sign_tx, false);
        ctx.delay_monitor = monitor;
        handle_chain_event(
            mpc_primitives::ChainEvent::CatchupCompleted,
            &mut ctx,
            &NoopChainTelemetry,
            test_root_pk(),
            chain,
        )
        .await
        .unwrap();
        assert_eq!(
            ctx.delay_monitor.is_watched(chain, sibling.id, leg),
            !persist_decisions,
        );

        tokio::time::sleep(Duration::from_secs(chain.sli_response_budget_secs() + 1)).await;
        confirm_execution(&taker_tx, 123, ExecutionOutcome::Failed, &ctx)
            .await
            .unwrap();
        assert!(
            ctx.delay_monitor
                .is_watched(chain, sibling.id, RequestKind::RespondBidirectional,)
        );
        let outcomes = ctx.delay_monitor.outcomes(chain, sibling.id, leg);
        if persist_decisions {
            assert!(outcomes.is_empty());
        } else {
            assert_eq!(outcomes, [Outcome::Delayed]);
        }
        writer.shutdown().await;
    }
}

/// A second leg created while its source chain is behind is not watched then; that chain's
/// catch-up watches it.
#[tokio::test]
async fn second_leg_is_watched_once_its_source_is_caught_up() {
    let (chain, leg) = (Chain::Solana, RequestKind::RespondBidirectional);
    let (ctx, _sign_rx, taker_tx, _sibling) = node_watching_a_sibling(chain).await;
    let taker = taker_tx.sign_id();
    confirm_execution(&taker_tx, 123, ExecutionOutcome::Failed, &ctx)
        .await
        .unwrap();
    assert!(!ctx.delay_monitor.is_watched(chain, taker, leg));

    ctx.backlog.set_caught_up(chain, true);
    requeue_pending_sign_requests(&ctx, chain).await.unwrap();
    assert!(ctx.delay_monitor.is_watched(chain, taker, leg));
}

/// Rebase `chain` onto a peer's copy of this node's checkpoint, as recovery does on a
/// regression, then catch up.
async fn rebase_and_catch_up(ctx: &mut StreamContext, chain: Chain) {
    let checkpoint = ctx.backlog.checkpoint(chain).await.unwrap();
    let body = crate::backlog::Checkpoint::from(checkpoint.facts());
    ctx.caught_up = false;
    ctx.backlog.set_caught_up(chain, false);
    ctx.delay_monitor.suspend_chain(chain);
    ctx.backlog.regress(&body, test_root_pk()).await.unwrap();
    crate::stream::handle_chain_event(
        mpc_primitives::ChainEvent::CatchupCompleted,
        ctx,
        &NoopChainTelemetry,
        test_root_pk(),
        chain,
    )
    .await
    .unwrap();
}

/// A Midnight nonce sibling's late leg two, after a rebase puts the request back at its first
/// leg marked unviable: catch-up does not list it as unanswered, yet keeps its late record, so
/// the leg two it rebuilds counts nothing more and its response records the latency.
#[tokio::test(start_paused = true)]
async fn a_late_leg_two_rebuilt_from_an_unviable_mark_counts_once() {
    use mpc_primitives::ChainConfig as _;
    let (chain, leg) = (Chain::Midnight, RequestKind::RespondBidirectional);
    let backlog = Backlog::new();
    backlog.mark_caught_up(chain);
    let taker = nonce_request(1, chain, "p", 7, 1);
    seed_executing_entry(&backlog, Arc::clone(&taker), signed_tx(&taker, 7)).await;
    let sibling = nonce_request(2, chain, "p", 7, 2);
    backlog.insert_bidirectional(Arc::clone(&sibling)).await;
    let (sign_tx, _sign_rx) = mpsc::channel(32);
    let mut ctx = make_test_stream_context_with_generator_pk(backlog, sign_tx, true);

    // The taker's Response marks the sibling, which this caught-up node answers at once.
    let response = midnight_response(&taker, AttestationOutcomeKind::Executed, 500);
    process_respond_bidirectional_event(response, &ctx, test_root_pk())
        .await
        .unwrap();
    assert!(ctx.delay_monitor.is_watched(chain, sibling.id, leg));
    tokio::time::sleep(Duration::from_secs(chain.sli_response_budget_secs() + 1)).await;
    assert_eq!(
        ctx.delay_monitor.outcomes(chain, sibling.id, leg),
        [Outcome::Delayed]
    );

    rebase_and_catch_up(&mut ctx, chain).await;
    // Catch-up answered the marked request again: its leg two is back, and already counted.
    let entry = ctx.backlog.get(chain, &sibling.id).await.unwrap();
    assert_matches!(entry.request().kind, SignKind::RespondBidirectional(_));
    assert!(!ctx.delay_monitor.is_watched(chain, sibling.id, leg));
    assert!(ctx.delay_monitor.is_late(chain, sibling.id, leg));

    let response = midnight_response(&sibling, AttestationOutcomeKind::Unviable, 500);
    process_respond_bidirectional_event(response, &ctx, test_root_pk())
        .await
        .unwrap();
    assert_eq!(
        ctx.delay_monitor.outcomes(chain, sibling.id, leg),
        [Outcome::Delayed, Outcome::Expired]
    );
    assert_eq!(ctx.delay_monitor.remembered_legs(chain), 0);
}

/// A rebuilt second leg keeps its previous delay in either replay order.
#[tokio::test(start_paused = true)]
async fn restart_does_not_recount_second_leg_in_either_replay_order() {
    use mpc_primitives::ChainConfig as _;
    for target_first in [false, true] {
        let (chain, leg) = (Chain::Solana, RequestKind::RespondBidirectional);
        let backlog = Backlog::new();
        let tx = test_bidirectional_tx(1, chain, Chain::Ethereum);
        let sign_id = tx.sign_id();
        backlog.insert_mock_executing(&tx).await;
        let (monitor, writer) = crate::stream::DelayMonitor::recover(
            backlog.clone(),
            enum_map::EnumMap::from_fn(|_| true),
        )
        .await;
        let mut second = (*mock_bidi_response_request(sign_id, tx.id, chain)).clone();
        second.unix_timestamp_indexed =
            Some(current_unix_timestamp() - (chain.sli_response_budget_secs() - 5));
        monitor.watch(&second);
        assert!(monitor.is_watched(chain, sign_id, leg));
        tokio::time::sleep(Duration::from_secs(6)).await;
        assert_eq!(monitor.outcomes(chain, sign_id, leg), [Outcome::Delayed]);
        writer.shutdown().await;
        drop(monitor);

        let (sign_tx, _sign_rx) = mpsc::channel(32);
        let (monitor, writer) = crate::stream::DelayMonitor::recover(
            backlog.clone(),
            enum_map::EnumMap::from_fn(|_| true),
        )
        .await;
        let mut ctx = make_test_stream_context_with_generator_pk(backlog, sign_tx, false);
        ctx.delay_monitor = monitor;
        if target_first {
            confirm_execution(&tx, 123, ExecutionOutcome::Failed, &ctx)
                .await
                .unwrap();
            assert!(!ctx.delay_monitor.is_watched(chain, sign_id, leg));
        }
        handle_chain_event(
            mpc_primitives::ChainEvent::CatchupCompleted,
            &mut ctx,
            &NoopChainTelemetry,
            test_root_pk(),
            chain,
        )
        .await
        .unwrap();
        if !target_first {
            confirm_execution(&tx, 123, ExecutionOutcome::Failed, &ctx)
                .await
                .unwrap();
        }
        assert!(!ctx.delay_monitor.is_watched(chain, sign_id, leg));
        assert!(ctx.delay_monitor.is_late(chain, sign_id, leg));
        tokio::time::sleep(Duration::from_secs(chain.sli_response_budget_secs() + 1)).await;
        assert!(ctx.delay_monitor.outcomes(chain, sign_id, leg).is_empty());
        writer.shutdown().await;
    }
}

/// A late leg two of a request with a published signature, after a rebase rebuilds it as
/// Executing: the execution found again rebuilds leg two, which counts nothing more.
#[tokio::test(start_paused = true)]
async fn a_late_leg_two_rebuilt_from_executing_counts_once() {
    use mpc_primitives::ChainConfig as _;
    let (chain, leg) = (Chain::Solana, RequestKind::RespondBidirectional);
    let backlog = Backlog::new();
    backlog.mark_caught_up(chain);
    let request = nonce_request(1, chain, "p", 7, 1);
    let tx = signed_tx(&request, 7);
    seed_executing_entry(&backlog, Arc::clone(&request), Arc::clone(&tx)).await;
    let (sign_tx, _sign_rx) = mpsc::channel(32);
    let mut ctx = make_test_stream_context_with_generator_pk(backlog, sign_tx, true);

    confirm_execution(&tx, 123, ExecutionOutcome::Failed, &ctx)
        .await
        .unwrap();
    assert!(ctx.delay_monitor.is_watched(chain, request.id, leg));
    tokio::time::sleep(Duration::from_secs(chain.sli_response_budget_secs() + 1)).await;
    assert_eq!(
        ctx.delay_monitor.outcomes(chain, request.id, leg),
        [Outcome::Delayed]
    );

    rebase_and_catch_up(&mut ctx, chain).await;
    let entry = ctx.backlog.get(chain, &request.id).await.unwrap();
    assert_matches!(
        entry.status(),
        SignStatus::Bidirectional(BidirectionalProgress::Executing(_))
    );
    confirm_execution(&tx, 123, ExecutionOutcome::Failed, &ctx)
        .await
        .unwrap();
    assert!(!ctx.delay_monitor.is_watched(chain, request.id, leg));

    let entry = ctx.backlog.get(chain, &request.id).await.unwrap();
    let root_sk = k256::SecretKey::from_slice(&[1; 32]).unwrap();
    let signature = mpc_crypto::generate_signature(&root_sk, &entry.request().args);
    process_respond_bidirectional_event(respond_event(request.id, signature), &ctx, test_root_pk())
        .await
        .unwrap();
    assert_eq!(
        ctx.delay_monitor.outcomes(chain, request.id, leg),
        [Outcome::Delayed, Outcome::Expired]
    );
    assert_eq!(ctx.delay_monitor.remembered_legs(chain), 0);
}

/// A first leg quarantined after its deadline counted it leaves no late record behind.
#[tokio::test(start_paused = true)]
async fn quarantining_a_late_first_leg_drops_its_late_record() {
    use mpc_primitives::ChainConfig as _;
    let chain = Chain::Solana;
    let sign_id = SignId::new([24u8; 32]);
    let request = undecodable_bidi_request(sign_id);
    let backlog = Backlog::new();
    backlog.insert(Arc::clone(&request)).await;
    let (sign_tx, _sign_rx) = mpsc::channel(8);
    let ctx = make_test_stream_context_with_generator_pk(backlog, sign_tx, true);
    watch_as_indexed_now(&ctx, &request);
    tokio::time::sleep(Duration::from_secs(chain.sli_response_budget_secs() + 1)).await;
    assert_eq!(ctx.delay_monitor.remembered_legs(chain), 1);

    let root_sk = k256::SecretKey::from_slice(&[1; 32]).unwrap();
    let event = SignatureRespondedEvent {
        request_id: sign_id.request_id,
        signature: mpc_crypto::generate_signature(&root_sk, &request.args),
        chain,
    };
    process_respond_event(event, &ctx, test_root_pk())
        .await
        .unwrap();

    assert!(ctx.backlog.get(chain, &sign_id).await.is_none());
    assert_eq!(ctx.delay_monitor.remembered_legs(chain), 0);
    assert_eq!(
        ctx.delay_monitor
            .outcomes(chain, sign_id, RequestKind::SignBidirectional),
        [Outcome::Delayed]
    );
}

/// A request answered as a sibling and quarantined on its late first signature leaves no late
/// record of either leg.
#[tokio::test(start_paused = true)]
async fn quarantining_on_a_late_signature_drops_both_late_legs() {
    use mpc_primitives::ChainConfig as _;
    let chain = Chain::Solana;
    let (first, second) = (
        RequestKind::SignBidirectional,
        RequestKind::RespondBidirectional,
    );
    let taker = nonce_request(1, chain, "p", 7, 1);
    let taker_tx = signed_tx(&taker, 7);
    let backlog = Backlog::new();
    backlog.mark_caught_up(chain);
    seed_executing_entry(&backlog, Arc::clone(&taker), Arc::clone(&taker_tx)).await;
    let mut poison = (*nonce_request(3, chain, "p", 7, 3)).clone();
    let SignKind::SignBidirectional(event) = &mut poison.kind else {
        unreachable!()
    };
    event.respond_serialization_schema = b"not a schema".to_vec();
    let poison = Arc::new(poison);
    backlog.insert_bidirectional(Arc::clone(&poison)).await;
    let (sign_tx, _sign_rx) = mpsc::channel(32);
    let ctx = make_test_stream_context_with_generator_pk(backlog, sign_tx, true);
    watch_as_indexed_now(&ctx, &poison);
    let budget = Duration::from_secs(chain.sli_response_budget_secs() + 1);
    tokio::time::sleep(budget).await;
    // Answered late as the taker's nonce sibling, which supersedes its unsigned first leg, already
    // counted delayed, and watches its leg two.
    confirm_execution(&taker_tx, 123, ExecutionOutcome::Failed, &ctx)
        .await
        .unwrap();
    tokio::time::sleep(budget).await;
    let remembered = |kind| ctx.delay_monitor.remembered(chain, poison.id, kind);
    assert_eq!(
        remembered(first),
        Some(crate::stream::delay_monitor::Remembered::Superseded { unwatched_at: None })
    );
    assert!(ctx.delay_monitor.is_late(chain, poison.id, second));

    let root_sk = k256::SecretKey::from_slice(&[1; 32]).unwrap();
    let event = SignatureRespondedEvent {
        request_id: poison.id.request_id,
        signature: mpc_crypto::generate_signature(&root_sk, &poison.args),
        chain,
    };
    process_respond_event(event, &ctx, test_root_pk())
        .await
        .unwrap();

    assert!(ctx.backlog.get(chain, &poison.id).await.is_none());
    for kind in [first, second] {
        assert_eq!(remembered(kind), None, "{kind:?}");
        assert_eq!(
            ctx.delay_monitor.outcomes(chain, poison.id, kind),
            [Outcome::Delayed],
            "{kind:?}"
        );
    }
}

/// The nonce is taken before this node watches the sibling's first leg, as between a catch-up's
/// snapshot and its registration: registering from that snapshot does not watch it.
#[tokio::test(start_paused = true)]
async fn a_sibling_superseded_before_its_watch_is_not_watched_from_a_stale_view() {
    use mpc_primitives::ChainConfig as _;
    let (chain, leg) = (Chain::Solana, RequestKind::SignBidirectional);
    let backlog = Backlog::new();
    let taker = nonce_request(1, chain, "p", 7, 1);
    let taker_tx = signed_tx(&taker, 7);
    seed_executing_entry(&backlog, taker, Arc::clone(&taker_tx)).await;
    let mut sibling = nonce_request(2, chain, "p", 7, 2);
    Arc::make_mut(&mut sibling).unix_timestamp_indexed = Some(current_unix_timestamp());
    backlog.insert_bidirectional(Arc::clone(&sibling)).await;
    let (sign_tx, _sign_rx) = mpsc::channel(8);
    let ctx = make_test_stream_context_with_generator_pk(backlog, sign_tx, true);

    // Catch-up's snapshot lists the sibling's first leg; the execution lands before it registers.
    let snapshot: Vec<_> = ctx
        .backlog
        .pending(&chain)
        .read()
        .await
        .unanswered_legs()
        .cloned()
        .collect();
    assert!(snapshot.iter().any(|request| request.id == sibling.id));
    confirm_execution(&taker_tx, 123, ExecutionOutcome::Failed, &ctx)
        .await
        .unwrap();
    for request in &snapshot {
        ctx.delay_monitor.watch(request);
    }

    assert!(!ctx.delay_monitor.is_watched(chain, sibling.id, leg));
    tokio::time::sleep(Duration::from_secs(chain.sli_response_budget_secs() + 1)).await;
    assert!(
        ctx.delay_monitor
            .outcomes(chain, sibling.id, leg)
            .is_empty()
    );
}

/// Supersession is decided against the backlog as it stands: a request the source stream settled
/// first leaves nothing remembered, one with a first signature recorded keeps its first leg, and
/// a pending unsigned one is remembered until its final response.
#[tokio::test]
async fn supersession_skips_a_departed_or_signed_request() {
    let (chain, leg) = (Chain::Solana, RequestKind::SignBidirectional);
    let backlog = Backlog::new();
    let departed = nonce_request(2, chain, "p", 7, 2);
    backlog.insert_bidirectional(Arc::clone(&departed)).await;
    let signed = nonce_request(3, chain, "p", 7, 3);
    seed_executing_entry(&backlog, Arc::clone(&signed), signed_tx(&signed, 7)).await;
    let unsigned = nonce_request(4, chain, "p", 7, 4);
    backlog.insert_bidirectional(Arc::clone(&unsigned)).await;
    let (sign_tx, _sign_rx) = mpsc::channel(8);
    let ctx = make_test_stream_context_with_generator_pk(backlog, sign_tx, true);

    // The source stream settles it before the target stream decides.
    ctx.backlog.remove(chain, &departed.id).await;
    for request in [&departed, &signed, &unsigned] {
        supersede_unsigned_first_leg(&ctx, chain, request.id).await;
    }

    assert_eq!(ctx.delay_monitor.remembered_legs(chain), 1);
    assert!(matches!(
        ctx.delay_monitor.remembered(chain, unsigned.id, leg),
        Some(crate::stream::delay_monitor::Remembered::Superseded { .. })
    ));
    ctx.delay_monitor
        .responded(chain, unsigned.id, RequestKind::RespondBidirectional);
    assert_eq!(ctx.delay_monitor.remembered_legs(chain), 0);
}

/// Answering a sibling can block on a full signing queue; every sibling is superseded first, so
/// none waits behind it and counts delayed.
#[tokio::test(start_paused = true)]
async fn a_blocked_sibling_answer_does_not_delay_superseding_the_others() {
    use mpc_primitives::ChainConfig as _;
    let (chain, leg) = (Chain::Solana, RequestKind::SignBidirectional);
    let backlog = Backlog::new();
    let taker = nonce_request(1, chain, "p", 7, 1);
    let taker_tx = signed_tx(&taker, 7);
    seed_executing_entry(&backlog, taker, Arc::clone(&taker_tx)).await;
    let mut siblings = Vec::new();
    for id in [2, 3] {
        let mut sibling = nonce_request(id, chain, "p", 7, u64::from(id));
        Arc::make_mut(&mut sibling).unix_timestamp_indexed = Some(current_unix_timestamp());
        backlog.insert_bidirectional(Arc::clone(&sibling)).await;
        siblings.push(sibling);
    }
    let (sign_tx, _sign_rx) = mpsc::channel(1);
    sign_tx
        .try_send(SignCommand::Completion(SignId::from_u8(9)))
        .unwrap();
    let ctx = make_test_stream_context_with_generator_pk(backlog, sign_tx, true);
    for sibling in &siblings {
        ctx.delay_monitor.watch(sibling);
    }

    let mut confirming = Box::pin(confirm_execution(
        &taker_tx,
        123,
        ExecutionOutcome::Failed,
        &ctx,
    ));
    assert!(futures_util::poll!(&mut confirming).is_pending());
    tokio::time::sleep(Duration::from_secs(chain.sli_response_budget_secs() + 1)).await;

    for sibling in &siblings {
        assert_eq!(
            ctx.delay_monitor.outcomes(chain, sibling.id, leg),
            [Outcome::Superseded],
            "{:?}",
            sibling.id
        );
    }
}

/// A sibling buffered past its deadline, whose nonce is taken between admission's insert and its
/// watch: admission's registration still counts it delayed, once.
#[tokio::test(start_paused = true)]
async fn a_sibling_overdue_when_superseded_before_admission_registers_counts_delayed() {
    use mpc_primitives::ChainConfig as _;
    let (chain, leg) = (Chain::Solana, RequestKind::SignBidirectional);
    let backlog = Backlog::new();
    let taker = nonce_request(1, chain, "p", 7, 1);
    let taker_tx = signed_tx(&taker, 7);
    seed_executing_entry(&backlog, taker, Arc::clone(&taker_tx)).await;
    let (sign_tx, _sign_rx) = mpsc::channel(8);
    let ctx = make_test_stream_context_with_generator_pk(backlog, sign_tx, true);
    // Its deadline falls after this monitor started, and before it is admitted.
    tokio::time::sleep(Duration::from_secs(3)).await;
    let mut sibling = (*nonce_request(2, chain, "p", 7, 2)).clone();
    sibling.unix_timestamp_indexed =
        Some(current_unix_timestamp() - (chain.sli_response_budget_secs() + 1));
    let sibling = Arc::new(sibling);

    let (entry, is_new) = ctx.backlog.insert(Arc::clone(&sibling)).await;
    assert!(is_new);
    confirm_execution(&taker_tx, 123, ExecutionOutcome::Failed, &ctx)
        .await
        .unwrap();
    ctx.try_enqueue(entry).await.unwrap();

    assert_eq!(
        ctx.delay_monitor.outcomes(chain, sibling.id, leg),
        [Outcome::Delayed]
    );
}

/// An overdue first leg on a caught-up source, superseded before catch-up scans the backlog:
/// the scan finds only the answer, so supersession counts the first leg itself, once.
#[tokio::test(start_paused = true)]
async fn an_overdue_sibling_superseded_before_the_catch_up_scan_counts_delayed() {
    use mpc_primitives::ChainConfig as _;
    let (chain, leg) = (Chain::Solana, RequestKind::SignBidirectional);
    let backlog = Backlog::new();
    let taker = nonce_request(1, chain, "p", 7, 1);
    let taker_tx = signed_tx(&taker, 7);
    seed_executing_entry(&backlog, taker, Arc::clone(&taker_tx)).await;
    let (sign_tx, _sign_rx) = mpsc::channel(8);
    let ctx = make_test_stream_context_with_generator_pk(backlog, sign_tx, true);
    // Its deadline falls after this monitor started, and before catch-up completes.
    tokio::time::sleep(Duration::from_secs(3)).await;
    let mut sibling = (*nonce_request(2, chain, "p", 7, 2)).clone();
    sibling.unix_timestamp_indexed =
        Some(current_unix_timestamp() - (chain.sli_response_budget_secs() + 1));
    let sibling = Arc::new(sibling);
    ctx.backlog.insert(Arc::clone(&sibling)).await;

    // Catch-up has set the flag; the execution lands before it scans the backlog.
    ctx.backlog.set_caught_up(chain, true);
    confirm_execution(&taker_tx, 123, ExecutionOutcome::Failed, &ctx)
        .await
        .unwrap();
    requeue_pending_sign_requests(&ctx, chain).await.unwrap();

    assert_eq!(
        ctx.delay_monitor.outcomes(chain, sibling.id, leg),
        [Outcome::Delayed]
    );
    assert!(
        ctx.delay_monitor
            .is_watched(chain, sibling.id, RequestKind::RespondBidirectional)
    );
}

/// A leg indexed again after a restart can have a fresh timestamp even though
/// the previous process saved its delay. The first read times out, then the
/// stream catches up and receives a valid response before the next read.
#[tokio::test(start_paused = true)]
async fn saved_delay_excludes_in_time_before_retry() {
    use crate::stream::DelayMonitor;
    use mpc_primitives::ChainConfig as _;
    let (chain, id) = (Chain::Solana, SignId::new([21; 32]));
    let storage = CheckpointStorage::in_memory();
    let configured = || enum_map::EnumMap::from_fn(|_| true);
    let (old, writer) =
        DelayMonitor::recover(Backlog::persisted(storage.clone()), configured()).await;
    let mut request = mock_sign_request(id, chain);
    Arc::make_mut(&mut request).unix_timestamp_indexed = Some(current_unix_timestamp());
    old.watch(&request);
    tokio::time::sleep(Duration::from_secs(chain.sli_response_budget_secs() + 1)).await;
    assert_eq!(
        old.outcomes(chain, id, RequestKind::Sign),
        [Outcome::Delayed]
    );
    drop(old);
    writer.shutdown().await;
    assert_eq!(storage.load_delay_decisions().await.unwrap().len(), 1);

    let held = storage.hold_delay_decisions().await;
    let backlog = Backlog::persisted(storage.clone());
    let (monitor, writer) = DelayMonitor::recover(backlog.clone(), configured()).await;
    drop(held);
    let (sign_tx, mut sign_rx) = mpsc::channel(8);
    let mut ctx = make_test_stream_context_with_generator_pk(backlog, sign_tx, false);
    ctx.delay_monitor = monitor;
    let key = k256::SecretKey::random(&mut rand::thread_rng());
    let pk = key.public_key().into();
    Arc::make_mut(&mut request).unix_timestamp_indexed = Some(current_unix_timestamp());
    let event = SignatureRespondedEvent {
        request_id: id.request_id,
        signature: mpc_crypto::generate_signature(&key, &request.args),
        chain,
    };
    process_sign_request(request, &ctx, pk).await.unwrap();
    handle_chain_event(
        mpc_primitives::ChainEvent::CatchupCompleted,
        &mut ctx,
        &NoopChainTelemetry,
        pk,
        chain,
    )
    .await
    .unwrap();
    assert!(!ctx.delay_monitor.ready());
    assert!(matches!(sign_rx.try_recv(), Ok(SignCommand::Request(req)) if req.sign_id() == id));
    process_respond_event(event, &ctx, pk).await.unwrap();
    assert!(ctx.backlog.is_empty());
    tokio::time::sleep(Duration::from_secs(6)).await;
    writer.shutdown().await;
    let outcomes = ctx.delay_monitor.outcomes(chain, id, RequestKind::Sign);
    assert!(
        outcomes.is_empty(),
        "response during recovery counted as {outcomes:?}"
    );
    assert!(ctx.delay_monitor.ready());
}

/// The target sees the nonce taken during a Redis outage. A blocked
/// enqueue leaves one superseded sibling at Initial during the retry scan.
#[tokio::test(start_paused = true)]
async fn paused_supersession_survives_the_rescan() {
    use mpc_primitives::ChainConfig as _;
    let chain = Chain::Solana;
    let storage = CheckpointStorage::in_memory();
    let backlog = Backlog::persisted(storage.clone());
    let held = storage.hold_delay_decisions().await;
    let (monitor, writer) =
        crate::stream::DelayMonitor::recover(backlog.clone(), enum_map::EnumMap::from_fn(|_| true))
            .await;
    assert!(!monitor.ready());
    backlog.mark_caught_up(chain);
    let nonce = rand::random::<u64>();
    let taker = nonce_request(1, chain, "p", nonce, 1);
    let taker_tx = signed_tx(&taker, nonce);
    seed_executing_entry(&backlog, taker, Arc::clone(&taker_tx)).await;
    let mut siblings = Vec::new();
    for id in [2, 3] {
        let mut sibling = nonce_request(id, chain, "p", nonce, u64::from(id));
        Arc::make_mut(&mut sibling).unix_timestamp_indexed = Some(current_unix_timestamp());
        backlog.insert_bidirectional(Arc::clone(&sibling)).await;
        siblings.push(sibling);
    }
    let (sign_tx, mut rx) = mpsc::channel(1);
    sign_tx
        .try_send(SignCommand::Completion(SignId::from_u8(9)))
        .unwrap();
    let mut ctx = make_test_stream_context_with_generator_pk(backlog, sign_tx, true);
    ctx.delay_monitor = monitor;
    let mut confirming = Box::pin(confirm_execution(
        &taker_tx,
        123,
        ExecutionOutcome::Failed,
        &ctx,
    ));
    assert!(futures_util::poll!(&mut confirming).is_pending());
    drop(held);
    tokio::time::sleep(Duration::from_secs(6)).await;
    assert!(ctx.delay_monitor.ready());
    // Let all three answers through before the first-leg deadlines.
    let drain = async {
        for _ in 0..3 {
            rx.recv().await.unwrap();
        }
    };
    let (result, ()) = tokio::join!(confirming, drain);
    result.unwrap();
    tokio::time::sleep(Duration::from_secs(chain.sli_response_budget_secs() + 1)).await;
    writer.shutdown().await;
    for sibling in siblings {
        let outcomes =
            ctx.delay_monitor
                .outcomes(chain, sibling.id, RequestKind::SignBidirectional);
        assert!(
            !outcomes.contains(&Outcome::Delayed),
            "superseded first leg counted {outcomes:?}"
        );
    }
}

/// The old process had an active timer. Quarantine during replay removes the request
/// before catch-up has a chance to start a new timer.
#[tokio::test(start_paused = true)]
async fn quarantine_during_replay_does_not_restore_a_timer() {
    use mpc_primitives::ChainConfig as _;
    let (chain, id) = (Chain::Solana, SignId::new([29; 32]));
    let storage = CheckpointStorage::in_memory();
    let config = || enum_map::EnumMap::from_fn(|_| true);
    let mut req = undecodable_bidi_request(id);
    Arc::make_mut(&mut req).unix_timestamp_indexed = Some(current_unix_timestamp());
    let (monitor, writer) =
        crate::stream::DelayMonitor::recover(Backlog::persisted(storage.clone()), config()).await;
    monitor.watch(&req);
    assert!(monitor.is_watched(chain, id, RequestKind::SignBidirectional));
    drop(monitor);
    writer.shutdown().await;

    let backlog = Backlog::persisted(storage);
    let (monitor, writer) = crate::stream::DelayMonitor::recover(backlog.clone(), config()).await;
    backlog.insert(req.clone()).await;
    let (tx, _rx) = mpsc::channel(8);
    let mut ctx = make_test_stream_context_with_generator_pk(backlog, tx, false);
    ctx.delay_monitor = monitor;
    let sk = k256::SecretKey::random(&mut rand::thread_rng());
    let pk = sk.public_key().into();
    let event = SignatureRespondedEvent {
        request_id: id.request_id,
        signature: mpc_crypto::generate_signature(&sk, &req.args),
        chain,
    };
    process_respond_event(event, &ctx, pk).await.unwrap();
    assert!(ctx.backlog.is_empty());
    handle_chain_event(
        mpc_primitives::ChainEvent::CatchupCompleted,
        &mut ctx,
        &NoopChainTelemetry,
        pk,
        chain,
    )
    .await
    .unwrap();
    tokio::time::sleep(Duration::from_secs(chain.sli_response_budget_secs() + 1)).await;
    writer.shutdown().await;
    assert!(
        ctx.delay_monitor
            .outcomes(chain, id, RequestKind::SignBidirectional)
            .is_empty()
    );
}

/// A successful late read can precede the final chain's rescan. Keep reporting
/// recovery until the blocked scan completes, then observe new responses.
#[tokio::test(start_paused = true)]
async fn ready_implies_live_observations() {
    let storage = CheckpointStorage::in_memory();
    let backlog = Backlog::persisted(storage.clone());
    let held = storage.hold_delay_decisions().await;
    let (monitor, writer) =
        crate::stream::DelayMonitor::recover(backlog.clone(), enum_map::EnumMap::from_fn(|_| true))
            .await;
    let (chain, id) = (Chain::Solana, SignId::new([57; 32]));
    let (sign_tx, _rx) = mpsc::channel(4);
    let mut ctx = make_test_stream_context_with_generator_pk(backlog.clone(), sign_tx, true);
    ctx.delay_monitor = monitor;
    backlog.mark_caught_up(chain);
    backlog.mark_caught_up(Chain::Ethereum);
    let sk = k256::SecretKey::random(&mut rand::thread_rng());
    let pk = sk.public_key().into();
    let mut req = mock_sign_request(id, chain);
    Arc::make_mut(&mut req).unix_timestamp_indexed = Some(current_unix_timestamp());
    let event = SignatureRespondedEvent {
        request_id: id.request_id,
        signature: mpc_crypto::generate_signature(&sk, &req.args),
        chain,
    };
    process_sign_request(req, &ctx, pk).await.unwrap();
    let busy = backlog.pending(&Chain::Ethereum).write().await;
    drop(held);
    tokio::time::sleep(Duration::from_secs(6)).await;
    assert!(!ctx.delay_monitor.ready());
    process_respond_event(event, &ctx, pk).await.unwrap();
    drop(busy);
    tokio::time::sleep(Duration::from_millis(10)).await;
    assert!(ctx.delay_monitor.ready());
    // No deferred observation or resurrected watch after the old request left.
    assert!(!ctx.delay_monitor.is_watched(chain, id, RequestKind::Sign));
    let fresh = SignId::from_u8(58);
    let mut request = mock_sign_request(fresh, chain);
    Arc::make_mut(&mut request).unix_timestamp_indexed = Some(current_unix_timestamp());
    let response = SignatureRespondedEvent {
        request_id: fresh.request_id,
        signature: mpc_crypto::generate_signature(&sk, &request.args),
        chain,
    };
    process_sign_request(request, &ctx, pk).await.unwrap();
    process_respond_event(response, &ctx, pk).await.unwrap();
    assert_eq!(
        ctx.delay_monitor.outcomes(chain, fresh, RequestKind::Sign),
        [Outcome::InTime]
    );
    writer.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn rebase_preserves_the_deadline_rebuilt_from_the_local_indexing_time() {
    let chain = Chain::Solana;
    use mpc_primitives::ChainConfig as _;
    let id = SignId::from_u8(177);
    let storage = CheckpointStorage::in_memory();
    let config = || enum_map::EnumMap::from_fn(|_| true);
    let (monitor, writer) =
        crate::stream::DelayMonitor::recover(Backlog::persisted(storage.clone()), config()).await;
    let mut request = mock_sign_request(id, chain);
    Arc::make_mut(&mut request).unix_timestamp_indexed =
        Some(current_unix_timestamp() - (chain.sli_response_budget_secs() - 5));
    monitor.watch(&request);
    writer.shutdown().await;
    let backlog = Backlog::persisted(storage.clone());
    let (monitor, writer) = crate::stream::DelayMonitor::recover(backlog.clone(), config()).await;
    backlog.insert(request).await;
    let (tx, _rx) = mpsc::channel(16);
    let mut ctx = make_test_stream_context_with_generator_pk(backlog, tx, false);
    ctx.delay_monitor = monitor;
    handle_chain_event(
        mpc_primitives::ChainEvent::CatchupCompleted,
        &mut ctx,
        &NoopChainTelemetry,
        test_root_pk(),
        chain,
    )
    .await
    .unwrap();
    let before = ctx
        .delay_monitor
        .deadline_of(chain, id, RequestKind::Sign)
        .unwrap()
        - tokio::time::Instant::now();
    rebase_and_catch_up(&mut ctx, chain).await;
    let after = ctx
        .delay_monitor
        .deadline_of(chain, id, RequestKind::Sign)
        .unwrap()
        - tokio::time::Instant::now();
    tokio::time::sleep(Duration::from_secs(6)).await;
    writer.shutdown().await;
    assert_eq!(
        ctx.delay_monitor.outcomes(chain, id, RequestKind::Sign),
        [Outcome::Delayed],
        "before {before:?}, after {after:?}"
    );
}
