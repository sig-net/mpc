use crate::backlog::{
    Backlog, BacklogEntry, Bidirectional, Checkpoint, Checkpoints, Executing, Final, Generating,
    Initial, PendingRequests, Publishing, Sign, SignEntry,
};
use crate::sign_bidirectional::{
    BidirectionalProgress, SDK_ALGO, SDK_DEST, SDK_PARAMS, SignProgress, SignStatus,
};
use cait_sith::FullSignature;
use cait_sith::protocol::Participant;
use k256::{AffinePoint, Scalar, Secp256k1};
use mpc_primitives::{
    BidirectionalTx, BidirectionalTxId, Chain, ExecutionOutcome, IndexedSignRequest, KeyVersion,
    PublicKey, RespondBidirectionalTx, SignArgs, SignBidirectionalEvent, SignId, SignKind,
    Signature,
};
use std::sync::Arc;

/// The key version of the bidirectional mocks. Fixed rather than the latest: the
/// checkpoint digest pins hash these mocks.
const MOCK_BIDI_KEY_VERSION: mpc_primitives::KeyVersion = mpc_primitives::MPC_KEY_VERSION_2;

mod sealed {
    pub trait Sealed {}
    impl Sealed for crate::backlog::Backlog {}
}

/// Sealed test extension trait providing ergonomic helpers on [`Backlog`] for tests.
#[expect(
    async_fn_in_trait,
    reason = "test-only sealed trait, never used as a trait object."
)]
pub trait BacklogTestExt: sealed::Sealed {
    async fn insert_mock_sign(&self, id: SignId, chain: Chain) -> SignEntry<Sign<Generating>>;

    async fn insert_mock_bidirectional(
        &self,
        id: SignId,
        chain: Chain,
    ) -> SignEntry<Bidirectional<Initial<Generating>>>;

    async fn insert_mock_executing(
        &self,
        tx: &BidirectionalTx,
    ) -> SignEntry<Bidirectional<Executing>>;

    async fn insert_mock_final(
        &self,
        tx: &BidirectionalTx,
    ) -> SignEntry<Bidirectional<Final<Generating>>>;

    /// Mark `chain` caught up, as its stream does at catchup.
    fn mark_caught_up(&self, chain: Chain);
}

impl BacklogTestExt for Backlog {
    async fn insert_mock_sign(&self, id: SignId, chain: Chain) -> SignEntry<Sign<Generating>> {
        self.insert_sign(mock_sign_request(id, chain)).await
    }

    async fn insert_mock_bidirectional(
        &self,
        id: SignId,
        chain: Chain,
    ) -> SignEntry<Bidirectional<Initial<Generating>>> {
        self.insert_bidirectional(mock_bidi_request(id, chain))
            .await
    }

    async fn insert_mock_executing(
        &self,
        tx: &BidirectionalTx,
    ) -> SignEntry<Bidirectional<Executing>> {
        let bidi = self
            .insert_mock_bidirectional(tx.sign_id(), tx.source_chain)
            .await;
        let (pk, output) = mock_signature_output(&bidi.request().args);
        bidi.advance(pk, &output, mock_participants(), true)
            .await
            .expect("advance to publishing")
            .advance(Arc::new(tx.clone()))
            .await
            .expect("advance to executing")
    }

    async fn insert_mock_final(
        &self,
        tx: &BidirectionalTx,
    ) -> SignEntry<Bidirectional<Final<Generating>>> {
        self.insert_mock_executing(tx)
            .await
            .advance(ExecutionOutcome::Success { output: vec![] }, 456)
            .await
            .expect("advance to final generating")
    }

    fn mark_caught_up(&self, chain: Chain) {
        self.set_caught_up(chain, true);
    }
}

/// Create a mock signature for tests.
pub fn mock_signature() -> Signature {
    Signature::new(AffinePoint::GENERATOR, Scalar::ONE, 0)
}

/// Create a mock governance public key and Cait-Sith signature output for tests.
pub fn mock_signature_output(args: &SignArgs) -> (PublicKey, FullSignature<Secp256k1>) {
    let root_sk = k256::SecretKey::random(&mut rand::thread_rng());
    let sig = mpc_crypto::generate_signature(&root_sk, args);
    (
        root_sk.public_key().into(),
        FullSignature {
            big_r: sig.big_r,
            s: sig.s,
        },
    )
}

/// Create a mock participant list for tests.
pub fn mock_participants() -> Vec<Participant> {
    vec![Participant::from(0u32), Participant::from(1u32)]
}

/// Create a mock publishing state with proposer set to true for tests.
pub fn mock_publishing() -> Publishing {
    mock_publishing_with_proposer(true)
}

/// Create a mock publishing state with explicit proposer flag for tests.
pub fn mock_publishing_with_proposer(is_proposer: bool) -> Publishing {
    Publishing::new(mock_signature(), mock_participants(), is_proposer)
}

/// Create a mock publishing state with participants count, proposer flag, and publishing_since timestamp.
pub fn mock_publishing_with(
    participants: usize,
    is_proposer: bool,
    publishing_since: Option<u64>,
) -> Publishing {
    Publishing::with_publishing_since(
        mock_signature(),
        (0..participants as u32)
            .map(Participant::from)
            .collect::<Vec<_>>(),
        is_proposer,
        publishing_since,
    )
}

/// Create a mock publishing state with participants count and publishing_since timestamp (non-proposer).
pub fn mock_publishing_since(participants: usize, publishing_since: Option<u64>) -> Publishing {
    mock_publishing_with(participants, false, publishing_since)
}

/// Helper to construct a pending execution status for a bidirectional tx.
pub fn pending_execution_status(tx: &BidirectionalTx) -> SignStatus {
    SignStatus::Bidirectional(BidirectionalProgress::Executing(Arc::new(tx.clone())))
}

/// Helper to construct an initial generating status for bidirectional requests.
pub fn bidi_initial_status() -> SignStatus {
    SignStatus::Bidirectional(BidirectionalProgress::Initial(SignProgress::Generating))
}

/// Create a mock single-phase sign request for tests.
pub fn mock_sign_request(id: SignId, chain: Chain) -> Arc<IndexedSignRequest> {
    Arc::new(IndexedSignRequest::new(
        id,
        SignArgs {
            entropy: id.request_id,
            epsilon: k256::Scalar::from(1u64),
            payload: k256::Scalar::from(2u64),
            path: "test".to_string(),
            key_version: mpc_primitives::LATEST_MPC_KEY_VERSION,
        },
        chain,
        0,
        SignKind::Sign,
    ))
}

/// Create a mock bidirectional sign request for tests.
pub fn mock_bidi_request(id: SignId, chain: Chain) -> Arc<IndexedSignRequest> {
    mock_bidi_request_at_key_version(id, chain, MOCK_BIDI_KEY_VERSION)
}

/// [`mock_bidi_request`] at the given key version.
pub fn mock_bidi_request_at_key_version(
    id: SignId,
    chain: Chain,
    key_version: KeyVersion,
) -> Arc<IndexedSignRequest> {
    let target_chain = if chain == Chain::Ethereum {
        Chain::Solana
    } else {
        Chain::Ethereum
    };
    Arc::new(IndexedSignRequest::sign_bidirectional(
        id,
        SignArgs {
            entropy: id.request_id,
            epsilon: k256::Scalar::from(1u64),
            payload: k256::Scalar::from(2u64),
            path: "test".to_string(),
            key_version,
        },
        chain,
        0,
        SignBidirectionalEvent {
            sender: Default::default(),
            serialized_transaction: mock_unsigned_eth_tx(0, 0),
            dest: SDK_DEST.to_string(),
            caip2_id: target_chain.caip2_chain_id().to_string(),
            key_version,
            deposit: 0,
            path: "test".to_string(),
            algo: SDK_ALGO.to_string(),
            params: SDK_PARAMS.to_string(),
            chain,
            chain_ctx: None,
            output_deserialization_schema: vec![],
            respond_serialization_schema: br#"[{"name":"output","type":"bool"}]"#.to_vec(),
        },
    ))
}

/// Create a mock bidirectional transaction for tests.
pub fn mock_bidirectional_tx(id: SignId, source_chain: Chain) -> BidirectionalTx {
    let target_chain = if source_chain == Chain::Ethereum {
        Chain::Solana
    } else {
        Chain::Ethereum
    };
    BidirectionalTx {
        id: BidirectionalTxId(id.request_id),
        sender: [0u8; 32],
        serialized_transaction: mock_unsigned_eth_tx(0, 0),
        source_chain,
        target_chain,
        caip2_id: target_chain.caip2_chain_id().to_string(),
        key_version: MOCK_BIDI_KEY_VERSION,
        deposit: 0,
        path: "test".to_string(),
        algo: "ECDSA".to_string(),
        dest: "test_dest".to_string(),
        params: "{}".to_string(),
        output_deserialization_schema: vec![],
        respond_serialization_schema: br#"[{"name":"output","type":"bool"}]"#.to_vec(),
        request_id: id.request_id,
        from_address: [0u8; 20],
        nonce: 0,
    }
}

/// The root key mock transactions derive their account from.
pub fn mock_root_pk() -> mpc_primitives::PublicKey {
    k256::AffinePoint::GENERATOR
}

/// An unsigned legacy Ethereum transaction on chain id 1, sending `value`.
pub fn mock_unsigned_eth_tx(nonce: u64, value: u64) -> Vec<u8> {
    let mut rlp = rlp::RlpStream::new_list(9);
    rlp.append(&nonce);
    rlp.append(&0u64);
    rlp.append(&0u64);
    rlp.append(&vec![0x11u8; 20]);
    rlp.append(&value);
    rlp.append(&Vec::<u8>::new());
    rlp.append(&1u64);
    rlp.append(&0u64);
    rlp.append(&0u64);
    rlp.out().to_vec()
}

/// Create a mock bidirectional transaction from a u8 seed without Arc wrapping.
pub fn mock_tx(id: u8) -> BidirectionalTx {
    mock_bidirectional_tx(SignId::from_u8(id), Chain::Solana)
}

/// Create a mock bidirectional final response request.
pub fn mock_bidi_response_request(
    sign_id: SignId,
    tx_id: BidirectionalTxId,
    chain: Chain,
) -> Arc<IndexedSignRequest> {
    Arc::new(IndexedSignRequest::respond_bidirectional(
        sign_id,
        SignArgs {
            entropy: sign_id.request_id,
            epsilon: k256::Scalar::from(1u64),
            payload: k256::Scalar::from(2u64),
            path: "test".to_string(),
            key_version: MOCK_BIDI_KEY_VERSION,
        },
        chain,
        0,
        RespondBidirectionalTx {
            tx_id,
            output: vec![],
            attestation: None,
            outcome_kind: None,
            origin_indexed_at: None,
            chain_ctx: None,
        },
    ))
}

/// Create a mock bidirectional final response request from a [`BidirectionalTx`].
pub fn mock_bidi_response(tx: &BidirectionalTx) -> Arc<IndexedSignRequest> {
    mock_bidi_response_request(tx.sign_id(), tx.id, tx.source_chain)
}

/// Helper to create a backlog entry with an arbitrary status for bidirectional requests.
pub fn mock_execution_entry(
    tx: &BidirectionalTx,
    chain: Chain,
    status: SignStatus,
) -> BacklogEntry {
    mock_execution_entry_with_timestamp(tx, chain, status, 0)
}

/// Helper to create a backlog entry with a specific timestamp for bidirectional requests.
pub fn mock_execution_entry_with_timestamp(
    tx: &BidirectionalTx,
    chain: Chain,
    status: SignStatus,
    unix_timestamp_indexed: u64,
) -> BacklogEntry {
    let request = if unix_timestamp_indexed == 0 {
        mock_bidi_request(tx.sign_id(), chain)
    } else {
        let mut req = (*mock_bidi_request(tx.sign_id(), chain)).clone();
        req.unix_timestamp_indexed = Some(unix_timestamp_indexed);
        Arc::new(req)
    };

    BacklogEntry::with_status(request, status)
}

/// Builds a checkpoint for a chain with exactly one backlog entry at height 100.
pub fn single_entry_checkpoint(entry: BacklogEntry) -> Checkpoint {
    let mut pending = PendingRequests::new();
    pending.insert(entry.sign_id(), entry);
    pending.set_processed_block(100);
    Checkpoints::snapshot(&pending, Chain::Ethereum)
}
