//! PGO training workload for the deployment binary.
//!
//! The `Dockerfile` builds this example with `-C profile-generate`, runs it,
//! merges the resulting `.profraw` files with `llvm-profdata`, and rebuilds
//! `mpc-node` with `-C profile-use` (see `doc/release-profiles.md`). It runs
//! the CPU-bound work a production node spends its time in — Cait-Sith triple
//! and presignature generation for all participants, derived-key signing,
//! checkpoint CBOR encode/decode plus digest, Keccak/SHA-256 hashing, and
//! Ed25519 signing — with no network, Redis, or chain access, so it can run
//! inside the Docker builder stage. The shipped image does not contain this
//! binary; only the profile data it produces is used.
//!
//! Iteration counts are fixed to keep an instrumented run in the tens of
//! seconds. Keep them representative of production work if the node's hot
//! paths move.

use std::hint::black_box;
use std::sync::Arc;

use cait_sith::{
    KeygenOutput, PresignArguments, PresignOutput, keygen, presign,
    protocol::{Participant, Protocol, run_protocol},
    triples::{self, TriplePub, TripleShare, generate_triple_many},
};
use k256::{ProjectivePoint, Secp256k1, elliptic_curve::ops::MulByGenerator};
use mpc_node::backlog::{BacklogEntry, Checkpoint};
use mpc_primitives::{Chain, IndexedSignRequest, SignArgs, SignId, SignKind};

type TripleGenerationOutputMany = Vec<(TripleShare<Secp256k1>, TriplePub<Secp256k1>)>;
type TripleProtocol = Box<dyn Protocol<Output = TripleGenerationOutputMany>>;
type PresignProtocol = Box<dyn Protocol<Output = PresignOutput<Secp256k1>>>;
type KeygenProtocol = Box<dyn Protocol<Output = KeygenOutput<Secp256k1>>>;
type PresignSetup = (
    Vec<KeygenOutput<Secp256k1>>,
    TriplePub<Secp256k1>,
    Vec<TripleShare<Secp256k1>>,
    TriplePub<Secp256k1>,
    Vec<TripleShare<Secp256k1>>,
);

const PARTICIPANTS: usize = 5;
const THRESHOLD: usize = 3;

fn participants() -> Vec<Participant> {
    (0..PARTICIPANTS as u32).map(Participant::from).collect()
}

fn train_triples() {
    let participants = participants();
    for _ in 0..12 {
        let protocols: Vec<(Participant, TripleProtocol)> = participants
            .iter()
            .map(|&p| {
                (
                    p,
                    Box::new(
                        generate_triple_many::<Secp256k1, 2>(&participants, p, THRESHOLD).unwrap(),
                    ) as TripleProtocol,
                )
            })
            .collect();
        black_box(run_protocol(protocols).unwrap());
    }
}

fn train_presignatures() -> PresignSetup {
    let participants = participants();
    let keygen_protocols: Vec<(Participant, KeygenProtocol)> = participants
        .iter()
        .map(|&p| {
            (
                p,
                Box::new(keygen(&participants, p, THRESHOLD).unwrap()) as KeygenProtocol,
            )
        })
        .collect();
    let mut keygen_outs = run_protocol(keygen_protocols).unwrap();
    keygen_outs.sort_by_key(|(p, _)| *p);
    let keygen_outs: Vec<KeygenOutput<Secp256k1>> =
        keygen_outs.into_iter().map(|(_, out)| out).collect();
    let mut rng = rand::rngs::OsRng;
    let (pub0, shares0) = triples::deal::<Secp256k1>(&mut rng, &participants, THRESHOLD);
    let (pub1, shares1) = triples::deal::<Secp256k1>(&mut rng, &participants, THRESHOLD);
    (keygen_outs, pub0, shares0, pub1, shares1)
}

fn train_presign_loop(
    keygen_outs: &[KeygenOutput<Secp256k1>],
    pub0: &TriplePub<Secp256k1>,
    shares0: &[TripleShare<Secp256k1>],
    pub1: &TriplePub<Secp256k1>,
    shares1: &[TripleShare<Secp256k1>],
) {
    let participants = participants();
    for _ in 0..1500 {
        let protocols: Vec<(Participant, PresignProtocol)> = participants
            .iter()
            .enumerate()
            .map(|(i, &p)| {
                let args = PresignArguments {
                    triple0: (shares0[i].clone(), pub0.clone()),
                    triple1: (shares1[i].clone(), pub1.clone()),
                    keygen_out: keygen_outs[i].clone(),
                    threshold: THRESHOLD,
                };
                (
                    p,
                    Box::new(presign(&participants, p, &participants, p, args).unwrap())
                        as PresignProtocol,
                )
            })
            .collect();
        black_box(run_protocol(protocols).unwrap());
    }
}

fn train_signing() {
    let root_sk = k256::SecretKey::from_slice(&[7u8; 32]).expect("valid secp256k1 secret key");
    let scalars: Vec<k256::Scalar> = (1..=1024u64).map(k256::Scalar::from).collect();
    let mut acc = ProjectivePoint::IDENTITY;
    for i in 0..20_000usize {
        acc += ProjectivePoint::mul_by_generator(&scalars[i & 1023]);
        black_box(acc);
    }
    for i in 0..3000u64 {
        let args = SignArgs {
            entropy: [0x44; 32],
            epsilon: k256::Scalar::from(1u64),
            payload: k256::Scalar::from(i + 1),
            path: "test/path".to_string(),
            key_version: mpc_primitives::LATEST_MPC_KEY_VERSION,
        };
        black_box(mpc_crypto::generate_signature(&root_sk, &args));
    }
}

fn train_checkpoint_cbor() {
    let pending: Vec<BacklogEntry> = (0..512u32)
        .map(|i| {
            let mut id = [0u8; 32];
            id[..4].copy_from_slice(&i.to_be_bytes());
            BacklogEntry::new(Arc::new(IndexedSignRequest::new(
                SignId::new(id),
                SignArgs {
                    entropy: id,
                    epsilon: k256::Scalar::from(1u64),
                    payload: k256::Scalar::from(2u64),
                    path: "test".to_string(),
                    key_version: mpc_primitives::LATEST_MPC_KEY_VERSION,
                },
                Chain::Ethereum,
                0,
                SignKind::Sign,
            )))
        })
        .collect();
    let checkpoint = Checkpoint {
        chain: Chain::Ethereum,
        block_height: 1_000_000,
        pending_requests: pending,
        legacy_digest: None,
    };
    let mut buf = Vec::with_capacity(256 * 1024);
    for _ in 0..1000 {
        buf.clear();
        ciborium::ser::into_writer(&checkpoint, &mut buf).unwrap();
        let decoded: Checkpoint = ciborium::de::from_reader(&buf[..]).unwrap();
        black_box(decoded.digest());
        black_box(&decoded);
    }
}

fn train_hashing_and_ed25519() {
    let buf: Vec<u8> = (0..4096u32).map(|i| (i % 251) as u8).collect();
    for _ in 0..20_000 {
        black_box(alloy::primitives::keccak256(&buf));
        black_box(near_primitives::hash::CryptoHash::hash_bytes(&buf));
    }
    let ed_sk = near_crypto::SecretKey::from_seed(near_crypto::KeyType::ED25519, "pgo-trainer");
    for _ in 0..5000 {
        black_box(ed_sk.sign(&buf[..64]));
    }
}

// The `mpc-node` library links the NEAR contract crate, whose host
// functions exist only in the NEAR wasm runtime. The node binary drops
// those code paths at link time because nothing it calls reaches them;
// this example's roots retain a few, so stub the symbols here to link.
// The trainer never calls contract code — any accidental call aborts
// loudly instead of silently corrupting training data.
macro_rules! near_host_stub {
    ($name:ident) => {
        #[unsafe(no_mangle)]
        pub extern "C" fn $name() {
            unimplemented!("NEAR host function called from PGO trainer")
        }
    };
}

near_host_stub!(account_balance);
near_host_stub!(account_locked_balance);
near_host_stub!(alt_bn128_g1_multiexp);
near_host_stub!(alt_bn128_g1_sum);
near_host_stub!(alt_bn128_pairing_check);
near_host_stub!(attached_deposit);
near_host_stub!(block_index);
near_host_stub!(block_height);
near_host_stub!(block_timestamp);
near_host_stub!(bls12381_g1_multiexp);
near_host_stub!(bls12381_g2_multiexp);
near_host_stub!(bls12381_map_fp2_to_g2);
near_host_stub!(bls12381_map_fp_to_g1);
near_host_stub!(bls12381_p1_decompress);
near_host_stub!(bls12381_p1_sum);
near_host_stub!(bls12381_p2_decompress);
near_host_stub!(bls12381_p2_sum);
near_host_stub!(bls12381_pairing_check);
near_host_stub!(chain_id);
near_host_stub!(current_account_id);
near_host_stub!(current_contract_code);
near_host_stub!(ecrecover);
near_host_stub!(ed25519_verify);
near_host_stub!(epoch_height);
near_host_stub!(input);
near_host_stub!(log_utf16);
near_host_stub!(log_utf8);
near_host_stub!(ml_dsa_verify);
near_host_stub!(p256_verify);
near_host_stub!(panic_utf8);
near_host_stub!(predecessor_account_id);
near_host_stub!(prepaid_gas);
near_host_stub!(promise_and);
near_host_stub!(promise_batch_action_add_gas_key_with_full_access);
near_host_stub!(promise_batch_action_add_gas_key_with_function_call);
near_host_stub!(promise_batch_action_add_key_with_full_access);
near_host_stub!(promise_batch_action_add_key_with_function_call);
near_host_stub!(promise_batch_action_create_account);
near_host_stub!(promise_batch_action_delete_account);
near_host_stub!(promise_batch_action_delete_key);
near_host_stub!(promise_batch_action_deploy_contract);
near_host_stub!(promise_batch_action_deploy_global_contract);
near_host_stub!(promise_batch_action_deploy_global_contract_by_account_id);
near_host_stub!(promise_batch_action_function_call);
near_host_stub!(promise_batch_action_function_call_weight);
near_host_stub!(promise_batch_action_stake);
near_host_stub!(promise_batch_action_state_init);
near_host_stub!(promise_batch_action_state_init_by_account_id);
near_host_stub!(promise_batch_action_transfer);
near_host_stub!(promise_batch_action_transfer_to_gas_key);
near_host_stub!(promise_batch_action_universal_state_init);
near_host_stub!(promise_batch_action_use_global_contract);
near_host_stub!(promise_batch_action_use_global_contract_by_account_id);
near_host_stub!(promise_batch_create);
near_host_stub!(promise_batch_then);
near_host_stub!(promise_create);
near_host_stub!(promise_result);
near_host_stub!(promise_results_count);
near_host_stub!(promise_return);
near_host_stub!(promise_set_refund_to);
near_host_stub!(promise_then);
near_host_stub!(promise_yield_create);
near_host_stub!(promise_yield_create_with_id);
near_host_stub!(promise_yield_resume);
near_host_stub!(promise_yield_resume_with_yield_id);
near_host_stub!(random_seed);
near_host_stub!(read_register);
near_host_stub!(refund_to_account_id);
near_host_stub!(register_len);
near_host_stub!(set_state_init_data_entry);
near_host_stub!(signer_account_id);
near_host_stub!(signer_account_pk);
near_host_stub!(storage_has_key);
near_host_stub!(storage_read);
near_host_stub!(storage_remove);
near_host_stub!(storage_usage);
near_host_stub!(storage_write);
near_host_stub!(universal_state_init_to_account_id);
near_host_stub!(used_gas);
near_host_stub!(validator_stake);
near_host_stub!(validator_total_stake);
near_host_stub!(value_return);

fn main() {
    train_triples();
    println!("trained triples");
    let (keygen_outs, pub0, shares0, pub1, shares1) = train_presignatures();
    train_presign_loop(&keygen_outs, &pub0, &shares0, &pub1, &shares1);
    println!("trained presignatures");
    train_signing();
    println!("trained signing");
    train_checkpoint_cbor();
    println!("trained checkpoint cbor");
    train_hashing_and_ed25519();
    println!("trained hashing/ed25519");
}
