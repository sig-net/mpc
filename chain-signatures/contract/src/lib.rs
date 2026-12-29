pub mod config;
pub mod errors;
mod migration;
pub mod primitives;
pub mod state;
pub mod update;
pub mod utils;

use errors::{
    CheckpointError, ConversionError, InitError, InvalidParameters, InvalidState, JoinError,
    PublicKeyError, RespondError, SignError, VoteError,
};
use k256::Scalar;
use k256::elliptic_curve::sec1::ToEncodedPoint;
use mpc_crypto::{
    KeyPurpose, ScalarExt as _, derive_epsilon, derive_key, kdf::check_ec_signature,
    near_public_key_to_affine_point,
};
use mpc_primitives::{CheckpointDigest, SettledCheckpoint};
use near_sdk::env::panic_str;
use near_sdk::json_types::U128;
use near_sdk::store::{IterableMap, LookupMap};
use near_sdk::{
    AccountId, CryptoHash, Gas, GasWeight, NearToken, Promise, PromiseError, PublicKey, env, log,
    near,
};
use primitives::{
    CandidateEntry, CandidateInfo, Candidates, CheckpointReset, CheckpointVotes,
    InternalSignRequest, Participants, PendingRequest, PkVotes, Read, ReshareProposal,
    ReshareVotes, SignPoll, SignRequest, StorageKey, ThresholdVotes, View, YieldIndex,
};
use signet_primitives::{Chain, KeyVersion, SignId, Signature};
use std::collections::{BTreeMap, BTreeSet, HashSet};

use crate::config::ProtocolConfig;
use crate::errors::Error;
use crate::update::{ProposeUpdateArgs, ProposedUpdates, UpdateId};
use crate::utils::compute_threshold;

pub use state::{
    InitializingContractState, InitializingContractStateView, ProtocolContractState,
    ProtocolContractStateView, ResharingContractState, RunningContractState,
    RunningContractStateView,
};

const GAS_FOR_SIGN_CALL: Gas = Gas::from_tgas(50);

// Register used to receive data id from `promise_await_data`.
const DATA_ID_REGISTER: u64 = 0;

// Prepaid gas for a `clear_state_on_finish` call
const CLEAR_STATE_ON_FINISH_CALL_GAS: Gas = Gas::from_tgas(20);

// Prepaid gas for a `return_signature_on_finish` call
const RETURN_SIGNATURE_ON_FINISH_CALL_GAS: Gas = Gas::from_tgas(10);

// Prepaid gas for a `update_config` call
const UPDATE_CONFIG_GAS: Gas = Gas::from_tgas(5);

// Maximum number of concurrent requests
const MAX_CONCURRENT_REQUESTS: u32 = 128;

/// Maximum accepted byte length for a candidate node URL.
pub const MAX_JOIN_URL_LEN: usize = 2048;

/// Fixed anti-spam deposit required to join as a candidate.
pub const REQUIRED_JOIN_DEPOSIT: NearToken = NearToken::from_near(1);

#[near(contract_state)]
#[derive(Debug)]
pub struct MpcContract {
    protocol_state: ProtocolContractState,
    pending_requests: IterableMap<SignId, PendingRequest>,
    proposed_updates: ProposedUpdates,
    config: ProtocolConfig,
    latest_checkpoints: IterableMap<Chain, CheckpointDigest>,
    checkpoint_votes: CheckpointVotes,
}

impl Default for MpcContract {
    fn default() -> Self {
        env::panic_str("Calling default not allowed.");
    }
}

// User contract API
#[near]
impl MpcContract {
    /// To avoid overloading the network with too many requests,
    /// we ask for a small deposit for each signature request.
    /// The fee changes based on how busy the network is.
    #[handle_result]
    #[payable]
    pub fn sign(&mut self, request: SignRequest) -> Result<near_sdk::Promise, Error> {
        let SignRequest {
            payload: payload_bytes,
            path,
            key_version,
        } = request;
        // It's important we fail here because the MPC nodes will fail in an identical way.
        // This allows users to get the error message
        let payload = Scalar::from_bytes(payload_bytes).ok_or(
            InvalidParameters::MalformedPayload
                .message("Payload hash cannot be convereted to Scalar"),
        )?;
        // Check deposit
        let deposit = env::attached_deposit();
        let required_deposit: u128 = self.experimental_signature_deposit().into();
        if deposit.as_yoctonear() < required_deposit {
            return Err(InvalidParameters::InsufficientDeposit.message(format!(
                "Attached {}, Required {}",
                deposit.as_yoctonear(),
                required_deposit,
            )));
        }
        // Make sure sign call will not run out of gas doing yield/resume logic
        if env::prepaid_gas() < GAS_FOR_SIGN_CALL {
            return Err(InvalidParameters::InsufficientGas.message(format!(
                "Provided: {}, required: {}",
                env::prepaid_gas(),
                GAS_FOR_SIGN_CALL
            )));
        }

        if self.pending_requests() >= MAX_CONCURRENT_REQUESTS {
            return Err(SignError::RequestLimitExceeded.into());
        }
        let predecessor = env::predecessor_account_id();
        let sign_id = SignId::from_parts(predecessor.as_str(), &payload_bytes, &path, key_version);
        if self.contains_request(&sign_id) {
            return Err(SignError::RequestCollision.into());
        }

        log!(
            "sign: predecessor={predecessor}, payload={payload:?}, path={path:?}, key_version={key_version}",
        );
        let entropy = near_sdk::env::random_seed_array();
        env::log_str(&serde_json::to_string(&entropy).unwrap());
        let epsilon = derive_epsilon(
            request.key_version,
            Chain::NEAR,
            KeyPurpose::Plain {
                sender: predecessor.as_str(),
                path: &path,
            },
        )?;

        // lock the request such that it can't be submitted again until released either by erroring out
        // or by finishing the request when the signature is submitted.
        self.lock_request(sign_id, payload, epsilon);

        let request = InternalSignRequest {
            id: sign_id,
            requester: predecessor,
            deposit,
            required_deposit: NearToken::from_yoctonear(required_deposit),
        };
        Ok(Self::ext(env::current_account_id()).sign_helper(request))
    }

    /// This is the root public key combined from all the public keys of the participants.
    #[handle_result]
    pub fn public_key(&self) -> Result<PublicKey, Error> {
        match self.state_ref() {
            ProtocolContractState::Running(state) => Ok(state.public_key.clone()),
            ProtocolContractState::Resharing(state) => Ok(state.public_key.clone()),
            _ => Err(InvalidState::ProtocolStateNotRunningOrResharing.into()),
        }
    }

    /// This is the derived public key of the caller given path and predecessor
    /// if predecessor is not provided, it will be the caller of the contract
    #[handle_result]
    pub fn derived_public_key(
        &self,
        key_version: KeyVersion,
        path: String,
        predecessor: Option<AccountId>,
    ) -> Result<PublicKey, Error> {
        let predecessor = predecessor.unwrap_or_else(env::predecessor_account_id);
        let epsilon = derive_epsilon(
            key_version,
            Chain::NEAR,
            KeyPurpose::Plain {
                sender: predecessor.as_str(),
                path: &path,
            },
        )?;
        let derived_public_key =
            derive_key(near_public_key_to_affine_point(self.public_key()?), epsilon);
        let encoded_point = derived_public_key.to_encoded_point(false);
        let slice: &[u8] = &encoded_point.as_bytes()[1..65];
        let mut data: Vec<u8> = vec![near_sdk::CurveType::SECP256K1 as u8];
        data.extend(slice.to_vec());
        PublicKey::try_from(data).map_err(|_| PublicKeyError::DerivedKeyConversionFailed.into())
    }

    /// This experimental function calculates the fee for a signature request.
    /// The fee is volatile and depends on the number of pending requests.
    /// If used on a client side, it can give outdated results.
    pub fn experimental_signature_deposit(&self) -> U128 {
        if cfg!(feature = "bench") {
            return U128(1);
        }
        match self.system_load() {
            0..=25 => U128(1),
            26..=50 => U128(NearToken::from_millinear(50).as_yoctonear()),
            51..=75 => U128(NearToken::from_millinear(500).as_yoctonear()),
            76..=100 => U128(NearToken::from_near(1).as_yoctonear()),
            _ => U128(NearToken::from_near(1).as_yoctonear()),
        }
    }
}

// Node API
#[near]
impl MpcContract {
    #[handle_result]
    pub fn respond(&mut self, sign_id: SignId, signature: Signature) -> Result<(), Error> {
        let protocol_state = self.mutable_state();
        if !matches!(protocol_state, ProtocolContractState::Running(_)) {
            return Err(InvalidState::ProtocolStateNotRunning.into());
        }

        let signer = env::signer_account_id();
        log!(
            "respond: signer={}, sign_id={:?} big_r={:?} s={:?}",
            &signer,
            &sign_id,
            &signature.big_r,
            &signature.s
        );

        let Some(PendingRequest {
            payload,
            epsilon,
            index: Some(index),
        }) = self.get_request(&sign_id)
        else {
            return Err(InvalidParameters::RequestNotFound.into());
        };

        // generate the expected public key
        let pk = self.public_key()?;
        let expected_public_key = derive_key(near_public_key_to_affine_point(pk), *epsilon);

        // Check the signature is correct
        if check_ec_signature(
            &expected_public_key,
            &signature.big_r,
            &signature.s,
            *payload,
            signature.recovery_id,
        )
        .is_err()
        {
            return Err(RespondError::InvalidSignature.into());
        }

        env::promise_yield_resume(&index.data_id, serde_json::to_vec(&signature).unwrap());
        Ok(())
    }

    #[payable]
    #[handle_result]
    pub fn join(
        &mut self,
        url: String,
        cipher_pk: primitives::hpke::PublicKey,
        sign_pk: PublicKey,
    ) -> Result<(), Error> {
        let url_len = url.len();
        if url_len > MAX_JOIN_URL_LEN {
            return Err(JoinError::UrlTooLong.message(format!(
                "Provided {}, maximum {}",
                url_len, MAX_JOIN_URL_LEN,
            )));
        }
        let deposit = env::attached_deposit();
        if deposit < REQUIRED_JOIN_DEPOSIT {
            return Err(InvalidParameters::InsufficientDeposit.message(format!(
                "Attached {}, Required {}",
                deposit.as_yoctonear(),
                REQUIRED_JOIN_DEPOSIT.as_yoctonear(),
            )));
        }

        log!(
            "join: signer={}, url={}, cipher_pk={:?}, sign_pk={:?}",
            env::signer_account_id(),
            url,
            cipher_pk,
            sign_pk
        );
        let protocol_state = self.mutable_state();
        match protocol_state {
            ProtocolContractState::Running(RunningContractState {
                participants,
                candidates,
                ..
            }) => {
                let signer_account_id = env::signer_account_id();
                if participants.contains_key(&signer_account_id) {
                    return Err(JoinError::JoinAlreadyParticipant.into());
                }
                if let Some(diff) = deposit.checked_sub(REQUIRED_JOIN_DEPOSIT)
                    && diff > NearToken::from_yoctonear(0)
                {
                    Promise::new(signer_account_id.clone())
                        .transfer(diff)
                        .detach();
                }
                candidates.insert(
                    signer_account_id.clone(),
                    CandidateInfo {
                        account_id: signer_account_id,
                        url,
                        cipher_pk,
                        sign_pk,
                    },
                );
                Ok(())
            }
            _ => Err(InvalidState::ProtocolStateNotRunning.into()),
        }
    }

    #[handle_result]
    pub fn remove_candidacy(&mut self) -> Result<(), Error> {
        log!("remove_candidacy: signer={}", env::signer_account_id());
        let protocol_state = self.mutable_state();

        match protocol_state {
            ProtocolContractState::Running(RunningContractState {
                candidates,
                reshare_votes,
                ..
            }) => {
                let signer_account_id = env::signer_account_id();
                if candidates.get(&signer_account_id).is_none() {
                    return Err(JoinError::RevokeNotCandidate.into());
                }

                // cleanup proposals that include this candidate in joins
                reshare_votes
                    .votes
                    .retain(|_, proposal| !proposal.joins.contains(&signer_account_id));

                // remove from candidates
                candidates.remove(&signer_account_id);

                Ok(())
            }
            _ => Err(InvalidState::ProtocolStateNotRunning.into()),
        }
    }

    #[handle_result]
    pub fn vote_reshare(
        &mut self,
        joins: Vec<AccountId>,
        kicks: Vec<AccountId>,
    ) -> Result<bool, Error> {
        log!(
            "vote_reshare: signer={}, joins={:?}, kicks={:?}",
            env::signer_account_id(),
            joins,
            kicks
        );
        let voter = self.voter()?;
        let protocol_state = self.mutable_state();
        match protocol_state {
            ProtocolContractState::Running(RunningContractState {
                epoch,
                participants,
                threshold,
                public_key,
                candidates,
                reshare_votes,
                ..
            }) => {
                // If both joins and kicks are empty, retract the voter's active proposal
                if joins.is_empty() && kicks.is_empty() {
                    reshare_votes.remove(&voter);
                    return Ok(false);
                }

                let joins: BTreeSet<AccountId> = joins.into_iter().collect();
                let kicks: BTreeSet<AccountId> = kicks.into_iter().collect();

                // 1. Disjointness check
                if !joins.is_disjoint(&kicks) {
                    return Err(VoteError::BatchOverlapping.into());
                }

                // 2. Validate kicks
                for kick in &kicks {
                    if !participants.contains_key(kick) {
                        return Err(VoteError::KickNotParticipant.into());
                    }
                }

                // 3. Validate joins
                for join in &joins {
                    if participants.contains_key(join) {
                        return Err(JoinError::JoinAlreadyParticipant.into());
                    }
                    if !candidates.contains_key(join) {
                        return Err(VoteError::JoinNotCandidate.into());
                    }
                }

                // 4. Validate cohort size & threshold invariants
                if participants.len().saturating_sub(kicks.len()) < *threshold {
                    return Err(VoteError::ParticipantsBelowThreshold.into());
                }

                let new_count = (participants.len() - kicks.len()) + joins.len();
                const MIN_PARTICIPANTS: usize = 2;
                if new_count < MIN_PARTICIPANTS {
                    return Err(VoteError::ParticipantsBelowMinimum.into());
                }

                let proposal = ReshareProposal { joins, kicks };

                let tally = reshare_votes.vote(proposal.clone(), voter);
                if tally >= *threshold {
                    let mut new_participants = participants.clone();
                    for kick in &proposal.kicks {
                        new_participants.remove(kick);
                    }
                    for join in &proposal.joins {
                        let candidate_info =
                            candidates.get(join).ok_or(VoteError::JoinNotCandidate)?;
                        new_participants.insert(join.clone(), candidate_info.clone().into());
                    }

                    candidates.clear();
                    *protocol_state = ProtocolContractState::Resharing(ResharingContractState {
                        old_epoch: *epoch,
                        old_participants: participants.clone(),
                        threshold: *threshold,
                        new_threshold: compute_threshold(new_participants.len()),
                        new_participants,
                        public_key: public_key.clone(),
                        finished_votes: HashSet::new(),
                        cancel_votes: HashSet::new(),
                    });
                    Ok(true)
                } else {
                    Ok(false)
                }
            }
            _ => Err(InvalidState::UnexpectedProtocolState.message(protocol_state.name())),
        }
    }

    #[handle_result]
    pub fn vote_join(&mut self, candidate: AccountId) -> Result<bool, Error> {
        log!(
            "vote_join: signer={}, candidate={}",
            env::signer_account_id(),
            candidate
        );
        self.vote_reshare(vec![candidate], vec![])
    }

    #[handle_result]
    pub fn vote_leave(&mut self, kick: AccountId) -> Result<bool, Error> {
        log!(
            "vote_leave: signer={}, kick={}",
            env::signer_account_id(),
            kick
        );
        self.vote_reshare(vec![], vec![kick])
    }

    /// Vote to change the running threshold without otherwise modifying the
    /// participant set. Each participant backs at most one proposed threshold
    /// at a time (casting a new vote removes any prior vote). The first
    /// proposed threshold to reach the current `threshold` triggers a resharing
    /// whose `new_threshold` is the proposed value. Voting for the same
    /// threshold as the current one in the network will remove a prior vote.
    #[handle_result]
    pub fn vote_threshold(&mut self, new_threshold: usize) -> Result<bool, Error> {
        log!(
            "vote_threshold: signer={}, new_threshold={}",
            env::signer_account_id(),
            new_threshold
        );
        let voter = self.voter()?;
        let protocol_state = self.mutable_state();
        match protocol_state {
            ProtocolContractState::Running(RunningContractState {
                epoch,
                participants,
                threshold,
                public_key,
                candidates,
                threshold_votes,
                ..
            }) => {
                // same threshold removes prior vote
                if new_threshold == *threshold {
                    threshold_votes.remove(&voter);
                    return Ok(false);
                }

                let participants_len = participants.len();
                let min_threshold = compute_threshold(participants_len);
                let max_threshold = participants_len.saturating_sub(1);
                if new_threshold < min_threshold || new_threshold > max_threshold {
                    return Err(VoteError::ThresholdOutOfRange.into());
                }
                if threshold_votes.vote(new_threshold, voter) >= *threshold {
                    // Same participants, different threshold; the resharing
                    // protocol re-shares the key with a new threshold.
                    candidates.clear();
                    *protocol_state = ProtocolContractState::Resharing(ResharingContractState {
                        old_epoch: *epoch,
                        old_participants: participants.clone(),
                        threshold: *threshold,
                        new_threshold,
                        new_participants: participants.clone(),
                        public_key: public_key.clone(),
                        finished_votes: HashSet::new(),
                        cancel_votes: HashSet::new(),
                    });
                    Ok(true)
                } else {
                    Ok(false)
                }
            }
            _ => Err(InvalidState::UnexpectedProtocolState.message(protocol_state.name())),
        }
    }

    #[handle_result]
    pub fn vote_pk(&mut self, public_key: PublicKey) -> Result<bool, Error> {
        log!(
            "vote_pk: signer={}, public_key={:?}",
            env::signer_account_id(),
            public_key
        );
        let voter = self.voter()?;
        let protocol_state = self.mutable_state();
        match protocol_state {
            ProtocolContractState::Initializing(InitializingContractState {
                candidates,
                threshold,
                pk_votes,
            }) => {
                let voted = pk_votes.entry(public_key.clone());
                voted.insert(voter);
                if voted.len() >= *threshold {
                    let participants = Participants::from(&*candidates);
                    candidates.clear();
                    *protocol_state = ProtocolContractState::Running(RunningContractState {
                        epoch: 0,
                        participants,
                        threshold: *threshold,
                        public_key,
                        candidates: Candidates::new(),
                        threshold_votes: ThresholdVotes::new(),
                        reshare_votes: ReshareVotes::new(),
                    });
                    Ok(true)
                } else {
                    Ok(false)
                }
            }
            ProtocolContractState::Running(state) if state.public_key == public_key => Ok(true),
            ProtocolContractState::Resharing(state) if state.public_key == public_key => Ok(true),
            _ => Err(InvalidState::UnexpectedProtocolState.message(protocol_state.name())),
        }
    }

    #[handle_result]
    pub fn vote_reshared(&mut self, epoch: u64) -> Result<bool, Error> {
        log!(
            "vote_reshared: signer={}, epoch={}",
            env::signer_account_id(),
            epoch
        );
        let voter = self.voter()?;
        let protocol_state = self.mutable_state();
        match protocol_state {
            ProtocolContractState::Resharing(ResharingContractState {
                old_epoch,
                new_participants,
                threshold,
                new_threshold,
                public_key,
                finished_votes,
                ..
            }) => {
                if *old_epoch + 1 != epoch {
                    return Err(InvalidState::EpochMismatch.into());
                }
                finished_votes.insert(voter);
                // Completion is attested by the old participants, so it is gated by
                // the old threshold. The reshared key adopts the new threshold.
                if finished_votes.len() >= *threshold {
                    *protocol_state = ProtocolContractState::Running(RunningContractState {
                        epoch: *old_epoch + 1,
                        participants: new_participants.clone(),
                        threshold: *new_threshold,
                        public_key: public_key.clone(),
                        candidates: Candidates::new(),
                        threshold_votes: ThresholdVotes::new(),
                        reshare_votes: ReshareVotes::new(),
                    });
                    self.drop_non_member_checkpoint_votes();
                    Ok(true)
                } else {
                    Ok(false)
                }
            }
            ProtocolContractState::Running(state) => {
                if state.epoch == epoch {
                    Ok(true)
                } else {
                    Err(InvalidState::UnexpectedProtocolState.message("Running: invalid epoch"))
                }
            }
            _ => Err(InvalidState::UnexpectedProtocolState.message(protocol_state.name())),
        }
    }

    #[handle_result]
    pub fn vote_cancel_resharing(&mut self) -> Result<bool, Error> {
        let voter = self.voter()?;
        log!("vote_cancel_resharing: signer={voter:?}");
        let protocol_state = self.mutable_state();
        match protocol_state {
            ProtocolContractState::Resharing(ResharingContractState {
                old_epoch,
                old_participants,
                threshold,
                public_key,
                cancel_votes,
                ..
            }) => {
                cancel_votes.insert(voter);
                if cancel_votes.len() >= *threshold {
                    *protocol_state = ProtocolContractState::Running(RunningContractState {
                        epoch: *old_epoch,
                        participants: old_participants.clone(),
                        threshold: *threshold,
                        public_key: public_key.clone(),
                        candidates: Candidates::new(),
                        threshold_votes: ThresholdVotes::new(),
                        reshare_votes: ReshareVotes::new(),
                    });
                    Ok(true)
                } else {
                    Ok(false)
                }
            }
            _ => Err(InvalidState::UnexpectedProtocolState.message(protocol_state.name())),
        }
    }

    /// Propose an update to the contract. [`Update`] are all the possible updates that can be proposed.
    ///
    /// returns Some(id) if the proposal was successful, None otherwise
    #[payable]
    #[handle_result]
    pub fn propose_update(
        &mut self,
        #[serializer(borsh)] args: ProposeUpdateArgs,
    ) -> Result<UpdateId, Error> {
        // Only voters can propose updates:
        let proposer = self.voter()?;

        let attached = env::attached_deposit();
        let required = ProposedUpdates::required_deposit(&args.code, &args.config);
        if attached < required {
            return Err(InvalidParameters::InsufficientDeposit.message(format!(
                "Attached {}, Required {}",
                attached.as_yoctonear(),
                required.as_yoctonear(),
            )));
        }

        let Some(id) = self.proposed_updates().propose(args.code, args.config) else {
            return Err(ConversionError::DataConversion
                .message("Cannot propose update due to incorrect parameters."));
        };

        // Refund the difference if the propser attached more than required.
        if let Some(diff) = attached.checked_sub(required)
            && diff > NearToken::from_yoctonear(0)
        {
            Promise::new(proposer).transfer(diff).detach();
        }

        Ok(id)
    }

    /// Vote for a proposed update given the [`UpdateId`] of the update.
    ///
    /// Returns Ok(true) if the amount of voters surpassed the threshold and the update was executed.
    /// Returns Ok(false) if the amount of voters did not surpass the threshold. Returns Err if the update
    /// was not found or if the voter is not a participant in the protocol.
    #[handle_result]
    pub fn vote_update(&mut self, id: UpdateId) -> Result<bool, Error> {
        log!(
            "vote_update: signer={}, id={:?}",
            env::signer_account_id(),
            id,
        );
        let threshold = self.threshold()?;
        let voter = self.voter()?;
        let Some(votes) = self.proposed_updates.vote(&id, voter) else {
            return Err(InvalidParameters::UpdateNotFound.into());
        };
        // Only current members' votes count.
        let vote_count = votes
            .iter()
            .filter(|account| self.protocol_state.is_voter(account))
            .count();

        // Not enough votes, wait for more.
        if vote_count < threshold {
            return Ok(false);
        }

        let Some(_promise) = self.proposed_updates().do_update(&id, UPDATE_CONFIG_GAS) else {
            return Err(InvalidParameters::UpdateNotFound.into());
        };

        Ok(true)
    }
}

// Contract developer helper API
#[near]
impl MpcContract {
    #[handle_result]
    #[init]
    pub fn init(
        threshold: usize,
        candidates: BTreeMap<AccountId, CandidateInfo>,
        config: Option<ProtocolConfig>,
    ) -> Result<Self, Error> {
        log!(
            "init: signer={}, threshold={}, candidates={}, config={:?}",
            env::signer_account_id(),
            threshold,
            serde_json::to_string(&candidates).unwrap(),
            config,
        );

        if threshold > candidates.len() {
            return Err(InitError::ThresholdTooHigh.into());
        }

        let mut stored_candidates = Candidates::new();
        for (account_id, info) in candidates {
            stored_candidates.insert(account_id, info);
        }

        Ok(Self {
            protocol_state: ProtocolContractState::Initializing(InitializingContractState {
                candidates: stored_candidates,
                threshold,
                pk_votes: PkVotes::new(),
            }),
            pending_requests: IterableMap::new(StorageKey::PendingRequests),
            proposed_updates: ProposedUpdates::default(),
            config: config.unwrap_or_default(),
            latest_checkpoints: IterableMap::new(StorageKey::LatestCheckpointDigests),
            checkpoint_votes: CheckpointVotes::new(),
        })
    }

    // This function can be used to transfer the MPC network to a new contract.
    #[private]
    #[init]
    #[handle_result]
    pub fn init_running(
        epoch: u64,
        participants: Participants,
        threshold: usize,
        public_key: PublicKey,
        config: Option<ProtocolConfig>,
        checkpoints: Option<BTreeMap<Chain, CheckpointDigest>>,
    ) -> Result<Self, Error> {
        log!(
            "init_running: signer={}, epoch={}, participants={}, threshold={}, public_key={:?}, config={:?}, checkpoints={:?}",
            env::signer_account_id(),
            epoch,
            serde_json::to_string(&participants).unwrap(),
            threshold,
            public_key,
            config,
            checkpoints,
        );

        if threshold > participants.len() {
            return Err(InitError::ThresholdTooHigh.into());
        }

        let mut latest_checkpoints = IterableMap::new(StorageKey::LatestCheckpointDigests);
        if let Some(checkpoints) = checkpoints {
            for (chain, checkpoint) in checkpoints {
                latest_checkpoints.insert(chain, checkpoint);
            }
        }

        Ok(Self {
            protocol_state: ProtocolContractState::Running(RunningContractState {
                epoch,
                participants,
                threshold,
                public_key,
                candidates: Candidates::new(),
                threshold_votes: ThresholdVotes::new(),
                reshare_votes: ReshareVotes::new(),
            }),
            pending_requests: IterableMap::new(StorageKey::PendingRequests),
            proposed_updates: ProposedUpdates::default(),
            config: config.unwrap_or_default(),
            latest_checkpoints,
            checkpoint_votes: CheckpointVotes::new(),
        })
    }

    /// This will be called internally by the contract to migrate the state when a new contract
    /// is deployed. This function should be changed every time state is changed to do the proper
    /// migrate flow.
    ///
    /// If nothing is changed, then this function will just return the current state. If it fails
    /// to read the state, then it will return an error.
    #[private]
    #[init(ignore_state)]
    #[handle_result]
    pub fn migrate() -> Result<Self, Error> {
        let state_bytes =
            env::storage_read(b"STATE").ok_or(InvalidState::ContractStateIsMissing)?;
        let mut contract = migration::migrate(&state_bytes)?;
        // State from before reshares dropped removed nodes' checkpoint votes can still hold some.
        contract.drop_non_member_checkpoint_votes();
        migration::retire_hydration_checkpoint(&mut contract.latest_checkpoints);
        Ok(contract)
    }

    pub fn state(&self) -> ProtocolContractStateView {
        match self.state_ref() {
            ProtocolContractState::NotInitialized => ProtocolContractStateView::NotInitialized,
            ProtocolContractState::Initializing(state) => {
                ProtocolContractStateView::Initializing(state.into())
            }
            ProtocolContractState::Running(state) => {
                ProtocolContractStateView::Running(state.into())
            }
            ProtocolContractState::Resharing(state) => {
                ProtocolContractStateView::Resharing(state.clone())
            }
        }
    }

    pub fn config(&self) -> &ProtocolConfig {
        &self.config
    }

    /// The settled checkpoint and the chain's reset count, `None` until something has settled.
    pub fn latest_checkpoint(&self, chain: Chain) -> Option<SettledCheckpoint> {
        let checkpoint = self.latest_checkpoints().get(&chain)?;
        Some(SettledCheckpoint::new(reset_count(chain), *checkpoint))
    }

    /// Returns information and admission votes for a running candidate.
    pub fn candidate_info(&self, account_id: AccountId) -> Option<CandidateEntry> {
        match self.state_ref() {
            ProtocolContractState::Running(state) => {
                state.candidates.get(&account_id).cloned().map(|info| {
                    let join_votes = state
                        .reshare_votes
                        .votes
                        .iter()
                        .filter(|(_, proposal)| proposal.joins.contains(&account_id))
                        .map(|(voter, _)| voter.clone())
                        .collect();
                    CandidateEntry { info, join_votes }
                })
            }
            _ => None,
        }
    }

    pub fn read(&self, reads: Vec<Read>) -> Vec<View> {
        let mut views = Vec::with_capacity(reads.len());

        for read in reads {
            let view = match read {
                Read::State => View::State(Box::new(self.state())),
                Read::Config => View::Config(self.config().clone()),
                Read::Checkpoints => View::Checkpoints(
                    Chain::iter()
                        .into_iter()
                        .filter_map(|chain| self.latest_checkpoint(chain).map(|cp| (chain, cp)))
                        .collect(),
                ),
            };
            views.push(view);
        }

        views
    }

    /// Vote for a checkpoint digest.
    ///
    /// Checkpoints are ordered by `(chain, height)`. The latest checkpoint is
    /// advanced only after votes from at least the protocol threshold of
    /// participants have been collected.
    ///
    /// The submitted checkpoint is handled as follows:
    ///
    /// - If the contract already has a checkpoint at a greater height, the
    ///   request is rejected with [`CheckpointError::CheckpointBehind`]. No
    ///   vote is recorded or removed.
    /// - If the contract already has a checkpoint at the same height with the
    ///   same digest, the request is an idempotent no-op. No vote is recorded
    ///   or removed.
    /// - If the contract already has a checkpoint at the same height with a
    ///   different digest, the request is rejected as conflicting.
    /// - If the submitted height is greater than the current checkpoint, the
    ///   caller votes for the submitted digest. Competing digests at the same
    ///   unfinalized height may retain overlapping voters.
    /// - If the resulting vote count is below the threshold, the vote remains
    ///   stored and the latest checkpoint is unchanged.
    /// - If the resulting vote count reaches the threshold, the submitted
    ///   checkpoint becomes the latest checkpoint. Votes for that chain at
    ///   this height or any lower height are removed; votes for higher heights
    ///   are retained.
    ///
    /// The return value is `Ok(true)` when the submitted checkpoint is already
    /// settled at the same height or becomes settled during this call. It is
    /// `Ok(false)` when the vote was recorded but more votes are still
    /// required.
    ///
    /// Returns an error if the protocol is not running, the caller is not an
    /// eligible participant, the vote's reset count is not the chain's, the
    /// submitted checkpoint is behind the latest checkpoint, or the caller
    /// submits a different digest for an already finalized height.
    #[handle_result]
    pub fn vote_checkpoint(&mut self, checkpoint: SettledCheckpoint) -> Result<bool, Error> {
        let voter = self.voter()?;
        let threshold = match self.state_ref() {
            ProtocolContractState::Running(state) => state.threshold,
            _ => return Err(InvalidState::ProtocolStateNotRunning.into()),
        };
        let SettledCheckpoint { checkpoint, resets } = checkpoint;
        // A vote from before a reset must not settle what the reset replaced.
        if resets != reset_count(checkpoint.chain) {
            return Err(CheckpointError::ResetCountMismatch.into());
        }

        if let Some(existing) = self.latest_checkpoints().get(&checkpoint.chain) {
            if existing.height > checkpoint.height {
                // checkpoint is behind, reject.
                return Err(CheckpointError::CheckpointBehind.into());
            }
            if existing.height == checkpoint.height {
                if existing.digest == checkpoint.digest {
                    // checkpoint is already settled, no-op.
                    return Ok(true);
                }
                return Err(CheckpointError::ConflictingCheckpoint.into());
            }
        }

        let vote_count = {
            let voters = self.checkpoint_votes.entry(checkpoint);
            voters.insert(voter);
            voters.len()
        };

        if vote_count < threshold {
            return Ok(false);
        }
        self.insert_checkpoint(checkpoint);

        // Remove stale votes where candidate checkpoint is less than or equal to
        // this voted in consensus checkpoint.
        self.checkpoint_votes_mut().votes.retain(|candidate, _| {
            candidate.chain != checkpoint.chain || candidate.height > checkpoint.height
        });
        Ok(true)
    }

    pub fn checkpoint_votes(&self, chain: Chain) -> Vec<(CheckpointDigest, usize)> {
        let votes = &self.checkpoint_votes;

        votes
            .votes
            .iter()
            .filter(|(checkpoint, _)| checkpoint.chain == chain)
            .map(|(checkpoint, voters)| (*checkpoint, voters.len()))
            .collect()
    }

    pub fn system_load(&self) -> u32 {
        let pending_requests = self.pending_requests();
        ((pending_requests as f64 / MAX_CONCURRENT_REQUESTS as f64) * 100.0)
            .min(100.0)
            .round() as u32
    }

    pub fn pending_requests(&self) -> u32 {
        self.pending_requests.len()
    }

    pub fn pending_requests_data(&self) -> Vec<(&SignId, &PendingRequest)> {
        self.pending_requests.iter().collect()
    }

    // contract version
    pub fn version(&self) -> String {
        env!("CARGO_PKG_VERSION").to_string()
    }

    #[private]
    pub fn sign_helper(&mut self, request: InternalSignRequest) {
        let yield_promise = env::promise_yield_create(
            "clear_state_on_finish",
            serde_json::to_vec(&(&request,)).unwrap(),
            CLEAR_STATE_ON_FINISH_CALL_GAS,
            GasWeight(0),
            DATA_ID_REGISTER,
        );

        // Store the request in the contract's local state
        let Some(bytes) = env::read_register(DATA_ID_REGISTER) else {
            let _ = self.remove_request(&request.id);
            panic_str("failed to read register for data id");
        };
        let Ok(data_id) = bytes.try_into() else {
            let _ = self.remove_request(&request.id);
            panic_str("failed to convert data id");
        };

        self.set_request_yield(&request.id, data_id);

        // NOTE: there's another promise after the clear_state_on_finish to avoid any errors
        // that would rollback the state.
        let final_yield_promise = env::promise_then(
            yield_promise,
            env::current_account_id(),
            "return_signature_on_finish",
            [],
            NearToken::from_near(0),
            RETURN_SIGNATURE_ON_FINISH_CALL_GAS,
        );
        // The return value for this function call will be the value
        // returned by the `sign_on_finish` callback.
        env::promise_return(final_yield_promise);
    }

    #[private]
    #[handle_result]
    pub fn return_signature_on_finish(
        &mut self,
        #[callback_unwrap] signature: SignPoll,
    ) -> Result<Signature, Error> {
        match signature {
            SignPoll::Ready(signature) => {
                log!("Signature is ready.");
                Ok(signature)
            }
            SignPoll::Timeout => Err(SignError::Timeout.into()),
        }
    }

    fn refund_on_fail(request: &InternalSignRequest) {
        let amount = request.deposit;
        let to = request.requester.clone();
        log!("refund {amount} to {to} due to fail");
        Promise::new(to).transfer(amount).detach();
    }

    fn refund_on_success(request: &InternalSignRequest) {
        let deposit = request.deposit;
        let required = request.required_deposit;
        if let Some(diff) = deposit.checked_sub(required)
            && diff > NearToken::from_yoctonear(0)
        {
            let to = request.requester.clone();
            log!("refund more than required deposit {diff} to {to}");
            Promise::new(to).transfer(diff).detach();
        }
    }

    #[private]
    #[handle_result]
    pub fn clear_state_on_finish(
        &mut self,
        request: InternalSignRequest,
        #[callback_result] signature: Result<Signature, PromiseError>,
    ) -> Result<SignPoll, Error> {
        // Clean up the local state
        if let Err(err) = self.remove_request(&request.id) {
            // refund must happen in clear_state_on_finish, because regardless of this success or fail
            // the promise created by clear_state_on_finish is executed, because of callback_unwrap and
            // promise_then. but if return_signature_on_finish fail (returns error), the promise created
            // by it won't execute.
            Self::refund_on_fail(&request);
            return Err(err);
        }
        match signature {
            Ok(signature) => {
                Self::refund_on_success(&request);
                Ok(SignPoll::Ready(signature))
            }
            Err(_) => {
                Self::refund_on_fail(&request);
                Ok(SignPoll::Timeout)
            }
        }
    }

    #[private]
    pub fn update_config(&mut self, config: ProtocolConfig) {
        self.config = config;
    }

    fn mutable_state(&mut self) -> &mut ProtocolContractState {
        &mut self.protocol_state
    }

    fn state_ref(&self) -> &ProtocolContractState {
        &self.protocol_state
    }

    fn contains_request(&self, id: &SignId) -> bool {
        self.pending_requests.contains_key(id)
    }

    fn lock_request(&mut self, sign_id: SignId, payload: Scalar, epsilon: Scalar) {
        self.pending_requests.insert(
            sign_id,
            PendingRequest {
                payload,
                epsilon,
                index: None,
            },
        );
    }

    fn get_request(&self, id: &SignId) -> Option<&PendingRequest> {
        self.pending_requests.get(id)
    }

    fn set_request_yield(&mut self, sign_id: &SignId, data_id: CryptoHash) {
        if let Some(request) = self.pending_requests.get_mut(sign_id) {
            request.index = Some(YieldIndex { data_id });
        }
    }

    fn remove_request(&mut self, sign_id: &SignId) -> Result<PendingRequest, Error> {
        self.pending_requests
            .remove(sign_id)
            .ok_or(InvalidParameters::RequestNotFound.into())
    }

    fn threshold(&self) -> Result<usize, Error> {
        {
            match &self.protocol_state {
                ProtocolContractState::Initializing(state) => Ok(state.threshold),
                ProtocolContractState::Running(state) => Ok(state.threshold),
                ProtocolContractState::Resharing(state) => Ok(state.threshold),
                ProtocolContractState::NotInitialized => {
                    Err(InvalidState::UnexpectedProtocolState.message(self.protocol_state.name()))
                }
            }
        }
    }

    fn proposed_updates(&mut self) -> &mut ProposedUpdates {
        &mut self.proposed_updates
    }

    fn drop_non_member_checkpoint_votes(&mut self) {
        let state = &self.protocol_state;
        self.checkpoint_votes.votes.retain(|_, voters| {
            voters.retain(|account| state.is_voter(account));
            !voters.is_empty()
        });
    }

    /// Get our own account id as a voter. Check to see if we are a participant in the protocol.
    /// If we are not a participant, return an error.
    fn voter(&self) -> Result<AccountId, Error> {
        if let ProtocolContractState::NotInitialized = self.protocol_state {
            return Err(InvalidState::UnexpectedProtocolState.message(self.protocol_state.name()));
        }
        let voter = env::signer_account_id();
        if !self.protocol_state.is_voter(&voter) {
            return Err(VoteError::VoterNotParticipant.into());
        }
        Ok(voter)
    }

    fn latest_checkpoints(&self) -> &IterableMap<Chain, CheckpointDigest> {
        &self.latest_checkpoints
    }

    /// Store a checkpoint under its own `chain` field, keeping the map key and
    /// the value's chain consistent by construction.
    fn insert_checkpoint(&mut self, checkpoint: CheckpointDigest) {
        self.latest_checkpoints.insert(checkpoint.chain, checkpoint);
    }

    fn checkpoint_votes_mut(&mut self) -> &mut CheckpointVotes {
        &mut self.checkpoint_votes
    }

    /// Settles the checkpoint with an empty backlog at each `height`, which may be at or below
    /// the settled one, drops the chain's votes and counts the reset (doc/checkpoints.md).
    ///
    /// Callable only by the contract account itself.
    #[private]
    pub fn reset_checkpoints(&mut self, resets: Vec<CheckpointReset>) {
        for CheckpointReset { chain, height } in resets {
            self.insert_checkpoint(CheckpointDigest::new(
                chain,
                height,
                mpc_primitives::reset_checkpoint_digest(chain, height),
            ));
            self.checkpoint_votes_mut()
                .votes
                .retain(|checkpoint, _| checkpoint.chain != chain);
            let resets = reset_count(chain) + 1;
            checkpoint_resets().insert(chain, resets);
            env::log_str(
                &serde_json::json!({
                    "event": "checkpoint_reset",
                    "chain": chain,
                    "height": height,
                    "resets": resets,
                })
                .to_string(),
            );
        }
    }
}

/// How often each chain was reset. Kept outside the contract state, which needs no migration then.
fn checkpoint_resets() -> LookupMap<Chain, u64> {
    LookupMap::new(StorageKey::CheckpointResets)
}

fn reset_count(chain: Chain) -> u64 {
    checkpoint_resets().get(&chain).copied().unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use near_sdk::borsh::{self, BorshSerialize};
    use near_sdk::test_utils::VMContextBuilder;
    use near_sdk::testing_env;

    use crate::migration::{PreviousChain, PreviousCheckpointDigest, PreviousCheckpointVotes};
    use std::collections::HashMap;

    #[derive(BorshSerialize)]
    struct IterableMapValueAndIndexForTest<V> {
        value: V,
        key_index: u32,
    }

    // Mirrors near-sdk's `IterableMap::with_hasher` layout for the map half:
    // `LatestCheckpointDigests` is split into a vector of iterable keys under
    // `<prefix>v` and a lookup map under `<prefix>m`.
    fn latest_checkpoints_map_prefix() -> Vec<u8> {
        let mut prefix = Vec::new();
        StorageKey::LatestCheckpointDigests
            .serialize(&mut prefix)
            .unwrap();
        [prefix.as_slice(), b"m"].concat()
    }

    // Seed only the lookup-map entry and intentionally do not seed the vector
    // key entry. This reproduces the observed deployed state where
    // `latest_checkpoint(chain)` works because it uses `.get()`, while
    // `IterableMap::iter()` returns no checkpoints.
    fn seed_checkpoint_lookup_without_iterable_key(
        key: PreviousChain,
        checkpoint: CheckpointDigest,
    ) {
        let mut key_bytes = latest_checkpoints_map_prefix();
        key.serialize(&mut key_bytes).unwrap();
        let storage_key = env::sha256_array(&key_bytes);

        let value = IterableMapValueAndIndexForTest {
            value: checkpoint,
            key_index: 0,
        };
        let value_bytes = borsh::to_vec(&value).unwrap();
        env::storage_write(&storage_key, &value_bytes);
    }

    #[test]
    fn test_migrate_idempotent() {
        let context = VMContextBuilder::new()
            .current_account_id("contract.near".parse().unwrap())
            .build();
        testing_env!(context);

        // 1. Serialize and write the previous contract state to storage
        let previous_contract = migration::PreviousDevnet {
            protocol_state: ProtocolContractState::NotInitialized,
            pending_requests: IterableMap::new(StorageKey::PendingRequests),
            proposed_updates: ProposedUpdates::default(),
            config: ProtocolConfig::default().into(),
            latest_checkpoints: IterableMap::new(StorageKey::LatestCheckpointDigests),
            checkpoint_votes: PreviousCheckpointVotes::default(),
        };
        let prev_bytes = borsh::to_vec(&previous_contract).unwrap();
        env::storage_write(b"STATE", &prev_bytes);

        // 2. Call migrate for the first time
        let migrated_res = MpcContract::migrate();
        assert!(
            migrated_res.is_ok(),
            "First migrate failed: {:?}",
            migrated_res.err()
        );
        let migrated = migrated_res.unwrap();

        // Write the migrated state to storage (simulate what near_bindgen does on success)
        let migrated_bytes = borsh::to_vec(&migrated).unwrap();
        env::storage_write(b"STATE", &migrated_bytes);

        // Verify the migrated state has latest_checkpoints initialized
        assert!(migrated.latest_checkpoints.is_empty());

        // 3. Call migrate for the second time (idempotent check)
        let second_migrated_res = MpcContract::migrate();
        assert!(
            second_migrated_res.is_ok(),
            "Second migrate (idempotent) failed: {:?}",
            second_migrated_res.err()
        );
        let second_migrated = second_migrated_res.unwrap();

        // Verify the second migrated state matches
        assert!(second_migrated.latest_checkpoints.is_empty());
    }

    const LIVE_CHECKPOINTS: [(PreviousChain, Chain, u64); 3] = [
        (PreviousChain::Canton, Chain::Canton, 50_000),
        (PreviousChain::Midnight, Chain::Midnight, 6_000_000),
        (PreviousChain::Tron, Chain::Tron, 70_000_000),
    ];

    fn deployed_digest(chain: PreviousChain, height: u64) -> PreviousCheckpointDigest {
        PreviousCheckpointDigest {
            chain,
            height,
            digest: [chain as u8; 32],
        }
    }

    fn seed_live_checkpoints() -> IterableMap<PreviousChain, PreviousCheckpointDigest> {
        let mut deployed = IterableMap::new(StorageKey::LatestCheckpointDigests);
        for (chain, _, height) in LIVE_CHECKPOINTS {
            deployed.insert(chain, deployed_digest(chain, height));
        }
        deployed
    }

    fn write_previous_state(
        protocol_state: ProtocolContractState,
        latest_checkpoints: IterableMap<PreviousChain, PreviousCheckpointDigest>,
        checkpoint_votes: PreviousCheckpointVotes,
    ) {
        env::storage_write(
            b"STATE",
            &borsh::to_vec(&migration::PreviousDevnet {
                protocol_state,
                pending_requests: IterableMap::new(StorageKey::PendingRequests),
                proposed_updates: ProposedUpdates::default(),
                config: ProtocolConfig::default().into(),
                latest_checkpoints: migration::remap(&latest_checkpoints),
                checkpoint_votes,
            })
            .unwrap(),
        );
    }

    fn assert_live_checkpoints(contract: &MpcContract) {
        let views = contract.read(vec![Read::Checkpoints]);
        let View::Checkpoints(checkpoints) = &views[0] else {
            panic!("read should return a Checkpoints view");
        };
        for (_, chain, height) in LIVE_CHECKPOINTS {
            assert_eq!(
                checkpoints.get(&chain),
                Some(&SettledCheckpoint::new(
                    0,
                    CheckpointDigest::new(chain, height, [chain as u8; 32])
                )),
                "{chain} must keep its own checkpoint"
            );
        }
        assert_eq!(checkpoints.len(), LIVE_CHECKPOINTS.len());
    }

    fn iterated_chains(contract: &MpcContract) -> HashSet<Chain> {
        contract
            .latest_checkpoints()
            .iter()
            .map(|(chain, _)| *chain)
            .collect()
    }

    #[test]
    fn test_migrate_retires_the_hydration_checkpoint_and_votes() {
        testing_env!(
            VMContextBuilder::new()
                .current_account_id("contract.near".parse().unwrap())
                .build()
        );
        assert_eq!(borsh::to_vec(&PreviousChain::Hydration).unwrap(), [4]);
        let mut deployed = seed_live_checkpoints();
        deployed.insert(
            PreviousChain::Hydration,
            deployed_digest(PreviousChain::Hydration, 120_000),
        );

        // `MpcContract::migrate` drops only non-member votes, so the upgrade must
        // drop this one.
        let alice: AccountId = "alice.near".parse().unwrap();
        write_previous_state(
            running_protocol_state(1),
            deployed,
            PreviousCheckpointVotes {
                votes: HashMap::from([
                    (
                        deployed_digest(PreviousChain::Midnight, 6_000_000),
                        HashSet::from([alice.clone()]),
                    ),
                    (
                        deployed_digest(PreviousChain::Hydration, 120_000),
                        HashSet::from([alice]),
                    ),
                ]),
            },
        );

        let migrated = MpcContract::migrate().expect("migration should succeed");
        assert_live_checkpoints(&migrated);
        assert_eq!(
            iterated_chains(&migrated),
            HashSet::from([Chain::Canton, Chain::Midnight, Chain::Tron]),
            "iteration must cover exactly the live chains"
        );
        let surviving: HashSet<(Chain, u64, usize)> = migrated
            .checkpoint_votes
            .votes
            .iter()
            .map(|(digest, voters)| (digest.chain, digest.height, voters.len()))
            .collect();
        assert_eq!(surviving, HashSet::from([(Chain::Midnight, 6_000_000, 1)]));
    }

    #[test]
    fn test_migrate_retires_the_hydration_key_on_the_current_layout() {
        testing_env!(
            VMContextBuilder::new()
                .current_account_id("contract.near".parse().unwrap())
                .build()
        );
        let mut deployed = seed_live_checkpoints();
        deployed.insert(
            PreviousChain::Hydration,
            deployed_digest(PreviousChain::Hydration, 120_000),
        );
        let latest_checkpoints = migration::remap(&deployed);
        drop(deployed);
        let current = MpcContract {
            protocol_state: ProtocolContractState::NotInitialized,
            pending_requests: IterableMap::new(StorageKey::PendingRequests),
            proposed_updates: ProposedUpdates::default(),
            config: ProtocolConfig::default(),
            latest_checkpoints,
            checkpoint_votes: CheckpointVotes::new(),
        };
        env::storage_write(b"STATE", &borsh::to_vec(&current).unwrap());

        let migrated = MpcContract::migrate().expect("migration should succeed");
        assert_live_checkpoints(&migrated);
        assert_eq!(
            iterated_chains(&migrated),
            HashSet::from([Chain::Canton, Chain::Midnight, Chain::Tron]),
            "iteration must succeed without the retired key"
        );
    }

    // A lookup-only entry's index points at a live key.
    #[test]
    fn test_migrate_leaves_a_lookup_only_retired_entry_alone() {
        testing_env!(
            VMContextBuilder::new()
                .current_account_id("contract.near".parse().unwrap())
                .build()
        );
        let deployed = seed_live_checkpoints();
        seed_checkpoint_lookup_without_iterable_key(
            PreviousChain::Hydration,
            CheckpointDigest::new(Chain::Canton, 120_000, [4; 32]),
        );
        write_previous_state(
            ProtocolContractState::NotInitialized,
            deployed,
            PreviousCheckpointVotes::default(),
        );

        let migrated = MpcContract::migrate().expect("migration should succeed");
        assert_live_checkpoints(&migrated);
        assert_eq!(
            iterated_chains(&migrated),
            HashSet::from([Chain::Canton, Chain::Midnight, Chain::Tron]),
            "no live key may be evicted"
        );
    }

    #[test]
    fn test_checkpoint_read_handles_missing_iterable_keys() {
        let context = VMContextBuilder::new()
            .current_account_id("contract.near".parse().unwrap())
            .build();
        testing_env!(context);

        let checkpoint = CheckpointDigest::new(Chain::Solana, 120, [7u8; 32]);
        seed_checkpoint_lookup_without_iterable_key(PreviousChain::Solana, checkpoint);

        // Construct a contract whose `latest_checkpoints` map points at the
        // seeded storage. The map itself has an empty iterable key vector.
        let contract = MpcContract {
            protocol_state: ProtocolContractState::NotInitialized,
            pending_requests: IterableMap::new(StorageKey::PendingRequests),
            proposed_updates: ProposedUpdates::default(),
            config: ProtocolConfig::default(),
            latest_checkpoints: IterableMap::new(StorageKey::LatestCheckpointDigests),
            checkpoint_votes: CheckpointVotes::new(),
        };

        // Prove the test setup matches production: direct lookup sees the
        // checkpoint, but iteration over the same map does not.
        assert!(
            contract.latest_checkpoint(Chain::Solana).is_some(),
            "direct checkpoint lookup should reproduce production .get() behavior"
        );
        assert!(
            contract.latest_checkpoints().iter().next().is_none(),
            "test setup should reproduce the broken iterable index"
        );

        // `read(Checkpoints)` is the path nodes use to learn confirmed
        // checkpoints. It must not rely on `IterableMap::iter()` here.
        let checkpoints = contract
            .read(vec![Read::Checkpoints])
            .into_iter()
            .find_map(|view| match view {
                View::Checkpoints(checkpoints) => Some(checkpoints),
                _ => None,
            })
            .expect("read should return checkpoints view");

        let stored = checkpoints
            .get(&Chain::Solana)
            .expect("read(Checkpoints) should not rely on IterableMap::iter()");
        assert_eq!(stored.checkpoint.height, checkpoint.height);
        assert_eq!(stored.checkpoint.digest, checkpoint.digest);
    }

    // A Running protocol state with `alice.near` as sole participant, so that
    // `vote_checkpoint` gets past the voter and protocol-state checks.
    fn running_protocol_state(threshold: usize) -> ProtocolContractState {
        use std::str::FromStr;

        let public_key =
            PublicKey::from_str("ed25519:J75xXmF7WUPS3xCm3hy2tgwLCKdYM1iJd4BWF8sWVnae").unwrap();
        let alice: AccountId = "alice.near".parse().unwrap();
        let mut participants = Participants::new();
        participants.insert(
            alice.clone(),
            primitives::ParticipantInfo {
                account_id: alice,
                url: "https://alice.example".to_owned(),
                cipher_pk: [7; 32],
                sign_pk: public_key.clone(),
            },
        );

        ProtocolContractState::Running(RunningContractState {
            epoch: 0,
            participants,
            threshold,
            public_key,
            candidates: Candidates::new(),
            threshold_votes: ThresholdVotes::new(),
            reshare_votes: ReshareVotes::new(),
        })
    }

    fn running_contract(threshold: usize) -> MpcContract {
        testing_env!(
            VMContextBuilder::new()
                .current_account_id("contract.near".parse().unwrap())
                .signer_account_id("alice.near".parse().unwrap())
                .build()
        );

        MpcContract {
            protocol_state: running_protocol_state(threshold),
            pending_requests: IterableMap::new(StorageKey::PendingRequests),
            proposed_updates: ProposedUpdates::default(),
            config: ProtocolConfig::default(),
            latest_checkpoints: IterableMap::new(StorageKey::LatestCheckpointDigests),
            checkpoint_votes: CheckpointVotes::new(),
        }
    }

    #[test]
    fn reset_settles_the_canonical_checkpoint_and_clears_votes() {
        let mut contract = MpcContract {
            protocol_state: ProtocolContractState::NotInitialized,
            pending_requests: IterableMap::new(StorageKey::PendingRequests),
            proposed_updates: ProposedUpdates::default(),
            config: ProtocolConfig::default(),
            latest_checkpoints: IterableMap::new(StorageKey::LatestCheckpointDigests),
            checkpoint_votes: CheckpointVotes::new(),
        };

        let solana_checkpoint = CheckpointDigest::new(Chain::Solana, 10, [1u8; 32]);
        let ethereum_checkpoint = CheckpointDigest::new(Chain::Ethereum, 20, [2u8; 32]);

        contract.insert_checkpoint(solana_checkpoint);
        contract
            .checkpoint_votes_mut()
            .entry(solana_checkpoint)
            .insert("voter.near".parse().unwrap());
        contract
            .checkpoint_votes_mut()
            .entry(ethereum_checkpoint)
            .insert("voter.near".parse().unwrap());

        // Below the settled height.
        contract.reset_checkpoints(vec![CheckpointReset {
            chain: Chain::Solana,
            height: 5,
        }]);

        // The reset is an ordinary settled checkpoint whose digest is derived
        // from the pair, which is what every node re-derives locally.
        assert_eq!(
            contract.latest_checkpoint(Chain::Solana),
            Some(empty_after_resets(1, 5))
        );
        assert!(contract.checkpoint_votes(Chain::Solana).is_empty());
        assert_eq!(contract.checkpoint_votes(Chain::Ethereum).len(), 1);

        // Reissuable, also at the same height: only the count tells the two apart.
        for (resets, height) in [(2, 5), (3, 30)] {
            contract.reset_checkpoints(vec![CheckpointReset {
                chain: Chain::Solana,
                height,
            }]);
            assert_eq!(
                contract.latest_checkpoint(Chain::Solana),
                Some(empty_after_resets(resets, height))
            );
        }
        let ethereum = CheckpointDigest::new(Chain::Ethereum, 20, [2u8; 32]);
        contract.insert_checkpoint(ethereum);
        assert_eq!(
            contract.latest_checkpoint(Chain::Ethereum),
            Some(SettledCheckpoint::new(0, ethereum)),
            "each chain has its own count"
        );
    }

    fn empty_after_resets(resets: u64, height: u64) -> SettledCheckpoint {
        let digest = mpc_primitives::reset_checkpoint_digest(Chain::Solana, height);
        SettledCheckpoint::new(resets, CheckpointDigest::new(Chain::Solana, height, digest))
    }

    #[test]
    fn a_vote_with_another_reset_count_is_rejected() {
        let mut contract = running_contract(1);
        contract.reset_checkpoints(vec![CheckpointReset {
            chain: Chain::Solana,
            height: 150,
        }]);

        let built_before = CheckpointDigest::new(Chain::Solana, 200, [1u8; 32]);
        for resets in [0, 2] {
            let error = contract
                .vote_checkpoint(SettledCheckpoint::new(resets, built_before))
                .unwrap_err();
            assert!(
                error
                    .to_string()
                    .contains(&CheckpointError::ResetCountMismatch.to_string())
            );
        }
        assert!(contract.checkpoint_votes(Chain::Solana).is_empty());
        assert_eq!(
            contract.latest_checkpoint(Chain::Solana),
            Some(empty_after_resets(1, 150))
        );
    }

    /// A node that does not count resets yet sends its vote without a count.
    #[test]
    fn a_vote_without_a_reset_count_works_until_the_first_reset() {
        let mut contract = running_contract(1);
        let vote = |height| -> SettledCheckpoint {
            let digest = CheckpointDigest::new(Chain::Solana, height, [1u8; 32]);
            serde_json::from_str(&serde_json::to_string(&digest).unwrap()).unwrap()
        };
        assert!(contract.vote_checkpoint(vote(100)).unwrap());

        contract.reset_checkpoints(vec![CheckpointReset {
            chain: Chain::Solana,
            height: 150,
        }]);
        let error = contract.vote_checkpoint(vote(200)).unwrap_err();
        assert!(
            error
                .to_string()
                .contains(&CheckpointError::ResetCountMismatch.to_string())
        );
    }

    #[test]
    fn reset_height_is_a_vote_floor_without_extra_logic() {
        let reset_height = 100;
        let mut contract = running_contract(1);
        contract.reset_checkpoints(vec![CheckpointReset {
            chain: Chain::Solana,
            height: reset_height,
        }]);

        // Below the reset height the ordinary "behind" rule already rejects.
        let behind = CheckpointDigest::new(Chain::Solana, reset_height - 1, [1u8; 32]);
        assert!(
            contract
                .vote_checkpoint(SettledCheckpoint::new(1, behind))
                .unwrap_err()
                .to_string()
                .contains(&CheckpointError::CheckpointBehind.to_string())
        );
        assert!(contract.checkpoint_votes(Chain::Solana).is_empty());

        // Re-submitting the reset checkpoint itself is an idempotent no-op,
        // which is what lets nodes confirm it rather than fight over it.
        let reset = CheckpointDigest::new(
            Chain::Solana,
            reset_height,
            mpc_primitives::reset_checkpoint_digest(Chain::Solana, reset_height),
        );
        assert!(
            contract
                .vote_checkpoint(SettledCheckpoint::new(1, reset))
                .unwrap()
        );

        // A competing digest at the reset height is a conflict, not a silent
        // overwrite of the state the network was told to restart from.
        let conflicting = CheckpointDigest::new(Chain::Solana, reset_height, [2u8; 32]);
        assert!(
            contract
                .vote_checkpoint(SettledCheckpoint::new(1, conflicting))
                .unwrap_err()
                .to_string()
                .contains(&CheckpointError::ConflictingCheckpoint.to_string())
        );

        // Above it, voting resumes normally and settles past the reset.
        let above = CheckpointDigest::new(Chain::Solana, reset_height + 1, [3u8; 32]);
        assert!(
            contract
                .vote_checkpoint(SettledCheckpoint::new(1, above))
                .unwrap()
        );
        assert_eq!(
            contract.latest_checkpoint(Chain::Solana),
            Some(SettledCheckpoint::new(1, above)),
            "a settled checkpoint replaces the reset checkpoint"
        );
    }

    #[test]
    fn reset_logs_the_event_that_identifies_it() {
        let reset_height = 100;
        let mut contract = running_contract(1);
        contract.reset_checkpoints(vec![CheckpointReset {
            chain: Chain::Solana,
            height: reset_height,
        }]);

        // The settled checkpoint is deliberately indistinguishable from an
        // ordinary empty-backlog one, so this log is the only record that a
        // reset happened. Operators and indexers read it, hence the assertion.
        let logs = near_sdk::test_utils::get_logs();
        let event = logs
            .iter()
            .find(|line| line.contains("checkpoint_reset"))
            .expect("a reset must log an event identifying it");
        let event: serde_json::Value = serde_json::from_str(event).expect("event must be JSON");
        assert_eq!(event["event"], "checkpoint_reset");
        assert_eq!(event["chain"], serde_json::json!(Chain::Solana));
        assert_eq!(event["height"], reset_height);
        assert_eq!(event["resets"], 1);
    }

    fn act_as(account: &AccountId) {
        testing_env!(
            VMContextBuilder::new()
                .current_account_id("contract.near".parse().unwrap())
                .signer_account_id(account.clone())
                .build()
        );
    }

    const THRESHOLD: usize = 3;

    fn reshare(
        contract: &mut MpcContract,
        voters: &[&AccountId],
        joins: &[AccountId],
        kicks: &[AccountId],
    ) {
        let ProtocolContractState::Running(state) = contract.state_ref() else {
            unreachable!()
        };
        let epoch = state.epoch + 1;
        for voter in voters {
            act_as(voter);
            contract
                .vote_reshare(joins.to_vec(), kicks.to_vec())
                .unwrap();
        }
        for voter in voters {
            act_as(voter);
            contract.vote_reshared(epoch).unwrap();
        }
    }

    /// Alice to erin at `THRESHOLD`; alice and dave vote for `far` and `id`, one short,
    /// then alice, bob and carol kick dave and erin.
    fn kick_dave_and_erin_after_votes() -> (MpcContract, [AccountId; 5], CheckpointDigest, UpdateId)
    {
        let mut contract = running_contract(THRESHOLD);
        let accounts: [AccountId; 5] = ["alice", "bob", "carol", "dave", "erin"]
            .map(|name| format!("{name}.near").parse().unwrap());
        let [alice, bob, carol, dave, erin] = &accounts;
        let ProtocolContractState::Running(state) = contract.mutable_state() else {
            unreachable!()
        };
        let info = state.participants.participants[alice].clone();
        for account in [bob, carol, dave, erin] {
            let info = primitives::ParticipantInfo {
                account_id: account.clone(),
                ..info.clone()
            };
            state.participants.insert(account.clone(), info);
        }

        let far = CheckpointDigest::new(Chain::Solana, 1_000_000, [9u8; 32]);
        let id = contract
            .proposed_updates
            .propose(None, Some(ProtocolConfig::default()))
            .unwrap();
        for voter in [alice, dave] {
            act_as(voter);
            assert!(
                !contract
                    .vote_checkpoint(SettledCheckpoint::new(0, far))
                    .unwrap()
            );
            assert!(!contract.vote_update(id).unwrap());
        }
        reshare(
            &mut contract,
            &[alice, bob, carol],
            &[],
            &[dave.clone(), erin.clone()],
        );
        (contract, accounts, far, id)
    }

    #[test]
    fn reshare_keeps_only_members_votes() {
        let (mut contract, [alice, bob, ..], far, id) = kick_dave_and_erin_after_votes();
        assert_eq!(contract.checkpoint_votes(Chain::Solana), vec![(far, 1)]);

        act_as(&alice);
        assert!(
            !contract
                .vote_checkpoint(SettledCheckpoint::new(0, far))
                .unwrap()
        );
        assert!(!contract.vote_update(id).unwrap());

        act_as(&bob);
        assert!(
            contract
                .vote_checkpoint(SettledCheckpoint::new(0, far))
                .unwrap()
        );
        assert!(contract.vote_update(id).unwrap());
    }

    /// Stored state from before reshares dropped removed nodes' votes.
    #[test]
    fn migrate_drops_non_member_checkpoint_votes() {
        let (mut contract, [.., dave, _], far, _) = kick_dave_and_erin_after_votes();
        contract.checkpoint_votes.entry(far).insert(dave);
        assert_eq!(contract.checkpoint_votes(Chain::Solana), vec![(far, 2)]);
        env::storage_write(b"STATE", &borsh::to_vec(&contract).unwrap());

        let migrated = MpcContract::migrate().unwrap();
        assert_eq!(migrated.checkpoint_votes(Chain::Solana), vec![(far, 1)]);
    }

    #[test]
    fn test_refuses_key_versions_below_the_minimum() {
        let context = VMContextBuilder::new()
            .predecessor_account_id("alice.near".parse().unwrap())
            .attached_deposit(NearToken::from_near(1))
            .prepaid_gas(near_sdk::Gas::from_tgas(300))
            .build();
        testing_env!(context);
        let mut contract = MpcContract::init(0, BTreeMap::new(), None).unwrap();
        let key_version = signet_primitives::MIN_MPC_KEY_VERSION - 1;

        let err = contract
            .derived_public_key(key_version, "test".to_string(), None)
            .unwrap_err();
        assert!(err.to_string().contains("is not supported"), "{err}");

        let request = SignRequest {
            payload: [1u8; 32],
            path: "test".to_string(),
            key_version,
        };
        let Err(err) = contract.sign(request) else {
            panic!("sign must refuse a key version below the minimum");
        };
        assert!(err.to_string().contains("is not supported"), "{err}");
        assert_eq!(contract.pending_requests(), 0);
    }
}
