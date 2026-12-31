//! GRANDPA finality: the answer of `grandpa_proveFinality`, and the authority sets it is
//! checked against. The vote rules follow `sc-consensus-grandpa`'s
//! `GrandpaJustification::verify_with_voter_set`, which Midnight's own nodes apply.

use std::collections::{HashMap, HashSet};

use anyhow::{Context as _, anyhow};
use finality_grandpa::voter_set::VoterSet;
use finality_grandpa::{Commit, Message, Precommit};
use sp_core::{Pair as _, ed25519};
use sp_crypto_hashing::blake2_256;
use subxt::config::substrate::DigestItem;
use subxt::ext::codec::{self, Compact, Decode, DecodeAll as _, Encode};
use subxt::utils::H256;

use super::{DecodeError, Header, ProofError, header_hash, verify_header};

pub(super) const GRANDPA_ENGINE_ID: [u8; 4] = *b"FRNK";
/// The most one finality proof takes, enough for a set of some 30,000 blocks, where Midnight's
/// last about 300 today. A node's own response cap (15 MiB of hex by default) is lower.
pub(crate) const MAX_PROOF_BYTES: usize = 8 * 1024 * 1024;

type AuthorityId = [u8; 32];
type Signature = [u8; 64];

/// The authorities whose votes finalize blocks, and the number of their set.
#[derive(Clone, Debug, PartialEq, Eq, Encode, Decode)]
#[codec(crate = codec)]
pub(crate) struct AuthoritySet {
    pub id: u64,
    pub authorities: Vec<(AuthorityId, u64)>,
}

/// What a finality proof needs of a header. A made-up header can hold millions of digest
/// items, so the rest is only hashed.
#[derive(Clone, Debug)]
pub(crate) struct ProofHeader {
    pub number: u32,
    pub hash: H256,
    pub parent_hash: H256,
    /// The payloads of its GRANDPA digest items.
    grandpa_logs: Vec<Vec<u8>>,
}

impl ProofHeader {
    fn decode(input: &mut &[u8]) -> Result<Self, codec::Error> {
        type Fields = (H256, Compact<u32>, H256, H256, Compact<u32>);
        let start = *input;
        let (parent_hash, Compact(number), _state_root, _extrinsics_root, Compact(items)) =
            Fields::decode(input)?;
        let mut grandpa_logs = Vec::new();
        for _ in 0..items {
            grandpa_logs.extend(grandpa_log(DigestItem::decode(input)?));
        }
        let encoded = &start[..start.len() - input.len()];
        Ok(Self {
            number,
            hash: blake2_256(encoded).into(),
            parent_hash,
            grandpa_logs,
        })
    }

    fn decode_list(input: &mut &[u8]) -> Result<Vec<Self>, codec::Error> {
        let Compact(count) = Compact::<u32>::decode(input)?;
        (0..count).map(|_| Self::decode(input)).collect()
    }
}

impl From<&Header> for ProofHeader {
    fn from(header: &Header) -> Self {
        let logs = header.digest.logs.iter().cloned();
        Self {
            number: header.number,
            hash: header_hash(header),
            parent_hash: header.parent_hash,
            grandpa_logs: logs.filter_map(grandpa_log).collect(),
        }
    }
}

fn grandpa_log(item: DigestItem) -> Option<Vec<u8>> {
    match item {
        DigestItem::Consensus(GRANDPA_ENGINE_ID, payload) => Some(payload),
        _ => None,
    }
}

/// `sc-consensus-grandpa`'s `GrandpaJustification`.
struct Justification {
    round: u64,
    commit: Commit<H256, u32, Signature, AuthorityId>,
    votes_ancestries: Vec<ProofHeader>,
}

/// The blocks a finality proof covers: linked by parent hash up to the block its
/// justification is for, which is only known to be final after [`verify`](Self::verify).
pub(crate) struct FinalityProof {
    /// The first block's hash and those of the blocks after it. The proof leaves out the
    /// first block's header, and a single false vote can pass its hash off as another
    /// height's. The caller must check its number and parent against the header itself.
    pub hashes: Vec<H256>,
    /// The headers of the blocks after the first, whose own header the node leaves out.
    pub headers: Vec<ProofHeader>,
    justification: Justification,
}

impl FinalityProof {
    /// Decodes the proof served for block `first`, `sc-consensus-grandpa`'s `FinalityProof`.
    pub(crate) fn decode(bytes: &[u8], first: u32) -> Result<Self, ProofError> {
        let malformed = ProofError::FinalityProofMalformed;
        let fields = |mut input: &[u8]| {
            let (block, justification) = <(H256, Vec<u8>)>::decode(&mut input)?;
            let headers = ProofHeader::decode_list(&mut input)?;
            nothing_left(input)?;
            let mut input = justification.as_slice();
            let (round, commit) = Decode::decode(&mut input)?;
            let votes_ancestries = ProofHeader::decode_list(&mut input)?;
            nothing_left(input)?;
            let justification = Justification {
                round,
                commit,
                votes_ancestries,
            };
            Ok::<_, codec::Error>((block, justification, headers))
        };
        let (block, justification, headers) =
            fields(bytes).map_err(|err| malformed(DecodeError(err).into()))?;
        let commit = &justification.commit;
        if block != commit.target_hash {
            return Err(malformed(anyhow!(
                "it names another block than its justification"
            )));
        }
        if commit.target_number < first {
            return Err(ProofError::FinalityProofStale {
                wanted: first,
                target: commit.target_number,
            });
        }
        if headers.len() as u64 != u64::from(commit.target_number - first) {
            return Err(malformed(anyhow!(
                "{} headers between block {first} and block {}",
                headers.len(),
                commit.target_number
            )));
        }

        let mut hashes = Vec::with_capacity(headers.len() + 1);
        hashes.push(
            headers
                .first()
                .map_or(commit.target_hash, |header| header.parent_hash),
        );
        let numbers = (first..=commit.target_number).skip(1);
        for (header, number) in headers.iter().zip(numbers) {
            if header.number != number || Some(&header.parent_hash) != hashes.last() {
                return Err(malformed(anyhow!(
                    "the header of block {number} does not follow the one before it"
                )));
            }
            hashes.push(header.hash);
        }
        if hashes.last() != Some(&commit.target_hash) {
            return Err(malformed(anyhow!(
                "its headers do not lead to the justified block"
            )));
        }
        Ok(Self {
            hashes,
            headers,
            justification,
        })
    }

    /// Checks that `set` finalized the last block of the proof, and so every block of it.
    pub(crate) fn verify(&self, set: &AuthoritySet) -> Result<(), ProofError> {
        self.justification.verify(set)
    }
}

fn nothing_left(input: &[u8]) -> Result<(), codec::Error> {
    if input.is_empty() {
        return Ok(());
    }
    Err("bytes are left over".into())
}

impl Justification {
    /// Nodes keep a justification as a peer sent it, and accept one padded with repeated or
    /// foreign votes and the headers those name. So does this, up to the size of a proof, or
    /// a peer could stop the reader for good at the end of a set.
    fn verify(&self, set: &AuthoritySet) -> Result<(), ProofError> {
        let invalid = |detail: &str| Err(ProofError::FinalityProofInvalid(detail.to_owned()));
        let Some(voters) = VoterSet::new(set.authorities.iter().copied()) else {
            return invalid("the authority set has no voters");
        };
        let targets = || {
            self.commit
                .precommits
                .iter()
                .map(|signed| &signed.precommit)
        };
        let Some(base) = targets().min_by_key(|precommit| precommit.target_number) else {
            return invalid("no votes");
        };
        // A voter's first two different votes count, as an equivocation. `validate_commit`
        // counts neither the rest nor votes from outside the set. Beyond those two, only
        // the lowest vote of all matters: the others are measured from its block. The rest
        // is left out before its signature is checked, and the served order stays.
        let members = || {
            let signed = self.commit.precommits.iter();
            signed.filter(|signed| voters.contains(&signed.id))
        };
        let lowest = members().min_by_key(|signed| signed.precommit.target_number);
        let mut votes = HashMap::<_, Vec<_>>::new();
        let precommits: Vec<_> = members()
            .filter(|signed| {
                let own = votes.entry(signed.id).or_default();
                let counts = own.len() < 2 && !own.contains(signed);
                if counts {
                    own.push(*signed);
                }
                counts || lowest.is_some_and(|lowest| std::ptr::eq(lowest, *signed))
            })
            .cloned()
            .collect();
        for signed in &precommits {
            if !self.is_signed(&signed.precommit, &signed.id, &signed.signature, set.id) {
                return invalid("a vote has a wrong signature");
            }
        }

        let ancestry = Ancestry::new(&self.votes_ancestries);
        let commit = Commit {
            target_hash: self.commit.target_hash,
            target_number: self.commit.target_number,
            precommits,
        };
        match finality_grandpa::validate_commit(&commit, &voters, &ancestry) {
            Ok(result) if result.is_valid() => {}
            _ => return invalid("the votes do not finalize the block"),
        }

        // Every header between the votes is there for a vote, as the nodes require.
        let mut visited = HashSet::new();
        for precommit in targets() {
            let mut current = precommit.target_hash;
            while current != base.target_hash && visited.insert(current) {
                let Some(parent) = ancestry.parents.get(&current) else {
                    return invalid("a vote is for a block off the voted chain");
                };
                current = *parent;
            }
        }
        if visited.len() != ancestry.parents.len() {
            return invalid("it carries headers no vote needs");
        }
        Ok(())
    }

    fn is_signed(
        &self,
        precommit: &Precommit<H256, u32>,
        id: &AuthorityId,
        signature: &Signature,
        set_id: u64,
    ) -> bool {
        let payload = (Message::Precommit(precommit.clone()), self.round, set_id).encode();
        ed25519::Pair::verify(
            &ed25519::Signature::from_raw(*signature),
            payload,
            &ed25519::Public::from_raw(*id),
        )
    }
}

/// The parents of the blocks voted for.
struct Ancestry {
    parents: HashMap<H256, H256>,
}

impl Ancestry {
    fn new(headers: &[ProofHeader]) -> Self {
        Self {
            parents: headers
                .iter()
                .map(|header| (header.hash, header.parent_hash))
                .collect(),
        }
    }
}

impl finality_grandpa::Chain<H256, u32> for Ancestry {
    fn ancestry(&self, base: H256, block: H256) -> Result<Vec<H256>, finality_grandpa::Error> {
        let mut route = Vec::new();
        let mut current = block;
        while current != base {
            current = *self
                .parents
                .get(&current)
                .ok_or(finality_grandpa::Error::NotDescendent)?;
            route.push(current);
        }
        route.pop(); // The base itself.
        Ok(route)
    }
}

/// `sp-consensus-grandpa`'s `ConsensusLog`, at its codec indexes.
#[derive(Encode, Decode)]
#[codec(crate = codec)]
pub(crate) enum ConsensusLog {
    #[codec(index = 1)]
    ScheduledChange(ScheduledChange),
    #[codec(index = 2)]
    ForcedChange(u32, ScheduledChange),
    #[codec(index = 3)]
    OnDisabled(u64),
    #[codec(index = 4)]
    Pause(u32),
    #[codec(index = 5)]
    Resume(u32),
}

#[derive(Encode, Decode)]
#[codec(crate = codec)]
pub(crate) struct ScheduledChange {
    pub next_authorities: Vec<(AuthorityId, u64)>,
    pub delay: u32,
}

impl AuthoritySet {
    /// The set that finalizes the blocks after `headers`, the last blocks this set
    /// finalized, or `None` while it stays the same. A set's last block announces the next
    /// set, so a change before the last header cannot come from an honest set.
    pub(crate) fn after(&self, headers: &[ProofHeader]) -> Result<Option<Self>, ProofError> {
        let Some((last, earlier)) = headers.split_last() else {
            return Ok(None);
        };
        for header in earlier {
            self.goes_on_after(header)?;
        }
        let Some(authorities) = scheduled_change(last)? else {
            return Ok(None);
        };
        Ok(Some(Self {
            id: self.id + 1,
            authorities,
        }))
    }

    /// Checks that `header`, which this set finalized a later block of, does not end it.
    pub(crate) fn goes_on_after(&self, header: &ProofHeader) -> Result<(), ProofError> {
        if scheduled_change(header)?.is_some() {
            return Err(ProofError::FinalityProofInvalid(format!(
                "set {} ended at block {}, before the block it was asked to finalize",
                self.id, header.number
            )));
        }
        Ok(())
    }
}

/// The authorities `header` hands over to. Like the nodes, only the first scheduled
/// change of a block counts.
fn scheduled_change(header: &ProofHeader) -> Result<Option<Vec<(AuthorityId, u64)>>, ProofError> {
    let mut next = None;
    for payload in &header.grandpa_logs {
        let log = ConsensusLog::decode_all(&mut payload.as_slice())
            .map_err(DecodeError)
            .with_context(|| format!("the GRANDPA digest of block {}", header.number))
            .map_err(ProofError::FinalityProofMalformed)?;
        match log {
            ConsensusLog::ScheduledChange(_) if next.is_some() => {}
            ConsensusLog::ScheduledChange(change) if change.delay != 0 => {
                return Err(ProofError::AuthorityChangeDelayed(header.number));
            }
            ConsensusLog::ScheduledChange(change) => next = Some(change.next_authorities),
            ConsensusLog::ForcedChange(..) => {
                return Err(ProofError::AuthorityChangeForced(header.number));
            }
            ConsensusLog::Pause(_) | ConsensusLog::Resume(_) => {
                return Err(ProofError::AuthoritySetPaused(header.number));
            }
            // It asks an authority to stop voting; the set and its weights stay.
            ConsensusLog::OnDisabled(_) => {}
        }
    }
    Ok(next)
}

/// Checks a header read by hash, and that it follows the block `parent`.
pub(crate) fn verify_child(
    header: &Header,
    hash: H256,
    number: u32,
    parent: H256,
) -> Result<(), ProofError> {
    verify_header(header, hash, number)?;
    if header.parent_hash != parent {
        return Err(ProofError::HeaderMismatch(format!(
            "block {number} follows {:?}, not the verified {parent:?}",
            header.parent_hash
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::super::state::{StateProof, storage_key};
    use super::super::testing::{
        TestChain, Voter, authority_id, change_to, encode_proof, grandpa_log, set_of, sign,
        sign_commit, unhex,
    };
    use super::*;
    use serde_json::Value;

    const VOTERS: &[Voter] = &[(1, 1), (2, 1), (3, 1), (4, 1)];

    fn chain(blocks: usize) -> TestChain {
        let mut chain = TestChain::new(VOTERS);
        chain.push_empty(blocks);
        chain
    }

    /// Verifies a proof for block 1 of `chain` against its genesis set.
    fn check(proof: &[u8]) -> Result<(), ProofError> {
        FinalityProof::decode(proof, 1)?.verify(&set_of(0, VOTERS))
    }

    #[track_caller]
    fn refused(result: Result<(), ProofError>, reason: &str, detail: &str) -> anyhow::Error {
        let error = result.expect_err("the proof must be refused");
        assert_eq!(error.reason(), reason, "{error}");
        let error = anyhow::Error::from(error);
        assert!(format!("{error:#}").contains(detail), "{error:#}");
        error
    }

    fn fixture(json: &str) -> Value {
        serde_json::from_str(json).unwrap()
    }

    fn proven_set(header: &Header, proof: &Value) -> AuthoritySet {
        let nodes = proof.as_array().unwrap().iter().map(unhex).collect();
        let state = StateProof::new(header.state_root, nodes).unwrap();
        let read = |entry| {
            state
                .read(&storage_key("Grandpa", entry))
                .unwrap()
                .expect("the entry is set")
        };
        AuthoritySet {
            id: u64::decode_all(&mut read("CurrentSetId").as_slice()).unwrap(),
            authorities: Vec::decode_all(&mut read("Authorities").as_slice()).unwrap(),
        }
    }

    /// Preview's set 7612 finalizes its last block, 648492, which hands over to set 7613.
    /// That one finalizes a block after it.
    #[test]
    fn recorded_preview_proofs_verify_against_their_own_set() {
        let change = fixture(include_str!(
            "../../fixtures/preview-set-change-648492.json"
        ));
        let header: Header = serde_json::from_value(change["header"].clone()).unwrap();
        let set = proven_set(&header, &change["stateProof"]);
        assert_eq!((set.id, set.authorities.len()), (7612, 6));

        let bytes = unhex(&change["finalityProof"]);
        let proof = FinalityProof::decode(&bytes, 648_491).unwrap();
        proof.verify(&set).unwrap();
        let (_, _, headers) = <(H256, Vec<u8>, Vec<Header>)>::decode_all(&mut &bytes[..]).unwrap();
        assert_eq!(headers.len(), 1);
        let last = header_hash(&headers[0]);
        assert_eq!(proof.hashes, [header_hash(&header), last]);
        assert_eq!(proof.headers.len(), 1);
        assert_eq!(proof.headers[0].hash, last);
        let next = set.after(&proof.headers).unwrap().expect("the set ends");
        assert_eq!(next, proven_set(&headers[0], &change["nextStateProof"]));
        assert_eq!(next.id, 7613);
        // Both sets have the same keys, so only the set's number tells them apart.
        refused(proof.verify(&next), "finality-proof-invalid", "signature");

        let block = fixture(include_str!("../../fixtures/preview-block-648658.json"));
        let bytes = unhex(&block["finalityProof"]);
        let proof = FinalityProof::decode(&bytes, 648_658).unwrap();
        proof.verify(&next).unwrap();
        assert_eq!(
            serde_json::json!(proof.hashes),
            serde_json::json!([block["finalizedHead"]])
        );
        refused(proof.verify(&set), "finality-proof-invalid", "signature");
    }

    #[test]
    fn a_proof_covers_every_block_up_to_its_target() {
        let chain = chain(4);
        let proof = FinalityProof::decode(&chain.proof_between(1, 4), 1).unwrap();
        proof.verify(&set_of(0, VOTERS)).unwrap();
        let hashes: Vec<_> = (1..=4).map(|number| chain.hash(number)).collect();
        assert_eq!(proof.hashes, hashes);
    }

    /// Four votes of weight 1 need three.
    #[test]
    fn the_votes_must_reach_the_threshold() {
        let chain = chain(1);
        let target = &chain.blocks[1].header;
        let commit = |voters: &[u8]| {
            let votes: Vec<_> = voters.iter().map(|voter| (*voter, target)).collect();
            check(&encode_proof(
                &sign_commit(target, &votes, 1, 0, vec![]),
                &[],
            ))
        };
        let too_few = |voters| refused(commit(voters), "finality-proof-invalid", "do not finalize");

        commit(&[1, 2, 3]).unwrap();
        too_few(&[1, 2]);
        // The same vote again and a stranger's vote add no weight.
        too_few(&[1, 2, 2]);
        too_few(&[1, 2, 9]);
        refused(commit(&[]), "finality-proof-invalid", "no votes");
    }

    #[test]
    fn a_vote_weighs_what_its_authority_does() {
        let voters: &[Voter] = &[(1, 5), (2, 1), (3, 1)];
        let mut chain = TestChain::new(voters);
        chain.push_empty(1);
        let target = &chain.blocks[1].header;
        // The total is 7, so 5 are needed.
        for (voter, enough) in [(vec![1], true), (vec![2, 3], false)] {
            let votes: Vec<_> = voter.iter().map(|voter| (*voter, target)).collect();
            let proof = encode_proof(&sign_commit(target, &votes, 1, 0, vec![]), &[]);
            let proof = FinalityProof::decode(&proof, 1).unwrap();
            assert_eq!(
                proof.verify(&set_of(0, voters)).is_ok(),
                enough,
                "{votes:?}"
            );
        }
    }

    /// A local Midnight chain lists its one authority ten times.
    #[test]
    fn an_authority_listed_twice_votes_with_both_weights() {
        let mut chain = TestChain::new(&[(1, 1), (1, 1), (2, 1)]);
        chain.push_empty(1);
        let set = set_of(0, &[(1, 1), (1, 1), (2, 1), (1, 1)]);
        let target = &chain.blocks[1].header;
        for (voter, enough) in [(1, true), (2, false)] {
            let commit = sign_commit(target, &[(voter, target)], 1, 0, vec![]);
            let proof = FinalityProof::decode(&encode_proof(&commit, &[]), 1).unwrap();
            assert_eq!(proof.verify(&set).is_ok(), enough, "voter {voter}");
        }
    }

    #[test]
    fn a_signature_is_for_one_block_round_and_set() {
        let chain = chain(1);
        let honest = chain.justification(1);
        check(&encode_proof(&honest, &[])).unwrap();

        let mut other_round = chain.justification(1);
        other_round.round += 1;
        let mut swapped = chain.justification(1);
        swapped.commit.precommits[0].id = authority_id(2);
        swapped.commit.precommits[1].id = authority_id(1);
        let mut corrupted = chain.justification(1);
        corrupted.commit.precommits[3].signature[0] ^= 1;
        for wrong in [other_round, swapped, corrupted] {
            refused(
                check(&encode_proof(&wrong, &[])),
                "finality-proof-invalid",
                "signature",
            );
        }
        let other_set = FinalityProof::decode(&encode_proof(&honest, &[]), 1).unwrap();
        refused(
            other_set.verify(&set_of(1, VOTERS)),
            "finality-proof-invalid",
            "signature",
        );
        refused(
            other_set.verify(&set_of(0, &[])),
            "finality-proof-invalid",
            "no voters",
        );
    }

    /// Voters may vote for later blocks of the same chain; the headers show they are.
    #[test]
    fn votes_on_later_blocks_count_with_their_headers() {
        let chain = chain(3);
        let at = |number: usize| &chain.blocks[number].header;
        let votes = [(1, at(1)), (2, at(2)), (3, at(3))];
        let commit = |ancestries| encode_proof(&sign_commit(at(1), &votes, 1, 0, ancestries), &[]);

        check(&commit(chain.headers(2..=3))).unwrap();
        refused(
            check(&commit(vec![])),
            "finality-proof-invalid",
            "do not finalize",
        );
        refused(
            check(&commit(chain.headers(3..=3))),
            "finality-proof-invalid",
            "do not finalize",
        );
        // A header nobody voted past, and a vote off the chain.
        let mut unused = chain.headers(2..=3);
        unused.push(at(0).clone());
        refused(
            check(&commit(unused)),
            "finality-proof-invalid",
            "no vote needs",
        );
        let mut fork = at(2).clone();
        fork.parent_hash = H256::repeat_byte(9);
        let votes = [(1, at(1)), (2, at(1)), (3, at(1)), (4, &fork)];
        let commit = sign_commit(at(1), &votes, 1, 0, vec![fork.clone()]);
        assert!(check(&encode_proof(&commit, &[])).is_err());
    }

    #[test]
    fn a_vote_below_the_block_does_not_finalize_it() {
        let chain = chain(2);
        let (below, target) = (&chain.blocks[1].header, &chain.blocks[2].header);
        let votes = [(1, target), (2, target), (3, below)];
        let commit = sign_commit(target, &votes, 1, 0, chain.headers(2..=2));
        refused(
            check(&encode_proof(&commit, &chain.headers(2..=2))),
            "finality-proof-invalid",
            "do not finalize",
        );
    }

    /// What honest nodes keep and serve when a peer added to an honest justification.
    #[test]
    fn a_justification_padded_by_a_peer_still_counts() {
        let chain = chain(1);
        let target = &chain.blocks[1].header;
        let mut votes: Vec<_> = VOTERS.iter().map(|(voter, _)| (*voter, target)).collect();
        votes.extend(vec![(1, target); 100]);
        check(&encode_proof(
            &sign_commit(target, &votes, 1, 0, vec![]),
            &[],
        ))
        .unwrap();

        // A stranger votes for the end of a long made-up branch, and carries its headers.
        let mut branch = vec![target.clone()];
        for _ in 0..5_000 {
            let parent = branch.last().unwrap();
            let mut header = parent.clone();
            header.parent_hash = header_hash(parent);
            header.number += 1;
            branch.push(header);
        }
        votes.push((9, branch.last().unwrap()));
        let mut commit = sign_commit(target, &votes, 1, 0, branch[1..].to_vec());
        check(&encode_proof(&commit, &[])).unwrap();
        // The stranger's signature does not matter; the headers do.
        commit.commit.precommits.last_mut().unwrap().signature = [0; 64];
        check(&encode_proof(&commit, &[])).unwrap();
        commit.votes_ancestries.pop();
        refused(
            check(&encode_proof(&commit, &[])),
            "finality-proof-invalid",
            "off the voted chain",
        );
    }

    /// A voter's second vote is the one that counts where the first is for an earlier block.
    #[test]
    fn a_second_vote_counts() {
        let chain = chain(2);
        let (below, target) = (&chain.blocks[1].header, &chain.blocks[2].header);
        for first in [&[(3, below)][..], &[(3, below), (3, below)]] {
            let votes = [&[(1, target), (2, target)], first, &[(3, target)]].concat();
            let commit = sign_commit(target, &votes, 1, 0, chain.headers(2..=2));
            check(&encode_proof(&commit, &chain.headers(2..=2))).unwrap();
        }
    }

    /// A voter that signs for two blocks counts for both, as in the nodes; a third is ignored.
    #[test]
    fn an_equivocating_voter_counts_once_for_each_block() {
        let chain = chain(1);
        let target = &chain.blocks[1].header;
        let fork = |byte| {
            let mut header = target.clone();
            header.number += 1;
            header.parent_hash = header_hash(target);
            header.state_root = H256::repeat_byte(byte);
            header
        };
        let (one, other, third) = (fork(1), fork(2), fork(3));
        let commit = |votes: &[(u8, &Header)], ancestries: &[&Header]| {
            let ancestries = ancestries.iter().map(|header| (*header).clone()).collect();
            check(&encode_proof(
                &sign_commit(target, votes, 1, 0, ancestries),
                &[],
            ))
        };
        let honest = [(1, target), (2, target)];
        let equivocation = [(3, &one), (3, &other), (3, &third)];
        commit(
            &[&honest[..], &equivocation].concat(),
            &[&one, &other, &third],
        )
        .unwrap();
        refused(
            commit(
                &[&honest[..1], &equivocation].concat(),
                &[&one, &other, &third],
            ),
            "finality-proof-invalid",
            "do not finalize",
        );
    }

    /// A voter's third different vote is only checked if it is the lowest of all votes.
    #[test]
    fn a_bad_extra_vote_refuses_nothing() {
        let chain = chain(1);
        let target = &chain.blocks[1].header;
        let forks = [1, 2, 3].map(|byte| {
            let mut header = target.clone();
            header.number += 1;
            header.parent_hash = header_hash(target);
            header.state_root = H256::repeat_byte(byte);
            header
        });
        let mut votes = vec![(1, target), (2, target)];
        votes.extend(forks.iter().map(|fork| (3, fork)));
        let mut commit = sign_commit(target, &votes, 1, 0, forks.to_vec());
        commit.commit.precommits[4].signature = [0; 64];
        check(&encode_proof(&commit, &[])).unwrap();
        commit.commit.precommits[3].signature = [0; 64];
        refused(
            check(&encode_proof(&commit, &[])),
            "finality-proof-invalid",
            "signature",
        );
    }

    /// The votes are measured from the lowest block a member voted for, even by a vote that
    /// does not count.
    #[test]
    fn a_vote_that_does_not_count_can_set_the_base() {
        let chain = chain(2);
        let (below, target) = (&chain.blocks[1].header, &chain.blocks[2].header);
        let fork = |byte| {
            let mut header = target.clone();
            header.state_root = H256::repeat_byte(byte);
            header
        };
        let (one, other) = (fork(1), fork(2));
        let honest = [(1, target), (2, target), (3, target)];
        let commit = |votes: &[(u8, &Header)]| {
            let ancestries = [target, &one, &other].map(Clone::clone).to_vec();
            check(&encode_proof(
                &sign_commit(target, &[&honest[..], votes].concat(), 1, 0, ancestries),
                &chain.headers(2..=2),
            ))
        };
        commit(&[(4, &one), (4, &other), (4, below)]).unwrap();
        refused(
            commit(&[(4, &one), (4, &other)]),
            "finality-proof-invalid",
            "do not finalize",
        );
    }

    /// With two numbers signed for one block above the lowest vote, the first one counts.
    #[test]
    fn votes_count_in_the_order_they_are_served() {
        let chain = chain(2);
        let (below, target) = (&chain.blocks[1].header, &chain.blocks[2].header);
        let votes = [(1, below), (2, target), (3, target), (4, target)];
        let proof = |wrong_first: bool| {
            let mut commit = sign_commit(target, &votes, 1, 0, chain.headers(2..=2));
            let last = commit.commit.precommits.last_mut().unwrap();
            last.precommit.target_number += 1;
            let payload = (Message::Precommit(last.precommit.clone()), 1u64, 0u64).encode();
            last.signature = sign(4, &payload);
            if wrong_first {
                commit.commit.precommits.reverse();
            }
            encode_proof(&commit, &chain.headers(2..=2))
        };
        // One run can pass by chance if the votes are taken in a `HashMap`'s order.
        for _ in 0..20 {
            check(&proof(false)).unwrap();
            refused(
                check(&proof(true)),
                "finality-proof-invalid",
                "do not finalize",
            );
        }
    }

    /// Digest items of other engines are hashed and dropped, however many there are.
    #[test]
    fn a_header_keeps_only_its_grandpa_messages() {
        let next = grandpa_log(ConsensusLog::Resume(3));
        let mut logs = vec![DigestItem::RuntimeEnvironmentUpdated; 100_000];
        logs.push(DigestItem::Consensus(*b"BEEF", vec![1]));
        logs.push(next);
        let header = header_with(9, logs);
        let encoded = header.encode();
        let decoded = ProofHeader::decode(&mut encoded.as_slice()).unwrap();
        assert_eq!(decoded.hash, header_hash(&header));
        assert_eq!(
            (decoded.number, decoded.parent_hash),
            (9, header.parent_hash)
        );
        assert_eq!(decoded.grandpa_logs, [ConsensusLog::Resume(3).encode()]);
        assert_eq!(
            ProofHeader::from(&header).grandpa_logs,
            decoded.grandpa_logs
        );
    }

    #[test]
    fn the_headers_must_lead_from_the_asked_block_to_the_justified_one() {
        let chain = chain(4);
        let proof = |headers: &[Header]| {
            FinalityProof::decode(&encode_proof(&chain.justification(4), headers), 1).map(|_| ())
        };
        let honest = chain.headers(2..=4);
        proof(&honest).unwrap();

        let malformed = "finality-proof-malformed";
        refused(proof(&honest[..2]), malformed, "2 headers");
        refused(proof(&[]), malformed, "0 headers");
        let swapped = [&honest[1], &honest[0], &honest[2]].map(Clone::clone);
        refused(proof(&swapped), malformed, "does not follow");
        let mut renumbered = honest.clone();
        renumbered[0].number = 9;
        refused(proof(&renumbered), malformed, "does not follow");
        let mut altered = honest.clone();
        altered[1].state_root = H256::repeat_byte(1);
        refused(proof(&altered), malformed, "does not follow");
        let mut altered = honest.clone();
        altered[2].state_root = H256::repeat_byte(1);
        refused(proof(&altered), malformed, "do not lead");
    }

    #[test]
    fn a_proof_for_the_highest_number_decodes() {
        let mut target = chain(1).blocks[1].header.clone();
        target.number = u32::MAX;
        let proof = encode_proof(&sign_commit(&target, &[(1, &target)], 1, 0, vec![]), &[]);
        let proof = FinalityProof::decode(&proof, u32::MAX).unwrap();
        assert_eq!(proof.hashes, [header_hash(&target)]);
    }

    /// Even a justified run of linked headers is refused if one misstates its number.
    #[test]
    fn a_linked_header_must_have_its_number() {
        let chain = chain(3);
        let mut headers = chain.headers(2..=3);
        headers[0].number = 9;
        headers[1].parent_hash = header_hash(&headers[0]);
        let votes = VOTERS.iter().map(|(voter, _)| (*voter, &headers[1]));
        let votes: Vec<_> = votes.collect();
        let justification = sign_commit(&headers[1], &votes, 1, 0, vec![]);
        let decoded = FinalityProof::decode(&encode_proof(&justification, &headers), 1);
        refused(
            decoded.map(|_| ()),
            "finality-proof-malformed",
            "does not follow",
        );
    }

    #[test]
    fn a_proof_of_an_earlier_block_is_stale_and_garbage_is_malformed() {
        let chain = chain(3);
        let decode = |bytes: &[u8], first| FinalityProof::decode(bytes, first).map(|_| ());
        refused(
            decode(&chain.proof_between(2, 2), 3),
            "finality-proof-stale",
            "only reaches block 2",
        );
        let honest = chain.proof_between(1, 1);
        let mut trailing = honest.clone();
        trailing.push(0);
        let mut renamed = honest.clone();
        renamed[0] ^= 1;
        let justification = chain.justification(1);
        let padded = [justification.encode(), vec![0]].concat();
        let inner_trailing = (
            justification.commit.target_hash,
            padded,
            Vec::<Header>::new(),
        );
        for (bytes, detail) in [
            (vec![], ""),
            (honest[..honest.len() - 1].to_vec(), ""),
            (trailing, "left over"),
            (inner_trailing.encode(), "left over"),
            (renamed, "names another block"),
        ] {
            let error = refused(decode(&bytes, 1), "finality-proof-malformed", detail);
            let undecodable = error.chain().any(|cause| cause.is::<DecodeError>());
            assert_eq!(undecodable, detail != "names another block", "{error:#}");
        }
    }

    fn proof_headers(headers: &[Header]) -> Vec<ProofHeader> {
        headers.iter().map(ProofHeader::from).collect()
    }

    fn header_with(number: u32, logs: Vec<DigestItem>) -> Header {
        let mut header = chain(0).blocks[0].header.clone();
        header.number = number;
        header.digest.logs = logs;
        header
    }

    #[test]
    fn the_last_block_of_a_set_names_the_next_one() {
        let set = set_of(4, VOTERS);
        let next: &[Voter] = &[(2, 1), (3, 2), (7, 1)];
        let change = |delay| grandpa_log(ConsensusLog::ScheduledChange(change_to(next, delay)));
        let plain = header_with(8, vec![]);

        assert_eq!(set.after(&[]).unwrap(), None);
        assert_eq!(
            set.after(&proof_headers(std::slice::from_ref(&plain)))
                .unwrap(),
            None
        );
        let last = header_with(9, vec![change(0)]);
        assert_eq!(
            set.after(&proof_headers(&[plain.clone(), last.clone()]))
                .unwrap(),
            Some(set_of(5, next))
        );
        // The first change of a block counts, and other engines' messages do not.
        for later_delay in [0, 1] {
            let later = change_to(VOTERS, later_delay);
            let later = grandpa_log(ConsensusLog::ScheduledChange(later));
            let foreign = DigestItem::Consensus(*b"BEEF", vec![1]);
            let disabled = grandpa_log(ConsensusLog::OnDisabled(0));
            let several = header_with(9, vec![foreign, disabled, change(0), later]);
            assert_eq!(
                set.after(&proof_headers(&[several])).unwrap(),
                Some(set_of(5, next))
            );
        }

        let after = |headers: &[Header]| set.after(&proof_headers(headers)).map(|_| ());
        refused(
            after(&[last, plain]),
            "finality-proof-invalid",
            "ended at block 9",
        );
    }

    /// As `sp-consensus-grandpa` encodes them.
    #[test]
    fn consensus_messages_have_the_indexes_of_the_nodes() {
        let change = || ScheduledChange {
            next_authorities: vec![],
            delay: 8,
        };
        for (log, encoded) in [
            (
                ConsensusLog::ScheduledChange(change()),
                &[1, 0, 8, 0, 0, 0][..],
            ),
            (
                ConsensusLog::ForcedChange(7, change()),
                &[2, 7, 0, 0, 0, 0, 8, 0, 0, 0],
            ),
            (ConsensusLog::OnDisabled(7), &[3, 7, 0, 0, 0, 0, 0, 0, 0]),
            (ConsensusLog::Pause(7), &[4, 7, 0, 0, 0]),
            (ConsensusLog::Resume(7), &[5, 7, 0, 0, 0]),
        ] {
            assert_eq!(log.encode(), encoded);
        }
    }

    #[test]
    fn a_change_this_node_cannot_follow_has_its_own_reason() {
        let set = set_of(4, VOTERS);
        let next = || change_to(VOTERS, 0);
        let scheduled = |delay| ConsensusLog::ScheduledChange(change_to(VOTERS, delay));
        for (logs, reason) in [
            (vec![scheduled(1)], "authority-change-delayed"),
            (vec![scheduled(1), scheduled(0)], "authority-change-delayed"),
            (
                vec![ConsensusLog::ForcedChange(3, next())],
                "authority-change-forced",
            ),
            (
                vec![scheduled(0), ConsensusLog::ForcedChange(3, next())],
                "authority-change-forced",
            ),
            (vec![ConsensusLog::Pause(0)], "authority-set-paused"),
            (
                vec![scheduled(0), ConsensusLog::Pause(0)],
                "authority-set-paused",
            ),
            (vec![ConsensusLog::Resume(0)], "authority-set-paused"),
            (
                vec![scheduled(0), ConsensusLog::Resume(0)],
                "authority-set-paused",
            ),
        ] {
            let header = header_with(9, logs.into_iter().map(grandpa_log).collect());
            refused(
                set.after(&proof_headers(std::slice::from_ref(&header)))
                    .map(|_| ()),
                reason,
                "block 9",
            );
            let after = [header, header_with(10, vec![])];
            refused(
                set.after(&proof_headers(&after)).map(|_| ()),
                reason,
                "block 9",
            );
        }
        let garbage = DigestItem::Consensus(GRANDPA_ENGINE_ID, vec![1, 0xff]);
        let error = refused(
            set.after(&proof_headers(&[header_with(9, vec![garbage])]))
                .map(|_| ()),
            "finality-proof-malformed",
            "digest of block 9",
        );
        assert!(error.chain().any(|cause| cause.is::<DecodeError>()));
    }
}
