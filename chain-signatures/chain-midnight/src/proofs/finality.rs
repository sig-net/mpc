//! GRANDPA finality: the answer of `grandpa_proveFinality`, checked against an
//! authority set. The vote rules follow `sc-consensus-grandpa`'s
//! `GrandpaJustification::verify_with_voter_set`, which Midnight's own nodes apply.

use std::collections::{HashMap, HashSet};

use finality_grandpa::voter_set::VoterSet;
use finality_grandpa::{Commit, Message, Precommit};
use sp_core::{Pair as _, ed25519};
use sp_crypto_hashing::blake2_256;
use subxt::config::substrate::DigestItem;
use subxt::ext::codec::{self, Compact, Decode, Encode};
use subxt::utils::H256;

use super::{Header, ProofError, header_hash, verify_header};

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
    /// The first block's hash and those of the blocks after it.
    pub hashes: Vec<H256>,
    /// The headers of the blocks after the first, whose own header the node leaves out.
    pub headers: Vec<ProofHeader>,
    justification: Justification,
}

impl FinalityProof {
    /// Decodes the proof served for block `first`, `sc-consensus-grandpa`'s `FinalityProof`.
    pub(crate) fn decode(bytes: &[u8], first: u32) -> Result<Self, ProofError> {
        let malformed = |detail: String| ProofError::FinalityProofMalformed(detail);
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
            fields(bytes).map_err(|err| malformed(err.to_string()))?;
        let commit = &justification.commit;
        if block != commit.target_hash {
            return Err(malformed(
                "it names another block than its justification".to_owned(),
            ));
        }
        if commit.target_number < first {
            return Err(ProofError::FinalityProofStale {
                wanted: first,
                target: commit.target_number,
            });
        }
        if headers.len() as u64 != u64::from(commit.target_number - first) {
            return Err(malformed(format!(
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
        for (header, number) in headers.iter().zip(first + 1..) {
            if header.number != number || Some(&header.parent_hash) != hashes.last() {
                return Err(malformed(format!(
                    "the header of block {number} does not follow the one before it"
                )));
            }
            hashes.push(header.hash);
        }
        if hashes.last() != Some(&commit.target_hash) {
            return Err(malformed(
                "its headers do not lead to the justified block".to_owned(),
            ));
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
        let targets = || {
            self.commit
                .precommits
                .iter()
                .map(|signed| &signed.precommit)
        };
        let Some(base) = targets().min_by_key(|precommit| precommit.target_number) else {
            return invalid("no votes");
        };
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
