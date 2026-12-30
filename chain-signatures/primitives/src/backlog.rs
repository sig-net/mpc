use borsh::{BorshDeserialize, BorshSerialize};
use serde::{Deserialize, Serialize};
use sha3::Digest;

use crate::Chain;

/// A checkpoint digest submitted for consensus voting and tracked by the
/// contract.
#[derive(
    BorshDeserialize,
    BorshSerialize,
    Serialize,
    Deserialize,
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
)]
pub struct CheckpointDigest {
    pub chain: Chain,
    pub height: u64,
    #[serde(with = "serde_bytes")]
    pub digest: [u8; 32],
}

impl CheckpointDigest {
    pub fn new(chain: Chain, height: u64, digest: [u8; 32]) -> Self {
        Self {
            chain,
            height,
            digest,
        }
    }
}

/// A checkpoint with its chain's reset count: the settled one as the contract reports it, or one
/// a node votes for, with the count it was built under.
#[derive(
    BorshDeserialize, BorshSerialize, Serialize, Deserialize, Debug, Clone, Copy, PartialEq, Eq,
)]
pub struct SettledCheckpoint {
    #[serde(flatten)]
    pub checkpoint: CheckpointDigest,
    /// Reads as 0 if missing, as from a contract or a node that does not count resets yet.
    #[serde(default)]
    pub resets: u64,
}

impl SettledCheckpoint {
    pub fn new(resets: u64, checkpoint: CheckpointDigest) -> Self {
        Self { checkpoint, resets }
    }

    /// Orders one chain's settlements: the greater is the newer (doc/checkpoints.md, Section 2).
    pub fn order(&self) -> (u64, u64) {
        (self.resets, self.checkpoint.height)
    }
}

/// Digest of a backlog checkpoint.
///
/// Shared so the node (hashing its live backlog) and the contract (deriving
/// [`reset_checkpoint_digest`]) cannot drift apart.
pub fn checkpoint_digest(
    chain: Chain,
    block_height: u64,
    request_ids: impl IntoIterator<Item = [u8; 32]>,
    cumulative_digest: [u8; 32],
) -> [u8; 32] {
    let mut hasher = sha3::Sha3_256::new();
    hasher.update(chain.caip2_chain_id().as_bytes());
    hasher.update(block_height.to_le_bytes());
    for request_id in request_ids {
        hasher.update(request_id);
    }
    hasher.update(cumulative_digest);
    hasher.finalize().into()
}

/// The cumulative digest of a checkpoint holding no pending requests.
pub fn empty_cumulative_digest() -> [u8; 32] {
    sha3::Sha3_256::new().finalize().into()
}

/// Digest of the canonical *reset* checkpoint for `(chain, height)`: the one
/// asserting an empty backlog at `height`.
///
/// Being a pure function of the pair is what lets a reset be an ordinary
/// settled checkpoint. The contract can settle a digest for a state no node
/// holds yet, and each node rebuilds the matching checkpoint locally instead
/// of fetching it from a peer that would never have it.
pub fn reset_checkpoint_digest(chain: Chain, height: u64) -> [u8; 32] {
    checkpoint_digest(chain, height, std::iter::empty(), empty_cumulative_digest())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Nodes and the contract upgrade at different times, so each must read the other's format.
    #[test]
    fn a_settled_checkpoint_reads_with_and_without_the_reset_count() {
        let checkpoint = CheckpointDigest::new(Chain::Solana, 7, [9; 32]);
        let counted = SettledCheckpoint::new(3, checkpoint);
        let json = serde_json::to_string(&counted).unwrap();
        assert!(json.contains(r#""resets":3"#), "{json}");
        assert_eq!(
            serde_json::from_str::<SettledCheckpoint>(&json).unwrap(),
            counted
        );
        assert_eq!(
            serde_json::from_str::<CheckpointDigest>(&json).unwrap(),
            checkpoint
        );

        let json = serde_json::to_string(&checkpoint).unwrap();
        let uncounted = SettledCheckpoint::new(0, checkpoint);
        assert_eq!(
            serde_json::from_str::<SettledCheckpoint>(&json).unwrap(),
            uncounted
        );
    }
}
