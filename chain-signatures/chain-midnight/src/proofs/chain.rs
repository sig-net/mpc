//! The finalized chain as far as this node has verified it.

use std::collections::VecDeque;

use subxt::ext::codec::{self, Decode, DecodeAll as _, Encode};
use subxt::utils::H256;

use super::DecodeError;
use super::finality::AuthoritySet;
use crate::rpc::reader::BlockRef;
use crate::types::BlockHash;

/// Names the layout of [`FinalizedPoint::encode_for`]; another layout needs another name.
const POINT_MAGIC: &[u8; 16] = b"mpc-mn-final-v01";

/// A verified finalized block, and the authorities that finalize the blocks after it.
/// Everything verified later follows from one such point.
#[derive(Clone, Debug, PartialEq, Eq, Encode, Decode)]
#[codec(crate = codec)]
pub(crate) struct FinalizedPoint {
    pub number: u32,
    pub hash: H256,
    pub parent_hash: H256,
    pub authorities: AuthoritySet,
}

impl FinalizedPoint {
    /// The bytes kept across restarts. They name the trusted block the point was reached
    /// from, because it is worth no more than that block.
    pub(crate) fn encode_for(&self, trusted: BlockHash) -> Vec<u8> {
        let mut bytes = POINT_MAGIC.to_vec();
        (trusted.as_bytes(), self).encode_to(&mut bytes);
        bytes
    }

    /// The point kept in `bytes`, or `None` if it was reached from another trusted block.
    pub(crate) fn decode_for(bytes: &[u8], trusted: BlockHash) -> anyhow::Result<Option<Self>> {
        use anyhow::Context as _;
        let mut encoded = bytes
            .strip_prefix(POINT_MAGIC.as_slice())
            .context("not a finality checkpoint of this format")?;
        let (reached_from, point) = <([u8; 32], Self)>::decode_all(&mut encoded)
            .map_err(DecodeError)
            .context("the finality checkpoint did not decode")?;
        Ok((&reached_from == trusted.as_bytes()).then_some(point))
    }
}

/// The hashes of a run of verified blocks, up to the newest [`FinalizedPoint`].
#[derive(Debug)]
pub(crate) struct VerifiedChain {
    point: FinalizedPoint,
    /// The hash of `lowest` and of every block after it, up to the point.
    hashes: VecDeque<H256>,
    lowest: u32,
}

impl VerifiedChain {
    pub(crate) fn new(point: FinalizedPoint) -> Self {
        let mut hashes = VecDeque::from([point.hash]);
        let mut lowest = point.number;
        if let Some(parent) = point.number.checked_sub(1) {
            hashes.push_front(point.parent_hash);
            lowest = parent;
        }
        Self {
            point,
            hashes,
            lowest,
        }
    }

    pub(crate) fn point(&self) -> &FinalizedPoint {
        &self.point
    }

    pub(crate) fn lowest(&self) -> (u32, H256) {
        (self.lowest, self.hashes[0])
    }

    /// Whether `hash` is one of the blocks held.
    pub(crate) fn holds(&self, hash: H256) -> bool {
        self.hashes.iter().rev().any(|held| *held == hash)
    }

    /// The block at `number`, if it and its parent are held.
    pub(crate) fn block(&self, number: u64) -> Option<BlockRef> {
        let index = usize::try_from(number.checked_sub(u64::from(self.lowest))?).ok()?;
        Some(BlockRef {
            number,
            hash: (*self.hashes.get(index)?).into(),
            parent_hash: (*self.hashes.get(index.checked_sub(1)?)?).into(),
        })
    }

    /// Adds `hashes`, the verified blocks after the point up to `point`.
    pub(crate) fn extend(&mut self, hashes: Vec<H256>, point: FinalizedPoint) {
        debug_assert_eq!(
            self.point.number as usize + hashes.len(),
            point.number as usize
        );
        self.hashes.extend(hashes);
        self.point = point;
    }

    /// Adds `hashes`, the verified blocks right below the lowest held one.
    pub(crate) fn extend_down(&mut self, hashes: Vec<H256>) {
        self.lowest -= hashes.len() as u32;
        for hash in hashes.into_iter().rev() {
            self.hashes.push_front(hash);
        }
    }

    /// Forgets the blocks below `number`, but never the point and its parent.
    pub(crate) fn forget_below(&mut self, number: u32) {
        let kept_from = number.min(self.point.number.saturating_sub(1));
        let forgotten = kept_from.saturating_sub(self.lowest);
        self.hashes.drain(..forgotten as usize);
        self.lowest += forgotten;
        // A long catchup made room for every block of the gap.
        if self.hashes.capacity() > 4 * self.hashes.len() {
            self.hashes.shrink_to(2 * self.hashes.len());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::testing::set_of;
    use super::*;

    fn hash(number: u32) -> H256 {
        H256::from_low_u64_be(u64::from(number) + 1)
    }

    fn point(number: u32) -> FinalizedPoint {
        FinalizedPoint {
            number,
            hash: hash(number),
            parent_hash: number.checked_sub(1).map_or(H256::zero(), hash),
            authorities: set_of(3, &[(1, 1), (2, 5)]),
        }
    }

    fn hashes(numbers: std::ops::RangeInclusive<u32>) -> Vec<H256> {
        numbers.map(hash).collect()
    }

    #[track_caller]
    fn holds_exactly(chain: &VerifiedChain, numbers: std::ops::RangeInclusive<u32>) {
        for number in 0..numbers.end() + 5 {
            let expected = numbers.contains(&number).then(|| BlockRef {
                number: number.into(),
                hash: hash(number).into(),
                parent_hash: hash(number - 1).into(),
            });
            assert_eq!(chain.block(number.into()), expected, "block {number}");
        }
    }

    #[test]
    fn a_chain_grows_both_ways_and_forgets_from_below() {
        let mut chain = VerifiedChain::new(point(10));
        holds_exactly(&chain, 10..=10);
        assert_eq!(chain.lowest(), (9, hash(9)));

        chain.extend(hashes(11..=14), point(14));
        chain.extend_down(hashes(6..=8));
        holds_exactly(&chain, 7..=14);
        assert_eq!(chain.lowest(), (6, hash(6)));
        assert_eq!(chain.point(), &point(14));
        assert!(chain.holds(hash(6)) && chain.holds(hash(14)) && !chain.holds(hash(15)));

        chain.forget_below(5);
        holds_exactly(&chain, 7..=14);
        chain.forget_below(9);
        holds_exactly(&chain, 10..=14);
        // The point and its parent stay, whatever was processed.
        chain.forget_below(40);
        holds_exactly(&chain, 14..=14);
    }

    #[test]
    fn the_room_a_long_gap_took_is_given_back() {
        let mut chain = VerifiedChain::new(point(100_000));
        chain.extend_down(hashes(0..=99_998));
        assert!(chain.hashes.capacity() >= 100_000);
        for number in 0..=100_000 {
            chain.forget_below(number);
        }
        assert!(chain.hashes.capacity() < 100);
        holds_exactly(&chain, 100_000..=100_000);
    }

    #[test]
    fn genesis_has_no_parent_to_hold() {
        let mut chain = VerifiedChain::new(point(0));
        assert_eq!(chain.lowest(), (0, hash(0)));
        assert_eq!(chain.block(0), None);
        chain.extend(hashes(1..=2), point(2));
        holds_exactly(&chain, 1..=2);
    }

    #[test]
    fn a_checkpoint_keeps_its_stored_layout() {
        let trusted = BlockHash::from_bytes([0xaa; 32]);
        let bytes = point(258).encode_for(trusted);
        let expected = [
            b"mpc-mn-final-v01".to_vec(),
            vec![0xaa; 32],
            258u32.to_le_bytes().to_vec(),
            hash(258).0.to_vec(),
            hash(257).0.to_vec(),
            3u64.to_le_bytes().to_vec(),
            vec![2 << 2],
            super::super::testing::authority_id(1).to_vec(),
            1u64.to_le_bytes().to_vec(),
            super::super::testing::authority_id(2).to_vec(),
            5u64.to_le_bytes().to_vec(),
        ]
        .concat();
        assert_eq!(hex::encode(&bytes), hex::encode(expected));
        assert_eq!(
            FinalizedPoint::decode_for(&bytes, trusted).unwrap(),
            Some(point(258))
        );

        let other = BlockHash::from_bytes([0xab; 32]);
        assert_eq!(FinalizedPoint::decode_for(&bytes, other).unwrap(), None);
        let trailing = [bytes.clone(), vec![0]].concat();
        for unreadable in [&bytes[1..], &bytes[..bytes.len() - 1], &trailing, &[]] {
            assert!(FinalizedPoint::decode_for(unreadable, trusted).is_err());
        }
    }
}
