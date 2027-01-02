//! The finalized chain, verified: from the trusted block along the authority sets to the
//! head, and back down by parent hash to a block that was not processed yet.

use anyhow::{Context as _, anyhow};
use subxt::SubstrateConfig;
use subxt::backend::legacy::rpc_methods::BlockDetails;
use subxt::ext::codec::{self, DecodeAll as _};
use subxt::utils::H256;

use super::reader::{BlockRef, MidnightRpc};
use super::reads::FinalityAnswer;
use crate::indexer::BlockHold;
use crate::proofs::chain::FinalizedPoint;
use crate::proofs::finality::{AuthoritySet, FinalityProof, ProofHeader, verify_child};
use crate::proofs::state::{StateProof, storage_key};
use crate::proofs::{DecodeError, Header, ProofError, verify_header};
use crate::types::BlockHash;

/// Blocks linked below the verified ones in one go, under two hours of them. What is linked
/// is kept, so a run cut short in a long gap, as one is that emits no block for long, does
/// not start it over.
const LINK_DOWN_BLOCKS: u32 = 1024;
/// Where the finality proofs are of no use, headers are read one at a time. Going down, what
/// is linked is kept after this many.
const HEADERS_KEPT_DOWN: u32 = 64;
/// Going up, nothing is kept before all are read, and with the calls that look for a proof
/// this many must fit the supervisor's stall timeout. Today's sets are 300 blocks.
const HEADERS_UP: u32 = 480;
/// How far apart the blocks are that are asked for a proof small enough. A proof carries
/// the later headers of its set, and a block's author can make one take 200 KB. This many
/// of those still fit a node's default response cap.
const PROOF_STEP: u32 = 16;

/// A served answer that does not prove what it should, as the hold of block `height`.
/// The supervisor then restarts the run on a new connection, which may reach another
/// node behind the same endpoint.
pub(super) fn rejected(height: impl Into<u64>, error: ProofError) -> anyhow::Error {
    BlockHold::new(error.reason(), height.into(), error).into()
}

/// A block the node has nothing of, though it is known to exist: the node may lag.
#[derive(Debug, thiserror::Error)]
#[error("the midnight node has no block {0}")]
pub(super) struct BlockMissing(pub u64);

/// Whether an answer was missing or did not verify, unlike a read that failed.
fn is_unproven(error: &anyhow::Error) -> bool {
    error.is::<BlockHold>() || error.is::<BlockMissing>()
}

/// Whether it was a finality proof the asked set has not signed.
fn is_of_other_votes(error: &anyhow::Error) -> bool {
    error
        .downcast_ref::<BlockHold>()
        .and_then(|hold| hold.cause.downcast_ref())
        .is_some_and(|cause| matches!(cause, ProofError::FinalityProofInvalid(_)))
}

/// Reads and checks an answer, once more if it is missing or does not verify: the next call
/// may reach another node behind the same endpoint. Without it, one of two nodes answering
/// in turn could give the same bad answer to every run.
pub(super) async fn checked<T, F, Fut>(read: F) -> anyhow::Result<T>
where
    F: Fn() -> Fut,
    Fut: Future<Output = anyhow::Result<T>>,
{
    match read().await {
        Err(error) if is_unproven(&error) => {
            tracing::debug!(error = %format_args!("{error:#}"), "midnight: asking again");
            read().await
        }
        result => result,
    }
}

impl MidnightRpc {
    /// The newest finalized block this node can verify. The head the RPC names only says
    /// whether there is something new to ask a proof for.
    pub async fn finalized_block_ref(&self) -> anyhow::Result<BlockRef> {
        self.start().await?;
        let head = self.reads.finalized_head().await?;
        if !self.progress.holds(head) {
            loop {
                match self.extend(head).await {
                    Ok(true) => {}
                    Ok(false) => break,
                    Err(error) if error.is::<BlockHold>() => return Err(error),
                    Err(_) if self.is_behind(head).await? => break,
                    Err(error) => return Err(error),
                }
            }
        }
        self.progress
            .chain(|chain| BlockRef {
                number: chain.point().number.into(),
                hash: chain.point().hash.into(),
                parent_hash: chain.point().parent_hash.into(),
            })
            .context("the verified chain has no start")
    }

    /// The verified block at `number`, for the catchup range walk.
    pub async fn block_ref_at(&self, number: u64) -> anyhow::Result<BlockRef> {
        self.start().await?;
        let parent = u32::try_from(number.saturating_sub(1))
            .with_context(|| format!("midnight has no block {number}"))?;
        self.link_down(parent).await?;
        self.progress
            .chain(|chain| chain.block(number))
            .flatten()
            .with_context(|| format!("midnight block {number} is not verified yet"))
    }

    /// Whether `head` is older than the newest verified block. An RPC node that lags names
    /// such a head, and has no proof past it; then there is nothing new. Few old hashes are
    /// held after a restart, so it takes the header to tell.
    async fn is_behind(&self, head: H256) -> anyhow::Result<bool> {
        let newest = self.progress.chain(|chain| chain.point().number);
        self.is_below(head, newest.unwrap_or_default()).await
    }

    /// Whether the RPC node has `head` below the block `number`.
    async fn is_below(&self, head: H256, number: u32) -> anyhow::Result<bool> {
        let header = self.reads.header(head).await?;
        Ok(header.is_some_and(|header| header.number < number))
    }

    async fn start(&self) -> anyhow::Result<()> {
        if self.progress.chain(|_| ()).is_some() {
            return Ok(());
        }
        let point = match self.progress.load().await {
            Some(point) => point,
            None => self.trusted_point().await?,
        };
        self.progress.start(point);
        Ok(())
    }

    /// The trusted block, with the authorities its state names for the blocks after it.
    async fn trusted_point(&self) -> anyhow::Result<FinalizedPoint> {
        let hash = H256::from(self.progress.trusted());
        let header = checked(|| async {
            let header = self.reads.header(hash).await?;
            let header =
                header.ok_or_else(|| rejected(0u64, ProofError::TrustedBlockMissing(hash)))?;
            verify_header(&header, hash, header.number)
                .map_err(|err| rejected(header.number, err))?;
            Ok(header)
        })
        .await?;

        let (authorities_key, set_id_key) = (
            storage_key("Grandpa", "Authorities"),
            storage_key("Grandpa", "CurrentSetId"),
        );
        let [listed, id] = self
            .prove_state(&header, hash, [&authorities_key, &set_id_key])
            .await?;
        let authorities = || -> Result<AuthoritySet, ProofError> {
            let undecodable = |err: codec::Error| {
                ProofError::StateProofInvalid(
                    anyhow::Error::new(DecodeError(err)).context("the GRANDPA authorities"),
                )
            };
            let listed = listed.ok_or_else(|| {
                ProofError::StateProofInvalid(anyhow!("the trusted block has no authorities"))
            })?;
            // Unset is set 0, the entry's default.
            let id = match id {
                Some(id) => u64::decode_all(&mut id.as_slice()).map_err(undecodable)?,
                None => 0,
            };
            Ok(AuthoritySet {
                id,
                authorities: Vec::decode_all(&mut listed.as_slice()).map_err(undecodable)?,
            })
        };
        let authorities = authorities().map_err(|err| rejected(header.number, err))?;
        tracing::info!(
            trusted_block = %self.progress.trusted(),
            height = header.number,
            set_id = authorities.id,
            "midnight: verifying the chain from its trusted block"
        );
        Ok(FinalizedPoint {
            number: header.number,
            hash,
            parent_hash: header.parent_hash,
            authorities,
        })
    }

    /// Verifies the blocks after the newest point as far as one finality proof reaches:
    /// the last block of the set that finalizes them, or its newest one. Returns whether
    /// `head` is still further on: the set ended before it.
    async fn extend(&self, head: H256) -> anyhow::Result<bool> {
        let tip = self
            .progress
            .chain(|chain| chain.point().clone())
            .context("the verified chain has no start")?;
        let next = tip.number + 1;
        let (mut hashes, headers) = match checked(|| self.linked_proof(&tip, next)).await? {
            Some(found) => found,
            None => self.later_proof(&tip, head).await?,
        };
        let next_set = tip
            .authorities
            .after(&headers)
            .map_err(|err| rejected(next, err))?;
        let last = headers.last().context("a finality proof covers a block")?;
        let set_ended = next_set.is_some();
        if set_ended && let Some(count) = mpc_utils::throttle::check("midnight:set-ended") {
            tracing::info!(
                count,
                set_id = tip.authorities.id,
                height = last.number,
                "midnight: verified the end of an authority set"
            );
        }
        let point = FinalizedPoint {
            number: last.number,
            hash: last.hash,
            parent_hash: last.parent_hash,
            authorities: next_set.unwrap_or(tip.authorities),
        };
        hashes.extend(headers.iter().map(|header| header.hash));
        let head_is_further = set_ended && !hashes.contains(&head);
        self.progress.chain(|chain| chain.extend(hashes, point));
        self.progress.save_if_due().await;
        Ok(head_is_further)
    }

    /// [`linked_proof`](Self::linked_proof) of a later block than the next one, up to `head`.
    /// The proof of a later block of a set has fewer headers.
    async fn later_proof(
        &self,
        tip: &FinalizedPoint,
        head: H256,
    ) -> anyhow::Result<(Vec<H256>, Vec<ProofHeader>)> {
        let next = tip.number + 1;
        let last = tip.number + HEADERS_UP;
        for first in (next + PROOF_STEP..=last).step_by(PROOF_STEP as usize) {
            match checked(|| self.linked_proof(tip, first)).await {
                Ok(Some(found)) => return Ok(found),
                Ok(None) => {}
                // A later set's proof: this set ended with one that is too large itself.
                Err(error) if is_of_other_votes(&error) => break,
                Err(error) if is_unproven(&error) => return Err(error),
                // There is no proof yet past the head.
                Err(_) if self.is_below(head, first).await? => break,
                Err(error) => return Err(error),
            }
        }
        Err(rejected(next, ProofError::FinalityProofTooLarge(next)))
    }

    /// The finality proof for `first`, and the blocks that lead there from `tip`: the hashes
    /// of those before `first`, and what the proof needs of the headers from it on. `None`
    /// if the proof is too large.
    ///
    /// The votes name no chain, so the same authorities may have signed as much for another
    /// one. That is why the blocks must follow the verified tip.
    async fn linked_proof(
        &self,
        tip: &FinalizedPoint,
        first: u32,
    ) -> anyhow::Result<Option<(Vec<H256>, Vec<ProofHeader>)>> {
        let set = &tip.authorities;
        let Some(proof) = self.finality_proof(first, Some(set)).await? else {
            return Ok(None);
        };
        let header = self.first_header(proof.hashes[0], first).await?;
        let mut hashes = self
            .hashes_below(tip.number, first - 1, header.parent_hash, |header| {
                set.goes_on_after(&ProofHeader::from(header))
            })
            .await?;
        hashes.push(header.parent_hash);
        if hashes.remove(0) != tip.hash {
            let error = format!(
                "the served blocks do not follow the verified {:?}",
                tip.hash
            );
            return Err(rejected(first, ProofError::HeaderMismatch(error)));
        }
        let headers = std::iter::once(header).chain(proof.headers).collect();
        Ok(Some((hashes, headers)))
    }

    /// The header of `hash`, the first block of a finality proof, which leaves it out. Its
    /// block is kept for [`block_emissions`](Self::block_emissions).
    async fn first_header(&self, hash: H256, number: u32) -> anyhow::Result<ProofHeader> {
        let (header, block) = checked(|| async {
            let (header, block) = self
                .block_or_header(hash)
                .await?
                .ok_or(BlockMissing(number.into()))?;
            verify_header(&header, hash, number).map_err(|err| rejected(number, err))?;
            Ok((header, block))
        })
        .await?;
        *self.kept_block() = block.map(|block| (hash.into(), block));
        Ok(ProofHeader::from(&header))
    }

    /// Links blocks down to `number` to the verified ones by parent hash. The headers come
    /// from finality proofs, whose votes are not needed here: a parent of a finalized
    /// block is final. Where the proofs are missing or do not lead to the verified blocks,
    /// the headers are read by their hashes, which another chain cannot get in the way of.
    async fn link_down(&self, number: u32) -> anyhow::Result<()> {
        loop {
            let (lowest, hash) = self.lowest()?;
            if number >= lowest {
                return Ok(());
            }
            let from = number.max(lowest.saturating_sub(LINK_DOWN_BLOCKS));
            match self.proven_hashes(from, lowest, hash).await {
                Ok(Some(hashes)) => {
                    self.progress.chain(|chain| chain.extend_down(hashes));
                }
                proven => {
                    if let Err(error) = proven
                        && let Some(count) = mpc_utils::throttle::check("midnight:proof-below")
                    {
                        tracing::warn!(
                            count,
                            height = from,
                            error = %format_args!("{error:#}"),
                            "midnight: no usable finality proof for old blocks; reading headers one at a time"
                        );
                    }
                    self.link_headers_down(from).await?;
                }
            }
        }
    }

    async fn link_headers_down(&self, number: u32) -> anyhow::Result<()> {
        loop {
            let (lowest, hash) = self.lowest()?;
            if number >= lowest {
                return Ok(());
            }
            let from = number.max(lowest.saturating_sub(HEADERS_KEPT_DOWN));
            let hashes = self.hashes_below(from, lowest, hash, |_| Ok(())).await?;
            self.progress.chain(|chain| chain.extend_down(hashes));
        }
    }

    /// The lowest block linked so far.
    fn lowest(&self) -> anyhow::Result<(u32, H256)> {
        self.progress
            .chain(|chain| chain.lowest())
            .context("the verified chain has no start")
    }

    /// The hashes of the blocks from `from` up to the parent of the verified block
    /// `verified` at `above`, from finality proofs. `None` if one is too large.
    async fn proven_hashes(
        &self,
        from: u32,
        above: u32,
        verified: H256,
    ) -> anyhow::Result<Option<Vec<H256>>> {
        let mut hashes = Vec::<H256>::new();
        let mut next = from;
        while next < above {
            let Some(proof) = self.finality_proof(next, None).await? else {
                return Ok(None);
            };
            if let Some(previous) = hashes.last() {
                self.child_header(proof.hashes[0], next, *previous).await?;
            }
            hashes.extend(proof.hashes);
            hashes.truncate((above - from) as usize + 1);
            next = from + hashes.len() as u32;
        }
        if hashes.len() > (above - from) as usize {
            if hashes.pop() != Some(verified) {
                return Err(rejected(
                    above,
                    ProofError::HeaderMismatch(format!(
                        "the served headers do not lead to the verified {verified:?}"
                    )),
                ));
            }
        } else if let Some(previous) = hashes.last() {
            self.child_header(verified, above, *previous).await?;
        }
        Ok(Some(hashes))
    }

    /// The hashes of the blocks from `from` up to the parent of the block `hash` at `number`,
    /// from one header at a time. Each header, that of `hash` too, must pass `verify`.
    async fn hashes_below(
        &self,
        from: u32,
        mut number: u32,
        mut hash: H256,
        verify: impl Fn(&Header) -> Result<(), ProofError>,
    ) -> anyhow::Result<Vec<H256>> {
        let mut hashes = Vec::new();
        while number > from {
            let header = self
                .header_at(hash, number, |header| {
                    verify_header(header, hash, number)?;
                    verify(header)
                })
                .await?;
            (number, hash) = (number - 1, header.parent_hash);
            hashes.push(hash);
        }
        hashes.reverse();
        Ok(hashes)
    }

    /// The header of the block `hash` at `number`, if it passes `verify`.
    pub(super) async fn header_at(
        &self,
        hash: H256,
        number: u32,
        verify: impl Fn(&Header) -> Result<(), ProofError>,
    ) -> anyhow::Result<Header> {
        checked(|| async {
            let header = self
                .reads
                .header(hash)
                .await?
                .ok_or(BlockMissing(number.into()))?;
            verify(&header).map_err(|err| rejected(number, err))?;
            Ok(header)
        })
        .await
    }

    /// The header of the block `hash` at `number`, checked to follow `parent`.
    async fn child_header(&self, hash: H256, number: u32, parent: H256) -> anyhow::Result<Header> {
        self.header_at(hash, number, |header| {
            verify_child(header, hash, number, parent)
        })
        .await
    }

    /// The finality proof for the block `first`, or `None` if it is too large. With
    /// `signers`, that set must have signed it.
    async fn finality_proof(
        &self,
        first: u32,
        signers: Option<&AuthoritySet>,
    ) -> anyhow::Result<Option<FinalityProof>> {
        // Under `checked` this doubles again, since a proof can also fail to link. The second
        // time another node may answer, with another cap. That one of them finds
        // the proof too large says more than a bad answer of the other.
        let mut unproven = None;
        let mut too_large = false;
        for _ in 0..2 {
            match self.sized_finality_proof(first, signers).await {
                Ok(Some(proof)) => return Ok(Some(proof)),
                Ok(None) => too_large = true,
                Err(error) if is_unproven(&error) => unproven = Some(error),
                Err(error) => return Err(error),
            }
        }
        if let Some(error) = unproven.filter(|_| !too_large) {
            return Err(error);
        }
        if let Some(count) = mpc_utils::throttle::check("midnight:proof-too-large") {
            tracing::warn!(
                count,
                height = first,
                "midnight: a finality proof is too large"
            );
        }
        Ok(None)
    }

    async fn sized_finality_proof(
        &self,
        first: u32,
        signers: Option<&AuthoritySet>,
    ) -> anyhow::Result<Option<FinalityProof>> {
        let bytes = match self.reads.finality_proof(first).await? {
            FinalityAnswer::Proof(bytes) => bytes,
            FinalityAnswer::TooLarge => return Ok(None),
            FinalityAnswer::Missing => {
                return Err(rejected(first, ProofError::FinalityProofMissing(first)));
            }
        };
        FinalityProof::decode(&bytes, first)
            .and_then(|proof| {
                signers.map_or(Ok(()), |set| proof.verify(set))?;
                Ok(Some(proof))
            })
            .map_err(|err| rejected(first, err))
    }

    /// What `keys` hold in the state after the verified block `header`, from one proof.
    pub(super) async fn prove_state<const N: usize>(
        &self,
        header: &Header,
        hash: H256,
        keys: [&[u8]; N],
    ) -> anyhow::Result<[Option<Vec<u8>>; N]> {
        checked(|| async {
            let nodes = self.reads.read_proof(&keys, hash).await?;
            let values = || -> Result<_, ProofError> {
                let state = StateProof::new(header.state_root, nodes)?;
                let mut values = [const { None }; N];
                for (value, key) in values.iter_mut().zip(keys) {
                    *value = state.read(key)?;
                }
                Ok(values)
            };
            values().map_err(|err| rejected(header.number, err))
        })
        .await
    }

    /// A block's header, with its body if that could be read. Ordinary body-read failures
    /// fall back to the header. Throttles retry inside `Reads::retry_read` without
    /// reaching that fallback. `None` means neither read found it.
    async fn block_or_header(
        &self,
        hash: H256,
    ) -> anyhow::Result<Option<(Header, Option<BlockDetails<SubstrateConfig>>)>> {
        let error = match self.reads.block_once(hash).await {
            Ok(Some(block)) => return Ok(Some((block.block.header.clone(), Some(block)))),
            Ok(None) => "the node has no block for it".to_owned(),
            Err(error) => format!("{error:#}"),
        };
        if let Some(count) = mpc_utils::throttle::check("midnight:block-unread") {
            tracing::warn!(
                count,
                block_hash = %BlockHash::from(hash),
                error,
                "midnight: a block could not be read; reading its header"
            );
        }
        Ok(self.reads.header(hash).await?.map(|header| (header, None)))
    }
}
