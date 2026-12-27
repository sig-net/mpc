//! Checks that a block, its body and its state are what Midnight finalized, whatever
//! the RPC serves. Nothing here does I/O: every function takes served bytes and what is
//! already verified, and returns verified data or a [`ProofError`].
//!
//! A verified header comes from a GRANDPA justification ([`finality`]) or from the
//! parent hash of another verified header. It fixes the block's body and, through a read
//! proof, any entry of its state ([`state`]), which includes the runtime code that
//! explains the bytes of the blocks after it ([`runtime`]).

pub(crate) mod chain;
pub(crate) mod finality;
pub(crate) mod runtime;
pub(crate) mod state;
#[cfg(test)]
#[expect(dead_code, reason = "some of it serves later tests")]
pub(crate) mod testing;

use sp_crypto_hashing::blake2_256;
use subxt::SubstrateConfig;
use subxt::ext::codec::{self, Encode as _};
use subxt::utils::H256;

pub(crate) type Header = <SubstrateConfig as subxt::Config>::Header;

/// Why an answer of the RPC was not accepted. [`reason`](Self::reason) is the label of
/// the log line and the metric.
#[derive(Debug, thiserror::Error)]
pub(crate) enum ProofError {
    #[error("the node does not have the trusted block {0:?}")]
    TrustedBlockMissing(H256),
    #[error("the node has no finality proof for block {0}")]
    FinalityProofMissing(u32),
    #[error("the finality proof for block {0} is too large, and no smaller one was found")]
    FinalityProofTooLarge(u32),
    #[error("the finality proof is malformed")]
    FinalityProofMalformed(#[source] anyhow::Error),
    #[error("the finality proof for block {wanted} only reaches block {target}")]
    FinalityProofStale { wanted: u32, target: u32 },
    #[error("the finality proof does not verify: {0}")]
    FinalityProofInvalid(String),
    #[error("block {0} forces an authority set change, which is not supported")]
    AuthorityChangeForced(u32),
    #[error("block {0} delays its authority set change, which is not supported")]
    AuthorityChangeDelayed(u32),
    #[error("block {0} pauses or resumes the authority set, which is not supported")]
    AuthoritySetPaused(u32),
    #[error("the header does not match: {0}")]
    HeaderMismatch(String),
    #[error("the body does not match the extrinsics root of block {0}")]
    BodyMismatch(u32),
    #[error("the state proof does not verify")]
    StateProofInvalid(#[source] anyhow::Error),
    #[error("the runtime code gave no metadata")]
    RuntimeUnusable(#[source] anyhow::Error),
    #[error("block {number} ran runtime {ran}, and the proven code is {proven}")]
    RuntimeMismatch {
        number: u32,
        ran: runtime::RuntimeSpec,
        proven: runtime::RuntimeSpec,
    },
}

impl ProofError {
    pub(crate) fn reason(&self) -> &'static str {
        match self {
            Self::TrustedBlockMissing(_) => "trusted-block-missing",
            Self::FinalityProofMissing(_) => "finality-proof-missing",
            Self::FinalityProofTooLarge(_) => "finality-proof-too-large",
            Self::FinalityProofMalformed(_) => "finality-proof-malformed",
            Self::FinalityProofStale { .. } => "finality-proof-stale",
            Self::FinalityProofInvalid(_) => "finality-proof-invalid",
            Self::AuthorityChangeForced(_) => "authority-change-forced",
            Self::AuthorityChangeDelayed(_) => "authority-change-delayed",
            Self::AuthoritySetPaused(_) => "authority-set-paused",
            Self::HeaderMismatch(_) => "header-mismatch",
            Self::BodyMismatch(_) => "body-mismatch",
            Self::StateProofInvalid(_) => "state-proof-invalid",
            Self::RuntimeUnusable(_) => "runtime-unusable",
            Self::RuntimeMismatch { .. } => "runtime-mismatch",
        }
    }
}

/// A codec error, whose own text already holds its causes. It names no source, or `{:#}`
/// would print each cause again.
#[derive(Debug, thiserror::Error)]
#[error("{0}")]
pub(crate) struct DecodeError(pub codec::Error);

pub(crate) fn header_hash(header: &Header) -> H256 {
    blake2_256(&header.encode()).into()
}

/// Checks that `header` is the block `hash`, at `number`.
pub(crate) fn verify_header(header: &Header, hash: H256, number: u32) -> Result<(), ProofError> {
    let served = header_hash(header);
    if served != hash {
        return Err(ProofError::HeaderMismatch(format!(
            "asked for {hash:?}, the served header hashes to {served:?}"
        )));
    }
    if header.number != number {
        return Err(ProofError::HeaderMismatch(format!(
            "block {hash:?} is block {}, not {number}",
            header.number
        )));
    }
    Ok(())
}
