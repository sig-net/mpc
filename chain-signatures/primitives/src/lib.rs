//! Node-internal primitives. Public interface types (used by contracts and
//! clients) live in `signet-primitives` and are re-exported here so node code
//! can keep a single import path.

/// Protocol 85 (nearcore 2.13.x) is required for contracts compiled with
/// near-sdk 5.29+ which use host functions like `chain_id` and `p256_verify`.
pub const SANDBOX_VERSION: &str = "2.13.1";

mod attestation;
mod backlog;
mod bidirectional;
mod chain;
mod crypto;
mod events;
mod requests;
mod tx_params;

pub use signet_primitives::*;

pub use attestation::{
    AttestationError, AttestationHasher, AttestationMetadata, AttestationOutcomeKind,
    PublishedAttestation,
};

pub use backlog::{
    CheckpointDigest, CheckpointWithResets, checkpoint_digest, empty_cumulative_digest,
    reset_checkpoint_digest,
};
pub use bidirectional::{
    BidirectionalTx, RespondBidirectionalEvent, RespondBidirectionalTx, SignBidirectionalEvent,
};
pub use chain::{ChainConfig, RespondEncoding, SerDeserFormat};
pub use crypto::{SignArgs, cbor_scalar};
pub use events::{ChainEvent, ExecutionOutcome, SignatureRespondedEvent};
pub use requests::{IndexedSignRequest, RequestKind, SignKind};
pub use tx_params::{
    Calldata, CalldataError, CompactMaybe, EvmAccessListEntry, EvmType2TxParams,
    TronTriggerSmartContractTxParams, TxParamType, TxParamTypeError, TxParams, ZcashTxInput,
    ZcashTxOutput, ZcashTxParams,
};
