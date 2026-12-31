//! Public interface types shared between the MPC contracts and their clients.
//!
//! Everything in this crate is part of the on-chain interface: the contracts
//! deserialize these exact types, so clients compiling against this crate are
//! wire-correct by construction. Node-internal types live in `mpc-primitives`.

mod bidirectional;
mod chain;
mod crypto;
mod requests;

pub use bidirectional::{BidirectionalTxId, RespondBidirectionalSerializedOutput};
pub use chain::{Chain, ChainFromError};
pub use crypto::{MAX_SECP256K1_SCALAR, PublicKey, ScalarExt, SignId, Signature, borsh_scalar};
pub use requests::SignRequest;

/// An MPC key version: which root key and derivation path format a key comes from.
pub type KeyVersion = u32;

/// Key version 2: its derivation path names the key version and the key's purpose.
pub const MPC_KEY_VERSION_2: KeyVersion = 2;
/// The lowest key version the network signs; it refuses requests below it.
pub const MIN_MPC_KEY_VERSION: KeyVersion = MPC_KEY_VERSION_2;
/// The highest key version the network signs; it refuses requests above it.
pub const LATEST_MPC_KEY_VERSION: KeyVersion = MPC_KEY_VERSION_2;
