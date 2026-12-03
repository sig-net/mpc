//! The Zcash transaction wire format: the transparent-only v5 (ZIP-225)
//! codec and the ZIP-244 digests, address forms, the consensus branch
//! table, and the DER signature encoding — pure, with no RPC client.
//! Transparent (unshielded) only: shielded bundles appear as the empty
//! ZIP-225 tail, never decoded.

mod address;
mod branch;
mod tx;

pub mod signature;

pub use address::{Network, ParseTAddressError, TAddress, hash160};
pub use branch::{
    ConsensusBranchId, NU5, NU6, NU6_1, NU6_2, NU6_3, NU7, is_zip225_epoch,
};
pub use tx::{AuthDigest, SigDigest, Tx, TxId, TxIn, TxOut, V5_VERSION, VERSION_GROUP_ID};
