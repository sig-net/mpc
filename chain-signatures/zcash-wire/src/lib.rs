//! Zcash transparent-transaction wire codec: ZIP-225 v5 transactions,
//! ZIP-244 digests, the carrier with its signing trailer, addresses,
//! branch table, and DER signatures. Shielded bundles appear only as the
//! empty ZIP-225 tail and are never decoded.

mod address;
mod branch;
mod carrier;
mod tx;

pub mod signature;

pub use address::{Network, ParseTAddressError, TAddress, hash160};
pub use branch::{ConsensusBranchId, NU5, NU6, NU6_1, NU6_2, NU6_3, NU7, is_zip225_epoch};
pub use carrier::{
    MAX_EXPIRY_HEIGHT, MAX_MONEY, MAX_OUTPUTS, OutPoint, SignedTransaction, ZcashCarrier,
    p2pkh_script,
};
pub use tx::{AuthDigest, SigDigest, Tx, TxId, TxIn, TxOut, V5_VERSION, VERSION_GROUP_ID};
