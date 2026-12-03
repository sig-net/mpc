//! The Zcash transaction wire format: the transparent-only v5 (ZIP-225)
//! codec and the ZIP-244 digests — pure, with no RPC client. Transparent
//! (unshielded) only: shielded bundles appear as the empty ZIP-225 tail,
//! never decoded.

mod tx;

pub use tx::{
    AuthDigest, ConsensusBranchId, SigDigest, Tx, TxId, TxIn, TxOut, V5_VERSION, VERSION_GROUP_ID,
};