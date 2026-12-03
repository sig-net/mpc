//! The Zcash transaction wire format: the transparent-only v5 (ZIP-225)
//! messages, their canonical parse, the ZIP-244 digests, the carrier and its
//! signing trailer, address forms, and the consensus branch table — pure,
//! with no RPC client. The chain integration (`mpc-chain-zcash`) and the
//! bidirectional signing path both build on it. Transparent (unshielded)
//! only: shielded bundles appear as the empty ZIP-225 tail, never decoded.

mod tx;

pub use tx::{
    AuthDigest, ConsensusBranchId, SigDigest, Tx, TxId, TxIn, TxOut, V5_VERSION, VERSION_GROUP_ID,
};