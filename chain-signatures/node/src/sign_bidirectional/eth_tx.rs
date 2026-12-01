//! Ethereum wire encoding for signing: re-encoding unsigned payloads with
//! the signature fields appended.

use alloy::consensus::constants::EIP1559_TX_TYPE_ID;
use alloy::primitives::keccak256;
use rlp::{Rlp, RlpStream};

pub use mpc_chain_integration_core::utils::payload::{derive_user_address, public_key_to_address};

/// Fields of an unsigned EIP-1559 or EIP-155 legacy transaction.
pub(crate) const UNSIGNED_TX_FIELDS: usize = 9;
/// Signature fields appended to a signed transaction: `v`/`y_parity`, `r`, `s`.
const SIGNATURE_FIELDS: usize = 3;
/// Index of `chain_id` in an unsigned EIP-155 legacy transaction; the fields
/// before it are kept when signing.
pub(crate) const LEGACY_CHAIN_ID_INDEX: usize = 6;
/// EIP-155: `v = chain_id * 2 + 35 + y_parity`.
const EIP155_V_OFFSET: u64 = 35;

pub(crate) fn sign_and_hash_eip1559_from_unsigned(
    unsigned: &[u8], // may be 0x02||RLP(body) or just RLP(body)
    r: &[u8],
    s: &[u8],
    y_parity: bool,
) -> anyhow::Result<[u8; 32]> {
    // Strip optional type prefix
    let (_, body) = match unsigned.first().copied() {
        Some(EIP1559_TX_TYPE_ID) => (true, &unsigned[1..]),
        _ => (false, unsigned),
    };

    // Decode the 9-field unsigned body
    let rlp = Rlp::new(body);
    anyhow::ensure!(rlp.is_list(), "unsigned 1559 payload must be an RLP list");
    anyhow::ensure!(
        rlp.item_count()? == UNSIGNED_TX_FIELDS,
        "unexpected 1559 unsigned field count"
    );

    // Re-encode with signature fields appended
    let mut srlp = EthereumTxRlp::new_list(UNSIGNED_TX_FIELDS + SIGNATURE_FIELDS);
    for i in 0..UNSIGNED_TX_FIELDS {
        srlp.append_raw_field(rlp.at(i)?.as_raw());
    }
    let y: u8 = if y_parity { 1 } else { 0 };
    srlp.append_u8(y);
    srlp.append_uint_bytes(r);
    srlp.append_uint_bytes(s);

    let srlp_body = srlp.as_raw(); // &[u8]
    let mut signed_bytes = Vec::with_capacity(1 + srlp_body.len());
    signed_bytes.push(EIP1559_TX_TYPE_ID);
    signed_bytes.extend_from_slice(srlp_body);

    let hash = keccak256(&signed_bytes);
    Ok(hash.into())
}

pub(crate) fn sign_and_hash_legacy_from_unsigned(
    unsigned_rlp: &[u8], // the exact preimage you hashed (… , chainId, 0, 0)
    chain_id: Option<u64>,
    r: &[u8],
    s: &[u8],
    y_parity: bool,
) -> anyhow::Result<[u8; 32]> {
    let rlp = Rlp::new(unsigned_rlp);
    anyhow::ensure!(rlp.is_list(), "unsigned legacy must be an RLP list");
    anyhow::ensure!(
        rlp.item_count()? >= UNSIGNED_TX_FIELDS,
        "unexpected legacy unsigned field count"
    );

    let mut out = EthereumTxRlp::new_list(UNSIGNED_TX_FIELDS);
    for i in 0..LEGACY_CHAIN_ID_INDEX {
        out.append_raw_field(rlp.at(i)?.as_raw());
    }
    // Checked: `chain_id` is attacker-controlled bytes (admission runs this decode
    // on every observed request event), and 35 + 2 * chain_id overflows for ids
    // near u64::MAX.
    let v: u64 = chain_id
        .unwrap_or(0)
        .checked_mul(2)
        .and_then(|doubled| doubled.checked_add(EIP155_V_OFFSET + u64::from(y_parity)))
        .ok_or_else(|| anyhow::anyhow!("legacy chain_id too large"))?;
    out.append_u64(v);
    out.append_uint_bytes(r);
    out.append_uint_bytes(s);

    let signed_bytes = out.into_vec();
    let hash = alloy::primitives::keccak256(&signed_bytes);
    Ok(hash.into())
}

pub(crate) struct EthereumTxRlp {
    stream: RlpStream,
}

impl EthereumTxRlp {
    pub(crate) fn new_list(len: usize) -> Self {
        Self {
            stream: RlpStream::new_list(len),
        }
    }

    fn append_raw_field(&mut self, raw: &[u8]) {
        self.stream.append_raw(raw, 1);
    }

    fn append_u8(&mut self, value: u8) {
        self.stream.append(&value);
    }

    pub(crate) fn append_u64(&mut self, value: u64) {
        self.stream.append(&value);
    }

    fn append_uint_bytes(&mut self, value: &[u8]) {
        let first_nonzero = value
            .iter()
            .position(|&byte| byte != 0)
            .unwrap_or(value.len());
        if first_nonzero == value.len() {
            self.stream.append_empty_data();
            return;
        }

        self.stream.append(&value[first_nonzero..].to_vec());
    }

    fn as_raw(&self) -> &[u8] {
        self.stream.as_raw()
    }

    pub(crate) fn into_vec(self) -> Vec<u8> {
        self.stream.out().to_vec()
    }
}

/// An unsigned EIP-1559 legacy-shaped RLP body with a 20-byte call target
/// and `chain_id`, `0`, `0` appended: `[nonce, gasPrice, gasLimit, to,
/// value, data, chain_id, 0, 0]`, nine fields.
#[cfg(test)]
pub(crate) fn legacy_tx(chain_id: u64) -> Vec<u8> {
    let mut rlp = EthereumTxRlp::new_list(9);
    // nonce, gas price, gas limit
    for _ in 0..3 {
        rlp.append_u64(0);
    }
    rlp.stream.append(&vec![0x11u8; 20]);
    // value, data
    for _ in 0..2 {
        rlp.append_u64(0);
    }
    rlp.append_u64(chain_id);
    rlp.append_u64(0);
    rlp.append_u64(0);
    rlp.into_vec()
}

#[cfg(test)]
mod derive_tests {
    use super::derive_user_address;
    use alloy::primitives::Address;
    use k256::elliptic_curve::sec1::FromEncodedPoint;
    use k256::{AffinePoint, EncodedPoint};
    use mpc_crypto::{KeyPurpose, derive_epsilon};
    use mpc_primitives::Chain;
    use mpc_primitives::LEGACY_MPC_KEY_VERSION_0;

    #[test]
    fn derive_user_address_matches_golden() {
        let mpc_key = "045b4fa179e005361fd858f8a6f896d7afc23a53d3f95d6566a88cde954e7b2f1cb77c554705c35d4ffced67aeafbcda46d9d89d6f200c3a3d109f92872863b3dc";
        let account_id = "dev-20250212213501-93636560094065.test.near";
        let mpc_pk = hex::decode(mpc_key).unwrap();
        let mpc_pk = EncodedPoint::from_bytes(mpc_pk).unwrap();
        let mpc_pk = AffinePoint::from_encoded_point(&mpc_pk).unwrap();
        let derivation_epsilon = derive_epsilon(
            LEGACY_MPC_KEY_VERSION_0,
            Chain::NEAR,
            KeyPurpose::Plain {
                sender: account_id,
                path: "test",
            },
        )
        .unwrap();
        let expected: Address = "0x083c8776b5e447e91bae43b7883a92a9bdb66d1d"
            .parse()
            .unwrap();

        assert_eq!(derive_user_address(mpc_pk, derivation_epsilon), expected);
    }
}

#[cfg(test)]
mod tests {
    use super::sign_and_hash_eip1559_from_unsigned;
    use alloy::consensus::{SignableTransaction, TxEip1559};
    use alloy::eips::eip2718::Encodable2718;
    use alloy::primitives::{Bytes, FixedBytes, Signature, TxKind, U256};

    #[test]
    fn eip1559_hash_matches_alloy_for_create_with_leading_zero_r() {
        let tx = TxEip1559 {
            chain_id: 31_337,
            nonce: 3,
            gas_limit: 100_000,
            max_fee_per_gas: 100_000_000_000,
            max_priority_fee_per_gas: 1_000_000_000,
            to: TxKind::Create,
            value: U256::ZERO,
            access_list: Default::default(),
            input: Bytes::new(),
        };
        let unsigned = tx.encoded_for_signing();
        let mut r = [0u8; 32];
        let mut s = [0u8; 32];
        r[31] = 1;
        s[31] = 2;

        let hash = sign_and_hash_eip1559_from_unsigned(&unsigned, &r, &s, true).unwrap();

        let signed = tx
            .into_signed(Signature::from_scalars_and_parity(
                FixedBytes::from_slice(&r),
                FixedBytes::from_slice(&s),
                true,
            ))
            .encoded_2718();
        let expected_hash: [u8; 32] = alloy::primitives::keccak256(&signed).into();

        assert_eq!(hash, expected_hash);
    }
}
