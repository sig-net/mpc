//! Property tests for the Zcash wire codec (see
//! `doc/fuzzing-and-chaos-testing.md` §3.3): generated transactions
//! round-trip through serialize/parse, parsers never panic on arbitrary
//! input, signatures round-trip up to the documented low-S
//! normalization, display hex round-trips, and generated carriers pass
//! the strict admission parse byte-identically.

use mpc_zcash_wire::signature::{MAX_DER_LEN, encode, parse};
use mpc_zcash_wire::{
    ConsensusBranchId, NU5, NU6, NU6_1, NU6_2, NU6_3, NU7, OutPoint, Tx, TxId, TxIn, TxOut,
    ZcashCarrier, p2pkh_script,
};
use proptest::prelude::*;

/// secp256k1's group order
/// (`fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141`),
/// big-endian — `n - s` is the high-S twin.
const ORDER: [u8; 32] = [
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe,
    0xba, 0xae, 0xdc, 0xe6, 0xaf, 0x48, 0xa0, 0x3b, 0xbf, 0xd2, 0x5e, 0x8c, 0xd0, 0x36, 0x41, 0x41,
];

/// `n - s` for a 32-byte big-endian scalar `s` (`1 <= s < n`).
fn n_minus(s: &[u8; 32]) -> [u8; 32] {
    let mut out = [0u8; 32];
    let mut borrow = 0u8;
    for i in (0..32).rev() {
        let (diff, over) = ORDER[i].overflowing_sub(s[i]);
        let (diff, over_2) = diff.overflowing_sub(borrow);
        out[i] = diff;
        borrow = (over || over_2) as u8;
    }
    out
}

/// The low-S form `signature::encode` normalizes to: `min(s, n - s)`
/// (big-endian byte order is numeric order).
fn low_s(s: &[u8; 32]) -> [u8; 32] {
    (*s).min(n_minus(s))
}

/// A scalar `signature::encode` must accept: the mapped bytes are
/// `< 2^255` (top bit cleared), hence `< n`, and nonzero (low bit set),
/// hence a valid secp256k1 scalar. `k256`'s `from_scalars` rejects only
/// zero and `>= n`, so this sufficient condition covers acceptance.
fn valid_scalar() -> impl Strategy<Value = [u8; 32]> {
    any::<[u8; 32]>().prop_map(|mut bytes| {
        bytes[0] &= 0x7f;
        bytes[31] |= 1;
        bytes
    })
}

fn tx_in() -> impl Strategy<Value = TxIn> {
    (
        any::<[u8; 32]>(),
        any::<u32>(),
        prop::collection::vec(any::<u8>(), 0..=300),
        any::<u32>(),
    )
        .prop_map(|(prevout_txid, prevout_n, script_sig, sequence)| TxIn {
            prevout_txid: TxId::new(prevout_txid),
            prevout_n,
            script_sig,
            sequence,
        })
}

fn tx_out() -> impl Strategy<Value = TxOut> {
    (any::<u64>(), prop::collection::vec(any::<u8>(), 0..=300)).prop_map(|(value, script)| TxOut {
        value,
        script_pubkey: script,
    })
}

/// Any `Tx` value: `Tx::parse` imposes no epoch, amount or script-shape
/// restrictions (serializer writes the fixed version/group and minimal
/// CompactSize itself), so every generated value must round-trip.
/// Script lengths run past 252 so the `0xfd` CompactSize arm is reached.
fn valid_tx() -> impl Strategy<Value = Tx> {
    (
        any::<u32>(),
        any::<u32>(),
        any::<u32>(),
        prop::collection::vec(tx_in(), 0..=3),
        prop::collection::vec(tx_out(), 0..=3),
    )
        .prop_map(|(branch, lock_time, expiry_height, inputs, outputs)| Tx {
            consensus_branch_id: ConsensusBranchId::new(branch),
            lock_time,
            expiry_height,
            inputs,
            outputs,
        })
}

fn p2pkh_outputs() -> impl Strategy<Value = Vec<TxOut>> {
    prop::collection::vec((any::<[u8; 20]>(), 1u64..=1_000_000u64), 1..=2).prop_map(|outputs| {
        outputs
            .into_iter()
            .map(|(hash160, value)| TxOut {
                value,
                script_pubkey: p2pkh_script(&hash160).to_vec(),
            })
            .collect()
    })
}

/// Carrier bytes `ZcashCarrier::parse` must accept, with the txid and
/// outpoint the parse must recover: pinned ZIP-225 branch, one unsigned
/// max-sequence input whose prevout is never the coinbase null pair,
/// 1-2 positive-value P2PKH outputs summing to at most the trailer
/// amount, and a P2PKH trailer script.
fn valid_carrier() -> impl Strategy<Value = (Vec<u8>, TxId, OutPoint)> {
    (
        prop::sample::select(vec![NU5, NU6, NU6_1, NU6_2, NU6_3, NU7]),
        any::<[u8; 32]>(),
        any::<u32>(),
        p2pkh_outputs(),
        0u64..=1_000_000u64,
        any::<[u8; 20]>(),
    )
        .prop_map(
            |(branch, prevout_txid, prevout_n, outputs, extra, trailer_hash)| {
                // Never the coinbase-reserved null pair (zero txid, u32::MAX).
                let prevout_n = if prevout_txid == [0u8; 32] && prevout_n == u32::MAX {
                    0
                } else {
                    prevout_n
                };
                // Trailer amount covers the output sum (each output <= 1e6,
                // at most two of them, so this stays far below MAX_MONEY).
                let input_amount: u64 =
                    outputs.iter().map(|output| output.value).sum::<u64>() + extra;
                let tx = Tx {
                    consensus_branch_id: branch,
                    lock_time: 0,
                    expiry_height: 0,
                    inputs: vec![TxIn {
                        prevout_txid: TxId::new(prevout_txid),
                        prevout_n,
                        script_sig: Vec::new(),
                        sequence: u32::MAX,
                    }],
                    outputs,
                };
                let txid = tx.txid();
                let outpoint = OutPoint::new(TxId::new(prevout_txid), prevout_n)
                    .expect("prevout adjusted away from the null pair");
                let bytes = tx
                    .serialize()
                    .into_iter()
                    .chain(input_amount.to_le_bytes())
                    .chain(p2pkh_script(&trailer_hash))
                    .collect();
                (bytes, txid, outpoint)
            },
        )
}

proptest! {
    /// §3.1/§3.3: arbitrary bytes fed to `Tx::parse` never panic. When
    /// they parse, the value is the weaker true invariant: re-serializing
    /// (canonical minimal CompactSize) and re-parsing returns the same
    /// `Tx`. Byte-identity with the *input* is not asserted here —
    /// `Tx::parse` accepts non-minimal CompactSize, which re-encodes
    /// minimally and differs.
    #[test]
    fn tx_parse_of_arbitrary_bytes_never_panics(bytes in prop::collection::vec(any::<u8>(), 0..512)) {
        if let Ok(tx) = Tx::parse(&bytes) {
            let serialized = tx.serialize();
            let reparsed = Tx::parse(&serialized)
                .expect("serialize(parse(bytes)) must re-parse");
            prop_assert_eq!(&reparsed, &tx);
            prop_assert_eq!(reparsed.txid(), tx.txid());
        }
    }

    /// §3.3: for every generated `Tx`, `parse(serialize(tx)) == tx`
    /// (hence equal txids) and `serialize(parse(serialize(tx))) ==
    /// serialize(tx)`.
    #[test]
    fn tx_serialize_parse_roundtrips(tx in valid_tx()) {
        let bytes = tx.serialize();
        let parsed = Tx::parse(&bytes).expect("serialize(generated tx) must parse");
        prop_assert_eq!(&parsed.txid(), &tx.txid());
        prop_assert_eq!(parsed.serialize(), bytes);
        prop_assert_eq!(parsed, tx);
    }

    /// §3.1: no proper prefix of a valid serialization parses — counts
    /// and length prefixes still name the missing items, and the
    /// shielded tail is part of the required bytes.
    #[test]
    fn tx_parse_rejects_every_truncation_of_generated_valid_bytes(
        (tx, cut_seed) in (valid_tx(), any::<u32>())
    ) {
        let bytes = tx.serialize();
        let cut = (cut_seed as usize) % bytes.len();
        prop_assert!(Tx::parse(&bytes[..cut]).is_err());
    }

    /// §3.1/§3.3: arbitrary bytes fed to `signature::parse` never panic
    /// and never exceed `MAX_DER_LEN`. An accepted pair is a pair of
    /// valid scalars, so `encode` must accept it, and parsing that DER
    /// yields the same `r` with `s` normalized to its low twin.
    #[test]
    fn signature_parse_of_arbitrary_bytes_never_panics(bytes in prop::collection::vec(any::<u8>(), 0..128)) {
        if let Ok((r, s)) = parse(&bytes) {
            prop_assert!(bytes.len() <= MAX_DER_LEN);
            let der = encode(&r, &s).expect("parse yielded valid scalars");
            prop_assert!(der.len() <= MAX_DER_LEN);
            let (parsed_r, parsed_s) = parse(&der).expect("encode output must parse");
            prop_assert_eq!(parsed_r, r);
            prop_assert_eq!(parsed_s, low_s(&s));
        }
    }

    /// §3.3 (asymmetric round-trip): `parse(encode(r, s)) == (r,
    /// low_s(s))` — not identity on `s`, because `encode` normalizes
    /// high-S and `parse` preserves it. Encoding is idempotent on its
    /// own output.
    #[test]
    fn signature_encode_parse_roundtrips_to_low_s(
        (r, s) in (valid_scalar(), valid_scalar())
    ) {
        let der = encode(&r, &s).expect("generated scalars are valid secp256k1 scalars");
        prop_assert!(der.len() <= MAX_DER_LEN);
        let (parsed_r, parsed_s) = parse(&der).expect("encode output must parse");
        prop_assert_eq!(parsed_r, r);
        prop_assert_eq!(parsed_s, low_s(&s));
        prop_assert_eq!(encode(&parsed_r, &parsed_s).expect("low-S scalars encode"), der);
    }

    /// §3.1: arbitrary strings fed to `TxId::from_display_hex` never
    /// panic.
    #[test]
    fn txid_from_display_hex_never_panics_on_arbitrary_strings(s in any::<String>()) {
        let _ = TxId::from_display_hex(&s);
    }

    /// §3.3: display hex round-trips for every generated 32-byte
    /// identifier; the display form is the reversed-byte hex.
    #[test]
    fn txid_display_hex_roundtrips(bytes in any::<[u8; 32]>()) {
        let txid = TxId::new(bytes);
        let display = txid.to_display_hex();
        let mut reversed = bytes;
        reversed.reverse();
        prop_assert_eq!(
            TxId::from_display_hex(&display).expect("display hex must parse"),
            txid
        );
        prop_assert_eq!(display, hex::encode(reversed));
    }

    /// §3.3: hex decoding to any length other than 32 bytes is `Err`;
    /// at 32 bytes the parsed identifier is the byte-reversal of the
    /// decoded display bytes.
    #[test]
    fn txid_from_display_hex_rejects_wrong_lengths(bytes in prop::collection::vec(any::<u8>(), 0..64)) {
        let parsed = TxId::from_display_hex(&hex::encode(&bytes));
        if bytes.len() == 32 {
            let mut expected = bytes;
            expected.reverse();
            let parsed_txid = parsed.expect("32-byte display hex must parse");
            prop_assert_eq!(
                parsed_txid.as_bytes().as_slice(),
                expected.as_slice()
            );
        } else {
            prop_assert!(parsed.is_err());
        }
    }

    /// §3.3/§3.1: arbitrary bytes fed to `ZcashCarrier::parse` never
    /// panic. An accepted carrier re-encodes to exactly the input bytes
    /// (the admission parse already required the canonical tx encoding
    /// and preserves the trailer verbatim, so `unsigned_bytes` is the
    /// identity on accepted inputs) and re-parses to itself.
    #[test]
    fn carrier_parse_of_arbitrary_bytes_never_panics(bytes in prop::collection::vec(any::<u8>(), 0..512)) {
        if let Ok(carrier) = ZcashCarrier::parse(&bytes) {
            prop_assert_eq!(carrier.unsigned_bytes(), bytes);
            let reparsed = ZcashCarrier::parse(&carrier.unsigned_bytes())
                .expect("accepted carrier bytes must re-parse");
            prop_assert_eq!(reparsed, carrier);
        }
    }

    /// §3.3: generated carriers satisfying the admission shape parse,
    /// recover the generated txid/outpoint, and re-encode byte-identically.
    #[test]
    fn carrier_of_generated_valid_bytes_roundtrips(
        (bytes, txid, outpoint) in valid_carrier()
    ) {
        let carrier = ZcashCarrier::parse(&bytes).expect("generated carrier must parse");
        prop_assert_eq!(carrier.unsigned_bytes(), bytes);
        prop_assert_eq!(carrier.txid(), txid);
        prop_assert_eq!(carrier.outpoint(), outpoint);
    }
}
