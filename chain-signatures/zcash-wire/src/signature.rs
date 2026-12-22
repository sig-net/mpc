//! DER-encoded ECDSA signatures as Zcash scripts carry them. The low-S
//! asymmetry is deliberate: encoding normalizes to low-S because that is
//! relay policy; parsing accepts high-S because consensus does.

use anyhow::{Context, ensure};
use k256::ecdsa::Signature;

/// The largest DER body a Zcash signature may carry: zcashd bounds the
/// script signature at 9..73 bytes *including* the trailing hash-type
/// byte (zcash/src/script/interpreter.cpp:117-119), so the DER body is
/// at most 72.
pub const MAX_DER_LEN: usize = 72;

/// Strict DER with `s` normalized low — a high-S script signature does
/// not relay; low-S is policy (zcash/src/policy/policy.h:30-38).
pub fn encode(r: &[u8; 32], s: &[u8; 32]) -> anyhow::Result<Vec<u8>> {
    let signature = Signature::from_scalars(*r, *s).context("r or s is not a valid scalar")?;
    Ok(signature
        .normalize_s()
        .unwrap_or(signature)
        .to_der()
        .as_bytes()
        .to_vec())
}

/// Strict DER into `(r, s)`, high-S accepted — consensus-valid on chain
/// (zcash/src/script/interpreter.cpp:197-201); only encoding normalizes.
pub fn parse(der: &[u8]) -> anyhow::Result<([u8; 32], [u8; 32])> {
    ensure!(
        der.len() <= MAX_DER_LEN,
        "DER body is {} bytes, at most {MAX_DER_LEN}",
        der.len()
    );
    let signature = Signature::from_der(der).context("not strict DER")?;
    let (r, s) = signature.split_bytes();
    let mut r_bytes = [0u8; 32];
    let mut s_bytes = [0u8; 32];
    r_bytes.copy_from_slice(&r);
    s_bytes.copy_from_slice(&s);
    Ok((r_bytes, s_bytes))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scalar(hex_str: &str) -> [u8; 32] {
        hex::decode(hex_str).unwrap().try_into().unwrap()
    }

    /// Both halves of the s range: secp256k1's order minus one (the
    /// curve's public constant), whose low form is one.
    const N_MINUS_1: &str = "fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364140";
    const ONE: &str = "0000000000000000000000000000000000000000000000000000000000000001";

    #[test]
    fn encodes_minimal_der_and_round_trips() {
        let one = scalar(ONE);
        let der = encode(&one, &one).unwrap();
        assert_eq!(der, vec![0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01]);
        assert_eq!(parse(&der).unwrap(), (one, one));
    }

    #[test]
    fn encoding_normalizes_high_s() {
        let r = scalar(ONE);
        let (parsed_r, parsed_s) = parse(&encode(&r, &scalar(N_MINUS_1)).unwrap()).unwrap();
        assert_eq!(parsed_r, r);
        assert_eq!(parsed_s, scalar(ONE));
        assert_eq!(
            encode(&r, &scalar(N_MINUS_1)).unwrap(),
            encode(&r, &scalar(ONE)).unwrap()
        );
    }

    #[test]
    fn parse_preserves_high_s() {
        let r = scalar(ONE);
        let s_high = scalar(N_MINUS_1);
        // DER from the raw scalars: only consensus rejects high-S, not `parse`
        let der = Signature::from_scalars(r, s_high).unwrap().to_der();
        assert_eq!(parse(der.as_bytes()).unwrap(), (r, s_high));
    }

    #[test]
    fn parse_rejects_non_der_and_oversize() {
        assert!(parse(&[]).is_err());
        // trailing byte after a complete sequence
        assert!(parse(&[0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01, 0x00]).is_err());
        assert!(parse(&[0x31, 0x06]).is_err());
        assert!(parse(&[0u8; MAX_DER_LEN + 1]).is_err());
    }
}
