//! Transparent P2PKH address forms: hash160 under a mainnet or testnet
//! base58check prefix. P2SH and shielded forms are out of scope.

use std::fmt;
use std::str::FromStr;

use ripemd::Ripemd160;
use sha2::{Digest as _, Sha256};

/// The network an address form belongs to. Regtest shares the testnet
/// prefixes (zebra-chain/src/parameters/network.rs:78-96).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Network {
    Mainnet,
    Testnet,
}

impl Network {
    /// P2PKH prefixes: `[0x1c, 0xb8]` mainnet, `[0x1d, 0x25]` testnet
    /// (zcash/src/chainparams.cpp:156, 544).
    fn p2pkh_prefix(self) -> [u8; 2] {
        match self {
            Network::Mainnet => [0x1c, 0xb8],
            Network::Testnet => [0x1d, 0x25],
        }
    }
}

/// HASH160 — RIPEMD-160(SHA-256) — the P2PKH commitment to a public key.
pub fn hash160(bytes: &[u8]) -> [u8; 20] {
    let digest = Ripemd160::digest(Sha256::digest(bytes));
    let mut hash = [0u8; 20];
    hash.copy_from_slice(&digest);
    hash
}

/// A transparent P2PKH address: `prefix ‖ hash160`, base58check-encoded
/// on the wire. Only constructible from a hash160 or a parsed string, so
/// the prefix is always one of the two P2PKH prefixes.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct TAddress([u8; 22]);

impl TAddress {
    pub fn from_hash160(network: Network, hash160: [u8; 20]) -> Self {
        let mut bytes = [0u8; 22];
        bytes[..2].copy_from_slice(&network.p2pkh_prefix());
        bytes[2..].copy_from_slice(&hash160);
        TAddress(bytes)
    }

    pub fn network(&self) -> Network {
        match self.0[..2] {
            [0x1c, 0xb8] => Network::Mainnet,
            _ => Network::Testnet,
        }
    }

    pub fn hash160(&self) -> [u8; 20] {
        self.0[2..].try_into().unwrap()
    }

    fn base58check(&self) -> String {
        let checksum = base58check_checksum(&self.0);
        let mut buf = [0u8; 26];
        buf[..22].copy_from_slice(&self.0);
        buf[22..].copy_from_slice(&checksum);
        bs58::encode(buf).into_string()
    }
}

impl fmt::Display for TAddress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.base58check())
    }
}

impl fmt::Debug for TAddress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "TAddress({})", self.base58check())
    }
}

impl FromStr for TAddress {
    type Err = ParseTAddressError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let decoded = bs58::decode(s)
            .into_vec()
            .map_err(ParseTAddressError::Base58)?;
        if decoded.len() != 26 {
            return Err(ParseTAddressError::Length(decoded.len()));
        }
        let (payload, checksum) = decoded.split_at(22);
        if checksum != base58check_checksum(payload) {
            return Err(ParseTAddressError::Checksum);
        }
        let prefix = [payload[0], payload[1]];
        if prefix != Network::Mainnet.p2pkh_prefix() && prefix != Network::Testnet.p2pkh_prefix() {
            return Err(ParseTAddressError::Prefix(prefix));
        }
        let mut bytes = [0u8; 22];
        bytes.copy_from_slice(payload);
        Ok(TAddress(bytes))
    }
}

/// Transparent address parsing errors.
#[derive(Debug, thiserror::Error)]
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ParseTAddressError {
    #[error("invalid base58: {0}")]
    Base58(#[from] bs58::decode::Error),
    #[error("expected 26 bytes (22 payload + 4 checksum), got {0}")]
    Length(usize),
    #[error("base58check checksum mismatch")]
    Checksum,
    #[error("expected a P2PKH prefix [0x1c,0xb8] or [0x1d,0x25], got {0:#04x?}")]
    Prefix([u8; 2]),
}

/// First four bytes of double-SHA256, per the base58check reference
/// (zcash/src/base58.cpp).
fn base58check_checksum(payload: &[u8]) -> [u8; 4] {
    let h = Sha256::digest(Sha256::digest(payload));
    [h[0], h[1], h[2], h[3]]
}

#[cfg(test)]
mod tests {
    use super::*;

    // The miner address of tests/fixtures/regtest-coinbase-1.json, as
    // Zebra renders it on regtest.
    #[test]
    fn known_regtest_vector() {
        let address: TAddress = "tmYjAZFpvdDXTaJrq2WikAntitBNJJo9VSo".parse().unwrap();
        assert_eq!(address.network(), Network::Testnet);
        assert_eq!(
            hex::encode(address.hash160()),
            "fc7250a211deddc70ee5a2738de5f07817351cef"
        );
        assert_eq!(address.to_string(), "tmYjAZFpvdDXTaJrq2WikAntitBNJJo9VSo");
        assert_eq!(
            TAddress::from_hash160(
                Network::Testnet,
                hex::decode("fc7250a211deddc70ee5a2738de5f07817351cef")
                    .unwrap()
                    .try_into()
                    .unwrap()
            ),
            address
        );
    }

    #[test]
    fn round_trips_both_prefixes() {
        for network in [Network::Mainnet, Network::Testnet] {
            let hash160 = [0xab; 20];
            let address = TAddress::from_hash160(network, hash160);
            let parsed: TAddress = address.to_string().parse().unwrap();
            assert_eq!(parsed, address);
            assert_eq!(parsed.network(), network);
            assert_eq!(parsed.hash160(), hash160);
        }
    }

    #[test]
    fn rejects_corrupted_and_foreign_forms() {
        // corrupts the 4-byte checksum while keeping a valid-length payload
        let mut corrupted = [0u8; 26];
        corrupted[..2].copy_from_slice(&[0x1c, 0xb8]);
        corrupted[2..].fill(0x11);
        let string = bs58::encode(corrupted).into_string();
        assert!(matches!(
            string.parse::<TAddress>(),
            Err(ParseTAddressError::Checksum)
        ));

        // the P2SH mainnet prefix [0x1c, 0xbd] (zcash/src/chainparams.cpp:158)
        // with a valid checksum is out of scope
        let mut p2sh = [0u8; 26];
        p2sh[..2].copy_from_slice(&[0x1c, 0xbd]);
        p2sh[2..].fill(0x11);
        let checksum = base58check_checksum(&p2sh[..22]);
        p2sh[22..].copy_from_slice(&checksum);
        let string = bs58::encode(p2sh).into_string();
        assert!(matches!(
            string.parse::<TAddress>(),
            Err(ParseTAddressError::Prefix(_))
        ));

        // empty string decodes to a 0-byte payload
        assert!(matches!(
            "".parse::<TAddress>(),
            Err(ParseTAddressError::Length(_))
        ));
    }
}
