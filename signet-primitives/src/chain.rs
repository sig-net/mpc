use borsh::{BorshDeserialize, BorshSerialize};
use serde::{Deserialize, Serialize};
use std::{fmt, str::FromStr};

/// Supported blockchain networks.
/// Removing a variant never renumbers the rest, and a
/// retired tag is never reused: new chains take the next free number.
#[repr(u8)]
#[derive(
    BorshDeserialize,
    BorshSerialize,
    Serialize,
    Deserialize,
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    enum_map::Enum,
)]
#[borsh(use_discriminant = true)]
pub enum Chain {
    NEAR = 0,
    Ethereum = 1,
    Solana = 2,
    Bitcoin = 3,
    // 4: Hydration, removed in #1796
    Canton = 5,
    Midnight = 6,
    Tron = 7,
    Zcash = 8,
}

#[derive(Debug, PartialEq, Eq, Clone, thiserror::Error)]
pub enum ChainFromError {
    #[error("unknown CAIP-2 chain ID: {0}")]
    UnknownCaip2Id(String),
    #[error("unknown deprecated chain ID: {0}")]
    UnknownDeprecatedId(String),
}

impl Chain {
    pub const fn as_str(&self) -> &'static str {
        match self {
            Chain::NEAR => "NEAR",
            Chain::Ethereum => "Ethereum",
            Chain::Solana => "Solana",
            Chain::Bitcoin => "Bitcoin",
            Chain::Canton => "Canton",
            Chain::Midnight => "Midnight",
            Chain::Tron => "Tron",
            Chain::Zcash => "Zcash",
        }
    }

    pub const fn iter() -> [Chain; 8] {
        [
            Chain::NEAR,
            Chain::Ethereum,
            Chain::Solana,
            Chain::Bitcoin,
            Chain::Canton,
            Chain::Midnight,
            Chain::Tron,
            Chain::Zcash,
        ]
    }

    pub fn deprecated_chain_id(&self) -> &'static str {
        match self {
            Chain::NEAR => "0x18d",
            Chain::Ethereum => "0x1",
            Chain::Solana => "0x800001f5",
            Chain::Bitcoin => "bip122:000000000019d6689c085ae165831e93",
            Chain::Canton => "canton:global",
            Chain::Midnight => "midnight:mainnet",
            Chain::Tron => "tron:mainnet",
            // No key version 0 keys were ever derived for it, so it has no
            // pre-registration id.
            Chain::Zcash => self.caip2_chain_id(),
        }
    }

    pub fn caip2_chain_id(&self) -> &'static str {
        match self {
            Chain::NEAR => "near:mainnet",
            Chain::Ethereum => "eip155:1",
            Chain::Solana => "solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp",
            Chain::Bitcoin => "bip122:000000000019d6689c085ae165831e93",
            // Synthetic — Canton has no registered CAIP-2 namespace in
            // ChainAgnostic/namespaces. "canton:global" follows the
            // namespace:reference format as a project-local identifier.
            Chain::Canton => "canton:global",
            // No `midnight` namespace is registered in ChainAgnostic/namespaces:
            // MIP-0008 proposes one but is Draft with the reference format still
            // open. Must stay byte-identical to the chain-id constant in
            // `@sig-net/midnight`, which integrators derive expected keys with.
            Chain::Midnight => "midnight:mainnet",
            // ChainAgnostic/namespaces `tron/caip2.md` (Draft): the reference is the
            // decimal chain id, the genesis block hash's last 4 bytes (TIP-474).
            Chain::Tron => "tron:728126428",
            // ChainAgnostic/namespaces bip122/caip2.md: the first 16 bytes of
            // the genesis block hash; must stay byte-identical to the SDK's
            // executionDest.
            Chain::Zcash => "bip122:00040fe8ec8471911baa1db1266ea15d",
        }
    }

    pub fn from_caip2_chain_id(chain_id: &str) -> Result<Self, ChainFromError> {
        Self::iter()
            .into_iter()
            .find(|chain| chain.caip2_chain_id() == chain_id)
            .ok_or_else(|| ChainFromError::UnknownCaip2Id(chain_id.to_string()))
    }
}

impl fmt::Display for Chain {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.as_str())
    }
}

impl FromStr for Chain {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.to_lowercase().as_str() {
            "near" => Ok(Chain::NEAR),
            "ethereum" | "eth" => Ok(Chain::Ethereum),
            "solana" | "sol" => Ok(Chain::Solana),
            "bitcoin" | "btc" => Ok(Chain::Bitcoin),
            "canton" | "ctn" => Ok(Chain::Canton),
            "midnight" => Ok(Chain::Midnight),
            "tron" | "trx" => Ok(Chain::Tron),
            "zcash" | "zec" => Ok(Chain::Zcash),
            other => Err(format!("unknown or unsupported chain {other}")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn caip2_ids_round_trip() {
        for chain in Chain::iter() {
            assert_eq!(
                Chain::from_caip2_chain_id(chain.caip2_chain_id()),
                Ok(chain)
            );
        }
    }

    #[test]
    fn zcash_reference_is_the_first_16_bytes_of_its_genesis_hash() {
        // zcash/src/chainparams.cpp:338
        const GENESIS: &str = "00040fe8ec8471911baa1db1266ea15dd06b4a8a5c453883c000b031973dce08";
        assert_eq!(
            Chain::Zcash.caip2_chain_id(),
            format!("bip122:{}", &GENESIS[..32])
        );
    }

    #[test]
    fn borsh_tags_are_pinned_to_the_released_positions() {
        let pinned = [
            (Chain::NEAR, 0),
            (Chain::Ethereum, 1),
            (Chain::Solana, 2),
            (Chain::Bitcoin, 3),
            (Chain::Canton, 5),
            (Chain::Midnight, 6),
            (Chain::Tron, 7),
            (Chain::Zcash, 8),
        ];
        assert_eq!(
            pinned.len(),
            Chain::iter().len(),
            "every variant needs a pinned tag"
        );
        for (chain, tag) in pinned {
            assert_eq!(borsh::to_vec(&chain).unwrap(), [tag], "{chain}");
            assert_eq!(Chain::try_from_slice(&[tag]).unwrap(), chain);
        }
    }

    #[test]
    fn retired_hydration_tag_resolves_to_no_chain() {
        let err = Chain::try_from_slice(&[4]).unwrap_err();
        assert_eq!(format!("{err:#}"), "Unexpected variant tag: 4");
    }

    #[test]
    fn tron_uses_the_registered_caip2_id() {
        assert_eq!(Chain::Tron.caip2_chain_id(), "tron:728126428");
        // The pre-registration id still names Tron for key version 0, but is
        // no longer a CAIP-2 id the node resolves.
        assert_eq!(Chain::Tron.deprecated_chain_id(), "tron:mainnet");
        assert_eq!(
            Chain::from_caip2_chain_id("tron:mainnet"),
            Err(ChainFromError::UnknownCaip2Id("tron:mainnet".to_string()))
        );
    }
}
