use alloy::primitives::{B256, b256};
use mpc_chain_integration_core::utils::retry::RetryConfig;
use secrecy::{ExposeSecret as _, SecretString};
use std::fmt;
use std::time::Duration;
use url::Url;

/// The Tron networks supported by this integration.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TronNetwork {
    Mainnet,
    Nile,
    /// The `tronbox/tre` java-tron sandbox used for testing.
    Tre,
}

impl TronNetwork {
    /// Every variant, in `--help` order.
    pub const ALL: [Self; 3] = [Self::Mainnet, Self::Nile, Self::Tre];

    pub const VARIANT_COUNT: usize = match Self::Mainnet {
        Self::Mainnet | Self::Nile | Self::Tre => 3,
    };

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Mainnet => "mainnet",
            Self::Nile => "nile",
            Self::Tre => "tre",
        }
    }

    /// Returns the expected block-0 ID for provider identity verification.
    ///
    /// Mainnet/Nile IDs come from `POST https://{api,nile}.trongrid.io/wallet/getblockbynum`
    /// with `{"num":0}`. TRE's ID comes from the pinned image in
    /// `justfile:test-tron-tre`; `tests/fixtures/genesis/` pins every response.
    pub const fn genesis_block_id(self) -> B256 {
        match self {
            Self::Mainnet => {
                b256!("00000000000000001ebf88508a03865c71d452e25f4d51194196a1d22b6653dc")
            }
            Self::Nile => {
                b256!("0000000000000000d698d4192c56cb6be724a558448e2684802de4d6cd8690dc")
            }
            Self::Tre => {
                b256!("0000000000000000c93baa76a4a508f798a96f59156d9eb17ecede8ec845df2f")
            }
        }
    }
}

impl fmt::Display for TronNetwork {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl std::str::FromStr for TronNetwork {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::ALL
            .into_iter()
            .find(|network| network.as_str() == s)
            .ok_or_else(|| anyhow::anyhow!("unknown tron network {s:?}"))
    }
}

/// Tron chain integration configuration.
#[derive(Clone, Debug)]
pub struct TronConfig {
    /// Base URL of the provider's HTTP API
    pub endpoint: Url,
    /// The named network the endpoint is expected to serve.
    pub network: TronNetwork,
    /// `TRON-PRO-API-KEY` header value when the provider is TronGrid, None for other providers.
    ///
    /// Carried as a [`SecretString`] so derived `Debug` redacts it; exposed only
    /// when setting the request header.
    pub api_key: Option<SecretString>,
    /// Timeout for HTTP requests to the provider.
    pub request_timeout: Duration,
    /// Retry configuration for HTTP requests to the provider.
    pub retry: RetryConfig,
    /// Delay between `gettransactioninfobyid` polls per pending watcher.
    pub poll_interval: Duration,
}

impl Default for TronConfig {
    fn default() -> Self {
        Self {
            endpoint: Url::parse("https://api.trongrid.io").expect("static URL parses"),
            network: TronNetwork::Mainnet,
            api_key: None,
            request_timeout: Duration::from_secs(10),
            retry: RetryConfig {
                min_delay: Duration::from_millis(500),
                max_delay: Duration::from_secs(10),
                max_times: 5,
                jitter: true,
            },
            poll_interval: Duration::from_millis(Self::DEFAULT_POLL_INTERVAL_MS),
        }
    }
}

impl TronConfig {
    pub const DEFAULT_POLL_INTERVAL_MS: u64 = 15_000;
    pub fn validate(&self) -> anyhow::Result<()> {
        validate_base_url("endpoint", &self.endpoint)?;
        if let Some(api_key) = &self.api_key {
            anyhow::ensure!(
                !api_key.expose_secret().trim().is_empty(),
                "tron config: api_key must not be blank"
            );
        }
        anyhow::ensure!(
            !self.request_timeout.is_zero(),
            "tron config: request_timeout must be greater than zero"
        );
        anyhow::ensure!(
            !self.poll_interval.is_zero(),
            "tron config: poll_interval must be greater than zero"
        );
        Ok(())
    }
}

fn validate_base_url(field: &str, url: &Url) -> anyhow::Result<()> {
    anyhow::ensure!(
        matches!(url.scheme(), "http" | "https"),
        "tron config: {field} must use http or https, got {}",
        url.scheme()
    );
    anyhow::ensure!(
        url.path() == "/",
        "tron config: {field} must be a base URL without a path, got {}",
        url
    );
    anyhow::ensure!(
        url.query().is_none() && url.fragment().is_none(),
        "tron config: {field} must not carry a query or fragment"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_are_pinned() {
        let config = TronConfig::default();
        assert_eq!(config.endpoint.as_str(), "https://api.trongrid.io/");
        assert_eq!(config.network, TronNetwork::Mainnet);
        assert!(config.api_key.is_none());
        assert_eq!(config.request_timeout, Duration::from_secs(10));
        assert_eq!(config.poll_interval, Duration::from_secs(15));
        config.validate().expect("defaults are valid");
    }

    #[test]
    fn genesis_ids_match_the_recorded_bodies() {
        let cases = [
            (
                TronNetwork::Mainnet,
                include_str!("../tests/fixtures/genesis/mainnet-block-0.json"),
            ),
            (
                TronNetwork::Nile,
                include_str!("../tests/fixtures/genesis/nile-block-0.json"),
            ),
            (
                TronNetwork::Tre,
                include_str!("../tests/fixtures/genesis/tre-block-0.json"),
            ),
        ];
        for (network, recorded_body) in cases {
            let body: serde_json::Value =
                serde_json::from_str(recorded_body).expect("recorded genesis body");
            let recorded: B256 = body["blockID"]
                .as_str()
                .expect("blockID")
                .parse()
                .expect("recorded blockID parses");
            assert_eq!(network.genesis_block_id(), recorded, "{network}");
        }
    }

    #[test]
    fn every_network_parses_from_its_name_and_round_trips() {
        for network in TronNetwork::ALL {
            assert_eq!(network.to_string(), network.as_str());
            assert_eq!(network.as_str().parse::<TronNetwork>().unwrap(), network);
        }
        assert!("shasta".parse::<TronNetwork>().is_err());
    }

    #[test]
    fn validate_rejects_each_rule_violation() {
        fn variant(mutate: impl FnOnce(&mut TronConfig)) -> TronConfig {
            let mut config = TronConfig::default();
            mutate(&mut config);
            config
        }
        let cases = [
            (
                "non-http scheme",
                variant(|c| c.endpoint = Url::parse("ftp://h").unwrap()),
            ),
            (
                "path",
                variant(|c| c.endpoint = Url::parse("https://h/v1").unwrap()),
            ),
            (
                "query",
                variant(|c| c.endpoint = Url::parse("https://h/?k=1").unwrap()),
            ),
            (
                "fragment",
                variant(|c| c.endpoint = Url::parse("https://h/#f").unwrap()),
            ),
            ("blank api key", variant(|c| c.api_key = Some("  ".into()))),
            (
                "zero request timeout",
                variant(|c| c.request_timeout = Duration::ZERO),
            ),
            (
                "zero poll interval",
                variant(|c| c.poll_interval = Duration::ZERO),
            ),
        ];
        for (rule, config) in cases {
            assert!(config.validate().is_err(), "validate accepted: {rule}");
        }
    }

    #[test]
    fn debug_redacts_the_api_key() {
        let key = "secret-trongrid-key";
        let config = TronConfig {
            api_key: Some(key.into()),
            ..TronConfig::default()
        };

        let rendered = format!("{config:?}");
        assert!(
            !rendered.contains(key),
            "the api key reached Debug: {rendered}"
        );
        assert!(
            rendered.contains("[REDACTED]"),
            "the field must render redacted rather than vanish, or a later \
             derive(Debug) reinstates the leak unnoticed: {rendered}"
        );
    }
}
