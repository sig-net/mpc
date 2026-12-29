use anyhow::Context as _;
use clap::builder::{PossibleValuesParser, TypedValueParser as _};
use mpc_chain_tron::{TronConfig, TronNetwork};
use secrecy::SecretString;
use std::time::Duration;
use url::Url;

/// CLI arguments for the Tron execution watcher (target-only chain).
#[derive(Debug, Clone, clap::Parser)]
#[group(id = "indexer_tron_options")]
pub struct TronArgs {
    /// Tron HTTP API endpoint (e.g. https://api.trongrid.io). Requires
    /// `--tron-network`: a default would silently misconfigure an upgraded node.
    #[arg(
        long,
        env("MPC_TRON_ENDPOINT"),
        hide_env_values = true,
        requires = "tron_network"
    )]
    pub tron_endpoint: Option<Url>,
    /// The network the endpoint serves; startup verifies its genesis ID.
    #[arg(
        long,
        env("MPC_TRON_NETWORK"),
        value_parser = PossibleValuesParser::new(TronNetwork::ALL.map(TronNetwork::as_str))
            .try_map(|name| name.parse::<TronNetwork>()),
    )]
    pub tron_network: Option<TronNetwork>,
    /// `TRON-PRO-API-KEY` header value when the provider is TronGrid.
    #[arg(
        long,
        env("MPC_TRON_API_KEY"),
        hide_env_values = true,
        requires = "tron_endpoint"
    )]
    pub tron_api_key: Option<SecretString>,
    /// Delay between receipt polls, in milliseconds.
    #[arg(
        long,
        env("MPC_TRON_POLL_INTERVAL_MS"),
        default_value_t = TronConfig::DEFAULT_POLL_INTERVAL_MS
    )]
    pub tron_poll_interval_ms: u64,
}

impl TronArgs {
    pub fn into_config(self) -> anyhow::Result<Option<TronConfig>> {
        let Some(tron_endpoint) = self.tron_endpoint else {
            return Ok(None);
        };
        let network = self
            .tron_network
            .context("an endpoint requires --tron-network or MPC_TRON_NETWORK")?;
        let config = TronConfig {
            endpoint: tron_endpoint,
            network,
            api_key: self.tron_api_key,
            poll_interval: Duration::from_millis(self.tron_poll_interval_ms),
            ..TronConfig::default()
        };
        config.validate()?;
        Ok(Some(config))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser as _;
    use secrecy::ExposeSecret as _;

    #[test]
    fn unconfigured_yields_no_config() {
        assert!(
            TronArgs::parse_from(["test"])
                .into_config()
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn into_config_parses_the_configured_fields() {
        let args = TronArgs {
            tron_endpoint: Some("https://api.trongrid.io".parse().unwrap()),
            tron_network: Some(TronNetwork::Mainnet),
            tron_api_key: Some("tron-key".to_string().into()),
            tron_poll_interval_ms: 250,
        };
        let config = args.into_config().unwrap().expect("configured chain");
        assert_eq!(
            config.endpoint,
            Url::parse("https://api.trongrid.io").unwrap()
        );
        assert_eq!(config.network, TronNetwork::Mainnet);
        assert_eq!(
            config.api_key.as_ref().map(|key| key.expose_secret()),
            Some("tron-key")
        );
        assert_eq!(config.poll_interval, Duration::from_millis(250));
    }

    #[test]
    fn an_endpoint_without_a_network_is_rejected() {
        let err = TronArgs::try_parse_from(["test", "--tron-endpoint", "https://api.trongrid.io"])
            .expect_err("an endpoint requires a network");
        assert!(err.to_string().contains("--tron-network"), "{err}");

        let args = TronArgs {
            tron_endpoint: Some("https://api.trongrid.io".parse().unwrap()),
            tron_network: None,
            tron_api_key: None,
            tron_poll_interval_ms: 250,
        };
        assert!(args.into_config().is_err(), "into_config must refuse too");
    }

    #[test]
    fn nile_propagates_into_config() {
        let nile = TronArgs::parse_from([
            "test",
            "--tron-endpoint",
            "https://nile.trongrid.io",
            "--tron-network",
            "nile",
        ])
        .into_config()
        .unwrap()
        .expect("configured chain");
        assert_eq!(nile.network, TronNetwork::Nile);
    }

    #[test]
    fn unknown_networks_are_rejected_by_the_cli() {
        assert!(TronArgs::try_parse_from(["test", "--tron-network", "shasta"]).is_err());
    }

    #[test]
    fn the_cli_accepts_every_network_name() {
        assert_eq!(TronNetwork::ALL.len(), TronNetwork::VARIANT_COUNT);
        for network in TronNetwork::ALL {
            let config = TronArgs::parse_from([
                "test",
                "--tron-endpoint",
                "https://api.trongrid.io",
                "--tron-network",
                network.as_str(),
            ])
            .into_config()
            .unwrap()
            .expect("configured chain");
            assert_eq!(
                config.network,
                network,
                "--tron-network {}",
                network.as_str()
            );
        }
    }

    #[test]
    fn the_cli_rejects_an_invalid_endpoint() {
        let err = TronArgs::try_parse_from([
            "test",
            "--tron-endpoint",
            "not a url",
            "--tron-network",
            "mainnet",
        ])
        .unwrap_err()
        .to_string();
        assert!(
            err.contains("--tron-endpoint"),
            "unexpected endpoint error: {err}"
        );
    }

    /// `validate` gates what `spawn_indexers` builds the watcher from.
    #[test]
    fn into_config_runs_config_validation() {
        let args = TronArgs {
            tron_endpoint: Some("https://api.trongrid.io".parse().unwrap()),
            tron_network: Some(TronNetwork::Mainnet),
            tron_api_key: None,
            tron_poll_interval_ms: 0,
        };
        assert!(args.into_config().is_err());
    }
}
