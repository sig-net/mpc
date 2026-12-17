use clap::builder::{PossibleValuesParser, TypedValueParser as _};
use mpc_chain_tron::{TronConfig, TronNetwork};
use secrecy::SecretString;
use std::time::Duration;
use url::Url;

/// CLI arguments for the Tron execution watcher (target-only chain).
#[derive(Debug, Clone, clap::Parser)]
#[group(id = "indexer_tron_options")]
pub struct TronArgs {
    /// Tron HTTP API endpoint (e.g. https://api.trongrid.io).
    #[arg(long, env("MPC_TRON_ENDPOINT"), hide_env_values = true)]
    pub tron_endpoint: Option<Url>,
    /// The network the endpoint serves; startup verifies its genesis ID.
    #[arg(
        long,
        env("MPC_TRON_NETWORK"),
        default_value_t = TronNetwork::Mainnet,
        value_parser = PossibleValuesParser::new(TronNetwork::ALL.map(TronNetwork::as_str))
            .try_map(|name| name.parse::<TronNetwork>()),
    )]
    pub tron_network: TronNetwork,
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
        let config = TronConfig {
            endpoint: tron_endpoint,
            network: self.tron_network,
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
            tron_network: TronNetwork::Mainnet,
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
    fn the_network_defaults_to_mainnet_and_nile_propagates() {
        let default = TronArgs::parse_from(["test", "--tron-endpoint", "https://api.trongrid.io"])
            .into_config()
            .unwrap()
            .expect("configured chain");
        assert_eq!(default.network, TronNetwork::Mainnet);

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
        assert!(TronArgs::try_parse_from(["test", "--tron-endpoint", "not a url"]).is_err());
    }

    /// `validate` gates what `spawn_indexers` builds the watcher from.
    #[test]
    fn into_config_runs_config_validation() {
        let args = TronArgs {
            tron_endpoint: Some("https://api.trongrid.io".parse().unwrap()),
            tron_network: TronNetwork::Mainnet,
            tron_api_key: None,
            tron_poll_interval_ms: 0,
        };
        assert!(args.into_config().is_err());
    }
}
