use mpc_chain_tron::TronConfig;
use secrecy::SecretString;
use url::Url;

/// CLI arguments for the Tron execution watcher (target-only chain).
#[derive(Debug, Clone, clap::Parser)]
#[group(id = "indexer_tron_options")]
pub struct TronArgs {
    /// Tron HTTP API endpoint (e.g. https://api.trongrid.io).
    #[arg(long, env("MPC_TRON_ENDPOINT"), hide_env_values = true)]
    pub tron_endpoint: Option<Url>,
    /// `TRON-PRO-API-KEY` header value when the provider is TronGrid.
    #[arg(
        long,
        env("MPC_TRON_API_KEY"),
        hide_env_values = true,
        requires = "tron_endpoint"
    )]
    pub tron_api_key: Option<SecretString>,
}

impl TronArgs {
    pub fn into_config(self) -> anyhow::Result<Option<TronConfig>> {
        let Some(tron_endpoint) = self.tron_endpoint else {
            return Ok(None);
        };
        let config = TronConfig {
            endpoint: tron_endpoint,
            api_key: self.tron_api_key,
            rpc: Default::default(),
            indexer: Default::default(),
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
            tron_api_key: Some("tron-key".to_string().into()),
        };
        let config = args.into_config().unwrap().expect("configured chain");
        assert_eq!(
            config.endpoint,
            Url::parse("https://api.trongrid.io").unwrap()
        );
        assert_eq!(
            config.api_key.as_ref().map(|key| key.expose_secret()),
            Some("tron-key")
        );
    }

    #[test]
    fn the_cli_rejects_an_invalid_endpoint() {
        assert!(TronArgs::try_parse_from(["test", "--tron-endpoint", "not a url"]).is_err());
    }

    /// `validate` gates what `spawn_indexers` builds the watcher from.
    #[test]
    fn into_config_runs_config_validation() {
        let args = TronArgs {
            tron_endpoint: Some("https://api.trongrid.io/v1".parse().unwrap()),
            tron_api_key: None,
        };
        assert!(args.into_config().is_err());
    }
}
