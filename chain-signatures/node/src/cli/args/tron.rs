use mpc_chain_tron::TronConfig;
use secrecy::SecretString;
use std::time::Duration;
use url::Url;

// Compile-time guard (secret-management rules 2 and 5).
static_assertions::assert_not_impl_any!(TronArgs: std::fmt::Display, serde::Serialize);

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

    /// The derived `Debug` must hide the API key in every encoding.
    #[test]
    fn debug_redacts_the_api_key() {
        let key = "secret-trongrid-key";
        let args = TronArgs {
            tron_endpoint: Some("https://api.trongrid.io".parse().unwrap()),
            tron_api_key: Some(key.into()),
            tron_poll_interval_ms: TronConfig::DEFAULT_POLL_INTERVAL_MS,
        };

        let rendered = format!("{args:?}");
        assert!(
            rendered.contains("[REDACTED]"),
            "expected redaction marker in Debug output"
        );
        assert!(!rendered.contains(key), "api key leaked in Debug output");
        assert!(
            !rendered.contains(&hex::encode(key.as_bytes())),
            "api key leaked as hex"
        );
        assert!(
            !rendered.contains("N8HkZsihmMyvXSSDAX2QrAEK7W"),
            "api key leaked as base58"
        );
        assert!(
            !rendered.contains("c2VjcmV0LXRyb25ncmlkLWtleQ=="),
            "api key leaked as base64"
        );
    }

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
            tron_poll_interval_ms: 250,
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
        assert_eq!(config.poll_interval, Duration::from_millis(250));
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
            tron_api_key: None,
            tron_poll_interval_ms: 0,
        };
        assert!(args.into_config().is_err());
    }
}
