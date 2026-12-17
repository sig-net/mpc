use mpc_chain_integration_core::utils::retry::RetryConfig;
use secrecy::{ExposeSecret as _, SecretString};
use std::time::Duration;
use url::Url;

/// Tron chain integration configuration.
#[derive(Clone, Debug)]
pub struct TronConfig {
    /// Base URL of the provider's HTTP API
    pub endpoint: Url,
    /// `TRON-PRO-API-KEY` header value when the provider is TronGrid, None for other providers.
    ///
    /// Carried as a [`SecretString`] so derived `Debug` redacts it; exposed only
    /// when setting the request header.
    pub api_key: Option<SecretString>,
    /// HTTP client tunables.
    pub rpc: RpcConfig,
    /// Receipt polling tunables.
    pub indexer: IndexerConfig,
}

/// Timeout and retry budget for HTTP requests to the provider.
#[derive(Clone, Copy, Debug)]
pub struct RpcConfig {
    /// Timeout for HTTP requests to the provider.
    pub request_timeout: Duration,
    /// Retry configuration for HTTP requests to the provider.
    pub retry: RetryConfig,
}

impl Default for RpcConfig {
    fn default() -> Self {
        Self {
            request_timeout: Duration::from_secs(10),
            retry: RetryConfig {
                min_delay: Duration::from_millis(500),
                max_delay: Duration::from_secs(10),
                max_times: 5,
                jitter: true,
            },
        }
    }
}

/// Receipt polling for the Tron watcher.
#[derive(Clone, Copy, Debug)]
pub struct IndexerConfig {
    /// Delay between `gettransactioninfobyid` polls per pending watcher.
    pub poll_interval: Duration,
}

impl Default for IndexerConfig {
    fn default() -> Self {
        Self {
            poll_interval: Duration::from_secs(15),
        }
    }
}

impl IndexerConfig {
    /// Polls every 100ms, so tests never wait on the production cadence.
    pub fn fast_polling() -> Self {
        Self {
            poll_interval: Duration::from_millis(100),
        }
    }
}

impl TronConfig {
    pub fn validate(&self) -> anyhow::Result<()> {
        validate_base_url("endpoint", &self.endpoint)?;
        if let Some(api_key) = &self.api_key {
            anyhow::ensure!(
                !api_key.expose_secret().trim().is_empty(),
                "tron config: api_key must not be blank"
            );
        }
        anyhow::ensure!(
            !self.rpc.request_timeout.is_zero(),
            "tron config: rpc.request_timeout must be greater than zero"
        );
        anyhow::ensure!(
            !self.indexer.poll_interval.is_zero(),
            "tron config: indexer.poll_interval must be greater than zero"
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

    fn config() -> TronConfig {
        TronConfig {
            endpoint: Url::parse("https://api.trongrid.io").unwrap(),
            api_key: None,
            rpc: RpcConfig::default(),
            indexer: IndexerConfig::default(),
        }
    }

    #[test]
    fn defaults_are_pinned() {
        assert_eq!(
            RpcConfig::default().request_timeout,
            Duration::from_secs(10)
        );
        assert_eq!(
            IndexerConfig::default().poll_interval,
            Duration::from_secs(15)
        );
        assert_eq!(
            IndexerConfig::fast_polling().poll_interval,
            Duration::from_millis(100)
        );
        config().validate().expect("defaults are valid");
    }

    #[test]
    fn validate_rejects_each_rule_violation() {
        fn variant(mutate: impl FnOnce(&mut TronConfig)) -> TronConfig {
            let mut config = config();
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
                variant(|c| c.rpc.request_timeout = Duration::ZERO),
            ),
            (
                "zero poll interval",
                variant(|c| c.indexer.poll_interval = Duration::ZERO),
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
            ..config()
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
