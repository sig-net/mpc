use mpc_chain_integration_core::utils::retry::RetryConfig;
use secrecy::{ExposeSecret as _, SecretString};
use std::time::Duration;
use url::Url;

// Compile-time guard (secret-management rules 2 and 5).
static_assertions::assert_not_impl_any!(TronConfig: std::fmt::Display, serde::Serialize);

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
        assert!(config.api_key.is_none());
        assert_eq!(config.request_timeout, Duration::from_secs(10));
        assert_eq!(config.poll_interval, Duration::from_secs(15));
        config.validate().expect("defaults are valid");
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
        // Hex, base58 and base64 spellings of the key must all stay hidden.
        let key_hex = hex::encode(key.as_bytes());
        let key_b58 = "N8HkZsihmMyvXSSDAX2QrAEK7W";
        let key_base64 = "c2VjcmV0LXRyb25ncmlkLWtleQ==";
        let config = TronConfig {
            api_key: Some(key.into()),
            ..TronConfig::default()
        };

        let rendered = format!("{config:?}");
        assert!(!rendered.contains(key), "the api key reached Debug");
        assert!(!rendered.contains(&key_hex), "api key leaked as hex");
        assert!(!rendered.contains(key_b58), "api key leaked as base58");
        assert!(!rendered.contains(key_base64), "api key leaked as base64");
        assert!(
            rendered.contains("[REDACTED]"),
            "the field must render redacted rather than vanish, or a later \
             derive(Debug) reinstates the leak unnoticed"
        );
    }
}
