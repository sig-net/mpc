use secrecy::{ExposeSecret as _, SecretString};
use solana_sdk::pubkey::Pubkey;
use std::time::Duration;
use url::Url;

/// Configuration for the Solana indexer.
#[derive(Clone, Copy, Debug)]
pub struct SolIndexerConfig {
    /// Delay between polling iterations
    pub poll_interval: Duration,
}

impl Default for SolIndexerConfig {
    fn default() -> Self {
        Self {
            // The finalized frontier advances ~every 400ms,
            // polling faster than that can never observe a new anchor
            poll_interval: Duration::from_secs(1),
        }
    }
}

// Compile-time guard (secret-management rules 2 and 5).
static_assertions::assert_not_impl_any!(SolConfig: std::fmt::Display, serde::Serialize);

#[derive(Clone, Debug)]
pub struct SolConfig {
    /// The solana account secret key used to sign solana respond txn.
    ///
    /// Carried as a [`SecretString`] so derived `Debug` redacts it; exposed only
    /// at the point of use.
    pub account_sk: SecretString,
    /// Solana RPC http URL
    pub rpc_http_url: Url,
    /// The program address to watch
    pub program_address: Pubkey,
    /// Indexer polling tunables.
    pub indexer: SolIndexerConfig,
}

impl SolConfig {
    /// Solana payer address derived from the configured account secret key.
    pub fn signer_address(&self) -> String {
        use solana_sdk::signer::Signer;
        solana_sdk::signer::keypair::Keypair::from_base58_string(self.account_sk.expose_secret())
            .pubkey()
            .to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use solana_sdk::signer::keypair::Keypair;

    /// The derived `Debug` must render secrecy's `[REDACTED]` marker, never the
    /// keypair in raw, hex or base58 form.
    #[test]
    fn debug_redacts_the_account_secret_key() {
        let keypair = Keypair::new();
        let key_base58 = keypair.to_base58_string();
        let key_hex = hex::encode(keypair.to_bytes());
        let config = SolConfig {
            account_sk: key_base58.clone().into(),
            rpc_http_url: Url::parse("http://127.0.0.1:8899").unwrap(),
            program_address: Pubkey::default(),
            indexer: SolIndexerConfig::default(),
        };

        let rendered = format!("{config:?}");
        assert!(
            rendered.contains("[REDACTED]"),
            "expected redaction marker in Debug output"
        );
        assert!(
            !rendered.contains(&key_base58),
            "account secret key leaked in Debug output"
        );
        assert!(
            !rendered.contains(&key_hex),
            "account secret key leaked as hex"
        );
    }
}
