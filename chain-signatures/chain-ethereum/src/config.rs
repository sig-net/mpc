use alloy::primitives::Address;
use alloy::signers::local::PrivateKeySigner;
use mpc_chain_integration_core::utils::retry::RetryConfig;
use std::fmt;
use std::time::Duration;
use url::Url;

/// Configuration for fetching historical blocks in batches.
#[derive(Clone, Debug)]
pub struct CatchupFetchConfig {
    /// Blocks per catchup batch (`eth_getBlockByNumber` JSON-RPC batch)
    pub block_batch_size: u64,
    /// Catchup batch fetches kept in flight at once
    pub fetch_concurrency: usize,
}

impl Default for CatchupFetchConfig {
    fn default() -> Self {
        Self {
            block_batch_size: 32,
            fetch_concurrency: 4,
        }
    }
}

/// Timeouts and retry budget for the read-side Ethereum RPC client.
#[derive(Clone, Debug)]
pub struct RpcConfig {
    /// Timeout for single-call RPC requests
    pub timeout: Duration,
    /// Timeout for batched RPC requests
    pub batch_timeout: Duration,
    /// Timeout for `debug_traceTransaction` (slower than other RPC calls)
    pub trace_timeout: Duration,
    /// Retry strategy shared by all RPC calls
    pub retry: RetryConfig,
    /// Catchup block-fetch shape (batch size and fetch concurrency)
    pub catchup: CatchupFetchConfig,
}

impl Default for RpcConfig {
    fn default() -> Self {
        Self {
            timeout: Duration::from_secs(2),
            batch_timeout: Duration::from_secs(5),
            trace_timeout: Duration::from_secs(30),
            retry: RetryConfig {
                min_delay: Duration::from_millis(500),
                max_delay: Duration::from_secs(10),
                max_times: 5,
                jitter: true,
            },
            catchup: Default::default(),
        }
    }
}

/// Gas limits for `respond` transactions. Chain-specific: other EVM chains
/// need their own values.
#[derive(Clone, Debug)]
pub struct GasConfig {
    /// Minimum gas limit; estimated gas is never clamped below this
    pub base_gas_limit: u64,
    /// Per-request gas used by the static fallback heuristic
    pub batch_gas_per_request: u64,
    /// Maximum gas limit per transaction
    pub max_gas_limit: u64,
    /// Fractional buffer applied on top of the dynamically estimated gas.
    /// Absorbs variance between estimation and execution so transactions
    /// don't revert on chain.
    pub estimation_buffer_percent: u64,
}

impl Default for GasConfig {
    fn default() -> Self {
        Self {
            base_gas_limit: 40_000,
            batch_gas_per_request: 20_000,
            max_gas_limit: 16_777_216,
            estimation_buffer_percent: 20,
        }
    }
}

impl GasConfig {
    /// Gas limit from a dynamic `eth_estimateGas` result: buffered, then
    /// clamped to `[base_gas_limit, max_gas_limit]`.
    pub fn clamp_estimate(&self, estimate: u64) -> u64 {
        let buffer = (estimate / 100).saturating_mul(self.estimation_buffer_percent);
        estimate
            .saturating_add(buffer)
            .min(self.max_gas_limit)
            .max(self.base_gas_limit)
    }

    /// Static fallback heuristic when dynamic estimation fails.
    pub fn fallback_gas(&self, num_requests: u64) -> u64 {
        self.base_gas_limit
            .max(self.batch_gas_per_request * num_requests)
    }
}

/// Batching behavior and retry budgets for the publish path.
#[derive(Clone, Debug)]
pub struct PublisherConfig {
    /// Maximum number of responses per `respond` transaction
    pub max_batch_size: usize,
    /// Flush pending responses after this long even if the batch isn't full
    pub batch_flush_interval: Duration,
    /// Capacity of the channel feeding the background batching task
    pub channel_capacity: usize,
    /// Timeout for a single transaction send attempt
    pub send_timeout: Duration,
    /// Retry strategy for sending the `respond` transaction
    pub send_retry: RetryConfig,
    /// Timeout for a single receipt poll attempt
    pub receipt_timeout: Duration,
    /// Retry strategy for polling the transaction receipt
    pub receipt_retry: RetryConfig,
    /// Retry strategy for a batch publish as one unit
    pub batch_publish_retry: RetryConfig,
}

impl Default for PublisherConfig {
    fn default() -> Self {
        Self {
            max_batch_size: 10,
            batch_flush_interval: Duration::from_millis(2000),
            channel_capacity: 1024,
            send_timeout: Duration::from_secs(5),
            send_retry: RetryConfig {
                min_delay: Duration::from_millis(500),
                max_delay: Duration::from_secs(10),
                max_times: 3,
                jitter: true,
            },
            receipt_timeout: Duration::from_secs(2),
            receipt_retry: RetryConfig {
                min_delay: Duration::from_secs(1),
                max_delay: Duration::from_secs(20),
                max_times: 6,
                jitter: true,
            },
            batch_publish_retry: RetryConfig {
                min_delay: Duration::from_millis(500),
                max_delay: Duration::from_secs(5),
                max_times: 2,
                jitter: true,
            },
        }
    }
}

/// Tuning for the indexing pipeline (catchup, live stream, finality waits).
#[derive(Clone, Debug)]
pub struct IndexerConfig {
    /// How often the finalized-head watcher polls the RPC.
    pub refresh_interval: Duration,
    /// Re-warn interval (seconds) while the finalized head is stalled
    pub stall_rewarn_secs: u64,
    /// Max concurrent JSON-RPC calls when resolving watcher receipts/nonces.
    pub max_concurrent_watcher_rpcs: usize,
    /// Cadence (in blocks) of the full nonce sweep over long-pending watchers.
    /// Backstop only: consumption by a tx with no local watcher shouldn't happen.
    pub watcher_slow_sweep_interval: u64,
}

impl Default for IndexerConfig {
    fn default() -> Self {
        Self {
            refresh_interval: Duration::from_secs(10),
            stall_rewarn_secs: 300,
            max_concurrent_watcher_rpcs: 8,
            watcher_slow_sweep_interval: 10,
        }
    }
}

impl IndexerConfig {
    /// Polls the head every 100ms, so unit tests never wait on the production cadence.
    #[cfg(test)]
    pub(crate) fn fast_polling() -> Self {
        Self {
            refresh_interval: Duration::from_millis(100),
            ..Self::default()
        }
    }
}

/// The networks the integration knows; the only ones an operator may select.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EthNetwork {
    Sepolia,
    Mainnet,
    /// Local dev chain: never reports finalized blocks and never reorgs.
    Anvil,
}

impl EthNetwork {
    /// Every variant, in `--help` order.
    pub const ALL: [Self; 3] = [Self::Sepolia, Self::Mainnet, Self::Anvil];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Sepolia => "sepolia",
            Self::Mainnet => "mainnet",
            Self::Anvil => "anvil",
        }
    }

    /// Whether requests are emitted without waiting for finality. Only anvil:
    /// it never reports finalized blocks and never reorgs.
    pub const fn is_optimistic(self) -> bool {
        matches!(self, Self::Anvil)
    }

    /// The EIP-155 chain id.
    pub const fn chain_id(self) -> u64 {
        match self {
            Self::Mainnet => 1,
            Self::Sepolia => 11_155_111,
            Self::Anvil => 31_337,
        }
    }
}

impl fmt::Display for EthNetwork {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl std::str::FromStr for EthNetwork {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::ALL
            .into_iter()
            .find(|network| network.as_str() == s)
            .ok_or_else(|| anyhow::anyhow!("unknown ethereum network {s:?}"))
    }
}

// Compile-time guard (secret-management rules 2 and 5): the signer key must
// never gain `Display` or `Serialize`.
static_assertions::assert_not_impl_any!(EthConfig: std::fmt::Display, serde::Serialize);

#[derive(Clone)]
pub struct EthConfig {
    /// The ethereum account secret key used to sign eth respond txn.
    pub account_sk: PrivateKeySigner,
    /// Ethereum execution HTTP RPC URL
    pub execution_rpc_http_url: Url,
    /// The contract address to watch
    pub contract_address: Address,
    pub network: EthNetwork,
    pub rpc: RpcConfig,
    pub gas: GasConfig,
    pub publisher: PublisherConfig,
    pub indexer: IndexerConfig,
}

impl EthConfig {
    /// Ethereum address derived from the configured account secret key.
    pub fn signer_address(&self) -> String {
        self.account_sk.address().to_string()
    }

    /// The EIP-155 chain id of `network`.
    pub fn chain_id(&self) -> u64 {
        self.network.chain_id()
    }
}

impl fmt::Debug for EthConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EthConfig")
            .field("account_sk", &"<hidden>")
            .field("execution_rpc_http_url", &self.execution_rpc_http_url)
            .field("contract_address", &self.contract_address)
            .field("network", &self.network)
            .field("rpc", &self.rpc)
            .field("gas", &self.gas)
            .field("publisher", &self.publisher)
            .field("indexer", &self.indexer)
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Pinned with the node's `mock_indexer_config`, which uses the same 100ms.
    #[test]
    fn head_polling_cadences_are_pinned() {
        assert_eq!(
            IndexerConfig::default().refresh_interval,
            Duration::from_secs(10)
        );
        assert_eq!(
            IndexerConfig::fast_polling().refresh_interval,
            Duration::from_millis(100)
        );
    }

    /// The signer key must render as the existing `<hidden>` marker and never
    /// as raw, hex or base58 key material.
    #[test]
    fn debug_redacts_the_account_secret_key() {
        let key_hex = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let config = EthConfig {
            account_sk: key_hex.parse().unwrap(),
            execution_rpc_http_url: Url::parse("http://127.0.0.1:8545").unwrap(),
            contract_address: Address::ZERO,
            network: EthNetwork::Sepolia,
            rpc: RpcConfig::default(),
            gas: GasConfig::default(),
            publisher: PublisherConfig::default(),
            indexer: IndexerConfig::default(),
        };

        let rendered = format!("{config:?}");
        assert!(
            rendered.contains("<hidden>"),
            "expected hidden marker in Debug output"
        );
        assert!(
            !rendered.contains(key_hex),
            "account secret key leaked in Debug output"
        );
        assert!(
            !rendered.contains("5SbtwbUjjoALCAfF6gPAnHgbqb3qmmGwJiPh6YTj4Cv"),
            "account secret key leaked as base58"
        );
        assert!(
            !rendered.contains(&hex::encode(config.account_sk.to_bytes())),
            "account secret key leaked as hex"
        );
    }

    #[test]
    fn clamp_estimate_buffers_then_clamps() {
        let gas = GasConfig::default();
        assert_eq!(gas.clamp_estimate(100_000), 120_000);
        assert_eq!(gas.clamp_estimate(99_999), 119_979); // buffer floors the division
        assert_eq!(gas.clamp_estimate(0), gas.base_gas_limit);
        assert_eq!(gas.clamp_estimate(15_000_000), gas.max_gas_limit);
    }

    #[test]
    fn clamp_estimate_saturates_on_huge_estimate() {
        let gas = GasConfig::default();
        // u64::MAX + 20% would overflow, but saturating_add() prevents it
        assert_eq!(gas.clamp_estimate(u64::MAX), gas.max_gas_limit);
    }
}
