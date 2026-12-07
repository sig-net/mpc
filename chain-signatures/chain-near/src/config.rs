use std::time::Duration;

/// Configuration for the NEAR contract polling indexer.
#[derive(Clone, Copy, Debug)]
pub struct IndexerConfig {
    /// Delay between polls of the contract's pending requests. Each poll makes
    /// two RPC calls, the latest block and the pending requests, so a shorter
    /// delay finds a request sooner and loads the RPC more.
    pub poll_interval: Duration,
}

impl Default for IndexerConfig {
    fn default() -> Self {
        Self {
            poll_interval: Duration::from_millis(750),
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn poll_intervals_are_pinned() {
        assert_eq!(
            IndexerConfig::default().poll_interval,
            Duration::from_millis(750)
        );
        assert_eq!(
            IndexerConfig::fast_polling().poll_interval,
            Duration::from_millis(100)
        );
    }
}
