use crate::Chain;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SerDeserFormat {
    Borsh,
    Abi,
    Fab,
}

/// Node-side per-chain configuration (intervals, finality expectations,
/// response serialization). Kept out of `signet-primitives` on purpose:
/// these are operational knobs of this node implementation, not part of the
/// public interface.
pub trait ChainConfig {
    /// Blocks between checkpoints, or `None` for chains without one. Every
    /// node of a network must use the same value: nodes vote on the digest at
    /// each boundary, and a node on its own cadence would vote at boundaries
    /// nobody else has.
    fn checkpoint_interval(&self) -> Option<u64>;
    /// `ChainEvent::Block` silence budget before the supervisor restarts
    /// the indexer.
    fn stall_timeout_secs(&self) -> u64;
    /// Budget for the chain-local feed detector (Canton: WS silence;
    /// Solana: frozen anchor).
    fn feed_stall_timeout_secs(&self) -> u64;
    fn expected_finality_time_secs(&self) -> u64;
    /// From publishing a response until it is final on chain.
    fn expected_observe_latency_secs(&self) -> u64;
    /// Per-leg SLI deadline from local indexing to observation of a verified response.
    /// Bidirectional legs use the source chain, where their responses are published.
    fn sli_response_budget_secs(&self) -> u64;
    fn respond_serialization_format(&self) -> SerDeserFormat;
    /// Whether bidirectional requests can target this chain.
    fn supports_bidirectional_signing(&self) -> bool;
    /// Whether this source's respond encoding can carry `Unviable`
    /// attestations; the rest refund via `Failed`.
    fn encodes_unviable(&self) -> bool;
}

impl ChainConfig for Chain {
    fn checkpoint_interval(&self) -> Option<u64> {
        match self {
            Chain::NEAR | Chain::Bitcoin | Chain::Tron => None,
            Chain::Ethereum => Some(20),
            Chain::Solana => Some(1200),
            Chain::Hydration => Some(240),
            Chain::Canton => Some(50),
            Chain::Midnight => Some(120),
        }
    }

    fn stall_timeout_secs(&self) -> u64 {
        const FLOOR_SECS: u64 = 300;
        const BUFFER_SECS: u64 = 300;
        // Conservative default: finality cadence + buffer, floored. Streams
        // that can legitimately go quiet (Canton) keep this; their feed
        // detector is the fast path.
        let derived = self
            .expected_finality_time_secs()
            .saturating_add(BUFFER_SECS)
            .max(FLOOR_SECS);
        match self {
            // ~20 missed blocks at ~6s cadence; headroom for slow catchup
            // blocks (large contract-state reads).
            Chain::Midnight => 120,
            // ~10x the 12s finality cadence.
            Chain::Hydration => 120,
            _ => derived,
        }
    }

    fn feed_stall_timeout_secs(&self) -> u64 {
        60
    }

    fn expected_finality_time_secs(&self) -> u64 {
        match self {
            Chain::NEAR => 3,
            Chain::Ethereum => 30 * 60,
            // The indexer waits for finalized (supermajority-epoch) blocks: the
            // finalized pointer advances in ~32-slot batches, trailing the tip
            // by up to ~13s.
            Chain::Solana => 15,
            Chain::Bitcoin => 60 * 60 + 20 * 60, // 6 confirmations at 10 minutes each, plus some buffer
            Chain::Hydration => 12,
            Chain::Canton => 15,
            Chain::Midnight => 15,
            // Tron solidification: >=19 active SRs at/above a height, ~1 min
            // on mainnet.
            Chain::Tron => 60,
        }
    }

    fn expected_observe_latency_secs(&self) -> u64 {
        match self {
            // Proves twice before submitting, then waits for finality.
            Chain::Midnight => 105,
            _ => self.expected_finality_time_secs(),
        }
    }

    fn sli_response_budget_secs(&self) -> u64 {
        // Provisional SLI allowances from dev (#1943). The watch starts after
        // request finality. Keep these independent of stall and failover timing.
        const SIGNING_SECS: u64 = 15;
        const MARGIN_SECS: u64 = 5;
        const ETHEREUM_RESPONSE_FINALITY_SECS: u64 = 30 * 60;
        const SOLANA_RESPONSE_FINALITY_SECS: u64 = 15;
        // Midnight also proves twice before submitting the response.
        const MIDNIGHT_RESPONSE_SECS: u64 = 105;
        const MIDNIGHT_MARGIN_SECS: u64 = 15;

        let (response_secs, margin_secs) = match self {
            Chain::Ethereum => (ETHEREUM_RESPONSE_FINALITY_SECS, MARGIN_SECS),
            Chain::Solana => (SOLANA_RESPONSE_FINALITY_SECS, MARGIN_SECS),
            Chain::Midnight => (MIDNIGHT_RESPONSE_SECS, MIDNIGHT_MARGIN_SECS),
            // Preserve the previous deadlines until we have dev samples.
            Chain::NEAR => return 11,
            Chain::Bitcoin => return 9605,
            Chain::Hydration => return 29,
            Chain::Canton => return 35,
            Chain::Tron => return 125,
        };
        SIGNING_SECS + response_secs + margin_secs
    }

    fn respond_serialization_format(&self) -> SerDeserFormat {
        match self {
            Chain::Midnight => SerDeserFormat::Fab,
            Chain::Canton => SerDeserFormat::Abi,
            // Solana and Hydration use Borsh for bidirectional responses.
            _ => SerDeserFormat::Borsh,
        }
    }

    fn supports_bidirectional_signing(&self) -> bool {
        matches!(self, Chain::Ethereum | Chain::Tron)
    }

    /// Whether this source's respond encoding can carry `Unviable`
    /// attestations; the rest refund via `Failed`.
    fn encodes_unviable(&self) -> bool {
        match self {
            Chain::Midnight => true,
            Chain::NEAR
            | Chain::Ethereum
            | Chain::Solana
            | Chain::Bitcoin
            | Chain::Hydration
            | Chain::Canton
            | Chain::Tron => false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sli_deadlines_from_indexing() {
        assert_eq!(Chain::Ethereum.sli_response_budget_secs(), 1820);
        assert_eq!(Chain::Solana.sli_response_budget_secs(), 35);
        assert_eq!(Chain::Midnight.sli_response_budget_secs(), 135);

        // Chains without samples retain their existing deadlines.
        assert_eq!(Chain::NEAR.sli_response_budget_secs(), 11);
        assert_eq!(Chain::Bitcoin.sli_response_budget_secs(), 9605);
        assert_eq!(Chain::Hydration.sli_response_budget_secs(), 29);
        assert_eq!(Chain::Canton.sli_response_budget_secs(), 35);
        assert_eq!(Chain::Tron.sli_response_budget_secs(), 125);
    }

    /// Pins the cadence-derived defaults
    #[test]
    fn stall_timeouts_track_block_cadence() {
        assert_eq!(Chain::Midnight.stall_timeout_secs(), 120);
        assert_eq!(Chain::Hydration.stall_timeout_secs(), 120);
        assert_eq!(Chain::Canton.stall_timeout_secs(), 315);
        assert_eq!(Chain::Solana.stall_timeout_secs(), 315);
        assert_eq!(Chain::Ethereum.stall_timeout_secs(), 30 * 60 + 300);
        // Finality-derived default for the non-indexed chains.
        assert_eq!(Chain::NEAR.stall_timeout_secs(), 3 + 300);
        assert_eq!(Chain::Tron.stall_timeout_secs(), 60 + 300);
    }

    #[test]
    fn feed_stall_timeouts_pin_the_fast_signal_budgets() {
        assert_eq!(Chain::Canton.feed_stall_timeout_secs(), 60);
        assert_eq!(Chain::Solana.feed_stall_timeout_secs(), 60);
    }

    /// Pins the production cadence: every node of a network votes on it.
    #[test]
    fn checkpoint_intervals_pin_the_production_cadence() {
        assert_eq!(Chain::Ethereum.checkpoint_interval(), Some(20));
        assert_eq!(Chain::Solana.checkpoint_interval(), Some(1200));
        assert_eq!(Chain::Hydration.checkpoint_interval(), Some(240));
        assert_eq!(Chain::Canton.checkpoint_interval(), Some(50));
        assert_eq!(Chain::Midnight.checkpoint_interval(), Some(120));
        assert_eq!(Chain::NEAR.checkpoint_interval(), None);
        assert_eq!(Chain::Bitcoin.checkpoint_interval(), None);
        assert_eq!(Chain::Tron.checkpoint_interval(), None);
    }
}
