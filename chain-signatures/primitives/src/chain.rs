use crate::Chain;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SerDeserFormat {
    Borsh,
    Abi,
}

/// How a source chain encodes a bidirectional execution output.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RespondEncoding {
    /// Legacy mode: encode against the request's `respond_serialization_schema`
    /// (synthesizing defaults for plain transfers and void calls).
    RespondSchema(SerDeserFormat),
    /// V1 mode (`doc/bidirectional-wire.md` §1, §3.2.2): Borsh derived from
    /// `output_deserialization_schema` alone (empty output for plain transfers,
    /// void calls, and failures), enforcing Compact's canonical single-word ABI
    /// type subset (`bool`, `uint256`, `address`, `bytes1` to `bytes32`).
    OutputSchemaBorsh,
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
    /// How this source chain encodes bidirectional execution outputs.
    fn respond_encoding(&self) -> RespondEncoding;
    /// Whether bidirectional requests can target this chain.
    fn supports_bidirectional_signing(&self) -> bool;
    /// Whether this source's respond encoding can carry `Unviable`
    /// attestations; the rest refund via `Failed`.
    fn encodes_unviable(&self) -> bool;
}

impl ChainConfig for Chain {
    fn checkpoint_interval(&self) -> Option<u64> {
        match self {
            Chain::NEAR | Chain::Bitcoin | Chain::Tron | Chain::Zcash => None,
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
            // k = 72 confirmations at 25 s each (doc/bidirectional-zcash.md §3).
            Chain::Zcash => 30 * 60,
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
        let signing_secs = 15;
        let observe_secs = self.expected_observe_latency_secs();
        let margin_secs = 5;

        signing_secs + observe_secs + margin_secs
    }

    fn respond_encoding(&self) -> RespondEncoding {
        match self {
            Chain::Midnight => RespondEncoding::OutputSchemaBorsh,
            Chain::Canton => RespondEncoding::RespondSchema(SerDeserFormat::Abi),
            // Solana uses Borsh for bidirectional responses; non-bidirectional
            // and retired variants keep the legacy Borsh default.
            Chain::Solana
            | Chain::Hydration
            | Chain::NEAR
            | Chain::Ethereum
            | Chain::Bitcoin
            | Chain::Tron
            | Chain::Zcash => RespondEncoding::RespondSchema(SerDeserFormat::Borsh),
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
            | Chain::Tron
            | Chain::Zcash => false,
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
        assert_eq!(Chain::Midnight.sli_response_budget_secs(), 125);

        // All chains use the same signing allowance and margin.
        assert_eq!(Chain::NEAR.sli_response_budget_secs(), 23);
        assert_eq!(Chain::Bitcoin.sli_response_budget_secs(), 4820);
        assert_eq!(Chain::Canton.sli_response_budget_secs(), 35);
        assert_eq!(Chain::Tron.sli_response_budget_secs(), 80);
        assert_eq!(Chain::Zcash.sli_response_budget_secs(), 1820);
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
        assert_eq!(Chain::Zcash.stall_timeout_secs(), 30 * 60 + 300);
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
        assert_eq!(Chain::Zcash.checkpoint_interval(), None);
    }

    #[test]
    fn bidirectional_targets_are_the_closed_set() {
        let targets: Vec<Chain> = Chain::iter()
            .into_iter()
            .filter(|chain| chain.supports_bidirectional_signing())
            .collect();
        assert_eq!(targets, [Chain::Ethereum, Chain::Tron]);
    }
}
