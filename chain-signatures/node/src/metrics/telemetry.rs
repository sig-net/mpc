use mpc_chain_integration_core::{
    ChainTelemetry, ExpiryDeferralKind, ExtractionFailureKind, PublishAction, PublisherTelemetry,
    WalletReplayRestartCause,
};
use mpc_primitives::{Chain, RequestKind};

use super::{
    indexers::{BIDIRECTIONAL_EXTRACTION_FAILURES, LATEST_BLOCK_NUMBER, TRON_EXPIRY_SCAN_DEFERRED},
    publishers::{FUNDING_WALLET_BALANCE, FUNDING_WALLET_REPLAY_RESTARTS, PUBLISH_REFUSALS},
    requests::{SignRequestStep, record_indexing_step_reached, record_request_latency_since},
};

/// NodeTelemetry is a struct that implements the PublisherTelemetry and ChainTelemetry traits for recording telemetry data related to publishing signatures and indexing blocks on a blockchain.
#[derive(Clone)]
pub struct NodeTelemetry {
    chain: Chain,
}

impl NodeTelemetry {
    pub fn new(chain: Chain) -> Self {
        Self { chain }
    }
}

impl PublisherTelemetry for NodeTelemetry {
    fn record_publish_metrics(&self, action: &PublishAction) {
        // The total step is recorded when the response is observed on chain.
        let chain = action.request.chain;
        let kind = action.request.request_kind();
        record_request_latency_since(
            chain,
            SignRequestStep::Responding,
            "ok",
            kind,
            action.timestamp,
        );
    }

    fn funding_wallet_observed(&self, balance: f64) {
        FUNDING_WALLET_BALANCE
            .with_label_values(&[self.chain.as_str()])
            .set(balance);
    }

    fn publish_refused(&self, code: &str) {
        PUBLISH_REFUSALS
            .with_label_values(&[self.chain.as_str(), code])
            .inc();
    }

    fn funding_wallet_replay_restarted(&self, cause: WalletReplayRestartCause) {
        FUNDING_WALLET_REPLAY_RESTARTS
            .with_label_values(&[self.chain.as_str(), cause.as_str()])
            .inc();
    }
}

impl ChainTelemetry for NodeTelemetry {
    fn block_indexed(&self, block_number: u64) {
        LATEST_BLOCK_NUMBER
            .with_label_values(&[self.chain.as_str(), "indexed"])
            .set(block_number as i64);
    }

    fn block_finalized(&self, block_number: u64) {
        LATEST_BLOCK_NUMBER
            .with_label_values(&[self.chain.as_str(), "finalized"])
            .set(block_number as i64);
    }

    fn checkpoint_created(&self, block_number: u64) {
        LATEST_BLOCK_NUMBER
            .with_label_values(&[self.chain.as_str(), "checkpoint"])
            .set(block_number as i64);
    }

    fn request_indexed_at(&self, block_timestamp: u64, kind: RequestKind) {
        record_request_latency_since(
            self.chain,
            SignRequestStep::Indexing,
            "ok",
            kind,
            block_timestamp,
        );
    }

    fn request_indexed(&self, kind: RequestKind) {
        record_indexing_step_reached(self.chain, kind);
    }

    fn bidirectional_extraction_failed(&self, kind: ExtractionFailureKind) {
        BIDIRECTIONAL_EXTRACTION_FAILURES
            .with_label_values(&[self.chain.as_str(), kind.as_str()])
            .inc();
    }

    fn expiry_scan_deferred(&self, kind: ExpiryDeferralKind) {
        TRON_EXPIRY_SCAN_DEFERRED
            .with_label_values(&[kind.as_str()])
            .inc();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn funding_wallet_balance_and_publish_refusals_are_labelled_by_chain() {
        let telemetry = NodeTelemetry::new(Chain::Midnight);
        let chain = Chain::Midnight.as_str();

        telemetry.funding_wallet_observed(4.21);
        telemetry.publish_refused("wallet_unfunded");
        telemetry.publish_refused("wallet_unfunded");

        assert_eq!(
            FUNDING_WALLET_BALANCE.with_label_values(&[chain]).get(),
            4.21
        );
        assert_eq!(
            PUBLISH_REFUSALS
                .with_label_values(&[chain, "wallet_unfunded"])
                .get(),
            2.0
        );
    }

    #[test]
    fn expiry_deferrals_are_labelled_by_kind() {
        assert_eq!(
            ExpiryDeferralKind::ALL.map(|kind| kind.as_str()),
            ["provider", "history", "refused"],
            "the metric's label values, and no others"
        );

        let telemetry = NodeTelemetry::new(Chain::Tron);

        for kind in ExpiryDeferralKind::ALL {
            telemetry.expiry_scan_deferred(kind);

            assert_eq!(
                TRON_EXPIRY_SCAN_DEFERRED
                    .with_label_values(&[kind.as_str()])
                    .get(),
                1.0
            );
        }
    }

    #[test]
    fn the_expiry_deferral_metric_help_renders_each_kinds_help() {
        use prometheus::core::Collector;

        for kind in ExpiryDeferralKind::ALL {
            let counter = TRON_EXPIRY_SCAN_DEFERRED.with_label_values(&[kind.as_str()]);
            let help = &counter.desc()[0].help;

            assert!(
                help.contains(&format!("{} - {}", kind.as_str(), kind.help())),
                "{help}"
            );
        }
    }

    #[test]
    fn replay_restarts_are_labelled_by_chain_and_cause() {
        use prometheus::core::Collector;

        assert_eq!(
            WalletReplayRestartCause::ALL.map(|cause| cause.as_str()),
            [
                "strikes",
                "stuck",
                "resume_timeout",
                "checkpoint_mismatch",
                "replay_failed",
            ],
            "the metric's label values, and no others"
        );

        let telemetry = NodeTelemetry::new(Chain::Midnight);
        let chain = Chain::Midnight.as_str();

        for cause in WalletReplayRestartCause::ALL {
            telemetry.funding_wallet_replay_restarted(cause);

            let counter =
                FUNDING_WALLET_REPLAY_RESTARTS.with_label_values(&[chain, cause.as_str()]);
            assert_eq!(counter.get(), 1.0);
        }

        assert_eq!(
            FUNDING_WALLET_REPLAY_RESTARTS.desc()[0].help,
            "Funding wallet replay restarts from the first event, by cause (strikes, stuck, resume_timeout, checkpoint_mismatch, replay_failed — first-event replays by other paths are not counted); each drops the wallet's checkpoint where it held one, and strikes and stuck also clear the stored one"
        );
    }
}
