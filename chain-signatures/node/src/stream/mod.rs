mod delay_monitor;
pub use delay_monitor::DelayMonitor;
pub mod ops;
pub(crate) mod recovery;
pub mod supervisor;

use crate::backlog::{Backlog, Generating, SignEntry};
use crate::mesh::MeshState;
use crate::node_client::NodeClient;
use crate::rpc::{ContractStateWatcher, RpcChannel};
use crate::sign_bidirectional::SignStatus;
use crate::stream::ops::{
    answer_unviable, process_block_event, process_execution_confirmed,
    process_respond_bidirectional_event, process_respond_event, process_sign_request,
    publish_failover_due, requeue_pending_sign_requests, resume_pending_publish_requests,
};
use crate::types::{CheckpointWatcher, SignCommand};

use anyhow::Context;
use mpc_chain_integration_core::ChainTelemetry;
use mpc_primitives::{Chain, ChainEvent, SignId};
use std::time::Duration;
use tokio::sync::{mpsc, watch};
use tokio_util::sync::CancellationToken;

/// Shared, per-chain dependencies
pub struct StreamContext {
    pub backlog: Backlog,
    pub(crate) delay_monitor: DelayMonitor,
    pub sign_tx: mpsc::Sender<SignCommand>,
    pub rpc: RpcChannel,
    pub contract_watcher: ContractStateWatcher,
    pub mesh_state: watch::Receiver<MeshState>,
    pub node_client: NodeClient,
    pub checkpoints_rx: CheckpointWatcher,
    pub caught_up: bool,
    /// Cancels the checkpoint votes sent since the node last rebased.
    pub(crate) votes: CancellationToken,
    /// Failover deadlines count from here at the earliest: this process's first catch-up on the
    /// chain since starting or rebasing.
    pub failover_floor: Option<u64>,
    /// This node's stored records, read by recovery and applied on catching up.
    pub local_records: Vec<(SignId, SignStatus)>,
    /// Overrides the failover schedule's observe lag; `None` is production. Fixtures
    /// pin it.
    pub observe_lag: Option<Duration>,
    /// The chain id of the Ethereum network this node executes on; `None` when
    /// Ethereum is not configured, which skips the admission check on it.
    pub ethereum_chain_id: Option<u64>,
}

#[bon::bon]
impl StreamContext {
    #[builder]
    pub fn new(
        backlog: Backlog,
        delay_monitor: DelayMonitor,
        sign_tx: mpsc::Sender<SignCommand>,
        rpc: RpcChannel,
        contract_watcher: ContractStateWatcher,
        mesh_state: watch::Receiver<MeshState>,
        node_client: NodeClient,
        checkpoints_rx: CheckpointWatcher,
        ethereum_chain_id: Option<u64>,
        observe_lag: Option<Duration>,
    ) -> Self {
        Self {
            backlog,
            delay_monitor,
            sign_tx,
            rpc,
            contract_watcher,
            mesh_state,
            node_client,
            checkpoints_rx,
            caught_up: false,
            votes: CancellationToken::new(),
            failover_floor: None,
            local_records: Vec::new(),
            observe_lag,
            ethereum_chain_id,
        }
    }

    /// Forward a sign command to the signing pipeline, but only when caught up.
    /// Pre-catchup commands are dropped: the backlog retains the request and re-enqueues it on `CatchupCompleted`.
    pub(crate) async fn try_enqueue(&self, entry: SignEntry<Generating>) -> anyhow::Result<()> {
        if self.caught_up {
            if ops::signs(entry.request()) {
                self.delay_monitor.watch(entry.request());
            }
            self.sign_tx
                .send(SignCommand::Request(entry))
                .await
                .context("sign command channel closed")?;
        } else {
            tracing::debug!(
                sign_id = ?entry.sign_id(),
                "dropping sign command until catchup completes; the backlog requeues it on CatchupCompleted"
            );
        }
        Ok(())
    }
}

/// Dispatch a single chain event to the appropriate processor.
pub(crate) async fn handle_chain_event<T: ChainTelemetry>(
    event: ChainEvent,
    ctx: &mut StreamContext,
    telemetry: &T,
    root_pk: mpc_primitives::PublicKey,
    chain: Chain,
) -> anyhow::Result<()> {
    match event {
        ChainEvent::CatchupCompleted => {
            if ctx.caught_up {
                return Ok(());
            }
            ctx.caught_up = true;
            ctx.failover_floor
                .get_or_insert_with(mpc_utils::time::current_unix_timestamp);
            // Before the flag lets another chain's stream send this chain's entries to sign.
            ctx.backlog
                .claim_local(chain, std::mem::take(&mut ctx.local_records))
                .await;
            // Set before the requeue scan, so an entry that misses the scan sees it.
            ctx.backlog.set_caught_up(chain, true);
            ctx.backlog.forget_stale_local(chain).await;

            requeue_pending_sign_requests(ctx, chain)
                .await
                .context("failed to requeue pending sign requests")?;
            answer_unviable(chain, ctx, root_pk).await;
            resume_pending_publish_requests(ctx, chain).await;
        }
        ChainEvent::SignRequest {
            request,
            block_timestamp,
        } => {
            // Read the kind before the request is consumed: it labels the
            // indexing observation so a bidirectional first leg is separable
            // from a plain sign request.
            let kind = request.request_kind();

            // Record the request's indexed timestamp if it's a new request
            let is_new = process_sign_request(request, ctx, root_pk)
                .await
                .context("failed to process sign request")?;

            if is_new {
                if let Some(ts) = block_timestamp {
                    // Ethereum, Solana, and Midnight report block timestamps;
                    // Canton and Hydration do not yet.
                    telemetry.request_indexed_at(ts, kind);
                } else {
                    telemetry.request_indexed(kind);
                }
            }
        }
        ChainEvent::Respond(ev) => {
            process_respond_event(ev, ctx, root_pk)
                .await
                .context("failed to process respond event")?;
        }
        ChainEvent::RespondBidirectional(ev) => {
            process_respond_bidirectional_event(ev, ctx, root_pk)
                .await
                .context("failed to process respond bidirectional event")?;
        }
        ChainEvent::Block(block) => {
            publish_failover_due(ctx, chain).await;
            process_block_event(chain, block, ctx, telemetry)
                .await
                .context("failed to process block event")?;
        }
        ChainEvent::ExecutionConfirmed {
            tx_id,
            sign_id,
            source_chain,
            block_height,
            result,
        } => {
            process_execution_confirmed(
                tx_id,
                sign_id,
                source_chain,
                block_height,
                result,
                ctx,
                chain,
                root_pk,
            )
            .await
            .context("failed to process execution confirmation")?;
        }
    }

    Ok(())
}

#[cfg(test)]
#[path = "test_utils.rs"]
mod test_utils;

#[cfg(test)]
#[path = "stream_tests.rs"]
mod stream_tests;
