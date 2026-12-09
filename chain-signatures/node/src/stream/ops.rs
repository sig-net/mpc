use std::sync::Arc;

use anyhow::Context;

use crate::backlog::{
    AnyProgress, Backlog, BacklogError, Bidirectional, Executing, Final, Initial, Sign, SignEntry,
};
use crate::metrics::requests::{
    EXECUTION_WAIT_UNMEASURED, SignRequestStep, record_request_latency,
};
use crate::protocol::publish_failover::{observe_lag, publish_deadline};
use crate::respond_bidirectional::{
    claims_attestation_key, published_failure, published_midnight_payload,
    published_midnight_signing_args, published_output_payload, published_output_signing_args,
};
use crate::sign_bidirectional::{
    BidirectionalProgress, BidirectionalTxId, ExpiryWindow, SignBidirectionalEventExt, SignStatus,
    destination_expiry, owned_by_requester, transaction_chain_id,
};
use crate::stream::StreamContext;
use crate::types::SignCommand;
use mpc_chain_integration_core::{ChainTelemetry, WatchKey};
use mpc_chain_solana::Pubkey;
use mpc_primitives::{
    AttestationOutcomeKind, BidirectionalTx, Chain, ExecutionOutcome, IndexedSignRequest,
    RequestKind, RespondBidirectionalEvent, SignBidirectionalEvent, SignId, SignKind,
    SignatureRespondedEvent,
};
use mpc_utils::time::unix_elapsed_checked;

/// Recovered final responses must bind their stored metadata to the signing payload.
fn validate_midnight_signing_request(request: &IndexedSignRequest) -> anyhow::Result<()> {
    if request.chain != Chain::Midnight {
        return Ok(());
    }

    match &request.kind {
        SignKind::RespondBidirectional(_) => {
            mpc_chain_midnight::validate_attestation_response(request)?;
        }
        SignKind::SignBidirectional(_) | SignKind::Sign => {}
    }

    Ok(())
}

/// Whether the node signs `request`. One it refuses gets no response, so it is not watched.
pub(crate) fn signs(request: &IndexedSignRequest) -> bool {
    !claims_attestation_key(request) && validate_midnight_signing_request(request).is_ok()
}

pub(crate) async fn process_sign_request(
    sign_request: Arc<IndexedSignRequest>,
    ctx: &StreamContext,
    root_pk: mpc_primitives::PublicKey,
    block_timestamp: Option<u64>,
) -> anyhow::Result<bool> {
    match &sign_request.kind {
        SignKind::RespondBidirectional(_) => anyhow::bail!("Unexpected sign request kind"),
        // Reject malformed bidirectional requests at ingestion, running the same
        // deterministic derivations the respond event will need later. A request
        // admitted here but failing there can never advance: its entry sticks in
        // pending-publish forever, and every node publishes a leg-1 response
        // whose second leg will never come.
        SignKind::SignBidirectional(event) => {
            event.validate().with_context(|| {
                format!("rejecting bidirectional sign request {:?}", sign_request.id)
            })?;
            if let Some((actual, expected)) = network_mismatch(event, ctx.ethereum_chain_id) {
                anyhow::bail!(
                    "rejecting bidirectional sign request {:?}: chain id {actual:?}, \
                     but this node executes on {expected}",
                    sign_request.id
                );
            }
            if let Some(id) = duplicate_destination(event, sign_request.id, &ctx.backlog).await {
                anyhow::bail!(
                    "rejecting bidirectional sign request {:?}: \
                     destination transaction {id:?} already pending",
                    sign_request.id
                );
            }
            if !owned_by_requester(event, root_pk) {
                anyhow::bail!(
                    "rejecting bidirectional sign request {:?}: \
                     owner_address is not the request's derived key",
                    sign_request.id
                );
            }
            if let Err(err) = expiry_bound(event, block_timestamp) {
                anyhow::bail!(
                    "rejecting bidirectional sign request {:?}: {err:#}",
                    sign_request.id
                );
            }
        }
        SignKind::Sign => {}
    }

    let sign_id = sign_request.id;
    let (entry, is_new) = ctx.backlog.insert(sign_request).await;
    if !is_new {
        tracing::debug!(?sign_id, "sign request already pending; keeping its entry");
        return Ok(false);
    }
    ctx.try_enqueue(entry).await?;

    Ok(true)
}

/// Returns the actual and expected chain ids when an Ethereum target names another network.
/// The actual one is `None` when it does not decode as a u64, which no watched network's id exceeds.
/// Returns `None` if the event is not targeting Ethereum or if the chain id matches the expected one.
fn network_mismatch(
    event: &SignBidirectionalEvent,
    expected: Option<u64>,
) -> Option<(Option<u64>, u64)> {
    let expected = expected?;
    if event.target_chain() != Ok(Chain::Ethereum) {
        return None;
    }
    let actual = transaction_chain_id(&event.serialized_transaction);
    (actual != Some(expected)).then_some((actual, expected))
}

/// §4.3's bound: the target's validity window must be open at the source
/// block and close within the target's cap of it (seconds in, milliseconds
/// out). `None` skips, logging the enforcement gap.
fn expiry_bound(
    event: &SignBidirectionalEvent,
    block_timestamp: Option<u64>,
) -> anyhow::Result<()> {
    // `validate` owns rejecting unknown targets; no expiry, no bound.
    let Some(ExpiryWindow {
        expiration_ms,
        cap_ms,
    }) = event
        .target_chain()
        .ok()
        .map(|target| destination_expiry(target, &event.serialized_transaction))
        .transpose()?
        .flatten()
    else {
        return Ok(());
    };
    let source_ms = match block_timestamp {
        Some(seconds) => seconds.saturating_mul(1000),
        None => {
            tracing::warn!(
                source = ?event.chain,
                target = %event.caip2_id,
                "no source block time: expiry bound skipped"
            );
            return Ok(());
        }
    };
    if expiration_ms <= source_ms {
        anyhow::bail!(
            "validity window closed at the source block: \
             expiration {expiration_ms} ms, source block {source_ms} ms"
        );
    }
    if expiration_ms > source_ms + cap_ms {
        anyhow::bail!(
            "expiration {expiration_ms} ms exceeds the cap over source block {source_ms} ms"
        );
    }
    Ok(())
}

/// A flat destination id names one transaction per set of raw bytes: a second
/// request with the same bytes is rejected while the first is pending, or its
/// watch would silently replace the first's. The request's own entry is
/// skipped — an indexer replay of a pending request is absorbed at insert,
/// not rejected. Reads only checkpointed pending state, so the verdict is
/// deterministic across nodes.
async fn duplicate_destination(
    event: &SignBidirectionalEvent,
    sign_id: SignId,
    backlog: &Backlog,
) -> Option<BidirectionalTxId> {
    let id = event.flat_destination_id()?;
    let duplicate = backlog
        .pending_requests(event.chain)
        .await
        .iter()
        .filter(|pending| pending.id != sign_id)
        .filter_map(|pending| match &pending.kind {
            SignKind::SignBidirectional(other) => Some(other),
            _ => None,
        })
        .any(|other| other.flat_destination_id() == Some(id));
    duplicate.then_some(id)
}

pub(crate) async fn requeue_pending_sign_requests(
    ctx: &StreamContext,
    source_chain: Chain,
) -> anyhow::Result<()> {
    // Keep the late records of requests still pending, whatever their leg: a leg rebuilt after
    // a rebase is the one already counted.
    ctx.backlog
        .with_pending_ids(source_chain, |is_pending| {
            ctx.delay_monitor.prune_late(source_chain, is_pending);
        })
        .await;
    // Register the whole batch before the first enqueue can block, including signed legs.
    for request in ctx.backlog.unanswered_legs(source_chain).await {
        if signs(&request) {
            ctx.delay_monitor.watch(&request);
        }
    }
    for entry in ctx.backlog.requeueable_requests(source_chain).await {
        let sign_id = entry.sign_id();
        if let Err(error) = validate_midnight_signing_request(entry.request()) {
            tracing::error!(?sign_id, %source_chain, ?error, "leaving incompatible restored Midnight request pending without signing");
            continue;
        }
        ctx.sign_tx
            .send(SignCommand::Request(entry))
            .await
            .with_context(|| {
                format!(
                    "failed to requeue sign request after catchup for sign id {sign_id:?} on chain {source_chain}"
                )
            })?;
    }
    Ok(())
}

pub(crate) async fn resume_pending_publish_requests(ctx: &StreamContext, source_chain: Chain) {
    for entry in ctx.backlog.publishable_requests(source_chain).await {
        if let Err(error) = validate_midnight_signing_request(entry.request()) {
            tracing::error!(sign_id = ?entry.sign_id(), %source_chain, ?error, "leaving incompatible Midnight publication pending");
            continue;
        }
        if !entry.is_proposer() {
            continue;
        }

        let sign_id = entry.sign_id();
        // The proposer's only retry for a publish that reported success but never landed, so it
        // republishes even if already dispatched. Marking keeps the sweep from adding a second copy.
        entry.mark_publish_dispatched().await;
        ctx.rpc.publish(entry);
        tracing::info!(?sign_id, %source_chain, "resumed pending publish request after catchup");
    }
}

/// Publish entries whose proposer stayed silent past this node's deadline.
///
/// One of the `m` participants with a healthy stream is enough, if it stays up for the observe
/// lag plus its draw.
pub(crate) async fn publish_failover_due(ctx: &StreamContext, chain: Chain) {
    if !ctx.caught_up {
        return;
    }
    let lag = observe_lag(chain, ctx.observe_lag);

    let me = ctx.contract_watcher.account_id().clone();
    let now = mpc_utils::time::current_unix_timestamp();
    for entry in ctx.backlog.publishable_requests(chain).await {
        if let Err(error) = validate_midnight_signing_request(entry.request()) {
            tracing::error!(sign_id = ?entry.sign_id(), %chain, ?error, "leaving incompatible Midnight publication pending");
            continue;
        }
        if entry.publish_dispatched() {
            continue;
        }
        let Some(deadline) = publish_deadline(
            &entry.sign_id(),
            entry.publishing(),
            &me,
            lag,
            ctx.failover_floor,
        ) else {
            continue;
        };
        if now < deadline {
            continue;
        }
        let sign_id = entry.sign_id();
        if !entry.mark_publish_dispatched().await {
            continue;
        }

        tracing::warn!(
            ?sign_id,
            %chain,
            "proposer response not observed in time; publishing failover response"
        );
        ctx.rpc.publish(entry);
    }
}

pub(crate) async fn process_respond_event(
    respond_event: SignatureRespondedEvent,
    ctx: &StreamContext,
    root_pk: mpc_primitives::PublicKey,
) -> anyhow::Result<()> {
    let sign_id = SignId::new(respond_event.request_id);
    let source_chain = respond_event.chain;

    let Some(entry) = ctx.backlog.get(source_chain, &sign_id).await else {
        tracing::info!(
            ?sign_id,
            ?source_chain,
            "respond event is already finalized or pruned; skipping"
        );
        return Ok(());
    };

    let (kind, command) = if let Some(entry) = entry.cast::<Sign<AnyProgress>>() {
        entry.verify_signature(root_pk, &respond_event.signature)?;
        tracing::info!(?sign_id, "sign request completed successfully");
        entry.complete().await;
        (RequestKind::Sign, SignCommand::Completion(sign_id))
    } else if let Some(entry) = entry.cast::<Bidirectional<Initial<AnyProgress>>>() {
        entry.verify_signature(root_pk, &respond_event.signature)?;
        let Some(kind) = advance_bidirectional_to_execution(entry, respond_event, root_pk).await?
        else {
            ctx.delay_monitor.departed(source_chain, sign_id);
            return Ok(());
        };
        // The leg's task runs until told to stop, holding the sign id the next leg
        // reuses. Bypasses the catchup gate: nothing replays a stop event.
        (kind, SignCommand::LegCompleted { sign_id, kind })
    } else if let Some(entry) = entry.cast::<Bidirectional<BidirectionalProgress>>() {
        // A later signature of a first leg that already advanced: recorded or quarantined,
        // never a response.
        let kept = entry
            .record_published_transaction_signature(respond_event.signature, root_pk)
            .await?;
        if !kept {
            ctx.delay_monitor.departed(source_chain, sign_id);
            ctx.sign_tx
                .send(SignCommand::Completion(sign_id))
                .await
                .context("sign command channel closed")?;
        }
        return Ok(());
    } else {
        return Ok(());
    };

    // Only a verified, applied response reaches here, after its backlog update and before
    // the leg's own queue send can block.
    ctx.delay_monitor.responded(source_chain, sign_id, kind);
    // Sent even during catchup: unlike a request, nothing requeues it later.
    ctx.sign_tx
        .send(command)
        .await
        .context("sign command channel closed")?;
    Ok(())
}

/// Advance a bidirectional sign request from "signature responded" to
/// "pending execution". Returns the leg's kind, or `None` for a quarantined request.
async fn advance_bidirectional_to_execution(
    entry: SignEntry<Bidirectional<Initial<AnyProgress>>>,
    respond_event: SignatureRespondedEvent,
    root_pk: mpc_primitives::PublicKey,
) -> anyhow::Result<Option<RequestKind>> {
    let sign_id = entry.sign_id();
    let source_chain = entry.chain();
    let leg_kind = entry.request().request_kind();
    let event = entry.sign_bidirectional_event();

    // Admission validates the same derivations, but entries can enter the backlog
    // without passing admission (checkpoint recovery restores them wholesale). One
    // that fails here fails identically on every node and on every replay, so it
    // can never advance: leaving it would park it in pending-publish forever, with
    // every node publishing a response that is already on chain.
    // Removing it is deterministic across the network, so checkpoints stay aligned.
    if let Err(err) = event.validate() {
        tracing::error!(
            ?sign_id,
            ?source_chain,
            ?err,
            "quarantining bidirectional request that can never advance"
        );
        entry.complete().await;
        return Ok(None);
    }

    let tx = Arc::new(event.to_bidirectional_tx(
        respond_event.request_id,
        respond_event.signature,
        root_pk,
    )?);

    entry.advance(tx).await.with_context(|| {
        format!("advance bidirectional tx to execution failed for sign id {sign_id:?}")
    })?;

    tracing::info!(?sign_id, "advance bidirectional tx to execution successful");
    Ok(Some(leg_kind))
}

pub(crate) async fn process_respond_bidirectional_event(
    event: RespondBidirectionalEvent,
    ctx: &StreamContext,
    root_pk: mpc_primitives::PublicKey,
) -> anyhow::Result<()> {
    let sign_id = SignId::new(event.request_id);
    let source_chain = event.chain;
    tracing::info!(?sign_id, "processing RespondBidirectionalEvent");

    let Some(entry) = ctx.backlog.get(source_chain, &sign_id).await else {
        tracing::warn!(?sign_id, "bidirectional tx not found on completion");
        return Ok(());
    };
    let applied = match entry.try_into::<Bidirectional<Final<AnyProgress>>>() {
        Ok(entry) => {
            settle_observed_response(entry, &event, ctx, root_pk).await?;
            true
        }
        Err(entry) if source_chain == Chain::Midnight => {
            settle_unobserved_midnight_response(entry, &event, ctx, root_pk).await?
        }
        Err(entry) => settle_unobserved_response(entry, &event, ctx, root_pk).await?,
    };
    if !applied {
        return Ok(());
    }

    // Only a verified, applied response reaches here, after the entry is removed (so a
    // destination stream cannot register leg two late) and before the queue send can block.
    // Midnight marks nonce siblings first; if that blocks on a full queue past the deadline,
    // this leg counts as delayed.
    ctx.delay_monitor
        .responded(source_chain, sign_id, RequestKind::RespondBidirectional);
    // Sent even during catchup: unlike a request, nothing requeues it later.
    ctx.sign_tx
        .send(SignCommand::Completion(sign_id))
        .await
        .context("sign command channel closed")?;

    Ok(())
}

/// Settle a request whose execution this node observed: check the published response,
/// mark the nonce siblings it answers, and remove the entry.
async fn settle_observed_response(
    entry: SignEntry<Bidirectional<Final<AnyProgress>>>,
    event: &RespondBidirectionalEvent,
    ctx: &StreamContext,
    root_pk: mpc_primitives::PublicKey,
) -> anyhow::Result<()> {
    let sign_id = entry.sign_id();
    let source_chain = entry.chain();

    // Check the response the event publishes, not this node's own: then every node removes the
    // request on this event, whatever it computed itself.
    let payload = if source_chain == Chain::Midnight {
        let published = event
            .attestation
            .as_ref()
            .context("Midnight response lacks attestation metadata")?;
        Some(published_midnight_payload(&event.request_id, published)?)
    } else {
        event
            .output
            .as_deref()
            .map(|output| published_output_payload(source_chain, &event.request_id, output))
            .transpose()?
    };
    match payload {
        Some(payload) => {
            let request = entry.request();
            if payload != request.args.payload {
                tracing::warn!(?sign_id, "published response differs from this node's");
            }
            mpc_crypto::verify_signature(root_pk, request.args.epsilon, payload, &event.signature)
                .context("respond event carried invalid signature")?;
            if let Some(published) = &event.attestation {
                mark_nonce_siblings(event, published, ctx, root_pk).await;
            }
        }
        None => entry.verify_signature(root_pk, &event.signature)?,
    }

    // The whole round trip, measured against when the initial request was
    // indexed. The origin travels with the final-response request so checkpoint
    // recovery does not change whether this observation is emitted -- but it
    // may therefore carry a peer's clock, so a future origin is skipped rather
    // than saturated to a zero-length round trip.
    if let SignKind::RespondBidirectional(response) = &entry.request.kind
        && let Some(origin_indexed_at) = response.origin_indexed_at
    {
        match unix_elapsed_checked(origin_indexed_at) {
            Some(elapsed) => record_request_latency(
                source_chain,
                SignRequestStep::BidirectionalTotal,
                execution_status(published_failure(event, response)),
                RequestKind::RespondBidirectional,
                elapsed,
            ),
            None => tracing::warn!(
                ?sign_id,
                origin_indexed_at,
                "skipping end-to-end latency: origin timestamp is ahead of local clock"
            ),
        }
    }

    entry.complete().await;
    tracing::info!(?sign_id, "bidirectional tx completed");
    Ok(())
}

/// Settle a Midnight request whose outcome this node has not observed. The event carries
/// every input of the attestation digest (height, kind, output length and output hash), so
/// every node recomputes it for this request and settles the response at the same source
/// event. A contract's responses under one key version share an attestation key: only that
/// recomputed digest ties the signature to this request. Returns whether the request was
/// settled.
async fn settle_unobserved_midnight_response(
    entry: SignEntry,
    event: &RespondBidirectionalEvent,
    ctx: &StreamContext,
    root_pk: mpc_primitives::PublicKey,
) -> anyhow::Result<bool> {
    let sign_id = entry.sign_id();
    let Some(tx) = unobserved_tx(&entry, ctx, root_pk).await else {
        return Ok(false);
    };
    let published = event
        .attestation
        .context("Midnight response lacks attestation metadata")?;
    let (epsilon, payload) = published_midnight_signing_args(&tx, &published)?;
    mpc_crypto::verify_signature(root_pk, epsilon, payload, &event.signature).with_context(
        || format!("respond event carried invalid signature for sign id {sign_id:?}"),
    )?;
    mark_nonce_siblings(event, &published, ctx, root_pk).await;

    settle_unobserved(entry, &tx, ctx).await;
    Ok(true)
}

/// Settle a request whose execution this node has not seen yet, on a source chain other than
/// Midnight. The response is signed over the request id and the output, and the event carries
/// the output, so the node can check the signature without having seen the execution.
/// Returns whether the request was settled.
async fn settle_unobserved_response(
    entry: SignEntry,
    event: &RespondBidirectionalEvent,
    ctx: &StreamContext,
    root_pk: mpc_primitives::PublicKey,
) -> anyhow::Result<bool> {
    let sign_id = entry.sign_id();
    let Some(tx) = unobserved_tx(&entry, ctx, root_pk).await else {
        return Ok(false);
    };
    let Some(output) = &event.output else {
        tracing::warn!(
            ?sign_id,
            "response carries no output to check; keeping the request"
        );
        return Ok(false);
    };
    let (epsilon, payload) = published_output_signing_args(&tx, output)?;
    let verified = mpc_crypto::verify_signature(root_pk, epsilon, payload, &event.signature);
    if verified.is_err() {
        tracing::warn!(?sign_id, "response does not verify; keeping the request");
        return Ok(false);
    }

    settle_unobserved(entry, &tx, ctx).await;
    Ok(true)
}

/// The transaction to check a Response against. A node that has not seen a signature yet
/// names it by the request: another node may have answered it as a nonce sibling.
async fn unobserved_tx(
    entry: &SignEntry,
    ctx: &StreamContext,
    root_pk: mpc_primitives::PublicKey,
) -> Option<Arc<BidirectionalTx>> {
    match entry.status() {
        SignStatus::Bidirectional(
            BidirectionalProgress::Executing(tx) | BidirectionalProgress::Parked(tx),
        ) => Some(Arc::clone(tx)),
        SignStatus::Bidirectional(BidirectionalProgress::Initial(_)) => ctx
            .backlog
            .entry(entry.chain, &entry.sign_id())
            .await?
            .named_tx(root_pk),
        _ => {
            tracing::warn!(sign_id = ?entry.sign_id(), "bidirectional tx not found on completion");
            None
        }
    }
}

async fn settle_unobserved(entry: SignEntry, tx: &BidirectionalTx, ctx: &StreamContext) {
    let sign_id = entry.sign_id();
    // An unviable transaction is never mined, so no execution event would retire its watch.
    ctx.backlog.unwatch_execution(WatchKey::of(tx)).await;
    entry.complete().await;
    tracing::info!(
        ?sign_id,
        "bidirectional tx completed without an observed outcome"
    );
}

fn execution_status(failed: bool) -> &'static str {
    if failed { "execution_failed" } else { "ok" }
}

/// Process an execution confirmation emitted by a chain client.
/// The target chain is the chain where the execution was observed.
#[allow(clippy::too_many_arguments)]
pub async fn process_execution_confirmed(
    tx_id: mpc_primitives::BidirectionalTxId,
    sign_id: SignId,
    source_chain: Chain,
    block_height: u64,
    result: ExecutionOutcome,
    ctx: &StreamContext,
    target_chain: Chain,
    root_pk: mpc_primitives::PublicKey,
) -> anyhow::Result<()> {
    tracing::debug!(
        ?tx_id,
        ?sign_id,
        ?target_chain,
        block_height,
        "received execution confirmation event"
    );

    let key = WatchKey {
        flat_id: tx_id,
        source: source_chain,
        sign_id,
        target: target_chain,
    };
    let Some(entry) = ctx.backlog.executing_entry_for(key).await else {
        tracing::warn!(
            ?tx_id,
            ?sign_id,
            "executing bidirectional entry not found (maybe already processed)"
        );
        return Ok(());
    };

    let sign_id = entry.sign_id();
    let source_chain = entry.chain;
    tracing::info!(
        ?tx_id,
        ?sign_id,
        ?source_chain,
        ?target_chain,
        block_height,
        "handling execution confirmation"
    );

    // An included transaction takes its nonce whatever its outcome.
    let siblings = ctx
        .backlog
        .unwatch_nonce_siblings(source_chain, entry.execution_tx(), root_pk)
        .await;
    for sibling in siblings {
        supersede_unsigned_first_leg(ctx, sibling.chain, sibling.sign_id()).await;
        let sibling_id = sibling.execution_tx().id;
        tracing::info!(
            ?sibling_id,
            taker = ?tx_id,
            block_height,
            "nonce taken by another request's transaction"
        );
        let outcome = mpc_chain_integration_core::unexecutable_outcome(sibling.chain);
        // Logged, not propagated: a `?` would skip the rest and leave the
        // taker, unwatched above, without an answer.
        if let Err(err) = answer_execution(sibling, sibling_id, block_height, outcome, ctx).await {
            tracing::error!(?sibling_id, ?err, "failed to answer a nonce sibling");
        }
    }

    answer_execution(entry, tx_id, block_height, result, ctx).await
}

/// Answer the requests of `chain` a Response left unexecutable, or that a checkpoint says one
/// did.
pub(crate) async fn answer_unviable(
    chain: Chain,
    ctx: &StreamContext,
    root_pk: mpc_primitives::PublicKey,
) {
    for entry in ctx.backlog.unwatch_unviable(chain, root_pk).await {
        let stored = ctx.backlog.entry(chain, &entry.sign_id()).await;
        let Some(height) = stored.and_then(|stored| stored.unviable_at) else {
            continue;
        };
        let tx_id = entry.execution_tx().id;
        let outcome = mpc_chain_integration_core::unexecutable_outcome(entry.chain);
        if let Err(err) = answer_execution(entry, tx_id, height, outcome, ctx).await {
            tracing::error!(
                ?tx_id,
                ?err,
                "failed to answer a request a Response left unexecutable"
            );
        }
    }
}

/// Mark what a verified Response saying Executed or Failed leaves unexecutable (#1430).
/// Only Midnight's Response carries the height so far (#1429), so only Midnight gets here.
async fn mark_nonce_siblings(
    event: &RespondBidirectionalEvent,
    published: &mpc_primitives::PublishedAttestation,
    ctx: &StreamContext,
    root_pk: mpc_primitives::PublicKey,
) {
    if published.outcome_kind == AttestationOutcomeKind::Unviable {
        return;
    }
    let sign_id = SignId::new(event.request_id);
    let taker = ctx.backlog.entry(event.chain, &sign_id).await;
    let Some(taker) = taker.and_then(|taker| taker.named_tx(root_pk)) else {
        tracing::warn!(?sign_id, "cannot derive the nonce a Response used");
        return;
    };
    let marked = ctx
        .backlog
        .mark_unviable(event.chain, &taker, published.block_height)
        .await;
    for sibling in marked {
        supersede_unsigned_first_leg(ctx, event.chain, sibling).await;
    }
    // A node that is behind or was rebased answers from the entry at catchup.
    if ctx.caught_up {
        answer_unviable(event.chain, ctx, root_pk).await;
    }
}

/// Stop watching the first leg of a nonce sibling (M4) with no signature of it recorded: the
/// request is answered instead, so that leg gets no response. Counted only if already late.
async fn supersede_unsigned_first_leg(ctx: &StreamContext, chain: Chain, sign_id: SignId) {
    let stored = ctx.backlog.entry(chain, &sign_id).await;
    if stored.is_some_and(|entry| entry.tx_ids.is_empty()) {
        ctx.delay_monitor
            .superseded(chain, sign_id, RequestKind::SignBidirectional);
    }
}

/// Answers `entry`, whose transaction `tx_id` ended with `result` at `block_height`.
async fn answer_execution(
    entry: SignEntry<Bidirectional<Executing>>,
    tx_id: mpc_primitives::BidirectionalTxId,
    block_height: u64,
    result: ExecutionOutcome,
    ctx: &StreamContext,
) -> anyhow::Result<()> {
    let sign_id = entry.sign_id();
    let source_chain = entry.chain;

    // Captured before `advance` consumes the entry: the wait ends here, and the
    // outcome is what distinguishes a healthy round trip from a reverted one.
    let awaiting_execution = entry.awaiting_execution();
    if matches!(result, ExecutionOutcome::ExtractionFailed) {
        tracing::error!(
            ?sign_id,
            ?tx_id,
            ?source_chain,
            output_deserialization_schema =
                %String::from_utf8_lossy(&entry.execution_tx().output_deserialization_schema),
            respond_serialization_schema =
                %String::from_utf8_lossy(&entry.execution_tx().respond_serialization_schema),
            "bidirectional output extraction failed terminally; parking the request \
             without a response, even though the destination transaction executed."
        );
        // Removing it here, on a target-chain event, would split source checkpoints (#1363).
        entry.park().await?;
        // Sent even during catchup: nothing requeues a parked request.
        ctx.sign_tx
            .send(SignCommand::Completion(sign_id))
            .await
            .context("failed to send completion into queue")?;
        return Ok(());
    }
    let execution_failed = matches!(
        result,
        ExecutionOutcome::Failed | ExecutionOutcome::Unviable
    );

    let execution_tx = Arc::clone(entry.execution_tx());
    let entry = match entry
        .advance_observing(result, block_height, |request| {
            ctx.delay_monitor
                .watch_if(request, || ctx.backlog.is_caught_up(source_chain));
        })
        .await
    {
        Ok(entry) => entry,
        Err(err) if matches!(err.downcast_ref(), Some(BacklogError::AlreadyAnswered)) => {
            tracing::info!(?sign_id, ?tx_id, "request was answered by another path");
            return Ok(());
        }
        Err(err) => {
            // Every failure here is deterministic, so a retry would
            // re-emit the same failing confirmation forever: park
            // terminally, like the extraction failure above.
            tracing::error!(
                ?sign_id,
                ?tx_id,
                ?source_chain,
                "terminal advance failure; parking without a response: {err:#}"
            );
            if let Err(park_err) = ctx
                .backlog
                .park_execution(source_chain, &sign_id, &execution_tx)
                .await
            {
                tracing::warn!(?sign_id, "parking failed too: {park_err:#}");
            }
            if ctx
                .sign_tx
                .send(SignCommand::Completion(sign_id))
                .await
                .is_err()
            {
                tracing::warn!(?sign_id, "sign command channel closed while parking");
            }
            return Err(err).with_context(|| {
                format!(
                    "failed to transition pending tx to final response for sign id {sign_id:?}, tx_id {tx_id:?}, source_chain {source_chain}; parked"
                )
            });
        }
    };
    tracing::info!(
        ?tx_id,
        ?sign_id,
        ?source_chain,
        "transitioned transaction to final response"
    );
    let chain = entry.chain;

    if let Some(awaiting_execution) = awaiting_execution {
        record_request_latency(
            source_chain,
            SignRequestStep::AwaitingExecution,
            execution_status(execution_failed),
            RequestKind::RespondBidirectional,
            awaiting_execution,
        );
    } else {
        EXECUTION_WAIT_UNMEASURED
            .with_label_values(&[source_chain.as_str()])
            .inc();
    }
    // The follow-up request belongs to the source chain: a node behind on it may
    // hold a request it has already answered. The requeue at its catchup sends it.
    if ctx.backlog.is_caught_up(chain) {
        ctx.sign_tx
            .send(SignCommand::Request(entry.into()))
            .await
            .with_context(|| format!("failed to send sign request into queue for chain {chain}"))?;
    }

    Ok(())
}

pub(crate) async fn process_block_event<T: ChainTelemetry>(
    chain: Chain,
    block: u64,
    ctx: &StreamContext,
    telemetry: &T,
) -> anyhow::Result<()> {
    telemetry.block_finalized(block);

    // Runs while catching up too: a node votes at every boundary it passes,
    // and only acting waits for the head (doc/checkpoints.md, Section 4).
    let Some(checkpoint) = ctx.backlog.set_processed_block(chain, block).await else {
        return Ok(());
    };

    telemetry.checkpoint_created(checkpoint.block_height);

    let checkpoint_digest = mpc_primitives::CheckpointDigest::from(&checkpoint);
    tracing::info!(
        block,
        %chain,
        tx_count = checkpoint.len(),
        ?checkpoint,
        ?checkpoint_digest,
        "created checkpoint"
    );
    ctx.rpc.vote_checkpoint(checkpoint_digest).await?;

    Ok(())
}

/// Decode a [u8; 32] sender into its canonical on-chain address string.
/// Canton and Midnight are intentionally absent. Canton's sender is a
/// variable-length party ID hashed irreversibly into the [u8; 32] slot, so
/// callers with access to the original party string must short-circuit before
/// reaching here; Midnight's sender is a 32-byte contract address whose
/// canonical form is already the lowercase hex of those bytes, so it
/// short-circuits the same way (see `SignBidirectionalEvent::sender_string` /
/// `BidirectionalTx::sender_string`).
pub(crate) fn sender_string(sender: [u8; 32], source_chain: Chain) -> anyhow::Result<String> {
    match source_chain {
        Chain::Solana => Ok(Pubkey::new_from_array(sender).to_string()),
        _ => anyhow::bail!("Unsupported chain: {source_chain}"),
    }
}

#[cfg(test)]
#[path = "ops_tests.rs"]
mod tests;
