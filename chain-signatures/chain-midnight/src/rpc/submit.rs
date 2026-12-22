//! Submit classification: where a submitted ledger transaction ended up and
//! why `author_submitExtrinsic` refused one.

use anyhow::Context as _;
use subxt::backend::legacy::rpc_methods::NumberOrHex;
use subxt::ext::codec::DecodeAll as _;
use subxt::ext::subxt_rpcs::{Error as RawRpcError, rpc_params};
use subxt::utils::H256;

use super::publisher::{MidnightPublisherRpc, PinnedReads, recall, remember};
use super::reads::{attach_read_carrier, read_verdict};
use super::statics::{TxApplied, TxPartialSuccess};
use crate::types::{BlockHash, LedgerTxHash};

/// Where a submitted ledger transaction ended up.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Landing {
    Applied,
    /// Applied but for a fallible segment; readers still read its guaranteed events.
    PartialSuccess,
}

/// Why `author_submitExtrinsic` did not take a transaction.
#[derive(Debug)]
pub enum SubmitRefusal {
    /// The node answered with a refusal: nothing entered its pool.
    Refused(String),
    /// No answer arrived; the transaction may be in the pool.
    Unanswered(anyhow::Error),
    /// The transport throttled the call itself, so whether the node took the
    /// transaction is unknown. The verdict rides as the root carrier that
    /// `into_publish_error` reads back verbatim.
    Throttled(anyhow::Error),
    /// The transaction was never sent: the node's runtime could not be read.
    Unsent(anyhow::Error),
    /// The call is not in the node's runtime metadata: this node cannot carry
    /// the transaction, whatever its state.
    Mismatch(anyhow::Error),
}

/// The call's error under its verdict carrier: the shape `read_verdict` returns verbatim.
#[derive(Debug, thiserror::Error)]
#[error("the node throttled the submit")]
struct ThrottledSubmit(#[source] anyhow::Error);

/// What the submit path needs from the node, beyond the pinned reads. Read
/// errors carry a read-partition verdict carrier like [`PinnedReads`]' do,
/// `submit` classifies its own refusals, and `landing`'s `Ok(None)` wraps a
/// verdict-less miss.
#[async_trait::async_trait]
pub trait SubmitChain: PinnedReads {
    async fn block_number(&self, at: &BlockHash) -> anyhow::Result<u64>;
    async fn block_hash_at(&self, number: u64) -> anyhow::Result<Option<BlockHash>>;
    /// The block's `Timestamp::Now`, in whole seconds.
    async fn block_time(
        &self,
        at: &BlockHash,
    ) -> anyhow::Result<midnight_base_crypto::time::Timestamp>;
    async fn submit(&self, transaction: &[u8]) -> Result<(), SubmitRefusal>;
    /// The status the block reports for the ledger transaction `tx_hash`, if it holds it.
    async fn landing(
        &self,
        at: &BlockHash,
        tx_hash: LedgerTxHash,
    ) -> anyhow::Result<Option<Landing>>;
}

/// The pool's "already imported" answer: the transaction is in it.
const ALREADY_IMPORTED: i32 = 1013;

/// A JSON-RPC error is the node's own refusal, so nothing entered its pool; a
/// transport failure leaves the transaction possibly in it. A throttle is typed
/// apart, carrying its verdict for `SharedBackoff::engage_if_throttled`.
pub(crate) fn classify_submit_reply(
    reply: Result<serde_json::Value, RawRpcError>,
) -> Result<(), SubmitRefusal> {
    match reply {
        Ok(_) => Ok(()),
        Err(RawRpcError::User(reply)) if reply.code == ALREADY_IMPORTED => Ok(()),
        Err(RawRpcError::User(reply)) => Err(SubmitRefusal::Refused(format!(
            "{}: {}{}",
            reply.code,
            reply.message,
            reply
                .data
                .map(|data| format!(" ({})", data.get()))
                .unwrap_or_default()
        ))),
        Err(error) => {
            let error = anyhow::Error::new(error).context("author_submitExtrinsic failed");
            let verdict = read_verdict(&error);
            if verdict.is_throttled() {
                return Err(SubmitRefusal::Throttled(
                    anyhow::Error::new(verdict).context(ThrottledSubmit(error)),
                ));
            }
            Err(SubmitRefusal::Unanswered(error))
        }
    }
}

impl MidnightPublisherRpc {
    async fn number_at(&self, at: &BlockHash) -> anyhow::Result<u64> {
        Ok(u64::from(self.header(H256::from(*at)).await?.number))
    }

    async fn hash_at(&self, number: u64) -> anyhow::Result<Option<BlockHash>> {
        Ok(self
            .legacy
            .chain_get_block_hash(Some(NumberOrHex::Number(number)))
            .await
            .context("failed to fetch a midnight block hash by number")?
            .map(BlockHash::from))
    }

    async fn time_at(
        &self,
        at: &BlockHash,
    ) -> anyhow::Result<midnight_base_crypto::time::Timestamp> {
        // Named for its type: interpolating `at` must render the full hash, and an
        // H256 binding here once truncated that render to `0x4343…4343`.
        let at_h256 = H256::from(*at);
        if let Some(time) = recall(&self.blocks().times, at_h256) {
            return Ok(time);
        }
        let key = self
            .client_for_block(at_h256)
            .await?
            .storage()
            .address_bytes(&subxt::dynamic::storage(
                "Timestamp",
                "Now",
                Vec::<subxt::dynamic::Value>::new(),
            ))
            .context("the midnight runtime has no Timestamp::Now")?;
        let raw = self
            .legacy
            .state_get_storage(&key, Some(at_h256))
            .await
            .context("failed to fetch the midnight block time")?
            .with_context(|| format!("midnight node has no block time at {at}"))?;
        let millis =
            u64::decode_all(&mut &raw[..]).context("the midnight block time is not a u64")?;
        let time = midnight_base_crypto::time::Timestamp::from_secs(millis / 1000);
        remember(&mut self.blocks().times, at_h256, time);
        Ok(time)
    }

    async fn landing_at(
        &self,
        at: &BlockHash,
        tx_hash: LedgerTxHash,
    ) -> anyhow::Result<Option<Landing>> {
        let at_h256 = H256::from(*at);
        // TODO: match `subxt::Error::Rpc(RpcError::ClientError(raw))` and
        // attach the carrier here instead of relying on a chain walk over
        // subxt's wrappers.
        let events = self
            .client_for_block(at_h256)
            .await?
            .events()
            .at(at_h256)
            .await
            .context("failed to fetch midnight block events")?;
        for event in events.iter() {
            let event = event.context("Midnight block events did not match metadata")?;
            if let Some(TxApplied(details)) = event.as_event::<TxApplied>()?
                && details.tx_hash == *tx_hash.as_bytes()
            {
                return Ok(Some(Landing::Applied));
            }
            if let Some(TxPartialSuccess(details)) = event.as_event::<TxPartialSuccess>()?
                && details.tx_hash == *tx_hash.as_bytes()
            {
                return Ok(Some(Landing::PartialSuccess));
            }
        }
        Ok(None)
    }
}

#[async_trait::async_trait]
impl SubmitChain for MidnightPublisherRpc {
    async fn block_number(&self, at: &BlockHash) -> anyhow::Result<u64> {
        self.number_at(at).await.map_err(attach_read_carrier)
    }

    async fn block_hash_at(&self, number: u64) -> anyhow::Result<Option<BlockHash>> {
        self.hash_at(number).await.map_err(attach_read_carrier)
    }

    /// The block's `Timestamp::Now`, in whole seconds.
    async fn block_time(
        &self,
        at: &BlockHash,
    ) -> anyhow::Result<midnight_base_crypto::time::Timestamp> {
        self.time_at(at).await.map_err(attach_read_carrier)
    }

    async fn submit(&self, transaction: &[u8]) -> Result<(), SubmitRefusal> {
        let client = self
            .client_at(None)
            .await
            .map_err(|error| SubmitRefusal::Unsent(error.context("reading the node's runtime")))?;
        let extrinsic = client
            .tx()
            .create_unsigned(&subxt::dynamic::tx(
                "Midnight",
                "send_mn_transaction",
                vec![subxt::dynamic::Value::from_bytes(transaction)],
            ))
            .map_err(|error| {
                SubmitRefusal::Mismatch(
                    anyhow::Error::new(error)
                        .context("send_mn_transaction did not match the node's metadata"),
                )
            })?;
        let encoded = format!("0x{}", hex::encode(extrinsic.encoded()));
        classify_submit_reply(
            self.rpc
                .request::<serde_json::Value>("author_submitExtrinsic", rpc_params![encoded])
                .await,
        )
    }

    /// The status the block reports for the ledger transaction `tx_hash`, if it holds it.
    async fn landing(
        &self,
        at: &BlockHash,
        tx_hash: LedgerTxHash,
    ) -> anyhow::Result<Option<Landing>> {
        self.landing_at(at, tx_hash)
            .await
            .map_err(attach_read_carrier)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rpc::support::*;
    use crate::submit_error::SubmitError;
    use jsonrpsee::server::ServerBuilder;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use jsonrpsee::RpcModule;
    use mpc_chain_integration_core::utils::retry::{
        RpcFailure, is_provider_throttled, is_retryable,
    };
    use serde_json::json;

    use crate::rpc::reads::{read_verdict, rejected_http_status};
    use crate::rpc::transport::connect_http;
    use http::StatusCode;
    use subxt::ext::codec::{Decode as _, Encode as _};
    use subxt::ext::frame_metadata::{RuntimeMetadata, RuntimeMetadataPrefixed};
    use subxt::ext::subxt_rpcs::UserError;

    #[test]
    fn a_submit_reply_is_a_refusal_only_when_the_node_answered_one() {
        let user = |code: i32, message: &str| {
            Err(RawRpcError::User(UserError {
                code,
                message: message.to_string(),
                data: Some(serde_json::value::to_raw_value("root not in arena").unwrap()),
            }))
        };
        assert!(classify_submit_reply(Ok(serde_json::json!("0x00"))).is_ok());
        assert!(
            classify_submit_reply(user(ALREADY_IMPORTED, "Transaction Already Imported")).is_ok(),
            "an already-imported transaction is in the pool"
        );
        match classify_submit_reply(user(1002, "Verification Error")) {
            Err(SubmitRefusal::Refused(reason)) => {
                assert_eq!(reason, "1002: Verification Error (\"root not in arena\")")
            }
            other => panic!("expected a refusal, got {other:?}"),
        }
        assert!(matches!(
            classify_submit_reply(Err(RawRpcError::Client(Box::new(std::io::Error::other(
                "connection reset"
            ))))),
            Err(SubmitRefusal::Unanswered(_))
        ));
        assert!(matches!(
            classify_submit_reply(Err(crate::test_utils::rejected(429))),
            Err(SubmitRefusal::Throttled(_))
        ));
    }

    #[test]
    fn every_http_status_is_a_throttle_or_an_unanswered_submit() {
        // Pins the classifier's throttle set against `read_verdict`'s over the whole status domain.
        for status in 100..=999u16 {
            let throttle = matches!(status, 402 | 403 | 429);
            match classify_submit_reply(Err(crate::test_utils::rejected(status))) {
                Err(SubmitRefusal::Throttled(error)) => {
                    assert!(throttle, "status {status} must not throttle: {error:#}");
                    assert_eq!(
                        error
                            .root_cause()
                            .downcast_ref::<RpcFailure>()
                            .and_then(RpcFailure::status),
                        StatusCode::from_u16(status).ok(),
                        "the carrier rides at the root: {error:#}"
                    );
                }
                Err(SubmitRefusal::Unanswered(error)) => {
                    assert!(!throttle, "status {status} must throttle: {error:#}");
                    assert!(
                        RpcFailure::from_read_chain(&error).is_none(),
                        "non-throttles ride bare: {error:#}"
                    );
                }
                other => panic!("status {status} classified as {other:?}"),
            }
        }
    }

    #[tokio::test]
    async fn a_submit_whose_runtime_cannot_be_read_is_never_sent() {
        let server = ServerBuilder::default().build("127.0.0.1:0").await.unwrap();
        let transport = connect_http(&http_config(server.local_addr().unwrap())).unwrap();
        let submits = Arc::new(AtomicUsize::new(0));
        let counted = submits.clone();
        // No chain_getBlockHash, so the node cannot name the runtime to build against.
        let mut module = RpcModule::new(());
        module
            .register_method("author_submitExtrinsic", move |_, _, _| {
                counted.fetch_add(1, Ordering::SeqCst);
                hash_of_byte(0x01)
            })
            .unwrap();
        let _handle = server.start(module);
        let rpc = MidnightPublisherRpc::with_transport(transport);

        match rpc.submit(&[0x00]).await {
            Err(SubmitRefusal::Unsent(_)) => {}
            other => panic!("expected an unsent submit, got {other:?}"),
        }
        assert_eq!(submits.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn a_runtime_without_the_call_is_a_mismatch_not_an_unsent() {
        // The fixture's metadata, emptied of its pallets: the runtime reads fine,
        // but no call named send_mn_transaction exists to build.
        let raw = include_bytes!("../../fixtures/fallible-block-432-metadata.scale");
        let mut prefixed = RuntimeMetadataPrefixed::decode(&mut &raw[..]).unwrap();
        match &mut prefixed.1 {
            RuntimeMetadata::V14(v14) => v14.pallets.clear(),
            RuntimeMetadata::V15(v15) => v15.pallets.clear(),
            RuntimeMetadata::V16(v16) => v16.pallets.clear(),
            _ => panic!("the fixture is a v14–v16 metadata"),
        }
        let served = format!("0x{}", hex::encode(prefixed.encode().encode()));

        let server = ServerBuilder::default().build("127.0.0.1:0").await.unwrap();
        let transport = connect_http(&http_config(server.local_addr().unwrap())).unwrap();
        let submits = Arc::new(AtomicUsize::new(0));
        let counted = submits.clone();
        let metadata = served.clone();
        let mut module = RpcModule::new(());
        module
            .register_method("chain_getBlockHash", |_, _, _| hash_of_byte(0x0b))
            .unwrap();
        module
            .register_method("state_getRuntimeVersion", |_, _, _| {
                json!({
                    "specName": "midnight",
                    "implName": "midnight",
                    "authoringVersion": 1,
                    "specVersion": 2,
                    "implVersion": 0,
                    "apis": [],
                    "transactionVersion": 2,
                    "stateVersion": 1
                })
            })
            .unwrap();
        module
            .register_method("state_call", move |params, _, _| {
                let (method, _data, _at) = params.parse::<(String, String, String)>().unwrap();
                match method.as_str() {
                    "Metadata_metadata_at_version" => "0x00".to_string(),
                    "Metadata_metadata" => metadata.clone(),
                    other => panic!("unexpected runtime call {other}"),
                }
            })
            .unwrap();
        module
            .register_method("author_submitExtrinsic", move |_, _, _| {
                counted.fetch_add(1, Ordering::SeqCst);
                hash_of_byte(0x01)
            })
            .unwrap();
        let _handle = server.start(module);
        let rpc = MidnightPublisherRpc::with_transport(transport);

        match rpc.submit(&[0x00]).await {
            Err(SubmitRefusal::Mismatch(_)) => {}
            other => panic!("expected a metadata mismatch, got {other:?}"),
        }
        assert_eq!(submits.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn real_submit_statuses_follow_the_read_partition() {
        // The runtime read inside the submit path meets the status first, so
        // nothing is sent.
        for (status, reason, retryable, throttled) in [
            (429u16, "Too Many Requests", true, true),
            (403u16, "Forbidden", true, true),
            (500u16, "Internal Server Error", true, false),
            // A shared provider's transient conflict retries, like midnight's
            // other reads; a classic client error hands off to failover.
            (409u16, "Conflict", true, false),
            (404u16, "Not Found", false, false),
        ] {
            let (address, _calls, server) = http_status_server(status, reason).await;
            let config = http_config(address);
            let transport = connect_http(&config).unwrap();
            let rpc = MidnightPublisherRpc::with_transport(transport);

            let error = match rpc.submit(&[0x00]).await {
                Err(SubmitRefusal::Unsent(error)) => error,
                other => panic!("expected an unsent submit at {status}, got {other:?}"),
            };
            server.abort();
            let _ = server.await;
            assert_eq!(
                rejected_http_status(&error),
                Some(StatusCode::from_u16(status).unwrap()),
                "{error:#}"
            );

            let publish = SubmitError::Node {
                source: error.context("the transaction could not be sent; nothing was posted"),
            }
            .into_publish_error();
            assert_eq!(is_retryable(&publish), retryable, "{publish:#}");
            assert_eq!(is_provider_throttled(&publish), throttled, "{publish:#}");
        }
    }

    #[tokio::test]
    async fn a_limiter_403_on_the_submit_itself_is_a_throttle() {
        // Sent at the transport rather than through `submit`: `http_status_server`
        // refuses every call, so `submit`'s runtime read would fail first.
        let (address, calls, server) = http_status_server(403, "Forbidden").await;
        let transport = connect_http(&http_config(address)).unwrap();
        let reply = transport
            .request::<serde_json::Value>("author_submitExtrinsic", rpc_params!["0x00"])
            .await;
        match classify_submit_reply(reply) {
            Err(SubmitRefusal::Throttled(error)) => {
                server.abort();
                let _ = server.await;
                assert_eq!(calls.load(Ordering::SeqCst), 1);
                let verdict = read_verdict(&error);
                assert_eq!(
                    verdict.status(),
                    StatusCode::from_u16(403).ok(),
                    "{error:#}"
                );
                assert!(verdict.is_throttled(), "{error:#}");
                assert_eq!(
                    error
                        .root_cause()
                        .downcast_ref::<RpcFailure>()
                        .and_then(RpcFailure::status),
                    StatusCode::from_u16(403).ok(),
                    "the classifier's carrier rides at the root: {error:#}"
                );
            }
            reply => panic!("expected a throttled submit, got {reply:?}"),
        }
    }

    #[tokio::test]
    async fn a_throttled_events_read_keeps_its_status_through_subxt() {
        let (address, calls, server) = http_status_server(429, "Too Many Requests").await;
        let transport = connect_http(&http_config(address)).expect("build request-only client");
        let rpc = MidnightPublisherRpc::with_transport(transport);
        rpc.seed_block_client(H256::from(test_at_hash()), captured_metadata());
        let error =
            SubmitChain::landing(&rpc, &test_at_hash(), LedgerTxHash::from_bytes([0x42; 32]))
                .await
                .expect_err("the events read is refused");
        assert_eq!(
            calls.load(Ordering::SeqCst),
            1,
            "events().at() makes exactly one wire call"
        );
        server.abort();
        let _ = server.await;
        assert!(
            format!("{error:#}").contains("failed to fetch midnight block events"),
            "the refusal came from the events fetch, not an earlier read: {error:#}"
        );
        assert_eq!(
            read_verdict(&error).status(),
            Some(StatusCode::from_u16(429).unwrap()),
            "the status survives subxt's wrappers: {error:#}"
        );
        assert!(is_provider_throttled(&error), "{error:#}");
    }
}
