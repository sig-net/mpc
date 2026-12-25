use std::time::Duration;

use alloy::primitives::{B256, Bytes, Log};
use anyhow::{Context, anyhow};
use serde::{Deserialize, Serialize};
use url::Url;

use mpc_chain_integration_core::ExtractionFailure;
use mpc_chain_integration_core::utils::retry::{RetryConfig, RpcFailure, SharedBackoff, retry_rpc};
use secrecy::{ExposeSecret as _, SecretString};

use crate::config::TronConfig;
use crate::types::{BroadcastOutcome, NowBlock, SolidifiedBlock, TronLog, TronReceipt};
use mpc_tron_wire::{TronAddress, encoding::decode_bytes, parse_hex};

/// Tron HTTP client for interacting with the Tron blockchain.
pub struct TronHttp {
    http: reqwest::Client,
    endpoint: Url,
    api_key: Option<SecretString>,
    request_timeout: Duration,
    retry: RetryConfig,
    gate: SharedBackoff,
}

impl TronHttp {
    pub fn new(config: &TronConfig, gate: SharedBackoff) -> anyhow::Result<Self> {
        let http = reqwest::Client::builder()
            .timeout(config.request_timeout)
            .build()
            .context("building tron http client")?;

        Ok(Self {
            http,
            endpoint: config.endpoint.clone(),
            api_key: config.api_key.clone(),
            request_timeout: config.request_timeout,
            retry: config.retry,
            gate,
        })
    }

    /// `POST /wallet/getnowblock`. Tron has no nonces, this feeds the
    /// ref-block replay fields filled at assembly.
    pub async fn get_now_block(&self) -> anyhow::Result<NowBlock> {
        retry_rpc!(
            self.request_timeout,
            self.retry,
            self.gate,
            "get_now_block",
            {
                let response: NowBlockResponse = self
                    .post_json("wallet/getnowblock", &serde_json::json!({}))
                    .await?;
                response.into_now_block()
            }
        )
    }

    /// `POST /wallet/getblockbynum` — block 0's ID, final on every Tron network.
    /// Retries with `TronConfig::retry` backoff; callers own the unbounded-until-cancel loop.
    pub async fn get_genesis_block_id(&self) -> anyhow::Result<B256> {
        let response: NowBlockResponse = retry_rpc!(
            self.request_timeout,
            self.retry,
            self.gate,
            "get_genesis_block_id",
            {
                self.post_json("wallet/getblockbynum", &serde_json::json!({ "num": 0 }))
                    .await
            }
        )?;
        Ok(response.into_now_block()?.block_id)
    }

    /// `POST /walletsolidity/getnowblock` — the solidified head as a
    /// [`SolidifiedBlock`] with empty `txids` (the response carries no
    /// transactions; the head only gates the expiry scan). `Ok(None)`
    /// when the instance has nothing solidified, as with
    /// [`Self::get_block_solidity`].
    pub async fn get_now_block_solidity(&self) -> anyhow::Result<Option<SolidifiedBlock>> {
        retry_rpc!(
            self.request_timeout,
            self.retry,
            self.gate,
            "get_now_block_solidity",
            {
                let response: SolidBlockResponse = self
                    .post_json("walletsolidity/getnowblock", &serde_json::json!({}))
                    .await?;
                Ok(response.into_block())
            }
        )
    }

    /// `POST /walletsolidity/getblockbynum` — one final block's
    /// header and resident txIDs; `Ok(None)` means not solidified yet.
    pub async fn get_block_solidity(&self, number: u64) -> anyhow::Result<Option<SolidifiedBlock>> {
        retry_rpc!(
            self.request_timeout,
            self.retry,
            self.gate,
            "get_block_solidity",
            {
                let response: SolidBlockResponse = self
                    .post_json(
                        "walletsolidity/getblockbynum",
                        &serde_json::json!({ "num": number }),
                    )
                    .await?;
                Ok(response.into_block())
            }
        )
    }

    /// `POST /wallet/broadcasthex` with the raw (protobuf-serialized)
    /// transaction. Congestion errors (`SERVER_BUSY`, `NO_CONNECTION`,
    /// `NOT_ENOUGH_EFFECTIVE_CONNECTION`) become `Err` so the gate retries
    /// identical bytes. Other rejections are terminal.
    pub async fn broadcast_transaction(&self, raw_tx: &[u8]) -> anyhow::Result<BroadcastOutcome> {
        retry_rpc!(
            self.request_timeout,
            self.retry,
            self.gate,
            "broadcast_transaction",
            { self.broadcast_once(raw_tx).await }
        )
    }

    /// `POST /walletsolidity/gettransactioninfobyid`; `Ok(None)` means
    /// not solidified yet, not an error.
    pub async fn get_transaction_info_solidity(
        &self,
        tx_id: &B256,
    ) -> Result<Option<TronReceipt>, ReceiptError> {
        let text = retry_rpc!(
            self.request_timeout,
            self.retry,
            self.gate,
            "get_transaction_info_solidity",
            {
                self.post_text(
                    "walletsolidity/gettransactioninfobyid",
                    &serde_json::json!({ "value": hex::encode(tx_id), "visible": false }),
                )
                .await
            }
        )
        .map_err(ReceiptError::Transport)?;

        let response: TransactionInfoResponse = serde_json::from_str(&text)
            .with_context(|| format!("decoding tron receipt response: {text}"))
            .map_err(ReceiptError::Malformed)?;

        decode_receipt(response).map_err(ReceiptError::Malformed)
    }

    /// `POST /wallet/getaccount`, returning the TRX balance in sun. Zero
    /// for an account the chain has never seen.
    pub async fn get_account_balance(&self, address: &TronAddress) -> anyhow::Result<u64> {
        retry_rpc!(
            self.request_timeout,
            self.retry,
            self.gate,
            "get_account_balance",
            {
                let response: AccountResponse = self
                    .post_json(
                        "wallet/getaccount",
                        &serde_json::json!({
                            "address": address.to_hex(),
                            "visible": false
                        }),
                    )
                    .await?;
                Ok(response.balance)
            }
        )
    }

    /// Broadcasts a raw transaction to the Tron network once.
    async fn broadcast_once(&self, raw_tx: &[u8]) -> anyhow::Result<BroadcastOutcome> {
        let response: BroadcastResponse = self
            .post_json(
                "wallet/broadcasthex",
                &serde_json::json!({ "transaction": hex::encode(raw_tx) }),
            )
            .await?;
        response.into_outcome()
    }

    /// JSON POST → the success body as text: transport and status only,
    /// so deterministic decodes stay outside a caller's retry closure.
    async fn post_text(&self, path: &str, body: &impl Serialize) -> anyhow::Result<String> {
        let url = self
            .endpoint
            .join(path)
            .with_context(|| format!("joining {path} onto the tron endpoint"))?;

        let mut request = self.http.post(url).json(body);

        if let Some(api_key) = &self.api_key {
            request = request.header("TRON-PRO-API-KEY", api_key.expose_secret());
        }

        // The URL can carry the provider's key, and this error is logged.
        let response = request
            .send()
            .await
            .map_err(reqwest::Error::without_url)
            .context("sending tron request")?;
        let status = response.status();
        let text = response.text().await.context("reading tron response")?;

        if !status.is_success() {
            return Err(RpcFailure::read_status(
                status,
                format!("tron http {path}: {status}: {text}"),
            )
            .into());
        }
        Ok(text)
    }

    /// [`post_text`](Self::post_text) plus the JSON decode.
    async fn post_json<T: for<'de> Deserialize<'de>>(
        &self,
        path: &str,
        body: &impl Serialize,
    ) -> anyhow::Result<T> {
        let text = self.post_text(path, body).await?;
        serde_json::from_str(&text)
            .with_context(|| format!("decoding tron {path} response: {text}"))
    }
}

/// Tron error/reason strings (`message`, `resMessage`) are hex-encoded ASCII.
fn decode_hex_ascii(s: &str) -> String {
    decode_bytes(s)
        .ok()
        .and_then(|bytes| String::from_utf8(bytes).ok())
        .unwrap_or_else(|| s.to_string())
}

/// Receipt-fetch classes: transport retries inside; a malformed body is
/// deterministic per response, but another replica may serve the same
/// solidified receipt intact — the watcher counts it and keeps polling.
#[derive(Debug, thiserror::Error)]
pub enum ReceiptError {
    #[error(transparent)]
    Transport(anyhow::Error),
    #[error(transparent)]
    Malformed(anyhow::Error),
}

/// Both classes are node-local retries: a malformed body can still be
/// served intact by another replica.
impl From<ReceiptError> for ExtractionFailure {
    fn from(err: ReceiptError) -> Self {
        Self::Retryable(err.into())
    }
}

/// Wire → domain, after transport; `Ok(None)` is the pending receipt.
fn decode_receipt(response: TransactionInfoResponse) -> anyhow::Result<Option<TronReceipt>> {
    let Some(id) = response.id else {
        return Ok(None);
    };
    Ok(Some(TronReceipt {
        id: id.parse().context("receipt id")?,
        block_number: response.block_number,
        block_timestamp: response.block_timestamp,
        fee: response.fee,
        result: response.result,
        res_message: response.res_message.as_deref().map(decode_hex_ascii),
        receipt_result: response.receipt.result,
        contract_result: response
            .contract_result
            .iter()
            .map(|raw| decode_bytes(raw).context("contractResult element"))
            .collect::<anyhow::Result<_>>()?,
        logs: response.log,
    }))
}

/// Response structure for the `now` block query.
#[derive(Deserialize)]
struct NowBlockResponse {
    #[serde(rename = "blockID")]
    block_id: String,
    block_header: NowBlockHeader,
}

/// Response structure for the header of the `now` block.
#[derive(Deserialize)]
struct NowBlockHeader {
    raw_data: NowBlockRawData,
}

/// Response structure for the raw data of the `now` block header.
#[derive(Deserialize)]
struct NowBlockRawData {
    // Genesis (block 0) omits both — proto3 drops zero values.
    #[serde(default)]
    number: u64,
    #[serde(default)]
    timestamp: u64,
}

/// Response structure for `getblockbynum`/`getnowblock` on the
/// solidity router; `{}` (not solidified) reads as an absent header.
#[derive(Deserialize)]
struct SolidBlockResponse {
    #[serde(default, rename = "blockID")]
    block_id: Option<String>,
    #[serde(default)]
    block_header: Option<NowBlockHeader>,
    #[serde(default)]
    transactions: Vec<SolidBlockTx>,
}

/// One resident transaction; only its hex `txID` is read.
#[derive(Deserialize)]
struct SolidBlockTx {
    #[serde(rename = "txID", default)]
    tx_id: Option<String>,
}

impl SolidBlockResponse {
    fn into_block(self) -> Option<SolidifiedBlock> {
        let raw = self.block_header?.raw_data;
        // A malformed blockID reads as an unmatchable slice — the
        // reference check defers.
        let ref_slice = self
            .block_id
            .as_deref()
            .and_then(|id| id.parse::<B256>().ok())
            .map_or([0; 8], |id| id.0[8..16].try_into().expect("8 of 32 bytes"));

        Some(SolidifiedBlock {
            number: raw.number,
            timestamp: raw.timestamp as i64,
            ref_slice,
            txids: self
                .transactions
                .iter()
                .filter_map(|tx| tx.tx_id.as_deref())
                .filter_map(|id| id.parse::<B256>().ok())
                .map(|id| id.0)
                .collect(),
        })
    }
}

impl NowBlockResponse {
    fn into_now_block(self) -> anyhow::Result<NowBlock> {
        Ok(NowBlock {
            block_id: self.block_id.parse().context("blockID")?,
            number: self.block_header.raw_data.number,
            timestamp: self.block_header.raw_data.timestamp,
        })
    }
}

/// Response structure for `getaccount`; `{}` for unseen accounts.
#[derive(Deserialize)]
struct AccountResponse {
    #[serde(default)]
    balance: u64,
}

/// Response structure for the broadcast transaction result.
#[derive(Deserialize)]
struct BroadcastResponse {
    #[serde(default)]
    result: bool,
    #[serde(default)]
    code: Option<String>,
    #[serde(default)]
    message: Option<String>,
}

impl BroadcastResponse {
    /// Codes are java-tron `Return.response_code` names. Congestion and
    /// duplicates must not be terminal
    fn into_outcome(self) -> anyhow::Result<BroadcastOutcome> {
        let code = self.code.as_deref().unwrap_or_default();
        match (self.result, code) {
            (true, _) => Ok(BroadcastOutcome::Accepted),
            (_, "DUP_TRANSACTION_ERROR") => Ok(BroadcastOutcome::AlreadyKnown),
            (false, "SERVER_BUSY" | "NO_CONNECTION" | "NOT_ENOUGH_EFFECTIVE_CONNECTION") => {
                Err(anyhow!("broadcast rejected: {code}"))
            }
            (false, _) => Ok(BroadcastOutcome::Rejected {
                code: if code.is_empty() { "OTHER" } else { code }.to_string(),
                message: self
                    .message
                    .as_deref()
                    .map(decode_hex_ascii)
                    .unwrap_or_default(),
            }),
        }
    }
}

/// Response structure for the transaction info query.
#[derive(Deserialize)]
struct TransactionInfoResponse {
    #[serde(default)]
    id: Option<String>,
    #[serde(default, rename = "blockNumber")]
    block_number: u64,
    #[serde(default, rename = "blockTimeStamp")]
    block_timestamp: u64,
    #[serde(default)]
    fee: u64,
    #[serde(default)]
    result: Option<String>,
    #[serde(default, rename = "resMessage")]
    res_message: Option<String>,
    #[serde(default, rename = "contractResult")]
    contract_result: Vec<String>,
    #[serde(default)]
    receipt: ReceiptUsage,
    #[serde(default, deserialize_with = "deserialize_logs")]
    log: Vec<TronLog>,
}

/// `receipt.result` classification; success carries its verdict here alone
/// (the top-level `code` is proto3-zero-omitted), failure alongside the
/// top-level `FAILED`. Usage counters stay unread.
#[derive(Deserialize, Default)]
struct ReceiptUsage {
    #[serde(default)]
    result: Option<String>,
}

/// Receipt logs arrive as Tron-encoded hex JSON; parse them into
/// EVM-shaped [`TronLog`]s, with the address normalized to 20-byte EVM form.
fn deserialize_logs<'de, D>(deserializer: D) -> Result<Vec<TronLog>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    #[derive(Deserialize)]
    struct RawLog {
        #[serde(default)]
        address: String,
        #[serde(default)]
        topics: Vec<String>,
        #[serde(default)]
        data: String,
    }

    Vec::<RawLog>::deserialize(deserializer)?
        .into_iter()
        .map(|raw| {
            let topics = raw
                .topics
                .iter()
                .map(|t| t.parse::<B256>().with_context(|| format!("log topic {t}")))
                .collect::<anyhow::Result<Vec<_>>>()
                .map_err(serde::de::Error::custom)?;

            let data = decode_bytes(&raw.data)
                .context("decoding log data")
                .map_err(serde::de::Error::custom)?;

            Log::new(
                parse_hex(&raw.address).map_err(serde::de::Error::custom)?,
                topics,
                Bytes::from(data),
            )
            .ok_or_else(|| serde::de::Error::custom("invalid log: needs 1-4 topics"))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use alloy::primitives::{Address, address};
    use mockito::Matcher;
    use mpc_chain_integration_core::utils::retry::is_retryable_typed;

    use super::*;

    fn fast_retry() -> RetryConfig {
        RetryConfig {
            min_delay: Duration::from_millis(1),
            max_delay: Duration::from_millis(1),
            max_times: 2,
            jitter: false,
        }
    }

    fn once_retry() -> RetryConfig {
        RetryConfig {
            max_times: 1,
            ..fast_retry()
        }
    }

    /// Generates a deterministic test hash based on the given seed.
    fn test_hash(seed: u8) -> B256 {
        let mut bytes = [0u8; 32];
        for (i, b) in bytes.iter_mut().enumerate() {
            *b = seed.wrapping_mul(31).wrapping_add(i as u8);
        }
        bytes.into()
    }

    /// Generates a deterministic test client with the given retry configuration.
    async fn test_client(retry: RetryConfig) -> (mockito::ServerGuard, TronHttp) {
        let server = mockito::Server::new_async().await;
        let client = TronHttp::new(
            &TronConfig {
                endpoint: Url::parse(&server.url()).unwrap(),
                api_key: Some("test-key".into()),
                retry,
                ..TronConfig::default()
            },
            SharedBackoff::new(),
        )
        .unwrap();
        (server, client)
    }

    #[tokio::test]
    async fn get_now_block_parses() {
        let (mut server, client) = test_client(fast_retry()).await;
        let block_hash = test_hash(7);
        server
            .mock("POST", "/wallet/getnowblock")
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(format!(
                r#"{{ "blockID": "{}",
                     "block_header": {{ "raw_data": {{ "number": 3035019, "timestamp": 1730000000000 }} }} }}"#,
                hex::encode(block_hash)
            ))
            .create_async()
            .await;

        let block = client.get_now_block().await.unwrap();
        assert_eq!(block.number, 3035019);
        assert_eq!(block.timestamp, 1730000000000);
        assert_eq!(block.block_id, block_hash);
    }

    #[tokio::test]
    async fn solidity_head_parses_the_recorded_nile_body() {
        let (mut server, client) = test_client(fast_retry()).await;
        // Recorded 2026-10-30 off nile.trongrid.io
        server
            .mock("POST", "/walletsolidity/getnowblock")
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(include_str!(
                "../tests/fixtures/nile/nowblock-solidity.json"
            ))
            .create_async()
            .await;

        let block = client
            .get_now_block_solidity()
            .await
            .unwrap()
            .expect("the recorded solidity head");
        assert_eq!(block.number, 72_266_582);
        assert_eq!(block.timestamp, 1_793_335_731_000);
    }

    #[tokio::test]
    async fn solidity_block_parses_the_recorded_nile_body() {
        let (mut server, client) = test_client(fast_retry()).await;
        // Recorded 2026-10-31 off api.nileex.io
        server
            .mock("POST", "/walletsolidity/getblockbynum")
            .match_body(Matcher::Json(serde_json::json!({ "num": 71_896_096 })))
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(include_str!(
                "../tests/fixtures/nile/solid-block-71896096.json"
            ))
            .create_async()
            .await;

        let block = client
            .get_block_solidity(71_896_096)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(block.number, 71_896_096);
        assert_eq!(block.timestamp, 1_792_220_499_000);
        assert_eq!(block.txids.len(), 9);
        assert_eq!(
            block.txids[0],
            "b4e8076ad07087c23b857a4649686954f235b57425bce5205295a5f5e9274e88"
                .parse::<B256>()
                .unwrap()
                .0
        );
    }

    #[tokio::test]
    async fn solidity_block_absent_reads_as_none() {
        let (mut server, client) = test_client(fast_retry()).await;
        server
            .mock("POST", "/walletsolidity/getblockbynum")
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body("{}")
            .create_async()
            .await;

        assert!(client.get_block_solidity(99).await.unwrap().is_none());
    }

    /// The empty head is `None` after one attempt — the ladder retries
    /// only failures.
    #[tokio::test]
    async fn solidity_head_absent_reads_as_none() {
        let (mut server, client) = test_client(fast_retry()).await;
        let unserved = server
            .mock("POST", "/walletsolidity/getnowblock")
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body("{}")
            .expect(1)
            .create_async()
            .await;

        assert!(client.get_now_block_solidity().await.unwrap().is_none());
        unserved.assert_async().await;
    }

    /// A read the provider refuses with a terminal 4xx is attempted once,
    /// its typed verdict terminal on the chain.
    #[tokio::test]
    async fn a_refused_read_is_attempted_once() {
        let (mut server, client) = test_client(fast_retry()).await;
        let refused = server
            .mock("POST", "/walletsolidity/getblockbynum")
            .with_status(401)
            .expect(1)
            .create_async()
            .await;

        let err = client.get_block_solidity(99).await.unwrap_err();
        assert!(!is_retryable_typed(&err), "{err:#}");
        refused.assert_async().await;
    }

    #[tokio::test]
    async fn genesis_block_defaults_omitted_zero_fields() {
        let (mut server, client) = test_client(fast_retry()).await;
        server
            .mock("POST", "/walletsolidity/getblockbynum")
            .match_body(Matcher::Json(serde_json::json!({ "num": 0 })))
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(
                r#"{ "blockID": "0000000000000000aaaaaaaaaaaaaaaa00000000000000000000000000000000",
                     "block_header": { "raw_data": {} },
                     "transactions": [] }"#,
            )
            .create_async()
            .await;

        let block = client.get_block_solidity(0).await.unwrap().unwrap();
        assert_eq!(block.number, 0);
        assert_eq!(block.timestamp, 0);
        assert_eq!(block.ref_slice, [0xaa; 8]);
        assert!(block.txids.is_empty());
    }

    #[test]
    fn broadcast_codes_classify() {
        fn outcome(result: bool, code: Option<&str>) -> anyhow::Result<BroadcastOutcome> {
            BroadcastResponse {
                result,
                code: code.map(str::to_string),
                message: None,
            }
            .into_outcome()
        }

        // java-tron `Return.response_code` names.
        assert_eq!(outcome(true, None).unwrap(), BroadcastOutcome::Accepted);
        assert_eq!(
            outcome(false, Some("DUP_TRANSACTION_ERROR")).unwrap(),
            BroadcastOutcome::AlreadyKnown
        );
        // `result: true` outranks a stale code field.
        assert_eq!(
            outcome(true, Some("DUP_TRANSACTION_ERROR")).unwrap(),
            BroadcastOutcome::Accepted
        );
        for code in [
            "SERVER_BUSY",
            "NO_CONNECTION",
            "NOT_ENOUGH_EFFECTIVE_CONNECTION",
        ] {
            let err = outcome(false, Some(code)).unwrap_err();
            assert!(err.to_string().contains(code), "{code} must be retryable");
        }
        for code in [
            Some("CONTRACT_VALIDATE_ERROR"),
            Some("SIGERROR"),
            Some("BANDWITH_ERROR"),
            None,
        ] {
            assert!(
                matches!(
                    outcome(false, code).unwrap(),
                    BroadcastOutcome::Rejected { .. }
                ),
                "{code:?} must be terminal"
            );
        }
    }

    #[tokio::test]
    async fn broadcast_accepted() {
        let (mut server, client) = test_client(fast_retry()).await;
        server
            .mock("POST", "/wallet/broadcasthex")
            .match_body(Matcher::Json(
                serde_json::json!({ "transaction": "0a020801" }),
            ))
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(include_str!("../tests/fixtures/nile/broadcast-accept.json"))
            .create_async()
            .await;

        let outcome = client
            .broadcast_transaction(&[0x0a, 0x02, 0x08, 0x01])
            .await
            .unwrap();
        assert_eq!(outcome, BroadcastOutcome::Accepted);
    }

    #[tokio::test]
    async fn broadcast_duplicate_is_already_known_without_retry() {
        let (mut server, client) = test_client(fast_retry()).await;
        let mock = server
            .mock("POST", "/wallet/broadcasthex")
            .match_body(Matcher::Json(serde_json::json!({ "transaction": "0a" })))
            .expect(1)
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(include_str!("../tests/fixtures/nile/broadcast-dup.json"))
            .create_async()
            .await;

        let outcome = client.broadcast_transaction(&[0x0a]).await.unwrap();
        assert_eq!(outcome, BroadcastOutcome::AlreadyKnown);
        mock.assert_async().await;
    }

    #[tokio::test]
    async fn broadcast_terminal_rejection_is_not_retried() {
        let (mut server, client) = test_client(fast_retry()).await;
        let mock = server
            .mock("POST", "/wallet/broadcasthex")
            .match_body(Matcher::Json(serde_json::json!({ "transaction": "0a" })))
            .expect(1)
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(include_str!(
                "../tests/fixtures/nile/broadcast-codeless.json"
            ))
            .create_async()
            .await;

        let outcome = client.broadcast_transaction(&[0x0a]).await.unwrap();
        assert_eq!(
            outcome,
            BroadcastOutcome::Rejected {
                code: "CONTRACT_VALIDATE_ERROR".into(),
                message: "Contract validate error : No contract or not a smart contract".into()
            }
        );
        mock.assert_async().await;
    }

    #[tokio::test]
    async fn broadcast_congestion_is_an_error() {
        let (mut server, client) = test_client(once_retry()).await;
        server
            .mock("POST", "/wallet/broadcasthex")
            .match_body(Matcher::Json(serde_json::json!({ "transaction": "0a" })))
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(r#"{ "result": false, "code": "SERVER_BUSY", "message": "" }"#)
            .create_async()
            .await;

        let err = client.broadcast_transaction(&[0x0a]).await.unwrap_err();
        assert!(format!("{err:#}").contains("SERVER_BUSY"));
    }

    #[tokio::test]
    async fn transport_errors_are_retried() {
        let (mut server, client) = test_client(fast_retry()).await;
        let mock = server
            .mock("POST", "/wallet/getaccount")
            .with_status(429)
            .expect_at_least(2)
            .create_async()
            .await;

        let err = client
            .get_account_balance(&TronAddress::from_evm(Address::ZERO))
            .await
            .unwrap_err();
        assert!(
            err.to_string().contains("exhausted"),
            "unexpected error: {err}"
        );
        mock.assert_async().await;
    }

    #[tokio::test]
    async fn a_failed_request_does_not_name_the_endpoint() {
        // Nothing listens on port 1; the path stands in for a provider key.
        let client = TronHttp::new(
            &TronConfig {
                endpoint: Url::parse("http://127.0.0.1:1/provider-key/").unwrap(),
                retry: once_retry(),
                ..TronConfig::default()
            },
            SharedBackoff::new(),
        )
        .unwrap();

        let err = client.get_now_block().await.unwrap_err();
        assert!(!format!("{err:#}").contains("provider-key"), "{err:#}");
    }

    #[tokio::test]
    async fn solidity_receipt_empty_means_pending() {
        let (mut server, client) = test_client(fast_retry()).await;
        server
            .mock("POST", "/walletsolidity/gettransactioninfobyid")
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body("{}")
            .create_async()
            .await;

        let tx_id = test_hash(9);
        assert!(
            client
                .get_transaction_info_solidity(&tx_id)
                .await
                .unwrap()
                .is_none()
        );
    }

    #[tokio::test]
    async fn solidity_receipt_parses() {
        let (mut server, client) = test_client(fast_retry()).await;
        // The recorded nile receipt, verbatim; its id is this test's hash.
        let tx_id: B256 = "24157817b0db1a156e7244d4417cbd7303f32b06449fcbad739f124b6b8e4c82"
            .parse()
            .unwrap();
        server
            .mock("POST", "/walletsolidity/gettransactioninfobyid")
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(include_str!("../tests/fixtures/nile/receipt-success.json"))
            .create_async()
            .await;

        let receipt = client
            .get_transaction_info_solidity(&tx_id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(receipt.id, tx_id);
        assert_eq!(receipt.block_number, 71896097);
        assert_eq!(receipt.fee, 472800);
        // Recorded receipts carry the outcome in receipt.result only.
        assert_eq!(receipt.result, None);
        assert_eq!(receipt.receipt_result.as_deref(), Some("SUCCESS"));
        assert_eq!(receipt.res_message, None);
        // ABI `false` — the recorded USDT transfer's return value.
        assert_eq!(receipt.contract_result, vec![vec![0u8; 32]]);
        let usdt = address!("eca9bc828a3005b9a3b909f2cc5c2a54794de05f");
        let holder = "000000000000000000000000bdf81069827deba7d39729eb387eda8827e5525c";
        let topics = [
            "ddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef",
            holder,
            holder,
        ]
        .iter()
        .map(|t| t.parse::<B256>().unwrap())
        .collect::<Vec<_>>();
        let expected_log = Log::new(
            usdt,
            topics,
            Bytes::from(
                hex::decode("0000000000000000000000000000000000000000000000000000000000000001")
                    .unwrap(),
            ),
        )
        .unwrap();
        assert_eq!(receipt.logs, vec![expected_log]);
    }

    /// A body that arrives but fails to decode is its own class, not transport.
    #[tokio::test]
    async fn malformed_contract_result_is_classified_not_transport() {
        let (mut server, client) = test_client(fast_retry()).await;
        let tx_id = test_hash(9);
        server
            .mock("POST", "/walletsolidity/gettransactioninfobyid")
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(format!(
                r#"{{ "id": "{tx_id}", "blockNumber": 1, "contractResult": ["zz"],
                     "receipt": {{ "result": "SUCCESS" }} }}"#
            ))
            .create_async()
            .await;

        let err = client
            .get_transaction_info_solidity(&tx_id)
            .await
            .unwrap_err();
        let ReceiptError::Malformed(err) = err else {
            panic!("decode must not classify as transport: {err:#}")
        };
        let rendered = format!("{err:#}");
        assert!(rendered.contains("contractResult"), "{rendered}");
    }

    /// Transport is the retried class — budget burns, then the variant.
    #[tokio::test]
    async fn transport_failure_is_retried_then_transport() {
        let (mut server, client) = test_client(fast_retry()).await;
        let mock = server
            .mock("POST", "/walletsolidity/gettransactioninfobyid")
            .with_status(500)
            .with_body("internal")
            .expect(3) // 1 + fast_retry's 2
            .create_async()
            .await;

        let err = client
            .get_transaction_info_solidity(&test_hash(4))
            .await
            .unwrap_err();
        assert!(matches!(err, ReceiptError::Transport(_)), "{err:#}");
        assert!(format!("{err:#}").contains("exhausted"), "{err:#}");
        mock.assert_async().await;
    }

    /// A non-JSON 200 body is deterministic per response: one fetch, `Malformed`.
    #[tokio::test]
    async fn non_json_success_body_is_malformed_not_transport() {
        let (mut server, client) = test_client(fast_retry()).await;
        let mock = server
            .mock("POST", "/walletsolidity/gettransactioninfobyid")
            .with_status(200)
            .with_header("content-type", "text/html")
            .with_body("<html>gateway error page</html>")
            .expect(1)
            .create_async()
            .await;

        let err = client
            .get_transaction_info_solidity(&test_hash(5))
            .await
            .unwrap_err();
        let ReceiptError::Malformed(err) = err else {
            panic!("a mangled 200 body must not classify as transport: {err:#}")
        };
        assert!(
            format!("{err:#}").contains("decoding tron receipt response"),
            "{err:#}"
        );
        mock.assert_async().await;
    }

    #[tokio::test]
    async fn receipt_tolerates_prefixed_addresses_and_hex_messages() {
        // Deliberate parser leniencies, not node shapes: a 0x41-prefixed
        // log address and a hex-ASCII resMessage (plain text is the other
        // live encoding).
        let (mut server, client) = test_client(fast_retry()).await;
        let tx_id = test_hash(9);
        server
            .mock("POST", "/walletsolidity/gettransactioninfobyid")
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(format!(
                r#"{{ "id": "{tx_id}", "resMessage": "53554343455353",
                     "log": [{{ "address": "41eca9bc828a3005b9a3b909f2cc5c2a54794de05f",
                                "topics": ["ddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef"],
                                "data": "" }}] }}"#
            ))
            .create_async()
            .await;

        let receipt = client
            .get_transaction_info_solidity(&tx_id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(receipt.id, tx_id);
        assert_eq!(receipt.res_message.as_deref(), Some("SUCCESS"));
        assert_eq!(
            receipt.logs.first().unwrap().address,
            address!("eca9bc828a3005b9a3b909f2cc5c2a54794de05f")
        );
    }
}
