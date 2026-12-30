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

    /// `POST /walletsolidity/getnowblock` — the solidified head;
    /// `Ok(None)` when the instance has nothing solidified, as with
    /// [`Self::get_block_solidity`].
    pub async fn get_now_block_solidity(&self) -> anyhow::Result<Option<SolidifiedBlock>> {
        let text = retry_rpc!(
            self.request_timeout,
            self.retry,
            self.gate,
            "get_now_block_solidity",
            {
                self.post_text("walletsolidity/getnowblock", &serde_json::json!({}))
                    .await
            }
        )?;
        decode_optional_json::<SolidBlockResponse>(&text, "walletsolidity/getnowblock")?
            .map(|response| response.into_block(None))
            .transpose()
    }

    /// `POST /walletsolidity/getblockbynum` — one final block's
    /// header and resident txIDs; `Ok(None)` means not solidified yet.
    pub async fn get_block_solidity(&self, number: u64) -> anyhow::Result<Option<SolidifiedBlock>> {
        let text = retry_rpc!(
            self.request_timeout,
            self.retry,
            self.gate,
            "get_block_solidity",
            {
                self.post_text(
                    "walletsolidity/getblockbynum",
                    &serde_json::json!({ "num": number }),
                )
                .await
            }
        )?;
        decode_optional_json::<SolidBlockResponse>(&text, "walletsolidity/getblockbynum")?
            .map(|response| response.into_block(Some(number)))
            .transpose()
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

        let Some(response) = decode_optional_json::<TransactionInfoResponse>(&text, "receipt")
            .map_err(ReceiptError::Malformed)?
        else {
            return Ok(None);
        };

        decode_receipt(response, tx_id)
            .map(Some)
            .map_err(ReceiptError::Malformed)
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

const JSON_WHITESPACE: [char; 4] = [' ', '\t', '\n', '\r'];

fn is_empty_json_object(text: &str) -> bool {
    text.trim_matches(JSON_WHITESPACE)
        .strip_prefix('{')
        .and_then(|inner| inner.strip_suffix('}'))
        .is_some_and(|inner| inner.trim_matches(JSON_WHITESPACE).is_empty())
}

/// Decodes a solidity-router JSON response where literally `{}` means
/// "not solidified yet" (`Ok(None)`), while any non-empty payload is
/// deserialized directly into `T` via `serde_json::from_str` (preserving
/// duplicate-field rejection and avoiding `serde_json::Value` allocation).
fn decode_optional_json<T: for<'de> Deserialize<'de>>(
    text: &str,
    what: &str,
) -> anyhow::Result<Option<T>> {
    if is_empty_json_object(text) {
        return Ok(None);
    }
    serde_json::from_str(text)
        .map(Some)
        .with_context(|| format!("decoding tron {what} response: {text}"))
}

fn verify_block_id_height(block_id: &B256, number: u64) -> anyhow::Result<()> {
    let embedded = u64::from_be_bytes(block_id.0[..8].try_into().expect("8 of 32 bytes"));
    anyhow::ensure!(
        embedded == number,
        "tron block {number} carries blockID {block_id} encoding height {embedded}"
    );
    Ok(())
}

/// Wire → domain, after transport and `{}` filtering.
fn decode_receipt(
    response: TransactionInfoResponse,
    expected_id: &B256,
) -> anyhow::Result<TronReceipt> {
    let id: B256 = response.id.parse().context("receipt id")?;
    anyhow::ensure!(
        id == *expected_id,
        "tron receipt id {id} does not match requested {expected_id}"
    );
    anyhow::ensure!(
        response.block_number > 0,
        "tron receipt for {id} carries zero blockNumber"
    );
    Ok(TronReceipt {
        id,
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
    })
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

/// Response structure for the raw data of a block header.
#[derive(Deserialize)]
struct NowBlockRawData {
    // Genesis (block 0) omits zero-valued fields in proto3 JSON.
    #[serde(default)]
    number: Option<u64>,
    #[serde(default)]
    timestamp: Option<u64>,
    #[serde(default, rename = "txTrieRoot")]
    tx_trie_root: Option<String>,
}

/// Non-empty response structure for `getblockbynum`/`getnowblock` on the
/// solidity router (`{}` is handled up front by [`decode_optional_json`]).
#[derive(Deserialize)]
struct SolidBlockResponse {
    #[serde(rename = "blockID")]
    block_id: String,
    block_header: NowBlockHeader,
    #[serde(default)]
    transactions: Vec<SolidBlockTx>,
}

/// One resident transaction; every entry must carry a valid hex `txID`.
#[derive(Deserialize)]
struct SolidBlockTx {
    #[serde(rename = "txID")]
    tx_id: String,
}

impl SolidBlockResponse {
    fn into_block(self, expected_number: Option<u64>) -> anyhow::Result<SolidifiedBlock> {
        let block_id: B256 = self.block_id.parse().context("solidity blockID")?;
        let ref_slice: [u8; 8] = block_id.0[8..16].try_into().expect("8 of 32 bytes");
        let raw = self.block_header.raw_data;

        let number = match (expected_number, raw.number) {
            (Some(0), None | Some(0)) => 0,
            (Some(0), Some(actual)) => {
                anyhow::bail!("requested solidity block 0, got block {actual}");
            }
            (Some(expected), Some(actual)) => {
                anyhow::ensure!(
                    actual == expected,
                    "requested solidity block {expected}, got block {actual}"
                );
                expected
            }
            (Some(expected), None) => {
                anyhow::bail!("solidity block {expected} missing header number");
            }
            (None, Some(n)) => n,
            (None, None) if raw.timestamp.unwrap_or(0) == 0 => 0,
            (None, None) => {
                anyhow::bail!("solidity head block missing header number");
            }
        };
        verify_block_id_height(&block_id, number)?;

        let raw_ts = match (number, raw.timestamp) {
            (0, ts) => ts.unwrap_or(0),
            (n, Some(0)) => anyhow::bail!("solidity block {n} carries zero timestamp"),
            (_, Some(ts)) => ts,
            (n, None) => anyhow::bail!("solidity block {n} missing header timestamp"),
        };
        let timestamp = i64::try_from(raw_ts)
            .with_context(|| format!("solidity block {number} timestamp {raw_ts} overflows i64"))?;

        let tx_trie_root = match raw.tx_trie_root {
            Some(root) => root
                .parse::<B256>()
                .with_context(|| format!("solidity block {number} txTrieRoot"))?,
            None if number == 0 => B256::ZERO,
            None => anyhow::bail!("solidity block {number} missing txTrieRoot"),
        };
        match (self.transactions.is_empty(), tx_trie_root == B256::ZERO) {
            (true, true) | (false, false) => {}
            (true, false) => {
                anyhow::bail!(
                    "solidity block {number} omits transactions for non-zero txTrieRoot {tx_trie_root}"
                );
            }
            (false, true) => {
                anyhow::bail!("solidity block {number} carries transactions with zero txTrieRoot");
            }
        }

        let txids = self
            .transactions
            .into_iter()
            .enumerate()
            .map(|(idx, tx)| {
                tx.tx_id
                    .parse::<B256>()
                    .map(|id| id.0)
                    .with_context(|| format!("solidity block {number} tx[{idx}] txID"))
            })
            .collect::<anyhow::Result<Vec<_>>>()?;

        Ok(SolidifiedBlock {
            number,
            timestamp,
            ref_slice,
            txids,
        })
    }
}

impl NowBlockResponse {
    fn into_now_block(self) -> anyhow::Result<NowBlock> {
        let block_id = self.block_id.parse().context("blockID")?;
        let raw = self.block_header.raw_data;
        let (number, timestamp) = match (raw.number, raw.timestamp) {
            (None, None | Some(0)) => (0, 0),
            (None, Some(ts)) => {
                anyhow::bail!("tron block header omits number with non-zero timestamp {ts}");
            }
            (Some(0), ts) => (0, ts.unwrap_or(0)),
            (Some(n), Some(0)) => anyhow::bail!("tron block {n} carries zero timestamp"),
            (Some(n), Some(ts)) => (n, ts),
            (Some(n), None) => anyhow::bail!("tron block {n} missing header timestamp"),
        };
        verify_block_id_height(&block_id, number)?;
        Ok(NowBlock {
            block_id,
            number,
            timestamp,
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

/// Non-empty response structure for the transaction info query (`{}` is
/// handled up front by [`decode_optional_json`]).
#[derive(Deserialize)]
struct TransactionInfoResponse {
    id: String,
    #[serde(rename = "blockNumber")]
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
        let mut block_hash = test_hash(7);
        block_hash.0[..8].copy_from_slice(&3_035_019u64.to_be_bytes());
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
                r#"{{ "id": "{tx_id}", "blockNumber": 1, "resMessage": "53554343455353",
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

    #[tokio::test]
    async fn solidity_block_rejects_incomplete_or_inconsistent_payloads() {
        let id_for = |n: u64| {
            let mut id = [0x11u8; 32];
            id[..8].copy_from_slice(&n.to_be_bytes());
            hex::encode(id)
        };
        let valid_id = id_for(5);
        let id_6 = id_for(6);
        let id_404 = id_for(404);
        let id_429 = id_for(429);
        let zero_root = hex::encode([0u8; 32]);
        let nonzero_root = hex::encode([0x22u8; 32]);
        let valid_tx = hex::encode([0x33u8; 32]);
        let other_tx = hex::encode([0x44u8; 32]);

        let cases: &[(&str, u64, String)] = &[
            (
                "provider error object instead of {}",
                5,
                r#"{ "Error": "provider unavailable" }"#.to_string(),
            ),
            (
                "headerless block with transactions",
                5,
                format!(r#"{{ "transactions": [{{ "txID": "{valid_tx}" }}] }}"#),
            ),
            (
                "missing blockID",
                5,
                format!(
                    r#"{{ "block_header": {{ "raw_data": {{ "number": 5, "timestamp": 1730000000000, "txTrieRoot": "{zero_root}" }} }}, "transactions": [] }}"#
                ),
            ),
            (
                "malformed blockID",
                5,
                format!(
                    r#"{{ "blockID": "not-hex", "block_header": {{ "raw_data": {{ "number": 5, "timestamp": 1730000000000, "txTrieRoot": "{zero_root}" }} }}, "transactions": [] }}"#
                ),
            ),
            (
                "blockID embedded height mismatch",
                5,
                format!(
                    r#"{{ "blockID": "{id_6}", "block_header": {{ "raw_data": {{ "number": 5, "timestamp": 1730000000000, "txTrieRoot": "{zero_root}" }} }}, "transactions": [] }}"#
                ),
            ),
            (
                "omitted number on non-zero block",
                5,
                format!(
                    r#"{{ "blockID": "{valid_id}", "block_header": {{ "raw_data": {{ "timestamp": 1730000000000, "txTrieRoot": "{zero_root}" }} }}, "transactions": [] }}"#
                ),
            ),
            (
                "mismatched block number",
                5,
                format!(
                    r#"{{ "blockID": "{valid_id}", "block_header": {{ "raw_data": {{ "number": 4, "timestamp": 1730000000000, "txTrieRoot": "{zero_root}" }} }}, "transactions": [] }}"#
                ),
            ),
            (
                "valid block for another height",
                5,
                format!(
                    r#"{{ "blockID": "{id_6}", "block_header": {{ "raw_data": {{ "number": 6, "timestamp": 1730000000000, "txTrieRoot": "{zero_root}" }} }}, "transactions": [] }}"#
                ),
            ),
            (
                "duplicate number field in header raw_data",
                5,
                format!(
                    r#"{{ "blockID": "{valid_id}", "block_header": {{ "raw_data": {{ "number": 4, "number": 5, "timestamp": 1730000000000, "txTrieRoot": "{zero_root}" }} }}, "transactions": [] }}"#
                ),
            ),
            (
                "omitted timestamp on non-zero block",
                5,
                format!(
                    r#"{{ "blockID": "{valid_id}", "block_header": {{ "raw_data": {{ "number": 5, "txTrieRoot": "{zero_root}" }} }}, "transactions": [] }}"#
                ),
            ),
            (
                "timestamp overflowing i64",
                5,
                format!(
                    r#"{{ "blockID": "{valid_id}", "block_header": {{ "raw_data": {{ "number": 5, "timestamp": {}, "txTrieRoot": "{zero_root}" }} }}, "transactions": [] }}"#,
                    u64::MAX
                ),
            ),
            (
                "missing txTrieRoot on numbered block",
                5,
                format!(
                    r#"{{ "blockID": "{valid_id}", "block_header": {{ "raw_data": {{ "number": 5, "timestamp": 1730000000000 }} }}, "transactions": [] }}"#
                ),
            ),
            (
                "omitted transactions with non-zero txTrieRoot",
                5,
                format!(
                    r#"{{ "blockID": "{valid_id}", "block_header": {{ "raw_data": {{ "number": 5, "timestamp": 1730000000000, "txTrieRoot": "{nonzero_root}" }} }} }}"#
                ),
            ),
            (
                "present transactions with zero txTrieRoot",
                5,
                format!(
                    r#"{{ "blockID": "{valid_id}", "block_header": {{ "raw_data": {{ "number": 5, "timestamp": 1730000000000, "txTrieRoot": "{zero_root}" }} }}, "transactions": [{{ "txID": "{valid_tx}" }}] }}"#
                ),
            ),
            (
                "transaction entry missing txID",
                5,
                format!(
                    r#"{{ "blockID": "{valid_id}", "block_header": {{ "raw_data": {{ "number": 5, "timestamp": 1730000000000, "txTrieRoot": "{nonzero_root}" }} }}, "transactions": [{{ "txID": "{valid_tx}" }}, {{}}] }}"#
                ),
            ),
            (
                "transaction entry with duplicate txID field",
                5,
                format!(
                    r#"{{ "blockID": "{valid_id}", "block_header": {{ "raw_data": {{ "number": 5, "timestamp": 1730000000000, "txTrieRoot": "{nonzero_root}" }} }}, "transactions": [{{ "txID": "{valid_tx}", "txID": "{other_tx}" }}] }}"#
                ),
            ),
            (
                "transaction entry with truncated txID",
                5,
                format!(
                    r#"{{ "blockID": "{valid_id}", "block_header": {{ "raw_data": {{ "number": 5, "timestamp": 1730000000000, "txTrieRoot": "{nonzero_root}" }} }}, "transactions": [{{ "txID": "abcd" }}] }}"#
                ),
            ),
            (
                "block number 429 decode failure must not retry or throttle",
                429,
                format!(
                    r#"{{ "blockID": "{id_429}", "block_header": {{ "raw_data": {{ "number": 429, "timestamp": 1730000000000, "txTrieRoot": "{nonzero_root}" }} }}, "transactions": [] }}"#
                ),
            ),
            (
                "block number 404 decode failure must remain retryable-typed",
                404,
                format!(
                    r#"{{ "blockID": "{id_404}", "block_header": {{ "raw_data": {{ "number": 404, "timestamp": 1730000000000, "txTrieRoot": "{nonzero_root}" }} }}, "transactions": [] }}"#
                ),
            ),
        ];

        for (label, number, body) in cases {
            let (mut server, client) = test_client(fast_retry()).await;
            let mock = server
                .mock("POST", "/walletsolidity/getblockbynum")
                .match_body(Matcher::Json(serde_json::json!({ "num": *number })))
                .with_status(200)
                .with_header("content-type", "application/json")
                .with_body(body)
                .expect(1)
                .create_async()
                .await;

            let err = client.get_block_solidity(*number).await.expect_err(label);
            assert!(
                is_retryable_typed(&err),
                "{label}: malformed block must classify as retryable provider error: {err:#}"
            );
            assert!(
                client.gate.remaining().is_zero(),
                "{label}: malformed 200 body must not trip the throttle gate"
            );
            mock.assert_async().await;
        }
    }

    #[tokio::test]
    async fn solidity_head_rejects_number_stripped_non_genesis_response() {
        let (mut server, client) = test_client(fast_retry()).await;
        let mock = server
            .mock("POST", "/walletsolidity/getnowblock")
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(format!(
                r#"{{ "blockID": "{}", "block_header": {{ "raw_data": {{ "timestamp": 1793335731000, "txTrieRoot": "{}" }} }}, "transactions": [] }}"#,
                hex::encode([0x11u8; 32]),
                hex::encode([0u8; 32]),
            ))
            .expect(1)
            .create_async()
            .await;

        let err = client.get_now_block_solidity().await.unwrap_err();
        assert!(is_retryable_typed(&err), "{err:#}");
        mock.assert_async().await;
    }

    #[tokio::test]
    async fn solidity_receipt_rejects_incomplete_duplicate_or_mismatched_fields() {
        let requested = test_hash(9);
        let other = test_hash(10);
        let cases: &[(&str, String)] = &[
            (
                "provider error object",
                r#"{ "Error": "provider unavailable" }"#.to_string(),
            ),
            (
                "non-empty receipt missing id",
                r#"{ "blockNumber": 71896097, "receipt": { "result": "SUCCESS" } }"#.to_string(),
            ),
            (
                "malformed receipt id",
                r#"{ "id": "not-a-32-byte-hash", "blockNumber": 71896097, "receipt": { "result": "SUCCESS" } }"#.to_string(),
            ),
            (
                "mismatched receipt id",
                format!(
                    r#"{{ "id": "{}", "blockNumber": 71896097, "receipt": {{ "result": "SUCCESS" }} }}"#,
                    hex::encode(other)
                ),
            ),
            (
                "missing blockNumber",
                format!(
                    r#"{{ "id": "{}", "receipt": {{ "result": "SUCCESS" }} }}"#,
                    hex::encode(requested)
                ),
            ),
            (
                "zero blockNumber",
                format!(
                    r#"{{ "id": "{}", "blockNumber": 0, "receipt": {{ "result": "SUCCESS" }} }}"#,
                    hex::encode(requested)
                ),
            ),
            (
                "duplicate id field",
                format!(
                    r#"{{ "id": "{}", "id": "{}", "blockNumber": 71896097, "receipt": {{ "result": "SUCCESS" }} }}"#,
                    hex::encode(other),
                    hex::encode(requested),
                ),
            ),
            (
                "duplicate blockNumber field",
                format!(
                    r#"{{ "id": "{}", "blockNumber": 1, "blockNumber": 71896097, "receipt": {{ "result": "SUCCESS" }} }}"#,
                    hex::encode(requested),
                ),
            ),
        ];

        for (label, body) in cases {
            let (mut server, client) = test_client(fast_retry()).await;
            let mock = server
                .mock("POST", "/walletsolidity/gettransactioninfobyid")
                .with_status(200)
                .with_header("content-type", "application/json")
                .with_body(body)
                .expect(1)
                .create_async()
                .await;

            let err = client
                .get_transaction_info_solidity(&requested)
                .await
                .expect_err(label);
            assert!(
                matches!(err, ReceiptError::Malformed(_)),
                "{label}: expected Malformed, got {err:#}"
            );
            mock.assert_async().await;
        }
    }
}
