//! Test harness shared by the rpc submodules: HTTP stub servers, canned node
//! errors, fixture codecs, and the addresses every fixture mints.

use std::collections::{HashMap, VecDeque};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

use anyhow::Context as _;
use jsonrpsee::core::client::Error as JsonrpseeClientError;
use mpc_chain_integration_core::utils::retry::RetryConfig;
use subxt::SubstrateConfig;
use subxt::backend::rpc::{RawRpcFuture, RawRpcSubscription, RawValue, RpcClient, RpcClientT};
use subxt::client::{OfflineClient, RuntimeVersion};
use subxt::ext::codec::{DecodeAll as _, Encode as _};
use subxt::ext::scale_decode::DecodeAsType;
use subxt::ext::subxt_rpcs::{Error as RawRpcError, UserError};
use subxt::utils::H256;

use crate::types::{BlockHash, MidnightAddress};

/// The `Timestamp::set` moment the synthetic test body carries, unix ms.
pub const FIXTURE_BLOCK_TIME_MS: u64 = 1_700_000_000_000;

/// The timestamp extrinsic the synthetic test body carries.
pub enum FixtureTimestamp {
    Set,
    /// Trailing garbage inside the call payload: framing valid, decode not.
    Corrupted,
    Absent,
}

fn offline_client(metadata: subxt::Metadata) -> OfflineClient<SubstrateConfig> {
    let version = RuntimeVersion {
        spec_version: 1,
        transaction_version: 1,
    };
    OfflineClient::new(H256([0x11; 32]), version, metadata)
}

/// An unsigned `System.remark` of `bytes`, encoded for the runtime of `metadata`.
pub fn remark_extrinsic(metadata: subxt::Metadata, bytes: &[u8]) -> Vec<u8> {
    let remark = subxt::dynamic::Value::from_bytes(bytes);
    offline_client(metadata)
        .tx()
        .create_unsigned(&subxt::dynamic::tx("System", "remark", vec![remark]))
        .unwrap()
        .into_encoded()
}

/// A block body with `transaction` in extrinsic 4, encoded for the runtime of `metadata`.
pub fn fallible_block_body(
    metadata: subxt::Metadata,
    transaction: &[u8],
    timestamp: FixtureTimestamp,
) -> anyhow::Result<Vec<Vec<u8>>> {
    let client = offline_client(metadata);
    let filler = client.tx().create_unsigned(&subxt::dynamic::tx(
        "System",
        "remark",
        vec![subxt::dynamic::Value::from_bytes([])],
    ))?;
    let candidate = client.tx().create_unsigned(&subxt::dynamic::tx(
        "Midnight",
        "send_mn_transaction",
        vec![subxt::dynamic::Value::from_bytes(transaction)],
    ))?;
    let set_call = client.tx().create_unsigned(&subxt::dynamic::tx(
        "Timestamp",
        "set",
        vec![subxt::dynamic::Value::from(FIXTURE_BLOCK_TIME_MS)],
    ))?;
    let mut body = vec![filler.encoded().to_vec(); 4];
    body.push(candidate.encoded().to_vec());
    match timestamp {
        FixtureTimestamp::Set => body.push(set_call.encoded().to_vec()),
        FixtureTimestamp::Corrupted => {
            let encoded = set_call.encoded();
            let (prefix, payload) = encoded.split_first().expect("encoded extrinsic");
            assert!(payload.len() < 62, "single-byte compact prefix");
            let mut corrupted = vec![prefix + 4];
            corrupted.extend_from_slice(payload);
            corrupted.push(0x00);
            body.push(corrupted);
        }
        FixtureTimestamp::Absent => {}
    }
    Ok(body)
}

#[derive(DecodeAsType)]
#[decode_as_type(crate_path = "subxt::ext::scale_decode")]
pub struct CaptureCallDetails {
    pub tx_hash: [u8; 32],
    pub contract_address: Vec<u8>,
}

#[derive(DecodeAsType)]
#[decode_as_type(crate_path = "subxt::ext::scale_decode")]
pub struct CaptureContractCall(pub CaptureCallDetails);

impl subxt::events::StaticEvent for CaptureContractCall {
    const PALLET: &'static str = "Midnight";
    const EVENT: &'static str = "ContractCall";
}

pub fn captured_metadata() -> subxt::Metadata {
    subxt::Metadata::decode_all(
        &mut &include_bytes!("../../fixtures/fallible-block-432-metadata.scale")[..],
    )
    .expect("captured node metadata")
}

pub fn captured_status_events(
    bytes: Vec<u8>,
    extrinsic: u32,
) -> subxt::blocks::ExtrinsicEvents<SubstrateConfig> {
    let metadata = captured_metadata();
    subxt::blocks::ExtrinsicEvents::new(
        H256::zero(),
        extrinsic,
        subxt::events::Events::decode_from(bytes, metadata),
    )
}

pub fn encode_status_records(records: &[Vec<u8>]) -> Vec<u8> {
    let mut bytes = subxt::ext::codec::Compact(records.len() as u32).encode();
    for record in records {
        bytes.extend_from_slice(record);
    }
    bytes
}
pub fn http_config(address: SocketAddr) -> crate::config::MidnightConfig {
    crate::config::MidnightConfig {
        node_url: format!("http://{address}").parse().unwrap(),
        trusted_block_hash: BlockHash::from_bytes([0xef; 32]),
        central_address: MidnightAddress::from_bytes([0xab; 32]),
        responder_address: MidnightAddress::from_bytes([0xcd; 32]),
        publisher: Default::default(),
        rpc: Default::default(),
        indexer: Default::default(),
    }
}

pub async fn http_status_server(
    status: u16,
    reason: &'static str,
) -> (SocketAddr, Arc<AtomicUsize>, tokio::task::JoinHandle<()>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind raw HTTP status server");
    let address = listener.local_addr().expect("raw HTTP server address");
    let calls = Arc::new(AtomicUsize::new(0));
    let server_calls = calls.clone();
    let server = tokio::spawn(async move {
        loop {
            let (mut stream, _) = listener.accept().await.expect("accept HTTP request");
            let mut request_start = [0; 1];
            stream
                .read_exact(&mut request_start)
                .await
                .expect("read HTTP request");
            server_calls.fetch_add(1, Ordering::SeqCst);
            let response = format!(
                "HTTP/1.1 {status} {reason}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            );
            stream
                .write_all(response.as_bytes())
                .await
                .expect("write HTTP status response");
        }
    });
    (address, calls, server)
}
pub fn hash_of_byte(byte: u8) -> String {
    format!("0x{}", hex::encode([byte; 32]))
}

/// `Err(status)` returns a bare HTTP refusal and `Ok(result)` a JSON-RPC result.
pub type ScriptedReply = Result<serde_json::Value, u16>;

/// Per-method JSON-RPC replies over one-connection-per-request raw TCP.
/// Scripts repeat their last reply when exhausted, and the server aborts on drop.
pub struct ScriptedRpcNode {
    pub address: SocketAddr,
    calls: Arc<Mutex<HashMap<String, Arc<AtomicUsize>>>>,
    server: tokio::task::JoinHandle<()>,
}

impl Drop for ScriptedRpcNode {
    fn drop(&mut self) {
        self.server.abort();
    }
}

impl ScriptedRpcNode {
    pub fn calls(&self, method: &str) -> usize {
        self.calls
            .lock()
            .expect("scripted rpc calls")
            .get(method)
            .map(|count| count.load(Ordering::SeqCst))
            .unwrap_or(0)
    }
}

#[derive(serde::Deserialize)]
struct ScriptedRequest {
    method: String,
    #[serde(default)]
    id: serde_json::Value,
}

/// Wraps a JSON-RPC payload in an HTTP reply sized by its own byte length.
pub fn http_json(payload: String) -> String {
    format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",
        payload.len()
    )
}

pub async fn scripted_rpc_node(script: &[(&'static str, Vec<ScriptedReply>)]) -> ScriptedRpcNode {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind scripted rpc server");
    let address = listener.local_addr().expect("scripted rpc server address");
    let scripts: Arc<Mutex<HashMap<&'static str, VecDeque<ScriptedReply>>>> = Arc::new(Mutex::new(
        script
            .iter()
            .map(|(method, replies)| (*method, replies.clone().into()))
            .collect(),
    ));
    let calls: Arc<Mutex<HashMap<String, Arc<AtomicUsize>>>> = Arc::new(Mutex::new(HashMap::new()));
    let server = tokio::spawn({
        let calls = calls.clone();
        async move {
            loop {
                let (mut stream, _) = match listener.accept().await {
                    Ok(accepted) => accepted,
                    Err(_) => return,
                };
                let request: ScriptedRequest = serde_json::from_slice(
                    &read_request_body(&mut stream)
                        .await
                        .expect("read rpc request"),
                )
                .expect("the rpc request is a JSON-RPC object");
                let reply = {
                    let mut scripts = scripts.lock().expect("scripted rpc scripts");
                    let count = calls
                        .lock()
                        .expect("scripted rpc calls")
                        .entry(request.method.clone())
                        .or_default()
                        .clone();
                    count.fetch_add(1, Ordering::SeqCst);
                    scripts
                        .get_mut(request.method.as_str())
                        .and_then(|replies| {
                            replies.pop_front().or_else(|| replies.front().cloned())
                        })
                };
                let response = match reply {
                    Some(Err(status)) => format!(
                        "HTTP/1.1 {status} Refused\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    ),
                    Some(Ok(result)) => http_json(format!(
                        "{{\"jsonrpc\":\"2.0\",\"id\":{},\"result\":{result}}}",
                        request.id
                    )),
                    None => http_json(format!(
                        "{{\"jsonrpc\":\"2.0\",\"id\":{},\"error\":{{\"code\":-32601,\"message\":\"method not found\"}}}}",
                        request.id
                    )),
                };
                stream
                    .write_all(response.as_bytes())
                    .await
                    .expect("write scripted rpc response");
            }
        }
    });
    ScriptedRpcNode {
        address,
        calls,
        server,
    }
}

/// Reads one HTTP body, preserving bytes received with the headers.
pub async fn read_request_body(stream: &mut tokio::net::TcpStream) -> anyhow::Result<Vec<u8>> {
    let mut buf = Vec::with_capacity(1024);
    let head_end = loop {
        let mut chunk = [0u8; 1024];
        let read = stream
            .read(&mut chunk)
            .await
            .context("read the rpc request")?;
        if read == 0 {
            anyhow::bail!("the connection closed before the request head ended");
        }
        buf.extend_from_slice(&chunk[..read]);
        if let Some(end) = buf.windows(4).position(|window| window == b"\r\n\r\n") {
            break end;
        }
    };
    let head = std::str::from_utf8(&buf[..head_end]).context("the request head is utf-8")?;
    let len: usize = head
        .lines()
        .find_map(|line| {
            let (name, value) = line.split_once(':')?;
            name.eq_ignore_ascii_case("content-length").then_some(value)
        })
        .with_context(|| format!("no content-length header in {head:?}"))?
        .trim()
        .parse()
        .context("content-length is a number")?;
    let mut body = buf[head_end + 4..].to_vec();
    if body.len() < len {
        let mut rest = vec![0u8; len - body.len()];
        stream.read_exact(&mut rest).await?;
        body.extend_from_slice(&rest);
    }
    body.truncate(len);
    Ok(body)
}

#[derive(Clone, Copy)]
pub enum Canned {
    User(i32, &'static str),
    UserWithData(i32, &'static str, &'static str),
    ClientErr,
    ClientTooLarge,
}

impl Canned {
    fn into_error(self) -> RawRpcError {
        match self {
            Self::User(code, message) => RawRpcError::User(UserError {
                code,
                message: message.to_string(),
                data: None,
            }),
            Self::UserWithData(code, message, data) => RawRpcError::User(UserError {
                code,
                message: message.to_string(),
                data: Some(
                    RawValue::from_string(data.to_string())
                        .expect("canned user-error data is JSON"),
                ),
            }),
            Self::ClientErr => RawRpcError::Client(Box::new(JsonrpseeClientError::Transport(
                "connection reset by peer".into(),
            ))),
            Self::ClientTooLarge => RawRpcError::Client(Box::new(JsonrpseeClientError::Transport(
                Box::new(jsonrpsee::http_client::transport::Error::Http(
                    jsonrpsee::core::http_helpers::HttpError::TooLarge,
                )),
            ))),
        }
    }
}

pub const ADDRESS: &str = "abababababababababababababababababababababababababababababababab";
pub const AT_HASH: &str = "0x5555555555555555555555555555555555555555555555555555555555555555";

pub fn test_address() -> MidnightAddress {
    MidnightAddress::from_hex(ADDRESS).expect("test address is 64 hex chars")
}

pub fn test_at_hash() -> BlockHash {
    BlockHash::from_0x_hex(AT_HASH).expect("test at-hash is 0x-prefixed 32-byte hex")
}
pub const READ_TIMEOUT: Duration = Duration::from_secs(5);

/// A budget of `max_times` retries with near-zero delays, so tests pin attempt
/// counts without waiting out production backoff.
pub fn attempts(max_times: usize) -> RetryConfig {
    RetryConfig {
        min_delay: Duration::from_millis(1),
        max_delay: Duration::from_millis(2),
        max_times,
        jitter: false,
    }
}

#[derive(Clone)]
pub struct StubRpc {
    reply: Canned,
    calls: Arc<AtomicUsize>,
}

impl RpcClientT for StubRpc {
    fn request_raw<'a>(
        &'a self,
        method: &'a str,
        _params: Option<Box<RawValue>>,
    ) -> RawRpcFuture<'a, Box<RawValue>> {
        assert_eq!(method, "midnight_contractState");
        self.calls.fetch_add(1, Ordering::SeqCst);
        let reply = self.reply;
        Box::pin(async move { Err(reply.into_error()) })
    }

    fn subscribe_raw<'a>(
        &'a self,
        _sub: &'a str,
        _params: Option<Box<RawValue>>,
        _unsub: &'a str,
    ) -> RawRpcFuture<'a, RawRpcSubscription> {
        Box::pin(async { panic!("these tests never subscribe") })
    }
}

pub fn stub_rpc(reply: Canned) -> (RpcClient, Arc<AtomicUsize>) {
    let calls = Arc::new(AtomicUsize::new(0));
    let node = StubRpc {
        reply,
        calls: calls.clone(),
    };
    (RpcClient::new(node), calls)
}
pub fn addr(byte: u8) -> MidnightAddress {
    MidnightAddress::from_bytes([byte; 32])
}

pub fn captured_applied_status_record() -> Vec<u8> {
    captured_record("TxApplied")
}

pub fn captured_success_record() -> Vec<u8> {
    captured_record("ExtrinsicSuccess")
}

/// The captured record of `event` for the candidate transaction.
fn captured_record(event: &str) -> Vec<u8> {
    captured_status_events(
        include_bytes!("../../fixtures/fallible-block-432-events.scale").to_vec(),
        4,
    )
    .iter()
    .map(Result::unwrap)
    .find(|found| found.variant_name() == event)
    .expect("captured record")
    .bytes()
    .to_vec()
}

/// Counts requests through a real transport, for attempt assertions.
#[derive(Clone)]
pub struct CountingRpc {
    pub(super) inner: RpcClient,
    pub(super) calls: Arc<AtomicUsize>,
}

impl RpcClientT for CountingRpc {
    fn request_raw<'a>(
        &'a self,
        method: &'a str,
        params: Option<Box<RawValue>>,
    ) -> RawRpcFuture<'a, Box<RawValue>> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Box::pin(async move { self.inner.request_raw(method, params).await })
    }

    fn subscribe_raw<'a>(
        &'a self,
        _sub: &'a str,
        _params: Option<Box<RawValue>>,
        _unsub: &'a str,
    ) -> RawRpcFuture<'a, RawRpcSubscription> {
        Box::pin(async { panic!("these tests never subscribe") })
    }
}
