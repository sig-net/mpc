use crate::backlog::Checkpoint;
use crate::protocol::Chain;
use crate::protocol::message::cbor_to_bytes;
use crate::web::{
    CHECKPOINT_FETCH_TIMEOUT, CHECKPOINT_TIMEOUT, CheckpointResponse, MSG_TIMEOUT, STATUS_TIMEOUT,
    SYNC_TIMEOUT, StatusResponse,
};

use mpc_keys::hpke::Ciphered;
use reqwest::IntoUrl;
use reqwest::StatusCode;
use serde::Serialize;
use serde::de::DeserializeOwned;
use url::Url;

use std::str::Utf8Error;
use std::time::Duration;

#[derive(Debug, thiserror::Error)]
pub enum RequestError {
    #[error("http request was unsuccessful: {0} => {1}")]
    Unsuccessful(StatusCode, String, Option<String>),
    #[error("http client error: {0}")]
    ReqwestClient(#[from] reqwest::Error),
    #[error("http response could not be parsed: {0}")]
    MalformedBody(reqwest::Error),
    #[error("http response body is not valid utf-8: {0}")]
    MalformedResponse(Utf8Error),
    #[error("io error: {0}")]
    Conversion(String),
    #[error("peer returned checkpoint version {0}")]
    MismatchCheckpointVersion(u64),
    #[error("peer did not start to answer in time")]
    NoAnswer(#[from] tokio::time::error::Elapsed),
}

#[derive(Debug, Clone)]
pub struct NodeClient {
    http: reqwest::Client,
}

fn check_checkpoint_version(version: u64) -> Result<(), RequestError> {
    if version != crate::CHECKPOINT_VERSION {
        return Err(RequestError::MismatchCheckpointVersion(version));
    }
    Ok(())
}

fn decode_checkpoint_response(body: &[u8]) -> Result<CheckpointResponse, RequestError> {
    let resp: CheckpointResponse =
        ciborium::from_reader(body).map_err(|err| RequestError::Conversion(err.to_string()))?;
    check_checkpoint_version(resp.version)?;
    Ok(resp)
}

impl Default for NodeClient {
    fn default() -> Self {
        Self::new()
    }
}

impl NodeClient {
    pub fn new() -> Self {
        Self {
            http: reqwest::Client::builder()
                .timeout(MSG_TIMEOUT)
                .connect_timeout(MSG_TIMEOUT)
                .build()
                .unwrap(),
        }
    }

    fn extract_request_id(resp: &reqwest::Response) -> Option<String> {
        resp.headers()
            .get("x-request-id")
            .and_then(|v| v.to_str().ok())
            .map(|v| v.to_string())
    }

    pub async fn post_cbor<T: Serialize + ?Sized>(
        &self,
        url: &Url,
        payload: &T,
    ) -> Result<(), RequestError> {
        let resp = self
            .http
            .post(url.clone())
            .header("content-type", "application/cbor")
            .body(cbor_to_bytes(payload).map_err(|err| RequestError::Conversion(err.to_string()))?)
            .send()
            .await?;

        let status = resp.status();
        if status.is_success() {
            Ok(())
        } else {
            // TODO: parse response body and convert to mpc_node::Error type.
            let request_id = Self::extract_request_id(&resp);
            let bytes = resp.bytes().await.map_err(RequestError::MalformedBody)?;
            let resp = std::str::from_utf8(&bytes).map_err(RequestError::MalformedResponse)?;
            Err(RequestError::Unsuccessful(status, resp.into(), request_id))
        }
    }

    pub async fn post_cbor_response<T: Serialize + ?Sized, R: DeserializeOwned>(
        &self,
        url: &Url,
        payload: &T,
        timeout: Duration,
    ) -> Result<R, RequestError> {
        let resp = self
            .http
            .post(url.clone())
            .header("content-type", "application/cbor")
            .body(cbor_to_bytes(payload).map_err(|err| RequestError::Conversion(err.to_string()))?)
            .timeout(timeout)
            .send()
            .await?;

        let status = resp.status();
        if status.is_success() {
            let body = resp.bytes().await.map_err(RequestError::MalformedBody)?;
            ciborium::from_reader(body.as_ref())
                .map_err(|err| RequestError::Conversion(err.to_string()))
        } else {
            let request_id = Self::extract_request_id(&resp);
            let bytes = resp.bytes().await.map_err(RequestError::MalformedBody)?;
            let resp = std::str::from_utf8(&bytes).map_err(RequestError::MalformedResponse)?;
            tracing::warn!(
                request_id = ?request_id,
                "failed to send a message to {url} with code {status}: {resp}"
            );
            Err(RequestError::Unsuccessful(status, resp.into(), request_id))
        }
    }

    async fn post_msg(&self, url: &Url, msg: &[&Ciphered]) -> Result<(), RequestError> {
        self.post_cbor(url, msg).await
    }

    pub async fn msg(&self, base: impl IntoUrl, msg: &[&Ciphered]) -> Result<(), RequestError> {
        let mut url = base.into_url()?;
        url.set_path("msg");
        self.post_msg(&url, msg).await
    }

    pub async fn status(&self, base: impl IntoUrl) -> Result<StatusResponse, RequestError> {
        let mut url = base.into_url()?;
        url.set_path("status");

        let resp = self.http.get(url).timeout(STATUS_TIMEOUT).send().await?;

        Ok(resp.json().await?)
    }

    pub async fn sync(
        &self,
        base: impl IntoUrl,
        update: &Ciphered,
    ) -> Result<Ciphered, RequestError> {
        let mut url = base.into_url()?;
        url.set_path("sync");
        self.post_cbor_response(&url, update, SYNC_TIMEOUT).await
    }

    pub async fn fetch_checkpoint_by_digest(
        &self,
        base: impl IntoUrl,
        chain: Chain,
        digest: [u8; 32],
    ) -> Result<Option<Checkpoint>, RequestError> {
        let mut url = base.into_url()?;
        url.set_path("checkpoint");
        url.set_query(Some(&format!(
            "query={}:0x{}",
            chain.as_str(),
            hex::encode(digest)
        )));

        let request = self.http.get(url).timeout(CHECKPOINT_FETCH_TIMEOUT);
        // Ends once the answer starts, so a large checkpoint still has the full time.
        let answer_timeout = MSG_TIMEOUT + CHECKPOINT_TIMEOUT;
        let resp = tokio::time::timeout(answer_timeout, request.send()).await??;

        let status = resp.status();
        let request_id = Self::extract_request_id(&resp);
        let body = resp.bytes().await.map_err(RequestError::MalformedBody)?;

        if status.is_success() {
            let response = decode_checkpoint_response(body.as_ref())?;
            Ok(response.adoptable(chain))
        } else {
            let resp = std::str::from_utf8(&body).map_err(RequestError::MalformedResponse)?;
            Err(RequestError::Unsuccessful(status, resp.into(), request_id))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    #[test]
    fn test_versioned_checkpoint_responses_decode() {
        let mut checkpoints = HashMap::new();
        checkpoints.insert(Chain::Ethereum, Checkpoint::empty(Chain::Ethereum));

        let versioned = CheckpointResponse {
            version: crate::CHECKPOINT_VERSION,
            checkpoints: checkpoints.clone(),
            ..Default::default()
        };
        let mut versioned_body = Vec::new();
        ciborium::into_writer(&versioned, &mut versioned_body).unwrap();
        assert_eq!(
            decode_checkpoint_response(&versioned_body).unwrap().version,
            crate::CHECKPOINT_VERSION
        );

        #[derive(serde::Serialize)]
        struct MissingVersionResponse {
            checkpoints: HashMap<Chain, Checkpoint>,
        }

        let mut missing_version_body = Vec::new();
        ciborium::into_writer(
            &MissingVersionResponse { checkpoints },
            &mut missing_version_body,
        )
        .unwrap();

        let decoded_missing = decode_checkpoint_response(&missing_version_body).unwrap();
        assert_eq!(decoded_missing.version, 0);

        let mut legacy_body = Vec::new();
        ciborium::into_writer(&HashMap::<Chain, Checkpoint>::new(), &mut legacy_body).unwrap();
        assert!(decode_checkpoint_response(&legacy_body).is_err());
    }

    /// A peer that accepts the request but never answers does not take the time for a transfer.
    #[tokio::test]
    async fn a_silent_peer_ends_a_fetch_early() {
        let silent = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", silent.local_addr().unwrap());
        let fetch = tokio::spawn(async move {
            NodeClient::new()
                .fetch_checkpoint_by_digest(url, Chain::Ethereum, [0u8; 32])
                .await
        });
        // The peer has the request, so only the wait for the answer is left.
        let (peer, _) = silent.accept().await.unwrap();
        peer.readable().await.unwrap();

        tokio::time::pause();
        let asked = tokio::time::Instant::now();
        assert!(fetch.await.unwrap().is_err());
        assert!(asked.elapsed() < CHECKPOINT_FETCH_TIMEOUT / 2);
    }

    #[tokio::test]
    async fn test_fetch_checkpoint_reports_newer_version() {
        let mut server = mockito::Server::new_async().await;
        let response = CheckpointResponse {
            version: crate::CHECKPOINT_VERSION + 1,
            ..Default::default()
        };
        let mut body = Vec::new();
        ciborium::into_writer(&response, &mut body).unwrap();
        let mock = server
            .mock("GET", "/checkpoint")
            .match_query(mockito::Matcher::Any)
            .with_status(200)
            .with_header("content-type", "application/cbor")
            .with_body(body)
            .create_async()
            .await;

        let client = NodeClient::new();
        let result = tokio::time::timeout(
            Duration::from_millis(100),
            client.fetch_checkpoint_by_digest(server.url(), Chain::Ethereum, [0u8; 32]),
        )
        .await
        .expect("newer checkpoint version should not stall");

        assert!(matches!(
            result,
            Err(RequestError::MismatchCheckpointVersion(version))
                if version == crate::CHECKPOINT_VERSION + 1
        ));
        mock.assert_async().await;
    }
}
