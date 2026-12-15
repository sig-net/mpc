use crate::{Chain, RespondBidirectionalTx, SignArgs, SignBidirectionalEvent, SignId};

#[derive(Debug, Clone, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub enum SignKind {
    Sign,
    SignBidirectional(Box<SignBidirectionalEvent>),
    RespondBidirectional(RespondBidirectionalTx),
}

/// Payload-free projection of [`SignKind`], used as a metric label.
#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    serde::Serialize,
    serde::Deserialize,
    Default,
)]
pub enum RequestKind {
    #[default]
    Sign,
    SignBidirectional,
    RespondBidirectional,
}

impl RequestKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Sign => "sign",
            Self::SignBidirectional => "sign_bidirectional",
            Self::RespondBidirectional => "respond_bidirectional",
        }
    }
}

impl SignKind {
    pub fn request_kind(&self) -> RequestKind {
        match self {
            Self::Sign => RequestKind::Sign,
            Self::SignBidirectional(_) => RequestKind::SignBidirectional,
            Self::RespondBidirectional(_) => RequestKind::RespondBidirectional,
        }
    }
}

/// All relevant info pertaining to an indexed sign request.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct IndexedSignRequest {
    pub id: SignId,
    pub args: SignArgs,
    pub chain: Chain,
    /// Unix timestamp when the request was indexed by MPC node.
    /// Preserved across recoveries; `None` once adopted from a peer, whose time is not verified.
    pub unix_timestamp_indexed: Option<u64>,
    pub kind: SignKind,
}

impl IndexedSignRequest {
    pub fn new(
        id: SignId,
        args: SignArgs,
        chain: Chain,
        unix_timestamp_indexed: u64,
        kind: SignKind,
    ) -> Self {
        Self {
            id,
            args,
            chain,
            unix_timestamp_indexed: Some(unix_timestamp_indexed),
            kind,
        }
    }

    /// Metric-label kind of this request. See [`RequestKind`].
    pub fn request_kind(&self) -> RequestKind {
        self.kind.request_kind()
    }

    pub fn sign(id: SignId, args: SignArgs, chain: Chain, unix_timestamp_indexed: u64) -> Self {
        Self::new(id, args, chain, unix_timestamp_indexed, SignKind::Sign)
    }

    pub fn sign_bidirectional(
        id: SignId,
        args: SignArgs,
        chain: Chain,
        unix_timestamp_indexed: u64,
        event: SignBidirectionalEvent,
    ) -> Self {
        Self::new(
            id,
            args,
            chain,
            unix_timestamp_indexed,
            SignKind::SignBidirectional(Box::new(event)),
        )
    }

    pub fn respond_bidirectional(
        id: SignId,
        args: SignArgs,
        chain: Chain,
        unix_timestamp_indexed: u64,
        tx: RespondBidirectionalTx,
    ) -> Self {
        Self::new(
            id,
            args,
            chain,
            unix_timestamp_indexed,
            SignKind::RespondBidirectional(tx),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `SignKind` is persisted in checkpoint storage, so its serde wire
    /// format must not change when a variant payload is boxed.
    #[test]
    fn sign_kind_serde_roundtrip_is_stable() {
        let event = SignBidirectionalEvent {
            sender: [1; 32],
            serialized_transaction: vec![9],
            caip2_id: "eip155:1".to_string(),
            key_version: 1,
            deposit: 2,
            path: "p".to_string(),
            algo: "ecdsa".to_string(),
            dest: "d".to_string(),
            params: "{}".to_string(),
            output_deserialization_schema: vec![3],
            respond_serialization_schema: vec![4],
            chain: Chain::Ethereum,
            chain_ctx: None,
        };
        let sign_bidi = SignKind::SignBidirectional(Box::new(event));
        // Hand-written per the pre-boxing format: externally tagged, payload
        // fields in declaration order, `None` optionals omitted.
        let expected = concat!(
            r#"{"SignBidirectional":{"sender":["#,
            "1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1",
            r#"],"serialized_transaction":[9],"caip2_id":"eip155:1","key_version":1,"deposit":2,"path":"p","algo":"ecdsa","dest":"d","params":"{}","output_deserialization_schema":[3],"respond_serialization_schema":[4],"chain":"Ethereum"}}"#,
        );
        let json = serde_json::to_string(&sign_bidi).unwrap();
        assert_eq!(json, expected);
        let back: SignKind = serde_json::from_str(expected).unwrap();
        assert_eq!(back, sign_bidi);

        let respond = SignKind::RespondBidirectional(RespondBidirectionalTx {
            tx_id: crate::BidirectionalTxId([7; 32]),
            output: vec![5],
            attestation: None,
            outcome_kind: None,
            origin_indexed_at: None,
            chain_ctx: None,
        });
        let expected_respond = concat!(
            r#"{"RespondBidirectional":{"tx_id":["#,
            "7,7,7,7,7,7,7,7,7,7,7,7,7,7,7,7,7,7,7,7,7,7,7,7,7,7,7,7,7,7,7,7",
            r#"],"output":[5]}}"#,
        );
        let json = serde_json::to_string(&respond).unwrap();
        assert_eq!(json, expected_respond);
        let back: SignKind = serde_json::from_str(expected_respond).unwrap();
        assert_eq!(back, respond);
    }

    /// The label strings are a metrics contract: dashboards and alerts select on
    /// them, so a rename here silently breaks queries rather than the build.
    #[test]
    fn request_kind_labels_are_stable() {
        assert_eq!(RequestKind::Sign.as_str(), "sign");
        assert_eq!(
            RequestKind::SignBidirectional.as_str(),
            "sign_bidirectional"
        );
        assert_eq!(
            RequestKind::RespondBidirectional.as_str(),
            "respond_bidirectional"
        );
    }
}
