use k256::elliptic_curve::PrimeField as _;
use k256::elliptic_curve::sec1::{FromEncodedPoint as _, ToEncodedPoint as _};
use k256::{AffinePoint, EncodedPoint, Scalar};
use redis::{RedisError, RedisResult, RedisWrite, Value};
use serde::de::{self, DeserializeOwned};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// Serializes `value` as CBOR and writes it as a Redis argument.
pub(crate) fn write_cbor_redis_arg<T: Serialize, W: ?Sized + RedisWrite>(
    value: &T,
    out: &mut W,
    type_name: &str,
) {
    let mut bytes = Vec::new();
    match ciborium::into_writer(value, &mut bytes) {
        Ok(()) => out.write_arg(&bytes),
        Err(e) => {
            tracing::error!("Failed to serialize {type_name}: {e}");
            out.write_arg(b"failed_to_serialize");
        }
    }
}

/// Deserializes a Redis `BulkString` value from compact CBOR (`C`) into `T`.
pub(crate) fn read_cbor_redis_value<C, T>(
    v: &Value,
    type_name: &str,
    from_cbor: impl FnOnce(C) -> T,
) -> RedisResult<T>
where
    C: DeserializeOwned,
{
    let Value::BulkString(bytes) = v else {
        return Err(RedisError::from((
            redis::ErrorKind::TypeError,
            "Failed to deserialize artifact: expected BulkString",
            type_name.to_string(),
        )));
    };

    ciborium::from_reader::<C, _>(bytes.as_slice())
        .map(from_cbor)
        .map_err(|cbor_err| {
            RedisError::from((
                redis::ErrorKind::TypeError,
                "Failed to deserialize artifact as CBOR",
                format!("{type_name}: {cbor_err}"),
            ))
        })
}

/// CBOR serializer for `k256::Scalar` using a CBOR byte string (major type 2).
pub(crate) struct CborScalarRef<'a>(pub &'a Scalar);

impl Serialize for CborScalarRef<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serde_bytes::Bytes::new(self.0.to_bytes().as_slice()).serialize(serializer)
    }
}

/// CBOR deserializer for `k256::Scalar` from a 32-byte CBOR byte string.
pub(crate) struct CborScalar(pub Scalar);

impl<'de> Deserialize<'de> for CborScalar {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let bytes = serde_bytes::ByteBuf::deserialize(deserializer)?;
        let arr: [u8; 32] = bytes
            .as_ref()
            .try_into()
            .map_err(|_| de::Error::custom("expected 32 bytes for Scalar"))?;
        Option::from(Scalar::from_repr(arr.into()))
            .map(CborScalar)
            .ok_or_else(|| de::Error::custom("invalid non-canonical Scalar bytes"))
    }
}

/// CBOR serializer for `k256::AffinePoint` using compressed SEC1 bytes.
pub(crate) struct CborPointRef<'a>(pub &'a AffinePoint);

impl Serialize for CborPointRef<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let encoded = self.0.to_encoded_point(true);
        serde_bytes::Bytes::new(encoded.as_bytes()).serialize(serializer)
    }
}

/// CBOR deserializer for `k256::AffinePoint` from compressed SEC1 bytes.
pub(crate) struct CborPoint(pub AffinePoint);

impl<'de> Deserialize<'de> for CborPoint {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let bytes = serde_bytes::ByteBuf::deserialize(deserializer)?;
        let encoded = EncodedPoint::from_bytes(bytes.as_ref())
            .map_err(|e| de::Error::custom(format!("invalid SEC1 EncodedPoint: {e}")))?;
        Option::from(AffinePoint::from_encoded_point(&encoded))
            .map(CborPoint)
            .ok_or_else(|| de::Error::custom("point not on curve"))
    }
}
