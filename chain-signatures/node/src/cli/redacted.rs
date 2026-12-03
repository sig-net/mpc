use std::ops::Deref;

pub struct Redacted<T>(T);

impl<T> std::fmt::Debug for Redacted<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("Redacted").field(&"[REDACTED]").finish()
    }
}

impl<T: Clone> Clone for Redacted<T> {
    fn clone(&self) -> Self {
        Self(self.0.clone())
    }
}

impl<T> Deref for Redacted<T> {
    type Target = T;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl<T> Redacted<T> {
    pub fn new(value: T) -> Self {
        Self(value)
    }

    pub fn into_inner(self) -> T {
        self.0
    }
}

// Compile-time guards (secret-management rules 2 and 5): a wrapper whose whole
// purpose is redaction must never gain `Display` or `Serialize`.
static_assertions::assert_not_impl_any!(Redacted<String>: std::fmt::Display, serde::Serialize);
static_assertions::assert_not_impl_any!(Redacted<url::Url>: std::fmt::Display, serde::Serialize);
// The allow sits on a real item: rustc ignores attributes on macro
// invocations. No key is handled here; only the wrapper's traits are checked.
#[allow(clippy::disallowed_types)]
type NearSecretKeyForAssertion = near_crypto::SecretKey;
static_assertions::assert_not_impl_any!(Redacted<NearSecretKeyForAssertion>: std::fmt::Display, serde::Serialize);
static_assertions::assert_not_impl_any!(Redacted<mpc_keys::hpke::SecretKey>: std::fmt::Display, serde::Serialize);

#[cfg(test)]
mod tests {
    use super::Redacted;

    #[test]
    fn debug_redacts_inner_value() {
        // Hex and base58 spellings of the sentinel must be absent too: a later
        // change to the Debug impl could leak the inner value in an encoding.
        let sentinel = "redacted-sentinel";
        let rendered = format!("{:?}", Redacted::new(sentinel.to_owned()));
        assert!(
            !rendered.contains(sentinel),
            "redacted value leaked in Debug output"
        );
        assert!(
            !rendered.contains(&hex::encode(sentinel.as_bytes())),
            "redacted value leaked as hex"
        );
        assert!(
            !rendered.contains("cmVkYWN0ZWQtc2VudGluZWw="),
            "redacted value leaked as base64"
        );
        assert!(
            rendered.contains("[REDACTED]"),
            "expected redaction marker in Debug output"
        );
    }
}
