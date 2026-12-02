use std::time::Duration;

use mpc_contract::config::ProtocolConfig;
use mpc_keys::hpke;
use tokio::sync::watch;

#[derive(Clone, Debug, Default)]
pub struct Config {
    /// Protocol parameters mirrored from the contract.
    pub protocol: ProtocolConfig,
    /// Protocol timeouts. Fixed in production; the in-process test fixture
    /// shortens them.
    pub timeouts: Timeouts,
}

/// How long each protocol waits before giving up.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Timeouts {
    /// Any protocol message sent over the wire.
    pub message: Duration,
    pub triple_generation: Duration,
    pub presignature_generation: Duration,
    pub signature_generation: Duration,
}

impl Default for Timeouts {
    fn default() -> Self {
        Self {
            message: Duration::from_secs(5 * 60),
            triple_generation: Duration::from_secs(10 * 60),
            presignature_generation: Duration::from_secs(45),
            signature_generation: Duration::from_secs(45),
        }
    }
}

impl Config {
    pub fn channel() -> (watch::Sender<Self>, watch::Receiver<Self>) {
        watch::channel(Self::default())
    }

    /// Returns whether the protocol config actually changed, so that the
    /// surrounding `watch::Sender::send_if_modified` only notifies receivers on
    /// real changes instead of every contract poll.
    pub fn update(&mut self, contract: ProtocolConfig) -> bool {
        if self.protocol == contract {
            return false;
        }
        self.protocol = contract;
        true
    }
}

// The node's wire signing keys are deliberately held here; `Debug` below
// redacts both, and `assert_not_impl_any!` keeps them non-printable.
#[allow(clippy::disallowed_types)]
#[derive(Clone)]
pub struct NetworkConfig {
    pub sign_sk: near_crypto::SecretKey,
    pub cipher_sk: hpke::SecretKey,
}

// Compile-time guard (secret-management rules 2 and 5).
static_assertions::assert_not_impl_any!(NetworkConfig: std::fmt::Display, serde::Serialize);

/// Custom Debug implementation to avoid printing the secret keys in logs.
/// Underlying crates probably redact already, but it's better to be 100% sure
impl std::fmt::Debug for NetworkConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NetworkConfig")
            .field("sign_sk", &"<hidden>")
            .field("cipher_sk", &"<hidden>")
            .finish()
    }
}

#[allow(clippy::disallowed_types)] // constructing the node's own wire signing key
impl Default for NetworkConfig {
    fn default() -> Self {
        Self {
            sign_sk: near_crypto::SecretKey::from_seed(
                near_crypto::KeyType::ED25519,
                "test-entropy",
            ),
            cipher_sk: hpke::SecretKey::from_bytes(&[0; 32]),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Config, NetworkConfig, Timeouts};
    use mpc_contract::config::ProtocolConfig;
    use std::time::Duration;

    /// Both wire keys must render as the existing `<hidden>` markers and never
    /// as raw, hex, or base58 key material.
    #[test]
    #[allow(clippy::disallowed_types)] // test constructs the node's wire signing key
    fn network_config_debug_redacts_both_keys() {
        let sign_sk = near_crypto::SecretKey::from_seed(
            near_crypto::KeyType::ED25519,
            "redaction-test-sign-seed",
        );
        let sign_sk_base58 = sign_sk.to_string();
        let cipher_hex = "cf3df427dc1377914349b592cfff8deb4b9f8ab1cc4baa8e8e004b6502ac1ca0";
        let cipher_sk =
            mpc_keys::hpke::SecretKey::try_from_bytes(&hex::decode(cipher_hex).unwrap()).unwrap();
        let config = NetworkConfig { sign_sk, cipher_sk };

        let rendered = format!("{config:?}");
        assert_eq!(
            rendered.matches("<hidden>").count(),
            2,
            "expected two hidden markers in Debug output"
        );
        assert!(
            !rendered.contains(&sign_sk_base58),
            "secret key leaked in Debug output"
        );
        assert!(
            !rendered.contains(cipher_hex),
            "secret key leaked in Debug output"
        );
        assert!(
            !rendered.contains(&hex::encode(config.cipher_sk.to_bytes())),
            "secret key leaked in Debug output"
        );
        assert!(
            !rendered.contains("EwzBmU69EknuASWrCpvW2cAW86XtzPCNwJjCT8rNwMtb"),
            "secret key leaked in Debug output"
        );
    }

    /// Protocol timeouts, pinned: every node runs the same ones.
    #[test]
    fn timeouts_are_pinned() {
        assert_eq!(
            Timeouts::default(),
            Timeouts {
                message: Duration::from_secs(5 * 60),
                triple_generation: Duration::from_secs(10 * 60),
                presignature_generation: Duration::from_secs(45),
                signature_generation: Duration::from_secs(45),
            }
        );
    }

    #[test]
    fn test_update_returns_whether_protocol_changed() {
        let mut config = Config::default();

        // Same config as current => no change, no notification.
        assert!(!config.update(ProtocolConfig::default()));

        // An actual change => updated and notified.
        let mut changed = ProtocolConfig::default();
        changed.min_mine_presignatures += 1;
        assert!(config.update(changed.clone()));
        assert_eq!(
            config.protocol.min_mine_presignatures,
            changed.min_mine_presignatures
        );

        // The same value again => no change.
        assert!(!config.update(changed));
    }
}
