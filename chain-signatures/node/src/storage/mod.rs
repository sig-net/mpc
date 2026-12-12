pub(crate) mod cbor;
pub mod checkpoint_storage;
pub mod keystore;
pub mod midnight_dust_storage;
pub mod presignature_storage;
pub mod protocol_storage;
pub mod triple_storage;

use cait_sith::protocol::Participant;
pub use checkpoint_storage::CheckpointStorage;
pub use presignature_storage::PresignatureStorage;
pub use protocol_storage::{Initializing, Ready, StorageError};
use secrecy::SecretString;
#[cfg(feature = "test-feature")]
use std::path::PathBuf;
pub use triple_storage::TripleStorage;
use url::Url;

// Can be used to "clear" redis storage in case of a breaking change
pub const STORAGE_VERSION: &str = "v12";
pub const ARTIFACT_STORAGE_VERSION: &str = "v13";

// Compile-time guard (secret-management rules 2 and 5): this carries the
// Redis URL with its embedded password.
static_assertions::assert_not_impl_any!(Options: std::fmt::Display, serde::Serialize);

/// Configures storage. Production nodes keep the key share in GCP Secret
/// Manager; test builds may use a file instead.
#[derive(Debug, Clone, clap::Parser)]
#[group(id = "storage_options")]
#[command(group(clap::ArgGroup::new("sk_share").required(true)))]
pub struct Options {
    /// GCP project of the Secret Manager holding the key share.
    #[arg(long, env("MPC_GCP_PROJECT_ID"))]
    pub gcp_project_id: Option<String>,
    /// Keep the key share in GCP Secret Manager under this secret id.
    #[arg(
        long,
        env("MPC_SK_SHARE_SECRET_ID"),
        group = "sk_share",
        requires = "gcp_project_id"
    )]
    pub sk_share_secret_id: Option<String>,
    /// Keep the key share in a file at this path, suffixed with the account id.
    #[cfg(feature = "test-feature")]
    #[arg(long, env("MPC_SK_SHARE_LOCAL_PATH"), group = "sk_share")]
    pub sk_share_local_path: Option<PathBuf>,
    /// The URL may carry a password, so it is carried as a [`SecretString`]
    /// and only exposed where the pool is built. Redis holds triples,
    /// presignatures, checkpoints and the Midnight wallet's DUST checkpoint.
    #[arg(
        long,
        env("MPC_REDIS_URL"),
        hide_env_values = true,
        value_parser = parse_redis_url
    )]
    pub redis_url: SecretString,
}

/// Fail at the CLI boundary so a bad MPC_REDIS_URL is named in the error and
/// the node does not start up before rejecting it. The value may contain a
/// password, so return it as a `SecretString` and keep the message constant.
fn parse_redis_url(value: &str) -> Result<SecretString, String> {
    Url::parse(value)
        .map(|_| value.to_owned().into())
        .map_err(|_| "invalid MPC_REDIS_URL: not a valid URL".to_owned())
}

fn owner_key(base: &str, owner: Participant) -> String {
    format!("{base}:p{}", Into::<u32>::into(owner))
}

#[cfg(test)]
mod tests {
    use super::{Options, parse_redis_url};
    use clap::Parser as _;
    use secrecy::ExposeSecret as _;
    use std::error::Error as _;

    fn parse(extra: &[&str]) -> Result<Options, clap::Error> {
        Options::try_parse_from(
            ["test", "--redis-url", "redis://localhost"]
                .into_iter()
                .chain(extra.iter().copied()),
        )
    }

    #[test]
    fn redis_url_is_validated_at_the_cli_boundary() {
        let options = parse(&["--sk-share-secret-id", "s", "--gcp-project-id", "p"]).unwrap();
        assert_eq!(options.redis_url.expose_secret(), "redis://localhost");

        let error = Options::try_parse_from([
            "test",
            "--redis-url",
            "not-a-url",
            "--sk-share-secret-id",
            "s",
            "--gcp-project-id",
            "p",
        ])
        .unwrap_err();
        let message = error.to_string();
        assert!(
            message.contains("MPC_REDIS_URL"),
            "unexpected URL error: {message}"
        );
        assert!(
            !error.source().unwrap().to_string().contains("not-a-url"),
            "the URL may carry a password, so validation must not echo it"
        );
        assert_eq!(
            parse_redis_url("not-a-url").unwrap_err(),
            "invalid MPC_REDIS_URL: not a valid URL"
        );
    }

    /// `Debug` must render `[REDACTED]` for the Redis URL and never the
    /// embedded password in raw, hex, base58 or base64 form.
    #[test]
    fn debug_redacts_the_redis_password() {
        let options = Options::try_parse_from([
            "test",
            "--redis-url",
            "redis://user:REDIS_RPC_SENTINEL@localhost",
            "--sk-share-secret-id",
            "s",
            "--gcp-project-id",
            "p",
        ])
        .expect("valid options");

        let rendered = format!("{options:?}");
        assert!(
            rendered.contains("[REDACTED]"),
            "expected redaction marker in Debug output"
        );
        assert!(
            !rendered.contains("REDIS_RPC_SENTINEL"),
            "redis password leaked in Debug output"
        );
        assert!(
            !rendered.contains("52454449535f5250435f53454e54494e454c"),
            "redis password leaked as hex"
        );
        assert!(
            !rendered.contains("4Qv7ANsBB9EaPK4R3JzCGpoNj"),
            "redis password leaked as base58"
        );
        assert!(
            !rendered.contains("UkVESVNfUlBDX1NFTlRJTkVM"),
            "redis password leaked as base64"
        );
    }

    #[test]
    fn secret_manager_needs_its_project() {
        assert!(parse(&[]).is_err(), "a store must be chosen");
        assert!(
            parse(&["--sk-share-secret-id", "s"]).is_err(),
            "Secret Manager needs a project"
        );
        assert!(parse(&["--sk-share-secret-id", "s", "--gcp-project-id", "p"]).is_ok());
    }

    /// The file store is a test aid: a release build has no flag for it.
    #[cfg(not(feature = "test-feature"))]
    #[test]
    fn release_builds_reject_the_file_store() {
        let err = parse(&["--sk-share-local-path", "/tmp/share"]).unwrap_err();
        assert_eq!(err.kind(), clap::error::ErrorKind::UnknownArgument);
    }

    #[cfg(feature = "test-feature")]
    #[test]
    fn test_builds_accept_one_file_store() {
        assert!(parse(&["--sk-share-local-path", "/tmp/share"]).is_ok());
        assert!(
            parse(&[
                "--sk-share-secret-id",
                "s",
                "--gcp-project-id",
                "p",
                "--sk-share-local-path",
                "/tmp/share",
            ])
            .is_err(),
            "two stores are rejected"
        );
    }
}
