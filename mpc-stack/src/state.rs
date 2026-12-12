//! On-disk state for a running `mpc-stack` (`target/mpc-stack/state.json`).
//!
//! The file is written with owner-only (`0600`) permissions and replaced
//! atomically once the stack is ready. It is the contract between `up`,
//! `status`, and `down`; external tooling may also read it (for example
//! `mpc-stack status --json`).
//!
//! # Schema versioning
//!
//! [`STATE_FILE_VERSION`] versions the whole document. Within one version
//! the schema is additive-only: new fields must be optional
//! (`#[serde(default)]` or `Option`) so that a file written by one binary
//! still parses with another. Renaming or removing a field, changing a
//! field's type, or changing a field's meaning requires bumping
//! `STATE_FILE_VERSION`; [`read_state`] rejects unknown versions instead
//! of guessing.
//!
//! # No secrets
//!
//! No persisted field may carry a secret. The Ethereum RPC endpoint is
//! stored as a bare host (see [`EthereumState::rpc_host`]), and the CLI
//! sanitizes Solana/Midnight endpoint URLs before building the state
//! (userinfo, query, and fragment stripped; non-loopback hosts reduced
//! to their origin), because URLs routinely embed API keys.

use std::path::{Path, PathBuf};

use anyhow::{Context as _, bail, ensure};
use serde::{Deserialize, Serialize};
use sysinfo::{Pid, ProcessesToUpdate, System};

/// Version of the on-disk state schema in [`StackState::version`].
pub const STATE_FILE_VERSION: u32 = 1;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct NodeState {
    pub account_id: String,
    pub url: String,
    pub near_public_key: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct EthereumState {
    /// Host (with port, when present) of the RPC endpoint. The full URL is never
    /// persisted: RPC URLs routinely embed API keys in userinfo or the path
    /// (see `secret-management.md` rule 4).
    pub rpc_host: String,
    pub contract_address: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub deployer_address: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub chain_id: Option<u64>,
}

/// Persisted Solana endpoints. URLs are sanitized when the state is
/// built (see the module docs): no credentials, query, or fragment, and
/// non-loopback URLs keep only their `scheme://host:port` origin.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct SolanaState {
    pub rpc_url: String,
    pub ws_url: String,
    pub program_address: String,
}

/// Persisted Midnight endpoints. URLs are sanitized when the state is
/// built (see the module docs): no credentials, query, or fragment, and
/// non-loopback URLs keep only their `scheme://host:port` origin.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct MidnightState {
    pub node_url: String,
    pub indexer_url: String,
    pub indexer_ws_url: String,
    pub proof_server_url: String,
    pub central_address: String,
    pub responder_address: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub output_storage_url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub output_storage_bucket: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct StackState {
    pub version: u32,
    pub pid: u32,
    /// `sysinfo` start time (seconds since the Unix epoch) of the `pid` process,
    /// recorded so `status`/`down` never signal a different process that reused
    /// the pid after the harness exited. `0` for state files written before this
    /// field existed; those never verify as running.
    #[serde(default)]
    pub pid_start_time: u64,
    pub docker_network: String,
    pub root_public_key: String,
    pub near_rpc: String,
    pub mpc_contract_id: String,
    pub redis_url: String,
    pub nodes: Vec<NodeState>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ethereum: Option<EthereumState>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub solana: Option<SolanaState>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub midnight: Option<MidnightState>,
}

impl StackState {
    /// A not-yet-ready placeholder written (exclusively, via
    /// [`write_state_provisional`]) before the cluster spawns, so a second
    /// concurrent `up` fails immediately instead of racing the finished state.
    pub fn provisional() -> Self {
        Self {
            version: STATE_FILE_VERSION,
            pid: std::process::id(),
            pid_start_time: own_process_start_time().unwrap_or(0),
            docker_network: String::new(),
            root_public_key: String::new(),
            near_rpc: String::new(),
            mpc_contract_id: String::new(),
            redis_url: String::new(),
            nodes: Vec::new(),
            ethereum: None,
            solana: None,
            midnight: None,
        }
    }

    /// Whether the cluster finished spawning (the provisional placeholder has
    /// no nodes and no root public key).
    pub fn is_ready(&self) -> bool {
        !self.nodes.is_empty() && !self.root_public_key.is_empty()
    }
}

pub fn default_state_file() -> PathBuf {
    crate::execute::target_dir()
        .unwrap_or_else(std::env::temp_dir)
        .join("mpc-stack")
        .join("state.json")
}

/// Start time of the process `pid`, if it currently exists.
pub fn process_start_time(pid: u32) -> Option<u64> {
    let target = Pid::from_u32(pid);
    let mut system = System::new();
    system.refresh_processes(ProcessesToUpdate::Some(&[target]), true);
    system.process(target).map(|process| process.start_time())
}

/// Start time of this process.
pub fn own_process_start_time() -> Option<u64> {
    process_start_time(std::process::id())
}

pub fn is_pid_alive(pid: u32) -> bool {
    process_start_time(pid).is_some()
}

/// Whether `state` describes a live harness process: the pid exists and its
/// start time still matches the one recorded when the state was written, so a
/// pid reused by an unrelated process never verifies.
pub fn is_running_harness(state: &StackState) -> bool {
    state.pid_start_time != 0 && process_start_time(state.pid) == Some(state.pid_start_time)
}

/// Whether `state` names a live pid whose identity cannot be verified
/// because no start time was recorded (`pid_start_time == 0`: a legacy
/// state file, or sysinfo could not read the start time when the harness
/// wrote it). The pid might be the harness or an unrelated process that
/// reused it, so callers must neither signal it nor silently treat the
/// state as stale/dead; they refuse to proceed and leave the file in
/// place for a human to resolve.
pub fn is_unverifiable_harness(state: &StackState) -> bool {
    state.pid_start_time == 0 && is_pid_alive(state.pid)
}

/// Refuse to write state whose harness pid could not later be verified.
/// A `pid_start_time` of `0` (sysinfo unavailable) would make the live
/// pid unverifiable per [`is_unverifiable_harness`], blocking every later
/// `status`/`down`; failing the write here surfaces that immediately.
fn ensure_start_time_recorded(state: &StackState) -> anyhow::Result<()> {
    ensure!(
        state.pid_start_time != 0,
        "refusing to write state file: process start time for pid {} is unavailable, \
         so this harness could not be verified by status/down later",
        state.pid
    );
    Ok(())
}

/// Create `state` at `path` only if no state file exists yet. This is the
/// claim that makes a second concurrent `up` fail before it spawns anything.
pub fn write_state_provisional(path: &Path, state: &StackState) -> anyhow::Result<()> {
    ensure_start_time_recorded(state)?;
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("failed to create state directory {}", parent.display()))?;
    }
    let json = serde_json::to_string_pretty(state)?;
    create_private_file(path, &json).with_context(|| {
        format!(
            "failed to claim state file {} (is another mpc-stack running?)",
            path.display()
        )
    })?;
    Ok(())
}

pub fn write_state_atomic(path: &Path, state: &StackState) -> anyhow::Result<()> {
    ensure_start_time_recorded(state)?;
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("failed to create state directory {}", parent.display()))?;
    }
    // Unique per-process tmp name: concurrent writers must not share a tmp path.
    let tmp_path = path.with_extension(format!("json.tmp-{}", std::process::id()));
    let json = serde_json::to_string_pretty(state)?;
    let write_result = (|| -> anyhow::Result<()> {
        create_private_file(&tmp_path, &json)
            .with_context(|| {
                format!(
                    "failed to write temporary state file {}",
                    tmp_path.display()
                )
            })?
            .sync_all()
            .with_context(|| {
                format!("failed to sync temporary state file {}", tmp_path.display())
            })?;
        std::fs::rename(&tmp_path, path)
            .with_context(|| format!("failed to rename state file to {}", path.display()))?;
        sync_parent_dir(path);
        Ok(())
    })();
    if write_result.is_err() {
        let _ = std::fs::remove_file(&tmp_path);
    }
    write_result
}

/// Write `contents` to a new file with owner-only (`0600`) permissions on
/// Unix. `create_new` makes creation exclusive: an existing file (or a
/// pre-planted symlink) fails instead of being followed or truncated.
fn create_private_file(path: &Path, contents: &str) -> std::io::Result<std::fs::File> {
    use std::io::Write as _;

    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    let mut file = options.open(path)?;
    file.write_all(contents.as_bytes())?;
    Ok(file)
}

/// Best-effort fsync of the directory holding `path`, so the rename itself is
/// durable. Directory fsync is unsupported on some platforms; failure is fine.
fn sync_parent_dir(path: &Path) {
    let Some(parent) = path.parent() else {
        return;
    };
    if let Ok(dir) = std::fs::File::open(parent) {
        let _ = dir.sync_all();
    }
}

pub fn read_state(path: &Path) -> anyhow::Result<Option<StackState>> {
    match std::fs::read_to_string(path) {
        Ok(contents) => {
            let state: StackState = serde_json::from_str(&contents)
                .with_context(|| format!("failed to parse state file {}", path.display()))?;
            if state.version != STATE_FILE_VERSION {
                bail!(
                    "unsupported state file version {} at {} (expected {}); \
                     remove the stale file or upgrade mpc-stack",
                    state.version,
                    path.display(),
                    STATE_FILE_VERSION
                );
            }
            Ok(Some(state))
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(err).with_context(|| format!("failed to read {}", path.display())),
    }
}

pub fn remove_state(path: &Path) {
    if let Err(err) = std::fs::remove_file(path)
        && err.kind() != std::io::ErrorKind::NotFound
    {
        tracing::warn!(path = %path.display(), error = %err, "failed to remove state file");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_state() -> StackState {
        StackState {
            version: STATE_FILE_VERSION,
            pid: std::process::id(),
            pid_start_time: own_process_start_time().unwrap_or(0),
            docker_network: "mpc_it_test".to_string(),
            root_public_key: "secp256k1:abc".to_string(),
            near_rpc: "http://127.0.0.1:3030".to_string(),
            mpc_contract_id: "mpc.test.near".to_string(),
            redis_url: "redis://127.0.0.1:6379".to_string(),
            nodes: vec![NodeState {
                account_id: "node0.test.near".to_string(),
                url: "http://127.0.0.1:3000".to_string(),
                near_public_key: "ed25519:xyz".to_string(),
            }],
            ethereum: Some(EthereumState {
                rpc_host: "127.0.0.1:8545".to_string(),
                contract_address: "0x1234".to_string(),
                deployer_address: Some("0x5678".to_string()),
                chain_id: Some(31337),
            }),
            solana: None,
            midnight: None,
        }
    }

    #[test]
    fn state_round_trips_and_cleans_up() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("nested").join("state.json");

        assert!(read_state(&path).unwrap().is_none());

        let state = sample_state();
        write_state_atomic(&path, &state).unwrap();
        assert_eq!(read_state(&path).unwrap().as_ref(), Some(&state));
        assert!(is_pid_alive(std::process::id()));
        assert!(is_running_harness(&state));

        remove_state(&path);
        assert!(read_state(&path).unwrap().is_none());
    }

    #[test]
    fn serialized_state_locks_camel_case_keys_and_carries_no_secrets() {
        let json = serde_json::to_string(&sample_state()).unwrap();

        // Golden wire format: renaming a field must fail this test, not
        // silently break `status`/`down` against an existing state file.
        for key in [
            "\"version\"",
            "\"pid\"",
            "\"pidStartTime\"",
            "\"dockerNetwork\"",
            "\"rootPublicKey\"",
            "\"nearRpc\"",
            "\"mpcContractId\"",
            "\"redisUrl\"",
            "\"nodes\"",
            "\"accountId\"",
            "\"nearPublicKey\"",
            "\"rpcHost\"",
            "\"contractAddress\"",
            "\"deployerAddress\"",
            "\"chainId\"",
        ] {
            assert!(json.contains(key), "missing key {key} in {json}");
        }
        assert!(
            !json.contains("rpcUrl"),
            "full RPC URL must not persist: {json}"
        );
        for forbidden in ["secret", "accountSk", "privateKey", "password"] {
            assert!(
                !json.contains(forbidden),
                "secret field {forbidden} in {json}"
            );
        }
    }

    #[test]
    fn provisional_state_is_not_ready_and_claims_exclusively() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state.json");

        let provisional = StackState::provisional();
        assert!(!provisional.is_ready());
        assert!(sample_state().is_ready());

        write_state_provisional(&path, &provisional).unwrap();
        // A second claim (a concurrent `up`) must fail, not overwrite.
        assert!(write_state_provisional(&path, &provisional).is_err());
    }

    #[test]
    fn read_state_rejects_unknown_version() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state.json");
        let mut future = sample_state();
        future.version = 999;
        std::fs::write(&path, serde_json::to_string(&future).unwrap()).unwrap();
        let err = read_state(&path).unwrap_err();
        assert!(
            format!("{err:#}").contains("unsupported state file version 999"),
            "{err:#}"
        );
    }

    #[test]
    fn pid_reuse_does_not_verify_as_running() {
        let mut state = sample_state();
        state.pid_start_time = own_process_start_time().unwrap_or(0) + 1;
        assert!(!is_running_harness(&state));
    }

    #[test]
    fn write_refuses_zero_start_time_and_creates_no_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state.json");
        let mut state = sample_state();
        state.pid_start_time = 0;

        let err = write_state_atomic(&path, &state).unwrap_err();
        assert!(format!("{err:#}").contains("process start time"), "{err:#}");
        assert!(!path.exists(), "refused write must not create the file");

        let err = write_state_provisional(&path, &state).unwrap_err();
        assert!(format!("{err:#}").contains("process start time"), "{err:#}");
        assert!(!path.exists(), "refused provisional write created a file");
    }

    #[test]
    fn legacy_state_without_pid_start_time_parses_but_is_unverifiable() {
        // A v1 file written before `pidStartTime` existed: required fields
        // only, every optional section absent.
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state.json");
        let legacy = format!(
            r#"{{"version":1,"pid":{},"dockerNetwork":"mpc_it_test","rootPublicKey":"secp256k1:abc","nearRpc":"http://127.0.0.1:3030","mpcContractId":"mpc.test.near","redisUrl":"redis://127.0.0.1:6379","nodes":[{{"accountId":"node0.test.near","url":"http://127.0.0.1:3000","nearPublicKey":"ed25519:xyz"}}]}}"#,
            std::process::id()
        );
        std::fs::write(&path, legacy).unwrap();

        let parsed = read_state(&path).unwrap().expect("legacy state parses");
        assert_eq!(parsed.pid_start_time, 0);
        assert!(parsed.is_ready());
        assert!(parsed.ethereum.is_none());
        assert!(parsed.solana.is_none());
        assert!(parsed.midnight.is_none());
        // The pid is this (live) test process, but with no recorded start
        // time it can neither verify as the harness nor be ruled out.
        assert!(!is_running_harness(&parsed));
        assert!(is_unverifiable_harness(&parsed));
    }
}
