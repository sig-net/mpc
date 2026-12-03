use std::path::{Path, PathBuf};

use anyhow::Context as _;
use serde::{Deserialize, Serialize};
use sysinfo::{Pid, ProcessesToUpdate, System};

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
    pub rpc_url: String,
    pub contract_address: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub deployer_address: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub chain_id: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct SolanaState {
    pub rpc_url: String,
    pub ws_url: String,
    pub program_address: String,
}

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

pub fn default_state_file() -> PathBuf {
    crate::execute::target_dir()
        .unwrap_or_else(std::env::temp_dir)
        .join("mpc-stack")
        .join("state.json")
}

pub fn write_state_atomic(path: &Path, state: &StackState) -> anyhow::Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("failed to create state directory {}", parent.display()))?;
    }
    let tmp_path = path.with_extension("json.tmp");
    let json = serde_json::to_string_pretty(state)?;
    std::fs::write(&tmp_path, json).with_context(|| {
        format!(
            "failed to write temporary state file {}",
            tmp_path.display()
        )
    })?;
    std::fs::rename(&tmp_path, path)
        .with_context(|| format!("failed to rename state file to {}", path.display()))?;
    Ok(())
}

pub fn read_state(path: &Path) -> anyhow::Result<Option<StackState>> {
    match std::fs::read_to_string(path) {
        Ok(contents) => {
            let state = serde_json::from_str(&contents)
                .with_context(|| format!("failed to parse state file {}", path.display()))?;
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

pub fn is_pid_alive(pid: u32) -> bool {
    let target = Pid::from_u32(pid);
    let mut system = System::new();
    system.refresh_processes(ProcessesToUpdate::Some(&[target]), true);
    system.process(target).is_some()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn state_round_trips_and_cleans_up() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("nested").join("state.json");

        assert!(read_state(&path).unwrap().is_none());

        let state = StackState {
            version: STATE_FILE_VERSION,
            pid: std::process::id(),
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
                rpc_url: "http://127.0.0.1:8545".to_string(),
                contract_address: "0x1234".to_string(),
                deployer_address: Some("0x5678".to_string()),
                chain_id: Some(31337),
            }),
            solana: None,
            midnight: None,
        };

        write_state_atomic(&path, &state).unwrap();
        assert_eq!(read_state(&path).unwrap().as_ref(), Some(&state));
        assert!(is_pid_alive(std::process::id()));

        remove_state(&path);
        assert!(read_state(&path).unwrap().is_none());
    }
}
