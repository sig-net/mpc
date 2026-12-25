use anyhow::Context;
use mpc_contract::primitives::View;
use mpc_primitives::CheckpointDigest;
use near_primitives::serialize::{from_base64, to_base64};
use near_workspaces::AccountId;
use serde::Deserialize;
use serde_json::json;
use signet_primitives::Chain;
use std::collections::HashMap;

const TESTNET_RPC_URL: &str = "https://rpc.testnet.near.org";
const MAINNET_RPC_URL: &str = "https://rpc.mainnet.near.org";
const VIEW_STATE_PAGE_SIZE: u64 = 1000;

#[path = "support/sandbox.rs"]
mod sandbox;
use sandbox::{SANDBOX_VERSION, contract_file_path};

#[derive(Deserialize)]
struct ViewStateResponse {
    result: Option<ViewStateResult>,
    error: Option<serde_json::Value>,
}

#[derive(Deserialize)]
struct ViewStateResult {
    values: Vec<StateValue>,
    last_key: Option<String>,
}

#[derive(Deserialize)]
struct StateValue {
    key: String,
    value: String,
}

async fn view_state(
    rpc_url: &str,
    contract_id: &AccountId,
) -> anyhow::Result<HashMap<Vec<u8>, Vec<u8>>> {
    let client = reqwest::Client::new();
    let mut state = HashMap::new();
    let mut after_key: Option<String> = None;

    loop {
        let params = json!({
            "jsonrpc": "2.0",
            "id": "network-migration-test",
            "method": "query",
            "params": {
                "request_type": "view_state",
                "finality": "final",
                "account_id": contract_id,
                "prefix_base64": "",
                "limit": VIEW_STATE_PAGE_SIZE,
                "after_key_base64": after_key,
            }
        });

        let response = client
            .post(rpc_url)
            .json(&params)
            .send()
            .await?
            .error_for_status()?
            .json::<ViewStateResponse>()
            .await?;

        if let Some(error) = response.error {
            anyhow::bail!("view_state failed for {contract_id}: {error}");
        }

        let result = response
            .result
            .with_context(|| format!("view_state returned no result for {contract_id}"))?;
        for entry in result.values {
            state.insert(from_base64(&entry.key)?, from_base64(&entry.value)?);
        }

        match result.last_key {
            Some(last_key) => after_key = Some(last_key),
            None => break,
        }
    }

    Ok(state)
}

/// `read([Checkpoints])` of the contract at `contract_id`. Returned as JSON
/// rather than [`View`] so a chain missing from this crate's `Chain` does not
/// fail the parse.
async fn deployed_checkpoints(
    rpc_url: &str,
    contract_id: &AccountId,
) -> anyhow::Result<serde_json::Value> {
    let params = json!({
        "jsonrpc": "2.0",
        "id": "network-migration-test",
        "method": "query",
        "params": {
            "request_type": "call_function",
            "finality": "final",
            "account_id": contract_id,
            "method_name": "read",
            "args_base64": to_base64(br#"{"reads":["Checkpoints"]}"#),
        }
    });
    let response: serde_json::Value = reqwest::Client::new()
        .post(rpc_url)
        .json(&params)
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    if let Some(error) = response.get("error") {
        anyhow::bail!("read failed for {contract_id}: {error}");
    }
    let output: Vec<u8> = serde_json::from_value(response["result"]["result"].clone())?;
    let views: serde_json::Value = serde_json::from_slice(&output)?;
    let checkpoints = views[0]["Checkpoints"].clone();
    anyhow::ensure!(
        checkpoints.is_object(),
        "read returned no Checkpoints view for {contract_id}"
    );
    Ok(checkpoints)
}

/// Checkpoints only advance, so equal reads bracketing the state fetch prove the
/// snapshot matches them; a chain settling in between would read as drift.
async fn stable_snapshot(
    rpc_url: &str,
    contract_id: &AccountId,
) -> anyhow::Result<(HashMap<Vec<u8>, Vec<u8>>, serde_json::Value)> {
    for _ in 0..3 {
        let before = deployed_checkpoints(rpc_url, contract_id).await?;
        let state = view_state(rpc_url, contract_id).await?;
        if before == deployed_checkpoints(rpc_url, contract_id).await? {
            return Ok((state, before));
        }
    }
    anyhow::bail!("checkpoints of {contract_id} kept advancing; no stable snapshot")
}

/// Every chain must come out on the checkpoint it went in with: none lost, none
/// handed another chain's entry.
fn assert_checkpoints_survive(
    deployed: &serde_json::Value,
    migrated: &HashMap<Chain, CheckpointDigest>,
    contract_id: &AccountId,
) {
    for chain in Chain::iter() {
        match (deployed.get(chain.as_str()), migrated.get(&chain)) {
            (Some(deployed), Some(migrated)) => assert_eq!(
                serde_json::to_value(migrated).expect("checkpoint serializes"),
                *deployed,
                "{contract_id}: {chain} checkpoint changed across migration"
            ),
            (Some(_), None) => panic!("{contract_id}: {chain} lost its checkpoint"),
            (None, Some(_)) => {
                panic!("{contract_id}: migrated {chain} checkpoint has no deployed counterpart")
            }
            (None, None) => {}
        }
    }
}

async fn assert_migration(
    rpc_url: &str,
    source_contract_id: AccountId,
    wasm: &[u8],
) -> anyhow::Result<()> {
    let (state, deployed) = stable_snapshot(rpc_url, &source_contract_id).await?;
    assert!(
        state.contains_key(b"STATE".as_slice()),
        "{source_contract_id} has no STATE entry"
    );

    let sandbox = near_workspaces::sandbox_with_version(SANDBOX_VERSION).await?;
    let contract = sandbox.dev_deploy(wasm).await?;
    sandbox
        .patch(contract.id())
        .states(
            state
                .iter()
                .map(|(key, value)| (key.as_slice(), value.as_slice())),
        )
        .transact()
        .await?;

    let migration = contract
        .call("migrate")
        .max_gas()
        .transact()
        .await
        .with_context(|| format!("migrate {source_contract_id}"))?;
    assert!(
        migration.is_success(),
        "migration failed for {source_contract_id}: {migration:?}"
    );

    let views: Vec<View> = contract
        .view("read")
        .args_json(json!({ "reads": ["Checkpoints"] }))
        .await?
        .json()?;
    let Some(View::Checkpoints(migrated)) = views.into_iter().next() else {
        anyhow::bail!("migrated {source_contract_id} returned no Checkpoints view");
    };
    assert_checkpoints_survive(&deployed, &migrated, &source_contract_id);

    Ok(())
}

// Each test migrates a live contract's state. Ignored: CI runs them per target branch.
// Locally: `cargo test -p mpc-contract --test network_migration -- --ignored`.

#[tokio::test]
#[ignore = "run conditionally by CI, see test-unit.yml"]
async fn test_migrate_dev_state() -> anyhow::Result<()> {
    let wasm = std::fs::read(contract_file_path())?;
    assert_migration(TESTNET_RPC_URL, "dev.sig-net.testnet".parse()?, &wasm).await
}

#[tokio::test]
#[ignore = "run conditionally by CI, see test-unit.yml"]
async fn test_migrate_testnet_state() -> anyhow::Result<()> {
    let wasm = std::fs::read(contract_file_path())?;
    assert_migration(TESTNET_RPC_URL, "v1.sig-net.testnet".parse()?, &wasm).await
}

#[tokio::test]
#[ignore = "run conditionally by CI, see test-unit.yml"]
async fn test_migrate_mainnet_state() -> anyhow::Result<()> {
    let wasm = std::fs::read(contract_file_path())?;
    assert_migration(MAINNET_RPC_URL, "v1.sig-net.near".parse()?, &wasm).await
}
