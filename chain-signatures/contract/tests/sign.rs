pub mod common;
use common::{
    candidates, create_response, init, init_env, sign_and_validate, wait_for_pending_requests,
};

use mpc_contract::errors;
use mpc_contract::primitives::{CandidateInfo, Read, SignRequest, View};
use mpc_primitives::{CheckpointDigest, CheckpointWithResets};
use near_workspaces::types::{AccountId, NearToken};
use signet_primitives::{Chain, LATEST_MPC_KEY_VERSION, Signature};

use std::collections::HashMap;

#[tokio::test]
async fn test_contract_sign_request() -> anyhow::Result<()> {
    let (_, contract, _, sk) = init_env().await;
    let predecessor_id = contract.id();
    let path = "test";

    let messages = [
        "hello world",
        "hello world!",
        "hello world!!",
        "hello world!!!",
        "hello world!!!!",
    ];

    for msg in messages {
        println!("submitting: {msg}");
        let (payload_hash, respond_req, respond_resp) =
            create_response(predecessor_id, msg, path, &sk).await;
        let request = SignRequest {
            payload: payload_hash,
            path: path.into(),
            key_version: LATEST_MPC_KEY_VERSION,
        };

        sign_and_validate(&request, Some((&respond_req, &respond_resp)), &contract).await?;
    }

    // check duplicate requests can also be signed:
    let duplicate_msg = "welp";
    let (payload_hash, respond_req, respond_resp) =
        create_response(predecessor_id, duplicate_msg, path, &sk).await;
    let request = SignRequest {
        payload: payload_hash,
        path: path.into(),
        key_version: LATEST_MPC_KEY_VERSION,
    };
    sign_and_validate(&request, Some((&respond_req, &respond_resp)), &contract).await?;
    sign_and_validate(&request, Some((&respond_req, &respond_resp)), &contract).await?;

    // Check that a sign with no response from MPC network properly errors out:
    let err = sign_and_validate(&request, None, &contract)
        .await
        .expect_err("should have failed with timeout");
    assert!(
        err.to_string()
            .contains(&errors::SignError::Timeout.to_string())
    );

    Ok(())
}

#[tokio::test]
async fn test_contract_sign_success_refund() -> anyhow::Result<()> {
    let (worker, contract, _, sk) = init_env().await;
    let alice = worker.dev_create_account().await?;
    let balance = alice.view_account().await?.balance;
    let contract_balance = contract.view_account().await?.balance;
    let path = "test";

    let msg = "hello world!";
    println!("submitting: {msg}");
    let (payload_hash, sign_id, respond_resp) = create_response(alice.id(), msg, path, &sk).await;
    let request = SignRequest {
        payload: payload_hash,
        path: path.into(),
        key_version: LATEST_MPC_KEY_VERSION,
    };

    let status = alice
        .call(contract.id(), "sign")
        .args_json(serde_json::json!({
            "request": request,
        }))
        .deposit(NearToken::from_near(1))
        .max_gas()
        .transact_async()
        .await?;
    dbg!(&status);
    wait_for_pending_requests(&contract, 1).await?;

    // Call `respond` as if we are the MPC network itself.
    let respond = contract
        .call("respond")
        .args_json(serde_json::json!({
            "sign_id": sign_id,
            "signature": respond_resp
        }))
        .max_gas()
        .transact()
        .await?;
    dbg!(&respond);

    let execution = status.await?;
    dbg!(&execution);

    let execution = execution.into_result()?;

    // Finally wait the result:
    let returned_resp: Signature = execution.json()?;
    assert_eq!(
        returned_resp, respond_resp,
        "Returned signature request does not match"
    );

    let new_balance = alice.view_account().await?.balance;
    let new_contract_balance = contract.view_account().await?.balance;
    assert!(
        balance.as_millinear() - new_balance.as_millinear() < 50,
        "refund should happen"
    );
    println!(
        "{} {} {} {}",
        balance.as_millinear(),
        new_balance.as_millinear(),
        contract_balance.as_millinear(),
        new_contract_balance.as_millinear(),
    );
    assert!(
        contract_balance.as_millinear() - new_contract_balance.as_millinear() < 20,
        "respond should take less than 0.02 NEAR"
    );

    Ok(())
}

#[tokio::test]
async fn test_contract_sign_fail_refund() -> anyhow::Result<()> {
    let (worker, contract, _, sk) = init_env().await;
    let alice = worker.dev_create_account().await?;
    let balance = alice.view_account().await?.balance;
    let contract_balance = contract.view_account().await?.balance;
    let path = "test";

    let msg = "hello world!";
    println!("submitting: {msg}");
    let (payload_hash, _, _) = create_response(alice.id(), msg, path, &sk).await;
    let request = SignRequest {
        payload: payload_hash,
        path: path.into(),
        key_version: LATEST_MPC_KEY_VERSION,
    };

    let status = alice
        .call(contract.id(), "sign")
        .args_json(serde_json::json!({
            "request": request,
        }))
        .deposit(NearToken::from_near(1))
        .max_gas()
        .transact_async()
        .await?;
    dbg!(&status);

    // we do not respond, sign will fail due to timeout
    let execution = status.await;
    dbg!(&execution);
    let err = execution
        .unwrap()
        .into_result()
        .expect_err("should have failed with timeout");
    assert!(
        err.to_string()
            .contains(&errors::SignError::Timeout.to_string())
    );

    let new_balance = alice.view_account().await?.balance;
    let new_contract_balance = contract.view_account().await?.balance;
    println!(
        "{} {} {} {}",
        balance.as_millinear(),
        new_balance.as_millinear(),
        contract_balance.as_yoctonear(),
        new_contract_balance.as_yoctonear(),
    );
    assert!(
        balance.as_millinear() - new_balance.as_millinear() < 50,
        "refund should happen"
    );
    assert!(
        contract_balance.as_millinear() - new_contract_balance.as_millinear() <= 1,
        "refund transfer should take less than 0.001 NEAR"
    );

    Ok(())
}

#[tokio::test]
async fn test_contract_sign_request_deposits() -> anyhow::Result<()> {
    let (_, contract, _, sk) = init_env().await;
    let predecessor_id = contract.id();
    let path = "testing-no-deposit";

    // Try to sign with no deposit, should fail.
    let msg = "without-deposit";
    let (payload_hash, sign_id, signature) = create_response(predecessor_id, msg, path, &sk).await;
    let request = SignRequest {
        payload: payload_hash,
        path: path.into(),
        key_version: LATEST_MPC_KEY_VERSION,
    };

    let status = contract
        .call("sign")
        .args_json(serde_json::json!({
            "request": request,
        }))
        .max_gas()
        .transact_async()
        .await?;
    dbg!(&status);

    // Responding to the request should fail with missing request because the deposit is too low,
    // so the request should have never made it into the request queue and subsequently the MPC network.
    let respond = contract
        .call("respond")
        .args_json(serde_json::json!({
            "sign_id": sign_id,
            "signature": signature
        }))
        .max_gas()
        .transact()
        .await?;
    dbg!(&respond);
    assert!(
        respond
            .into_result()
            .unwrap_err()
            .to_string()
            .contains(&errors::InvalidParameters::RequestNotFound.to_string())
    );

    let execution = status.await?;
    dbg!(&execution);
    assert!(
        execution
            .into_result()
            .unwrap_err()
            .to_string()
            .contains(&errors::InvalidParameters::InsufficientDeposit.to_string())
    );

    Ok(())
}

#[tokio::test]
async fn test_contract_initialization() -> anyhow::Result<()> {
    let (_, contract) = init().await;
    let valid_candidates = candidates(None);

    // Empty candidates should fail.
    let candidates: HashMap<AccountId, CandidateInfo> = HashMap::new();
    let result = contract
        .call("init")
        .args_json(serde_json::json!({
            "threshold": 2,
            "candidates": candidates
        }))
        .transact()
        .await?;
    assert!(
        result.is_failure(),
        "initializing with zero candidates or less than threshold candidates should fail"
    );

    let result = contract
        .call("init")
        .args_json(serde_json::json!({
            "threshold": 2,
            "candidates": valid_candidates,
        }))
        .transact()
        .await?;
    assert!(
        result.is_success(),
        "initializing with valid candidates should succeed"
    );

    // Reinitializing after the first successful initialization should fail.
    let result = contract
        .call("init")
        .args_json(serde_json::json!({
            "threshold": 2,
            "candidates": valid_candidates,
        }))
        .transact()
        .await?;
    assert!(
        result.is_failure(),
        "initializing with valid candidates again should fail"
    );

    Ok(())
}

#[tokio::test]
async fn test_contract_respond_rogue_signature() -> anyhow::Result<()> {
    let (_, contract, _, sk) = init_env().await;
    let predecessor_id = contract.id();
    let path = "test";
    let msg = "hello world";

    let (payload_hash, sign_id, _valid_resp) =
        create_response(predecessor_id, msg, path, &sk).await;
    let request = SignRequest {
        payload: payload_hash,
        path: path.into(),
        key_version: LATEST_MPC_KEY_VERSION,
    };

    // Submit a sign request
    let _ = contract
        .call("sign")
        .args_json(serde_json::json!({ "request": request }))
        .deposit(NearToken::from_yoctonear(1))
        .max_gas()
        .transact_async()
        .await?;
    wait_for_pending_requests(&contract, 1).await?;

    // Respond with a bogus signature (zeroed big_r and s)
    let rogue_signature = Signature {
        big_r: k256::AffinePoint::IDENTITY,
        s: k256::Scalar::ZERO,
        recovery_id: 0,
    };
    let respond = contract
        .call("respond")
        .args_json(serde_json::json!({
            "sign_id": sign_id,
            "signature": rogue_signature,
        }))
        .max_gas()
        .transact()
        .await?;
    let failure = respond
        .into_result()
        .expect_err("rogue signature should be rejected");
    assert!(
        failure
            .to_string()
            .contains(&errors::RespondError::InvalidSignature.to_string()),
        "expected InvalidSignature error, got: {failure}",
    );

    Ok(())
}

#[tokio::test]
async fn test_checkpoint_voting() -> anyhow::Result<()> {
    let (worker, contract, accounts, _) = init_env().await;
    let checkpoint = CheckpointDigest::new(Chain::Solana, 120, [7u8; 32]);

    let first_vote = accounts[0]
        .call(contract.id(), "vote_checkpoint")
        .args_json(serde_json::json!({ "checkpoint": checkpoint }))
        .max_gas()
        .transact()
        .await?;
    assert!(first_vote.is_success());
    assert!(!first_vote.json::<bool>()?);

    let duplicate_vote = accounts[0]
        .call(contract.id(), "vote_checkpoint")
        .args_json(serde_json::json!({ "checkpoint": checkpoint }))
        .max_gas()
        .transact()
        .await?;
    assert!(duplicate_vote.is_success());
    assert!(!duplicate_vote.json::<bool>()?);

    let second_vote = accounts[1]
        .call(contract.id(), "vote_checkpoint")
        .args_json(serde_json::json!({ "checkpoint": checkpoint }))
        .max_gas()
        .transact()
        .await?;
    assert!(second_vote.is_success());
    assert!(second_vote.json::<bool>()?);

    let views: Vec<View> = contract
        .view("read")
        .args_json(serde_json::json!({ "reads": [Read::Checkpoints] }))
        .await?
        .json()?;
    let checkpoints: HashMap<Chain, CheckpointWithResets> = views
        .into_iter()
        .find_map(|view| match view {
            View::Checkpoints(checkpoints) => Some(checkpoints),
            _ => None,
        })
        .expect("read should return a Checkpoints view");
    assert_eq!(
        checkpoints.get(&Chain::Solana),
        Some(&CheckpointWithResets::new(0, checkpoint))
    );

    let latest: Option<CheckpointDigest> = contract
        .view("latest_checkpoint")
        .args_json(serde_json::json!({ "chain": Chain::Solana }))
        .await?
        .json()?;
    assert_eq!(latest, Some(checkpoint));

    // Verify that every returned checkpoint matches its map key and carries
    // the correct chain based on the checkpoint digest.
    for (chain, cp) in &checkpoints {
        assert_eq!(
            *chain, cp.checkpoint.chain,
            "contract returned chain must match checkpoint digest's chain"
        );
    }

    // Vote for a checkpoint on a different chain (Ethereum) to verify multi-chain storage.
    let eth_checkpoint = CheckpointDigest::new(Chain::Ethereum, 50, [0xee; 32]);
    for account in &accounts[0..2] {
        let vote = account
            .call(contract.id(), "vote_checkpoint")
            .args_json(serde_json::json!({ "checkpoint": eth_checkpoint }))
            .max_gas()
            .transact()
            .await?;
        assert!(vote.is_success());
    }

    let views: Vec<View> = contract
        .view("read")
        .args_json(serde_json::json!({ "reads": [Read::Checkpoints] }))
        .await?
        .json()?;
    let checkpoints: HashMap<Chain, CheckpointWithResets> = views
        .into_iter()
        .find_map(|view| match view {
            View::Checkpoints(checkpoints) => Some(checkpoints),
            _ => None,
        })
        .expect("read should return a Checkpoints view");
    assert_eq!(
        checkpoints.get(&Chain::Solana),
        Some(&CheckpointWithResets::new(0, checkpoint))
    );
    assert_eq!(
        checkpoints.get(&Chain::Ethereum),
        Some(&CheckpointWithResets::new(0, eth_checkpoint))
    );
    for (chain, cp) in &checkpoints {
        assert_eq!(
            *chain, cp.checkpoint.chain,
            "contract returned chain must match checkpoint digest's chain"
        );
    }

    let latest_sol: Option<CheckpointDigest> = contract
        .view("latest_checkpoint")
        .args_json(serde_json::json!({ "chain": Chain::Solana }))
        .await?
        .json()?;
    assert_eq!(latest_sol, Some(checkpoint));
    assert_eq!(latest_sol.unwrap().chain, Chain::Solana);

    let latest_eth: Option<CheckpointDigest> = contract
        .view("latest_checkpoint")
        .args_json(serde_json::json!({ "chain": Chain::Ethereum }))
        .await?
        .json()?;
    assert_eq!(latest_eth, Some(eth_checkpoint));
    assert_eq!(latest_eth.unwrap().chain, Chain::Ethereum);

    let latest_unvoted: Option<CheckpointDigest> = contract
        .view("latest_checkpoint")
        .args_json(serde_json::json!({ "chain": Chain::Bitcoin }))
        .await?
        .json()?;
    assert_eq!(latest_unvoted, None);

    let competing_a = CheckpointDigest::new(Chain::Solana, 240, [1u8; 32]);
    let competing_b = CheckpointDigest::new(Chain::Solana, 240, [2u8; 32]);
    let first_competing_vote = accounts[0]
        .call(contract.id(), "vote_checkpoint")
        .args_json(serde_json::json!({ "checkpoint": competing_a }))
        .max_gas()
        .transact()
        .await?;
    assert!(first_competing_vote.is_success());
    assert!(!first_competing_vote.json::<bool>()?);

    let second_competing_vote = accounts[0]
        .call(contract.id(), "vote_checkpoint")
        .args_json(serde_json::json!({ "checkpoint": competing_b }))
        .max_gas()
        .transact()
        .await?;
    assert!(second_competing_vote.is_success());
    assert!(!second_competing_vote.json::<bool>()?);

    let finalize_competing_vote = accounts[1]
        .call(contract.id(), "vote_checkpoint")
        .args_json(serde_json::json!({ "checkpoint": competing_b }))
        .max_gas()
        .transact()
        .await?;
    assert!(finalize_competing_vote.is_success());
    assert!(finalize_competing_vote.json::<bool>()?);

    let stale = CheckpointDigest::new(Chain::Solana, 119, [9u8; 32]);
    let stale_vote = accounts[2]
        .call(contract.id(), "vote_checkpoint")
        .args_json(serde_json::json!({ "checkpoint": stale }))
        .max_gas()
        .transact()
        .await?;
    assert!(stale_vote.is_failure());
    let stale_error = stale_vote
        .into_result()
        .expect_err("a behind checkpoint should be rejected");
    assert!(
        stale_error
            .to_string()
            .contains(&errors::CheckpointError::CheckpointBehind.to_string())
    );

    let conflicting = CheckpointDigest::new(Chain::Solana, 120, [8u8; 32]);
    let conflict = accounts[2]
        .call(contract.id(), "vote_checkpoint")
        .args_json(serde_json::json!({ "checkpoint": conflicting }))
        .max_gas()
        .transact()
        .await?;
    assert!(conflict.is_failure());

    let outsider = worker.dev_create_account().await?;
    let unauthorized = outsider
        .call(contract.id(), "vote_checkpoint")
        .args_json(serde_json::json!({ "checkpoint": checkpoint }))
        .max_gas()
        .transact()
        .await?;
    assert!(unauthorized.is_failure());

    let reset = contract
        .call("reset_checkpoints")
        .args_json(serde_json::json!({ "resets": [{ "chain": Chain::Solana, "height": 60 }] }))
        .max_gas()
        .transact()
        .await?;
    assert!(reset.is_success());
    let latest: Option<CheckpointWithResets> = contract
        .view("latest_checkpoint")
        .args_json(serde_json::json!({ "chain": Chain::Solana }))
        .await?
        .json()?;
    let digest = mpc_primitives::reset_checkpoint_digest(Chain::Solana, 60);
    let empty = CheckpointDigest::new(Chain::Solana, 60, digest);
    assert_eq!(latest, Some(CheckpointWithResets::new(1, empty)));

    Ok(())
}
