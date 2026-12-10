use integration_tests::cluster;
use test_log::test;

/// Test that the latest release binary can cooperate with our latest code.
/// Ensures backward compatibility during rolling deployments.
#[test(tokio::test)]
#[ignore = "needs the release binary from `just build compat`; run via `just test-compat`"]
async fn test_latest_release_compatibility() -> anyhow::Result<()> {
    // Spawn a cluster with 1 latest release node and 1 current code node.
    // Threshold is 2, so both nodes must work together to sign.
    // Pregenerated keys are disabled on purpose: at 2/2 a fixture exists,
    // and this test must exercise cross-version key generation, not just
    // signing cooperation between injected shares (doc/node-configuration.md P5).
    let nodes = cluster::spawn()
        .nodes(1)
        .latest_release_nodes(1)
        .threshold(2)
        .disable_pregenerated_keys()
        .await?;

    assert_eq!(nodes.len(), 2, "should have 2 nodes total");

    // A change both versions run differently can still agree on some requests,
    // as a different proposer election does on half of them. Ten requests catch
    // it almost surely, where one catches it half the time.
    for idx in 0..10 {
        tracing::info!(idx, "producing signature");
        nodes.wait().signable().await?;
        nodes.sign().await?;
    }
    tracing::info!("latest release successfully cooperates with current code");

    Ok(())
}
