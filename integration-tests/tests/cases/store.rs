use cait_sith::protocol::Participant;
use integration_tests::containers;
use mpc_crypto::PublicKey;
use mpc_node::backlog::Checkpoint;
use mpc_node::protocol::MessageChannel;
use mpc_node::protocol::presignature::PresignatureSpawner;
use mpc_node::protocol::triple::TripleSpawner;
use mpc_node::storage::checkpoint_storage::CheckpointStorage;
use mpc_node::types::SecretKeyShare;
use test_log::test;

use super::helpers::{
    dummy_backlog_entry, dummy_indexed_sign_request, dummy_pair, dummy_presignature,
};
use mpc_primitives::Chain;

#[test(tokio::test)]
async fn test_triple_persistence() -> anyhow::Result<()> {
    let node0 = Participant::from(0);
    let node1 = Participant::from(1);
    let (_, _, msg) = MessageChannel::new();
    let node0_id = "party0.near".parse().unwrap();
    let redis = containers::Redis::start().await?;
    let triple_storage = redis.triple_storage(&node0_id, node0);
    let triple_spawner =
        TripleSpawner::new(node0, 5, 123, &triple_storage, msg, node0_id.to_string());

    let triple_id1: u64 = 1;
    let triple_id2: u64 = 2;

    // Check that the storage is empty at the start
    assert!(!triple_storage.contains(triple_id1).await);
    assert!(!triple_spawner.contains_mine(triple_id1).await);
    assert_eq!(triple_storage.len_generated().await, 0);
    assert_eq!(triple_storage.len_by_owner(node0).await, 0);
    assert!(triple_storage.is_empty().await);
    assert_eq!(triple_spawner.len_potential().await, 0);

    triple_storage
        .create_slot(triple_id1, node1)
        .await
        .unwrap()
        .insert(dummy_pair(triple_id1), node1)
        .await;
    triple_storage
        .create_slot(triple_id2, node1)
        .await
        .unwrap()
        .insert(dummy_pair(triple_id2), node1)
        .await;

    // Check that the storage contains the foreign triple
    assert!(triple_spawner.contains(triple_id1).await);
    assert!(triple_spawner.contains(triple_id2).await);
    assert!(!triple_spawner.contains_mine(triple_id1).await);
    assert!(!triple_spawner.contains_mine(triple_id2).await);
    assert_eq!(triple_storage.len_generated().await, 2);
    assert_eq!(triple_storage.len_by_owner(node0).await, 0);
    assert_eq!(triple_spawner.len_potential().await, 2);

    // Take triple pairs and check that they are removed from the storage and marked as using
    let _taken1 = triple_storage.take(triple_id1, node1).await.unwrap();
    let _taken2 = triple_storage.take(triple_id2, node1).await.unwrap();
    assert!(!triple_spawner.contains(triple_id1).await);
    assert!(!triple_spawner.contains(triple_id2).await);
    assert!(!triple_spawner.contains_mine(triple_id1).await);
    assert!(!triple_spawner.contains_mine(triple_id2).await);
    assert_eq!(triple_storage.len_generated().await, 0);
    assert_eq!(triple_spawner.len_mine().await, 0);
    assert_eq!(triple_spawner.len_potential().await, 0);
    assert!(triple_storage.contains_using(triple_id1).await);
    assert!(triple_storage.contains_using(triple_id2).await);

    // Attempt to re-create slot for in-use triples and check that it fails
    assert!(
        triple_storage
            .create_slot(triple_id1, node1)
            .await
            .is_none()
    );
    assert!(
        triple_storage
            .create_slot(triple_id2, node1)
            .await
            .is_none()
    );

    let id3 = 3;
    let id4: u64 = 4;

    // Add mine triple and check that it is in the storage
    triple_storage
        .create_slot(id3, node0)
        .await
        .unwrap()
        .insert(dummy_pair(id3), node0)
        .await;
    triple_storage
        .create_slot(id4, node0)
        .await
        .unwrap()
        .insert(dummy_pair(id4), node0)
        .await;
    assert!(triple_spawner.contains(id3).await);
    assert!(triple_spawner.contains(id4).await);
    assert!(triple_spawner.contains_mine(id3).await);
    assert!(triple_spawner.contains_mine(id4).await);
    assert_eq!(triple_storage.len_generated().await, 2);
    assert_eq!(triple_spawner.len_mine().await, 2);
    assert_eq!(triple_spawner.len_potential().await, 2);

    // Reserve and commit mine triple pairs and check that they are removed from
    // the storage and marked as using
    let _taken3 = triple_storage
        .peek_mine(&[])
        .await
        .unwrap()
        .commit()
        .await
        .unwrap();
    let _taken4 = triple_storage
        .peek_mine(&[])
        .await
        .unwrap()
        .commit()
        .await
        .unwrap();
    assert!(!triple_spawner.contains(id3).await);
    assert!(!triple_spawner.contains(id4).await);
    assert!(!triple_spawner.contains_mine(id3).await);
    assert!(!triple_spawner.contains_mine(id4).await);
    assert_eq!(triple_storage.len_generated().await, 0);
    assert_eq!(triple_spawner.len_mine().await, 0);
    assert!(triple_storage.is_empty().await);
    assert_eq!(triple_spawner.len_potential().await, 0);
    assert!(triple_storage.contains_using(id3).await);
    assert!(triple_storage.contains_using(id4).await);

    // Attempt to re-create slot for in-use mine triples and check that it fails
    assert!(triple_storage.create_slot(id3, node0).await.is_none());
    assert!(triple_storage.create_slot(id4, node0).await.is_none());

    assert!(triple_storage.clear().await);
    // Have our node0 observe shares for triples 10 to 15 where node1 is owner.
    for id in 10..=15 {
        triple_storage
            .create_slot(id, node1)
            .await
            .unwrap()
            .insert(dummy_pair(id), node1)
            .await;
    }

    // Have our node0 own 16 to 20
    for id in 16..=20 {
        triple_storage
            .create_slot(id, node0)
            .await
            .unwrap()
            .insert(dummy_pair(id), node0)
            .await;
    }

    // Let's say Node1 somehow used up triple 10, 11, 12 so we only have 13,14,15.
    // We also include ID 99 which doesn't exist to test the not_found tracking.
    let result = triple_storage
        .remove_outdated(node1, &[13, 14, 15, 99])
        .await
        .unwrap();
    let mut outdated = result.removed;
    outdated.sort();
    assert_eq!(outdated, vec![10, 11, 12]);
    assert_eq!(result.not_found, vec![99]);

    assert_eq!(triple_storage.len_generated().await, 8);
    assert_eq!(triple_spawner.len_mine().await, 5);
    assert_eq!(triple_spawner.len_potential().await, 8);

    Ok(())
}

#[test(tokio::test)]
async fn test_presignature_persistence() -> anyhow::Result<()> {
    let node0 = Participant::from(0);
    let node1 = Participant::from(1);
    let (_, _, msg) = MessageChannel::new();
    let node0_id = "party0.near".parse().unwrap();
    let redis = containers::Redis::start().await?;
    let triple_storage = redis.triple_storage(&node0_id, node0);
    let presignature_storage = redis.presignature_storage(&node0_id, node0);
    let presignature_spawner = PresignatureSpawner::builder()
        .me(Participant::from(0))
        .threshold(5)
        .epoch(123)
        .private_share(&SecretKeyShare::default())
        .public_key(&PublicKey::default())
        .triples(&triple_storage)
        .presignatures(&presignature_storage)
        .msg(msg)
        .node_account_id(node0_id.to_string())
        .build();

    let id = 1;
    let presignature = dummy_presignature(id);

    // Check that the storage is empty at the start
    assert!(!presignature_storage.contains(id).await);
    assert!(!presignature_spawner.contains_mine(id).await);
    assert_eq!(presignature_storage.len_generated().await, 0);
    assert_eq!(presignature_spawner.len_mine().await, 0);
    assert!(presignature_storage.is_empty().await);
    assert_eq!(presignature_spawner.len_potential().await, 0);

    // Insert presignature owned by node1, with our node0 view being that it is a foreign presignature
    assert!(
        presignature_storage
            .create_slot(presignature.id, node1)
            .await
            .unwrap()
            .insert(presignature, node1)
            .await
    );

    // Check that the storage contains the foreign presignature
    assert!(presignature_storage.contains(id).await);
    assert!(!presignature_spawner.contains_mine(id).await);
    assert_eq!(presignature_storage.len_generated().await, 1);
    assert_eq!(presignature_spawner.len_mine().await, 0);
    assert_eq!(presignature_spawner.len_potential().await, 1);

    // Take presignature and check that it is removed from the storage and marked as using
    let _taken_ps1 = presignature_storage.take(id, node1).await.unwrap();
    assert!(!presignature_storage.contains(id).await);
    assert!(!presignature_spawner.contains_mine(id).await);
    assert_eq!(presignature_storage.len_generated().await, 0);
    assert_eq!(presignature_spawner.len_mine().await, 0);
    assert_eq!(presignature_spawner.len_potential().await, 0);
    assert!(presignature_storage.contains_using(id).await);

    // Attempt to re-create slot for in-use presignature and check that it fails
    assert!(presignature_storage.create_slot(id, node1).await.is_none());

    let id2 = 2;
    let mine_presignature = dummy_presignature(id2);

    // Add a presignature to our own node0
    assert!(
        presignature_storage
            .create_slot(id2, node0)
            .await
            .unwrap()
            .insert(mine_presignature, node0)
            .await
    );

    assert!(presignature_storage.contains(id2).await);
    assert!(presignature_spawner.contains_mine(id2).await);
    assert_eq!(presignature_storage.len_generated().await, 1);
    assert_eq!(presignature_spawner.len_mine().await, 1);
    assert_eq!(presignature_spawner.len_potential().await, 1);

    // Reserve and commit mine presignature and check that it is removed from
    // the storage and marked as using
    let _taken_ps2 = presignature_storage
        .peek_mine(&[])
        .await
        .unwrap()
        .commit()
        .await
        .unwrap();
    assert!(!presignature_storage.contains(id2).await);
    assert!(!presignature_spawner.contains_mine(id2).await);
    assert_eq!(presignature_storage.len_generated().await, 0);
    assert_eq!(presignature_spawner.len_mine().await, 0);
    assert!(presignature_storage.is_empty().await);
    assert_eq!(presignature_spawner.len_potential().await, 0);
    assert!(presignature_storage.contains_using(id2).await);

    // Attempt to re-create slot for in-use mine presignature and check that it fails
    assert!(presignature_storage.create_slot(id2, node0).await.is_none());

    presignature_storage.clear().await;
    // Have our node0 observe shares for triples 10 to 15 where node1 is owner.
    for id in 10..=15 {
        presignature_storage
            .create_slot(id, node1)
            .await
            .unwrap()
            .insert(dummy_presignature(id), node1)
            .await;
    }

    // Have our node0 own 16 to 20
    for id in 16..=20 {
        presignature_storage
            .create_slot(id, node0)
            .await
            .unwrap()
            .insert(dummy_presignature(id), node0)
            .await;
    }

    // Let's say Node1 somehow used up triple 10, 11, 12 so we only have 13,14,15.
    // We also include ID 99 which doesn't exist to test the not_found tracking.
    let result = presignature_storage
        .remove_outdated(node1, &[13, 14, 15, 99])
        .await
        .unwrap();
    let mut outdated = result.removed;
    outdated.sort();
    assert_eq!(outdated, vec![10, 11, 12]);
    assert_eq!(result.not_found, vec![99]);

    assert_eq!(presignature_storage.len_generated().await, 8);
    assert_eq!(presignature_spawner.len_mine().await, 5);
    assert_eq!(presignature_spawner.len_potential().await, 8);

    Ok(())
}

#[test(tokio::test)]
async fn test_checkpoint_persistence() -> anyhow::Result<()> {
    use near_account_id::AccountId;

    let redis = containers::Redis::start().await?;
    let pool = redis.pool();
    let account_id: AccountId = "party0.near".parse().unwrap();

    let storage = CheckpointStorage::Redis(pool.clone(), account_id);

    let chain = Chain::Solana;
    assert_eq!(storage.load_start(chain).await?, None);

    let checkpoint = |block_height, request| Checkpoint {
        chain,
        block_height,
        pending_requests: vec![dummy_backlog_entry(request, chain)],
        legacy_digest: None,
    };
    let first = checkpoint(9, 1);
    let second = checkpoint(10, 1);
    let same_height = checkpoint(10, 2);
    let third = checkpoint(20, 1);
    for checkpoint in [&first, &second, &same_height, &third] {
        storage.put_checkpoint(checkpoint).await?;
    }
    assert_eq!(
        storage.load_start(chain).await?,
        Some((None, first.clone()))
    );
    for stored in [&second, &same_height] {
        let found = storage.find_checkpoint(chain, stored.digest()).await?;
        assert_eq!(found.as_ref(), Some(stored));
    }
    assert_eq!(storage.find_checkpoint(chain, [0; 32]).await?, None);

    storage.store_base(3, &second).await?;
    let base = storage.load_start(chain).await?;
    assert_eq!(base, Some((Some(3), second.clone())));
    for (checkpoint, kept) in [
        (first, false),
        (second, true),
        (same_height, false),
        (third, true),
    ] {
        let found = storage.find_checkpoint(chain, checkpoint.digest()).await?;
        assert_eq!(found, kept.then_some(checkpoint));
    }

    let storage = CheckpointStorage::Redis(pool.clone(), "party1.near".parse()?);
    let mut tied = [1, 2].map(|request| checkpoint(10, request));
    tied.sort_by_key(|checkpoint| std::cmp::Reverse(checkpoint.digest()));
    for checkpoint in &tied {
        storage.put_checkpoint(checkpoint).await?;
    }
    let [_, smallest] = tied;
    assert_eq!(storage.load_start(chain).await?, Some((None, smallest)));
    Ok(())
}

/// Checkpoints that an earlier version stored are carried over. A rebase deletes that version's
/// `pending` keys, so that it does not resume from them after a rollback.
#[test(tokio::test)]
async fn test_checkpoints_of_an_earlier_version_are_read() -> anyhow::Result<()> {
    use deadpool_redis::redis::AsyncCommands;

    let redis = containers::Redis::start().await?;
    let pool = redis.pool();
    let storage = CheckpointStorage::Redis(pool.clone(), "party0.near".parse()?);
    let chain = Chain::Solana;
    let [old_base, first, second] = [5, 10, 20].map(|height| Checkpoint::reset(chain, height));

    let key = |kind: &str| format!("party0.near:checkpoint:{kind}:v14:{chain}");
    let mut conn = pool.get().await?;
    let mut body = Vec::new();
    ciborium::into_writer(&old_base, &mut body)?;
    conn.set::<_, _, ()>(key("latest"), body).await?;
    for checkpoint in [&first, &second] {
        let mut body = Vec::new();
        ciborium::into_writer(checkpoint, &mut body)?;
        let height = checkpoint.block_height.to_string();
        conn.hset::<_, _, _, ()>(key("pending"), &height, body)
            .await?;
        let digest = hex::encode(checkpoint.digest());
        conn.hset::<_, _, _, ()>(key("pending_digest"), digest, &height)
            .await?;
    }

    let base = storage.load_start(chain).await?;
    assert_eq!(base, Some((Some(0), old_base.clone())));
    for stored in [old_base, first.clone(), second.clone()] {
        let found = storage.find_checkpoint(chain, stored.digest()).await?;
        assert_eq!(found, Some(stored));
    }

    storage.store_base(0, &first).await?;
    assert_eq!(storage.load_start(chain).await?, Some((Some(0), first)));
    let found = storage.find_checkpoint(chain, second.digest()).await?;
    assert_eq!(found, Some(second.clone()));
    for kind in ["pending", "pending_digest"] {
        assert!(!conn.exists::<_, bool>(key(kind)).await?, "{kind}");
    }
    Ok(())
}

/// An unreadable checkpoint counts as missing, because a peer can replace it. The one to start
/// from must be readable.
#[test(tokio::test)]
async fn test_only_an_unreadable_start_is_an_error() -> anyhow::Result<()> {
    use deadpool_redis::redis::AsyncCommands;

    let redis = containers::Redis::start().await?;
    let pool = redis.pool();
    let storage = CheckpointStorage::Redis(pool.clone(), "party0.near".parse()?);
    let chain = Chain::Solana;
    let [base, above] = [10, 20].map(|height| Checkpoint::reset(chain, height));
    let key = |kind: &str| format!("party0.near:checkpoint:{kind}:v14:{chain}");
    let mut conn = pool.get().await?;

    conn.hset::<_, _, _, ()>(key("pending"), "20", "not cbor")
        .await?;
    assert!(storage.load_start(chain).await.is_err());
    let mut body = Vec::new();
    ciborium::into_writer(&base, &mut body)?;
    conn.hset::<_, _, _, ()>(key("pending"), "10", &body)
        .await?;
    let start = storage.load_start(chain).await?;
    assert_eq!(start, Some((None, base.clone())));
    conn.hset::<_, _, _, ()>(key("pending"), "5", "not cbor")
        .await?;
    assert!(storage.load_start(chain).await.is_err());

    storage.store_base(0, &base).await?;
    let field = format!("20:{}", hex::encode(above.digest()));
    for (kind, field) in [("pending", "20"), ("stored", field.as_str())] {
        conn.hset::<_, _, _, ()>(key(kind), field, "not cbor")
            .await?;
    }
    assert_eq!(storage.load_start(chain).await?, Some((Some(0), base)));
    assert_eq!(storage.find_checkpoint(chain, above.digest()).await?, None);
    // `body` is the checkpoint at 10, so it does not belong under this field.
    conn.hset::<_, _, _, ()>(key("stored"), &field, body)
        .await?;
    assert_eq!(storage.find_checkpoint(chain, above.digest()).await?, None);

    storage.store_base(0, &above).await?;
    let found = storage.find_checkpoint(chain, above.digest()).await?;
    assert_eq!(found, Some(above));

    // The settlement replaces an unreadable base, so the node must not start from its copy.
    conn.set::<_, _, ()>(key("latest"), "not cbor").await?;
    assert_eq!(storage.load_start(chain).await?, None);
    Ok(())
}

/// A process that overlaps its successor cannot undo a reset the successor stored.
#[test(tokio::test)]
async fn test_stale_process_cannot_undo_a_reset() -> anyhow::Result<()> {
    let redis = containers::Redis::start().await?;
    let [old, new] = [redis.pool(), redis.pool()]
        .map(|pool| CheckpointStorage::Redis(pool, "party0.near".parse().unwrap()));
    let chain = Chain::Solana;
    let [base, voted, stale] = [10, 20, 100].map(|height| Checkpoint::reset(chain, height));

    new.store_base(1, &base).await?;
    new.put_checkpoint(&voted).await?;
    old.store_base(0, &stale).await?;

    let found = new.find_checkpoint(chain, voted.digest()).await?;
    assert_eq!(found, Some(voted));
    let start = new.load_start(chain).await?;
    assert_eq!(start, Some((Some(1), base)));
    Ok(())
}

/// A body from an earlier version keeps hashing as it did through Redis, so it still confirms
/// the digest settled before the upgrade.
#[test(tokio::test)]
async fn test_legacy_checkpoint_keeps_its_digest() -> anyhow::Result<()> {
    use mpc_node::backlog::Checkpoint;
    use mpc_node::storage::checkpoint_storage::CheckpointStorage;
    use mpc_primitives::Chain;

    let redis_container = containers::Redis::start().await?;
    let account_id = "party0.near".parse()?;
    let storage = CheckpointStorage::Redis(redis_container.pool(), account_id);
    let current = Checkpoint {
        chain: Chain::Solana,
        block_height: 10,
        pending_requests: vec![dummy_backlog_entry(1, Chain::Solana)],
        legacy_digest: None,
    };
    let legacy = Checkpoint {
        legacy_digest: Some([7; 32]),
        ..current.clone()
    };
    assert_ne!(legacy.digest(), current.digest());

    storage.put_checkpoint(&legacy).await?;
    let start = storage.load_start(Chain::Solana).await?;
    assert_eq!(start, Some((None, legacy.clone())));

    storage.store_base(0, &legacy).await?;
    let (_, base) = storage.load_start(Chain::Solana).await?.unwrap();
    assert_eq!(base, legacy);
    assert_eq!(base.digest(), legacy.digest());
    Ok(())
}

#[test(tokio::test)]
async fn test_pending_checkpoint_persistence() -> anyhow::Result<()> {
    use deadpool_redis::redis;

    let redis_container = containers::Redis::start().await?;
    let pool = redis_container.pool();
    let account_id = "party0.near".parse()?;
    let storage = CheckpointStorage::Redis(pool.clone(), account_id);
    let checkpoint = |height| Checkpoint {
        chain: Chain::Solana,
        block_height: height,
        pending_requests: vec![],
        legacy_digest: None,
    };

    // Neither key exists yet.
    assert!(!storage.has_checkpoint(Chain::Solana).await?);

    let first = checkpoint(10);
    let second = checkpoint(20);
    storage.persist_pending(&first).await?;
    storage.persist_pending(&second).await?;

    // Pending-only: no confirmed key exists yet, so this case rests on a
    // non-empty hash being visible to EXISTS.
    assert!(storage.has_checkpoint(Chain::Solana).await?);

    let restarted = storage.clone();
    assert_eq!(
        restarted.load_pending(Chain::Solana).await?,
        vec![first.clone(), second.clone()]
    );

    assert_eq!(
        restarted
            .promote_pending(Chain::Solana, first.digest())
            .await?,
        Some(1)
    );
    assert_eq!(
        restarted.load_latest(Chain::Solana).await?,
        Some(first.clone())
    );
    assert_eq!(
        restarted.load_pending(Chain::Solana).await?,
        vec![second.clone()]
    );

    let mut conflicting = second.clone();
    conflicting
        .pending_requests
        .push(mpc_node::backlog::BacklogEntry::new(
            mpc_node::backlog::mock::mock_sign_request(
                mpc_primitives::SignId::new([9; 32]),
                conflicting.chain,
            ),
        ));
    assert_eq!(restarted.persist_pending(&conflicting).await?, None);
    assert_eq!(restarted.persist_pending(&second).await?, Some(1));
    assert!(
        restarted
            .promote_pending(Chain::Solana, [99; 32])
            .await?
            .is_none()
    );
    assert_eq!(restarted.load_latest(Chain::Solana).await?, Some(first));
    assert_eq!(
        restarted.load_pending(Chain::Solana).await?,
        vec![second.clone()]
    );
    assert_eq!(
        restarted
            .promote_pending(Chain::Solana, second.digest())
            .await?,
        Some(0)
    );
    assert_eq!(restarted.load_latest(Chain::Solana).await?, Some(second));
    assert!(restarted.load_pending(Chain::Solana).await?.is_empty());
    // Pending drained, so its hash no longer exists in Redis; only the confirmed
    // key is left and `has_checkpoint` must still track `latest`.
    assert!(restarted.has_checkpoint(Chain::Solana).await?);

    // The point of `has_checkpoint` is that it does not read the body. Corrupt
    // the body: `latest` has to decode it and fails, `has_checkpoint` must not
    // care. This is what fails if it is ever reimplemented in terms of `latest`.
    let mut conn = pool.get().await?;
    let (_, keys): (u64, Vec<String>) = redis::cmd("SCAN")
        .arg(0)
        .arg("MATCH")
        .arg("*:checkpoint:latest:*")
        .arg("COUNT")
        .arg(1000)
        .query_async(&mut conn)
        .await?;
    assert_eq!(
        keys.len(),
        1,
        "expected exactly one confirmed checkpoint key"
    );
    let _: () = redis::cmd("SET")
        .arg(&keys[0])
        .arg("not cbor")
        .query_async(&mut conn)
        .await?;

    assert!(restarted.latest(Chain::Solana).await.is_err());
    assert!(restarted.has_checkpoint(Chain::Solana).await?);

    Ok(())
}

#[test(tokio::test)]
async fn test_clear_clears_pending_reservations() -> anyhow::Result<()> {
    let node0 = Participant::from(0);
    let node0_id = "party0.near".parse().unwrap();
    let redis = containers::Redis::start().await?;
    let triple_storage = redis.triple_storage(&node0_id, node0);

    let id = 42u64;
    triple_storage
        .create_slot(id, node0)
        .await
        .unwrap()
        .insert(dummy_pair(id), node0)
        .await;

    // Peek the triple: marks it as pending in memory
    let reservation = triple_storage
        .peek_mine(&[])
        .await
        .expect("should peek artifact");
    assert_eq!(reservation.id, id);

    // Deliberately forget the reservation so Drop does not release it from state.pending
    std::mem::forget(reservation);

    // Clear storage: should clear both Redis keys and in-memory reservations
    assert!(triple_storage.clear().await);

    // Re-insert the same artifact ID
    triple_storage
        .create_slot(id, node0)
        .await
        .unwrap()
        .insert(dummy_pair(id), node0)
        .await;

    // Without state.pending.clear(), peek_mine will exclude `id` because it
    // remains stuck in state.pending. With the fix, peek_mine succeeds.
    let peeked = triple_storage.peek_mine(&[]).await;
    assert!(peeked.is_some(), "artifact must be peekable after clear()");

    Ok(())
}

#[test(tokio::test)]
async fn test_clear_removes_more_artifacts_than_one_unpack_allows() -> anyhow::Result<()> {
    use deadpool_redis::redis;

    let node0 = Participant::from(0);
    let node0_id = "party0.near".parse().unwrap();
    let redis_container = containers::Redis::start().await?;
    let triple_storage = redis_container.triple_storage(&node0_id, node0);

    // Lua's unpack in Redis 7.4 fails somewhere above 8000 entries. Populate the
    // full key layout (artifact hash, holder sets, owners registry and owner
    // sets) so clear() has to remove every kind of key it knows about.
    const COUNT: u64 = 10_000;
    let artifact_key = triple_storage.artifact_key();
    let owners_key = triple_storage.owner_keys();
    let owner_key = format!("{owners_key}:p0");

    let mut pipe = redis::pipe();
    pipe.sadd(owners_key, owner_key.as_str()).ignore();
    for id in 1..=COUNT {
        pipe.hset(artifact_key, id, "x")
            .sadd(format!("{artifact_key}:holders:{id}"), 1)
            .sadd(owner_key.as_str(), id)
            .ignore();
    }
    let mut conn = redis_container.pool().get().await?;
    let _: () = pipe.query_async(&mut conn).await?;

    assert!(triple_storage.clear().await);
    let remaining: u64 = redis::cmd("DBSIZE").query_async(&mut conn).await?;
    assert_eq!(remaining, 0);

    Ok(())
}

#[test(tokio::test)]
async fn test_local_records_persist() -> anyhow::Result<()> {
    use mpc_node::backlog::mock::mock_publishing;
    use mpc_node::sign_bidirectional::{BidirectionalProgress, SignProgress, SignStatus};

    let redis_container = containers::Redis::start().await?;
    let account_id = "party0.near".parse()?;
    let storage = CheckpointStorage::Redis(redis_container.pool(), account_id);
    let id = dummy_backlog_entry(1, Chain::Solana).sign_id();
    let sign_id = dummy_backlog_entry(3, Chain::Solana).sign_id();
    let publishing = || SignProgress::Publishing(mock_publishing());
    let status = SignStatus::Bidirectional(BidirectionalProgress::Initial(publishing()));
    let attestation = SignStatus::Bidirectional(BidirectionalProgress::Final {
        respond_request: dummy_indexed_sign_request(2, Chain::Solana),
        progress: publishing(),
    });
    let sign = SignStatus::Sign(publishing());

    storage.put_local(Chain::Solana, id, &status).await?;
    storage.put_local(Chain::Solana, id, &attestation).await?;
    storage.put_local(Chain::Solana, sign_id, &sign).await?;
    let records = storage.load_local(Chain::Solana).await?;
    assert_eq!(records.len(), 3);
    assert!(records.contains(&(id, status)) && records.contains(&(id, attestation)));
    assert!(records.contains(&(sign_id, sign)));
    assert!(storage.load_local(Chain::Canton).await?.is_empty());

    storage.remove_local(Chain::Solana, &[id, sign_id]).await?;
    assert!(storage.load_local(Chain::Solana).await?.is_empty());
    Ok(())
}
