use crate::mesh::MeshState;
use crate::node_client::NodeClient;
use crate::protocol::contract::primitives::ParticipantInfo;

use crate::backlog::{Backlog, Checkpoint, retry_storage};
use mpc_primitives::CheckpointDigest;
use near_account_id::AccountId;
use rand::seq::SliceRandom;
use rand::thread_rng;
use std::time::Duration;
use tokio::sync::watch;

/// How long to wait before asking the peers again when none had the checkpoint.
const PEER_RETRY_DELAY: Duration = Duration::from_secs(3);

/// Returns the settled checkpoint `wanted`: an empty one is built here, any other comes from
/// storage or a peer. Retries until one of them has it.
pub async fn fetch_settled(
    wanted: CheckpointDigest,
    backlog: &Backlog,
    mesh_state: &watch::Receiver<MeshState>,
    node_client: &NodeClient,
    my_account_id: &AccountId,
) -> Checkpoint {
    let CheckpointDigest { chain, digest, .. } = wanted;
    // After a reset, possibly no peer holds the empty checkpoint, but every node can build it.
    let empty = Checkpoint::reset(chain, wanted.height);
    if empty.digest() == digest {
        return empty;
    }
    let storage = backlog.checkpoints().storage();
    loop {
        let find = || storage.find_checkpoint(chain, digest);
        if let Some(checkpoint) = retry_storage(chain, find).await {
            return checkpoint;
        }
        for ParticipantInfo { url, .. } in other_peers(mesh_state, my_account_id) {
            match node_client
                .fetch_checkpoint_by_digest(&url, chain, digest)
                .await
            {
                Ok(Some(checkpoint)) if checkpoint.digest() == digest => return checkpoint,
                Ok(Some(_)) => {
                    tracing::warn!(url, %chain, "peer sent a checkpoint with a different digest")
                }
                Ok(None) => tracing::debug!(url, %chain, "peer does not have the checkpoint"),
                Err(err) => {
                    let error = format_args!("{err:#}");
                    tracing::warn!(url, %chain, %error, "failed to query peer for checkpoint");
                }
            }
        }
        tracing::warn!(%chain, "no peer returned the settled checkpoint; retrying");
        tokio::time::sleep(PEER_RETRY_DELAY).await;
    }
}

fn other_peers(
    mesh_state: &watch::Receiver<MeshState>,
    my_account_id: &AccountId,
) -> Vec<ParticipantInfo> {
    let active = mesh_state.borrow().active().participants.clone();
    let mut peers: Vec<_> = active
        .into_values()
        .filter(|info| &info.account_id != my_account_id)
        .collect();
    peers.shuffle(&mut thread_rng());
    peers
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backlog::mock::BacklogTestExt;
    use crate::mesh::connection::NodeStatus;
    use crate::storage::checkpoint_storage::CheckpointStorage;
    use cait_sith::protocol::Participant;
    use mpc_primitives::{Chain, SignId};

    #[tokio::test]
    async fn a_missing_checkpoint_comes_from_a_peer() {
        let chain = Chain::Ethereum;
        let peer = Backlog::new();
        let other = peer.snapshot(chain).await;
        peer.insert_mock_sign(SignId::new([1; 32]), chain).await;
        let checkpoint = peer.snapshot(chain).await;

        // One peer runs a newer version, one serves another checkpoint and one the wanted one.
        let version = crate::CHECKPOINT_VERSION;
        let mut servers = Vec::new();
        let mut mesh = MeshState::default();
        for (id, version, served) in [
            (1u32, version + 1, &checkpoint),
            (2, version, &other),
            (3, version, &checkpoint),
        ] {
            let response = crate::web::CheckpointResponse {
                version,
                facts: [(chain, served.facts())].into_iter().collect(),
                ..Default::default()
            };
            let mut body = Vec::new();
            ciborium::into_writer(&response, &mut body).unwrap();
            let mut server = mockito::Server::new_async().await;
            server
                .mock("GET", "/checkpoint")
                .match_query(mockito::Matcher::Any)
                .with_header("content-type", "application/cbor")
                .with_body(body)
                .create_async()
                .await;
            let mut info = ParticipantInfo::new(id);
            info.url = server.url();
            mesh.update(Participant::from(id), NodeStatus::Active, info);
            servers.push(server);
        }
        let (_mesh_tx, mesh_rx) = watch::channel(mesh);

        let storage = CheckpointStorage::in_memory();
        storage.fail_next(1);
        let backlog = Backlog::persisted(storage);
        let digest = checkpoint.digest();
        // Peers are asked in random order: repeat until each was almost surely asked first once.
        for _ in 0..20 {
            let fetched = fetch_settled(
                CheckpointDigest::new(chain, checkpoint.block_height, digest),
                &backlog,
                &mesh_rx,
                &NodeClient::new(),
                &"me.near".parse().unwrap(),
            )
            .await;
            assert_eq!(fetched.digest(), digest);
        }
    }
}
