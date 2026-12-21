use crate::mesh::MeshState;
use crate::node_client::NodeClient;
use crate::protocol::contract::primitives::ParticipantInfo;

use crate::backlog::{Backlog, Checkpoint};
use cait_sith::protocol::Participant;
use mpc_primitives::{Chain, CheckpointDigest};
use near_account_id::AccountId;
use rand::seq::SliceRandom;
use rand::thread_rng;
use tokio::sync::watch;

/// Obtains a settled checkpoint: an empty one is known, any other is in storage or at a peer.
/// Asks each active peer once.
pub async fn fetch_settled(
    wanted: CheckpointDigest,
    backlog: &Backlog,
    mesh_state: &watch::Receiver<MeshState>,
    node_client: &NodeClient,
    my_account_id: &AccountId,
) -> Option<Checkpoint> {
    // After a reset no peer holds it.
    let empty = Checkpoint::reset(wanted.chain, wanted.height);
    if empty.digest() == wanted.digest {
        return Some(empty);
    }
    if let Some(checkpoint) = backlog.checkpoints().find_stored(wanted).await {
        return Some(checkpoint);
    }
    let peers = other_peers(mesh_state, my_account_id);
    query_peers_checkpoint(&peers, node_client, wanted.chain, wanted.digest).await
}

fn other_peers(
    mesh_state: &watch::Receiver<MeshState>,
    my_account_id: &AccountId,
) -> Vec<(Participant, ParticipantInfo)> {
    let active = mesh_state.borrow().active().participants.clone();
    let mut peers: Vec<_> = active
        .into_iter()
        .filter(|(_, info)| &info.account_id != my_account_id)
        .collect();
    peers.shuffle(&mut thread_rng());
    peers
}

async fn fetch_peer_checkpoint(
    node_client: &NodeClient,
    url: &str,
    chain: Chain,
    target_digest: [u8; 32],
) -> Option<Checkpoint> {
    let checkpoint = node_client
        .fetch_checkpoint_by_digest(url, chain, target_digest)
        .await
        .inspect_err(|err| {
            tracing::warn!(?url, ?chain, error = %format_args!("{err:#}"), "failed to query peer for checkpoint");
        })
        .ok()?;

    let Some(checkpoint) = checkpoint else {
        tracing::debug!(?url, ?chain, "peer does not have the checkpoint");
        return None;
    };

    let digest = checkpoint.digest();
    if digest != target_digest {
        tracing::warn!(
            ?url,
            ?chain,
            ?digest,
            "peer checkpoint returns mismatched digest"
        );
        return None;
    }
    Some(checkpoint)
}

async fn query_peers_checkpoint(
    peers: &[(Participant, ParticipantInfo)],
    node_client: &NodeClient,
    chain: Chain,
    target_digest: [u8; 32],
) -> Option<Checkpoint> {
    for (peer, info) in peers {
        tracing::debug!(?peer, ?chain, "querying peer for checkpoint");
        if let Some(checkpoint) =
            fetch_peer_checkpoint(node_client, &info.url, chain, target_digest).await
        {
            return Some(checkpoint);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backlog::mock::BacklogTestExt;
    use crate::mesh::connection::NodeStatus;
    use mpc_primitives::SignId;

    #[tokio::test]
    async fn a_missing_checkpoint_comes_from_a_peer() {
        let chain = Chain::Ethereum;
        let peer = Backlog::new();
        peer.insert_mock_sign(SignId::new([1; 32]), chain).await;
        let checkpoint = peer.checkpoint(chain).await.unwrap();
        let response = crate::web::CheckpointResponse {
            version: crate::CHECKPOINT_VERSION,
            facts: [(chain, checkpoint.facts())].into_iter().collect(),
            ..Default::default()
        };
        let mut body = Vec::new();
        ciborium::into_writer(&response, &mut body).unwrap();
        let mut server = mockito::Server::new_async().await;
        let mock = server
            .mock("GET", "/checkpoint")
            .match_query(mockito::Matcher::Any)
            .with_header("content-type", "application/cbor")
            .with_body(body)
            .create_async()
            .await;
        let mut info = ParticipantInfo::new(1);
        info.url = server.url();
        let mut mesh = MeshState::default();
        mesh.update(Participant::from(1u32), NodeStatus::Active, info);
        let (_mesh_tx, mesh_rx) = watch::channel(mesh);

        let digest = checkpoint.digest();
        let wanted = CheckpointDigest::new(chain, checkpoint.block_height, digest);
        let fetched = fetch_settled(
            wanted,
            &Backlog::new(),
            &mesh_rx,
            &NodeClient::new(),
            &"me.near".parse().unwrap(),
        )
        .await;
        assert_eq!(fetched.map(|checkpoint| checkpoint.digest()), Some(digest));
        mock.assert_async().await;
    }

    #[tokio::test]
    async fn test_skips_newer_checkpoint_peer() {
        let chain = Chain::Ethereum;
        let checkpoint = Checkpoint::empty(chain);
        let digest = checkpoint.digest();
        let mut newer_server = mockito::Server::new_async().await;
        let mut newer_body = Vec::new();
        ciborium::into_writer(
            &crate::web::CheckpointResponse {
                version: crate::CHECKPOINT_VERSION + 1,
                facts: [(chain, checkpoint.facts())].into_iter().collect(),
                ..Default::default()
            },
            &mut newer_body,
        )
        .unwrap();
        let newer_mock = newer_server
            .mock("GET", "/checkpoint")
            .match_query(mockito::Matcher::Any)
            .with_status(200)
            .with_header("content-type", "application/cbor")
            .with_body(newer_body)
            .create_async()
            .await;

        let mut current_server = mockito::Server::new_async().await;
        let mut current_body = Vec::new();
        ciborium::into_writer(
            &crate::web::CheckpointResponse {
                version: crate::CHECKPOINT_VERSION,
                facts: [(chain, checkpoint.facts())].into_iter().collect(),
                ..Default::default()
            },
            &mut current_body,
        )
        .unwrap();
        let current_mock = current_server
            .mock("GET", "/checkpoint")
            .match_query(mockito::Matcher::Any)
            .with_status(200)
            .with_header("content-type", "application/cbor")
            .with_body(current_body)
            .create_async()
            .await;

        let peers = [
            (Participant::from(0u32), {
                let mut info = ParticipantInfo::new(0);
                info.url = newer_server.url();
                info
            }),
            (Participant::from(1u32), {
                let mut info = ParticipantInfo::new(1);
                info.url = current_server.url();
                info
            }),
        ];
        let result = query_peers_checkpoint(&peers, &NodeClient::new(), chain, digest).await;

        assert!(result.is_some());
        newer_mock.assert_async().await;
        current_mock.assert_async().await;
    }
}
