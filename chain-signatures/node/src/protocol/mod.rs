pub mod consensus;
pub mod contract;
pub mod cryptography;
pub mod message;
pub mod posit;
pub mod presignature;
pub mod publish_failover;
pub mod request;
pub mod signature;
pub mod state;
pub mod sync;
pub mod triple;

#[cfg(feature = "test-feature")]
pub mod test_setup;

pub use contract::ProtocolState;
pub use contract::primitives::ParticipantInfo;
pub use message::{Message, MessageChannel};
pub use mpc_primitives::{Chain, CheckpointDigest, IndexedSignRequest, RespondBidirectionalTx};
pub use state::{Node, NodeState};

use crate::config::Config;
use crate::mesh::MeshState;
use crate::protocol::consensus::ConsensusProtocol;
use crate::protocol::cryptography::CryptographicProtocol;
use crate::protocol::message::{GeneratingMessage, ReadyMessage, ResharingMessage};
use crate::protocol::request::SignatureSpawnerTask;
use crate::protocol::state::StartedState;
use crate::rpc::ContractStateWatcher;
use crate::storage::Initializing;
use crate::storage::keystore::Keystore;
use crate::storage::presignature_storage::PresignatureStorage;
use crate::storage::triple_storage::TripleStorage;

use anyhow::Context as _;
use cait_sith::protocol::Participant;
use near_account_id::AccountId;
use semver::Version;
use std::path::Path;
use std::time::{Duration, Instant};
use sysinfo::{CpuRefreshKind, Disks, RefreshKind, System};
use tokio::sync::{mpsc, watch};

use crate::storage::protocol_storage::StockCounts;

/// Whether a spawner should propose another generation: below its own floor
/// and with a generation slot free. `stock` may be up to a second old, so
/// the floor can be overshot by at most one second of proposals, bounded by
/// `max_mine_generations`.
pub(crate) fn should_generate(
    stock: StockCounts,
    mine_generations: usize,
    min: usize,
    max_mine_generations: usize,
) -> bool {
    stock.mine < min && mine_generations < max_mine_generations
}

/// Next message in a generation run's `inbox` from one of its `participants`;
/// messages from other nodes are skipped.
pub(crate) async fn recv_from_participants<M>(
    inbox: &mut mpsc::Receiver<M>,
    participants: &[Participant],
    sender: impl Fn(&M) -> Participant,
    log_key: &'static str,
) -> Option<M> {
    while let Some(msg) = inbox.recv().await {
        let from = sender(&msg);
        if participants.contains(&from) {
            return Some(msg);
        }
        if let Some(count) = mpc_utils::throttle::check(log_key) {
            tracing::warn!(count, log_key, ?from, "skipped non-participant messages");
        }
    }
    None
}

/// Bounds a deliberator applies to a PROPOSE, from counts it already caches.
/// Sized by the whole participant set with headroom for counts a tick behind.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AcceptLimits {
    /// Refuse once this node runs or has accepted this many generations: a
    /// margin above the network's cap.
    pub ongoing: usize,
    /// Refuse once the pool holds this many: a margin above the network's floors.
    pub generated: usize,
}

impl AcceptLimits {
    pub fn new(min_mine: usize, max_mine_generations: usize, num_nodes: usize) -> Self {
        Self {
            ongoing: num_nodes * 2 * max_mine_generations,
            generated: num_nodes * 2 * min_mine,
        }
    }
}

pub struct MpcSignProtocol {
    pub(crate) my_account_id: AccountId,
    pub(crate) keystore: Keystore,
    pub(crate) triple_storage: TripleStorage<Initializing>,
    pub(crate) presignature_storage: PresignatureStorage<Initializing>,
    pub(crate) sign_task: SignatureSpawnerTask,
    pub(crate) generating: mpsc::Receiver<GeneratingMessage>,
    pub(crate) resharing: mpsc::Receiver<ResharingMessage>,
    pub(crate) ready: mpsc::Receiver<ReadyMessage>,
    pub(crate) msg_channel: MessageChannel,
    pub(crate) config: watch::Receiver<Config>,
    pub(crate) mesh_state: watch::Receiver<MeshState>,
}

impl Drop for MpcSignProtocol {
    fn drop(&mut self) {
        self.sign_task.abort();
    }
}

/// Interface required by the [`MpcSignProtocol`] to participate in the
/// self-governing methods of the MPC network.
pub trait Governance {
    fn propose_join(&self) -> impl std::future::Future<Output = anyhow::Result<()>> + Send;

    /// Returns candidate information and admission votes for `account_id`.
    fn candidate_info(
        &self,
        account_id: &AccountId,
    ) -> impl std::future::Future<
        Output = anyhow::Result<Option<mpc_contract::primitives::CandidateEntry>>,
    > + Send;

    fn vote_reshared(
        &self,
        epoch: u64,
    ) -> impl std::future::Future<Output = anyhow::Result<bool>> + Send;

    fn vote_public_key(
        &self,
        public_key: &near_crypto::PublicKey,
    ) -> impl std::future::Future<Output = anyhow::Result<bool>> + Send;

    fn vote_threshold(
        &self,
        new_threshold: usize,
    ) -> impl std::future::Future<Output = anyhow::Result<bool>> + Send;
}

impl MpcSignProtocol {
    pub async fn run<G: Governance>(
        mut self,
        mut node: Node,
        mut gov_client: G,
        contract_state: ContractStateWatcher,
        mesh_state: watch::Receiver<MeshState>,
    ) -> anyhow::Result<()> {
        let _span = tracing::info_span!("running", "{}", self.my_account_id.as_str());

        crate::metrics::nodes::NODE_RUNNING.set(1);
        crate::metrics::nodes::NODE_VERSION.set(node_version());
        crate::metrics::nodes::PROCESS_START_TIME.set(
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_secs() as i64,
        );

        let key_share = self
            .keystore
            .load()
            .await
            .context("failed to read the key share store")?;
        let mut state = NodeState::Started(StartedState { key_share });
        loop {
            let protocol_time = Instant::now();
            crate::metrics::protocols::PROTOCOL_ITER_CNT.inc();

            let mesh_state = mesh_state.borrow().clone();
            let crypto_time = Instant::now();
            state = state.progress(&mut self, mesh_state).await;
            node.update_watchers(&state).await;
            crate::metrics::protocols::PROTOCOL_LATENCY_ITER_CRYPTO
                .observe(crypto_time.elapsed().as_secs_f64());

            if let Some(contract_state) = contract_state.state() {
                let consensus_time = Instant::now();
                state = state
                    .advance(&mut self, &mut gov_client, contract_state)
                    .await;
                crate::metrics::protocols::PROTOCOL_LATENCY_ITER_CONSENSUS
                    .observe(consensus_time.elapsed().as_secs_f64());
                node.update_watchers(&state).await;
            }

            let sleep_ms = match state {
                NodeState::Generating(_) => 500,
                NodeState::Resharing(_) => 500,
                NodeState::Running(_) => 100,

                NodeState::Started(_) => 1000,
                NodeState::WaitingForConsensus(_) => 1000,
                NodeState::Joining(_) => 1000,
            };

            crate::metrics::protocols::PROTOCOL_LATENCY_ITER_TOTAL
                .observe(protocol_time.elapsed().as_secs_f64());
            // TODO: sleep until the next event or deadline instead of a fixed tick.
            // First decide what happens to an in-flight send when a new event cancels
            // it — sends run once per attempt (`NearRpcGates::transact`).
            tokio::time::sleep(Duration::from_millis(sleep_ms)).await;
        }
    }

    pub fn my_account_id(&self) -> &AccountId {
        &self.my_account_id
    }
}

/// our release versions take the form of "1.0.0-rc.2"
fn node_version() -> i64 {
    parse_node_version(env!("CARGO_PKG_VERSION"))
}

fn parse_node_version(version: &str) -> i64 {
    let version = match Version::parse(version) {
        Ok(v) => v,
        Err(_) => {
            tracing::error!("Failed to parse version: {}", version);
            Version::new(999, 999, 999)
        }
    };
    let rc_num = if let Some(rc_str) = version.pre.split('.').nth(1) {
        rc_str.parse::<u64>().unwrap_or(0)
    } else {
        0
    };
    (rc_num + version.patch * 1000 + version.minor * 1000000 + version.major * 1000000000) as i64
}

pub async fn spawn_system_metrics() -> tokio::task::JoinHandle<()> {
    tokio::task::spawn_blocking(move || {
        loop {
            let mut system = System::new_all();

            // Refresh only the necessary components
            system.refresh_all();

            let mut s = System::new_with_specifics(
                RefreshKind::new().with_cpu(CpuRefreshKind::everything()),
            );
            // Wait a bit because CPU usage is based on diff.
            std::thread::sleep(sysinfo::MINIMUM_CPU_UPDATE_INTERVAL);
            // Refresh CPUs again to get actual value.
            s.refresh_cpu_specifics(CpuRefreshKind::everything());

            // Update CPU usage metric
            let cpu_usage = s.global_cpu_usage() as i64;
            crate::metrics::hardware::CPU_USAGE_PERCENTAGE
                .with_label_values(&["global"])
                .set(cpu_usage);

            // Update available memory metric
            let available_memory = system.available_memory() as i64;
            crate::metrics::hardware::AVAILABLE_MEMORY_BYTES
                .with_label_values(&["available_mem"])
                .set(available_memory);

            // Update used memory metric
            let used_memory = system.used_memory() as i64;
            crate::metrics::hardware::USED_MEMORY_BYTES
                .with_label_values(&["used"])
                .set(used_memory);

            let root_mount_point = Path::new("/");
            // Update available disk space metric
            let available_disk_space = Disks::new_with_refreshed_list()
                .iter()
                .find(|d| d.mount_point() == root_mount_point)
                .expect("No disk found mounted at '/'")
                .available_space() as i64;
            crate::metrics::hardware::AVAILABLE_DISK_SPACE_BYTES
                .with_label_values(&["available_disk"])
                .set(available_disk_space);

            // Update total disk space metric
            let total_disk_space = Disks::new_with_refreshed_list()
                .iter()
                .find(|d| d.mount_point() == root_mount_point)
                .expect("No disk found mounted at '/'")
                .total_space() as i64;
            crate::metrics::hardware::TOTAL_DISK_SPACE_BYTES
                .with_label_values(&["total_disk"])
                .set(total_disk_space);

            std::thread::sleep(Duration::from_secs(5));
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn recv_from_participants_skips_other_senders() {
        let participants = [0u32, 1].map(Participant::from);
        let (tx, mut inbox) = mpsc::channel(2);
        for from in [2u32, 1] {
            tx.send(Participant::from(from)).await.unwrap();
        }

        let msg = recv_from_participants(&mut inbox, &participants, |from| *from, "test").await;
        assert_eq!(msg, Some(participants[1]));
    }

    #[test]
    fn test_parse_node_version() {
        assert_eq!(parse_node_version("1.0.0-beta"), 1000000000);
        assert_eq!(parse_node_version("1.0.0-rc.1"), 1000000001);
        assert_eq!(parse_node_version("1.0.0-rc.2"), 1000000002);
        assert_eq!(parse_node_version("1.2.3-rc.4"), 1002003004);
        assert_eq!(parse_node_version("1.0.0"), 1000000000);
        assert_eq!(parse_node_version("1.1.0"), 1001000000);
        assert_eq!(parse_node_version("1.2.3"), 1002003000);
        assert_eq!(parse_node_version("2.0.0"), 2000000000);
        assert_eq!(parse_node_version("2.1.0"), 2001000000);
        assert_eq!(parse_node_version("2.1.1-rc.5"), 2001001005);
        assert_eq!(parse_node_version("2.1.1"), 2001001000);
        assert_eq!(parse_node_version("10.20.30-rc.40"), 10020030040);
    }

    #[test]
    fn test_parse_node_version_invalid() {
        assert_eq!(parse_node_version("bad_version"), 999999999000);
        assert_eq!(parse_node_version(""), 999999999000);
    }

    #[test]
    fn should_generate_branches() {
        let stock = StockCounts {
            mine: 3,
            generated: 10,
        };
        assert!(should_generate(stock, 1, 5, 10));
        assert!(!should_generate(stock, 1, 3, 10), "floor reached");
        assert!(!should_generate(stock, 10, 5, 10), "generation cap");
    }
}
