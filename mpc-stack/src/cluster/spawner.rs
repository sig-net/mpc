use anyhow::Context as _;
use cait_sith::protocol::Participant;
use mpc_chain_canton::{CantonAuthConfig, CantonConfig};
use mpc_chain_solana::SolConfig;
use mpc_contract::config::ProtocolConfig;
use mpc_node::protocol::state::NodeKeyInfo;
use near_account_id::AccountId;
use near_workspaces::network::Sandbox;
use near_workspaces::{Account, Worker};
use solana_sdk::pubkey::Pubkey as SolanaPubkey;

use std::collections::BTreeMap;
use std::future::{Future, IntoFuture};
use std::path::PathBuf;

use crate::containers::{self, DockerClient, DockerNetwork, thread_network_name};
use crate::utils::dev_gen_indexed;
use crate::{NodeBinarySource, NodeConfig, Nodes, execute};

use crate::cluster::Cluster;
use mpc_primitives::SANDBOX_VERSION;
use sysinfo::{Pid, ProcessRefreshKind, RefreshKind};

const ENV: &str = "test";

/// Stands in for the program address until the contract is deployed. Not the
/// all-zeros default, which is the System Program.
fn placeholder_program_address() -> SolanaPubkey {
    "PLaceho1derProgram1111111111111111111111111"
        .parse()
        .expect("a valid literal")
}

/// Dummy endpoint, replaced once the chain's test container is running.
fn placeholder_url() -> url::Url {
    "http://placeholder.invalid"
        .parse()
        .expect("a valid literal")
}
/// Configuration for pregenerated keys to skip the 20+ second key generation phase.
///
/// When enabled, uses hardcoded key shares from fixture data to start nodes in
/// Running state immediately, avoiding the expensive MPC key generation protocol.
#[derive(Clone)]
pub enum PregeneratedKeys {
    /// Generate keys fresh during cluster setup (slow but tests full protocol)
    Disabled,
    /// Use pregenerated keys from fixture data (fast, skips keygen)
    Enabled {
        /// Key shares for each participant, indexed by participant ID
        keys: BTreeMap<Participant, NodeKeyInfo>,
        /// The shared public key for all participants
        public_key: mpc_crypto::PublicKey,
        /// Signing threshold the shares were generated for. Reloads must
        /// match on `(len, threshold)`: shares for a different threshold
        /// would silently run under the wrong signing policy.
        threshold: usize,
    },
}

/// `(nodes, threshold)` combinations with a pregenerated fixture. Keep in
/// sync with [`pregenerated_keys_fixture`]; a test below asserts both agree.
pub const SUPPORTED_PREGENERATED: [(usize, usize); 3] = [(2, 2), (3, 2), (5, 4)];

/// Returns the embedded pregenerated cluster fixture JSON for `(num_nodes, threshold)`, if one exists.
///
/// The fixtures are test-only key shares (never use them outside local
/// testing). They were produced by running the real key-generation protocol
/// in-process (`MpcFixtureBuilder`, cf. `test_basic_generate_keys`) and
/// dumping each node's `NodeKeyInfo`. The 2/2 fixture carries keys only
/// (empty `triples`/`presignatures`): the cluster path stockpiles those
/// live, so only the 3/2 and 5/4 fixtures are usable as full in-process
/// fixture inputs, while all three work for cluster spawning.
pub fn pregenerated_keys_fixture(num_nodes: usize, threshold: usize) -> Option<&'static str> {
    match (num_nodes, threshold) {
        (2, 2) => Some(include_str!("./2_nodes_2_threshold.json")),
        (3, 2) => Some(include_str!("./3_nodes_2_threshold.json")),
        (5, 4) => Some(include_str!("./5_nodes_4_threshold.json")),
        _ => None,
    }
}

impl PregeneratedKeys {
    /// Load pregenerated keys for the given number of nodes and threshold from fixture data.
    pub fn load(num_nodes: usize, threshold: usize) -> Option<Self> {
        let Some(data) = pregenerated_keys_fixture(num_nodes, threshold) else {
            tracing::warn!("No pregenerated keys for {num_nodes} nodes, threshold {threshold}");
            return None;
        };

        #[derive(serde::Deserialize)]
        struct FixtureData {
            keys: BTreeMap<Participant, NodeKeyInfo>,
        }

        let fixture: FixtureData = serde_json::from_str(data)
            .expect("Failed to parse pregenerated keys from fixture data");

        let public_key = fixture
            .keys
            .values()
            .next()
            .expect("No keys in fixture data")
            .public_key;

        Some(Self::Enabled {
            keys: fixture.keys,
            public_key,
            threshold,
        })
    }

    /// Check if keys are enabled
    pub fn is_enabled(&self) -> bool {
        matches!(self, Self::Enabled { .. })
    }

    /// Get the key info for a specific participant
    pub fn get(&self, participant: &Participant) -> Option<&NodeKeyInfo> {
        match self {
            Self::Disabled => None,
            Self::Enabled { keys, .. } => keys.get(participant),
        }
    }

    /// Get the public key
    pub fn public_key(&self) -> Option<mpc_crypto::PublicKey> {
        match self {
            Self::Disabled => None,
            Self::Enabled { public_key, .. } => Some(*public_key),
        }
    }

    /// Threshold the loaded shares were generated for, if enabled.
    pub fn threshold(&self) -> Option<usize> {
        match self {
            Self::Disabled => None,
            Self::Enabled { threshold, .. } => Some(*threshold),
        }
    }

    pub fn len(&self) -> usize {
        match self {
            Self::Disabled => 0,
            Self::Enabled { keys, .. } => keys.len(),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

pub struct Prestockpile {
    /// Multiplier to increase the stockpile such that stockpiling presignatures does not trigger
    /// the number of triples to be lower than the stockpile limit.
    pub multiplier: u32,
}
pub struct ClusterSpawner {
    pub docker: DockerClient,
    pub release: bool,
    pub env: String,
    pub network: String,
    pub accounts: Vec<Account>,
    pub participants: Vec<Participant>,
    pub tmp_dir: PathBuf,

    pub cfg: NodeConfig,
    pub wait_for_running: bool,
    pub redis: Option<containers::Redis>,
    pub worker: Option<Worker<Sandbox>>,
    pub solana: Option<containers::Solana>,
    pub canton: Option<crate::canton::CantonSandbox>,
    pub program_address: Option<SolanaPubkey>,
    prestockpile: Option<Prestockpile>,
    pub pregenerated_keys: PregeneratedKeys,
    pub use_ethereum: bool,
    pub use_midnight: bool,
    /// Start a TRE (`tronbox/tre`) chain and point every node's Tron watcher at it.
    pub use_tron: bool,
    /// Midnight funding seeds by node index; see [`Self::node_config`].
    pub midnight_funding_seeds: Vec<String>,
    /// Tracks which binary source to use for each node index
    pub node_binary_sources: Vec<NodeBinarySource>,
}

impl Default for ClusterSpawner {
    fn default() -> Self {
        let docker = DockerClient::default();
        let network = thread_network_name(&docker);

        let mut tmp_dir = execute::target_dir().expect("unable to locate target dir");
        // Create a unique temporary directory for this test run to avoid conflicts
        tmp_dir.push(format!("tmp_{}", network));

        let nodes = 3;
        let threshold = 2;
        let cfg = NodeConfig {
            nodes,
            threshold,
            ..Default::default()
        };

        Self {
            docker,
            release: true,
            env: ENV.to_string(),
            network,
            accounts: Vec::with_capacity(cfg.nodes),
            participants: Vec::with_capacity(cfg.nodes),
            tmp_dir,

            cfg,
            wait_for_running: true,
            redis: None,
            worker: None,
            solana: None,
            canton: None,
            program_address: None,
            prestockpile: Some(Prestockpile { multiplier: 4 }),
            pregenerated_keys: PregeneratedKeys::load(nodes, threshold).unwrap(),
            use_ethereum: false,
            use_midnight: false,
            use_tron: false,
            midnight_funding_seeds: Vec::new(),
            node_binary_sources: vec![NodeBinarySource::CurrentCode; nodes],
        }
    }
}

impl ClusterSpawner {
    pub async fn init_network(self) -> anyhow::Result<Self> {
        self.docker.create_network(&self.network).await?;
        Ok(self)
    }

    /// This function removes old networks left over as a result of test
    /// interruption.
    /// Two behaviours to note:
    /// 1.Containers kept by just to / just tk (TESTCONTAINERS=keep) are removed by the next test run.
    /// 2.The process check only sees processes on this machine. On a shared Docker daemon, for example
    /// act or a devcontainer using the host's Docker socket, another environment's tests that are still
    /// running would look dead and have their containers force-removed.
    pub async fn cleanup_old_networks(&self) -> anyhow::Result<()> {
        let mut current_networks = self
            .docker
            .list_test_networks()
            .await
            .map_err(anyhow::Error::new)?;

        let system = sysinfo::System::new_with_specifics(
            RefreshKind::new().with_processes(ProcessRefreshKind::new()),
        );
        let live_processes = system.processes();

        let dead_networks: Vec<String> = current_networks
            .drain(..)
            .map(|network| (network.name, network.created))
            .filter_map(|(maybe_network_name, maybe_network_created)| {
                maybe_network_name
                    .clone()
                    .and_then(|network_name| {
                        network_name
                            .clone()
                            .strip_prefix("mpc_it_")
                            .and_then(|r| r.split('_').next())
                            .and_then(|p| p.parse::<Pid>().ok())
                            .map(|p| (network_name, p))
                    })
                    .and_then(|(network_name, pid)| {
                        let process = live_processes.get(&pid);
                        if let Some(process) = process {
                            if process.start_time()
                                > maybe_network_created?.unix_timestamp().max(0) as u64
                            {
                                Some(network_name)
                            } else {
                                None
                            }
                        } else {
                            Some(network_name)
                        }
                    })
            })
            .collect();

        self.docker.remove_dead_networks(dead_networks).await?;

        Ok(())
    }

    pub fn nodes(mut self, nodes: usize) -> Self {
        self.cfg.nodes = nodes;
        // Resize the binary sources vector to match
        self.node_binary_sources
            .resize(nodes, NodeBinarySource::CurrentCode);
        self
    }

    /// Add nodes running the latest release binary under target/compat/latest.
    pub fn latest_release_nodes(mut self, count: usize) -> Self {
        let current_len = self.node_binary_sources.len();
        self.node_binary_sources
            .extend((0..count).map(|_| NodeBinarySource::LatestRelease));
        self.cfg.nodes = current_len + count;
        self
    }

    pub fn threshold(mut self, threshold: usize) -> Self {
        self.cfg.threshold = threshold;
        self
    }

    pub fn protocol(mut self, protocol: ProtocolConfig) -> Self {
        self.cfg.protocol = protocol;
        self
    }

    pub fn config(mut self, cfg: NodeConfig) -> Self {
        self.cfg = cfg;
        self
    }

    pub fn with_config(mut self, call: impl FnOnce(&mut NodeConfig)) -> Self {
        call(&mut self.cfg);
        self
    }

    pub fn disable_prestockpile(mut self) -> Self {
        self.prestockpile = None;
        self
    }

    pub fn prestockpile(mut self, multiplier: u32) -> Self {
        self.prestockpile = Some(Prestockpile { multiplier });
        self
    }

    /// The stockpile `host` applies before the contract starts, which it can only
    /// do with pregenerated keys.
    pub(crate) fn host_prestockpile(&self) -> Option<&Prestockpile> {
        self.prestockpile
            .as_ref()
            .filter(|_| self.pregenerated_keys.is_enabled())
    }

    /// Never use pregenerated fixture keys: generate fresh keys with the
    /// full protocol instead. Callers that must exercise key generation
    /// (e.g. the release-compat test, or `--full-keygen`) need this even
    /// when a fixture exists for their `(nodes, threshold)`.
    pub fn disable_pregenerated_keys(mut self) -> Self {
        self.pregenerated_keys = PregeneratedKeys::Disabled;
        self
    }

    fn load_pregenerated_keys(mut self) -> Self {
        // Reload when the preloaded fixture does not match the requested
        // (nodes, threshold) pair — matching on node count alone would
        // silently keep e.g. 2-of-3 shares for a threshold-3 contract.
        let mismatch = self.pregenerated_keys.is_enabled()
            && (self.pregenerated_keys.len() != self.cfg.nodes
                || self.pregenerated_keys.threshold() != Some(self.cfg.threshold));
        if mismatch {
            self.pregenerated_keys = PregeneratedKeys::load(self.cfg.nodes, self.cfg.threshold)
                .unwrap_or(PregeneratedKeys::Disabled);
        }
        self
    }

    /// Configures the cluster to spawn with Solana sandbox.
    /// This method sets up a Solana test validator and configures the SolConfig.
    pub fn solana(mut self) -> Self {
        // Enable Solana by setting a placeholder if not already configured
        if self.cfg.sol.is_none() {
            self.cfg.sol = Some(SolConfig {
                account_sk: String::new().into(), // Will be filled in later
                rpc_http_url: placeholder_url(),  // Will be filled in later
                program_address: placeholder_program_address(), // Will be filled in later
                indexer: Default::default(),
            });
        }
        self
    }

    /// Set the Solana program address to watch for events.
    pub fn program_address(mut self, address: SolanaPubkey) -> Self {
        self.program_address = Some(address);
        self
    }

    pub fn env(mut self, env: &str) -> Self {
        self.env = env.to_string();
        self
    }

    pub fn ethereum(mut self) -> Self {
        self.use_ethereum = true;
        self
    }

    pub fn midnight(mut self) -> Self {
        self.use_midnight = true;
        self
    }

    pub fn tron(mut self) -> Self {
        self.use_tron = true;
        self
    }

    /// Node `index`'s config; see [`node_config`].
    pub fn node_config(&self, index: usize) -> anyhow::Result<NodeConfig> {
        node_config(&self.cfg, &self.midnight_funding_seeds, index)
    }

    pub fn canton(mut self) -> Self {
        if self.cfg.canton.is_none() {
            self.cfg.canton = Some(CantonConfig {
                json_api_url: placeholder_url(),
                json_api_ws_url: placeholder_url(),
                auth: CantonAuthConfig {
                    token_url: placeholder_url(),
                    client_id: String::new(),
                    client_secret: String::new().into(),
                    audience: String::new(),
                    scope: None,
                },
                ledger_api_user: String::new(),
                party_id: String::new(),
                signer_contract_id: String::new(),
                signer_template_id: String::new(),
            });
        }
        self
    }

    pub fn account_id(&self, idx: usize) -> AccountId {
        if idx >= self.accounts.len() {
            panic!("Account index out of bounds: {idx}");
        }
        self.accounts[idx].id().clone()
    }

    /// Create accounts for the nodes
    pub async fn create_accounts(&mut self, worker: &Worker<Sandbox>) {
        if self.accounts.len() >= self.cfg.nodes {
            // accounts already created, don't create anymore.
            return;
        }

        for i in 0..self.cfg.nodes {
            self.accounts
                .push(dev_gen_indexed(worker, i).await.unwrap());
        }
        self.participants
            .extend((0..self.accounts.len() as u32).map(Participant::from));
    }

    pub(crate) fn docker_network(&self) -> DockerNetwork {
        DockerNetwork::from_parts(self.docker.clone(), self.network.clone())
    }

    pub async fn spawn_redis(&self) -> anyhow::Result<containers::Redis> {
        containers::Redis::run(&self.docker_network()).await
    }

    pub async fn spawn_solana(&self) -> containers::Solana {
        containers::Solana::run().await
    }

    /// Prespawns a redis instance where we're able to make use of it before the nodes are spun
    /// up and are in running phase. This redis instance will be reused when the whole environment
    /// is setup.
    pub async fn prespawn_redis(&mut self) -> anyhow::Result<&containers::Redis> {
        self.redis = Some(self.spawn_redis().await?);
        self.redis
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("redis was just prespawned above"))
    }

    /// Grabs the underlying redis instance that was prespawned, or if not prespawned, create a
    /// new one from start up.
    pub async fn take_redis(&mut self) -> anyhow::Result<containers::Redis> {
        match self.redis.take() {
            Some(redis) => Ok(redis),
            None => self.spawn_redis().await,
        }
    }

    pub async fn prespawn_sandbox(&mut self) -> anyhow::Result<&Worker<Sandbox>> {
        if self.worker.is_none() {
            self.worker = Some(spawn_sandbox_with_retry().await?);
        }
        Ok(self.worker.as_ref().unwrap())
    }

    pub async fn take_worker(&mut self) -> Worker<Sandbox> {
        match self.worker.take() {
            Some(worker) => worker,
            None => spawn_sandbox_with_retry()
                .await
                .expect("failed to spawn sandbox"),
        }
    }

    pub async fn run(&mut self) -> anyhow::Result<Nodes> {
        crate::run(self).await
    }
}

impl IntoFuture for ClusterSpawner {
    type Output = anyhow::Result<Cluster>;
    type IntoFuture = std::pin::Pin<Box<dyn Future<Output = Self::Output> + Send>>;

    fn into_future(mut self) -> Self::IntoFuture {
        Box::pin(async move {
            // Ignoring the error so error in cleanup does not prevent cluster spawning
            match self.cleanup_old_networks().await {
                Ok(()) => tracing::info!("cleaned up old networks"),
                Err(e) => tracing::warn!(error = %e, "failed to cleanup old networks"),
            }

            self = self.load_pregenerated_keys().init_network().await?;

            // Check if Solana is enabled and spawn if needed
            if self.cfg.sol.is_some() {
                // Start Solana test validator
                let solana = self.spawn_solana().await;

                // Deploy the core contracts and get the program address
                let program_address = if let Some(addr) = self.program_address {
                    // Use provided program address
                    addr
                } else {
                    // Deploy the contract and use the deployed program address
                    solana.deploy_contract().await?
                };

                let sol_config = solana.get_config(program_address);
                self.cfg.sol = Some(sol_config);

                // Store the Solana container for potential later use
                self.solana = Some(solana);
            }

            if self.cfg.canton.is_some() && self.canton.is_none() {
                let sandbox = crate::canton::CantonSandbox::run().await?;
                self.cfg.canton = Some(sandbox.get_config());
                self.canton = Some(sandbox);
            }

            let midnight = if self.use_midnight {
                let root_public_key = self
                    .pregenerated_keys
                    .public_key()
                    .ok_or_else(|| anyhow::anyhow!(
                        "Midnight real-stack tests require pregenerated MPC keys so the caller response key exists before node startup"
                    ))?;
                let midnight =
                    crate::midnight::MidnightContext::run(&self, root_public_key).await?;
                self.cfg.midnight = Some(midnight.config.clone());
                self.midnight_funding_seeds = midnight.publisher_seeds.clone();
                Some(midnight)
            } else {
                None
            };

            let nodes = self.run().await?;
            let stockpiled_in_host = self.host_prestockpile().is_some();
            let connector = near_jsonrpc_client::JsonRpcClient::new_client();
            let jsonrpc_client = connector.connect(nodes.ctx().worker.rpc_addr());
            let rpc_client = near_fetch::Client::from_client(jsonrpc_client);

            let cluster = Cluster {
                cfg: self.cfg,
                rpc_client,
                http_client: reqwest::Client::default(),
                account_idx: nodes.len(),
                solana: self.solana.take(),
                canton: self.canton.take(),
                midnight,
                nodes,
            };

            if self.wait_for_running {
                cluster.wait().running().nodes_running().await?;

                if let Some(prestockpile) = &self.prestockpile {
                    if !stockpiled_in_host {
                        cluster.stockpile(prestockpile).await;
                    }
                    cluster.wait_stockpiled().await;
                }
            }

            Ok(cluster)
        })
    }
}

/// `cfg` for node `index`. A Midnight publisher assumes it alone spends its funding wallet's
/// DUST, so every Midnight node needs its own seed; falling back to the shared one would race
/// another node's publisher.
fn node_config(
    cfg: &NodeConfig,
    midnight_funding_seeds: &[String],
    index: usize,
) -> anyhow::Result<NodeConfig> {
    let mut cfg = cfg.clone();
    if let Some(midnight) = cfg.midnight.as_mut() {
        midnight.publisher.funding_seed = midnight_funding_seeds
            .get(index)
            .with_context(|| {
                format!(
                    "no Midnight funding seed for node {index} ({} funded)",
                    midnight_funding_seeds.len()
                )
            })?
            .clone()
            .into();
    }
    Ok(cfg)
}

/// Spawn a near sandbox with retry logic to handle potential transient failures (i.e., due to CPU contention)
async fn spawn_sandbox_with_retry() -> anyhow::Result<Worker<Sandbox>> {
    let mut last_err = None;
    for attempt in 1..=5 {
        match near_workspaces::sandbox_with_version(SANDBOX_VERSION).await {
            Ok(worker) => return Ok(worker),
            Err(e) => {
                tracing::warn!(
                    attempt,
                    "failed to spawn near sandbox within timeout, retrying: {e}"
                );
                last_err = Some(e);
                // Give the OS a moment to breathe before trying again
                tokio::time::sleep(std::time::Duration::from_secs(2)).await;
            }
        }
    }
    anyhow::bail!(
        "failed to spawn near sandbox after 5 attempts: {:?}",
        last_err
    )
}

#[cfg(test)]
mod tests {
    use mpc_chain_midnight::{MidnightAddress, MidnightConfig, PublisherConfig};

    use super::{PregeneratedKeys, SUPPORTED_PREGENERATED, node_config, pregenerated_keys_fixture};
    use crate::NodeConfig;
    use secrecy::ExposeSecret as _;

    fn midnight_cfg() -> NodeConfig {
        NodeConfig {
            midnight: Some(MidnightConfig {
                node_url: "http://127.0.0.1:9944".parse().unwrap(),
                central_address: MidnightAddress::from_bytes([0; 32]),
                responder_address: MidnightAddress::from_bytes([1; 32]),
                publisher: PublisherConfig {
                    funding_seed: "04".repeat(32).into(),
                    ..Default::default()
                },
                rpc: Default::default(),
                indexer: Default::default(),
            }),
            ..Default::default()
        }
    }

    #[test]
    fn each_midnight_node_gets_its_own_funding_seed() {
        let seeds = ["04", "05", "06"].map(|byte| byte.repeat(32));
        for (index, seed) in seeds.iter().enumerate() {
            let cfg = node_config(&midnight_cfg(), &seeds, index).unwrap();
            assert_eq!(
                cfg.midnight.unwrap().publisher.funding_seed.expose_secret(),
                seed.as_str()
            );
        }
    }

    #[test]
    fn midnight_node_without_funding_seed_is_an_error() {
        let seeds = ["04", "05"].map(|byte| byte.repeat(32));
        assert!(node_config(&midnight_cfg(), &seeds, 2).is_err());
    }

    #[test]
    fn every_supported_combo_has_a_loadable_fixture_with_one_public_key() {
        // Pin the exact supported set: adding a match arm to
        // `pregenerated_keys_fixture` without listing it here (or vice
        // versa) must fail this test in either direction.
        assert_eq!(SUPPORTED_PREGENERATED, [(2, 2), (3, 2), (5, 4)]);
        for (nodes, threshold) in SUPPORTED_PREGENERATED {
            assert!(
                pregenerated_keys_fixture(nodes, threshold).is_some(),
                "supported combo {nodes}/{threshold} has no fixture"
            );
            let loaded = PregeneratedKeys::load(nodes, threshold)
                .unwrap_or_else(|| panic!("fixture for {nodes}/{threshold} must load"));
            assert!(loaded.is_enabled());
            assert_eq!(loaded.len(), nodes, "{nodes}/{threshold} share count");
            assert_eq!(loaded.threshold(), Some(threshold));
            let public_key = loaded.public_key().expect("fixture public key");
            for (participant, info) in match &loaded {
                PregeneratedKeys::Enabled { keys, .. } => keys,
                PregeneratedKeys::Disabled => panic!("checked enabled above"),
            } {
                assert_eq!(
                    info.public_key, public_key,
                    "participant {participant:?} in {nodes}/{threshold} fixture"
                );
            }
        }
        for combo in [(1, 1), (3, 3), (4, 2), (4, 3), (5, 5)] {
            assert!(
                pregenerated_keys_fixture(combo.0, combo.1).is_none(),
                "unsupported combo {combo:?} unexpectedly has a fixture"
            );
            assert!(PregeneratedKeys::load(combo.0, combo.1).is_none());
        }
    }

    #[test]
    fn threshold_subset_of_each_fixture_reconstructs_its_public_key() {
        use k256::Scalar;
        use k256::elliptic_curve::sec1::ToEncodedPoint as _;

        // A fixture whose shares were corrupted (but whose JSON still
        // parses and whose stored public key is self-consistent) must
        // fail here: Shamir-interpolate the first `threshold` shares at
        // x = participant + 1 back to x = 0 and check secret*G.
        for (nodes, threshold) in SUPPORTED_PREGENERATED {
            let loaded = PregeneratedKeys::load(nodes, threshold).expect("supported fixture loads");
            let PregeneratedKeys::Enabled {
                keys, public_key, ..
            } = &loaded
            else {
                panic!("checked enabled above");
            };
            let subset: Vec<(u32, Scalar)> = keys
                .iter()
                .take(threshold)
                .map(|(participant, info)| {
                    // Participant ids are 0-based; shares sit at x = id + 1.
                    let x = u32::from(*participant) + 1;
                    (x, info.private_share)
                })
                .collect();
            assert_eq!(subset.len(), threshold);

            let mut secret = Scalar::ZERO;
            for (xi, yi) in &subset {
                let mut numerator = Scalar::ONE;
                let mut denominator = Scalar::ONE;
                for (xj, _) in &subset {
                    if xj == xi {
                        continue;
                    }
                    // Lagrange basis at 0: prod(-xj) / prod(xi - xj).
                    numerator *= -Scalar::from(*xj);
                    denominator *= Scalar::from(*xi) - Scalar::from(*xj);
                }
                secret += *yi * numerator * denominator.invert().unwrap();
            }

            let reconstructed = (k256::ProjectivePoint::GENERATOR * secret).to_affine();
            let expected = public_key.to_encoded_point(false);
            assert_eq!(
                reconstructed.to_encoded_point(false),
                expected,
                "{nodes}/{threshold} fixture shares do not reconstruct its public key"
            );
        }
    }

    #[test]
    fn node_without_midnight_needs_no_funding_seed() {
        let cfg = node_config(&NodeConfig::default(), &[], 0).unwrap();
        assert!(cfg.midnight.is_none());
    }
}
