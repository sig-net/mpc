use std::cell::RefCell;
use std::collections::HashMap;
use std::env;
use std::path::PathBuf;
use std::process::Stdio;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};
use url::Url;

use crate::NodeConfig;
use crate::cluster::spawner::ClusterSpawner;
use crate::utils::{pick_preferred_or_unused_port, pick_preferred_or_unused_port_block};

use anchor_client::anchor_lang::{InstructionData, ToAccountMetas, solana_program::system_program};
use anyhow::{Context, anyhow};
use async_process::{Child, Command};
use backon::{ExponentialBuilder, Retryable};
use bollard::Docker;
use bollard::errors::Error as DockerError;
use bollard::models::{Ipam, Network, NetworkCreateRequest, PortBinding};
use bollard::query_parameters::{
    ListContainersOptions, ListNetworksOptionsBuilder, RemoveContainerOptions,
};
use cait_sith::protocol::Participant;
use cait_sith::triples::{TriplePub, TripleShare};
use deadpool_redis::redis;
use deadpool_redis::{Config as RedisPoolConfig, Pool as RedisPool, Runtime as RedisRuntime};
use elliptic_curve::rand_core::OsRng;
use k256::Secp256k1;
use mpc_chain_solana::SolConfig;
use mpc_chain_solana::solana_signet_program::client::{accounts, args};
use mpc_contract::primitives::Participants;
use mpc_node::protocol::presignature::Presignature;
use mpc_node::protocol::triple::Triple;
use mpc_node::storage::triple_storage::TriplePair;
use mpc_primitives::{Chain, KeyVersion};
use near_account_id::AccountId;
use reqwest::Client;
use serde_json::json;
use solana_pubsub_client::nonblocking::pubsub_client::PubsubClient as SolanaPubsubClient;
use solana_rpc_client::nonblocking::rpc_client::RpcClient as SolanaRpcClient;
use solana_rpc_client_api::config::RpcSendTransactionConfig;
use solana_sdk::pubkey::Pubkey as SolanaPubkey;
use solana_sdk::signature::Keypair as SolanaKeypair;
use solana_sdk::signature::{EncodableKey as _, Signature as SolanaSignature};
use solana_sdk::signer::{SeedDerivable as _, Signer as _};
use testcontainers::ContainerAsync;
use testcontainers::core::error::{ClientError, TestcontainersError};
use testcontainers::{
    GenericImage, ImageExt,
    core::{IntoContainerPort, WaitFor},
    runners::AsyncRunner,
};
use tokio::runtime::Builder;
use tokio::time::sleep;
use tracing;

// Backoff configuration for Redis host-port readiness checks
const REDIS_PING_MIN_DELAY_MS: u64 = 200;
const REDIS_PING_MAX_DELAY_SECS: u64 = 2;
const REDIS_PING_MAX_TIMES: usize = 15;

pub type Container = ContainerAsync<GenericImage>;

pub(crate) async fn start_container_with_network_retry<I, R, F>(
    mut build: F,
    network: &str,
) -> Result<ContainerAsync<I>, TestcontainersError>
where
    I: testcontainers::Image,
    R: AsyncRunner<I>,
    F: FnMut() -> R,
{
    const ATTEMPTS: usize = 10;

    for attempt in 1..=ATTEMPTS {
        match build().start().await {
            Ok(container) => return Ok(container),
            Err(TestcontainersError::Client(ClientError::StartContainer(
                DockerError::DockerResponseServerError {
                    status_code: 404,
                    message,
                },
            ))) if message.contains("failed to set up container networking") => {
                if attempt == ATTEMPTS {
                    return Err(TestcontainersError::Client(ClientError::StartContainer(
                        DockerError::DockerResponseServerError {
                            status_code: 404,
                            message,
                        },
                    )));
                }

                tracing::debug!(network = %network, attempt, "waiting for docker network to become available");
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            Err(TestcontainersError::Client(ClientError::PullImage { descriptor, err })) => {
                if attempt == ATTEMPTS {
                    return Err(TestcontainersError::Client(ClientError::PullImage {
                        descriptor,
                        err,
                    }));
                }

                tracing::warn!(
                    %descriptor,
                    %err,
                    attempt,
                    "retrying container start after image pull failure"
                );
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
            Err(e) => return Err(e),
        }
    }

    unreachable!("retry loop must return or fail")
}

#[derive(Clone)]
pub struct DockerClient {
    pub docker: Docker,
}

impl DockerClient {
    pub async fn get_network_ip_address(
        &self,
        container: &Container,
        network: &str,
    ) -> anyhow::Result<String> {
        let network_settings = self
            .docker
            .inspect_container(container.id(), None)
            .await?
            .network_settings
            .ok_or_else(|| anyhow!("missing NetworkSettings on container '{}'", container.id()))?;
        let ip_address = network_settings
            .networks
            .ok_or_else(|| {
                anyhow!(
                    "missing NetworkSettings.Networks on container '{}'",
                    container.id()
                )
            })?
            .get(network)
            .cloned()
            .ok_or_else(|| {
                anyhow!(
                    "container '{}' is not a part of network '{}'",
                    container.id(),
                    network
                )
            })?
            .ip_address
            .ok_or_else(|| {
                anyhow!(
                    "container '{}' belongs to network '{}', but is not assigned an IP address",
                    container.id(),
                    network
                )
            })?;

        Ok(ip_address)
    }

    pub async fn create_network(&self, network: &str) -> anyhow::Result<()> {
        let create_network_request = NetworkCreateRequest {
            name: network.to_string(),
            driver: Some(if cfg!(windows) {
                "transparent".to_string()
            } else {
                "bridge".to_string()
            }),
            ipam: Some(Ipam::default()),
            ..Default::default()
        };
        // Concurrent test threads have a race condition on creating this!
        // => Treat 409 Conflict (network already exists) as success and continue.
        match self.docker.create_network(create_network_request).await {
            Ok(_) => Ok(()),
            Err(bollard::errors::Error::DockerResponseServerError {
                status_code: 409, ..
            }) => Ok(()),
            Err(e) => Err(e.into()),
        }
    }

    pub async fn list_test_networks(&self) -> Result<Vec<Network>, bollard::errors::Error> {
        let mut filters = HashMap::new();
        filters.insert("name", vec!["^mpc_it_"]);
        let options = ListNetworksOptionsBuilder::default()
            .filters(&filters)
            .build();
        self.docker.list_networks(Some(options)).await
    }

    pub async fn remove_dead_networks(
        &self,
        networks: Vec<String>,
    ) -> Result<(), bollard::errors::Error> {
        let options = ListContainersOptions {
            all: true,
            limit: None,
            size: false,
            filters: Some(HashMap::from_iter([(
                "network".to_string(),
                networks.clone(),
            )])),
        };
        let containers = self.docker.list_containers(Some(options)).await?;

        for container in containers {
            if let Some(container_id) = container.id {
                match self
                    .docker
                    .remove_container(
                        &container_id,
                        Some(RemoveContainerOptions {
                            force: true,
                            ..Default::default()
                        }),
                    )
                    .await
                {
                    Ok(_) => tracing::info!(container_id = %container_id, "removed container"),
                    Err(e) => {
                        tracing::warn!(container_id = %container_id, error = %e, "failed to remove container")
                    }
                }
            }
        }

        for network in networks {
            match self.docker.remove_network(&network).await {
                Ok(_) => tracing::info!(network = %network, "removed network"),
                Err(e) => {
                    tracing::warn!(network = %network, error = %e, "failed to remove network")
                }
            }
        }

        Ok(())
    }

    /// Try and remove the docker network
    pub fn best_effort_remove_network(&self, network: String) {
        let docker = self.docker.clone();
        let network_for_join_log = network.clone();
        let network_for_log = network.clone();
        let join_result = std::thread::spawn(move || {
            let runtime = match Builder::new_current_thread().enable_all().build() {
                Ok(runtime) => runtime,
                Err(e) => {
                    tracing::debug!(network = %network_for_log, "failed to build runtime for network cleanup: {e}");
                    return;
                }
            };

            for attempt in 1..=3 {
                match runtime.block_on(async { docker.remove_network(&network).await }) {
                    Ok(_) => return,
                    Err(e) => {
                        tracing::debug!(network = %network_for_log, attempt, "failed to remove docker network: {e}");
                        if attempt < 3 {
                            std::thread::sleep(Duration::from_millis(100));
                        }
                    }
                }
            }
        })
        .join();

        if join_result.is_err() {
            tracing::debug!(network = %network_for_join_log, "network cleanup thread panicked");
        }
    }
}

impl Default for DockerClient {
    // Docker socket discovery reads HOME to locate the Docker Desktop
    // socket; this is test-harness infrastructure, not node configuration.
    #[allow(clippy::disallowed_methods)]
    fn default() -> Self {
        let timeout = 600;
        let api_version = bollard::API_DEFAULT_VERSION;

        let docker = match bollard::Docker::connect_with_defaults() {
            Ok(docker) => docker,
            Err(default_err) => {
                let home_socket = env::var("HOME")
                    .ok()
                    .map(|home| format!("unix://{home}/.docker/run/docker.sock"));
                let Some(home_socket) = home_socket else {
                    panic!("failed to connect to Docker using defaults: {default_err}");
                };

                bollard::Docker::connect_with_unix(&home_socket, timeout, api_version)
                    .unwrap_or_else(|home_err| {
                        panic!(
                            "failed to connect to Docker using defaults ({default_err}) or Docker Desktop socket {home_socket} ({home_err})"
                        )
                    })
            }
        };

        Self { docker }
    }
}

thread_local! {
    static THREAD_NETWORK_NAME: RefCell<Option<String>> = const { RefCell::new(None) };
    static THREAD_NETWORK_CLEANUP: RefCell<Option<ThreadNetworkCleanup>> = const { RefCell::new(None) };
}

static NEXT_NETWORK_SLOT: AtomicUsize = AtomicUsize::new(0);

struct ThreadNetworkCleanup {
    docker: DockerClient,
    network: String,
}

impl Drop for ThreadNetworkCleanup {
    fn drop(&mut self) {
        self.docker.best_effort_remove_network(self.network.clone());
    }
}

pub(crate) fn thread_network_name(docker: &DockerClient) -> String {
    THREAD_NETWORK_NAME.with(|name_cell| {
        let mut name = name_cell.borrow_mut();
        if let Some(name) = name.as_ref() {
            return name.clone();
        }

        let slot = NEXT_NETWORK_SLOT.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let network = format!("mpc_it_{}_{}", pid, slot);
        THREAD_NETWORK_CLEANUP.with(|cleanup_cell| {
            *cleanup_cell.borrow_mut() = Some(ThreadNetworkCleanup {
                docker: docker.clone(),
                network: network.clone(),
            });
        });
        *name = Some(network.clone());
        network
    })
}

/// Docker bridge network for container-backed tests and clusters.
#[derive(Clone)]
pub struct DockerNetwork {
    pub(crate) docker: DockerClient,
    pub(crate) name: String,
}

impl DockerNetwork {
    /// Creates (or reuses) a Docker network named for the current thread, removed when that thread exits.
    ///
    /// The name is per-thread, not per-task: under a multi-thread runtime a task can migrate
    /// between threads across `.await` points, so this is a cleanup convenience, not an
    /// isolation guarantee between concurrent callers.
    pub async fn new() -> anyhow::Result<Self> {
        let docker = DockerClient::default();
        let name = thread_network_name(&docker);
        docker.create_network(&name).await?;
        Ok(Self { docker, name })
    }

    /// Creates (or reuses) a named Docker network.
    ///
    /// Unlike [`DockerNetwork::new`], a named network is not removed when the
    /// current thread exits; the caller owns its cleanup.
    pub async fn named(name: impl Into<String>) -> anyhow::Result<Self> {
        let docker = DockerClient::default();
        let name = name.into();
        docker.create_network(&name).await?;
        Ok(Self { docker, name })
    }

    /// Wraps an existing Docker client and network name without creating or registering cleanup.
    pub fn from_parts(docker: DockerClient, name: impl Into<String>) -> Self {
        Self {
            docker,
            name: name.into(),
        }
    }
}

/// How Redis and Anvil are provided, selected by `MPC_STACK_SIDECAR_MODE`:
/// `docker` (the default) runs sibling containers through the daemon
/// socket; `process` spawns `redis-server`/`anvil` child processes
/// instead. The mpc-stack OCI image runs in `process` mode, so it needs
/// a Docker daemon only for the Midnight preset's containers.
fn sidecar_mode(value: Option<&str>) -> anyhow::Result<bool> {
    match value {
        None | Some("docker") => Ok(false),
        Some("process") => Ok(true),
        Some(other) => anyhow::bail!(
            "invalid MPC_STACK_SIDECAR_MODE '{other}' (expected 'docker' or 'process')"
        ),
    }
}

/// Whether Redis/Anvil should run as child processes (see [`sidecar_mode`]).
// `MPC_STACK_SIDECAR_MODE` is operator configuration of this harness
// binary, read here like the other harness env adapters in this crate.
#[allow(clippy::disallowed_methods)]
fn process_sidecars() -> anyhow::Result<bool> {
    sidecar_mode(std::env::var("MPC_STACK_SIDECAR_MODE").ok().as_deref())
}

/// Whether this process runs inside the mpc-stack container image. There,
/// sibling containers (Midnight node/indexer/proof server, GCS emulator)
/// are reached by Docker network IP rather than host-mapped loopback
/// ports, which would land in this container's network namespace instead
/// of the host's.
// `MPC_STACK_IN_CONTAINER` is set by the image itself (see
// `docker/mpc-stack.Dockerfile`), not by node configuration.
#[allow(clippy::disallowed_methods)]
pub(crate) fn in_container() -> bool {
    matches!(
        std::env::var("MPC_STACK_IN_CONTAINER").ok().as_deref(),
        Some("1") | Some("true")
    )
}

pub struct Redis {
    pub inner: RedisInner,
    pub internal_address: Url,
    pub external_address: String,
}

/// How a [`Redis`] instance is hosted; dropping it stops the container or
/// kills the child process.
pub enum RedisInner {
    Container(Box<Container>),
    Process(Child),
}

impl Redis {
    /// The backing container, when running in Docker mode.
    pub fn container(&self) -> Option<&Container> {
        match &self.inner {
            RedisInner::Container(container) => Some(container.as_ref()),
            RedisInner::Process(_) => None,
        }
    }
}

impl Redis {
    const DEFAULT_REDIS_PORT: u16 = 6379;

    /// Starts a Redis container on a thread-scoped Docker network.
    pub async fn start() -> anyhow::Result<Self> {
        let network = DockerNetwork::new().await?;
        Self::run(&network).await
    }

    pub async fn run(network: &DockerNetwork) -> anyhow::Result<Self> {
        Self::run_with_debug(network, false).await
    }

    /// Start the benchmark Redis with DEBUG commands enabled.
    pub async fn run_for_benchmark(network: &DockerNetwork) -> anyhow::Result<Self> {
        Self::run_with_debug(network, true).await
    }

    async fn run_with_debug(network: &DockerNetwork, enable_debug: bool) -> anyhow::Result<Self> {
        if process_sidecars()? {
            return Self::run_process(enable_debug).await;
        }
        tracing::info!("Running Redis container...");
        let password = enable_debug.then(|| uuid::Uuid::new_v4().simple().to_string());
        let container = start_container_with_network_retry(
            || {
                let container = GenericImage::new("redis", "7.4.12@sha256:2e3eb11462c4e3759e6972678dd051d150ff54b1e60714b3c33b701260172a90")
                    .with_exposed_port(Self::DEFAULT_REDIS_PORT.tcp())
                    .with_wait_for(WaitFor::message_on_stdout("Ready to accept connections"))
                    .with_network(&network.name);
                if let Some(password) = &password {
                    container
                        .with_cmd(vec![
                            "redis-server",
                            "--enable-debug-command",
                            "yes",
                            "--requirepass",
                            password,
                        ])
                        .with_host_config_modifier(|config| {
                            config.publish_all_ports = Some(false);
                            config.port_bindings = Some(HashMap::from([(
                                "6379/tcp".to_string(),
                                Some(vec![PortBinding {
                                    host_ip: Some("127.0.0.1".to_string()),
                                    host_port: Some(String::new()),
                                }]),
                            )]));
                        })
                } else {
                    container
                }
            },
            &network.name,
        )
        .await
        .context("failed to start Redis container")?;
        let network_ip = network
            .docker
            .get_network_ip_address(&container, &network.name)
            .await
            .context("failed to get Redis container network IP")?;

        let credentials = password
            .as_ref()
            .map(|p| format!(":{p}@"))
            .unwrap_or_default();
        let external_address = format!(
            "redis://{credentials}{}:{}",
            network_ip,
            Self::DEFAULT_REDIS_PORT
        );

        // The port mapping can lag the container start when several containers come
        // up at once (PortNotExposed), so give Docker a moment before giving up.
        let host_port = {
            let mut attempts = 0;
            loop {
                match container.get_host_port_ipv4(Self::DEFAULT_REDIS_PORT).await {
                    Ok(port) => break port,
                    Err(err) if attempts < 5 => {
                        attempts += 1;
                        tracing::warn!(?err, attempts, "redis port not mapped yet; retrying");
                        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
                    }
                    Err(err) => {
                        anyhow::bail!("redis container port mapping failed: {err:?}")
                    }
                }
            }
        };
        let internal_address: Url = format!("redis://{credentials}127.0.0.1:{host_port}")
            .parse()
            .expect("a valid url");

        Self::wait_for_host_port_readiness(&internal_address).await;

        tracing::info!(network_ip, host_port, "Redis container is running");

        Ok(Self {
            inner: RedisInner::Container(Box::new(container)),
            internal_address,
            external_address,
        })
    }

    /// Spawn `redis-server` as a child process bound to loopback. Used in
    /// `process` sidecar mode (the OCI image); nodes are child processes
    /// of the same parent, so loopback addressing stays consistent.
    async fn run_process(enable_debug: bool) -> anyhow::Result<Self> {
        let password = enable_debug.then(|| uuid::Uuid::new_v4().simple().to_string());
        let port = crate::utils::pick_unused_port().await?;
        let mut cmd = Command::new("redis-server");
        cmd.args([
            "--port",
            &port.to_string(),
            "--bind",
            "127.0.0.1",
            "--save",
            "",
            "--appendonly",
            "no",
        ]);
        if let Some(password) = &password {
            cmd.args(["--requirepass", password, "--enable-debug-command", "yes"]);
        }
        cmd.stdout(Stdio::null())
            .stderr(Stdio::inherit())
            .kill_on_drop(true);
        let process = cmd.spawn().context(
            "failed to spawn redis-server; is it installed? (the mpc-stack image bundles it)",
        )?;
        let credentials = password
            .as_ref()
            .map(|p| format!(":{p}@"))
            .unwrap_or_default();
        let internal_address: Url = format!("redis://{credentials}127.0.0.1:{port}")
            .parse()
            .expect("a valid url");
        Self::wait_for_ping(&internal_address)
            .await
            .context("redis-server process did not become ready")?;
        let external_address = internal_address.to_string();
        tracing::info!(port, "Redis process is running");
        Ok(Self {
            inner: RedisInner::Process(process),
            internal_address,
            external_address,
        })
    }

    async fn wait_for_ping(internal_address: &Url) -> anyhow::Result<()> {
        let cfg = RedisPoolConfig::from_url(internal_address.clone());
        let pool = cfg
            .create_pool(Some(RedisRuntime::Tokio1))
            .expect("valid redis pool config");
        for _ in 0..50 {
            let ping = async {
                let mut conn = pool.get().await.map_err(anyhow::Error::from)?;
                redis::cmd("PING")
                    .query_async::<()>(&mut conn)
                    .await
                    .map_err(anyhow::Error::from)
            };
            if ping.await.is_ok() {
                return Ok(());
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
        anyhow::bail!("redis did not answer PING within 10s")
    }

    /// Wait for the Redis container to be reachable via the host port.
    async fn wait_for_host_port_readiness(internal_address: &Url) {
        let cfg = RedisPoolConfig::from_url(internal_address.clone());
        let pool = cfg
            .create_pool(Some(RedisRuntime::Tokio1))
            .expect("valid redis pool config");

        let ping = || async {
            let mut conn = pool.get().await.map_err(anyhow::Error::from)?;
            redis::cmd("PING")
                .query_async::<()>(&mut conn)
                .await
                .map_err(anyhow::Error::from)
        };

        let strategy = ExponentialBuilder::default()
            .with_min_delay(Duration::from_millis(REDIS_PING_MIN_DELAY_MS))
            .with_max_delay(Duration::from_secs(REDIS_PING_MAX_DELAY_SECS))
            .with_max_times(REDIS_PING_MAX_TIMES);
        if ping
            .retry(&strategy)
            .notify(|err, sleep| {
                tracing::warn!(?err, retry_in = ?sleep, "redis not reachable via host port yet");
            })
            .await
            .is_err()
        {
            tracing::error!("redis never became reachable via host port");
        }
    }

    pub fn pool(&self) -> RedisPool {
        let redis_cfg = RedisPoolConfig::from_url(self.internal_address.clone());
        redis_cfg.create_pool(Some(RedisRuntime::Tokio1)).unwrap()
    }

    pub fn triple_storage(
        &self,
        id: &AccountId,
        me: Participant,
    ) -> mpc_node::storage::TripleStorage {
        TriplePair::ready_storage(&self.pool(), id, me)
    }

    pub fn presignature_storage(
        &self,
        id: &AccountId,
        me: Participant,
    ) -> mpc_node::storage::PresignatureStorage {
        Presignature::ready_storage(&self.pool(), id, me)
    }

    pub async fn stockpile_triples(&self, cfg: &NodeConfig, participants: &Participants, mul: u32) {
        let pool = self.pool();
        let storage = participants
            .participants
            .keys()
            .map(|account_id| {
                let me = Participant::from(
                    *participants
                        .account_to_participant_id
                        .get(account_id)
                        .unwrap(),
                );
                let storage = TriplePair::ready_storage(&pool, account_id, me);
                (me, storage)
            })
            .collect::<HashMap<_, _>>();

        let participant_ids = participants
            .account_to_participant_id
            .values()
            .map(|id| Participant::from(*id))
            .collect::<Vec<_>>();
        let (public, shares): (TriplePub<Secp256k1>, Vec<TripleShare<Secp256k1>>) =
            cait_sith::triples::deal(&mut OsRng, &participant_ids, cfg.threshold);

        // - first/second loop add at least the triple-pair floor per node
        // - third loop: for each pair, store the shares as pairs per node
        let mut num_pairs = 0;
        for owner in &participant_ids {
            let floor = cfg.protocol.min_mine_triple_pairs as usize;
            for _ in 0..(floor * mul as usize) {
                num_pairs += 1;
                let pair_id = rand::random();
                for ((me, triple0), triple1) in participant_ids
                    .iter()
                    .zip(shares_to_triples(&public, &shares))
                    .zip(shares_to_triples(&public, &shares))
                {
                    let pair = TriplePair {
                        id: pair_id,
                        triple0,
                        triple1,
                        holders: Some(participant_ids.clone()),
                    };
                    storage
                        .get(me)
                        .unwrap()
                        .create_slot(pair_id, *owner)
                        .await
                        .unwrap()
                        .insert(pair, *owner)
                        .await;
                }
            }
        }

        tracing::info!("stockpiled {num_pairs} triple pairs");
    }
}

pub struct EthereumSandbox {
    pub inner: EthereumInner,
    pub external_http_endpoint: String,
    pub secret_key: String,
    pub chain_id: u64,
}

/// How an [`EthereumSandbox`] is hosted; dropping it stops the container
/// or kills the child process.
pub enum EthereumInner {
    Container(Box<Container>),
    Process(Child),
}

impl EthereumSandbox {
    const RPC_PORT: u16 = 8545;
    const DEFAULT_CHAIN_ID: u64 = 31337;
    const DEFAULT_MNEMONIC: &'static str =
        "test test test test test test test test test test test junk";

    pub async fn run(network: &DockerNetwork) -> anyhow::Result<Self> {
        if process_sidecars()? {
            return Self::run_process().await;
        }
        let chain_id_arg = Self::DEFAULT_CHAIN_ID.to_string();
        let command = format!(
            "anvil --host 0.0.0.0 --chain-id {} --mnemonic '{}' --block-time 1",
            chain_id_arg,
            Self::DEFAULT_MNEMONIC,
        );

        let container = start_container_with_network_retry(
            || {
                GenericImage::new(
                    "ghcr.io/foundry-rs/foundry",
                    "v1.10.0@sha256:03ca6dc0accb53b6f67278b5a1c70bef984d5a2a2bcb197298c3b6f3b929c798",
                )
                    .with_exposed_port(Self::RPC_PORT.tcp())
                    .with_network(&network.name)
                    .with_cmd(vec![command.clone()])
            },
            &network.name,
        )
        .await?;

        let secret_key = derive_secret_key(Self::DEFAULT_MNEMONIC)?;

        let external_port = container
            .get_host_port_ipv4(Self::RPC_PORT)
            .await
            .context("ethereum sandbox port mapping")?;

        let external_http_endpoint = format!("http://127.0.0.1:{external_port}");

        wait_for_rpc(&external_http_endpoint).await?;

        Ok(Self {
            external_http_endpoint,
            secret_key,
            chain_id: Self::DEFAULT_CHAIN_ID,
            inner: EthereumInner::Container(Box::new(container)),
        })
    }

    /// Spawn `anvil` as a child process on loopback, with the same
    /// mnemonic and chain id as the container mode, so the deployer
    /// key and addresses are identical. Used in `process` sidecar mode
    /// (the OCI image).
    async fn run_process() -> anyhow::Result<Self> {
        let port = crate::utils::pick_unused_port().await?;
        let secret_key = derive_secret_key(Self::DEFAULT_MNEMONIC)?;
        let mut cmd = Command::new("anvil");
        cmd.args([
            "--host",
            "127.0.0.1",
            "--port",
            &port.to_string(),
            "--chain-id",
            &Self::DEFAULT_CHAIN_ID.to_string(),
            "--mnemonic",
            Self::DEFAULT_MNEMONIC,
            "--block-time",
            "1",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::inherit())
        .kill_on_drop(true);
        let process = cmd
            .spawn()
            .context("failed to spawn anvil; is it installed? (the mpc-stack image bundles it)")?;
        let external_http_endpoint = format!("http://127.0.0.1:{port}");
        wait_for_rpc(&external_http_endpoint).await?;
        Ok(Self {
            external_http_endpoint,
            secret_key,
            chain_id: Self::DEFAULT_CHAIN_ID,
            inner: EthereumInner::Process(process),
        })
    }
}

/// A TRE (Tron Runtime Environment) chain: a single-witness java-tron that packs a block
/// only when it has a transaction to pack, and solidifies each block at once.
/// Its genesis block 0 ID is `TronNetwork::Tre`'s pinned constant.
pub struct TronSandbox {
    pub container: Container,
    pub external_http_endpoint: String,
    /// Hex private key of the account `useDefaultPrivateKey` funds with TRX.
    pub funder_private_key: String,
}

impl TronSandbox {
    const HTTP_PORT: u16 = 9090;
    /// Same image as `just test-tron-tre`.
    const IMAGE: (&'static str, &'static str) = (
        "tronbox/tre",
        "2.0.0@sha256:f4332e11df12a9f360639a4546fd046593909630fda48af00b30410c144342f0",
    );
    const FUNDER_PRIVATE_KEY: &'static str =
        "0000000000000000000000000000000000000000000000000000000000000001";

    pub async fn run(spawner: &ClusterSpawner) -> anyhow::Result<Self> {
        let container = start_container_with_network_retry(
            || {
                GenericImage::new(Self::IMAGE.0, Self::IMAGE.1)
                    .with_exposed_port(Self::HTTP_PORT.tcp())
                    .with_wait_for(WaitFor::Nothing)
                    .with_env_var("useDefaultPrivateKey", "true")
                    .with_network(&spawner.network)
            },
            &spawner.network,
        )
        .await
        .context("starting the TRE container")?;
        let external_port = container
            .get_host_port_ipv4(Self::HTTP_PORT)
            .await
            .context("TRE port mapping")?;
        let external_http_endpoint = format!("http://127.0.0.1:{external_port}");
        wait_for_tre(&external_http_endpoint).await?;
        Ok(Self {
            container,
            external_http_endpoint,
            funder_private_key: Self::FUNDER_PRIVATE_KEY.to_string(),
        })
    }
}

/// Each TRE probe gives up after this long, as in `just test-tron-tre`.
const TRE_PROBE_TIMEOUT: Duration = Duration::from_secs(2);

fn tre_client() -> reqwest::Result<Client> {
    Client::builder().timeout(TRE_PROBE_TIMEOUT).build()
}

/// One probe of TRE's accounts list: its HTTP API answers before the accounts are generated.
async fn tre_accounts_listed(client: &Client, endpoint: &str) -> Result<(), String> {
    let response = client
        .get(format!("{endpoint}/admin/accounts"))
        .send()
        .await
        .map_err(|err| err.to_string())?;
    let body = response.text().await.map_err(|err| err.to_string())?;
    if body.contains("Available Accounts") {
        Ok(())
    } else {
        Err(format!("accounts not listed yet: {body:.80}"))
    }
}

async fn wait_for_tre(endpoint: &str) -> anyhow::Result<()> {
    const MAX_ATTEMPTS: usize = 180;
    let client = tre_client()?;
    let mut last_err = None;
    for _ in 0..MAX_ATTEMPTS {
        match tre_accounts_listed(&client, endpoint).await {
            Ok(()) => return Ok(()),
            Err(err) => last_err = Some(err),
        }
        sleep(Duration::from_secs(1)).await;
    }
    Err(anyhow!(
        "TRE at '{endpoint}' did not become ready: {last_err:?}"
    ))
}

async fn wait_for_rpc(endpoint: &str) -> anyhow::Result<()> {
    const MAX_ATTEMPTS: usize = 120;
    let client = Client::new();
    let mut last_err: Option<String> = None;
    let payload = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "eth_chainId",
        "params": []
    });

    for _ in 0..MAX_ATTEMPTS {
        match client.post(endpoint).json(&payload).send().await {
            Ok(response) => {
                if response.status().is_success() {
                    match response.json::<serde_json::Value>().await {
                        Ok(body) if body.get("result").is_some() => return Ok(()),
                        Ok(body) => {
                            last_err = Some(format!("missing result in response: {body:?}"));
                        }
                        Err(err) => {
                            last_err = Some(format!("json parse error: {err}"));
                        }
                    }
                } else {
                    last_err = Some(format!("status {}", response.status()));
                }
            }
            Err(err) => {
                last_err = Some(err.to_string());
            }
        }

        sleep(Duration::from_millis(500)).await;
    }

    Err(anyhow!(
        "ethereum sandbox rpc '{}' did not become ready: {:?}",
        endpoint,
        last_err
    ))
}

fn derive_secret_key(mnemonic: &str) -> anyhow::Result<String> {
    use std::str::FromStr;

    use bip32::{DerivationPath, XPrv};
    use bip39::Mnemonic;

    let mnemonic = Mnemonic::from_str(mnemonic)?;
    let seed = mnemonic.to_seed("");
    let derivation_path = DerivationPath::from_str("m/44'/60'/0'/0/0")?;
    let child_key = XPrv::derive_from_path(seed, &derivation_path)?;
    let bytes = child_key.private_key().to_bytes();

    Ok(format!("0x{}", hex::encode(bytes)))
}

fn shares_to_triples(
    public: &TriplePub<Secp256k1>,
    shares: &[TripleShare<Secp256k1>],
) -> Vec<Triple> {
    shares
        .iter()
        .map(|share| Triple {
            public: public.clone(),
            share: share.clone(),
        })
        .collect()
}

pub struct Solana {
    pub process: Child,
    pub rpc_address: Url,
    pub ws_address: String,
    pub program_keypair: SolanaKeypair,
    pub payer_keypair: SolanaKeypair,
    pub rpc_port: u16,
    pub faucet_port: u16,
    pub rpc_client: SolanaRpcClient,
    ledger_dir: PathBuf,
}

impl Solana {
    /// Program ID hardcoded in the solana program/contract.
    /// Precompiled with https://github.com/sig-net/solana-signet-program
    pub const PROGRAM_PATH: &str = "integration-tests/fixtures/solana/chain_signatures.so";

    /// Fixed keypair for deterministic program address/id. This is embedded in the declare_id!
    /// macro of our Solana program/contract.
    pub fn program_keypair() -> SolanaKeypair {
        SolanaKeypair::from_seed(&[101u8; 32]).unwrap()
    }

    pub async fn run() -> Self {
        tracing::info!("Starting Solana Test Validator process...");

        // Check if solana-test-validator is available
        match Command::new("solana-test-validator")
            .arg("--help")
            .output()
            .await
        {
            Err(_) => {
                if in_container() {
                    // Agave publishes no linux-aarch64 build, so the arm64
                    // image cannot bundle the validator.
                    panic!(
                        "solana-test-validator is not available in this image on this \
                         architecture (Agave publishes no linux-aarch64 build); use the \
                         linux/amd64 image for --preset solana, or run mpc-stack on the host"
                    );
                }
                panic!(
                    "solana-test-validator not found in PATH: install Solana CLI tools via
                    https://docs.solana.com/cli/install-solana-cli-tools"
                );
            }
            Ok(output) if !output.status.success() => {
                panic!("solana-test-validator exists but returned error when checking --help");
            }
            Ok(_) => {
                tracing::info!("found solana-test-validator in PATH");
            }
        }

        // Generate a new keypair for the test validator
        let program_keypair = Solana::program_keypair();
        let payer_keypair = SolanaKeypair::from_seed(&[102u8; 32]).unwrap();

        let mut last_error = None;
        for attempt in 1..=3 {
            // Generate a random base port for THIS specific test process
            let block_index = rand::random::<u16>() % 400;
            let base_port = 10000 + (block_index * 100);

            // Because the preferred port is randomized per-process, Test A and Test B
            // will query completely different areas of the OS port space, avoiding the race condition.
            let rpc_port = pick_preferred_or_unused_port_block(base_port, 2).await;
            let ws_port = rpc_port + 1;

            let faucet_port = pick_preferred_or_unused_port(base_port + 2).await;
            let gossip_port = pick_preferred_or_unused_port(base_port + 3).await;

            let dynamic_port_start = pick_preferred_or_unused_port_block(base_port + 4, 33).await;
            let dynamic_port_end = dynamic_port_start + 32;

            let rpc_address: Url = format!("http://127.0.0.1:{}", rpc_port)
                .parse()
                .expect("a valid url");
            let ws_address = format!("ws://127.0.0.1:{}", ws_port);
            let ledger_dir =
                std::env::temp_dir().join(format!("solana-test-ledger-{}", uuid::Uuid::new_v4()));
            let mut command = Command::new("solana-test-validator");
            command
                .kill_on_drop(true)
                .arg("--ledger")
                .arg(&ledger_dir)
                .arg("--rpc-port")
                .arg(rpc_port.to_string())
                .arg("--faucet-port")
                .arg(faucet_port.to_string())
                .arg("--gossip-port")
                .arg(gossip_port.to_string())
                .arg("--dynamic-port-range")
                .arg(format!("{dynamic_port_start}-{dynamic_port_end}"))
                .arg("--bind-address")
                .arg("127.0.0.1")
                .arg("--mint")
                .arg(payer_keypair.pubkey().to_string())
                // The committed program artifact is SBPFv0; agave >= 4.x test validators
                // activate `disable_sbpf_v0_v1_v2_deployment` at genesis, which restricts
                // deploys to SBPF >= V3 (program-runtime/src/deploy.rs). Deactivate it until
                // the artifact is rebuilt with an SBPF >= V1 toolchain. Deactivating an
                // unknown feature is a no-op, so this is safe for older validators too.
                .arg("--deactivate-feature")
                .arg("B8JJXCy5amZyWG9r7EnUYLwzXSXTxG7GZ1qZ1qggo83g") // on-chain feature-gate pubkey
                .arg("--reset")
                .arg("--quiet");

            let mut process = command
                .spawn()
                .expect("failed to start solana-test-validator");

            let rpc_client = SolanaRpcClient::new_with_commitment(
                rpc_address.to_string(),
                solana_commitment_config::CommitmentConfig::confirmed(),
            );

            match Self::wait_for_validator_ready(
                &mut process,
                &rpc_client,
                &ws_address,
                &payer_keypair.pubkey(),
            )
            .await
            {
                Ok(()) => {
                    tracing::info!(
                        %rpc_address,
                        ws_address,
                        attempt,
                        "solana-test-validator process is running",
                    );

                    return Self {
                        process,
                        rpc_address,
                        ws_address,
                        program_keypair,
                        payer_keypair,
                        rpc_port,
                        faucet_port,
                        rpc_client,
                        ledger_dir,
                    };
                }
                Err(err) => {
                    last_error = Some(err);
                    let _ = process.kill();
                    tracing::warn!(attempt, "solana-test-validator startup failed, retrying");
                    tokio::time::sleep(Duration::from_secs(1)).await;
                }
            }
        }

        panic!(
            "solana-test-validator failed to start after retries: {}",
            last_error
                .map(|err| err.to_string())
                .unwrap_or_else(|| "unknown startup error".to_string())
        );
    }

    async fn wait_for_validator_ready(
        process: &mut Child,
        rpc_client: &SolanaRpcClient,
        ws_address: &str,
        payer: &SolanaPubkey,
    ) -> anyhow::Result<()> {
        const MAX_ATTEMPTS: usize = 180;

        for attempt in 1..=MAX_ATTEMPTS {
            if let Some(status) = process
                .try_status()
                .context("failed to inspect solana-test-validator status")?
            {
                anyhow::bail!("solana-test-validator exited before becoming ready: {status}");
            }

            let version_ready = rpc_client.get_version().await.is_ok();
            let blockhash_ready = rpc_client.get_latest_blockhash().await.is_ok();
            let ws_ready = SolanaPubsubClient::new(ws_address).await.is_ok();
            let funded = rpc_client
                .get_balance(payer)
                .await
                .ok()
                .is_some_and(|balance| balance > 0);

            if version_ready && blockhash_ready && ws_ready && funded {
                Self::wait_for_block_production(rpc_client).await?;
                return Ok(());
            }

            tracing::debug!(
                attempt,
                version_ready,
                blockhash_ready,
                ws_ready,
                funded,
                "waiting for solana-test-validator readiness"
            );
            sleep(Duration::from_secs(1)).await;
        }

        anyhow::bail!("solana-test-validator did not become ready in time")
    }

    /// Wait for the validator to produce a new block after startup or restart.
    async fn wait_for_block_production(rpc_client: &SolanaRpcClient) -> anyhow::Result<()> {
        const POLL: Duration = Duration::from_millis(100);
        const DEADLINE: Duration = Duration::from_secs(30);

        let start = Instant::now();
        let last_slot = rpc_client.get_slot().await?;
        while Instant::now() - start < DEADLINE {
            sleep(POLL).await;
            let slot = rpc_client.get_slot().await?;
            if slot > last_slot {
                return Ok(());
            }
        }
        anyhow::bail!("solana-test-validator did not produce new slots in time")
    }

    /// Kill and relaunch the validator against the same ledger
    pub async fn restart(&mut self) -> anyhow::Result<()> {
        // Kill the existing process and wait for it to exit, so its ports
        // are free before the relaunch
        let _ = self.process.kill();
        while self
            .process
            .try_status()
            .context("failed to inspect validator status")?
            .is_none()
        {
            sleep(Duration::from_millis(100)).await;
        }

        // Port layout mirrors run(): gossip = rpc + 3, dynamic range = rpc + 4..=rpc + 36
        let gossip_port = self.rpc_port + 3;
        let dynamic_port_start = self.rpc_port + 4;

        // Restart the validator with the same ledger and ports
        let mut command = Command::new("solana-test-validator");
        command
            .kill_on_drop(true)
            .arg("--ledger")
            .arg(&self.ledger_dir)
            .arg("--rpc-port")
            .arg(self.rpc_port.to_string())
            .arg("--faucet-port")
            .arg(self.faucet_port.to_string())
            .arg("--gossip-port")
            .arg(gossip_port.to_string())
            .arg("--dynamic-port-range")
            .arg(format!("{dynamic_port_start}-{}", dynamic_port_start + 32))
            .arg("--bind-address")
            .arg("127.0.0.1")
            .arg("--mint")
            .arg(self.payer_keypair.pubkey().to_string())
            // See run(): keep SBPFv0 deployment allowed for the committed artifact.
            .arg("--deactivate-feature")
            .arg("B8JJXCy5amZyWG9r7EnUYLwzXSXTxG7GZ1qZ1qggo83g")
            .arg("--quiet");

        let mut process = command
            .spawn()
            .context("failed to restart solana-test-validator")?;
        Self::wait_for_validator_ready(
            &mut process,
            &self.rpc_client,
            &self.ws_address,
            &self.payer_keypair.pubkey(),
        )
        .await
        .context("restarted solana-test-validator did not become ready")?;

        // Wait for the program to be ready after the validator restart
        self.wait_for_program_ready(self.program_keypair.pubkey())
            .await
            .context("program missing after validator restart")?;

        // Wait for the validator to resume block production after restart
        let deadline = std::time::Instant::now() + Duration::from_secs(30);
        let mut slot = self.rpc_client.get_slot().await?;
        while std::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(250)).await;
            let next = self.rpc_client.get_slot().await?;
            if next > slot {
                self.process = process;
                return Ok(());
            }
            slot = next;
        }
        anyhow::bail!("validator did not resume block production after restart")
    }

    pub fn get_config(&self, program_address: SolanaPubkey) -> SolConfig {
        SolConfig {
            account_sk: bs58::encode(self.payer_keypair.to_bytes())
                .into_string()
                .into(),
            rpc_http_url: self.rpc_address.clone(),
            program_address,
            indexer: Default::default(),
        }
    }

    /// Deploy the Solana core contracts and return the program address
    pub async fn deploy_contract(&self) -> anyhow::Result<SolanaPubkey> {
        // Check if solana CLI is available
        if let Err(err) = tokio::process::Command::new("solana")
            .arg("--version")
            .output()
            .await
        {
            anyhow::bail!("Solana CLI not available: {err}");
        }

        let program_address = match self.deploy().await {
            Ok(program_address) => program_address,
            Err(e) => {
                anyhow::bail!("program deployment failed: {e}");
            }
        };

        // Wait a bit for deployment to be fully processed
        tokio::time::sleep(Duration::from_secs(2)).await;

        self.wait_for_program_ready(self.program_keypair.pubkey())
            .await?;

        // Initialize the program after deployment, retrying transient loader races.
        let mut last_error = None;
        for attempt in 1..=5 {
            match self.initialize_program().await {
                Ok(_) => return Ok(program_address),
                Err(e) => {
                    let error_message = e.to_string();
                    if error_message.contains("Program is not deployed")
                        || error_message.contains("Unsupported program id")
                    {
                        tracing::warn!(attempt, error = %error_message, "solana initialize not ready yet, retrying");
                        last_error = Some(e);
                        tokio::time::sleep(Duration::from_secs(1)).await;
                        continue;
                    }

                    anyhow::bail!("program initialization failed: {e}");
                }
            }
        }

        Err(anyhow::anyhow!(
            "program initialization failed after retries: {}",
            last_error
                .map(|error| error.to_string())
                .unwrap_or_else(|| "unknown error".to_string())
        ))
    }

    async fn wait_for_program_ready(&self, program_id: SolanaPubkey) -> anyhow::Result<()> {
        const MAX_ATTEMPTS: usize = 60;

        for attempt in 1..=MAX_ATTEMPTS {
            match self.rpc_client.get_account(&program_id).await {
                Ok(account) if account.executable => {
                    tracing::info!(attempt, %program_id, "solana program is executable");
                    return Ok(());
                }
                Ok(_) => {
                    tracing::debug!(attempt, %program_id, "waiting for solana program to become executable");
                }
                Err(err) => {
                    tracing::debug!(attempt, %program_id, %err, "waiting for solana program account");
                }
            }

            tokio::time::sleep(Duration::from_millis(500)).await;
        }

        anyhow::bail!("solana program {program_id} did not become executable in time")
    }

    /// Perform real contract deployment using Solana CLI
    async fn deploy(&self) -> anyhow::Result<SolanaPubkey> {
        let contract_path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .join(Self::PROGRAM_PATH);
        if !contract_path.exists() {
            anyhow::bail!("contract artifact not found at: {contract_path:?}");
        }

        // Create temporary files for keypairs
        let temp_dir = std::env::temp_dir();
        let payer_keypair_path =
            temp_dir.join(format!("payer-keypair-{}.json", uuid::Uuid::new_v4()));
        let program_keypair_path =
            temp_dir.join(format!("program-keypair-{}.json", uuid::Uuid::new_v4()));

        self.payer_keypair
            .write_to_file(&payer_keypair_path)
            .unwrap();
        self.program_keypair
            .write_to_file(&program_keypair_path)
            .unwrap();

        // Deploy the program using solana CLI
        tracing::info!("deploying solana program via CLI...");

        // Best-effort cleanup in case a previous test run left the program account around.
        // This avoids `account already in use` errors when redeploying with the same
        // deterministic program id.
        let program_pubkey = self.program_keypair.pubkey().to_string();
        let close_args = [
            "program",
            "close",
            &program_pubkey,
            "--url",
            self.rpc_address.as_str(),
            "--keypair",
            payer_keypair_path.to_str().unwrap(),
        ];
        let close_output = tokio::process::Command::new("solana")
            .args(close_args)
            .output()
            .await?;
        if close_output.status.success() {
            tracing::info!(program_id = %program_pubkey, "closed existing solana program account");
        } else {
            tracing::debug!(program_id = %program_pubkey, "no existing program account closed");
        }

        let mut deploy_attempt = 0;
        let mut last_failure = None;
        let deploy_output = loop {
            deploy_attempt += 1;
            let deploy_output = tokio::process::Command::new("solana")
                .args([
                    "program",
                    "deploy",
                    contract_path.to_str().unwrap(),
                    "--keypair",
                    payer_keypair_path.to_str().unwrap(),
                    "--url",
                    self.rpc_address.as_str(),
                    "--program-id",
                    program_keypair_path.to_str().unwrap(),
                    "-v", // verbose output
                ])
                .output()
                .await?;

            if deploy_output.status.success() {
                break deploy_output;
            }

            let stderr = String::from_utf8_lossy(&deploy_output.stderr).into_owned();
            let stdout = String::from_utf8_lossy(&deploy_output.stdout).into_owned();
            last_failure = Some((stdout, stderr));

            if deploy_attempt >= 3 {
                break deploy_output;
            }

            tracing::warn!(attempt = deploy_attempt, rpc_address = %self.rpc_address, "solana deploy failed, retrying");
            tokio::time::sleep(Duration::from_secs(2)).await;
        };

        // Clean up temporary files
        let _ = std::fs::remove_file(&payer_keypair_path);
        let _ = std::fs::remove_file(&program_keypair_path);

        if !deploy_output.status.success() {
            let (stdout, stderr) = last_failure.unwrap_or_else(|| {
                (
                    String::from_utf8_lossy(&deploy_output.stdout).into_owned(),
                    String::from_utf8_lossy(&deploy_output.stderr).into_owned(),
                )
            });
            anyhow::bail!("failed to deploy solana program. stdout: {stdout}, stderr: {stderr}",);
        }

        let stdout = String::from_utf8_lossy(&deploy_output.stdout);
        tracing::info!(%stdout, "solana deploy successful");

        let program_address = self.program_keypair.pubkey();
        tracing::info!(
            program_address = %program_address,
            contract_path = ?contract_path,
            "successfully deployed solana program via CLI"
        );

        Ok(program_address)
    }

    /// Initialize the deployed Solana program
    async fn initialize_program(&self) -> anyhow::Result<()> {
        tracing::info!("initializing solana program...");

        // Create payer keypair - recreate since it doesn't implement Clone
        let payer = std::sync::Arc::new(SolanaKeypair::try_from(
            self.payer_keypair.to_bytes().as_slice(),
        )?);
        let program_id = self.program_keypair.pubkey();

        // Define program state PDA
        let (program_state_pda, _bump) =
            SolanaPubkey::find_program_address(&[b"program-state"], &program_id);

        // Call initialize function
        let signature_deposit = 1_000_000u64; // 0.001 SOL in lamports
        let chain_id = Chain::Solana.caip2_chain_id().to_string(); // CAIP-2 format for local testnet

        tracing::info!(
            program_id = %program_id,
            program_state = %program_state_pda,
            signature_deposit,
            chain_id = %chain_id,
            "calling initialize on solana program"
        );

        let instruction = solana_sdk::instruction::Instruction {
            program_id,
            accounts: accounts::Initialize {
                program_state: program_state_pda,
                admin: payer.pubkey(),
                system_program: system_program::id(),
            }
            .to_account_metas(None),
            data: args::Initialize {
                signature_deposit,
                chain_id,
            }
            .data(),
        };

        let recent_blockhash = self.rpc_client.get_latest_blockhash().await?;
        let transaction = solana_sdk::transaction::Transaction::new_signed_with_payer(
            &[instruction],
            Some(&payer.pubkey()),
            &[&*payer],
            recent_blockhash,
        );

        let tx = self
            .rpc_client
            .send_and_confirm_transaction(&transaction)
            .await?;

        tracing::info!(
            transaction = %tx,
            "successfully initialized solana program"
        );

        Ok(())
    }

    /// Sign with custom parameters from SignAction
    pub async fn sign(
        &self,
        payload: [u8; 32],
        path: &str,
        key_version: KeyVersion,
        algo: &str,
        dest: &str,
        params: &str,
    ) -> anyhow::Result<SolanaSignature> {
        // Check if the RPC client can get the version (basic readiness check)
        if self.rpc_client.get_version().await.is_err() {
            anyhow::bail!("solana container is not ready");
        }

        let program_id = self.program_keypair.pubkey();
        tracing::info!("using program_id for sign: {program_id}");

        // Define program state PDA (required by the sign function)
        let (program_state_pda, _bump) =
            SolanaPubkey::find_program_address(&[b"program-state"], &program_id);

        // Define event authority PDA for CPI events
        let (event_authority_pda, _bump) =
            SolanaPubkey::find_program_address(&[b"__event_authority"], &program_id);

        let instruction = solana_sdk::instruction::Instruction {
            program_id,
            accounts: accounts::Sign {
                program_state: program_state_pda,
                requester: self.payer_keypair.pubkey(),
                fee_payer: Some(self.payer_keypair.pubkey()),
                system_program: system_program::id(),
                event_authority: event_authority_pda,
                program: program_id,
            }
            .to_account_metas(None),
            data: args::Sign {
                payload,
                key_version,
                path: path.to_string(),
                algo: algo.to_string(),
                dest: dest.to_string(),
                params: params.to_string(),
            }
            .data(),
        };

        // Create and send the transaction to solana
        let recent_blockhash = self.rpc_client.get_latest_blockhash().await?;
        let mut transaction = solana_sdk::transaction::Transaction::new_with_payer(
            &[instruction],
            Some(&self.payer_keypair.pubkey()),
        );
        transaction.sign(&[&self.payer_keypair], recent_blockhash);
        let signature = self
            .rpc_client
            .send_and_confirm_transaction(&transaction)
            .await?;

        tracing::info!(
            ?signature,
            payload = hex::encode(payload),
            path,
            key_version,
            "sign transaction successful",
        );

        Ok(signature)
    }

    /// Submit a tx whose first instruction emits a sign CPI event and whose
    /// second instruction fails, rolling the whole
    /// tx back. Returns the slot the failed tx landed in.
    pub async fn sign_failed_tx(
        &self,
        payload: [u8; 32],
        path: &str,
        key_version: KeyVersion,
    ) -> anyhow::Result<u64> {
        let program_id = self.program_keypair.pubkey();
        let (program_state_pda, _) =
            SolanaPubkey::find_program_address(&[b"program-state"], &program_id);
        let (event_authority_pda, _) =
            SolanaPubkey::find_program_address(&[b"__event_authority"], &program_id);

        // Emits a real sign CPI event
        let sign_ix = solana_sdk::instruction::Instruction {
            program_id,
            accounts: accounts::Sign {
                program_state: program_state_pda,
                requester: self.payer_keypair.pubkey(),
                fee_payer: Some(self.payer_keypair.pubkey()),
                system_program: system_program::id(),
                event_authority: event_authority_pda,
                program: program_id,
            }
            .to_account_metas(None),
            data: args::Sign {
                payload,
                key_version,
                path: path.to_string(),
                algo: "secp256k1".to_string(),
                dest: String::new(),
                params: String::new(),
            }
            .data(),
        };

        // The second instruction is a duplicate initialize, which will fail because the program-state PDA already exists.
        let initialize_ix = solana_sdk::instruction::Instruction {
            program_id,
            accounts: accounts::Initialize {
                program_state: program_state_pda,
                admin: self.payer_keypair.pubkey(),
                system_program: system_program::id(),
            }
            .to_account_metas(None),
            data: args::Initialize {
                signature_deposit: 1_000_000,
                chain_id: Chain::Solana.caip2_chain_id().to_string(),
            }
            .data(),
        };

        let recent_blockhash = self.rpc_client.get_latest_blockhash().await?;
        let mut transaction = solana_sdk::transaction::Transaction::new_with_payer(
            &[sign_ix, initialize_ix],
            Some(&self.payer_keypair.pubkey()),
        );
        transaction.sign(&[&self.payer_keypair], recent_blockhash);

        // Send the transaction with skip_preflight to avoid preflight checks that would prevent the transaction from being sent due to the second instruction failing.
        let signature = self
            .rpc_client
            .send_transaction_with_config(
                &transaction,
                RpcSendTransactionConfig {
                    skip_preflight: true,
                    ..Default::default()
                },
            )
            .await?;

        // Wait for the transaction to be confirmed and check that it failed as expected.
        for _ in 0..40 {
            let statuses = self.rpc_client.get_signature_statuses(&[signature]).await?;
            let confirmed = statuses
                .value
                .first()
                .and_then(|status| status.as_ref())
                .filter(|status| status.confirmation_status.is_some());
            match confirmed {
                Some(status) => {
                    return match status.err {
                        Some(_) => {
                            tracing::info!(
                                ?signature,
                                slot = status.slot,
                                "failed sign tx confirmed as expected"
                            );
                            Ok(status.slot)
                        }
                        None => anyhow::bail!("duplicate initialize unexpectedly succeeded"),
                    };
                }
                None => tokio::time::sleep(Duration::from_millis(500)).await,
            }
        }

        anyhow::bail!("failed sign tx was not confirmed in time")
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "test helper mirroring the publish inputs it signs for."
    )]
    pub async fn sign_bidirectional(
        &self,
        serialized_transaction: &[u8],
        caip2_id: &str,
        key_version: KeyVersion,
        path: &str,
        algo: &str,
        dest: &str,
        params: &str,
        callback_program_id: SolanaPubkey,
        output_deserialization_schema: &[u8],
        respond_serialization_schema: &[u8],
    ) -> anyhow::Result<SolanaSignature> {
        if self.rpc_client.get_version().await.is_err() {
            anyhow::bail!("solana container is not ready");
        }

        let contract_program_id = self.program_keypair.pubkey();
        tracing::info!("using program_id for sign_bidirectional: {contract_program_id}");

        let (program_state_pda, _bump) =
            SolanaPubkey::find_program_address(&[b"program-state"], &contract_program_id);
        let (event_authority_pda, _bump) =
            SolanaPubkey::find_program_address(&[b"__event_authority"], &contract_program_id);

        let instruction = solana_sdk::instruction::Instruction {
            program_id: contract_program_id,
            accounts: accounts::SignBidirectional {
                program_state: program_state_pda,
                requester: self.payer_keypair.pubkey(),
                fee_payer: Some(self.payer_keypair.pubkey()),
                system_program: system_program::id(),
                instructions: Some(solana_sdk::sysvar::instructions::id()),
                event_authority: event_authority_pda,
                program: contract_program_id,
            }
            .to_account_metas(None),
            data: args::SignBidirectional {
                serialized_transaction: serialized_transaction.to_vec(),
                caip2_id: caip2_id.to_string(),
                key_version,
                path: path.to_string(),
                algo: algo.to_string(),
                dest: dest.to_string(),
                params: params.to_string(),
                program_id: callback_program_id,
                output_deserialization_schema: output_deserialization_schema.to_vec(),
                respond_serialization_schema: respond_serialization_schema.to_vec(),
            }
            .data(),
        };

        let recent_blockhash = self.rpc_client.get_latest_blockhash().await?;
        let mut transaction = solana_sdk::transaction::Transaction::new_with_payer(
            &[instruction],
            Some(&self.payer_keypair.pubkey()),
        );
        transaction.sign(&[&self.payer_keypair], recent_blockhash);
        let signature = self
            .rpc_client
            .send_and_confirm_transaction(&transaction)
            .await?;

        tracing::info!(
            ?signature,
            caip2_id,
            path,
            key_version,
            "sign_bidirectional transaction successful",
        );

        Ok(signature)
    }
}

impl Drop for Solana {
    fn drop(&mut self) {
        if let Err(e) = self.process.kill() {
            tracing::warn!("failed to kill solana-test-validator process: {e}");
        } else {
            tracing::info!("solana-test-validator process terminated");
        }

        if let Err(e) = std::fs::remove_dir_all(&self.ledger_dir) {
            tracing::debug!(?self.ledger_dir, "failed to remove solana ledger dir: {e}");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{derive_secret_key, sidecar_mode, tre_accounts_listed, tre_client};
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    /// Serves `body` to every request, or holds each connection open without answering.
    async fn tre_stub(body: Option<&'static str>) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move {
            let mut silent = Vec::new();
            loop {
                let (mut stream, _) = listener.accept().await.unwrap();
                let Some(body) = body else {
                    silent.push(stream);
                    continue;
                };
                let mut request = [0u8; 1024];
                let _ = stream.read(&mut request).await;
                let response = format!(
                    "HTTP/1.1 200 OK\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(response.as_bytes()).await;
            }
        });
        endpoint
    }

    #[tokio::test]
    async fn a_tre_probe_is_ready_only_once_the_accounts_are_listed() {
        let client = tre_client().unwrap();
        let starting = tre_stub(Some("Accounts not generated yet.")).await;
        assert_eq!(
            tre_accounts_listed(&client, &starting).await,
            Err("accounts not listed yet: Accounts not generated yet.".to_string())
        );
        let listed = tre_stub(Some("Available Accounts\n==================")).await;
        assert_eq!(tre_accounts_listed(&client, &listed).await, Ok(()));
    }

    #[tokio::test]
    async fn a_tre_probe_gives_up_on_a_server_that_never_answers() {
        let silent = tre_stub(None).await;
        let client = tre_client().unwrap();
        let probe = tre_accounts_listed(&client, &silent);
        let outcome = tokio::time::timeout(Duration::from_secs(10), probe).await;
        assert!(
            matches!(outcome, Ok(Err(_))),
            "the probe must fail by its own timeout, got {outcome:?}"
        );
    }

    #[test]
    fn sidecar_mode_defaults_to_docker_and_rejects_unknown_values() {
        assert!(!sidecar_mode(None).unwrap());
        assert!(!sidecar_mode(Some("docker")).unwrap());
        assert!(sidecar_mode(Some("process")).unwrap());
        let err = sidecar_mode(Some("podman")).unwrap_err();
        assert!(
            format!("{err:#}").contains("MPC_STACK_SIDECAR_MODE 'podman'"),
            "{err:#}"
        );
    }

    #[test]
    fn derive_secret_key_matches_hardhat_default_account() {
        let mnemonic = "test test test test test test test test test test test junk";
        let secret_key = derive_secret_key(mnemonic).unwrap();

        assert_eq!(
            secret_key,
            "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80"
        );
    }
}
