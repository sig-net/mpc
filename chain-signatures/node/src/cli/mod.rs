mod args;
mod redacted;

use std::{collections::HashMap, sync::Arc, time::Duration};

use crate::backlog::Backlog;
use crate::build;
use crate::config::{Config, NetworkConfig};
use crate::mesh::{self, Mesh, MeshState};
use crate::metrics::telemetry::NodeTelemetry;
use crate::node_client::NodeClient;
use crate::protocol::contract::ProtocolState;
use crate::protocol::message::MessageChannel;
use crate::protocol::presignature::Presignature;
use crate::protocol::request::{SignatureSpawner, SignatureSpawnerTask};
use crate::protocol::state::{Node, NodeStateWatcher};
use crate::protocol::sync::{SyncReportSender, SyncTask};
use crate::protocol::{MpcSignProtocol, spawn_system_metrics};
use crate::rpc::{self, ContractStateWatcher, NearGovernanceClient, RpcChannel, RpcExecutor};
use crate::storage::Initializing;
use crate::storage::checkpoint_storage::CheckpointStorage;
use crate::storage::keystore::Keystore;
use crate::storage::midnight_checkpoint_storage::MidnightCheckpointStorage;
use crate::storage::presignature_storage::PresignatureStorage;
use crate::storage::triple_storage::{TriplePair, TripleStorage};
use crate::stream::{StreamContext, supervisor::run_supervised};
use crate::types::SignCommand;
use crate::{logs, storage, web};
#[cfg(feature = "test-feature")]
pub use args::ethereum::mock_indexer_config;
pub use args::{
    canton::CantonArgs, ethereum::EthArgs, midnight::MidnightArgs, solana::SolArgs, tron::TronArgs,
};

use anyhow::Context as _;
use clap::Parser;
use deadpool_redis::{Hook, Runtime};
use enum_map::EnumMap;
use mpc_chain_canton::{CantonClient, CantonConfig, CantonIndexer};
use mpc_chain_ethereum::{EthConfig, EthereumIndexer, publisher};
use mpc_chain_integration_core::{ChainPublisher, GatedPublisher, utils::retry::SharedBackoff};
use mpc_chain_midnight::{
    CheckpointStore, MidnightConfig, MidnightIndexer, RecoveringMidnightPublisher,
};
use mpc_chain_near::{NearClient, NearRpcGates};
use mpc_chain_solana::{SolConfig, SolanaClient, SolanaIndexer};
use mpc_chain_tron::{TronConfig, TronWatcher};
use mpc_keys::hpke;
use mpc_primitives::{Chain, CheckpointDigest};
use near_account_id::AccountId;
use near_crypto::{InMemorySigner, SecretKey};
use redacted::Redacted;
use secrecy::ExposeSecret as _;
use tokio::sync::{mpsc, watch};
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;
use url::Url;

/// Capacity of the SignCommand channel that feeds chain sign events from the
/// indexers/streams into the SignatureSpawner.
const MAX_SIGN_COMMANDS: usize = 16384;

#[derive(Parser, Debug)]
#[command(version = build::version_with_commit())]
pub enum Cli {
    Start {
        /// Typed and redacted NEAR RPC address. Parsed here so malformed URLs
        /// fail at the CLI boundary without exposing credentials in errors.
        #[arg(
            long,
            env("MPC_NEAR_RPC"),
            hide_env_values = true,
            value_parser = parse_near_rpc
        )]
        near_rpc: Redacted<Url>,
        /// MPC contract id
        #[arg(long, env("MPC_CONTRACT_ID"))]
        mpc_contract_id: AccountId,
        /// This node's account id
        #[arg(long, env("MPC_ACCOUNT_ID"))]
        account_id: AccountId,
        /// Deployment this node belongs to. Labels logs and telemetry.
        #[arg(long, env("MPC_ENV"), value_enum)]
        env: logs::Env,
        /// This node's account ed25519 secret key
        #[arg(long, env("MPC_ACCOUNT_SK"), hide_env_values = true, value_parser = parse_secret_key)]
        account_sk: Redacted<SecretKey>,
        /// Port the node's web server listens on.
        #[arg(
            long,
            env("MPC_WEB_PORT"),
            default_value = "3000",
            value_parser = clap::value_parser!(u16).range(1..)
        )]
        web_port: u16,
        /// The cipher secret key used to decrypt messages between nodes.
        #[arg(long, env("MPC_CIPHER_SK"), hide_env_values = true, value_parser = parse_cipher_sk)]
        cipher_sk: Redacted<hpke::SecretKey>,
        /// The secret key used to sign messages to be sent between nodes.
        #[arg(long, env("MPC_SIGN_SK"), hide_env_values = true, value_parser = parse_secret_key)]
        sign_sk: Redacted<SecretKey>,
        /// Ethereum Indexer options
        #[command(flatten)]
        eth: EthArgs,
        /// Solana Indexer options
        #[command(flatten)]
        sol: SolArgs,
        /// Canton Indexer options
        #[command(flatten)]
        canton: CantonArgs,
        /// Midnight Indexer options
        #[command(flatten)]
        midnight: MidnightArgs,
        /// Tron execution watcher options
        #[command(flatten)]
        tron: TronArgs,
        /// URL at which other nodes reach this node's web port, e.g. `https://node.example.org`.
        #[arg(long, env("MPC_LOCAL_ADDRESS"), value_parser = parse_peer_address)]
        my_address: Url,
        /// Storage options
        #[command(flatten)]
        storage_options: storage::Options,
        /// Logging options
        #[command(flatten)]
        log_options: logs::Options,
    },
}

impl Cli {
    /// `Cli::parse`, except an error never prints what the operator typed:
    /// values can hold API keys and passwords, and clap echoes them even with
    /// `hide_env_values`, which only covers `--help`. A rejected value names
    /// its env var, which is what operators set, and its flag. An unknown
    /// argument or subcommand is not named at all: it can be a secret split
    /// off by a missing quote, or glued to a flag.
    pub fn parse_redacted() -> Self {
        Self::try_parse_redacted(std::env::args_os()).unwrap_or_else(|err| err.exit())
    }

    fn try_parse_redacted<I, T>(args: I) -> Result<Self, clap::Error>
    where
        I: IntoIterator<Item = T>,
        T: Into<std::ffi::OsString> + Clone,
    {
        use clap::error::{ContextKind, ContextValue, ErrorKind};
        Self::try_parse_from(args).map_err(|err| {
            let message = match err.kind() {
                // An empty value is clap's "a value is required": nothing to hide.
                ErrorKind::InvalidValue
                    if matches!(err.get(ContextKind::InvalidValue), Some(ContextValue::String(v)) if v.is_empty()) =>
                {
                    return err;
                }
                ErrorKind::InvalidValue | ErrorKind::ValueValidation | ErrorKind::TooManyValues => {
                    // Clap names the flag as `--near-rpc <NEAR_RPC>`.
                    let arg = err.get(ContextKind::InvalidArg).map(ToString::to_string);
                    let flag = arg.as_deref().unwrap_or_default().split(' ').next().unwrap_or_default();
                    match env_var_of(flag) {
                        Some(env) => format!("invalid value for {env} ({flag})"),
                        None => format!("invalid value for {flag}"),
                    }
                }
                ErrorKind::UnknownArgument => "unexpected argument".to_string(),
                ErrorKind::InvalidSubcommand => "unrecognized subcommand".to_string(),
                // The other kinds print flag names only.
                _ => return err,
            };
            clap::Error::raw(err.kind(), format!("{message}\n"))
        })
    }
}

/// The env var behind a `start` flag, such as `MPC_NEAR_RPC` for `--near-rpc`.
fn env_var_of(flag: &str) -> Option<String> {
    let command = <Cli as clap::CommandFactory>::command();
    let start = command.find_subcommand("start")?;
    let arg = start.get_arguments().find(|arg| {
        arg.get_long()
            .is_some_and(|long| flag == format!("--{long}"))
    })?;
    Some(arg.get_env()?.to_string_lossy().into_owned())
}

fn parse_near_rpc(s: &str) -> Result<Redacted<Url>, String> {
    Url::parse(s)
        .map(Redacted::new)
        .map_err(|_| "invalid NEAR RPC URL".to_owned())
}

fn parse_secret_key(s: &str) -> Result<Redacted<SecretKey>, String> {
    s.parse::<SecretKey>()
        .map(Redacted::new)
        .map_err(|_| "invalid secret key".to_owned())
}

fn parse_cipher_sk(s: &str) -> Result<Redacted<hpke::SecretKey>, String> {
    let bytes = hex::decode(s).map_err(|_| "invalid cipher secret key".to_owned())?;
    hpke::SecretKey::try_from_bytes(&bytes)
        .map(Redacted::new)
        .map_err(|_| "invalid cipher secret key".to_owned())
}

/// `Url` alone accepts `node.example.org:8080`, reading the host as the scheme,
/// and the contract cannot change a participant's URL once it has joined.
fn parse_peer_address(s: &str) -> Result<Url, String> {
    let url = Url::parse(s).map_err(|e| format!("`{s}` is not a valid URL: {e}"))?;
    match (url.scheme(), url.host()) {
        ("http" | "https", Some(_)) => Ok(url),
        (scheme, _) => Err(format!(
            "`--my-address` must be an http/https URL with a host, got scheme `{scheme}`"
        )),
    }
}

pub async fn run(cmd: Cli) -> anyhow::Result<()> {
    match cmd {
        Cli::Start {
            near_rpc,
            web_port,
            mpc_contract_id,
            account_id,
            env,
            account_sk,
            cipher_sk,
            sign_sk,
            eth,
            sol,
            canton,
            midnight,
            tron,
            my_address,
            storage_options,
            log_options,
        } => {
            let _guard = logs::setup(env, account_id.as_str(), &log_options).await;
            let _span = tracing::trace_span!("cli").entered();
            // Installed before the slow startup steps, so a stop during them
            // is an orderly exit rather than the OS default.
            let shutdown = shutdown_signal();
            crate::metrics::init_metrics(&account_id);

            let cipher_pk_hex = hex::encode(cipher_sk.public_key().to_bytes());

            // SignCommand channel: sign requests and completions from the
            // indexers/streams into the SignatureSpawner.
            let (sign_tx, sign_rx) = mpsc::channel(MAX_SIGN_COMMANDS);

            let StorageHandles {
                keystore,
                triple_storage,
                presignature_storage,
                backlog,
                midnight_dust,
                midnight_finality,
            } = StorageHandles::new(&account_id, &storage_options).await?;

            // NEAR as a source chain exists for the integration tests only, and the
            // test harness builds this binary with `test-feature`.
            if cfg!(feature = "test-feature") {
                let rpc_client = near_fetch::Client::new(near_rpc.as_str());
                let near_sign_tx = SignCommand::forward_near(sign_tx.clone(), backlog.clone());
                mpc_chain_near::run(
                    &mpc_contract_id,
                    &account_id,
                    near_sign_tx,
                    rpc_client,
                    backlog.clone(),
                )?;
            }

            let MeshHandles {
                node_client,
                mesh,
                mesh_state,
                contract_watcher,
                contract_state_tx,
                sync_report_tx,
            } = MeshHandles::new(&account_id);

            let stack = ChainStack::new(ChainConfigs::from_args(eth, sol, canton, midnight, tron)?)
                .with_midnight_checkpoints(midnight_dust, midnight_finality);
            let network = NetworkConfig {
                cipher_sk: cipher_sk.into_inner(),
                sign_sk: sign_sk.into_inner(),
            };
            let signer = match InMemorySigner::from_secret_key(
                account_id.clone(),
                account_sk.into_inner(),
            ) {
                near_crypto::Signer::InMemory(s) => s,
                _ => unreachable!(),
            };
            let account_pk = signer.public_key();

            let RpcHandles {
                near_governance_client,
                rpc_channel,
                rpc_executor,
            } = RpcHandles::builder()
                .near_rpc_url(&near_rpc)
                .my_address(&my_address)
                .network(&network)
                .mpc_contract_id(&mpc_contract_id)
                .signer(signer)
                .stack(&stack)
                .backlog(backlog.clone())
                .build()
                .await?;

            let sync_task = SyncTask::builder()
                .client(&node_client)
                .triples(triple_storage.clone())
                .presignatures(presignature_storage.clone())
                .mesh_state(mesh_state.clone())
                .contract(contract_watcher.clone())
                .sync_report_tx(sync_report_tx.clone())
                .network(network.clone())
                .build();

            log_startup()
                .mpc_contract_id(&mpc_contract_id)
                .account_id(&account_id)
                .account_pk(&account_pk)
                .my_address(&my_address)
                .cipher_pk_hex(&cipher_pk_hex)
                .network(&network)
                .near_rpc(&near_rpc)
                .chains(&stack.configs)
                .call();

            let ProtocolHandles {
                protocol,
                message_channel,
                node,
                node_watcher,
                config_tx,
                checkpoints_tx,
                checkpoints_rx,
            } = ProtocolHandles::builder()
                .account_id(&account_id)
                .network(network.clone())
                .sign_rx(sign_rx)
                .node_client(&node_client)
                .contract_watcher(&contract_watcher)
                .keystore(keystore)
                .triple_storage(triple_storage.clone())
                .presignature_storage(presignature_storage.clone())
                .mesh_state(mesh_state.clone())
                .rpc_channel(rpc_channel.clone())
                .sync_report_tx(sync_report_tx)
                .build()
                .await;

            tracing::info!("protocol initialized");
            let mut tasks = JoinSet::new();
            tasks.spawn(sync_task.run());
            tasks.spawn(rpc_executor.run(
                backlog.clone(),
                contract_state_tx,
                config_tx.clone(),
                checkpoints_tx,
            ));
            tasks.spawn(mesh.run(contract_watcher.clone()));
            // A blocking loop; `main` shuts the runtime down in the background
            // so it does not keep the process alive.
            spawn_system_metrics().await;
            tasks.spawn(protocol.run(
                node,
                near_governance_client,
                contract_watcher.clone(),
                mesh_state.clone(),
            ));
            tasks.spawn(
                web::run()
                    .port(web_port)
                    .msg_channel(message_channel)
                    .node(node_watcher)
                    .triple_storage(triple_storage)
                    .presignature_storage(presignature_storage)
                    .contract(contract_watcher.clone())
                    .network(network.clone())
                    .my_account_id(account_id)
                    .backlog(backlog.clone())
                    .call(),
            );

            let (delay_monitor, monitor_writer) = crate::stream::DelayMonitor::recover(
                backlog.clone(),
                EnumMap::from_fn(|chain| stack.configs.has_response_stream(chain)),
            )
            .await;
            let outcome = async {
                spawn_indexers()
                    .tasks(&mut tasks)
                    .stack(stack)
                    .delay_monitor(delay_monitor)
                    .sign_tx(sign_tx)
                    .rpc_channel(rpc_channel.clone())
                    .backlog(backlog.clone())
                    .contract_watcher(contract_watcher.clone())
                    .mesh_state(mesh_state.clone())
                    .node_client(node_client.clone())
                    .checkpoints_rx(checkpoints_rx)
                    .call()
                    .await?;
                tracing::info!("node tasks spawned");

                // A core task never returns in normal operation, so the first to
                // finish ends the node; a stop signal ends it cleanly.
                tokio::select! {
                    finished = tasks.join_next() => Err(match finished {
                        Some(Ok(Err(err))) => err,
                        Some(Err(join)) => anyhow::Error::from(join),
                        _ => anyhow::anyhow!("core task exited"),
                    }),
                    _ = shutdown.cancelled() => Ok(()),
                }
            }
            .await;
            match &outcome {
                Ok(()) => tracing::info!("shutdown requested, stopping"),
                Err(err) => tracing::error!(?err, "core task ended, shutting down"),
            }
            tasks.abort_all();
            while let Some(result) = tasks.join_next().await {
                match result {
                    Ok(Err(err)) => tracing::error!(?err, "core task also failed"),
                    Err(join) if !join.is_cancelled() => {
                        tracing::error!(?join, "core task also failed")
                    }
                    _ => {}
                }
            }
            monitor_writer.shutdown().await;
            outcome
        }
    }
}

/// Cancelled on SIGTERM or Ctrl-C. If a handler cannot be installed the node
/// runs without one and stops the way the OS stops it.
fn shutdown_signal() -> CancellationToken {
    let token = CancellationToken::new();
    let cancel = token.clone();
    tokio::spawn(async move {
        let terminate = async {
            match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
                Ok(mut signal) => {
                    signal.recv().await;
                }
                Err(err) => {
                    tracing::error!(?err, "no SIGTERM handler; stops will not be orderly");
                    std::future::pending::<()>().await;
                }
            }
        };
        tokio::select! {
            _ = terminate => tracing::info!(signal = "SIGTERM", "stop signal received"),
            result = tokio::signal::ctrl_c() => match result {
                Ok(()) => tracing::info!(signal = "SIGINT", "stop signal received"),
                Err(err) => {
                    tracing::error!(?err, "no SIGINT handler; stops will not be orderly");
                    std::future::pending::<()>().await;
                }
            },
        }
        cancel.cancel();
    });
    token
}

#[expect(
    clippy::type_complexity,
    reason = "the watchers tuple is built and destructured by its single caller."
)]
fn checkpoint_watchers() -> (
    EnumMap<Chain, watch::Sender<Option<CheckpointDigest>>>,
    EnumMap<Chain, watch::Receiver<Option<CheckpointDigest>>>,
) {
    let channels = EnumMap::from_fn(|_| watch::channel(None));
    let checkpoints_tx = EnumMap::from_fn(|chain| channels[chain].0.clone());
    let checkpoints_rx = EnumMap::from_fn(|chain| channels[chain].1.clone());
    (checkpoints_tx, checkpoints_rx)
}

/// Validated per-chain indexer configs. A `None` entry means the chain is not configured.
struct ChainConfigs {
    eth: Option<EthConfig>,
    sol: Option<SolConfig>,
    canton: Option<CantonConfig>,
    midnight: Option<MidnightConfig>,
    tron: Option<TronConfig>,
}

impl ChainConfigs {
    fn has_response_stream(&self, chain: Chain) -> bool {
        match chain {
            Chain::Ethereum => self.eth.is_some(),
            Chain::Solana => self.sol.is_some(),
            Chain::Canton => self.canton.is_some(),
            Chain::Midnight => self.midnight.is_some(),
            Chain::NEAR | Chain::Hydration | Chain::Bitcoin | Chain::Tron => false,
        }
    }

    fn from_args(
        eth: EthArgs,
        sol: SolArgs,
        canton: CantonArgs,
        midnight: MidnightArgs,
        tron: TronArgs,
    ) -> anyhow::Result<Self> {
        Ok(Self {
            eth: eth.into_config()?,
            sol: sol.into_config(),
            canton: canton.into_config(),
            midnight: midnight.into_config()?,
            tron: tron.into_config()?,
        })
    }
}

/// Per-chain configs paired with runtime RPC state, built once at startup.
struct ChainStack {
    configs: ChainConfigs,
    /// One 429 cooldown gate per chain, shared by that chain's indexer and
    /// publisher (they hit the same RPC endpoint).
    gates: EnumMap<Chain, SharedBackoff>,
    /// Where the Midnight funding wallet keeps its DUST replay across restarts.
    midnight_dust: Option<Arc<dyn CheckpointStore>>,
    /// Where the Midnight indexer keeps how far it verified the chain.
    midnight_finality: Option<Arc<dyn CheckpointStore>>,
}

impl ChainStack {
    fn new(configs: ChainConfigs) -> Self {
        Self {
            configs,
            gates: EnumMap::from_fn(|_| SharedBackoff::new()),
            midnight_dust: None,
            midnight_finality: None,
        }
    }

    fn with_midnight_checkpoints(
        mut self,
        dust: Arc<dyn CheckpointStore>,
        finality: Arc<dyn CheckpointStore>,
    ) -> Self {
        self.midnight_dust = Some(dust);
        self.midnight_finality = Some(finality);
        self
    }

    fn gate(&self, chain: Chain) -> SharedBackoff {
        self.gates[chain].clone()
    }

    /// Wraps an internally-ungated publisher in [`GatedPublisher`] bound to
    /// this stack's gate for `chain` (Solana and Midnight are externally
    /// gated — their clients don't gate publishes themselves).
    /// `operation` labels the adapter's throttle warn per chain.
    ///
    /// TODO: deleted once those clients gate publishes internally
    fn gated_publisher<P: ChainPublisher>(
        &self,
        chain: Chain,
        operation: &'static str,
        publisher: P,
    ) -> Arc<dyn ChainPublisher> {
        Arc::new(GatedPublisher::new(publisher, self.gate(chain), operation))
    }

    /// Build the registry of chain publishers, keyed by chain. Local setup
    /// failures abort startup (Midnight connects its remote RPC in the
    /// background); `backlog` lets queuing publishers drop settled responses.
    async fn publishers(
        &self,
        near: NearClient,
        backlog: Backlog,
    ) -> anyhow::Result<HashMap<Chain, Arc<dyn ChainPublisher>>> {
        let mut publishers: HashMap<Chain, Arc<dyn ChainPublisher>> = HashMap::new();
        publishers.insert(Chain::NEAR, Arc::new(near));
        let awaiter: Arc<dyn mpc_chain_integration_core::ResponseAwaiter> =
            Arc::new(rpc::BacklogAwaiter::new(backlog));

        if let Some(eth) = &self.configs.eth {
            let telemetry = Arc::new(NodeTelemetry::new(Chain::Ethereum));
            let client = Arc::new(publisher::EthClient::new_with_awaiter(
                eth,
                telemetry,
                self.gate(Chain::Ethereum),
                awaiter.clone(),
            ));
            publishers.insert(Chain::Ethereum, client);
        }
        if let Some(sol) = &self.configs.sol {
            let telemetry = Arc::new(NodeTelemetry::new(Chain::Solana));
            let client = SolanaClient::from_config(sol, telemetry);
            publishers.insert(
                Chain::Solana,
                self.gated_publisher(Chain::Solana, "solana publish", client),
            );
        }
        if let Some(canton) = &self.configs.canton {
            let telemetry = Arc::new(NodeTelemetry::new(Chain::Canton));
            let client = CantonClient::new(canton, telemetry, self.gate(Chain::Canton))
                .await
                .context("failed to create canton client")?;
            publishers.insert(Chain::Canton, Arc::new(client));
        }
        if let Some(midnight) = &self.configs.midnight {
            let telemetry = Arc::new(NodeTelemetry::new(Chain::Midnight));
            let client = RecoveringMidnightPublisher::start(
                midnight,
                telemetry,
                awaiter,
                self.midnight_dust.clone(),
            )
            .context("failed to create midnight publisher")?;
            publishers.insert(
                Chain::Midnight,
                self.gated_publisher(Chain::Midnight, "midnight publish", client),
            );
        }

        Ok(publishers)
    }
}

/// Host of `url` for the startup log: RPC URLs may carry API keys.
fn host_of(url: &Url) -> &str {
    url.host_str().unwrap_or("invalid")
}

/// Emit the single structured "starting node" banner describing this node's identity
/// and which chains it is configured to index.
#[bon::builder]
fn log_startup(
    mpc_contract_id: &AccountId,
    account_id: &AccountId,
    account_pk: &near_crypto::PublicKey,
    my_address: &Url,
    cipher_pk_hex: &str,
    network: &NetworkConfig,
    near_rpc: &Url,
    chains: &ChainConfigs,
) {
    let eth_signer_address = chains.eth.as_ref().map(|c| c.signer_address());
    let sol_signer_address = chains.sol.as_ref().map(|c| c.signer_address());

    tracing::info!(
        %mpc_contract_id,
        %account_id,
        %account_pk,
        %my_address,
        cipher_pk_hex = %cipher_pk_hex,
        version = build::VERSION,
        git_commit_hash = build::GIT_COMMIT_HASH,
        build_timestamp = build::BUILD_TIMESTAMP,
        test_build = build::TEST_BUILD,
        sign_pk = %network.sign_sk.public_key(),
        near_rpc_host = %host_of(near_rpc),
        eth_contract_address = %chains.eth.as_ref().map(|c| c.contract_address.to_string()).unwrap_or_else(|| "None".to_string()),
        eth_signer_address = %eth_signer_address.as_deref().unwrap_or("None"),
        sol_program_address = %chains.sol.as_ref().map(|c| c.program_address.to_string()).unwrap_or_else(|| "None".to_string()),
        sol_rpc_host = %chains.sol.as_ref().map_or("None", |c| host_of(&c.rpc_http_url)),
        sol_signer_address = %sol_signer_address.as_deref().unwrap_or("None"),
        canton_json_api_host = %chains.canton.as_ref().map_or("None", |c| host_of(&c.json_api_url)),
        midnight_node_host = %chains.midnight.as_ref().map_or("None", |c| host_of(&c.node_url)),
        midnight_trusted_block = %chains.midnight.as_ref().map(|c| c.trusted_block_hash.to_string()).unwrap_or_else(|| "None".to_string()),
        midnight_rate_limit_bypass = chains.midnight.as_ref().is_some_and(|c| c.rpc.rate_limit_bypass.is_some()),
        tron_host = %chains.tron.as_ref().map_or("None", |c| host_of(&c.endpoint)),
        "starting node",
    );
}

struct MeshHandles {
    node_client: NodeClient,
    mesh: Mesh,
    mesh_state: watch::Receiver<MeshState>,
    contract_watcher: ContractStateWatcher,
    contract_state_tx: watch::Sender<Option<ProtocolState>>,
    sync_report_tx: SyncReportSender,
}

impl MeshHandles {
    fn new(account_id: &AccountId) -> Self {
        let node_client = NodeClient::new();
        let (sync_report_tx, sync_report_rx) = SyncTask::sync_report_channel();
        let mesh = Mesh::new(
            &node_client,
            mesh::PING_INTERVAL,
            account_id,
            sync_report_rx,
        );
        let mesh_state = mesh.watch();
        let (contract_watcher, contract_state_tx) = ContractStateWatcher::new(account_id);
        Self {
            node_client,
            mesh,
            mesh_state,
            contract_watcher,
            contract_state_tx,
            sync_report_tx,
        }
    }
}

struct RpcHandles {
    near_governance_client: NearGovernanceClient,
    rpc_channel: RpcChannel,
    rpc_executor: RpcExecutor,
}

#[bon::bon]
impl RpcHandles {
    #[builder]
    async fn new(
        near_rpc_url: &Url,
        my_address: &Url,
        network: &NetworkConfig,
        mpc_contract_id: &AccountId,
        signer: InMemorySigner,
        stack: &ChainStack,
        backlog: Backlog,
    ) -> anyhow::Result<Self> {
        let publisher_telemetry = Arc::new(NodeTelemetry::new(Chain::NEAR));
        // Let retry_rpc! and NearRpcGates own all retries; near-fetch still
        // bounds each individual RPC attempt with its default 30s request_timeout.
        let near_rpc = near_fetch::Client::builder()
            .endpoint(near_rpc_url.as_str())
            .retries_per_endpoint(0)
            .build();
        // One set of gates for every NEAR call: the publisher and the governance
        // client share the endpoint and the signer.
        let near_gates = NearRpcGates::new(stack.gate(Chain::NEAR));
        let near_client = NearClient::new(
            near_rpc.clone(),
            mpc_contract_id,
            signer.clone(),
            near_gates.clone(),
            publisher_telemetry,
        );
        let near_governance_client = NearGovernanceClient::builder()
            .client(near_rpc)
            .my_addr(my_address)
            .sign_sk(&network.sign_sk)
            .cipher_sk(&network.cipher_sk)
            .contract_id(mpc_contract_id)
            .signer(signer)
            .gates(near_gates)
            .build();
        let publishers = stack.publishers(near_client, backlog).await?;
        let (rpc_channel, rpc_executor) =
            RpcExecutor::new(near_governance_client.clone(), publishers).await;
        Ok(Self {
            near_governance_client,
            rpc_channel,
            rpc_executor,
        })
    }
}

struct StorageHandles {
    keystore: Keystore,
    triple_storage: TripleStorage<Initializing>,
    presignature_storage: PresignatureStorage<Initializing>,
    backlog: Backlog,
    midnight_dust: Arc<dyn CheckpointStore>,
    midnight_finality: Arc<dyn CheckpointStore>,
}

/// How long a Redis pool wait, connect, recycle or command may take before it
/// fails. Without a bound a stalled Redis hangs every caller, including the
/// chain supervisors and their watchdog.
const REDIS_TIMEOUT: Duration = Duration::from_secs(5);

/// A Redis pool whose waits, connects and commands all fail after [`REDIS_TIMEOUT`].
fn redis_pool(url: Url) -> anyhow::Result<deadpool_redis::Pool> {
    Ok(deadpool_redis::Config::from_url(url)
        .builder()?
        .runtime(Runtime::Tokio1)
        .wait_timeout(Some(REDIS_TIMEOUT))
        .create_timeout(Some(REDIS_TIMEOUT))
        .recycle_timeout(Some(REDIS_TIMEOUT))
        .post_create(Hook::sync_fn(|conn, _| {
            conn.set_response_timeout(REDIS_TIMEOUT);
            Ok(())
        }))
        .build()?)
}

impl StorageHandles {
    async fn new(
        account_id: &AccountId,
        storage_options: &storage::Options,
    ) -> anyhow::Result<Self> {
        let keystore = Keystore::init(storage_options, account_id).await?;
        let redis_pool = redis_pool(Url::parse(storage_options.redis_url.expose_secret())?)?;
        let triple_storage = TriplePair::storage(&redis_pool, account_id);
        let presignature_storage = Presignature::storage(&redis_pool, account_id);
        let backlog = Backlog::persisted(CheckpointStorage::Redis(
            redis_pool.clone(),
            account_id.clone(),
        ));
        let midnight_dust = Arc::new(MidnightCheckpointStorage::dust(
            redis_pool.clone(),
            account_id,
        ));
        let midnight_finality =
            Arc::new(MidnightCheckpointStorage::finality(redis_pool, account_id));
        Ok(Self {
            keystore,
            triple_storage,
            presignature_storage,
            backlog,
            midnight_dust,
            midnight_finality,
        })
    }
}

struct ProtocolHandles {
    protocol: MpcSignProtocol,
    message_channel: MessageChannel,
    node: Node,
    node_watcher: NodeStateWatcher,
    config_tx: watch::Sender<Config>,
    checkpoints_tx: EnumMap<Chain, watch::Sender<Option<CheckpointDigest>>>,
    checkpoints_rx: EnumMap<Chain, watch::Receiver<Option<CheckpointDigest>>>,
}

#[bon::bon]
impl ProtocolHandles {
    #[builder]
    async fn new(
        account_id: &AccountId,
        network: NetworkConfig,
        sign_rx: mpsc::Receiver<SignCommand>,
        node_client: &NodeClient,
        contract_watcher: &ContractStateWatcher,
        keystore: Keystore,
        triple_storage: TripleStorage<Initializing>,
        presignature_storage: PresignatureStorage<Initializing>,
        mesh_state: watch::Receiver<MeshState>,
        rpc_channel: RpcChannel,
        sync_report_tx: SyncReportSender,
    ) -> Self {
        let (config_tx, config_rx) = Config::channel();
        let (checkpoints_tx, checkpoints_rx) = checkpoint_watchers();
        let node = Node::new();
        let node_watcher = node.watch();

        let message_channel = MessageChannel::spawn(
            node_client.clone(),
            network,
            config_rx.clone(),
            contract_watcher.clone(),
        )
        .await;
        let spawner = SignatureSpawner::builder()
            .node_account_id(account_id.clone())
            .contract(contract_watcher.clone())
            .presignatures(presignature_storage.clone())
            .mesh_state(mesh_state.clone())
            .msg(message_channel.clone())
            .rpc(rpc_channel)
            .sync_report_tx(sync_report_tx)
            .build();
        let sign_task = SignatureSpawnerTask::run(spawner, sign_rx, config_rx.clone());
        let protocol = MpcSignProtocol {
            my_account_id: account_id.clone(),
            msg_channel: message_channel.clone(),
            generating: message_channel.subscribe_generation().await,
            resharing: message_channel.subscribe_resharing().await,
            ready: message_channel.subscribe_ready().await,
            sign_task,
            keystore,
            triple_storage,
            presignature_storage,
            config: config_rx,
            mesh_state,
        };

        Self {
            protocol,
            message_channel,
            node,
            node_watcher,
            config_tx,
            checkpoints_tx,
            checkpoints_rx,
        }
    }
}

#[bon::builder]
async fn spawn_indexers(
    tasks: &mut JoinSet<anyhow::Result<()>>,
    stack: ChainStack,
    delay_monitor: crate::stream::DelayMonitor,
    sign_tx: mpsc::Sender<SignCommand>,
    rpc_channel: RpcChannel,
    backlog: Backlog,
    contract_watcher: ContractStateWatcher,
    mesh_state: watch::Receiver<MeshState>,
    node_client: NodeClient,
    checkpoints_rx: EnumMap<Chain, watch::Receiver<Option<CheckpointDigest>>>,
) -> anyhow::Result<()> {
    let ChainStack {
        configs,
        gates,
        midnight_finality,
        ..
    } = stack;
    let ChainConfigs {
        eth,
        sol,
        canton,
        midnight,
        tron,
    } = configs;

    tracing::info!(
        ethereum = eth.is_some(),
        solana = sol.is_some(),
        canton = canton.is_some(),
        midnight = midnight.is_some(),
        tron = tron.is_some(),
        "spawning chain indexers"
    );

    // Every source chain's stream admits bidirectional requests targeting Ethereum.
    // Admission must match across nodes, so they all need the same Ethereum network.
    let ethereum_chain_id = eth.as_ref().map(EthConfig::chain_id);
    if ethereum_chain_id.is_none() {
        tracing::warn!(
            "ethereum not configured: Ethereum-targeted requests are admitted without the \
             chain id check that nodes with ethereum configured apply"
        );
    }

    if tron.is_none() {
        tracing::warn!(
            "tron endpoint not configured: Tron-targeted requests are admitted and signed, \
             but nothing watches their execution or expiry — they stay Executing until a Tron \
             endpoint is configured"
        );
    }

    if let Some(eth_config) = eth {
        let eth_telemetry = NodeTelemetry::new(Chain::Ethereum);
        let eth_indexer = EthereumIndexer::new(
            eth_config,
            backlog.clone(),
            eth_telemetry.clone(),
            gates[Chain::Ethereum].clone(),
        )
        .await
        .context("failed to create ethereum indexer")?;
        tracing::info!("ethereum indexer created successfully");
        tasks.spawn(run_supervised(
            eth_indexer,
            StreamContext::builder()
                .delay_monitor(delay_monitor.clone())
                .backlog(backlog.clone())
                .sign_tx(sign_tx.clone())
                .rpc(rpc_channel.clone())
                .contract_watcher(contract_watcher.clone())
                .mesh_state(mesh_state.clone())
                .node_client(node_client.clone())
                .checkpoints_rx(checkpoints_rx[Chain::Ethereum].clone())
                .maybe_ethereum_chain_id(ethereum_chain_id)
                .build(),
            eth_telemetry,
            gates[Chain::Ethereum].clone(),
        ));
    }

    if let Some(sol_config) = sol {
        let sol_telemetry = NodeTelemetry::new(Chain::Solana);
        let sol_indexer = SolanaIndexer::new(
            sol_config,
            backlog.clone(),
            sol_telemetry.clone(),
            gates[Chain::Solana].clone(),
        )
        .context("failed to create solana indexer")?;
        tracing::info!("solana indexer created successfully");
        tasks.spawn(run_supervised(
            sol_indexer,
            StreamContext::builder()
                .delay_monitor(delay_monitor.clone())
                .backlog(backlog.clone())
                .sign_tx(sign_tx.clone())
                .rpc(rpc_channel.clone())
                .contract_watcher(contract_watcher.clone())
                .mesh_state(mesh_state.clone())
                .node_client(node_client.clone())
                .checkpoints_rx(checkpoints_rx[Chain::Solana].clone())
                .maybe_ethereum_chain_id(ethereum_chain_id)
                .build(),
            sol_telemetry,
            gates[Chain::Solana].clone(),
        ));
    }

    if let Some(canton_config) = canton {
        let canton_telemetry = NodeTelemetry::new(Chain::Canton);
        let canton_indexer = CantonIndexer::new(
            canton_config,
            backlog.clone(),
            canton_telemetry.clone(),
            gates[Chain::Canton].clone(),
        )
        .await
        .context("failed to create canton indexer")?;
        tracing::info!("canton indexer created successfully");
        tasks.spawn(run_supervised(
            canton_indexer,
            StreamContext::builder()
                .delay_monitor(delay_monitor.clone())
                .backlog(backlog.clone())
                .sign_tx(sign_tx.clone())
                .rpc(rpc_channel.clone())
                .contract_watcher(contract_watcher.clone())
                .mesh_state(mesh_state.clone())
                .node_client(node_client.clone())
                .checkpoints_rx(checkpoints_rx[Chain::Canton].clone())
                .maybe_ethereum_chain_id(ethereum_chain_id)
                .build(),
            canton_telemetry,
            gates[Chain::Canton].clone(),
        ));
    }

    if let Some(midnight_config) = midnight {
        let midnight_telemetry = NodeTelemetry::new(Chain::Midnight);
        // Waits for the network public key inside the task, so a stop signal or
        // a failed core task during the wait still ends the node.
        let mut contract_watcher = contract_watcher.clone();
        let ctx = StreamContext::builder()
            .delay_monitor(delay_monitor.clone())
            .backlog(backlog.clone())
            .sign_tx(sign_tx.clone())
            .rpc(rpc_channel.clone())
            .contract_watcher(contract_watcher.clone())
            .mesh_state(mesh_state.clone())
            .node_client(node_client.clone())
            .checkpoints_rx(checkpoints_rx[Chain::Midnight].clone())
            .maybe_ethereum_chain_id(ethereum_chain_id)
            .build();
        let backlog = backlog.clone();
        let midnight_gate = gates[Chain::Midnight].clone();
        tasks.spawn(async move {
            tracing::info!("Midnight indexer waiting for the network public key");
            // Fails only when the contract watcher is gone, and then the process
            // is already ending.
            let root_pk = contract_watcher
                .wait_public_key()
                .await
                .context("midnight indexer: no network public key")?;
            let mut midnight_indexer = MidnightIndexer::new(
                midnight_config,
                backlog,
                midnight_telemetry.clone(),
                root_pk,
                midnight_gate.clone(),
            )
            .await
            .context("failed to create midnight indexer")?;
            if let Some(store) = midnight_finality {
                midnight_indexer = midnight_indexer.with_checkpoints(store);
            }
            tracing::info!("midnight indexer created successfully");
            run_supervised(midnight_indexer, ctx, midnight_telemetry, midnight_gate).await
        });
    }

    // Target-only: no source indexer — the watcher serves every source
    // chain's Tron-targeted requests.
    if let Some(tron_config) = tron {
        let tron_telemetry = NodeTelemetry::new(Chain::Tron);
        let tron_gate = gates[Chain::Tron].clone();
        let watcher = TronWatcher::new(
            tron_config,
            backlog.clone(),
            tron_telemetry.clone(),
            tron_gate.clone(),
        )
        .context("failed to create tron watcher")?;
        tracing::info!("tron execution watcher created successfully");
        tasks.spawn(run_supervised(
            watcher,
            StreamContext::builder()
                .delay_monitor(delay_monitor.clone())
                .backlog(backlog.clone())
                .sign_tx(sign_tx.clone())
                .rpc(rpc_channel.clone())
                .contract_watcher(contract_watcher.clone())
                .mesh_state(mesh_state.clone())
                .node_client(node_client.clone())
                .checkpoints_rx(checkpoints_rx[Chain::Tron].clone())
                .maybe_ethereum_chain_id(ethereum_chain_id)
                .build(),
            tron_telemetry,
            tron_gate,
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use mpc_chain_integration_core::utils::test::make_publish_action;
    use mpc_primitives::{SignId, SignKind};
    use secrecy::SecretString;
    use std::str::FromStr;
    use std::time::Duration;

    use super::*;

    /// No error echoes what the operator typed: every flag meets every way a
    /// secret can land in the input.
    #[test]
    fn no_error_echoes_the_input() {
        use clap::CommandFactory as _;
        let parse = |input: &[String]| {
            let args = ["mpc-node", "start"].map(String::from).into_iter();
            Cli::try_parse_redacted(args.chain(input.iter().cloned()))
                .unwrap_err()
                .to_string()
        };
        let command = Cli::command();
        let flags = command.find_subcommand("start").unwrap().get_arguments();
        for flag in flags.map(|arg| format!("--{}", arg.get_long().unwrap())) {
            for input in [
                vec![format!("{flag}=s3cr3t")],      // bad value, inline
                vec![flag.clone(), "s3cr3t".into()], // bad value, separate
                vec![format!("{flag}s3cr3t")],       // glued to the flag
                vec![flag.clone(), "s3cr3t".into(), "s3cr3t".into()], // stray after the value
            ] {
                let error = parse(&input);
                assert!(!error.contains("s3cr3t"), "{input:?} echoed: {error}");
            }
        }

        // Outside the loop: a secret in the subcommand's place, before `start`.
        let subcommand = Cli::try_parse_redacted(["mpc-node", "s3cr3t"])
            .unwrap_err()
            .to_string();
        assert!(!subcommand.contains("s3cr3t"), "{subcommand}");

        // Operators set env vars, so a rejected value names the one to fix.
        let named = parse(&["--near-rpc=s3cr3t".into()]);
        assert!(named.contains("MPC_NEAR_RPC (--near-rpc)"), "{named}");
    }

    #[test]
    fn debug_of_start_hides_the_secret_fields() {
        let account_key =
            SecretKey::from_seed(near_crypto::KeyType::ED25519, "account").to_string();
        let sign_key = SecretKey::from_seed(near_crypto::KeyType::ED25519, "sign").to_string();
        let cipher_hex = "1".repeat(64);
        let cli = Cli::try_parse_from([
            "mpc-node",
            "start",
            "--near-rpc",
            "https://rpc-user:NEAR_RPC_SENTINEL@rpc.example.org",
            "--mpc-contract-id",
            "contract.near",
            "--account-id",
            "node.near",
            "--env",
            "dev",
            "--account-sk",
            &account_key,
            "--cipher-sk",
            &cipher_hex,
            "--sign-sk",
            &sign_key,
            "--my-address",
            "http://localhost:3000",
            "--redis-url",
            "redis://localhost",
            "--sk-share-secret-id",
            "s",
            "--gcp-project-id",
            "p",
        ])
        .expect("valid start arguments");
        let rendered = format!("{cli:?}");
        for secret in [
            "NEAR_RPC_SENTINEL",
            account_key.as_str(),
            sign_key.as_str(),
            cipher_hex.as_str(),
        ] {
            assert!(!rendered.contains(secret), "{secret} leaked: {rendered}");
        }
        assert!(rendered.matches("[REDACTED]").count() >= 4, "{rendered}");
    }

    #[test]
    fn peer_address_must_be_http_or_https_with_a_host() {
        for ok in ["http://10.0.0.1:3000", "https://node.example.org"] {
            assert!(parse_peer_address(ok).is_ok(), "{ok} must be accepted");
        }
        for bad in [
            "node.example.org:8080",
            "localhost:3000",
            "ws://node.example.org",
            "file:///tmp/node",
            "node.example.org",
        ] {
            assert!(parse_peer_address(bad).is_err(), "{bad} must be rejected");
        }
    }

    /// A listener that never replies stands in for a stalled Redis.
    #[tokio::test]
    async fn redis_pool_fails_instead_of_hanging_on_a_stalled_server() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = Url::parse(&format!("redis://{}", listener.local_addr().unwrap())).unwrap();
        let pool = redis_pool(url).unwrap();
        let result = tokio::time::timeout(3 * REDIS_TIMEOUT, async {
            let mut conn = pool.get().await?;
            let value: Option<String> = redis::AsyncCommands::get(&mut *conn, "key").await?;
            anyhow::Ok(value)
        })
        .await;
        assert!(
            matches!(result, Ok(Err(_))),
            "expected a timeout error, got {result:?}"
        );
    }

    /// The `MPC_MIDNIGHT_*` env vars feed the same clap fields as the
    /// `--midnight-*` flags, so a set variable can silently backfill a flag a
    /// test left out. Those fixtures use the values a developer running a
    /// local stack exports, which makes that the likely case rather than a
    /// remote one.
    pub(super) fn assert_midnight_env_unset() {
        for var in [
            "MPC_MIDNIGHT_NODE_URL",
            "MPC_MIDNIGHT_TRUSTED_BLOCK_HASH",
            "MPC_MIDNIGHT_CENTRAL_ADDRESS",
            "MPC_MIDNIGHT_RESPONDER_ADDRESS",
            "MPC_MIDNIGHT_FUNDING_SEED",
            "MPC_MIDNIGHT_INDEXER_WS_URL",
            "MPC_MIDNIGHT_OUTPUT_STORAGE_BUCKET",
            "MPC_MIDNIGHT_RATE_LIMIT_BYPASS",
        ] {
            assert!(
                std::env::var_os(var).is_none(),
                "{var} is set: these tests require an unpolluted environment"
            );
        }
    }

    /// The Midnight config gate: with no Midnight flags supplied, the chain
    /// must be entirely absent from the node's wiring. `spawn_indexers` reads
    /// the same `chains.midnight` field, so `None` here also means no indexer
    /// is spawned.
    #[tokio::test]
    async fn midnight_off_by_default() {
        assert_midnight_env_unset();

        let chains = ChainConfigs::from_args(
            EthArgs::parse_from(["test"]),
            SolArgs::parse_from(["test"]),
            CantonArgs::parse_from(["test"]),
            MidnightArgs::parse_from(["test"]),
            TronArgs::parse_from(["test"]),
        )
        .unwrap();

        assert!(
            chains.midnight.is_none(),
            "empty MidnightArgs must not produce a MidnightConfig"
        );
        assert!(
            chains.tron.is_none(),
            "empty TronArgs must not produce a TronConfig"
        );

        let publishers = ChainStack::new(chains)
            .publishers(undialed_near_client(), Backlog::new())
            .await
            .unwrap();

        assert!(
            !publishers.contains_key(&Chain::Midnight),
            "unconfigured Midnight must not register a publisher"
        );
        assert_eq!(
            publishers.len(),
            1,
            "with no chain configured, only the NEAR publisher must exist"
        );
        assert!(publishers.contains_key(&Chain::NEAR));
    }

    /// A configured Tron must survive `from_args` into `ChainConfigs``
    #[test]
    fn from_args_routes_a_configured_tron() {
        let chains = ChainConfigs::from_args(
            EthArgs::parse_from(["test"]),
            SolArgs::parse_from(["test"]),
            CantonArgs::parse_from(["test"]),
            MidnightArgs::parse_from(["test"]),
            TronArgs::parse_from([
                "test",
                "--tron-endpoint",
                "https://api.trongrid.io",
                "--tron-network",
                "mainnet",
            ]),
        )
        .unwrap();

        let tron = chains
            .tron
            .expect("configured TronArgs must produce a TronConfig");
        assert_eq!(tron.endpoint.as_str(), "https://api.trongrid.io/");
        assert_eq!(tron.network, mpc_chain_tron::TronNetwork::Mainnet);
    }

    /// Once local setup succeeds, Midnight registers and connects in the background
    /// even if its node is unreachable at startup.
    #[tokio::test]
    async fn midnight_publisher_registers_while_its_node_is_unreachable() {
        let artifacts = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(artifacts.path().join("keys")).unwrap();
        std::fs::create_dir_all(artifacts.path().join("zkir")).unwrap();
        for circuit in ["respond", "respondBidirectional"] {
            std::fs::write(
                artifacts
                    .path()
                    .join("keys")
                    .join(format!("{circuit}.prover")),
                b"",
            )
            .unwrap();
            std::fs::write(
                artifacts
                    .path()
                    .join("keys")
                    .join(format!("{circuit}.verifier")),
                b"",
            )
            .unwrap();
            std::fs::write(
                artifacts
                    .path()
                    .join("zkir")
                    .join(format!("{circuit}.bzkir")),
                b"",
            )
            .unwrap();
        }

        let chains = ChainConfigs {
            eth: None,
            sol: None,
            canton: None,
            midnight: Some(MidnightConfig {
                // Nothing listens on port 1, so the startup dial is refused.
                node_url: "http://127.0.0.1:1".parse().unwrap(),
                trusted_block_hash: mpc_chain_midnight::BlockHash::from_bytes([0xef; 32]),
                central_address: mpc_chain_midnight::MidnightAddress::from_bytes([0xab; 32]),
                responder_address: mpc_chain_midnight::MidnightAddress::from_bytes([0xcd; 32]),
                publisher: mpc_chain_midnight::PublisherConfig {
                    funding_seed: "ab".repeat(32).into(),
                    indexer_ws_url: "ws://127.0.0.1:1/api/v3/graphql/ws".parse().unwrap(),
                    contract_artifacts_dir: artifacts.path().to_path_buf(),
                    zk_params_dir: artifacts.path().to_path_buf(),
                    ..Default::default()
                },
                rpc: Default::default(),
                indexer: Default::default(),
            }),
            tron: None,
        };

        let publishers = ChainStack::new(chains)
            .publishers(undialed_near_client(), Backlog::new())
            .await
            .unwrap();

        assert!(publishers.contains_key(&Chain::Midnight));
    }

    /// A NEAR client that is never dialed: publishers() only stores it in the registry.
    fn undialed_near_client() -> NearClient {
        let account_id = AccountId::from_str("test.near").unwrap();
        let signer = match InMemorySigner::from_secret_key(
            account_id.clone(),
            SecretKey::from_seed(near_crypto::KeyType::ED25519, "test"),
        ) {
            near_crypto::Signer::InMemory(signer) => signer,
            _ => unreachable!(),
        };
        let near = near_fetch::Client::new("http://127.0.0.1:1");
        NearClient::new(
            near,
            &account_id,
            signer,
            NearRpcGates::new(SharedBackoff::new()),
            Arc::new(NodeTelemetry::new(Chain::NEAR)),
        )
    }

    fn sol_config_with_bogus_rpc() -> SolConfig {
        SolConfig {
            account_sk: mpc_chain_solana::Keypair::new().to_base58_string().into(),
            rpc_http_url: "http://127.0.0.1:1".parse().unwrap(),
            program_address: mpc_chain_solana::Pubkey::new_unique(),
            indexer: Default::default(),
        }
    }
    #[tokio::test]
    async fn solana_publisher_shares_the_stacks_cooldown_gate() {
        let stack = ChainStack::new(ChainConfigs {
            eth: None,
            sol: Some(sol_config_with_bogus_rpc()),
            canton: None,
            midnight: None,
            tron: None,
        });

        let publishers = stack
            .publishers(undialed_near_client(), Backlog::new())
            .await
            .unwrap();
        let publisher = publishers
            .get(&Chain::Solana)
            .expect("solana publisher must be wired when configured");

        // engage the stack's own gate and check the publisher parks on it
        stack.gate(Chain::Solana).extend_cooldown();

        let start = std::time::Instant::now();
        let outcome = tokio::time::timeout(
            Duration::from_secs(10),
            publisher.publish_signature(&make_publish_action(
                Chain::Solana,
                SignKind::Sign,
                SignId::new([0u8; 32]),
            )),
        )
        .await
        .expect("publish must not hang on an engaged gate");

        // the bogus endpoint rejects the send itself; only the park matters
        assert!(outcome.is_err());
        assert!(
            start.elapsed() >= Duration::from_millis(700),
            "publish must wait out the stack gate's engaged window (base cooldown), took {:?}",
            start.elapsed()
        );
    }

    /// `--help` is the only list of parameters, so each one explains itself there.
    #[test]
    fn every_start_parameter_has_help() {
        use clap::CommandFactory;

        let cmd = Cli::command();
        let start = cmd
            .find_subcommand("start")
            .expect("start subcommand must exist");
        let without_help: Vec<_> = start
            .get_arguments()
            .filter(|arg| arg.get_help().is_none())
            .map(|arg| arg.get_id().as_str())
            .collect();
        assert!(without_help.is_empty(), "no help text: {without_help:?}");
    }

    #[test]
    fn hide_env_values_configured_on_secret_arguments() {
        use clap::CommandFactory;

        let cmd = Cli::command();
        let start = cmd
            .find_subcommand("start")
            .expect("start subcommand must exist");

        let sensitive_arg_ids = [
            // Secret keys & credentials
            "account_sk",
            "cipher_sk",
            "sign_sk",
            "redis_url",
            "sol_account_sk",
            "eth_account_sk",
            "canton_oidc_client_secret",
            "midnight_funding_seed",
            "near_rpc",
            "otlp_endpoint",
            "eth_execution_rpc_http_url",
            "sol_rpc_http_url",
            "canton_json_api_url",
            "canton_json_api_ws_url",
            "canton_oidc_token_url",
            "midnight_node_url",
            "midnight_indexer_ws_url",
            "midnight_rate_limit_bypass",
            "tron_endpoint",
            "tron_api_key",
        ];

        for arg_id in sensitive_arg_ids {
            let arg = start
                .get_arguments()
                .find(|a| a.get_id() == arg_id)
                .unwrap_or_else(|| panic!("arg {arg_id} not found"));
            assert!(
                arg.is_hide_env_values_set(),
                "arg {arg_id} must have hide_env_values set"
            );
        }
    }

    /// The parameters a node cannot start without, pinned: a default or an
    /// `Option` on one of them would let a node start on a guess.
    #[test]
    fn required_parameters_are_pinned() {
        use clap::CommandFactory;

        let cmd = Cli::command();
        let start = cmd
            .find_subcommand("start")
            .expect("start subcommand must exist");

        let mut required: Vec<_> = start
            .get_arguments()
            .filter(|arg| arg.is_required_set())
            .map(|arg| arg.get_id().as_str())
            .collect();
        required.sort_unstable();
        assert_eq!(
            required,
            [
                "account_id",
                "account_sk",
                "cipher_sk",
                "env",
                "mpc_contract_id",
                "my_address",
                "near_rpc",
                "redis_url",
                "sign_sk",
            ]
        );

        // The key-share store: one of its flags must be given.
        let required_groups: Vec<_> = start
            .get_groups()
            .filter(|group| group.is_required_set())
            .map(|group| group.get_id().as_str())
            .collect();
        assert_eq!(required_groups, ["sk_share"]);
    }

    /// Chain configs live for the node's lifetime, so their secret fields must
    /// remain in redacting types rather than plain strings.
    #[test]
    fn chain_configs_carry_secrets_as_secret_strings() {
        let sol_sk = "dummy_solana_payer_secret";
        let sol = SolConfig {
            account_sk: sol_sk.into(),
            rpc_http_url: "http://127.0.0.1:8899".parse().unwrap(),
            program_address: "11111111111111111111111111111111".parse().unwrap(),
            indexer: Default::default(),
        };
        let _: &SecretString = &sol.account_sk;
        assert!(!format!("{sol:?}").contains(sol_sk));

        let canton_secret = "dummy_canton_oidc_client_secret";
        let canton = CantonConfig {
            json_api_url: "http://127.0.0.1:7575".parse().unwrap(),
            json_api_ws_url: "ws://127.0.0.1:7575".parse().unwrap(),
            auth: mpc_chain_canton::CantonAuthConfig {
                token_url: "http://127.0.0.1:7575/token".parse().unwrap(),
                client_id: "client-id".to_string(),
                client_secret: canton_secret.into(),
                audience: "audience".to_string(),
                scope: None,
            },
            ledger_api_user: "ledger-user".to_string(),
            party_id: "party".to_string(),
            signer_contract_id: "contract".to_string(),
            signer_template_id: "template".to_string(),
        };
        let _: &SecretString = &canton.auth.client_secret;
        assert!(!format!("{canton:?}").contains(canton_secret));
    }

    #[test]
    fn storage_options_redact_the_redis_url() {
        let options = <storage::Options as Parser>::try_parse_from([
            "test",
            "--redis-url",
            "redis://:redis-password@127.0.0.1:6379",
            "--sk-share-secret-id",
            "s",
            "--gcp-project-id",
            "p",
        ])
        .expect("the redis url and one key-share store are a valid set");

        let _: &SecretString = &options.redis_url;
        assert!(!format!("{options:?}").contains("redis-password"));
    }
}
