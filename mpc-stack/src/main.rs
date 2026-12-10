use std::future::{Future, IntoFuture as _};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::process::Stdio;
use std::time::Duration;

use alloy::primitives::Address;
use anyhow::{Context as _, bail, ensure};
use clap::{Args, Parser, Subcommand, ValueEnum};
use mpc_chain_ethereum::{EthConfig, EthNetwork};
use mpc_stack::cluster::spawner::SUPPORTED_PREGENERATED;
use mpc_stack::cluster::{self, Cluster};
use mpc_stack::state::{
    EthereumState, MidnightState, NodeState, SolanaState, StackState, default_state_file,
    is_running_harness, is_unverifiable_harness, read_state, remove_state, write_state_atomic,
    write_state_provisional,
};
use secrecy::{ExposeSecret as _, SecretString};
use solana_sdk::pubkey::Pubkey as SolanaPubkey;
use tokio::signal;
use url::Url;

/// How long `up --detach` waits for the child to report a ready stack.
const DETACH_READY_TIMEOUT: Duration = Duration::from_secs(300);
/// Poll interval while waiting for a detached child to become ready.
const DETACH_POLL_INTERVAL: Duration = Duration::from_millis(250);
/// Per-node timeout for the `status` health probes.
const NODE_HEALTH_TIMEOUT: Duration = Duration::from_secs(2);
/// Grace period between SIGTERM and SIGKILL in `down`.
const DOWN_TERM_GRACE: Duration = Duration::from_secs(15);
/// Poll interval while waiting for the harness process to exit in `down`.
const DOWN_POLL_INTERVAL: Duration = Duration::from_millis(200);
/// Brief wait after SIGKILL for the process to actually disappear.
const DOWN_KILL_CONFIRM_TIMEOUT: Duration = Duration::from_secs(2);

#[derive(Parser, Debug)]
#[command(
    name = "mpc-stack",
    about = "Manage a local MPC cluster and chain sandboxes"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand, Debug)]
enum Command {
    /// Start an MPC cluster and requested chain sandboxes
    Up(UpArgs),
    /// Show the status of a running MPC stack
    Status(StatusArgs),
    /// Stop a running MPC stack
    Down(DownArgs),
}

/// `--state-file`, shared by every subcommand.
#[derive(Args, Debug, Clone)]
struct StateFileArgs {
    /// Path to the stack state JSON file
    #[arg(long, env = "MPC_STACK_STATE_FILE")]
    state_file: Option<PathBuf>,
}

#[derive(Args, Debug, Clone)]
struct StatusArgs {
    #[command(flatten)]
    state_file_args: StateFileArgs,

    /// Output raw JSON status
    #[arg(long)]
    json: bool,
}

#[derive(Args, Debug, Clone)]
struct DownArgs {
    #[command(flatten)]
    state_file_args: StateFileArgs,
}

/// A named starting configuration: always a minimal 2-node/2-threshold stack
/// backed by pregenerated keys, optionally with one chain sandbox. Explicit
/// `--nodes`/`--threshold` and chain flags refine it; the one conflict is
/// `--preset ethereum` with the external-EVM flags (rejected in validation).
#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
enum Preset {
    /// Minimal MPC stack only (no chain sandbox)
    Minimal,
    /// Minimal stack plus a local Anvil EVM sandbox
    Ethereum,
    /// Minimal stack plus a local Solana test validator
    Solana,
    /// Minimal stack plus a local Midnight stack
    Midnight,
}

#[derive(Args, Debug, Clone)]
struct UpArgs {
    /// Start from a preset (2 nodes, threshold 2, plus the preset's chain;
    /// explicit flags and MPC_STACK_* variables take precedence)
    #[arg(long, env = "MPC_STACK_PRESET")]
    preset: Option<Preset>,

    /// Generate fresh MPC keys instead of using a pregenerated fixture (slow);
    /// required for node/threshold combinations without a fixture
    #[arg(long)]
    full_keygen: bool,

    /// Number of MPC nodes to start (default: 3, or 2 with a preset)
    #[arg(short, long, env = "MPC_STACK_NODES")]
    nodes: Option<usize>,

    /// Threshold required for signing (default: 2)
    #[arg(short, long, env = "MPC_STACK_THRESHOLD")]
    threshold: Option<usize>,

    /// Run in the background and return once the stack is ready
    #[arg(short, long)]
    detach: bool,

    #[command(flatten)]
    state_file_args: StateFileArgs,

    /// Spawn a local Anvil EVM sandbox and deploy the ChainSignatures contract
    #[arg(long, conflicts_with_all = ["eth_execution_rpc_http_url", "eth_contract_address", "eth_account_sk", "eth_network"])]
    ethereum: bool,

    /// Attach to an external EVM execution RPC URL
    #[arg(
        long,
        env = "MPC_STACK_ETH_EXECUTION_RPC_HTTP_URL",
        hide_env_values = true,
        requires_all = ["eth_contract_address", "eth_account_sk"]
    )]
    eth_execution_rpc_http_url: Option<Url>,

    /// Contract address on the external EVM network (hex, with or without 0x)
    #[arg(
        long,
        env = "MPC_STACK_ETH_CONTRACT_ADDRESS",
        requires_all = ["eth_execution_rpc_http_url", "eth_account_sk"]
    )]
    eth_contract_address: Option<Address>,

    /// Signer secret key for the external EVM network
    #[arg(
        long,
        env = "MPC_STACK_ETH_ACCOUNT_SK",
        hide_env_values = true,
        requires_all = ["eth_execution_rpc_http_url", "eth_contract_address"]
    )]
    eth_account_sk: Option<SecretString>,

    /// Network kind for external EVM attachment (default: anvil)
    #[arg(long, requires = "eth_execution_rpc_http_url")]
    eth_network: Option<EthNetwork>,

    /// Spawn a local Solana test validator and deploy the Signet program
    #[arg(long)]
    solana: bool,

    /// Watch an already-deployed Solana program instead of deploying one
    /// (skips deployment entirely; the program must exist on the validator;
    /// requires --solana or --preset solana)
    #[arg(long)]
    sol_program_address: Option<SolanaPubkey>,

    /// Spawn a local Midnight node, indexer, proof server, and GCS emulator
    /// (attaches to the deployed network named by `MPC_MIDNIGHT_E2E_*` when set)
    #[arg(long)]
    midnight: bool,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    mpc_stack::utils::init_tracing_log();

    let cli = Cli::parse();
    match cli.command {
        Command::Up(args) => cmd_up(args).await,
        Command::Status(args) => cmd_status(args).await,
        Command::Down(args) => cmd_down(args).await,
    }
}

fn resolve_state_file(explicit: Option<PathBuf>) -> PathBuf {
    explicit.unwrap_or_else(default_state_file)
}

impl UpArgs {
    fn effective_nodes(&self) -> usize {
        self.nodes.or(self.preset.map(|_| 2)).unwrap_or(3)
    }

    fn effective_threshold(&self) -> usize {
        self.threshold.or(self.preset.map(|_| 2)).unwrap_or(2)
    }

    fn effective_ethereum(&self) -> bool {
        self.ethereum || self.preset == Some(Preset::Ethereum)
    }

    fn effective_solana(&self) -> bool {
        self.solana || self.preset == Some(Preset::Solana)
    }

    fn effective_midnight(&self) -> bool {
        self.midnight || self.preset == Some(Preset::Midnight)
    }

    fn has_external_eth(&self) -> bool {
        self.eth_execution_rpc_http_url.is_some()
            || self.eth_contract_address.is_some()
            || self.eth_account_sk.is_some()
    }

    /// Whether to run on pregenerated fixture keys (the fast path) or
    /// generate fresh keys (`--full-keygen`).
    fn use_pregenerated_keys(&self) -> bool {
        !self.full_keygen
    }

    fn pregenerated_supported(&self) -> bool {
        SUPPORTED_PREGENERATED.contains(&(self.effective_nodes(), self.effective_threshold()))
    }
}

/// Reject, at the CLI boundary, configurations the spawner would otherwise
/// only fail (or silently take minutes) on deep in setup.
fn validate_up_args(args: &UpArgs) -> anyhow::Result<()> {
    let (nodes, threshold) = (args.effective_nodes(), args.effective_threshold());
    ensure!(nodes >= 1, "--nodes must be at least 1");
    ensure!(threshold >= 1, "--threshold must be at least 1");
    ensure!(
        threshold <= nodes,
        "--threshold ({threshold}) must not exceed --nodes ({nodes})"
    );

    // `--ethereum` conflicts with the external-EVM trio at parse time; the
    // preset reaches the same state without that flag, so check it here.
    ensure!(
        !(args.effective_ethereum() && args.has_external_eth()),
        "--preset ethereum/--ethereum (local Anvil sandbox) conflicts with --eth-execution-rpc-http-url/--eth-contract-address/--eth-account-sk, incl. their MPC_STACK_ETH_* env vars (external EVM attachment)"
    );
    ensure!(
        args.sol_program_address.is_none() || args.effective_solana(),
        "--sol-program-address requires --solana or --preset solana"
    );
    // Midnight setup needs the pregenerated root key before nodes start;
    // that holds for every combination, not just unsupported ones.
    ensure!(
        !(args.effective_midnight() && args.full_keygen),
        "--midnight requires pregenerated keys and cannot be combined with --full-keygen"
    );

    let supported = SUPPORTED_PREGENERATED
        .iter()
        .map(|(n, t)| format!("{n}/{t}"))
        .collect::<Vec<_>>()
        .join(", ");
    if !args.pregenerated_supported() {
        ensure!(
            args.full_keygen,
            "no pregenerated keys for {nodes} nodes/threshold {threshold} (supported: {supported}); pass --full-keygen to generate fresh keys (slow), or choose a supported combination"
        );
    }
    Ok(())
}

fn ensure_not_running(state_file: &Path) -> anyhow::Result<()> {
    if let Some(existing) = read_state(state_file)? {
        if is_running_harness(&existing) {
            bail!(
                "mpc-stack is already running (pid {}, state file {}); run `mpc-stack down` first",
                existing.pid,
                state_file.display()
            );
        }
        if is_unverifiable_harness(&existing) {
            // A live pid with no recorded start time (legacy file, or
            // sysinfo was unavailable when it was written) might be a
            // harness still starting; deleting its provisional state
            // would let this `up` race it. Refuse and leave the file.
            bail!(
                "state file {} names live pid {} but has no recorded start time, so it cannot be verified as an mpc-stack harness (or ruled out as one); \
                 if no mpc-stack is running, remove the stale file manually and retry",
                state_file.display(),
                existing.pid
            );
        }
    }
    // No file, a dead pid, or a reused pid: any existing file is stale. The
    // exclusive provisional write in `run_foreground` still arbitrates a race
    // between two simultaneous `up` invocations.
    remove_state(state_file);
    Ok(())
}

async fn cmd_up(args: UpArgs) -> anyhow::Result<()> {
    validate_up_args(&args)?;
    let state_file = resolve_state_file(args.state_file_args.state_file.clone());
    ensure_not_running(&state_file)?;

    if args.detach {
        return spawn_detached(&args, &state_file).await;
    }
    run_foreground(&args, &state_file).await
}

async fn run_foreground(args: &UpArgs, state_file: &Path) -> anyhow::Result<()> {
    // Claim the state file before spawning anything: a concurrent `up` fails
    // here instead of building a second cluster whose state would be orphaned.
    write_state_provisional(state_file, &StackState::provisional())?;

    // Arm shutdown handling before the (multi-minute) spawn so SIGINT/SIGTERM
    // during startup still runs the cleanup path below.
    let mut shutdown = wait_for_shutdown();
    let spawner = match build_spawner(args) {
        Ok(spawner) => spawner,
        Err(err) => {
            remove_state(state_file);
            return Err(err);
        }
    };
    let mut spawn_fut = Box::pin(spawner.into_future());
    let cluster = tokio::select! {
        result = &mut spawn_fut => match result {
            Ok(cluster) => cluster,
            Err(err) => {
                remove_state(state_file);
                return Err(err);
            }
        },
        _ = &mut shutdown => {
            remove_state(state_file);
            bail!("interrupted before the stack was ready; state file removed");
        }
    };

    let state = match build_state(&cluster).await {
        Ok(state) => state,
        Err(err) => {
            remove_state(state_file);
            return Err(err);
        }
    };
    if let Err(err) = write_state_atomic(state_file, &state) {
        // Do not leave the provisional placeholder behind: it points at a
        // stack that never became ready and would block the next `up`.
        remove_state(state_file);
        drop(cluster);
        return Err(err);
    }
    print_summary(&state, state_file);

    shutdown.await;
    println!("Shutting down mpc-stack...");
    drop(cluster);
    remove_state(state_file);
    println!("Clean up finished");

    Ok(())
}

fn build_spawner(args: &UpArgs) -> anyhow::Result<cluster::spawner::ClusterSpawner> {
    let mut spawner = cluster::spawn()
        .nodes(args.effective_nodes())
        .threshold(args.effective_threshold());

    if args.effective_ethereum() {
        spawner = spawner.ethereum();
    } else if let Some(eth_config) = external_eth_config(args)? {
        spawner = spawner.with_config(move |cfg| {
            cfg.eth = Some(eth_config);
        });
    }
    if args.effective_solana() {
        spawner = spawner.solana();
        if let Some(program_address) = args.sol_program_address {
            spawner = spawner.program_address(program_address);
        }
    }
    if args.effective_midnight() {
        spawner = spawner.midnight();
    }
    if !args.use_pregenerated_keys() {
        spawner = spawner.disable_pregenerated_keys();
    }
    Ok(spawner)
}

/// Build the external-EVM config from the typed CLI values, when the full
/// trio was supplied (clap enforces all-or-nothing).
fn external_eth_config(args: &UpArgs) -> anyhow::Result<Option<EthConfig>> {
    let (Some(rpc_url), Some(contract_address), Some(account_sk)) = (
        args.eth_execution_rpc_http_url.clone(),
        args.eth_contract_address,
        args.eth_account_sk.clone(),
    ) else {
        return Ok(None);
    };
    // Parse errors keep their cause chain via `.context` (no stringified error).
    let account_sk = account_sk
        .expose_secret()
        .parse()
        .context("invalid eth account sk")?;
    Ok(Some(EthConfig {
        account_sk,
        execution_rpc_http_url: rpc_url,
        contract_address,
        network: args.eth_network.unwrap_or(EthNetwork::Anvil),
        gas: Default::default(),
        indexer: Default::default(),
        publisher: Default::default(),
        rpc: Default::default(),
    }))
}

/// Argv for the detached child, rebuilt from the parsed args. The external-Eth
/// trio is deliberately absent: it is forwarded through the child's
/// environment instead, so no secret (or key-bearing RPC URL) lands in argv.
fn detached_argv(args: &UpArgs) -> Vec<String> {
    // Forward resolved values, not `--preset`: the child re-derives the same
    // configuration from explicit nodes/threshold and chain flags.
    let mut argv = vec![
        "up".to_string(),
        "--nodes".to_string(),
        args.effective_nodes().to_string(),
        "--threshold".to_string(),
        args.effective_threshold().to_string(),
    ];
    if args.full_keygen {
        argv.push("--full-keygen".to_string());
    }
    if let Some(state_file) = &args.state_file_args.state_file {
        argv.push("--state-file".to_string());
        argv.push(state_file.to_string_lossy().into_owned());
    }
    if args.effective_ethereum() {
        argv.push("--ethereum".to_string());
    }
    if let Some(network) = &args.eth_network {
        argv.push("--eth-network".to_string());
        argv.push(network.to_string());
    }
    if args.effective_solana() {
        argv.push("--solana".to_string());
        if let Some(program_address) = &args.sol_program_address {
            argv.push("--sol-program-address".to_string());
            argv.push(program_address.to_string());
        }
    }
    if args.effective_midnight() {
        argv.push("--midnight".to_string());
    }
    argv
}

/// Create (or truncate) the detached log file with owner-only (`0600`)
/// permissions, like the state file: detached child output can carry
/// sensitive configuration, so it must not fall back to the process
/// umask. The mode is re-applied on open so a pre-existing log file is
/// tightened as well.
fn create_private_log_file(path: &Path) -> std::io::Result<std::fs::File> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    let file = options.open(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
    }
    Ok(file)
}

async fn spawn_detached(args: &UpArgs, state_file: &Path) -> anyhow::Result<()> {
    let exe = std::env::current_exe().context("failed to locate current mpc-stack executable")?;
    let log_dir = state_file
        .parent()
        .context("state file path has no parent directory")?;
    std::fs::create_dir_all(log_dir)
        .with_context(|| format!("failed to create directory {}", log_dir.display()))?;
    let log_path = log_dir.join("mpc-stack.log");
    let log_file = create_private_log_file(&log_path)
        .with_context(|| format!("failed to create log file {}", log_path.display()))?;
    let log_err = log_file.try_clone()?;

    let mut cmd = std::process::Command::new(exe);
    // The child gets resolved values via argv; an inherited MPC_STACK_PRESET
    // would silently add the preset's chain on top of them.
    cmd.env_remove("MPC_STACK_PRESET");
    cmd.args(detached_argv(args))
        .stdin(Stdio::null())
        .stdout(Stdio::from(log_file))
        .stderr(Stdio::from(log_err));
    forward_eth_env(&mut cmd, args);

    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt as _;
        cmd.process_group(0);
    }

    let mut child = cmd.spawn().context("failed to spawn detached mpc-stack")?;
    let child_pid = child.id();
    println!(
        "Starting mpc-stack in background (pid {child_pid}, logs: {})...",
        log_path.display()
    );

    let deadline = tokio::time::Instant::now() + DETACH_READY_TIMEOUT;
    loop {
        match child.try_wait() {
            Ok(Some(status)) => bail!(
                "detached mpc-stack exited early with status {status}; check logs at {}",
                log_path.display()
            ),
            Ok(None) => {}
            Err(error) => {
                terminate_child_group(&mut child, child_pid);
                return Err(error).context("failed to check detached mpc-stack status");
            }
        }
        if let Some(state) = read_state(state_file).ok().flatten()
            && state.pid == child_pid
            && state.is_ready()
        {
            print_summary(&state, state_file);
            return Ok(());
        }
        if tokio::time::Instant::now() >= deadline {
            terminate_child_group(&mut child, child_pid);
            bail!(
                "timed out waiting for mpc-stack to become ready; check logs at {}",
                log_path.display()
            );
        }
        tokio::time::sleep(DETACH_POLL_INTERVAL).await;
    }
}

/// Forward the external-Eth trio to the detached child via its environment
/// (clap picks the same variables up), keeping secrets and key-bearing URLs
/// out of the child's argv.
fn forward_eth_env(cmd: &mut std::process::Command, args: &UpArgs) {
    if let Some(rpc_url) = &args.eth_execution_rpc_http_url {
        cmd.env("MPC_STACK_ETH_EXECUTION_RPC_HTTP_URL", rpc_url.to_string());
    }
    if let Some(contract_address) = &args.eth_contract_address {
        cmd.env(
            "MPC_STACK_ETH_CONTRACT_ADDRESS",
            contract_address.to_string(),
        );
    }
    if let Some(account_sk) = &args.eth_account_sk {
        cmd.env("MPC_STACK_ETH_ACCOUNT_SK", account_sk.expose_secret());
    }
}

/// Stop a detached child with SIGTERM (to its whole process group on Unix, so
/// its `Drop` cleanup runs) instead of an unconditional SIGKILL.
fn terminate_child_group(_child: &mut std::process::Child, pid: u32) {
    #[cfg(unix)]
    {
        let _ = std::process::Command::new("kill")
            .args(["-TERM", &format!("-{pid}")])
            .status();
    }
    #[cfg(not(unix))]
    {
        let _ = _child.kill();
    }
}

/// Host (and port, when present) of an RPC endpoint URL. The full URL is
/// never persisted or printed: it may embed an API key.
fn rpc_host(url: &Url) -> String {
    match (url.host_str(), url.port()) {
        (Some(host), Some(port)) => format!("{host}:{port}"),
        (Some(host), None) => host.to_string(),
        (None, _) => "unknown".to_string(),
    }
}

/// Persistable form of a chain endpoint URL for the state file. Userinfo,
/// query, and fragment are always stripped because they routinely carry
/// API keys. Loopback endpoints keep their path (the local sandboxes
/// serve at the origin, so the result stays connectable); non-loopback
/// URLs are reduced to their `scheme://host:port` origin, since a path
/// on a remote endpoint may embed a key (for example `/v3/<key>`).
fn persisted_url(url: &Url) -> String {
    let mut sanitized = url.clone();
    let _ = sanitized.set_username("");
    let _ = sanitized.set_password(None);
    sanitized.set_query(None);
    sanitized.set_fragment(None);
    let is_loopback = matches!(url.host_str(), Some("127.0.0.1" | "localhost" | "::1"));
    if !is_loopback {
        sanitized.set_path("/");
    }
    sanitized.to_string()
}

fn persisted_url_str(value: &str) -> String {
    Url::parse(value)
        .map(|url| persisted_url(&url))
        .unwrap_or_else(|_| "unknown".to_string())
}

async fn build_state(cluster: &Cluster) -> anyhow::Result<StackState> {
    let ctx = cluster.nodes.ctx();
    let root_public_key = cluster.root_public_key().await?.to_string();

    let near_accounts = cluster.nodes.near_accounts();
    let nodes = (0..cluster.len())
        .map(|i| NodeState {
            account_id: near_accounts[i].id().to_string(),
            url: cluster.nodes.url(i).to_string(),
            near_public_key: near_accounts[i].secret_key().public_key().to_string(),
        })
        .collect();

    let ethereum = if let Some(eth_ctx) = &ctx.ethereum {
        Some(EthereumState {
            rpc_host: Url::parse(&eth_ctx.sandbox.external_http_endpoint)
                .map(|url| rpc_host(&url))
                .unwrap_or_else(|_| "unknown".to_string()),
            contract_address: format!("{:#x}", eth_ctx.contract_address),
            deployer_address: Some(format!("{:#x}", eth_ctx.deployer_address)),
            chain_id: Some(eth_ctx.sandbox.chain_id),
        })
    } else {
        cluster.cfg.eth.as_ref().map(|eth| EthereumState {
            rpc_host: rpc_host(&eth.execution_rpc_http_url),
            contract_address: format!("{:#x}", eth.contract_address),
            deployer_address: None,
            chain_id: None,
        })
    };

    let solana = cluster.solana.as_ref().map(|sol| {
        // The spawner sets `cfg.sol` (with the effective program address)
        // before constructing the `Cluster` whenever Solana is enabled.
        let program_address = cluster
            .cfg
            .sol
            .as_ref()
            .expect("spawner sets cfg.sol before constructing Cluster when Solana is enabled")
            .program_address
            .to_string();
        SolanaState {
            rpc_url: persisted_url(&sol.rpc_address),
            ws_url: persisted_url_str(&sol.ws_address),
            program_address,
        }
    });

    let midnight = cluster.midnight.as_ref().map(|mn| MidnightState {
        node_url: persisted_url(&mn.config.node_url),
        indexer_url: persisted_url_str(mn.indexer_url()),
        indexer_ws_url: persisted_url(&mn.config.publisher.indexer_ws_url),
        proof_server_url: persisted_url_str(mn.proof_server_url()),
        central_address: mn.config.central_address.to_hex(),
        responder_address: mn.config.responder_address.to_hex(),
        output_storage_url: Some(persisted_url_str(&mn.output_storage.endpoint)),
        output_storage_bucket: Some(mn.output_storage.bucket.clone()),
    });

    let pid_start_time = mpc_stack::state::own_process_start_time()
        .filter(|start_time| *start_time != 0)
        .context(
            "failed to determine own process start time; refusing to write a state \
             file that cannot verify this harness",
        )?;
    Ok(StackState {
        version: mpc_stack::state::STATE_FILE_VERSION,
        pid: std::process::id(),
        pid_start_time,
        docker_network: ctx.docker_network.clone(),
        root_public_key,
        near_rpc: ctx.worker.rpc_addr(),
        mpc_contract_id: ctx.mpc_contract.id().to_string(),
        redis_url: ctx.redis.internal_address.to_string(),
        nodes,
        ethereum,
        solana,
        midnight,
    })
}

fn print_summary(state: &StackState, state_file: &Path) {
    println!("\nMPC stack is ready:");
    println!("  pid:             {}", state.pid);
    println!("  state file:      {}", state_file.display());
    println!("  docker-network:  {}", state.docker_network);
    println!("  root public key: {}", state.root_public_key);
    println!("  near rpc:        {}", state.near_rpc);
    println!("  mpc contract:    {}", state.mpc_contract_id);
    println!("  redis:           {}", state.redis_url);

    if let Some(eth) = &state.ethereum {
        println!("\nEthereum:");
        println!("  rpc host:        {}", eth.rpc_host);
        println!("  contract:        {}", eth.contract_address);
        if let Some(deployer) = &eth.deployer_address {
            println!("  deployer:        {deployer}");
        }
    }

    if let Some(sol) = &state.solana {
        println!("\nSolana:");
        println!("  rpc:             {}", sol.rpc_url);
        println!("  ws:              {}", sol.ws_url);
        println!("  program:         {}", sol.program_address);
    }

    if let Some(mn) = &state.midnight {
        println!("\nMidnight:");
        println!("  node:            {}", mn.node_url);
        println!("  indexer:         {}", mn.indexer_url);
        println!("  indexer ws:      {}", mn.indexer_ws_url);
        println!("  proof server:    {}", mn.proof_server_url);
        println!("  central:         {}", mn.central_address);
        println!("  responder:       {}", mn.responder_address);
        if let Some(url) = &mn.output_storage_url {
            println!("  output storage:  {url}");
        }
        if let Some(bucket) = &mn.output_storage_bucket {
            println!("  storage bucket:  {bucket}");
        }
    }

    println!("\nNodes:");
    for (i, node) in state.nodes.iter().enumerate() {
        println!("  Node {i}: {} ({})", node.account_id, node.url);
    }
}

async fn cmd_status(args: StatusArgs) -> anyhow::Result<()> {
    let state_file = resolve_state_file(args.state_file_args.state_file);
    let Some(state) = read_state(&state_file)? else {
        bail!(
            "mpc-stack is not running (no state file at {})",
            state_file.display()
        );
    };

    if is_unverifiable_harness(&state) {
        bail!(
            "mpc-stack status cannot be verified (state file {} names live pid {} but has no recorded start time); \
             if the harness is running, wait for `up` to finish and retry",
            state_file.display(),
            state.pid
        );
    }
    if !is_running_harness(&state) {
        bail!(
            "mpc-stack is not running (stale state file at {} for pid {} that no longer belongs to a harness process)",
            state_file.display(),
            state.pid
        );
    }
    if !state.is_ready() {
        bail!(
            "mpc-stack is still starting (pid {}, no ready state at {}); try `status` again once `up` finishes",
            state.pid,
            state_file.display()
        );
    }

    if args.json {
        println!("{}", serde_json::to_string_pretty(&state)?);
        return Ok(());
    }

    print_summary(&state, &state_file);
    let any_reachable = print_node_health(&state.nodes).await?;
    ensure!(
        any_reachable,
        "all {} node(s) are unreachable",
        state.nodes.len()
    );
    Ok(())
}

async fn print_node_health(nodes: &[NodeState]) -> anyhow::Result<bool> {
    let client = reqwest::Client::builder()
        .timeout(NODE_HEALTH_TIMEOUT)
        .build()?;
    println!("\nHealth:");
    let mut any_reachable = false;
    for (i, node) in nodes.iter().enumerate() {
        let status_url = format!("{}/status", node.url.trim_end_matches('/'));
        match client.get(&status_url).send().await {
            Ok(resp) if resp.status().is_success() => {
                any_reachable = true;
                println!("  Node {i}: reachable ({})", resp.status());
            }
            Ok(resp) => println!("  Node {i}: HTTP {}", resp.status()),
            Err(err) => println!("  Node {i}: unreachable ({err})"),
        }
    }
    Ok(any_reachable)
}

async fn cmd_down(args: DownArgs) -> anyhow::Result<()> {
    let state_file = resolve_state_file(args.state_file_args.state_file);
    let Some(state) = read_state(&state_file)? else {
        println!("mpc-stack is not running");
        return Ok(());
    };

    if is_unverifiable_harness(&state) {
        bail!(
            "refusing to signal pid {}: state file {} has no recorded start time, so the pid cannot be verified as the mpc-stack harness; \
             stop it manually if it is yours, then remove the state file",
            state.pid,
            state_file.display()
        );
    }

    // Only ever signal the exact process that wrote the state file: a dead pid
    // (already stopped) and a reused pid (now some other process) both land
    // here and must not be signalled.
    if !is_running_harness(&state) {
        println!(
            "mpc-stack pid {} is already stopped; removing stale state file",
            state.pid
        );
        remove_state(&state_file);
        return Ok(());
    }

    println!("Stopping mpc-stack (pid {})...", state.pid);
    if send_signal(state.pid, "-TERM").is_err() && !is_running_harness(&state) {
        // Exited between the liveness check and the signal.
        remove_state(&state_file);
        println!("Stopped mpc-stack");
        return Ok(());
    }

    let deadline = tokio::time::Instant::now() + DOWN_TERM_GRACE;
    while is_running_harness(&state) {
        if tokio::time::Instant::now() >= deadline {
            tracing::warn!(
                pid = state.pid,
                "mpc-stack did not exit after SIGTERM; sending SIGKILL"
            );
            let _ = send_signal(state.pid, "-KILL");
            break;
        }
        tokio::time::sleep(DOWN_POLL_INTERVAL).await;
    }
    // Confirm the SIGKILL landed before reporting success.
    let confirm_deadline = tokio::time::Instant::now() + DOWN_KILL_CONFIRM_TIMEOUT;
    while is_running_harness(&state) && tokio::time::Instant::now() < confirm_deadline {
        tokio::time::sleep(DOWN_POLL_INTERVAL).await;
    }
    if is_running_harness(&state) {
        tracing::warn!(
            pid = state.pid,
            "mpc-stack process still alive after SIGKILL; leaving state file in place"
        );
        bail!("mpc-stack pid {} did not exit", state.pid);
    }

    remove_state(&state_file);
    println!("Stopped mpc-stack");
    Ok(())
}

fn send_signal(pid: u32, sig: &str) -> anyhow::Result<()> {
    let status = std::process::Command::new("kill")
        .args([sig, &pid.to_string()])
        .status()
        .with_context(|| format!("failed to invoke kill {sig} {pid}"))?;
    if !status.success() {
        bail!("kill {sig} {pid} exited with {status}");
    }
    Ok(())
}

fn wait_for_shutdown() -> Pin<Box<dyn Future<Output = ()> + Send>> {
    Box::pin(async {
        #[cfg(unix)]
        {
            // SignalKind::terminate() is a valid signal, so handler
            // registration cannot fail here.
            let mut sigterm = signal::unix::signal(signal::unix::SignalKind::terminate())
                .expect("SIGTERM handler registration for a valid signal kind");
            tokio::select! {
                _ = signal::ctrl_c() => {}
                _ = sigterm.recv() => {}
            }
        }
        #[cfg(not(unix))]
        {
            let _ = signal::ctrl_c().await;
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_up_with_detach_and_ethereum() {
        let cli = Cli::try_parse_from([
            "mpc-stack",
            "up",
            "--nodes",
            "5",
            "--threshold",
            "4",
            "--detach",
            "--ethereum",
        ])
        .unwrap();
        match cli.command {
            Command::Up(args) => {
                assert_eq!(args.effective_nodes(), 5);
                assert_eq!(args.effective_threshold(), 4);
                assert!(args.detach);
                assert!(args.ethereum);
            }
            _ => panic!("expected Up"),
        }
    }

    #[test]
    fn ethereum_sandbox_conflicts_with_external_eth_flags() {
        let res = Cli::try_parse_from([
            "mpc-stack",
            "up",
            "--ethereum",
            "--eth-execution-rpc-http-url",
            "http://localhost:8545",
            "--eth-contract-address",
            "e7f1725E7734CE288F8367e1Bb143E90bb3F0512",
            "--eth-account-sk",
            "5de4111afa1a4b94908f83103eb1f1706367c2e68ca870fc3fb9a804cdab365a",
        ]);
        let err = res.unwrap_err();
        assert!(
            format!("{err}").contains("--ethereum"),
            "conflict error should name the conflicting argument: {err}"
        );
    }

    #[test]
    fn parses_status_json_and_down_rejects_json() {
        assert!(Cli::try_parse_from(["mpc-stack", "status", "--json"]).is_ok());
        assert!(Cli::try_parse_from(["mpc-stack", "down"]).is_ok());
        assert!(Cli::try_parse_from(["mpc-stack", "down", "--json"]).is_err());
    }

    #[test]
    fn up_validation_rejects_impossible_node_counts() {
        let base = UpArgs {
            preset: None,
            full_keygen: false,
            nodes: Some(3),
            threshold: Some(2),
            detach: false,
            state_file_args: StateFileArgs { state_file: None },
            ethereum: false,
            eth_execution_rpc_http_url: None,
            eth_contract_address: None,
            eth_account_sk: None,
            eth_network: None,
            solana: false,
            sol_program_address: None,
            midnight: false,
        };
        assert!(validate_up_args(&base).is_ok());
        for (nodes, threshold) in [(0, 0), (3, 0), (2, 3)] {
            let args = UpArgs {
                nodes: Some(nodes),
                threshold: Some(threshold),
                ..base.clone()
            };
            assert!(validate_up_args(&args).is_err(), "{nodes}/{threshold}");
        }
    }

    #[test]
    fn eth_network_without_external_eth_is_rejected() {
        let err = Cli::try_parse_from(["mpc-stack", "up", "--eth-network", "mainnet"]).unwrap_err();
        assert!(
            format!("{err}").contains("--eth-network"),
            "error should name --eth-network: {err}"
        );
    }

    #[test]
    fn detached_argv_rebuilds_args_without_detach_or_secrets() {
        let args = UpArgs {
            preset: None,
            full_keygen: false,
            nodes: Some(4),
            threshold: Some(3),
            detach: true,
            state_file_args: StateFileArgs {
                state_file: Some(PathBuf::from("/tmp/mpc-stack/state.json")),
            },
            ethereum: false,
            eth_execution_rpc_http_url: Url::parse("https://rpc.example.test/v3/KEY").ok(),
            eth_contract_address: "e7f1725E7734CE288F8367e1Bb143E90bb3F0512".parse().ok(),
            eth_account_sk: Some(SecretString::from(
                "5de4111afa1a4b94908f83103eb1f1706367c2e68ca870fc3fb9a804cdab365a",
            )),
            eth_network: Some(EthNetwork::Mainnet),
            solana: true,
            sol_program_address: Some(SolanaPubkey::default()),
            midnight: true,
        };
        let argv = detached_argv(&args);
        let joined = argv.join(" ");
        assert!(
            !argv.iter().any(|a| a == "--detach" || a == "-d"),
            "{joined}"
        );
        assert!(!joined.contains("5de4111a"), "secret in argv: {joined}");
        assert!(
            !joined.contains("/v3/KEY"),
            "keyed RPC URL in argv: {joined}"
        );
        assert!(joined.contains("--eth-network mainnet"), "{joined}");
        assert!(joined.contains("--solana"), "{joined}");
        assert!(joined.contains("--sol-program-address"), "{joined}");
        assert!(
            joined.contains(&SolanaPubkey::default().to_string()),
            "{joined}"
        );
        assert!(joined.contains("--midnight"), "{joined}");
    }

    #[test]
    fn preset_resolves_to_minimal_pregenerated_stack() {
        let cli = Cli::try_parse_from(["mpc-stack", "up", "--preset", "ethereum"]).unwrap();
        match cli.command {
            Command::Up(args) => {
                assert_eq!(args.effective_nodes(), 2);
                assert_eq!(args.effective_threshold(), 2);
                assert!(args.effective_ethereum());
                assert!(!args.effective_solana() && !args.effective_midnight());
                assert!(validate_up_args(&args).is_ok());
            }
            _ => panic!("expected Up"),
        }
    }

    #[test]
    fn explicit_nodes_override_preset_and_unsupported_combo_needs_full_keygen() {
        let cli = Cli::try_parse_from([
            "mpc-stack",
            "up",
            "--preset",
            "solana",
            "--nodes",
            "4",
            "--threshold",
            "3",
        ])
        .unwrap();
        match cli.command {
            Command::Up(args) => {
                assert_eq!((args.effective_nodes(), args.effective_threshold()), (4, 3));
                assert!(args.effective_solana());
                let err = validate_up_args(&args).unwrap_err();
                assert!(
                    format!("{err:#}").contains("no pregenerated keys for 4 nodes/threshold 3"),
                    "{err:#}"
                );
                let with_keygen = UpArgs {
                    full_keygen: true,
                    ..args.clone()
                };
                assert!(validate_up_args(&with_keygen).is_ok());
            }
            _ => panic!("expected Up"),
        }
    }

    #[test]
    fn midnight_with_full_keygen_is_rejected_at_the_boundary() {
        let cli = Cli::try_parse_from([
            "mpc-stack",
            "up",
            "--preset",
            "midnight",
            "--nodes",
            "4",
            "--threshold",
            "3",
            "--full-keygen",
        ])
        .unwrap();
        match cli.command {
            Command::Up(args) => {
                let err = validate_up_args(&args).unwrap_err();
                assert!(
                    format!("{err:#}").contains("--midnight requires pregenerated keys"),
                    "{err:#}"
                );
            }
            _ => panic!("expected Up"),
        }
    }

    #[test]
    fn preset_ethereum_conflicts_with_external_eth_flags() {
        let cli = Cli::try_parse_from([
            "mpc-stack",
            "up",
            "--preset",
            "ethereum",
            "--eth-execution-rpc-http-url",
            "http://localhost:8545",
            "--eth-contract-address",
            "e7f1725E7734CE288F8367e1Bb143E90bb3F0512",
            "--eth-account-sk",
            "5de4111afa1a4b94908f83103eb1f1706367c2e68ca870fc3fb9a804cdab365a",
        ])
        .unwrap();
        match cli.command {
            Command::Up(args) => {
                let err = validate_up_args(&args).unwrap_err();
                assert!(format!("{err:#}").contains("conflicts with"), "{err:#}");
            }
            _ => panic!("expected Up"),
        }
    }

    #[test]
    fn detached_argv_forwards_preset_resolution_and_full_keygen() {
        let cli = Cli::try_parse_from([
            "mpc-stack",
            "up",
            "--preset",
            "ethereum",
            "--nodes",
            "4",
            "--threshold",
            "3",
            "--full-keygen",
            "--detach",
        ])
        .unwrap();
        match cli.command {
            Command::Up(args) => {
                let argv = detached_argv(&args);
                let joined = argv.join(" ");
                assert!(!joined.contains("--preset"), "{joined}");
                assert!(joined.contains("--nodes 4"), "{joined}");
                assert!(joined.contains("--threshold 3"), "{joined}");
                assert!(joined.contains("--full-keygen"), "{joined}");
                assert!(joined.contains("--ethereum"), "{joined}");
            }
            _ => panic!("expected Up"),
        }
    }

    #[test]
    fn rpc_host_drops_credentials_path_and_query() {
        let url = Url::parse("https://user:pass@rpc.example.test:8443/v3/KEY?k=v").unwrap();
        assert_eq!(rpc_host(&url), "rpc.example.test:8443");
    }

    #[test]
    fn persisted_url_keeps_loopback_origin_without_credentials() {
        let url = Url::parse("http://user:pass@127.0.0.1:8899/?api-key=x#frag").unwrap();
        assert_eq!(persisted_url(&url), "http://127.0.0.1:8899/");
    }

    #[test]
    fn persisted_url_reduces_external_url_to_origin() {
        let url = Url::parse("https://user:pass@rpc.example.test:8443/v3/KEY?q=1").unwrap();
        assert_eq!(persisted_url(&url), "https://rpc.example.test:8443/");
        assert_eq!(persisted_url_str("not a url"), "unknown");
    }

    #[test]
    fn parses_solana_and_midnight_flags() {
        let cli = Cli::try_parse_from([
            "mpc-stack",
            "up",
            "--solana",
            "--sol-program-address",
            "11111111111111111111111111111111",
            "--midnight",
        ])
        .unwrap();
        match cli.command {
            Command::Up(args) => {
                assert!(args.solana);
                assert_eq!(
                    args.sol_program_address,
                    Some(SolanaPubkey::default()),
                    "11111111111111111111111111111111 is the all-zero pubkey"
                );
                assert!(args.midnight);
            }
            _ => panic!("expected Up"),
        }
    }

    #[test]
    fn sol_program_address_requires_solana() {
        let cli = Cli::try_parse_from([
            "mpc-stack",
            "up",
            "--sol-program-address",
            "11111111111111111111111111111111",
        ])
        .unwrap();
        match cli.command {
            Command::Up(args) => {
                let err = validate_up_args(&args).unwrap_err();
                assert!(
                    format!("{err:#}").contains("--solana"),
                    "error should name the required --solana flag: {err:#}"
                );
            }
            _ => panic!("expected Up"),
        }
    }

    #[test]
    fn sol_program_address_accepts_preset_solana() {
        let cli = Cli::try_parse_from([
            "mpc-stack",
            "up",
            "--preset",
            "solana",
            "--sol-program-address",
            "11111111111111111111111111111111",
        ])
        .unwrap();
        match cli.command {
            Command::Up(args) => {
                assert!(args.effective_solana());
                assert_eq!(args.sol_program_address, Some(SolanaPubkey::default()));
                assert!(validate_up_args(&args).is_ok());
            }
            _ => panic!("expected Up"),
        }
    }

    #[test]
    fn midnight_with_full_keygen_is_rejected_even_for_supported_combos() {
        // 2/2 (the midnight preset) has a fixture, but --full-keygen must
        // still be rejected: Midnight setup needs the pregenerated root key.
        let cli = Cli::try_parse_from(["mpc-stack", "up", "--preset", "midnight", "--full-keygen"])
            .unwrap();
        match cli.command {
            Command::Up(args) => {
                assert!(args.pregenerated_supported());
                let err = validate_up_args(&args).unwrap_err();
                assert!(
                    format!("{err:#}").contains("--midnight requires pregenerated keys"),
                    "{err:#}"
                );
            }
            _ => panic!("expected Up"),
        }
    }

    #[test]
    fn full_keygen_selects_fresh_keys_and_forwards_in_detached_argv() {
        let cli = Cli::try_parse_from(["mpc-stack", "up", "--preset", "minimal", "--full-keygen"])
            .unwrap();
        match cli.command {
            Command::Up(args) => {
                assert!(!args.use_pregenerated_keys());
                assert!(validate_up_args(&args).is_ok());
                let argv = detached_argv(&args);
                assert!(argv.iter().any(|a| a == "--full-keygen"), "{argv:?}");
                assert!(argv.iter().any(|a| a == "--nodes"), "{argv:?}");
            }
            _ => panic!("expected Up"),
        }
        let cli = Cli::try_parse_from(["mpc-stack", "up", "--preset", "minimal"]).unwrap();
        match cli.command {
            Command::Up(args) => assert!(args.use_pregenerated_keys()),
            _ => panic!("expected Up"),
        }
    }

    #[test]
    fn parses_ethereum_solana_and_midnight_together() {
        let cli = Cli::try_parse_from(["mpc-stack", "up", "--ethereum", "--solana", "--midnight"])
            .unwrap();
        match cli.command {
            Command::Up(args) => {
                assert!(args.ethereum && args.solana && args.midnight);
            }
            _ => panic!("expected Up"),
        }
    }
}
