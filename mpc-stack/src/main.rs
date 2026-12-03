use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use anyhow::{Context as _, bail};
use clap::{Args, Parser, Subcommand};
use mpc_chain_ethereum::{EthConfig, EthNetwork};
use mpc_stack::cluster::{self, Cluster};
use mpc_stack::state::{
    EthereumState, MidnightState, NodeState, STATE_FILE_VERSION, SolanaState, StackState,
    default_state_file, is_pid_alive, read_state, remove_state, write_state_atomic,
};
use solana_sdk::pubkey::Pubkey as SolanaPubkey;
use solana_sdk::signer::Signer as _;
use tokio::signal;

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

#[derive(Args, Debug, Clone)]
struct StatusArgs {
    /// Path to the stack state JSON file
    #[arg(long, env = "MPC_STACK_STATE_FILE")]
    state_file: Option<PathBuf>,

    /// Output raw JSON status
    #[arg(long)]
    json: bool,
}

#[derive(Args, Debug, Clone)]
struct DownArgs {
    /// Path to the stack state JSON file
    #[arg(long, env = "MPC_STACK_STATE_FILE")]
    state_file: Option<PathBuf>,
}

#[derive(Args, Debug, Clone)]
struct UpArgs {
    /// Number of MPC nodes to start
    #[arg(short, long, default_value_t = 3, env = "MPC_STACK_NODES")]
    nodes: usize,

    /// Threshold required for signing
    #[arg(short, long, default_value_t = 2, env = "MPC_STACK_THRESHOLD")]
    threshold: usize,

    /// Run in the background and return once the stack is ready
    #[arg(short, long)]
    detach: bool,

    /// Path to write the stack state JSON file
    #[arg(long, env = "MPC_STACK_STATE_FILE")]
    state_file: Option<PathBuf>,

    /// Spawn a local Anvil EVM sandbox and deploy the ChainSignatures contract
    #[arg(long, conflicts_with_all = ["eth_execution_rpc_http_url", "eth_contract_address", "eth_account_sk"])]
    ethereum: bool,

    /// Attach to an external EVM execution RPC URL
    #[arg(long, requires_all = ["eth_contract_address", "eth_account_sk"])]
    eth_execution_rpc_http_url: Option<String>,

    /// Contract address on the external EVM network (hex, with or without 0x)
    #[arg(long, requires_all = ["eth_execution_rpc_http_url", "eth_account_sk"])]
    eth_contract_address: Option<String>,

    /// Signer secret key for the external EVM network
    #[arg(long, requires_all = ["eth_execution_rpc_http_url", "eth_contract_address"])]
    eth_account_sk: Option<String>,

    /// Network kind for external EVM attachment
    #[arg(long, default_value = "anvil")]
    eth_network: EthNetwork,

    /// Spawn a local Solana test validator and deploy the Signet program
    #[arg(long)]
    solana: bool,

    /// Override the Solana program address to watch for events
    #[arg(long, requires = "solana")]
    sol_program_address: Option<SolanaPubkey>,

    /// Spawn a local Midnight node, indexer, proof server, and GCS emulator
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

fn ensure_not_running(state_file: &Path) -> anyhow::Result<()> {
    if let Some(existing) = read_state(state_file)? {
        if is_pid_alive(existing.pid) {
            bail!(
                "mpc-stack is already running (pid {}, state file {}); run `mpc-stack down` first",
                existing.pid,
                state_file.display()
            );
        }
        remove_state(state_file);
    }
    Ok(())
}

async fn cmd_up(args: UpArgs) -> anyhow::Result<()> {
    let state_file = resolve_state_file(args.state_file.clone());
    ensure_not_running(&state_file)?;

    if args.detach {
        return spawn_detached(&state_file).await;
    }

    let mut spawner = cluster::spawn().nodes(args.nodes).threshold(args.threshold);
    spawner = configure_eth(spawner, &args)?;

    if args.solana {
        spawner = spawner.solana();
        if let Some(program_address) = args.sol_program_address {
            spawner = spawner.program_address(program_address);
        }
    }

    if args.midnight {
        spawner = spawner.midnight();
    }

    let cluster = spawner.await?;
    let state = build_state(&cluster).await?;
    write_state_atomic(&state_file, &state)?;
    print_summary(&state, &state_file);

    wait_for_shutdown().await;
    println!("Shutting down mpc-stack...");
    drop(cluster);
    remove_state(&state_file);
    println!("Clean up finished");

    Ok(())
}

async fn spawn_detached(state_file: &Path) -> anyhow::Result<()> {
    let exe = std::env::current_exe().context("failed to locate current mpc-stack executable")?;
    let log_dir = state_file
        .parent()
        .context("state file path has no parent directory")?;
    std::fs::create_dir_all(log_dir)
        .with_context(|| format!("failed to create directory {}", log_dir.display()))?;
    let log_path = log_dir.join("mpc-stack.log");
    let log_file = std::fs::File::create(&log_path)
        .with_context(|| format!("failed to create log file {}", log_path.display()))?;
    let log_err = log_file.try_clone()?;

    let forwarded_args: Vec<String> = std::env::args()
        .skip(1)
        .filter(|arg| arg != "--detach" && arg != "-d")
        .collect();

    let mut cmd = std::process::Command::new(exe);
    cmd.args(forwarded_args)
        .stdin(Stdio::null())
        .stdout(Stdio::from(log_file))
        .stderr(Stdio::from(log_err));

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

    let deadline = tokio::time::Instant::now() + Duration::from_secs(300);
    loop {
        if let Some(status) = child.try_wait()? {
            bail!(
                "detached mpc-stack exited early with status {status}; check logs at {}",
                log_path.display()
            );
        }
        if let Some(state) = read_state(state_file)?
            && state.pid == child_pid
        {
            print_summary(&state, state_file);
            return Ok(());
        }
        if tokio::time::Instant::now() >= deadline {
            let _ = child.kill();
            bail!(
                "timed out waiting for mpc-stack to become ready; check logs at {}",
                log_path.display()
            );
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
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
            rpc_url: eth_ctx.sandbox.external_http_endpoint.clone(),
            contract_address: format!("{:#x}", eth_ctx.contract_address),
            deployer_address: Some(format!("{:#x}", eth_ctx.deployer_address)),
            chain_id: Some(eth_ctx.sandbox.chain_id),
        })
    } else {
        cluster.cfg.eth.as_ref().map(|eth| EthereumState {
            rpc_url: eth.execution_rpc_http_url.to_string(),
            contract_address: format!("{:#x}", eth.contract_address),
            deployer_address: None,
            chain_id: None,
        })
    };

    let solana = cluster.solana.as_ref().map(|sol| {
        let program_address = cluster
            .cfg
            .sol
            .as_ref()
            .map(|cfg| cfg.program_address.to_string())
            .unwrap_or_else(|| sol.program_keypair.pubkey().to_string());
        SolanaState {
            rpc_url: sol.rpc_address.to_string(),
            ws_url: sol.ws_address.clone(),
            program_address,
        }
    });

    let midnight = cluster.midnight.as_ref().map(|mn| MidnightState {
        node_url: mn.config.node_url.to_string(),
        indexer_url: mn.indexer_url().to_string(),
        indexer_ws_url: mn.config.publisher.indexer_ws_url.to_string(),
        proof_server_url: mn.proof_server_url().to_string(),
        central_address: mn.config.central_address.to_hex(),
        responder_address: mn.config.responder_address.to_hex(),
        output_storage_url: Some(mn.output_storage.endpoint.clone()),
        output_storage_bucket: Some(mn.output_storage.bucket.clone()),
    });

    Ok(StackState {
        version: STATE_FILE_VERSION,
        pid: std::process::id(),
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
        println!("  rpc:             {}", eth.rpc_url);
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
    }

    println!("\nNodes:");
    for (i, node) in state.nodes.iter().enumerate() {
        println!("  Node {i}: {} ({})", node.account_id, node.url);
    }
}

fn configure_eth(
    spawner: cluster::spawner::ClusterSpawner,
    args: &UpArgs,
) -> anyhow::Result<cluster::spawner::ClusterSpawner> {
    if args.ethereum {
        return Ok(spawner.ethereum());
    }

    let (Some(rpc_url), Some(contract_addr), Some(account_sk)) = (
        &args.eth_execution_rpc_http_url,
        &args.eth_contract_address,
        &args.eth_account_sk,
    ) else {
        return Ok(spawner);
    };

    let eth_config = EthConfig {
        account_sk: account_sk
            .parse()
            .map_err(|e| anyhow::anyhow!("invalid eth account sk: {e}"))?,
        execution_rpc_http_url: rpc_url
            .parse()
            .map_err(|e| anyhow::anyhow!("invalid eth execution rpc url: {e}"))?,
        contract_address: contract_addr
            .parse()
            .map_err(|e| anyhow::anyhow!("invalid eth contract address: {e}"))?,
        network: args.eth_network,
        gas: Default::default(),
        indexer: Default::default(),
        publisher: Default::default(),
        rpc: Default::default(),
    };
    Ok(spawner.with_config(move |cfg| {
        cfg.eth = Some(eth_config);
    }))
}

async fn cmd_status(args: StatusArgs) -> anyhow::Result<()> {
    let state_file = resolve_state_file(args.state_file);
    let Some(state) = read_state(&state_file)? else {
        bail!(
            "mpc-stack is not running (no state file at {})",
            state_file.display()
        );
    };

    if !is_pid_alive(state.pid) {
        bail!(
            "mpc-stack is not running (stale state file at {} for dead pid {})",
            state_file.display(),
            state.pid
        );
    }

    if args.json {
        println!("{}", serde_json::to_string_pretty(&state)?);
        return Ok(());
    }

    print_summary(&state, &state_file);
    print_node_health(&state.nodes).await?;
    Ok(())
}

async fn print_node_health(nodes: &[NodeState]) -> anyhow::Result<()> {
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(2))
        .build()?;
    println!("\nHealth:");
    for (i, node) in nodes.iter().enumerate() {
        let status_url = format!("{}/status", node.url.trim_end_matches('/'));
        match client.get(&status_url).send().await {
            Ok(resp) if resp.status().is_success() => {
                println!("  Node {i}: reachable ({})", resp.status());
            }
            Ok(resp) => println!("  Node {i}: HTTP {}", resp.status()),
            Err(err) => println!("  Node {i}: unreachable ({err})"),
        }
    }
    Ok(())
}

async fn cmd_down(args: DownArgs) -> anyhow::Result<()> {
    let state_file = resolve_state_file(args.state_file);
    let Some(state) = read_state(&state_file)? else {
        println!("mpc-stack is not running");
        return Ok(());
    };

    if !is_pid_alive(state.pid) {
        println!(
            "mpc-stack pid {} is already stopped; removing stale state file",
            state.pid
        );
        remove_state(&state_file);
        return Ok(());
    }

    println!("Stopping mpc-stack (pid {})...", state.pid);
    send_signal(state.pid, "-TERM")?;

    let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
    while is_pid_alive(state.pid) {
        if tokio::time::Instant::now() >= deadline {
            tracing::warn!(
                pid = state.pid,
                "mpc-stack did not exit after SIGTERM; sending SIGKILL"
            );
            let _ = send_signal(state.pid, "-KILL");
            break;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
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

async fn wait_for_shutdown() {
    #[cfg(unix)]
    {
        let mut sigterm =
            signal::unix::signal(signal::unix::SignalKind::terminate()).expect("SIGTERM handler");
        tokio::select! {
            _ = signal::ctrl_c() => {}
            _ = sigterm.recv() => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = signal::ctrl_c().await;
    }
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
                assert_eq!(args.nodes, 5);
                assert_eq!(args.threshold, 4);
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
        assert!(res.is_err());
    }

    #[test]
    fn parses_status_json_and_down() {
        assert!(Cli::try_parse_from(["mpc-stack", "status", "--json"]).is_ok());
        assert!(Cli::try_parse_from(["mpc-stack", "down"]).is_ok());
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
                assert!(args.sol_program_address.is_some());
                assert!(args.midnight);
            }
            _ => panic!("expected Up"),
        }
    }

    #[test]
    fn sol_program_address_requires_solana() {
        let res = Cli::try_parse_from([
            "mpc-stack",
            "up",
            "--sol-program-address",
            "11111111111111111111111111111111",
        ]);
        assert!(res.is_err());
    }
}
