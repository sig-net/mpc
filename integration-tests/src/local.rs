use std::fmt;
use std::path::PathBuf;
use std::sync::Arc;

use crate::{NodeConfig, execute, node_args, utils};

use crate::execute::executable;
use crate::log_tripwire::TripwireBuilder;
use anyhow::Context;
use mpc_keys::hpke;
use near_workspaces::Account;
use secrecy::ExposeSecret as _;
use shell_escape::escape;

pub struct Node {
    pub address: String,
    pub account: Account,
    pub sign_sk: near_crypto::SecretKey,
    pub cipher_sk: hpke::SecretKey,
    cfg: NodeConfig,
    web_port: u16,
    // Process held so it's not dropped. Its output is scanned for leaked
    // secrets; once dropped, it is killed and the scan is finalized.
    process: execute::MonitoredChild,
    // near rpc address, after proxy
    pub near_rpc: String,
}

pub struct NodeEnvConfig {
    pub web_port: u16,
    pub account: Account,
    pub cipher_sk: hpke::SecretKey,
    pub sign_sk: near_crypto::SecretKey,
    pub cfg: NodeConfig,
    // near rpc address, after proxy
    pub near_rpc: String,
    /// Optional custom binary path to use instead of the default target/release
    pub binary_path: Option<PathBuf>,
}

impl NodeEnvConfig {
    /// URL peers and the harness use to reach this node; also what it registers in the contract.
    pub fn address(&self) -> String {
        format!("http://127.0.0.1:{}", self.web_port)
    }
}

impl fmt::Debug for NodeEnvConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NodeConfig")
            .field("web_port", &self.web_port)
            .field("account", &self.account)
            .field("cipher_pk", &self.cipher_sk.public_key())
            .field("cfg", &self.cfg)
            .field("near_rpc", &self.near_rpc)
            .field("binary_path", &self.binary_path)
            .finish()
    }
}

impl Node {
    pub async fn dry_run(
        ctx: &super::Context,
        account: &Account,
        cfg: &NodeConfig,
    ) -> anyhow::Result<NodeEnvConfig> {
        let account_id = account.id();
        let web_port = utils::pick_unused_port().await?;
        let (cipher_sk, _cipher_pk) = hpke::generate();
        let sign_sk =
            near_crypto::SecretKey::from_seed(near_crypto::KeyType::ED25519, "integration-test");

        let node_config = NodeEnvConfig {
            web_port,
            account: account.clone(),
            cipher_sk,
            sign_sk,
            cfg: cfg.clone(),
            near_rpc: ctx.worker.rpc_addr(),
            binary_path: None,
        };

        let cmd = executable(ctx.release, crate::execute::MPC_NODE_PACKAGE)
            .with_context(|| "could not find target dir for mpc-node")?;
        let args = node_args::start(ctx, &node_config);
        let escaped_args: Vec<_> = args
            .iter()
            .map(|arg| escape(arg.clone().into()).to_string())
            .collect();
        println!(
            "\nCommand to run node {}:\n {} {}",
            account_id,
            cmd.to_str().unwrap(),
            escaped_args.join(" ")
        );
        Ok(node_config)
    }

    pub async fn run(
        ctx: &super::Context,
        cfg: &NodeConfig,
        account: &Account,
    ) -> anyhow::Result<Self> {
        Self::run_with_binary(ctx, cfg, account, None).await
    }

    pub async fn run_with_binary(
        ctx: &super::Context,
        cfg: &NodeConfig,
        account: &Account,
        binary_path: Option<PathBuf>,
    ) -> anyhow::Result<Self> {
        let web_port = utils::pick_unused_port().await?;
        let (cipher_sk, _cipher_pk) = hpke::generate();
        let sign_sk =
            near_crypto::SecretKey::from_seed(near_crypto::KeyType::ED25519, "integration-test");
        let near_rpc = ctx.worker.rpc_addr();

        let cfg = cfg.clone();

        Self::spawn(
            ctx,
            NodeEnvConfig {
                web_port,
                account: account.clone(),
                cipher_sk,
                sign_sk,
                cfg: cfg.clone(),
                near_rpc,
                binary_path,
            },
        )
        .await
    }

    pub async fn spawn(ctx: &super::Context, config: NodeEnvConfig) -> anyhow::Result<Self> {
        let web_port = config.web_port;
        let address = config.address();
        let args = node_args::start(ctx, &config);

        let mpc_node_id = config.account.id().to_string();

        // Register every secret the harness generated for this node *before*
        // spawning it, so output written during a failed startup is scanned
        // too. `MonitoredChild::drop` finalizes the scan and reports leaks.
        let mut tripwire = TripwireBuilder::new(&mpc_node_id)
            .near_workspaces_secret_key("near_account_sk", config.account.secret_key())
            .near_secret_key("near_sign_sk", &config.sign_sk)
            .secret_bytes("cipher_sk", &config.cipher_sk.to_bytes());
        if let Some(eth) = &config.cfg.eth {
            let account_sk: [u8; 32] = eth.account_sk.credential().to_bytes().into();
            tripwire = tripwire.secret_bytes("eth_account_sk", &account_sk);
        }
        if let Some(sol) = &config.cfg.sol {
            tripwire = tripwire.secret_string("sol_account_sk", sol.account_sk.expose_secret());
        }
        if let Some(canton) = &config.cfg.canton {
            tripwire = tripwire.secret_string(
                "canton_client_secret",
                canton.auth.client_secret.expose_secret(),
            );
        }
        if let Some(midnight) = &config.cfg.midnight {
            tripwire = tripwire.secret_string(
                "midnight_funding_seed",
                midnight.publisher.funding_seed.expose_secret(),
            );
        }
        tripwire = tripwire.url_password(
            "redis_url_password",
            ctx.storage_options.redis_url.expose_secret(),
        );
        if let Some(private_share) = ctx.node_key_shares.get(config.account.id()) {
            tripwire = tripwire.secret_bytes("key_share", private_share);
        }

        let mut process = execute::spawn_node_with_binary(
            config.binary_path.clone(),
            ctx.release,
            &mpc_node_id,
            args,
            Arc::new(tripwire.build()),
        )?;
        tracing::info!("node is starting at {address}");
        utils::ping_until_ok(process.process_mut(), &address, 120).await?;
        tracing::info!(node_account_id = %config.account.id(), ?address, "node started");

        Ok(Self {
            address,
            account: config.account,
            sign_sk: config.sign_sk,
            cipher_sk: config.cipher_sk,
            near_rpc: config.near_rpc,
            cfg: config.cfg,
            web_port,
            process,
        })
    }

    /// Explicit mid-test check for secrets seen in this node's output so far.
    pub fn check_leaks(&self) -> anyhow::Result<()> {
        self.process.check_leaks()
    }

    pub fn kill(self) -> NodeEnvConfig {
        // NOTE: process gets killed and its output checked after this function
        // completes via the drop, due to taking ownership of self.

        tracing::info!(id = %self.account.id(), ?self.address, "node killed");
        NodeEnvConfig {
            web_port: self.web_port,
            account: self.account.clone(),
            cipher_sk: self.cipher_sk.clone(),
            sign_sk: self.sign_sk.clone(),
            cfg: self.cfg.clone(),
            near_rpc: self.near_rpc.clone(),
            binary_path: None, // Don't preserve binary_path on restart
        }
    }
}
