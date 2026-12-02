use anyhow::Context;
use async_process::Child;
use std::io::Write as _;
use std::path::PathBuf;
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::Duration;

use crate::log_tripwire::{drain_async_stream, LogTripwire};

pub(crate) const MPC_NODE_PACKAGE: &str = "mpc-node";

/// Returns the mpc-node binary of the latest release tag, built by
/// `just build compat` under target/compat/latest/release/mpc-node.
pub fn latest_release_binary() -> anyhow::Result<PathBuf> {
    let target_dir = target_dir().ok_or_else(|| {
        anyhow::anyhow!("could not locate target directory for compatibility binary")
    })?;

    let binary_path = target_dir
        .join("compat")
        .join("latest")
        .join("release")
        .join(MPC_NODE_PACKAGE);

    if !binary_path.exists() {
        anyhow::bail!(
            "latest release binary not found at {}. Run `just build compat` to build it.",
            binary_path.display()
        );
    }

    Ok(binary_path)
}

pub fn target_dir() -> Option<std::path::PathBuf> {
    // CARGO_TARGET_DIR can be set explicitly.
    // https://doc.rust-lang.org/cargo/reference/environment-variables.html
    if let Ok(out_dir) = std::env::var("CARGO_TARGET_DIR") {
        return Some(out_dir.into());
    };

    // If CARGO_TARGET_DIR is not set, search for the default the target
    // directory in the parents of the build artifact output directory.
    let mut out_dir = std::path::Path::new(std::env!("OUT_DIR"));
    loop {
        if out_dir.ends_with("target") {
            break Some(out_dir.to_path_buf());
        }

        match out_dir.parent() {
            Some(parent) => out_dir = parent,
            None => break None, // We've reached the root directory and didn't find "target"
        }
    }
}

pub fn executable(release: bool, executable: &str) -> Option<std::path::PathBuf> {
    let executable = target_dir()?
        .join(if release { "release" } else { "debug" })
        .join(executable);
    Some(executable)
}

/// A spawned process whose output is forwarded to CI and scanned for secrets.
///
/// Reader threads use `futures::executor::block_on` rather than a Tokio
/// runtime: `Drop` may run while a Tokio runtime is shutting down, and
/// re-entering it there would panic.
pub struct MonitoredChild {
    process: Child,
    stdout_thread: Option<JoinHandle<()>>,
    stderr_thread: Option<JoinHandle<()>>,
    tripwire: Arc<LogTripwire>,
}

impl MonitoredChild {
    /// Start forwarding and scanning an already-spawned child's piped output.
    pub fn new(mut process: Child, tripwire: Arc<LogTripwire>) -> Self {
        let stdout = process.stdout.take().map(|reader| {
            let tripwire = Arc::clone(&tripwire);
            std::thread::spawn(move || {
                let mut stdout = std::io::stdout();
                futures::executor::block_on(drain_async_stream(
                    reader,
                    &mut stdout,
                    tripwire,
                    "stdout",
                ));
            })
        });
        let stderr = process.stderr.take().map(|reader| {
            let tripwire = Arc::clone(&tripwire);
            std::thread::spawn(move || {
                let mut stderr = std::io::stderr();
                futures::executor::block_on(drain_async_stream(
                    reader,
                    &mut stderr,
                    tripwire,
                    "stderr",
                ));
            })
        });
        Self {
            process,
            stdout_thread: stdout,
            stderr_thread: stderr,
            tripwire,
        }
    }

    /// Access the child for startup health checks (`utils::ping_until_ok`).
    pub fn process_mut(&mut self) -> &mut Child {
        &mut self.process
    }

    /// Explicit mid-test check; teardown checks again after joining readers.
    pub fn check_leaks(&self) -> anyhow::Result<()> {
        self.tripwire.check_leaks()
    }
}

impl Drop for MonitoredChild {
    fn drop(&mut self) {
        // Give the process a brief moment to clean up connections gracefully
        // before we forcefully kill it. This reduces flaky test failures
        // during teardown when nodes are trying to write to Redis.
        std::thread::sleep(Duration::from_millis(100));
        let _ = self.process.kill();
        let _ = futures::executor::block_on(self.process.status());

        // Joining first makes sure every flushed line has been scanned.
        if let Some(thread) = self.stdout_thread.take() {
            let _ = thread.join();
        }
        if let Some(thread) = self.stderr_thread.take() {
            let _ = thread.join();
        }

        if let Err(err) = self.tripwire.check_leaks() {
            if std::thread::panicking() {
                // Never double-panic during an unwind: report the leak only.
                let _ = writeln!(std::io::stderr(), "{err}");
            } else {
                panic!("{err}");
            }
        }
    }
}

pub fn spawn_node_with_binary(
    binary_path: Option<PathBuf>,
    release: bool,
    node: &str,
    args: Vec<String>,
    tripwire: Arc<LogTripwire>,
) -> anyhow::Result<MonitoredChild> {
    let executable = match binary_path {
        Some(path) => path,
        None => executable(release, MPC_NODE_PACKAGE)
            .with_context(|| format!("could not find target dir while starting {node} node"))?,
    };

    let process = async_process::Command::new(&executable)
        .args(args)
        .env("RUST_LOG", "info,workspaces=warn")
        .envs(std::env::vars())
        .stdout(async_process::Stdio::piped())
        .stderr(async_process::Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .with_context(|| format!("failed to run {node} node: {}", executable.display()))?;

    Ok(MonitoredChild::new(process, tripwire))
}
