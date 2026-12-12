//! End-to-end smoke test of the real `mpc-stack` binary:
//! `up --detach` to a ready stack, `status`, then `down`.
//!
//! Ignored by default: it needs Docker, a release `mpc-node` built with
//! the test feature (`just build test-node`), and the contract WASM
//! (`just build contract`). Run it explicitly with:
//! `cargo test -p mpc-stack --test cli_smoke -- --ignored --nocapture`

use std::path::PathBuf;
use std::process::Command;
use std::time::{Duration, Instant};

/// Runs `mpc-stack down` for `state_file` on drop, so a failed assertion
/// cannot leak a running stack. `down` is idempotent, so the happy path
/// may call it explicitly first.
struct DownOnDrop(PathBuf);

impl Drop for DownOnDrop {
    fn drop(&mut self) {
        let state_arg = self.0.to_string_lossy().into_owned();
        let _ = Command::new(env!("CARGO_BIN_EXE_mpc-stack"))
            .args(["down", "--state-file", &state_arg])
            .status();
    }
}

fn run(args: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_mpc-stack"))
        .args(args)
        .output()
        .expect("run mpc-stack binary")
}

#[test]
#[ignore = "needs Docker, `just build test-node`, and `just build contract`"]
fn up_status_down_roundtrip() {
    let dir = tempfile::tempdir().expect("tempdir");
    let state_file = dir.path().join("state.json");
    let state_arg = state_file.to_string_lossy().into_owned();
    let _guard = DownOnDrop(state_file.clone());

    let up = run(&[
        "up",
        "--preset",
        "minimal",
        "--detach",
        "--state-file",
        &state_arg,
    ]);
    assert!(
        up.status.success(),
        "up failed: {}",
        String::from_utf8_lossy(&up.stderr)
    );

    let status = run(&["status", "--json", "--state-file", &state_arg]);
    assert!(
        status.status.success(),
        "status failed: {}",
        String::from_utf8_lossy(&status.stderr)
    );
    let state = mpc_stack::state::read_state(&state_file)
        .expect("read state file")
        .expect("ready state file exists");
    assert!(state.is_ready());
    assert_eq!(state.nodes.len(), 2);
    // The 2/2 preset runs on the pregenerated fixture; pin its root key
    // so fixture drift fails here instead of silently in consumers.
    assert_eq!(
        state.root_public_key,
        "secp256k1:2QDQvLhahTBBzoirRUTod9ZLcdEPoypUxV2PNjkE2o9cyxPFKapc4bQGxjNKsWCctEHLbwUz2HKtBKDbL7tSRpZD"
    );
    let pid = state.pid;

    let down = run(&["down", "--state-file", &state_arg]);
    assert!(
        down.status.success(),
        "down failed: {}",
        String::from_utf8_lossy(&down.stderr)
    );

    let deadline = Instant::now() + Duration::from_secs(10);
    while mpc_stack::state::is_pid_alive(pid) && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(200));
    }
    assert!(
        !mpc_stack::state::is_pid_alive(pid),
        "harness pid {pid} still alive after down"
    );
    assert!(
        mpc_stack::state::read_state(&state_file)
            .expect("read state file after down")
            .is_none(),
        "state file remains after down"
    );
}
