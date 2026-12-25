use crate::deps::{
    ANCHOR_VERSION, CANTON_SDK_VERSION, COMPACT_INSTALLER_SHA256, COMPACT_LAUNCHER_VERSION,
    COMPACTC_LINUX_X64_SHA256, COMPACTC_VERSION, DEP_ANCHOR, DEP_ANVIL, DEP_CARGO, DEP_CARGO_NEAR,
    DEP_CLANG, DEP_CLIPPY, DEP_COMPACT, DEP_DOCKER, DEP_DPM, DEP_JAVA, DEP_NEXTEST, DEP_NODE,
    DEP_RUST_TOOLCHAIN, DEP_RUSTFMT, DEP_SOLANA, DEP_WASM_TARGET, FOUNDRY_VERSION, JAVA_MAJOR,
    MIN_NODE_VERSION, NEXTEST_VERSION, REDIS_IMAGE, SOLANA_VERSION, Scope, Verdict, Version,
    WASM_TARGET, cargo_near_version, has_exact_version_token, parse_java_major, parse_node_version,
    rust_version,
};
use crate::env::{Arch, CmdOutput, Env, Os};
use crate::runner::{EXIT_MISSING, EXIT_OK, EXIT_USAGE, resolve_deps, run};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::time::Duration;

type InstallHook = Box<dyn FnMut(&mut MockEnvState, &str) -> Result<(), String>>;

struct MockEnvState {
    bins: HashSet<String>,
    existing_paths: HashSet<PathBuf>,
    caller_paths: HashSet<PathBuf>,
    active_paths: Vec<PathBuf>,
    probes: HashMap<String, CmdOutput>,
    sha256s: HashMap<PathBuf, String>,
    recorded: Vec<String>,
    apt_updated: bool,
    temp_seq: u32,
}

struct MockEnv {
    os: Os,
    arch: Arch,
    workspace_root: PathBuf,
    home_dir: Option<PathBuf>,
    vars: HashMap<String, String>,
    state: MockEnvState,
    on_install: Option<InstallHook>,
}

impl MockEnv {
    fn new(os: Os, arch: Arch) -> Self {
        Self {
            os,
            arch,
            workspace_root: PathBuf::from("/workspace"),
            home_dir: Some(PathBuf::from("/home/dev")),
            vars: HashMap::new(),
            state: MockEnvState {
                bins: HashSet::new(),
                existing_paths: HashSet::new(),
                caller_paths: HashSet::new(),
                active_paths: Vec::new(),
                probes: HashMap::new(),
                sha256s: HashMap::new(),
                recorded: Vec::new(),
                apt_updated: false,
                temp_seq: 0,
            },
            on_install: None,
        }
    }

    fn with_bin(&mut self, bin: &str) -> &mut Self {
        self.state.bins.insert(bin.to_string());
        self
    }

    fn with_probe(
        &mut self,
        cmd_key: &str,
        success: bool,
        stdout: &str,
        stderr: &str,
    ) -> &mut Self {
        if let Some(bin) = cmd_key.split_whitespace().next() {
            self.state.bins.insert(bin.to_string());
        }
        self.state.probes.insert(
            cmd_key.to_string(),
            CmdOutput {
                success,
                stdout: stdout.to_string(),
                stderr: stderr.to_string(),
            },
        );
        self
    }

    fn with_var(&mut self, key: &str, val: &str) -> &mut Self {
        self.vars.insert(key.to_string(), val.to_string());
        self
    }
}

fn format_key(program: &str, args: &[&str]) -> String {
    if args.is_empty() {
        program.to_string()
    } else {
        format!("{program} {}", args.join(" "))
    }
}

impl Env for MockEnv {
    fn os(&self) -> Os {
        self.os
    }

    fn arch(&self) -> Arch {
        self.arch
    }

    fn workspace_root(&self) -> &Path {
        &self.workspace_root
    }

    fn home_dir(&self) -> Option<&Path> {
        self.home_dir.as_deref()
    }

    fn env_var(&self, key: &str) -> Option<String> {
        self.vars.get(key).cloned()
    }

    fn have(&self, program: &str) -> bool {
        self.state.bins.contains(program)
    }

    fn path_exists(&self, path: &Path) -> bool {
        self.state.existing_paths.contains(path)
    }

    fn is_on_caller_path(&self, dir: &Path) -> bool {
        self.state.caller_paths.contains(dir)
    }

    fn extend_active_path(&mut self, dir: &Path) {
        let owned = dir.to_path_buf();
        if !self.state.active_paths.contains(&owned) {
            self.state.active_paths.insert(0, owned);
        }
    }

    fn probe_cmd(&self, program: &str, args: &[&str]) -> Option<CmdOutput> {
        if !self.have(program) {
            return None;
        }
        let key = format_key(program, args);
        self.state.probes.get(&key).cloned()
    }

    fn run_cmd(&mut self, program: &str, args: &[&str]) -> Result<(), String> {
        let entry = format!("cmd: {}", format_key(program, args));
        self.state.recorded.push(entry.clone());
        if let Some(hook) = self.on_install.as_mut() {
            hook(&mut self.state, &entry)?;
        }
        Ok(())
    }

    fn run_shell(&mut self, script: &str) -> Result<(), String> {
        let entry = format!("sh: {script}");
        self.state.recorded.push(entry.clone());
        if let Some(hook) = self.on_install.as_mut() {
            hook(&mut self.state, &entry)?;
        }
        Ok(())
    }

    fn apt_install(&mut self, pkg: &str) -> Result<(), String> {
        if !self.state.apt_updated {
            self.run_cmd("sudo", &["apt-get", "update"])?;
            self.state.apt_updated = true;
        }
        self.run_cmd("sudo", &["apt-get", "install", "-y", pkg])
    }

    fn create_temp_dir(&mut self, prefix: &str) -> Result<PathBuf, String> {
        let seq = self.state.temp_seq;
        self.state.temp_seq += 1;
        let dir = PathBuf::from(format!("/tmp/{prefix}-{seq}"));
        self.state
            .recorded
            .push(format!("mktemp: {}", dir.display()));
        Ok(dir)
    }

    fn remove_dir_all(&mut self, path: &Path) -> Result<(), String> {
        self.state
            .recorded
            .push(format!("rmdir: {}", path.display()));
        Ok(())
    }

    fn verify_sha256(&self, file: &Path, expected_hex: &str) -> Result<(), String> {
        let Some(actual) = self.state.sha256s.get(file) else {
            return Err(format!("missing file for sha256 check: {}", file.display()));
        };
        if !actual.eq_ignore_ascii_case(expected_hex) {
            return Err(format!(
                "sha256 mismatch for {}: expected {expected_hex}, got {actual}",
                file.display()
            ));
        }
        Ok(())
    }

    fn sleep(&self, _duration: Duration) {}
}

#[test]
fn dockerfile_copies_every_workspace_member() {
    let cargo_toml = include_str!("../../Cargo.toml");
    let dockerfile = include_str!("../../Dockerfile");

    let (_, after_members) = cargo_toml
        .split_once("members = [")
        .expect("root Cargo.toml lists [workspace] members");
    let (members_block, _) = after_members
        .split_once(']')
        .expect("members list is closed");

    let mut top_dirs = HashSet::new();
    for line in members_block.lines() {
        let trimmed = line.trim().trim_end_matches(',').trim();
        if let Some(unquoted) = trimmed.strip_prefix('"').and_then(|s| s.strip_suffix('"')) {
            let top = unquoted.split('/').next().unwrap();
            top_dirs.insert(top);
        }
    }
    assert!(top_dirs.contains("xtask"));
    for dir in top_dirs {
        let copy_directive = format!("COPY {dir}/ ./{dir}");
        assert!(
            dockerfile.lines().any(|line| line.trim() == copy_directive),
            "Dockerfile is missing `{copy_directive}` for workspace member directory `{dir}`"
        );
    }
}

#[test]
fn justfile_bootstrap_scope_list_matches_scope_parse() {
    for &token in Scope::ALL_ACCEPTED_TOKENS {
        assert!(
            Scope::parse(token).is_ok(),
            "ALL_ACCEPTED_TOKENS entry `{token}` rejected by Scope::parse"
        );
    }

    let justfile = include_str!("../../justfile");
    let case_arm = justfile
        .lines()
        .map(str::trim)
        .find(|line| line.starts_with("\"\"|core|") && line.ends_with(";;"))
        .expect("justfile `_xtask` defines bare-machine scope validation arm");
    let (pattern, _) = case_arm.split_once(')').expect("case arm has `)`");
    let just_tokens: HashSet<&str> = pattern
        .split('|')
        .map(|tok| tok.trim().trim_matches('"'))
        .collect();
    let rust_tokens: HashSet<&str> = Scope::ALL_ACCEPTED_TOKENS.iter().copied().collect();
    assert_eq!(just_tokens, rust_tokens);
}

#[test]
fn pinned_versions_stay_in_sync_with_repo_manifests() {
    let rust = rust_version();
    assert!(!rust.is_empty());
    assert!(include_str!("../../rust-toolchain.toml").contains(rust));

    let cargo_near = cargo_near_version();
    assert!(!cargo_near.is_empty());
    assert!(include_str!("../../scripts/install-cargo-near.sh").contains(cargo_near));

    let midnight_pkg = include_str!("../../chain-signatures/midnight-devtools/package.json");
    let expected_node_engine = format!(
        "\">={}.{}.0\"",
        MIN_NODE_VERSION.major, MIN_NODE_VERSION.minor
    );
    assert!(
        midnight_pkg.contains(&expected_node_engine),
        "MIN_NODE_VERSION ({MIN_NODE_VERSION}) drifted from midnight-devtools/package.json"
    );

    let midnight_ci = include_str!("../../.github/workflows/test-chain-midnight.yml");
    assert!(midnight_ci.contains(&format!("compact-v{COMPACT_LAUNCHER_VERSION}")));
    assert!(midnight_ci.contains(COMPACT_INSTALLER_SHA256));
    assert!(midnight_ci.contains(&format!("compactc-v{COMPACTC_VERSION}")));
    assert!(midnight_ci.contains(COMPACTC_LINUX_X64_SHA256));

    let unit_ci = include_str!("../../.github/workflows/test-unit.yml");
    assert!(unit_ci.contains(&format!("nextest@{NEXTEST_VERSION}")));

    let integration_ci = include_str!("../../.github/workflows/test-integration.yml");
    assert!(integration_ci.contains(FOUNDRY_VERSION));

    let canton_ci = include_str!("../../.github/workflows/test-chain-canton.yml");
    assert!(canton_ci.contains(&format!("dpm install {CANTON_SDK_VERSION}")));
}

#[test]
fn scope_parsing_and_composition_invariants() {
    assert_eq!(Scope::parse(""), Ok(Scope::Core));
    assert_eq!(Scope::parse("core"), Ok(Scope::Core));
    assert_eq!(Scope::parse("node"), Ok(Scope::Node));
    assert_eq!(Scope::parse("midnight"), Ok(Scope::Midnight));
    assert_eq!(Scope::parse("solana"), Ok(Scope::Solana));
    assert_eq!(Scope::parse("canton"), Ok(Scope::Canton));
    assert_eq!(Scope::parse("act"), Ok(Scope::Act));
    assert_eq!(Scope::parse("all"), Ok(Scope::All));
    assert_eq!(Scope::parse("extended"), Ok(Scope::All));
    assert_eq!(Scope::parse("--extended"), Ok(Scope::All));
    assert!(Scope::parse("midnigth").is_err());

    let all_scopes = [
        Scope::Core,
        Scope::Node,
        Scope::Midnight,
        Scope::Solana,
        Scope::Canton,
        Scope::Act,
        Scope::All,
    ];
    for scope in all_scopes {
        let deps = scope.deps();
        assert!(!deps.is_empty(), "{scope:?} should not be empty");
        let mut seen = HashSet::new();
        for dep in &deps {
            assert!(
                seen.insert(dep.name),
                "duplicate dep {} in {scope:?}",
                dep.name
            );
        }
    }

    let node_names: Vec<_> = Scope::Node.deps().into_iter().map(|d| d.name).collect();
    let midnight_names: Vec<_> = Scope::Midnight.deps().into_iter().map(|d| d.name).collect();
    assert!(midnight_names.starts_with(&node_names));

    let composed_all: Vec<_> =
        resolve_deps(&[Scope::Core, Scope::Solana, Scope::Canton, Scope::Midnight])
            .into_iter()
            .map(|d| d.name)
            .collect();
    let explicit_all: Vec<_> = Scope::All.deps().into_iter().map(|d| d.name).collect();
    assert_eq!(explicit_all, composed_all);
    assert!(!explicit_all.contains(&"act"));

    let deduped = resolve_deps(&[Scope::Midnight, Scope::Node]);
    assert_eq!(deduped.len(), Scope::Midnight.deps().len());
}

#[test]
fn exact_version_matching_rejects_prefix_and_suffix_collisions() {
    assert!(has_exact_version_token(
        "solana-cli 4.2.2 (src:abc)",
        "4.2.2"
    ));
    assert!(!has_exact_version_token(
        "solana-cli 4.2.20 (src:abc)",
        "4.2.2"
    ));
    assert!(!has_exact_version_token("solana-cli 14.2.2", "4.2.2"));

    assert!(has_exact_version_token("anchor-cli 0.31.1", "0.31.1"));
    assert!(!has_exact_version_token("anchor-cli 0.31.10", "0.31.1"));
    assert!(!has_exact_version_token("anchor-cli 0.31.1-rc.1", "0.31.1"));

    assert!(has_exact_version_token("anvil Version: 1.10.0", "v1.10.0"));
    assert!(has_exact_version_token("anvil v1.10.0+commit.1", "v1.10.0"));
    assert!(!has_exact_version_token("anvil 1.10.0-nightly", "v1.10.0"));
    assert!(!has_exact_version_token("anvil 1.10.01", "v1.10.0"));

    let mut env = MockEnv::new(Os::Linux, Arch::X86_64);
    env.with_probe(
        "solana --version",
        true,
        "solana-cli 4.2.20 (src:abc)\n",
        "",
    );
    assert_eq!(
        DEP_SOLANA.evaluate(&env),
        Verdict::VersionMismatch {
            found: "solana-cli 4.2.20 (src:abc)".into(),
            expected: SOLANA_VERSION.into(),
        }
    );

    env.with_probe("anchor --version", true, "anchor-cli 0.31.10\n", "");
    assert_eq!(
        DEP_ANCHOR.evaluate(&env),
        Verdict::VersionMismatch {
            found: "anchor-cli 0.31.10".into(),
            expected: ANCHOR_VERSION.into(),
        }
    );
}

#[test]
fn compact_and_dpm_probes_require_working_compiler_and_active_sdk() {
    let mut env = MockEnv::new(Os::Darwin, Arch::Aarch64);

    // A broken `compact` executable exiting non-zero fails the probe.
    env.with_probe(
        "compact compile --version",
        false,
        "",
        "error: no compiler installed",
    );
    assert_eq!(DEP_COMPACT.evaluate(&env), Verdict::Missing);

    // Wrong compactc version reports VersionMismatch.
    env.with_probe(
        "compact compile --version",
        true,
        "0.35.0 (deadbeef 2026-09-01)\n",
        "",
    );
    assert_eq!(
        DEP_COMPACT.evaluate(&env),
        Verdict::VersionMismatch {
            found: "0.35.0 (deadbeef 2026-09-01)".into(),
            expected: COMPACTC_VERSION.into(),
        }
    );

    // Exact CI output format passes.
    env.with_probe(
        "compact compile --version",
        true,
        &format!("{COMPACTC_VERSION} (b5d9e4dfc 2026-11-03)\n"),
        "",
    );
    assert_eq!(
        DEP_COMPACT.evaluate(&env),
        Verdict::Ok(format!("compact (compactc {COMPACTC_VERSION})"))
    );

    // `dpm` present without the pinned Canton SDK active fails with VersionMismatch.
    env.with_probe("dpm --version", true, "3.6.4\n", "");
    env.with_probe("dpm version --active", true, "3.4.0\n", "");
    assert_eq!(
        DEP_DPM.evaluate(&env),
        Verdict::VersionMismatch {
            found: "3.4.0".into(),
            expected: format!("Canton SDK {CANTON_SDK_VERSION}"),
        }
    );

    env.with_probe(
        "dpm version --active",
        true,
        &format!("{CANTON_SDK_VERSION}\n"),
        "",
    );
    assert_eq!(
        DEP_DPM.evaluate(&env),
        Verdict::Ok(format!("dpm (Canton SDK {CANTON_SDK_VERSION})"))
    );
}

#[test]
fn node_version_probe_handles_boundaries_and_malformed_output() {
    assert_eq!(parse_node_version("v22.13.0\n"), Some(Version::new(22, 13)));
    assert_eq!(
        parse_node_version("v24.1.0-nightly20260101"),
        Some(Version::new(24, 1))
    );
    assert_eq!(parse_node_version("22.13.0"), None);

    let mut env = MockEnv::new(Os::Darwin, Arch::Aarch64);
    assert_eq!(DEP_NODE.evaluate(&env), Verdict::Missing);

    env.with_probe("node -v", true, "v22.12.9\n", "");
    assert_eq!(
        DEP_NODE.evaluate(&env),
        Verdict::TooOld {
            found: "v22.12.9".into(),
            min: MIN_NODE_VERSION,
        }
    );

    env.with_probe("node -v", true, "v22.13.0\n", "");
    assert_eq!(DEP_NODE.evaluate(&env), Verdict::Ok("node v22.13.0".into()));

    env.with_probe("node -v", true, "v24.0.0\n", "");
    assert_eq!(DEP_NODE.evaluate(&env), Verdict::Ok("node v24.0.0".into()));

    env.with_probe("node -v", true, "weird-output\n", "");
    assert_eq!(
        DEP_NODE.evaluate(&env),
        Verdict::VersionMismatch {
            found: "weird-output".into(),
            expected: ">= 22.13".into(),
        }
    );
}

#[test]
fn java_version_probe_parses_major_and_ignores_dates_with_21() {
    assert_eq!(
        parse_java_major("openjdk version \"21.0.5\" 2024-10-15\n"),
        Some(21)
    );
    assert_eq!(parse_java_major("openjdk 21-ea 2023-09-19\n"), Some(21));
    assert_eq!(
        parse_java_major("openjdk version \"17.0.9\" 2023-10-21\n"),
        Some(17)
    );
    assert_eq!(parse_java_major("java version \"1.8.0_211\"\n"), Some(8));

    let mut env = MockEnv::new(Os::Linux, Arch::X86_64);
    env.with_probe(
        "java -version",
        true,
        "",
        "openjdk version \"17.0.9\" 2023-10-21\nOpenJDK Runtime Environment\n",
    );
    assert_eq!(
        DEP_JAVA.evaluate(&env),
        Verdict::VersionMismatch {
            found: "openjdk version \"17.0.9\" 2023-10-21".into(),
            expected: "21".into(),
        }
    );

    env.with_probe(
        "java -version",
        true,
        "",
        "openjdk version \"21.0.5\" 2024-10-15 LTS\n",
    );
    assert_eq!(DEP_JAVA.evaluate(&env), Verdict::Ok("java 21".into()));
}

#[test]
fn pinned_cli_probes_distinguish_missing_mismatch_and_ok() {
    let mut env = MockEnv::new(Os::Linux, Arch::X86_64);
    let rust = rust_version();
    let cargo_near = cargo_near_version();

    env.with_probe(
        "cargo near --version",
        false,
        "",
        "error: no such command: near",
    );
    assert_eq!(DEP_CARGO_NEAR.evaluate(&env), Verdict::Missing);

    env.with_probe("cargo near --version", true, "cargo-near 0.19.0\n", "");
    assert_eq!(
        DEP_CARGO_NEAR.evaluate(&env),
        Verdict::VersionMismatch {
            found: "cargo-near 0.19.0".into(),
            expected: cargo_near.to_string(),
        }
    );
    env.with_probe(
        "cargo near --version",
        true,
        &format!("cargo-near {cargo_near}\n"),
        "",
    );
    assert_eq!(
        DEP_CARGO_NEAR.evaluate(&env),
        Verdict::Ok(format!("cargo-near {cargo_near}"))
    );

    env.with_probe(
        "cargo nextest --version",
        true,
        &format!("cargo-nextest {NEXTEST_VERSION} (abc123)\n"),
        "",
    );
    assert_eq!(
        DEP_NEXTEST.evaluate(&env),
        Verdict::Ok(format!("cargo-nextest {NEXTEST_VERSION}"))
    );

    env.with_probe("anvil --version", true, "anvil 0.3.0\n", "");
    assert!(matches!(
        DEP_ANVIL.evaluate(&env),
        Verdict::VersionMismatch { .. }
    ));
    env.with_probe(
        "anvil --version",
        true,
        &format!(
            "anvil Version: {}\n",
            FOUNDRY_VERSION.trim_start_matches('v')
        ),
        "",
    );
    assert_eq!(
        DEP_ANVIL.evaluate(&env),
        Verdict::Ok(format!("anvil {FOUNDRY_VERSION}"))
    );

    env.with_probe(
        "solana --version",
        true,
        &format!("solana-cli {SOLANA_VERSION} (src:123)\n"),
        "",
    );
    assert!(matches!(DEP_SOLANA.evaluate(&env), Verdict::Ok(_)));

    env.with_probe(
        "anchor --version",
        true,
        &format!("anchor-cli {ANCHOR_VERSION}\n"),
        "",
    );
    assert!(matches!(DEP_ANCHOR.evaluate(&env), Verdict::Ok(_)));

    env.with_probe(
        "rustup toolchain list",
        true,
        &format!("stable-x86_64-unknown-linux-gnu\n{rust}-x86_64-unknown-linux-gnu (default)\n"),
        "",
    );
    assert_eq!(
        DEP_RUST_TOOLCHAIN.evaluate(&env),
        Verdict::Ok(format!("rust {rust} toolchain"))
    );

    env.with_probe(
        &format!("rustup component list --toolchain {rust}"),
        true,
        "clippy-x86_64-unknown-linux-gnu (installed)\nrustfmt-x86_64-unknown-linux-gnu\n",
        "",
    );
    assert_eq!(
        DEP_CLIPPY.evaluate(&env),
        Verdict::Ok(format!("clippy {rust}"))
    );
    assert_eq!(DEP_RUSTFMT.evaluate(&env), Verdict::Missing);

    env.with_probe(
        &format!("rustup target list --toolchain {rust}"),
        true,
        &format!("{WASM_TARGET} (installed)\n"),
        "",
    );
    assert_eq!(
        DEP_WASM_TARGET.evaluate(&env),
        Verdict::Ok(format!("{WASM_TARGET} target"))
    );

    env.with_bin("docker");
    env.with_probe(
        "docker info",
        false,
        "",
        "Cannot connect to the Docker daemon",
    );
    assert_eq!(DEP_DOCKER.evaluate(&env), Verdict::Missing);

    env.with_probe("docker info", true, "Server Version: 27.0\n", "");
    assert_eq!(DEP_DOCKER.evaluate(&env), Verdict::Ok("docker".into()));
}

#[test]
fn invalid_cli_and_scopes_exit_2_even_under_ci_or_skip() {
    for (key, val) in [("SETUP_DEPS_SKIP", "1"), ("CI", "true")] {
        let mut env = MockEnv::new(Os::Linux, Arch::X86_64);
        env.with_var(key, val);

        for bad_args in [
            &[][..],
            &["bogus-action"][..],
            &["check", "midnigth"][..],
            &["install", "midnigth"][..],
            &["install", "core", "unknown"][..],
        ] {
            let mut out = Vec::new();
            let mut err = Vec::new();
            let code = run(&mut env, bad_args, &mut out, &mut err);
            assert_eq!(
                code, EXIT_USAGE,
                "expected exit 2 for {bad_args:?} under {key}={val}"
            );
            assert!(!err.is_empty());
        }
    }
}

#[test]
fn install_skips_on_ci_and_setup_deps_skip_unless_forced() {
    let mut skip_env = MockEnv::new(Os::Linux, Arch::X86_64);
    skip_env.with_var("SETUP_DEPS_SKIP", "1");
    let mut out = Vec::new();
    let mut err = Vec::new();
    assert_eq!(
        run(&mut skip_env, &["install", "midnight"], &mut out, &mut err),
        EXIT_OK
    );
    assert!(
        String::from_utf8(out)
            .unwrap()
            .contains("SETUP_DEPS_SKIP=1")
    );
    assert!(skip_env.state.recorded.is_empty());

    let mut ci_env = MockEnv::new(Os::Linux, Arch::X86_64);
    ci_env.with_var("CI", "true");
    let mut out = Vec::new();
    let mut err = Vec::new();
    assert_eq!(
        run(&mut ci_env, &["install", "node"], &mut out, &mut err),
        EXIT_OK
    );
    assert!(String::from_utf8(out).unwrap().contains("CI detected"));
    assert!(ci_env.state.recorded.is_empty());

    let mut out = Vec::new();
    let mut err = Vec::new();
    assert_eq!(
        run(&mut ci_env, &["check", "node"], &mut out, &mut err),
        EXIT_MISSING
    );

    ci_env.with_var("SETUP_DEPS_FORCE", "1");
    ci_env.on_install = Some(Box::new(|state, _| {
        state.bins.insert("node".into());
        state.probes.insert(
            "node -v".into(),
            CmdOutput {
                success: true,
                stdout: "v22.13.0\n".into(),
                stderr: String::new(),
            },
        );
        Ok(())
    }));
    let mut out = Vec::new();
    let mut err = Vec::new();
    assert_eq!(
        run(&mut ci_env, &["install", "node"], &mut out, &mut err),
        EXIT_OK
    );
    assert!(!ci_env.state.recorded.is_empty());
}

#[test]
fn macos_node_install_upgrades_existing_formula_or_installs_fresh() {
    let mut fresh = MockEnv::new(Os::Darwin, Arch::Aarch64);
    fresh.with_bin("brew");
    fresh.with_probe("brew list --formula node", false, "", "");
    fresh.on_install = Some(Box::new(|state, cmd| {
        if cmd == "cmd: brew install node" {
            state.bins.insert("node".into());
            state.probes.insert(
                "node -v".into(),
                CmdOutput {
                    success: true,
                    stdout: "v24.0.0\n".into(),
                    stderr: String::new(),
                },
            );
        }
        Ok(())
    }));
    let mut out = Vec::new();
    let mut err = Vec::new();
    assert_eq!(
        run(&mut fresh, &["install", "node"], &mut out, &mut err),
        EXIT_OK
    );
    assert_eq!(fresh.state.recorded, vec!["cmd: brew install node"]);

    let mut outdated = MockEnv::new(Os::Darwin, Arch::Aarch64);
    outdated.with_bin("brew");
    outdated.with_probe("node -v", true, "v20.11.0\n", "");
    outdated.with_probe("brew list --formula node", true, "node\n", "");
    outdated.on_install = Some(Box::new(|state, cmd| {
        if cmd == "cmd: brew upgrade node" {
            state.probes.insert(
                "node -v".into(),
                CmdOutput {
                    success: true,
                    stdout: "v24.0.0\n".into(),
                    stderr: String::new(),
                },
            );
        }
        Ok(())
    }));
    let mut out = Vec::new();
    let mut err = Vec::new();
    assert_eq!(
        run(&mut outdated, &["install", "node"], &mut out, &mut err),
        EXIT_OK
    );
    assert_eq!(outdated.state.recorded, vec!["cmd: brew upgrade node"]);

    let mut no_brew = MockEnv::new(Os::Darwin, Arch::Aarch64);
    let mut out = Vec::new();
    let mut err = Vec::new();
    assert_eq!(
        run(&mut no_brew, &["install", "node"], &mut out, &mut err),
        EXIT_MISSING
    );
    assert!(
        String::from_utf8(err)
            .unwrap()
            .contains("homebrew is required")
    );
}

#[test]
fn linux_midnight_install_batches_apt_update_verifies_sha256_and_hints_path() {
    let mut env = MockEnv::new(Os::Linux, Arch::X86_64);
    env.state.sha256s.insert(
        PathBuf::from("/tmp/xtask-compact-0/compact-installer.sh"),
        COMPACT_INSTALLER_SHA256.into(),
    );
    env.state.sha256s.insert(
        PathBuf::from("/tmp/xtask-compact-0/compactc.zip"),
        COMPACTC_LINUX_X64_SHA256.into(),
    );

    env.on_install = Some(Box::new(|state, cmd| {
        if cmd == "cmd: sudo apt-get install -y curl" {
            state.bins.insert("curl".into());
        } else if cmd == "cmd: sudo apt-get install -y unzip" {
            state.bins.insert("unzip".into());
        } else if cmd.contains("deb.nodesource.com/setup_22.x") {
            state.bins.insert("node".into());
            state.bins.insert("npm".into());
            state.probes.insert(
                "node -v".into(),
                CmdOutput {
                    success: true,
                    stdout: "v22.23.5\n".into(),
                    stderr: String::new(),
                },
            );
            state.probes.insert(
                "npm -v".into(),
                CmdOutput {
                    success: true,
                    stdout: "10.9.2\n".into(),
                    stderr: String::new(),
                },
            );
        } else if cmd.starts_with("cmd: unzip -qo /tmp/xtask-compact-0/compactc.zip -d ") {
            state.bins.insert("compact".into());
            state.probes.insert(
                "compact compile --version".into(),
                CmdOutput {
                    success: true,
                    stdout: format!("{COMPACTC_VERSION} (b5d9e4dfc 2026-11-03)\n"),
                    stderr: String::new(),
                },
            );
            state
                .existing_paths
                .insert(PathBuf::from("/home/dev/.local/bin"));
            state
                .existing_paths
                .insert(PathBuf::from("/home/dev/.compact/bin"));
        }
        Ok(())
    }));

    let mut out = Vec::new();
    let mut err = Vec::new();
    assert_eq!(
        run(&mut env, &["install", "midnight"], &mut out, &mut err),
        EXIT_OK
    );

    let apt_updates = env
        .state
        .recorded
        .iter()
        .filter(|c| c.as_str() == "cmd: sudo apt-get update")
        .count();
    assert_eq!(apt_updates, 1, "apt-get update must run only once");
    assert!(
        env.state
            .recorded
            .iter()
            .filter(|c| c.contains("deb.nodesource.com"))
            .count()
            == 1,
        "npm should already be satisfied once node installs"
    );
    assert!(
        env.state
            .recorded
            .contains(&"mktemp: /tmp/xtask-compact-0".to_string())
    );
    assert!(
        env.state
            .recorded
            .contains(&"rmdir: /tmp/xtask-compact-0".to_string()),
        "temporary directory must be cleaned up after Compact install"
    );

    let stdout = String::from_utf8(out).unwrap();
    assert!(stdout.contains("all requirements met"));
    assert!(stdout.contains("export PATH=\"$HOME/.local/bin:$HOME/.compact/bin:$PATH\""));

    // A SHA-256 verification failure must still clean up the unique temp directory.
    let mut bad_sha = MockEnv::new(Os::Linux, Arch::X86_64);
    bad_sha.with_bin("curl");
    bad_sha.with_bin("unzip");
    bad_sha.with_probe("node -v", true, "v24.0.0\n", "");
    bad_sha.with_probe("npm -v", true, "11.0.0\n", "");
    bad_sha.state.sha256s.insert(
        PathBuf::from("/tmp/xtask-compact-0/compact-installer.sh"),
        "0000000000000000000000000000000000000000000000000000000000000000".into(),
    );
    let mut out = Vec::new();
    let mut err = Vec::new();
    assert_eq!(
        run(&mut bad_sha, &["install", "midnight"], &mut out, &mut err),
        EXIT_MISSING
    );
    assert!(
        bad_sha
            .state
            .recorded
            .contains(&"rmdir: /tmp/xtask-compact-0".to_string()),
        "temporary directory must be cleaned up even when SHA-256 fails"
    );
}

#[test]
fn clang_probe_requires_cc_linker_and_labels_derive_from_constants() {
    let mut env = MockEnv::new(Os::Linux, Arch::X86_64);
    env.with_bin("clang");
    assert_eq!(
        DEP_CLANG.evaluate(&env),
        Verdict::Missing,
        "clang without cc cannot satisfy Rust's default `cc` linker"
    );
    env.with_bin("cc");
    assert_eq!(DEP_CLANG.evaluate(&env), Verdict::Ok("clang".into()));

    for (dep, expected_ver) in [
        (&DEP_NEXTEST, NEXTEST_VERSION),
        (&DEP_ANVIL, FOUNDRY_VERSION),
        (&DEP_COMPACT, COMPACT_LAUNCHER_VERSION),
        (&DEP_COMPACT, COMPACTC_VERSION),
        (&DEP_SOLANA, SOLANA_VERSION),
        (&DEP_ANCHOR, ANCHOR_VERSION),
        (&DEP_DPM, CANTON_SDK_VERSION),
    ] {
        assert!(
            dep.missing_label.get().contains(expected_ver),
            "{} missing_label did not embed {expected_ver}",
            dep.name
        );
    }
    assert!(
        DEP_NODE
            .missing_label
            .get()
            .contains(&MIN_NODE_VERSION.to_string())
    );
    assert!(
        DEP_JAVA
            .missing_label
            .get()
            .contains(&JAVA_MAJOR.to_string())
    );
}

#[test]
fn macos_midnight_install_emits_compact_note_and_fails_recheck_honestly() {
    let mut env = MockEnv::new(Os::Darwin, Arch::Aarch64);
    env.with_bin("brew");
    env.with_probe("brew list --formula node", false, "", "");
    env.on_install = Some(Box::new(|state, cmd| {
        if cmd == "cmd: brew install node" {
            state.bins.insert("node".into());
            state.bins.insert("npm".into());
            state.probes.insert(
                "node -v".into(),
                CmdOutput {
                    success: true,
                    stdout: "v24.0.0\n".into(),
                    stderr: String::new(),
                },
            );
            state.probes.insert(
                "npm -v".into(),
                CmdOutput {
                    success: true,
                    stdout: "11.0.0\n".into(),
                    stderr: String::new(),
                },
            );
        }
        Ok(())
    }));

    let mut out = Vec::new();
    let mut err = Vec::new();
    let code = run(&mut env, &["install", "midnight"], &mut out, &mut err);
    assert_eq!(code, EXIT_MISSING);
    let stdout = String::from_utf8(out).unwrap();
    let stderr = String::from_utf8(err).unwrap();
    assert!(stdout.contains("note - automatic Compact install is only pinned for Linux x86_64"));
    assert!(!stdout.contains("all requirements met"));
    assert!(stderr.contains("1 missing requirement(s) remain"));
}

#[test]
fn docker_check_reports_redis_image_note_without_failing() {
    let mut env = MockEnv::new(Os::Linux, Arch::X86_64);
    env.with_bin("docker");
    env.with_probe("docker info", true, "ok\n", "");
    env.with_probe(
        &format!("docker image inspect {REDIS_IMAGE}"),
        false,
        "",
        "No such image",
    );
    let mut out = Vec::new();
    crate::runner::run_check(&env, &[Scope::Core], &mut out, &mut Vec::new());
    let stdout = String::from_utf8(out).unwrap();
    assert!(stdout.contains("ok - docker"));
    assert!(stdout.contains(&format!("note - {REDIS_IMAGE} image not cached")));
}

#[test]
fn just_test_propagates_fresh_cargo_bin_to_dependent_recipes() {
    use crate::env::RealEnv;
    use std::fs;
    use std::os::unix::fs::PermissionsExt as _;
    use std::process::Command;

    let mut real_env = RealEnv::new();
    let Some(just_path) = real_env
        .probe_cmd("sh", &["-c", "command -v just"])
        .filter(|o| o.success)
        .and_then(|o| o.first_stdout_line().map(PathBuf::from))
    else {
        return;
    };

    let scratch = real_env
        .create_temp_dir("xtask-just-path-test")
        .expect("create scratch dir");
    let result = (|| -> Result<(), String> {
        let home = scratch.join("home");
        let proj = scratch.join("proj");
        let bin = scratch.join("bin");
        fs::create_dir_all(home.join(".cargo/bin")).map_err(|e| e.to_string())?;
        fs::create_dir_all(&proj).map_err(|e| e.to_string())?;
        fs::create_dir_all(&bin).map_err(|e| e.to_string())?;

        std::os::unix::fs::symlink(&just_path, bin.join("just")).map_err(|e| e.to_string())?;
        for sys_cmd in ["sh", "uname", "dirname", "cc"] {
            if let Some(cmd_path) = real_env
                .probe_cmd("sh", &["-c", &format!("command -v {sys_cmd}")])
                .filter(|o| o.success)
                .and_then(|o| o.first_stdout_line().map(PathBuf::from))
            {
                let _ = std::os::unix::fs::symlink(cmd_path, bin.join(sys_cmd));
            }
        }

        fs::write(proj.join("justfile"), include_str!("../../justfile"))
            .map_err(|e| e.to_string())?;
        fs::write(
            proj.join("rust-toolchain.toml"),
            include_str!("../../rust-toolchain.toml"),
        )
        .map_err(|e| e.to_string())?;

        let build_contract = proj.join("build-contract.sh");
        fs::write(
            &build_contract,
            "#!/bin/sh\nset -eu\ncargo --mock-contract-check\n",
        )
        .map_err(|e| e.to_string())?;
        fs::set_permissions(&build_contract, fs::Permissions::from_mode(0o755))
            .map_err(|e| e.to_string())?;

        let fake_cargo = home.join(".cargo/bin/cargo");
        fs::write(
            &fake_cargo,
            "#!/bin/sh\necho \"$*\" >> \"$HOME/cargo.log\"\ncase \"${1:-}\" in\n  xtask|--mock-contract-check|build|nextest) exit 0 ;;\n  *) exit 1 ;;\nesac\n",
        )
        .map_err(|e| e.to_string())?;
        fs::set_permissions(&fake_cargo, fs::Permissions::from_mode(0o755))
            .map_err(|e| e.to_string())?;

        let out = Command::new(bin.join("just"))
            .arg("test")
            .current_dir(&proj)
            .env_clear()
            .env("HOME", &home)
            .env("PATH", &bin)
            .output()
            .map_err(|e| e.to_string())?;
        if !out.status.success() {
            return Err(format!(
                "just test failed: stdout={} stderr={}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            ));
        }

        let log = fs::read_to_string(home.join("cargo.log")).map_err(|e| e.to_string())?;
        let lines: Vec<&str> = log.lines().collect();
        assert_eq!(
            lines,
            vec![
                "xtask install",
                "--mock-contract-check",
                "build -p mpc-node --release --features test-feature,debug-page",
                "nextest run -p integration-tests",
            ]
        );
        Ok(())
    })();
    real_env
        .remove_dir_all(&scratch)
        .expect("clean up scratch dir");
    assert!(!scratch.exists());
    result.expect("just test PATH propagation regression check");
}

#[test]
fn rustup_cargo_takes_precedence_over_system_cargo_and_unrelated_tools_keep_order() {
    use crate::env::RealEnv;
    use std::fs;
    use std::os::unix::fs::PermissionsExt as _;
    use std::process::Command;

    let rust = rust_version();
    let mut mock_env = MockEnv::new(Os::Darwin, Arch::Aarch64);
    mock_env.with_probe("cargo --version", true, "cargo 1.99.1 (Homebrew)\n", "");
    assert_eq!(
        DEP_CARGO.evaluate(&mock_env),
        Verdict::VersionMismatch {
            found: "cargo 1.99.1 (Homebrew)".into(),
            expected: rust.to_string(),
        }
    );
    mock_env.with_probe(
        "cargo --version",
        true,
        &format!("cargo {rust} (3acc79c0c 2026-11-05)\n"),
        "",
    );
    assert_eq!(
        DEP_CARGO.evaluate(&mock_env),
        Verdict::Ok(format!("cargo {rust} (3acc79c0c 2026-11-05)"))
    );

    let mut real_env = RealEnv::new();
    let Some(just_path) = real_env
        .probe_cmd("sh", &["-c", "command -v just"])
        .filter(|o| o.success)
        .and_then(|o| o.first_stdout_line().map(PathBuf::from))
    else {
        return;
    };

    let scratch = real_env
        .create_temp_dir("xtask-rustup-precedence")
        .expect("create scratch dir");
    let result = (|| -> Result<(), String> {
        let home = scratch.join("home");
        let proj = scratch.join("proj");
        let sys_bin = scratch.join("sys_bin");
        fs::create_dir_all(home.join(".cargo/bin")).map_err(|e| e.to_string())?;
        fs::create_dir_all(home.join(".foundry/bin")).map_err(|e| e.to_string())?;
        fs::create_dir_all(&proj).map_err(|e| e.to_string())?;
        fs::create_dir_all(&sys_bin).map_err(|e| e.to_string())?;

        std::os::unix::fs::symlink(&just_path, sys_bin.join("just")).map_err(|e| e.to_string())?;
        for sys_cmd in ["sh", "uname", "dirname", "cc"] {
            if let Some(cmd_path) = real_env
                .probe_cmd("sh", &["-c", &format!("command -v {sys_cmd}")])
                .filter(|o| o.success)
                .and_then(|o| o.first_stdout_line().map(PathBuf::from))
            {
                let _ = std::os::unix::fs::symlink(cmd_path, sys_bin.join(sys_cmd));
            }
        }

        fs::write(proj.join("justfile"), include_str!("../../justfile"))
            .map_err(|e| e.to_string())?;
        fs::write(
            proj.join("rust-toolchain.toml"),
            include_str!("../../rust-toolchain.toml"),
        )
        .map_err(|e| e.to_string())?;

        let build_contract = proj.join("build-contract.sh");
        fs::write(
            &build_contract,
            "#!/bin/sh\nset -eu\ncargo --mock-contract-check\nanvil --which-anvil\n",
        )
        .map_err(|e| e.to_string())?;
        fs::set_permissions(&build_contract, fs::Permissions::from_mode(0o755))
            .map_err(|e| e.to_string())?;

        // System cargo in sys_bin (initially on PATH) must NOT shadow rustup cargo.
        let sys_cargo = sys_bin.join("cargo");
        fs::write(
            &sys_cargo,
            "#!/bin/sh\necho \"system-cargo $*\" >> \"$HOME/calls.log\"\nexit 0\n",
        )
        .map_err(|e| e.to_string())?;
        fs::set_permissions(&sys_cargo, fs::Permissions::from_mode(0o755))
            .map_err(|e| e.to_string())?;

        // Unrelated tool (anvil) in sys_bin MUST still take precedence over ~/.foundry/bin.
        let sys_anvil = sys_bin.join("anvil");
        fs::write(
            &sys_anvil,
            "#!/bin/sh\necho \"caller-anvil $*\" >> \"$HOME/calls.log\"\nexit 0\n",
        )
        .map_err(|e| e.to_string())?;
        fs::set_permissions(&sys_anvil, fs::Permissions::from_mode(0o755))
            .map_err(|e| e.to_string())?;
        let fallback_anvil = home.join(".foundry/bin/anvil");
        fs::write(
            &fallback_anvil,
            "#!/bin/sh\necho \"fallback-anvil $*\" >> \"$HOME/calls.log\"\nexit 0\n",
        )
        .map_err(|e| e.to_string())?;
        fs::set_permissions(&fallback_anvil, fs::Permissions::from_mode(0o755))
            .map_err(|e| e.to_string())?;

        // Rustup marker + rustup-managed cargo in $HOME/.cargo/bin.
        let rustup_bin = home.join(".cargo/bin/rustup");
        fs::write(&rustup_bin, "#!/bin/sh\nexit 0\n").map_err(|e| e.to_string())?;
        fs::set_permissions(&rustup_bin, fs::Permissions::from_mode(0o755))
            .map_err(|e| e.to_string())?;

        let rustup_cargo = home.join(".cargo/bin/cargo");
        fs::write(
            &rustup_cargo,
            "#!/bin/sh\necho \"rustup-cargo $*\" >> \"$HOME/calls.log\"\nexit 0\n",
        )
        .map_err(|e| e.to_string())?;
        fs::set_permissions(&rustup_cargo, fs::Permissions::from_mode(0o755))
            .map_err(|e| e.to_string())?;

        let out = Command::new(sys_bin.join("just"))
            .arg("test")
            .current_dir(&proj)
            .env_clear()
            .env("HOME", &home)
            .env("PATH", &sys_bin)
            .output()
            .map_err(|e| e.to_string())?;
        if !out.status.success() {
            return Err(format!(
                "just test failed: stdout={} stderr={}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            ));
        }

        let log = fs::read_to_string(home.join("calls.log")).map_err(|e| e.to_string())?;
        let lines: Vec<&str> = log.lines().collect();
        assert_eq!(
            lines,
            vec![
                "rustup-cargo xtask install",
                "rustup-cargo --mock-contract-check",
                "caller-anvil --which-anvil",
                "rustup-cargo build -p mpc-node --release --features test-feature,debug-page",
                "rustup-cargo nextest run -p integration-tests",
            ]
        );
        Ok(())
    })();
    real_env
        .remove_dir_all(&scratch)
        .expect("clean up scratch dir");
    assert!(!scratch.exists());
    result.expect("rustup cargo precedence check");
}
