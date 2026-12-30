use crate::env::{Arch, Env, Os};
use std::borrow::Cow;
use std::fmt;
use std::path::Path;
use std::time::Duration;

const RUST_TOOLCHAIN_TOML: &str = include_str!("../../rust-toolchain.toml");
const INSTALL_CARGO_NEAR_SH: &str = include_str!("../../scripts/install-cargo-near.sh");

pub const WASM_TARGET: &str = "wasm32-unknown-unknown";
pub const REDIS_IMAGE: &str =
    "redis:7.4.12@sha256:2e3eb11462c4e3759e6972678dd051d150ff54b1e60714b3c33b701260172a90";
pub const NEXTEST_VERSION: &str = "0.9.145";
pub const FOUNDRY_VERSION: &str = "v1.10.0";
pub const SOLANA_VERSION: &str = "4.2.2";
pub const ANCHOR_VERSION: &str = "0.31.1";
pub const JAVA_MAJOR: u32 = 21;
pub const CANTON_SDK_VERSION: &str = "3.5.1";
pub const MIN_NODE_VERSION: Version = Version::new(22, 13);
pub const COMPACT_LAUNCHER_VERSION: &str = "0.5.3";
pub const COMPACT_INSTALLER_SHA256: &str =
    "5ad9c8f53dd09c39ebd4290dc47d1742d36b01ad65859eed41e7658ac65bdff8";
pub const COMPACTC_VERSION: &str = "0.36.0";
pub const COMPACTC_LINUX_X64_SHA256: &str =
    "7017b6121ebb9d53a562984bca616d143ef84fc7ee18b4da6c3a0a6615cb5e97";

const NODE_LINUX_SHELL: &str = "curl -fsSL https://deb.nodesource.com/setup_22.x | sudo -E bash - && sudo apt-get install -y nodejs";

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Version {
    pub major: u32,
    pub minor: u32,
}

impl Version {
    pub const fn new(major: u32, minor: u32) -> Self {
        Self { major, minor }
    }
}

impl fmt::Display for Version {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}", self.major, self.minor)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Verdict {
    Ok(String),
    Missing,
    TooOld { found: String, min: Version },
    VersionMismatch { found: String, expected: String },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Scope {
    Core,
    Node,
    Midnight,
    Solana,
    Canton,
    Act,
    All,
}

impl Scope {
    #[cfg(test)]
    pub const ALL_ACCEPTED_TOKENS: &[&str] = &[
        "",
        "core",
        "node",
        "midnight",
        "solana",
        "canton",
        "act",
        "all",
        "extended",
        "--extended",
    ];

    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw {
            "" | "core" => Ok(Self::Core),
            "node" => Ok(Self::Node),
            "midnight" => Ok(Self::Midnight),
            "solana" => Ok(Self::Solana),
            "canton" => Ok(Self::Canton),
            "act" => Ok(Self::Act),
            "all" | "extended" | "--extended" => Ok(Self::All),
            other => Err(format!(
                "unknown scope: {other} (expected \"\", \"core\", \"node\", \"midnight\", \"solana\", \"canton\", \"act\", or \"all\")"
            )),
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Core => "core",
            Self::Node => "node",
            Self::Midnight => "midnight",
            Self::Solana => "solana",
            Self::Canton => "canton",
            Self::Act => "act",
            Self::All => "core+extended",
        }
    }

    #[cfg(test)]
    pub fn deps(self) -> Vec<&'static Dep> {
        let mut out = Vec::new();
        self.collect_deps(&mut out);
        out
    }

    pub fn collect_deps(self, out: &mut Vec<&'static Dep>) {
        let push_slice = |out: &mut Vec<&'static Dep>, slice: &[&'static Dep]| {
            for &dep in slice {
                if !out.iter().any(|existing| existing.name == dep.name) {
                    out.push(dep);
                }
            }
        };
        match self {
            Self::Core => push_slice(out, CORE_DEPS),
            Self::Node => push_slice(out, NODE_DEPS),
            Self::Midnight => {
                Self::Node.collect_deps(out);
                push_slice(out, MIDNIGHT_EXTRA_DEPS);
            }
            Self::Solana => push_slice(out, SOLANA_DEPS),
            Self::Canton => push_slice(out, CANTON_DEPS),
            Self::Act => push_slice(out, ACT_DEPS),
            Self::All => {
                Self::Core.collect_deps(out);
                Self::Solana.collect_deps(out);
                Self::Canton.collect_deps(out);
                Self::Midnight.collect_deps(out);
            }
        }
    }
}

#[derive(Clone, Copy)]
pub enum Text {
    Static(&'static str),
    Dynamic(fn() -> String),
}

impl Text {
    pub fn get(self) -> Cow<'static, str> {
        match self {
            Self::Static(s) => Cow::Borrowed(s),
            Self::Dynamic(f) => Cow::Owned(f()),
        }
    }
}

#[derive(Clone, Copy)]
pub enum Probe {
    Bin(&'static str),
    Runs {
        program: &'static str,
        args: &'static [&'static str],
        prefix: Option<&'static str>,
    },
    ExactVersion {
        program: &'static str,
        args: &'static [&'static str],
        expected: fn() -> &'static str,
        ok_label: fn(&str) -> String,
    },
    Custom(fn(&dyn Env) -> Verdict),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum InstallOutcome {
    Applied,
    /// Step cannot finish unattended; continue installing remaining dependencies and let the
    /// final re-check report anything still missing.
    Note(String),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InstallStep {
    Brew {
        formula: &'static str,
        upgrade_if_present: bool,
    },
    BrewCask(&'static str),
    Apt(&'static str),
    Cargo(&'static str),
    RepoScript(&'static str),
    Shell(&'static str),
    Via(&'static str),
    Note(&'static str),
}

#[derive(Clone, Copy)]
pub enum Install {
    Common(InstallStep),
    PerOs {
        linux: InstallStep,
        macos: InstallStep,
    },
    Custom(fn(&mut dyn Env) -> Result<InstallOutcome, String>),
}

pub struct Dep {
    pub name: &'static str,
    pub missing_label: Text,
    pub probe: Probe,
    pub install: Install,
    pub hint: Option<Text>,
    /// Home-relative directories (e.g. `.cargo/bin`) added to `PATH` by this tool's installer.
    pub home_path_dirs: &'static [&'static str],
}

impl Dep {
    pub fn evaluate(&self, env: &dyn Env) -> Verdict {
        match self.probe {
            Probe::Bin(bin) => {
                if env.have(bin) {
                    Verdict::Ok(bin.to_string())
                } else {
                    Verdict::Missing
                }
            }
            Probe::Runs {
                program,
                args,
                prefix,
            } => {
                let Some(out) = env.probe_cmd(program, args) else {
                    return Verdict::Missing;
                };
                if !out.success {
                    return Verdict::Missing;
                }
                let line = out.first_line_any().unwrap_or("");
                match (prefix, line) {
                    (None, "") => Verdict::Ok(program.to_string()),
                    (None, line) => Verdict::Ok(line.to_string()),
                    (Some(pfx), "") => Verdict::Ok(pfx.to_string()),
                    (Some(pfx), line) if line.starts_with(pfx) => Verdict::Ok(line.to_string()),
                    (Some(pfx), line) => Verdict::Ok(format!("{pfx} {line}")),
                }
            }
            Probe::ExactVersion {
                program,
                args,
                expected,
                ok_label,
            } => {
                let Some(out) = env.probe_cmd(program, args) else {
                    return Verdict::Missing;
                };
                if !out.success {
                    return Verdict::Missing;
                }
                let expected = expected();
                let line = out.first_line_any().unwrap_or("");
                if has_exact_version_token(&out.stdout, expected)
                    || has_exact_version_token(&out.stderr, expected)
                {
                    Verdict::Ok(ok_label(line))
                } else {
                    Verdict::VersionMismatch {
                        found: if line.is_empty() {
                            "unknown".into()
                        } else {
                            line.to_string()
                        },
                        expected: expected.to_string(),
                    }
                }
            }
            Probe::Custom(func) => func(env),
        }
    }
}

pub fn rust_version() -> &'static str {
    extract_quoted_assignment(RUST_TOOLCHAIN_TOML, "channel")
        .expect("rust-toolchain.toml defines `channel = \"...\"`")
}

pub fn cargo_near_version() -> &'static str {
    extract_quoted_assignment(INSTALL_CARGO_NEAR_SH, "VERSION")
        .expect("scripts/install-cargo-near.sh defines `VERSION=\"...\"`")
}

fn extract_quoted_assignment<'a>(contents: &'a str, key: &str) -> Option<&'a str> {
    for line in contents.lines() {
        let Some(rest) = line.trim().strip_prefix(key) else {
            continue;
        };
        let Some(rest) = rest.trim_start().strip_prefix('=') else {
            continue;
        };
        let Some(rest) = rest.trim_start().strip_prefix('"') else {
            continue;
        };
        if let Some((val, _)) = rest.split_once('"') {
            return Some(val);
        }
    }
    None
}

/// Match `expected` (with optional leading `v` stripped) against delimited tokens in `text`,
/// rejecting prefix collisions such as `4.2.20` for `4.2.2` or `1.10.0-nightly` for `1.10.0`.
pub fn has_exact_version_token(text: &str, expected: &str) -> bool {
    let expected = expected.strip_prefix('v').unwrap_or(expected);
    text.split(|c: char| c.is_whitespace() || matches!(c, '(' | ')' | ',' | ';' | '[' | ']'))
        .filter(|tok| !tok.is_empty())
        .any(|tok| {
            let clean = tok.strip_prefix('v').unwrap_or(tok);
            let base = clean.split_once('+').map_or(clean, |(ver, _)| ver);
            base == expected
        })
}

pub fn parse_node_version(raw: &str) -> Option<Version> {
    let token = raw.lines().next()?.trim();
    let ver = token.strip_prefix('v')?;
    let mut parts = ver.split('.');
    let major: u32 = parts.next()?.parse().ok()?;
    let minor_raw = parts.next()?;
    let digits_end = minor_raw
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(minor_raw.len());
    let minor: u32 = minor_raw[..digits_end].parse().ok()?;
    Some(Version::new(major, minor))
}

pub fn parse_java_major(raw: &str) -> Option<u32> {
    let line = raw.lines().map(str::trim).find(|l| !l.is_empty())?;
    let version_token = if let Some((_, after_quote)) = line.split_once('"') {
        let (quoted, _) = after_quote.split_once('"')?;
        quoted
    } else {
        let mut tokens = line.split_whitespace();
        let first = tokens.next()?;
        if !first.eq_ignore_ascii_case("openjdk") && !first.eq_ignore_ascii_case("java") {
            return None;
        }
        let second = tokens.next()?;
        if second.eq_ignore_ascii_case("version") {
            tokens.next()?
        } else {
            second
        }
    };

    let major_part = version_token.strip_prefix("1.").unwrap_or(version_token);
    let digits_end = major_part
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(major_part.len());
    (digits_end > 0)
        .then(|| major_part[..digits_end].parse().ok())
        .flatten()
}

fn probe_clang(env: &dyn Env) -> Verdict {
    if !env.have("cc") {
        return Verdict::Missing;
    }
    if env.have("clang") {
        Verdict::Ok("clang".into())
    } else {
        Verdict::Ok("clang (cc)".into())
    }
}

fn probe_rust_toolchain(env: &dyn Env) -> Verdict {
    let version = rust_version();
    let Some(out) = env.probe_cmd("rustup", &["toolchain", "list"]) else {
        return Verdict::Missing;
    };
    if !out.success {
        return Verdict::Missing;
    }
    let installed = out.stdout.lines().map(str::trim).any(|line| {
        line == version
            || line
                .strip_prefix(version)
                .is_some_and(|rest| rest.starts_with('-') || rest.starts_with(' '))
    });
    if installed {
        Verdict::Ok(format!("rust {version} toolchain"))
    } else {
        Verdict::Missing
    }
}

fn probe_rustup_component(env: &dyn Env, component: &'static str) -> Verdict {
    let version = rust_version();
    let Some(out) = env.probe_cmd("rustup", &["component", "list", "--toolchain", version]) else {
        return Verdict::Missing;
    };
    if !out.success {
        return Verdict::Missing;
    }
    let installed = out
        .stdout
        .lines()
        .map(str::trim)
        .any(|line| line.starts_with(component) && line.contains("(installed)"));
    if installed {
        Verdict::Ok(format!("{component} {version}"))
    } else {
        Verdict::Missing
    }
}

fn probe_wasm_target(env: &dyn Env) -> Verdict {
    let version = rust_version();
    let Some(out) = env.probe_cmd("rustup", &["target", "list", "--toolchain", version]) else {
        return Verdict::Missing;
    };
    if !out.success {
        return Verdict::Missing;
    }
    let expected = format!("{WASM_TARGET} (installed)");
    if out.stdout.lines().any(|line| line.trim() == expected) {
        Verdict::Ok(format!("{WASM_TARGET} target"))
    } else {
        Verdict::Missing
    }
}

fn probe_docker(env: &dyn Env) -> Verdict {
    if !env.have("docker") {
        return Verdict::Missing;
    }
    match env.probe_cmd("docker", &["info"]) {
        Some(out) if out.success => Verdict::Ok("docker".into()),
        _ => Verdict::Missing,
    }
}

fn probe_node(env: &dyn Env) -> Verdict {
    let Some(out) = env.probe_cmd("node", &["-v"]) else {
        return Verdict::Missing;
    };
    if !out.success {
        return Verdict::Missing;
    }
    let found = out.first_stdout_line().unwrap_or("").to_string();
    let Some(parsed) = parse_node_version(&found) else {
        return Verdict::VersionMismatch {
            found,
            expected: format!(">= {MIN_NODE_VERSION}"),
        };
    };
    if parsed >= MIN_NODE_VERSION {
        Verdict::Ok(format!("node {found}"))
    } else {
        Verdict::TooOld {
            found,
            min: MIN_NODE_VERSION,
        }
    }
}

fn probe_java(env: &dyn Env) -> Verdict {
    let Some(out) = env.probe_cmd("java", &["-version"]) else {
        return Verdict::Missing;
    };
    if !out.success {
        return Verdict::Missing;
    }
    let combined = if out.stderr.trim().is_empty() {
        &out.stdout
    } else {
        &out.stderr
    };
    let found_line = combined.lines().next().unwrap_or("").trim().to_string();
    match parse_java_major(combined) {
        Some(JAVA_MAJOR) => Verdict::Ok(format!("java {JAVA_MAJOR}")),
        Some(_) | None => Verdict::VersionMismatch {
            found: if found_line.is_empty() {
                "unknown".into()
            } else {
                found_line
            },
            expected: format!("{JAVA_MAJOR}"),
        },
    }
}

fn probe_dpm(env: &dyn Env) -> Verdict {
    let Some(cli_out) = env.probe_cmd("dpm", &["--version"]) else {
        return Verdict::Missing;
    };
    if !cli_out.success {
        return Verdict::Missing;
    }
    let active_out = env.probe_cmd("dpm", &["version", "--active"]);
    if let Some(out) = &active_out
        && out.success
        && (has_exact_version_token(&out.stdout, CANTON_SDK_VERSION)
            || has_exact_version_token(&out.stderr, CANTON_SDK_VERSION))
    {
        return Verdict::Ok(format!("dpm (Canton SDK {CANTON_SDK_VERSION})"));
    }
    let found = active_out
        .as_ref()
        .and_then(|out| out.first_line_any().map(str::to_owned))
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "no active SDK".into());
    Verdict::VersionMismatch {
        found,
        expected: format!("Canton SDK {CANTON_SDK_VERSION}"),
    }
}

pub(crate) fn ensure_curl_if_linux(env: &mut dyn Env) -> Result<(), String> {
    if env.os() == Os::Linux && !env.have("curl") {
        env.apt_install("curl")?;
    }
    Ok(())
}

fn install_rustup(env: &mut dyn Env) -> Result<InstallOutcome, String> {
    ensure_curl_if_linux(env)?;
    let version = rust_version();
    env.run_shell(&format!(
        "curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal --default-toolchain {version}"
    ))?;
    Ok(InstallOutcome::Applied)
}

fn install_rust_toolchain(env: &mut dyn Env) -> Result<InstallOutcome, String> {
    env.run_cmd(
        "rustup",
        &[
            "toolchain",
            "install",
            rust_version(),
            "--profile",
            "minimal",
            "--component",
            "clippy",
            "rustfmt",
            "--target",
            WASM_TARGET,
        ],
    )?;
    Ok(InstallOutcome::Applied)
}

fn install_clippy(env: &mut dyn Env) -> Result<InstallOutcome, String> {
    env.run_cmd(
        "rustup",
        &["component", "add", "--toolchain", rust_version(), "clippy"],
    )?;
    Ok(InstallOutcome::Applied)
}

fn install_rustfmt(env: &mut dyn Env) -> Result<InstallOutcome, String> {
    env.run_cmd(
        "rustup",
        &["component", "add", "--toolchain", rust_version(), "rustfmt"],
    )?;
    Ok(InstallOutcome::Applied)
}

fn install_wasm_target(env: &mut dyn Env) -> Result<InstallOutcome, String> {
    env.run_cmd(
        "rustup",
        &["target", "add", "--toolchain", rust_version(), WASM_TARGET],
    )?;
    Ok(InstallOutcome::Applied)
}

fn install_nextest(env: &mut dyn Env) -> Result<InstallOutcome, String> {
    ensure_curl_if_linux(env)?;
    let platform = match (env.os(), env.arch()) {
        (Os::Linux, Arch::Aarch64) => "linux-arm",
        (Os::Linux, _) => "linux",
        (Os::Darwin, _) => "mac",
        (Os::Unsupported(other), _) => return Err(format!("unsupported OS: {other}")),
    };
    env.run_shell(&format!(
        "mkdir -p \"$HOME/.cargo/bin\" && curl --proto '=https' --tlsv1.2 -LsSf https://get.nexte.st/{NEXTEST_VERSION}/{platform} | tar zxf - -C \"$HOME/.cargo/bin\""
    ))?;
    Ok(InstallOutcome::Applied)
}

fn install_foundry(env: &mut dyn Env) -> Result<InstallOutcome, String> {
    ensure_curl_if_linux(env)?;
    let home = env
        .home_dir()
        .ok_or_else(|| "HOME is not set".to_string())?
        .to_path_buf();
    let foundryup = home.join(".foundry/bin/foundryup");
    if !env.path_exists(&foundryup) {
        env.run_shell("curl --proto '=https' --tlsv1.2 -LsSf https://foundry.paradigm.xyz | bash")?;
    }
    let foundryup_str = foundryup
        .to_str()
        .ok_or_else(|| "non-UTF-8 foundryup path".to_string())?;
    env.run_cmd(foundryup_str, &["--install", FOUNDRY_VERSION])?;
    Ok(InstallOutcome::Applied)
}

fn install_docker(env: &mut dyn Env) -> Result<InstallOutcome, String> {
    match env.os() {
        Os::Darwin => {
            if !env.have("brew") {
                return Err("homebrew is required to install Docker Desktop on macOS".into());
            }
            let sys_app = Path::new("/Applications/Docker.app");
            let user_app = env.home_dir().map(|h| h.join("Applications/Docker.app"));
            let has_app =
                env.path_exists(sys_app) || user_app.as_deref().is_some_and(|p| env.path_exists(p));
            if !has_app {
                env.run_cmd("brew", &["install", "--cask", "docker"])?;
            }
            let _ = env
                .run_shell("pgrep -x Docker >/dev/null 2>&1 || open -a Docker 2>/dev/null || true");
            for _ in 0..36 {
                if matches!(probe_docker(env), Verdict::Ok(_)) {
                    return Ok(InstallOutcome::Applied);
                }
                env.sleep(Duration::from_secs(5));
            }
            Ok(InstallOutcome::Note(
                "launch Docker Desktop and wait for the daemon to start".into(),
            ))
        }
        Os::Linux => {
            if !env.have("docker") {
                env.apt_install("docker.io")?;
            }
            let _ = env.run_shell(
                "sudo systemctl enable --now docker 2>/dev/null || sudo service docker start 2>/dev/null || true",
            );
            if matches!(probe_docker(env), Verdict::Ok(_)) {
                Ok(InstallOutcome::Applied)
            } else {
                Ok(InstallOutcome::Note(
                    "start the daemon (sudo systemctl start docker) and ensure your user can reach it"
                        .into(),
                ))
            }
        }
        Os::Unsupported(other) => Err(format!("unsupported OS: {other}")),
    }
}

fn install_cc_and_clang(env: &mut dyn Env) -> Result<InstallOutcome, String> {
    match env.os() {
        Os::Linux => {
            if !env.have("cc") {
                env.apt_install("build-essential")?;
            }
            if !env.have("clang") {
                env.apt_install("clang")?;
            }
            Ok(InstallOutcome::Applied)
        }
        Os::Darwin => Ok(InstallOutcome::Note(
            "install Xcode Command Line Tools: xcode-select --install".into(),
        )),
        Os::Unsupported(other) => Err(format!("unsupported OS: {other}")),
    }
}

fn install_compact(env: &mut dyn Env) -> Result<InstallOutcome, String> {
    if env.os() != Os::Linux || env.arch() != Arch::X86_64 {
        return Ok(InstallOutcome::Note(format!(
            "automatic Compact install is only pinned for Linux x86_64; install Compact launcher {COMPACT_LAUNCHER_VERSION} + compactc {COMPACTC_VERSION} manually (see .github/workflows/test-chain-midnight.yml)"
        )));
    }
    ensure_curl_if_linux(env)?;
    if !env.have("unzip") {
        env.apt_install("unzip")?;
    }
    let tmp_dir = env.create_temp_dir("xtask-compact")?;
    let result = install_compact_in_dir(env, &tmp_dir);
    let _ = env.remove_dir_all(&tmp_dir);
    result
}

fn install_compact_in_dir(env: &mut dyn Env, tmp_dir: &Path) -> Result<InstallOutcome, String> {
    let installer_path = tmp_dir.join("compact-installer.sh");
    let installer_str = installer_path
        .to_str()
        .ok_or_else(|| "non-UTF-8 temporary installer path".to_string())?;
    env.run_cmd(
        "curl",
        &[
            "--proto",
            "=https",
            "--tlsv1.2",
            "-LsSf",
            "--retry",
            "4",
            "-o",
            installer_str,
            &format!(
                "https://github.com/midnightntwrk/compact/releases/download/compact-v{COMPACT_LAUNCHER_VERSION}/compact-installer.sh"
            ),
        ],
    )?;
    env.verify_sha256(&installer_path, COMPACT_INSTALLER_SHA256)?;
    env.run_cmd("sh", &[installer_str])?;

    let zip_path = tmp_dir.join("compactc.zip");
    let zip_str = zip_path
        .to_str()
        .ok_or_else(|| "non-UTF-8 temporary archive path".to_string())?;
    env.run_cmd(
        "curl",
        &[
            "-fsSL",
            "--retry",
            "4",
            "-o",
            zip_str,
            &format!(
                "https://github.com/LFDT-Minokawa/compact/releases/download/compactc-v{COMPACTC_VERSION}/compactc_v{COMPACTC_VERSION}_x86_64-unknown-linux-musl.zip"
            ),
        ],
    )?;
    env.verify_sha256(&zip_path, COMPACTC_LINUX_X64_SHA256)?;
    let home = env
        .home_dir()
        .ok_or_else(|| "HOME is not set".to_string())?
        .to_path_buf();
    let compactc_dir = home.join(format!(
        ".compact/versions/{COMPACTC_VERSION}/x86_64-unknown-linux-musl"
    ));
    let compact_bin_dir = home.join(".compact/bin");
    let compactc_dir_str = compactc_dir
        .to_str()
        .ok_or_else(|| "non-UTF-8 compactc target path".to_string())?;
    let compact_bin_str = compact_bin_dir
        .to_str()
        .ok_or_else(|| "non-UTF-8 compact bin path".to_string())?;

    env.run_cmd("mkdir", &["-p", compactc_dir_str, compact_bin_str])?;
    env.run_cmd("unzip", &["-qo", zip_str, "-d", compactc_dir_str])?;
    env.run_shell(&format!(
        "chmod +x \"$HOME/.compact/versions/{COMPACTC_VERSION}/x86_64-unknown-linux-musl\"/* && \
         (\"$HOME/.local/bin/compact\" update {COMPACTC_VERSION} 2>/dev/null || compact update {COMPACTC_VERSION} 2>/dev/null || ln -sfn \"$HOME/.compact/versions/{COMPACTC_VERSION}/x86_64-unknown-linux-musl\"/* \"$HOME/.compact/bin/\")"
    ))?;
    Ok(InstallOutcome::Applied)
}

fn install_solana(env: &mut dyn Env) -> Result<InstallOutcome, String> {
    ensure_curl_if_linux(env)?;
    env.run_shell(&format!(
        "sh -c \"$(curl -sSfL https://release.anza.xyz/v{SOLANA_VERSION}/install)\""
    ))?;
    Ok(InstallOutcome::Applied)
}

fn install_anchor(env: &mut dyn Env) -> Result<InstallOutcome, String> {
    if !env.have("avm") {
        if !env.have("cargo") {
            return Err("cargo is required to install avm (run `just tools-core` first)".into());
        }
        env.run_cmd(
            "cargo",
            &[
                "install",
                "--git",
                "https://github.com/solana-foundation/anchor",
                "--tag",
                &format!("v{ANCHOR_VERSION}"),
                "avm",
                "--locked",
            ],
        )?;
        if let Some(home) = env.home_dir().map(Path::to_path_buf) {
            env.extend_active_path(&home.join(".cargo/bin"));
        }
    }
    env.run_cmd("avm", &["install", ANCHOR_VERSION])?;
    env.run_cmd("avm", &["use", ANCHOR_VERSION])?;
    Ok(InstallOutcome::Applied)
}

fn install_dpm(env: &mut dyn Env) -> Result<InstallOutcome, String> {
    if !env.have("dpm") {
        ensure_curl_if_linux(env)?;
        env.run_shell("curl -fsSL https://get.digitalasset.com/install/install.sh | sh")?;
        if let Some(home) = env.home_dir().map(Path::to_path_buf) {
            env.extend_active_path(&home.join(".dpm/bin"));
        }
    }
    env.run_cmd("dpm", &["install", CANTON_SDK_VERSION])?;
    Ok(InstallOutcome::Applied)
}

pub static DEP_CURL: Dep = Dep {
    name: "curl",
    missing_label: Text::Static("curl"),
    probe: Probe::Bin("curl"),
    install: Install::PerOs {
        linux: InstallStep::Apt("curl"),
        macos: InstallStep::Brew {
            formula: "curl",
            upgrade_if_present: false,
        },
    },
    hint: None,
    home_path_dirs: &[],
};

pub static DEP_GIT: Dep = Dep {
    name: "git",
    missing_label: Text::Static("git"),
    probe: Probe::Bin("git"),
    install: Install::PerOs {
        linux: InstallStep::Apt("git"),
        macos: InstallStep::Brew {
            formula: "git",
            upgrade_if_present: false,
        },
    },
    hint: None,
    home_path_dirs: &[],
};

pub static DEP_PKG_CONFIG: Dep = Dep {
    name: "pkg-config",
    missing_label: Text::Static("pkg-config"),
    probe: Probe::Bin("pkg-config"),
    install: Install::PerOs {
        linux: InstallStep::Apt("pkg-config"),
        macos: InstallStep::Brew {
            formula: "pkg-config",
            upgrade_if_present: false,
        },
    },
    hint: None,
    home_path_dirs: &[],
};

pub static DEP_CLANG: Dep = Dep {
    name: "clang",
    missing_label: Text::Static("cc / clang"),
    probe: Probe::Custom(probe_clang),
    install: Install::Custom(install_cc_and_clang),
    hint: Some(Text::Static(
        "sudo apt-get install -y build-essential clang (Linux) or xcode-select --install (macOS)",
    )),
    home_path_dirs: &[],
};

pub static DEP_RUSTUP: Dep = Dep {
    name: "rustup",
    missing_label: Text::Static("rustup"),
    probe: Probe::Runs {
        program: "rustup",
        args: &["--version"],
        prefix: None,
    },
    install: Install::Custom(install_rustup),
    hint: Some(Text::Static(
        "curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal",
    )),
    home_path_dirs: &[".cargo/bin"],
};

pub static DEP_CARGO: Dep = Dep {
    name: "cargo",
    missing_label: Text::Dynamic(|| format!("cargo {} (via rustup)", rust_version())),
    probe: Probe::ExactVersion {
        program: "cargo",
        args: &["--version"],
        expected: rust_version,
        ok_label: str::to_string,
    },
    install: Install::Common(InstallStep::Via("rustup")),
    hint: Some(Text::Static(
        "put $HOME/.cargo/bin ahead of system cargo on PATH (or run: just tools-core)",
    )),
    home_path_dirs: &[".cargo/bin"],
};

pub static DEP_RUST_TOOLCHAIN: Dep = Dep {
    name: "rust-toolchain",
    missing_label: Text::Dynamic(|| format!("rust {} toolchain", rust_version())),
    probe: Probe::Custom(probe_rust_toolchain),
    install: Install::Custom(install_rust_toolchain),
    hint: Some(Text::Dynamic(|| {
        format!("rustup toolchain install {}", rust_version())
    })),
    home_path_dirs: &[".cargo/bin"],
};

pub static DEP_CLIPPY: Dep = Dep {
    name: "clippy",
    missing_label: Text::Dynamic(|| format!("clippy {}", rust_version())),
    probe: Probe::Custom(|env| probe_rustup_component(env, "clippy")),
    install: Install::Custom(install_clippy),
    hint: Some(Text::Dynamic(|| {
        format!("rustup component add --toolchain {} clippy", rust_version())
    })),
    home_path_dirs: &[".cargo/bin"],
};

pub static DEP_RUSTFMT: Dep = Dep {
    name: "rustfmt",
    missing_label: Text::Dynamic(|| format!("rustfmt {}", rust_version())),
    probe: Probe::Custom(|env| probe_rustup_component(env, "rustfmt")),
    install: Install::Custom(install_rustfmt),
    hint: Some(Text::Dynamic(|| {
        format!(
            "rustup component add --toolchain {} rustfmt",
            rust_version()
        )
    })),
    home_path_dirs: &[".cargo/bin"],
};

pub static DEP_WASM_TARGET: Dep = Dep {
    name: "wasm32-target",
    missing_label: Text::Dynamic(|| format!("{WASM_TARGET} target")),
    probe: Probe::Custom(probe_wasm_target),
    install: Install::Custom(install_wasm_target),
    hint: Some(Text::Dynamic(|| {
        format!(
            "rustup target add --toolchain {} {WASM_TARGET}",
            rust_version()
        )
    })),
    home_path_dirs: &[],
};

pub static DEP_CARGO_NEAR: Dep = Dep {
    name: "cargo-near",
    missing_label: Text::Dynamic(|| format!("cargo-near {}", cargo_near_version())),
    probe: Probe::ExactVersion {
        program: "cargo",
        args: &["near", "--version"],
        expected: cargo_near_version,
        ok_label: |_| format!("cargo-near {}", cargo_near_version()),
    },
    install: Install::Common(InstallStep::RepoScript("scripts/install-cargo-near.sh")),
    hint: Some(Text::Static("scripts/install-cargo-near.sh")),
    home_path_dirs: &[".cargo/bin"],
};

pub static DEP_NEXTEST: Dep = Dep {
    name: "cargo-nextest",
    missing_label: Text::Dynamic(|| format!("cargo-nextest {NEXTEST_VERSION}")),
    probe: Probe::ExactVersion {
        program: "cargo",
        args: &["nextest", "--version"],
        expected: || NEXTEST_VERSION,
        ok_label: |_| format!("cargo-nextest {NEXTEST_VERSION}"),
    },
    install: Install::Custom(install_nextest),
    hint: Some(Text::Dynamic(|| {
        format!(
            "curl -LsSf https://get.nexte.st/{NEXTEST_VERSION}/linux | tar zxf - -C ~/.cargo/bin (linux-arm, mac for other platforms)"
        )
    })),
    home_path_dirs: &[".cargo/bin"],
};

pub static DEP_CARGO_DENY: Dep = Dep {
    name: "cargo-deny",
    missing_label: Text::Static("cargo-deny"),
    probe: Probe::Runs {
        program: "cargo-deny",
        args: &["--version"],
        prefix: None,
    },
    install: Install::Common(InstallStep::Cargo("cargo-deny")),
    hint: Some(Text::Static("cargo install cargo-deny --locked")),
    home_path_dirs: &[".cargo/bin"],
};

pub static DEP_JUST: Dep = Dep {
    name: "just",
    missing_label: Text::Static("just"),
    probe: Probe::Runs {
        program: "just",
        args: &["--version"],
        prefix: Some("just"),
    },
    install: Install::PerOs {
        linux: InstallStep::Cargo("just"),
        macos: InstallStep::Brew {
            formula: "just",
            upgrade_if_present: false,
        },
    },
    hint: Some(Text::Static(
        "curl --proto '=https' --tlsv1.2 -sSf https://just.systems/install.sh | bash -s -- --to ~/.cargo/bin",
    )),
    home_path_dirs: &[".cargo/bin"],
};

pub static DEP_ANVIL: Dep = Dep {
    name: "anvil",
    missing_label: Text::Dynamic(|| format!("anvil (foundry {FOUNDRY_VERSION})")),
    probe: Probe::ExactVersion {
        program: "anvil",
        args: &["--version"],
        expected: || FOUNDRY_VERSION,
        ok_label: |_| format!("anvil {FOUNDRY_VERSION}"),
    },
    install: Install::Custom(install_foundry),
    hint: Some(Text::Dynamic(|| {
        format!(
            "curl -L https://foundry.paradigm.xyz | bash && foundryup --install {FOUNDRY_VERSION}"
        )
    })),
    home_path_dirs: &[".foundry/bin"],
};

pub static DEP_DOCKER: Dep = Dep {
    name: "docker",
    missing_label: Text::Static("docker daemon"),
    probe: Probe::Custom(probe_docker),
    install: Install::Custom(install_docker),
    hint: Some(Text::Static(
        "run `just tools-core` to install Docker (Desktop on macOS, docker.io on Linux), then launch/start it",
    )),
    home_path_dirs: &[],
};

pub static DEP_NODE: Dep = Dep {
    name: "node",
    missing_label: Text::Dynamic(|| format!("node >= {MIN_NODE_VERSION}")),
    probe: Probe::Custom(probe_node),
    install: Install::PerOs {
        linux: InstallStep::Shell(NODE_LINUX_SHELL),
        macos: InstallStep::Brew {
            formula: "node",
            upgrade_if_present: true,
        },
    },
    hint: Some(Text::Dynamic(|| {
        format!(
            "install Node.js >= {MIN_NODE_VERSION} (https://nodejs.org/) or run: just tools-node"
        )
    })),
    home_path_dirs: &[],
};

pub static DEP_NPM: Dep = Dep {
    name: "npm",
    missing_label: Text::Static("npm (ships with node)"),
    probe: Probe::Runs {
        program: "npm",
        args: &["-v"],
        prefix: Some("npm"),
    },
    install: Install::PerOs {
        linux: InstallStep::Shell(NODE_LINUX_SHELL),
        macos: InstallStep::Brew {
            formula: "node",
            upgrade_if_present: true,
        },
    },
    hint: Some(Text::Static("run: just tools-midnight")),
    home_path_dirs: &[],
};

pub static DEP_COMPACT: Dep = Dep {
    name: "compact",
    missing_label: Text::Dynamic(|| {
        format!("compact launcher {COMPACT_LAUNCHER_VERSION} + compactc {COMPACTC_VERSION}")
    }),
    probe: Probe::ExactVersion {
        program: "compact",
        args: &["compile", "--version"],
        expected: || COMPACTC_VERSION,
        ok_label: |_| format!("compact (compactc {COMPACTC_VERSION})"),
    },
    install: Install::Custom(install_compact),
    hint: Some(Text::Static(
        "see .github/workflows/test-chain-midnight.yml (Linux x86_64 pins)",
    )),
    home_path_dirs: &[".local/bin", ".compact/bin"],
};

pub static DEP_SOLANA: Dep = Dep {
    name: "solana",
    missing_label: Text::Dynamic(|| format!("solana {SOLANA_VERSION}")),
    probe: Probe::ExactVersion {
        program: "solana",
        args: &["--version"],
        expected: || SOLANA_VERSION,
        ok_label: |line| {
            if line.starts_with("solana") {
                line.to_string()
            } else {
                format!("solana {line}")
            }
        },
    },
    install: Install::Custom(install_solana),
    hint: Some(Text::Dynamic(|| {
        format!(
            "sh -c \"$(curl -sSfL https://release.anza.xyz/v{SOLANA_VERSION}/install)\" (or run: just tools-solana)"
        )
    })),
    home_path_dirs: &[".local/share/solana/install/active_release/bin"],
};

pub static DEP_ANCHOR: Dep = Dep {
    name: "anchor",
    missing_label: Text::Dynamic(|| format!("anchor {ANCHOR_VERSION}")),
    probe: Probe::ExactVersion {
        program: "anchor",
        args: &["--version"],
        expected: || ANCHOR_VERSION,
        ok_label: |line| {
            if line.starts_with("anchor") {
                line.to_string()
            } else {
                format!("anchor {line}")
            }
        },
    },
    install: Install::Custom(install_anchor),
    hint: Some(Text::Dynamic(|| {
        format!(
            "cargo install --git https://github.com/solana-foundation/anchor --tag v{ANCHOR_VERSION} avm --locked && avm install {ANCHOR_VERSION} && avm use {ANCHOR_VERSION}"
        )
    })),
    home_path_dirs: &[".cargo/bin"],
};

pub static DEP_JAVA: Dep = Dep {
    name: "java",
    missing_label: Text::Dynamic(|| format!("java {JAVA_MAJOR} (temurin)")),
    probe: Probe::Custom(probe_java),
    install: Install::PerOs {
        linux: InstallStep::Note("install Temurin 21: https://adoptium.net/installation/linux/"),
        macos: InstallStep::BrewCask("temurin@21"),
    },
    hint: Some(Text::Dynamic(|| {
        format!(
            "brew install --cask temurin@{JAVA_MAJOR} (macOS) or https://adoptium.net/installation/linux/ (Linux)"
        )
    })),
    home_path_dirs: &[],
};

pub static DEP_DPM: Dep = Dep {
    name: "dpm",
    missing_label: Text::Dynamic(|| format!("dpm (Canton SDK {CANTON_SDK_VERSION})")),
    probe: Probe::Custom(probe_dpm),
    install: Install::Custom(install_dpm),
    hint: Some(Text::Dynamic(|| {
        format!(
            "curl -fsSL https://get.digitalasset.com/install/install.sh | sh && dpm install {CANTON_SDK_VERSION}"
        )
    })),
    home_path_dirs: &[".dpm/bin"],
};

pub static DEP_ACT: Dep = Dep {
    name: "act",
    missing_label: Text::Static("act"),
    probe: Probe::Runs {
        program: "act",
        args: &["--version"],
        prefix: Some("act"),
    },
    install: Install::PerOs {
        linux: InstallStep::Shell(
            "curl --proto '=https' --tlsv1.2 -sSf https://raw.githubusercontent.com/nektos/act/master/install.sh | sudo bash",
        ),
        macos: InstallStep::Brew {
            formula: "act",
            upgrade_if_present: false,
        },
    },
    hint: Some(Text::Static("run: just tools-act")),
    home_path_dirs: &[],
};

pub static CORE_DEPS: &[&Dep] = &[
    &DEP_CURL,
    &DEP_GIT,
    &DEP_PKG_CONFIG,
    &DEP_CLANG,
    &DEP_RUSTUP,
    &DEP_CARGO,
    &DEP_RUST_TOOLCHAIN,
    &DEP_CLIPPY,
    &DEP_RUSTFMT,
    &DEP_WASM_TARGET,
    &DEP_CARGO_NEAR,
    &DEP_NEXTEST,
    &DEP_CARGO_DENY,
    &DEP_JUST,
    &DEP_ANVIL,
    &DEP_DOCKER,
];

pub static NODE_DEPS: &[&Dep] = &[&DEP_NODE];

const MIDNIGHT_EXTRA_DEPS: &[&Dep] = &[&DEP_NPM, &DEP_COMPACT];

pub static SOLANA_DEPS: &[&Dep] = &[&DEP_SOLANA, &DEP_ANCHOR];

pub static CANTON_DEPS: &[&Dep] = &[&DEP_JAVA, &DEP_DPM];

pub static ACT_DEPS: &[&Dep] = &[&DEP_ACT];
