use std::env;
use std::ffi::OsString;
use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Os {
    Linux,
    Darwin,
    Unsupported(&'static str),
}

impl Os {
    pub fn detect() -> Self {
        match env::consts::OS {
            "linux" => Self::Linux,
            "macos" => Self::Darwin,
            other => Self::Unsupported(other),
        }
    }

    pub fn display_name(self) -> &'static str {
        match self {
            Self::Linux => "Linux",
            Self::Darwin => "Darwin",
            Self::Unsupported(other) => other,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Arch {
    X86_64,
    Aarch64,
    Other(&'static str),
}

impl Arch {
    pub fn detect() -> Self {
        match env::consts::ARCH {
            "x86_64" => Self::X86_64,
            "aarch64" => Self::Aarch64,
            other => Self::Other(other),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CmdOutput {
    pub success: bool,
    pub stdout: String,
    pub stderr: String,
}

impl CmdOutput {
    pub fn first_stdout_line(&self) -> Option<&str> {
        self.stdout.lines().map(str::trim).find(|l| !l.is_empty())
    }

    pub fn first_line_any(&self) -> Option<&str> {
        self.first_stdout_line()
            .or_else(|| self.stderr.lines().map(str::trim).find(|l| !l.is_empty()))
    }
}

/// Host abstraction so every dependency probe and installer can be unit-tested
/// deterministically without touching the host OS, package managers, or network.
pub trait Env {
    fn os(&self) -> Os;
    fn arch(&self) -> Arch;
    fn workspace_root(&self) -> &Path;
    fn home_dir(&self) -> Option<&Path>;
    fn env_var(&self, key: &str) -> Option<String>;
    fn have(&self, program: &str) -> bool;
    fn path_exists(&self, path: &Path) -> bool;
    fn is_on_caller_path(&self, dir: &Path) -> bool;
    fn extend_active_path(&mut self, dir: &Path);
    fn probe_cmd(&self, program: &str, args: &[&str]) -> Option<CmdOutput>;
    fn run_cmd(&mut self, program: &str, args: &[&str]) -> Result<(), String>;
    fn run_shell(&mut self, script: &str) -> Result<(), String>;
    fn apt_install(&mut self, pkg: &str) -> Result<(), String>;
    fn create_temp_dir(&mut self, prefix: &str) -> Result<PathBuf, String>;
    fn remove_dir_all(&mut self, path: &Path) -> Result<(), String>;
    fn verify_sha256(&self, file: &Path, expected_hex: &str) -> Result<(), String>;
    fn sleep(&self, duration: Duration);
}

pub struct RealEnv {
    os: Os,
    arch: Arch,
    workspace_root: PathBuf,
    home_dir: Option<PathBuf>,
    caller_path_entries: Vec<PathBuf>,
    active_path_entries: Vec<PathBuf>,
    apt_updated: bool,
}

impl RealEnv {
    #[expect(
        clippy::disallowed_methods,
        reason = "xtask is a zero-dependency dev tool that inspects HOME and PATH directly without clap"
    )]
    pub fn new() -> Self {
        let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let workspace_root = manifest_dir
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or(manifest_dir);
        let home_dir = env::var_os("HOME").map(PathBuf::from);
        let active_path_entries: Vec<PathBuf> = env::var_os("PATH")
            .map(|raw| env::split_paths(&raw).collect())
            .unwrap_or_default();
        let caller_path_entries: Vec<PathBuf> = env::var_os("XTASK_CALLER_PATH")
            .or_else(|| env::var_os("PATH"))
            .map(|raw| env::split_paths(&raw).collect())
            .unwrap_or_default();

        Self {
            os: Os::detect(),
            arch: Arch::detect(),
            workspace_root,
            home_dir,
            caller_path_entries,
            active_path_entries,
            apt_updated: false,
        }
    }

    fn active_path_os_string(&self) -> OsString {
        env::join_paths(&self.active_path_entries).unwrap_or_default()
    }

    /// Resolve `program` against `active_path_entries` rather than relying on
    /// `Command::new(program)`'s lookup against the parent process's `PATH`.
    fn resolve_program(&self, program: &str) -> Option<PathBuf> {
        let candidate = Path::new(program);
        if candidate.components().count() > 1 {
            return is_executable_file(candidate).then(|| candidate.to_path_buf());
        }
        self.active_path_entries
            .iter()
            .map(|dir| dir.join(program))
            .find(|full| is_executable_file(full))
    }
}

fn is_executable_file(path: &Path) -> bool {
    let Ok(meta) = fs::metadata(path) else {
        return false;
    };
    meta.is_file() && (meta.permissions().mode() & 0o111 != 0)
}

impl Env for RealEnv {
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

    #[expect(
        clippy::disallowed_methods,
        reason = "xtask is a zero-dependency dev tool that reads CI and SETUP_DEPS_* flags directly without clap"
    )]
    fn env_var(&self, key: &str) -> Option<String> {
        env::var(key).ok()
    }

    fn have(&self, program: &str) -> bool {
        self.resolve_program(program).is_some()
    }

    fn path_exists(&self, path: &Path) -> bool {
        path.exists()
    }

    fn is_on_caller_path(&self, dir: &Path) -> bool {
        self.caller_path_entries.iter().any(|entry| entry == dir)
    }

    fn extend_active_path(&mut self, dir: &Path) {
        if !self.active_path_entries.iter().any(|entry| entry == dir) {
            self.active_path_entries.insert(0, dir.to_path_buf());
        }
    }

    fn probe_cmd(&self, program: &str, args: &[&str]) -> Option<CmdOutput> {
        let resolved = self.resolve_program(program)?;
        let output = Command::new(resolved)
            .args(args)
            .current_dir(&self.workspace_root)
            .env("PATH", self.active_path_os_string())
            .stdin(Stdio::null())
            .output()
            .ok()?;
        Some(CmdOutput {
            success: output.status.success(),
            stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
        })
    }

    fn run_cmd(&mut self, program: &str, args: &[&str]) -> Result<(), String> {
        let resolved = self
            .resolve_program(program)
            .ok_or_else(|| format!("command not found: {program}"))?;
        let status = Command::new(resolved)
            .args(args)
            .current_dir(&self.workspace_root)
            .env("PATH", self.active_path_os_string())
            .status()
            .map_err(|err| format!("failed to spawn {program}: {err}"))?;
        if !status.success() {
            return Err(format!("{program} exited with {status}"));
        }
        Ok(())
    }

    fn run_shell(&mut self, script: &str) -> Result<(), String> {
        let sh = self
            .resolve_program("sh")
            .unwrap_or_else(|| PathBuf::from("/bin/sh"));
        let status = Command::new(sh)
            .args(["-e", "-c", script])
            .current_dir(&self.workspace_root)
            .env("PATH", self.active_path_os_string())
            .status()
            .map_err(|err| format!("failed to run shell command: {err}"))?;
        if !status.success() {
            return Err(format!("shell command exited with {status}"));
        }
        Ok(())
    }

    fn apt_install(&mut self, pkg: &str) -> Result<(), String> {
        if !self.apt_updated {
            self.run_cmd("sudo", &["apt-get", "update"])?;
            self.apt_updated = true;
        }
        self.run_cmd("sudo", &["apt-get", "install", "-y", pkg])
    }

    fn create_temp_dir(&mut self, prefix: &str) -> Result<PathBuf, String> {
        let base = env::temp_dir();
        let pid = std::process::id();
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        for attempt in 0..100u32 {
            let candidate = base.join(format!("{prefix}-{pid}-{nanos}-{attempt}"));
            match fs::create_dir(&candidate) {
                Ok(()) => return Ok(candidate),
                Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(err) => {
                    return Err(format!(
                        "failed to create temporary directory {}: {err}",
                        candidate.display()
                    ));
                }
            }
        }
        Err("exhausted retries creating unique temporary directory".into())
    }

    fn remove_dir_all(&mut self, path: &Path) -> Result<(), String> {
        fs::remove_dir_all(path)
            .map_err(|err| format!("failed to remove {}: {err}", path.display()))
    }

    fn verify_sha256(&self, file: &Path, expected_hex: &str) -> Result<(), String> {
        let file_str = file
            .to_str()
            .ok_or_else(|| format!("non-UTF-8 download path: {}", file.display()))?;
        let output = if self.have("sha256sum") {
            self.probe_cmd("sha256sum", &[file_str])
        } else if self.have("shasum") {
            self.probe_cmd("shasum", &["-a", "256", file_str])
        } else {
            return Err("neither sha256sum nor shasum found to verify download".into());
        };
        let Some(out) = output.filter(|o| o.success) else {
            return Err(format!("failed to compute SHA-256 for {}", file.display()));
        };
        let Some(actual) = out.stdout.split_whitespace().next() else {
            return Err(format!(
                "empty SHA-256 output while checking {}",
                file.display()
            ));
        };
        if !actual.eq_ignore_ascii_case(expected_hex) {
            return Err(format!(
                "SHA-256 mismatch for {}: expected {expected_hex}, got {actual}",
                file.display()
            ));
        }
        Ok(())
    }

    fn sleep(&self, duration: Duration) {
        thread::sleep(duration);
    }
}
