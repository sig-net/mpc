use crate::deps::{Dep, Install, InstallOutcome, InstallStep, REDIS_IMAGE, Scope, Verdict};
use crate::env::{Env, Os};
use std::io::Write;
use std::path::PathBuf;

pub const EXIT_OK: u8 = 0;
pub const EXIT_MISSING: u8 = 1;
pub const EXIT_USAGE: u8 = 2;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    Check,
    Install,
}

impl Action {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "check" | "--check" => Some(Self::Check),
            "install" | "--install" => Some(Self::Install),
            _ => None,
        }
    }
}

pub fn parse_scopes(raw_scopes: &[&str]) -> Result<Vec<Scope>, String> {
    if raw_scopes.is_empty() {
        return Ok(vec![Scope::Core]);
    }
    let mut scopes = Vec::with_capacity(raw_scopes.len());
    for raw in raw_scopes {
        let scope = Scope::parse(raw)?;
        if !scopes.contains(&scope) {
            scopes.push(scope);
        }
    }
    Ok(scopes)
}

pub fn resolve_deps(scopes: &[Scope]) -> Vec<&'static Dep> {
    let mut resolved = Vec::new();
    for &scope in scopes {
        scope.collect_deps(&mut resolved);
    }
    resolved
}

fn scopes_label(scopes: &[Scope]) -> String {
    scopes
        .iter()
        .map(|s| s.label())
        .collect::<Vec<_>>()
        .join("+")
}

pub fn run(env: &mut dyn Env, args: &[&str], out: &mut dyn Write, err: &mut dyn Write) -> u8 {
    let Some((&first, rest)) = args.split_first() else {
        print_usage(err);
        return EXIT_USAGE;
    };
    let Some(action) = Action::parse(first) else {
        print_usage(err);
        return EXIT_USAGE;
    };
    let scopes = match parse_scopes(rest) {
        Ok(scopes) => scopes,
        Err(msg) => {
            let _ = writeln!(err, "{msg}");
            return EXIT_USAGE;
        }
    };

    match action {
        Action::Check => run_check(env, &scopes, out, err),
        Action::Install => run_install(env, &scopes, out, err),
    }
}

pub fn print_usage(err: &mut dyn Write) {
    let _ = writeln!(
        err,
        "usage: cargo xtask <check|install> [core|node|midnight|solana|canton|act|all]..."
    );
}

pub fn run_check(env: &dyn Env, scopes: &[Scope], out: &mut dyn Write, err: &mut dyn Write) -> u8 {
    let quiet_header = scopes == [Scope::Node];
    if !quiet_header {
        let _ = writeln!(
            out,
            "checking {} dependencies on {}...",
            scopes_label(scopes),
            env.os().display_name()
        );
    }

    let deps = resolve_deps(scopes);
    let failures = report_probes(env, &deps, out);
    if failures > 0 {
        let _ = writeln!(err, "{failures} missing requirement(s)");
        return EXIT_MISSING;
    }
    if !quiet_header {
        let _ = writeln!(out, "all requirements met");
    }
    EXIT_OK
}

pub fn run_install(
    env: &mut dyn Env,
    scopes: &[Scope],
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> u8 {
    if env.env_var("SETUP_DEPS_SKIP").as_deref() == Some("1") {
        let _ = writeln!(out, "skipping dependency install (SETUP_DEPS_SKIP=1)");
        return EXIT_OK;
    }
    let force = env.env_var("SETUP_DEPS_FORCE").as_deref() == Some("1");
    let on_ci = env.env_var("GITHUB_ACTIONS").as_deref() == Some("true")
        || env.env_var("CI").as_deref() == Some("true");
    if !force && on_ci {
        let _ = writeln!(
            out,
            "skipping dependency install (CI detected; SETUP_DEPS_FORCE=1 to override)"
        );
        return EXIT_OK;
    }

    if let Os::Unsupported(other) = env.os() {
        let _ = writeln!(err, "unsupported OS: {other} (Linux/macOS only)");
        return EXIT_MISSING;
    }

    let deps = resolve_deps(scopes);
    let mut missing_caller_paths: Vec<String> = Vec::new();
    sync_candidate_paths(env, &deps, &mut missing_caller_paths);

    for dep in &deps {
        if matches!(dep.evaluate(env), Verdict::Ok(_)) {
            continue;
        }
        match execute_install(env, dep) {
            Ok(InstallOutcome::Applied) => {}
            Ok(InstallOutcome::Note(note)) => {
                let _ = writeln!(out, "note - {note}");
            }
            Err(install_err) => {
                let _ = writeln!(err, "failed to install {}: {install_err}", dep.name);
                return EXIT_MISSING;
            }
        }
        sync_candidate_paths(env, &[dep], &mut missing_caller_paths);
    }

    let _ = writeln!(out, "install pass done, re-checking...");
    let failures = report_probes(env, &deps, out);
    if !missing_caller_paths.is_empty() {
        let joined = missing_caller_paths.join(":");
        let _ = writeln!(out, "  fix: export PATH=\"{joined}:$PATH\"");
    }
    if failures > 0 {
        let _ = writeln!(err, "{failures} missing requirement(s) remain");
        return EXIT_MISSING;
    }
    let _ = writeln!(out, "all requirements met");
    EXIT_OK
}

fn sync_candidate_paths(env: &mut dyn Env, deps: &[&Dep], missing_caller_paths: &mut Vec<String>) {
    let Some(home) = env.home_dir().map(PathBuf::from) else {
        return;
    };
    for dep in deps {
        for rel in dep.home_path_dirs {
            let dir = home.join(rel);
            if !env.path_exists(&dir) {
                continue;
            }
            env.extend_active_path(&dir);
            if !env.is_on_caller_path(&dir) {
                let expr = format!("$HOME/{rel}");
                if !missing_caller_paths.contains(&expr) {
                    missing_caller_paths.push(expr);
                }
            }
        }
    }
}

fn execute_install(env: &mut dyn Env, dep: &Dep) -> Result<InstallOutcome, String> {
    match dep.install {
        Install::Common(step) => execute_step(env, step),
        Install::PerOs { linux, macos } => match env.os() {
            Os::Linux => execute_step(env, linux),
            Os::Darwin => execute_step(env, macos),
            Os::Unsupported(other) => Err(format!("unsupported OS: {other}")),
        },
        Install::Custom(func) => func(env),
    }
}

fn execute_step(env: &mut dyn Env, step: InstallStep) -> Result<InstallOutcome, String> {
    match step {
        InstallStep::Brew {
            formula,
            upgrade_if_present,
        } => {
            if !env.have("brew") {
                return Err(format!(
                    "homebrew is required to install {formula} on macOS (https://brew.sh)"
                ));
            }
            let upgrade = upgrade_if_present
                && env
                    .probe_cmd("brew", &["list", "--formula", formula])
                    .is_some_and(|out| out.success);
            let subcmd = if upgrade { "upgrade" } else { "install" };
            env.run_cmd("brew", &[subcmd, formula])?;
            Ok(InstallOutcome::Applied)
        }
        InstallStep::BrewCask(cask) => {
            if !env.have("brew") {
                return Err(format!(
                    "homebrew is required to install {cask} on macOS (https://brew.sh)"
                ));
            }
            env.run_cmd("brew", &["install", "--cask", cask])?;
            Ok(InstallOutcome::Applied)
        }
        InstallStep::Apt(pkg) => {
            env.apt_install(pkg)?;
            Ok(InstallOutcome::Applied)
        }
        InstallStep::Cargo(crate_name) => {
            if !env.have("cargo") {
                return Err(format!(
                    "cargo is required to install {crate_name} (run `just tools-core` first)"
                ));
            }
            env.run_cmd("cargo", &["install", crate_name, "--locked"])?;
            Ok(InstallOutcome::Applied)
        }
        InstallStep::RepoScript(rel_path) => {
            let script_path = env.workspace_root().join(rel_path);
            let script_str = script_path
                .to_str()
                .ok_or_else(|| format!("non-UTF-8 script path: {}", script_path.display()))?;
            env.run_cmd("sh", &[script_str])?;
            Ok(InstallOutcome::Applied)
        }
        InstallStep::Shell(script) => {
            crate::deps::ensure_curl_if_linux(env)?;
            env.run_shell(script)?;
            Ok(InstallOutcome::Applied)
        }
        InstallStep::Via(_) => Ok(InstallOutcome::Applied),
        InstallStep::Note(msg) => Ok(InstallOutcome::Note(msg.to_string())),
    }
}

fn report_probes(env: &dyn Env, deps: &[&Dep], out: &mut dyn Write) -> usize {
    let mut failures = 0;
    for dep in deps {
        match dep.evaluate(env) {
            Verdict::Ok(detail) => {
                let _ = writeln!(out, "ok - {detail}");
                if dep.name == "docker" {
                    report_redis_image(env, out);
                }
            }
            Verdict::Missing => {
                failures += 1;
                let _ = writeln!(out, "missing - {}", dep.missing_label.get());
                if let Some(hint) = dep.hint {
                    let _ = writeln!(out, "  fix: {}", hint.get());
                }
            }
            Verdict::TooOld { found, min } => {
                failures += 1;
                let _ = writeln!(out, "missing - {} >= {min} (found {found})", dep.name);
                if let Some(hint) = dep.hint {
                    let _ = writeln!(out, "  fix: {}", hint.get());
                }
            }
            Verdict::VersionMismatch { found, expected } => {
                failures += 1;
                let _ = writeln!(out, "missing - {} {expected} (found {found})", dep.name);
                if let Some(hint) = dep.hint {
                    let _ = writeln!(out, "  fix: {}", hint.get());
                }
            }
        }
    }
    failures
}

fn report_redis_image(env: &dyn Env, out: &mut dyn Write) {
    let cached = env
        .probe_cmd("docker", &["image", "inspect", REDIS_IMAGE])
        .is_some_and(|res| res.success);
    if cached {
        let _ = writeln!(out, "ok - {REDIS_IMAGE} image");
    } else {
        let _ = writeln!(
            out,
            "note - {REDIS_IMAGE} image not cached; testcontainers pulls it on first run"
        );
    }
}
