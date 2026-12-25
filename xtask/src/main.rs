//! Developer dependency checks and installers (`cargo xtask <check|install> [scope...]`).
//!
//! `xtask` is a root workspace member so workspace formatting, Clippy, unit tests, and
//! dependency audits cover it automatically; on a cold Cargo cache, the first invocation
//! resolves the workspace manifest graph.

#![forbid(unsafe_code)]

mod deps;
mod env;
mod runner;

#[cfg(test)]
mod tests;

use env::RealEnv;
use std::io;
use std::process::ExitCode;

fn main() -> ExitCode {
    let raw_args: Vec<String> = std::env::args().skip(1).collect();
    let arg_refs: Vec<&str> = raw_args.iter().map(String::as_str).collect();
    let mut env = RealEnv::new();
    let mut stdout = io::stdout();
    let mut stderr = io::stderr();
    let code = runner::run(&mut env, &arg_refs, &mut stdout, &mut stderr);
    ExitCode::from(code)
}
