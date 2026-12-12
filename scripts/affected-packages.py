#!/usr/bin/env python3
"""Compute the affected workspace packages and CI suite gates for a diff.

Used by the `changes` jobs in the CI workflows to run only what a PR can
affect (fast lane). Merge-queue runs bypass these gates entirely, so the
full suites still gate every merge; a wrong gate here costs time, not
correctness. Any failure falls back to ALL (full workspace), never to NONE.

Outputs key=value lines (append directly to $GITHUB_OUTPUT):
  packages     ALL | NONE | comma-separated closure (direct + dependents)
  unit_args    cargo-nextest package args for the unit lane
  clippy_args  cargo-clippy package args for the lint lane
  doc_args     cargo-test package args for the doctest lane
  node         true if mpc-node is in the closure (test-feature lane)
  deps         true if dependency-defining files changed (cache save policy)
  midnight     true if the Midnight real-stack suite is relevant
  contract     true if contract migration tests are relevant
  compat       true if the prod-compatibility suite is relevant
  cluster      true if cluster integration tests are relevant
  fixture      true if fixture (in-process MPC) tests are relevant

Modes:
  --base REF        diff REF..HEAD (two-tree, works on shallow checkouts)
  --files-from PATH read the changed-file list from PATH ('-' = stdin)
  --paths-only      skip cargo metadata; path-prefix gates only
  --all             emit the ALL/full outputs without reading a diff
  --strict          raise instead of falling back to ALL on error
"""

import argparse
import json
import subprocess
import sys

# Files whose change can affect anything: full workspace, every gate on.
SHARED_ALL = {
    "Cargo.lock",
    "Cargo.toml",
    "rust-toolchain",
    "rust-toolchain.toml",
    "clippy.toml",
    "rustfmt.toml",
    "justfile",
}

# Workflow file -> gates it alone switches on (self-tests its own suite
# without forcing the full workspace package selection).
WORKFLOW_GATES = {
    ".github/workflows/test-unit.yml": "ALL",
    ".github/workflows/test-integration.yml": ("fixture", "cluster"),
    ".github/workflows/test-chain-midnight.yml": ("midnight",),
    ".github/workflows/test-prod-compatibility.yml": ("compat",),
}

MIDNIGHT_PREFIXES = (
    "chain-signatures/chain-midnight/",
    "chain-signatures/midnight-devtools/",
    "chain-signatures/midnight-respond-codec/",
    "chain-signatures/compact-hashing/",
    "chain-signatures/node/src/cli/args/midnight.rs",
    "integration-tests/src/midnight.rs",
    "integration-tests/tests/cases/midnight_stream.rs",
)
CONTRACT_PREFIXES = ("chain-signatures/contract/",)
COMPAT_PREFIXES = (
    "chain-signatures/node/",
    "chain-signatures/contract/",
    "chain-signatures/primitives/",
    "chain-signatures/crypto/",
    "chain-signatures/keys/",
    "signet-crypto/",
    "signet-primitives/",
    "integration-tests/tests/cases/compat.rs",
    "scripts/test-prod-compat.sh",
    "scripts/build-compat-binaries.sh",
)
FIXTURE_PREFIXES = (
    "chain-signatures/node/",
    "chain-signatures/crypto/",
    "chain-signatures/keys/",
    "chain-signatures/primitives/",
    "chain-signatures/chain-integration-core/",
    "signet-crypto/",
    "signet-primitives/",
    "integration-tests/src/mpc_fixture/",
    "integration-tests/tests/cases/mpc.rs",
    "integration-tests/tests/cases/mpc_with_stream.rs",
    "integration-tests/tests/cases/state_sync.rs",
    "integration-tests/tests/cases/checkpoint.rs",
)

MIDNIGHT_PACKAGES = {"mpc-chain-midnight", "mpc-midnight-respond-codec", "mpc-compact-hashing"}
COMPAT_PACKAGES = {
    "mpc-node", "mpc-contract", "mpc-primitives", "mpc-crypto",
    "mpc-keys", "signet-crypto", "signet-primitives",
}
FIXTURE_PACKAGES = {
    "mpc-node", "mpc-crypto", "mpc-keys", "mpc-primitives",
    "mpc-chain-integration-core", "signet-crypto", "signet-primitives",
}

FLAGS = ("midnight", "contract", "compat", "cluster", "fixture")


def emit(packages, deps, flags, node=False):
    if packages == "ALL":
        unit_args = "--workspace --exclude integration-tests --no-tests=warn"
        clippy_args = "--workspace"
        doc_args = "--workspace --exclude integration-tests"
        node = True
    elif packages == "NONE":
        unit_args = ""
        clippy_args = ""
        doc_args = ""
    else:
        pkgs = packages.split(",") if packages else []
        unit_pkgs = [p for p in pkgs if p != "integration-tests"]
        unit_args = (
            " ".join(f"-p {p}" for p in unit_pkgs) + " --no-tests=warn"
            if unit_pkgs else ""
        )
        clippy_args = " ".join(f"-p {p}" for p in pkgs)
        doc_args = " ".join(f"-p {p}" for p in unit_pkgs)
    out = {
        "packages": packages,
        "unit_args": unit_args,
        "clippy_args": clippy_args,
        "doc_args": doc_args,
        "node": "true" if node else "false",
        "deps": "true" if deps else "false",
    }
    for f in FLAGS:
        out[f] = "true" if flags.get(f) else "false"
    for k, v in out.items():
        print(f"{k}={v}")
    return out


def emit_all(deps=True):
    return emit("ALL", deps, {f: True for f in FLAGS}, node=True)


def is_deps_change(files):
    for f in files:
        base = f.rsplit("/", 1)[-1]
        if (
            base in ("Cargo.toml", "Cargo.lock")
            or base.startswith("rust-toolchain")
            or f.startswith(".cargo/")
            or f.startswith(".github/workflows/")
        ):
            return True
    return False


def path_flags(files):
    flags = {f: False for f in FLAGS}
    for f in files:
        if f in SHARED_ALL or f.startswith((".cargo/", "scripts/")):
            return {k: True for k in FLAGS}, True
        if f in WORKFLOW_GATES:
            gate = WORKFLOW_GATES[f]
            if gate == "ALL":
                return {k: True for k in FLAGS}, True
            for g in gate:
                flags[g] = True
        if f.startswith(MIDNIGHT_PREFIXES):
            flags["midnight"] = True
        if f.startswith(CONTRACT_PREFIXES):
            flags["contract"] = True
        if f.startswith(COMPAT_PREFIXES):
            flags["compat"] = True
        if f.startswith(FIXTURE_PREFIXES):
            flags["fixture"] = True
        if f.endswith(".rs") and f.startswith(
            ("chain-signatures/", "signet-", "integration-tests/")
        ):
            flags["cluster"] = True
    return flags, False


def load_workspace():
    raw = subprocess.run(
        ["cargo", "metadata", "--format-version", "1"],
        capture_output=True, text=True, check=True,
    ).stdout
    meta = json.loads(raw)
    members = set(meta["workspace_members"])
    packages = []  # (name, manifest_dir)
    deps = {}  # name -> set of workspace dependency names
    names = set()
    for p in meta["packages"]:
        if p["id"] not in members:
            continue
        names.add(p["name"])
        packages.append((p["name"], p["manifest_path"].rsplit("/", 1)[0]))
    for p in meta["packages"]:
        if p["id"] not in members:
            continue
        deps[p["name"]] = {
            d["name"] for d in p["dependencies"] if d["name"] in names
        }
    # Reverse edges: dependents[x] = packages that depend on x.
    dependents = {n: set() for n in names}
    for name, ds in deps.items():
        for d in ds:
            dependents[d].add(name)
    return packages, dependents


def compute(files, paths_only=False):
    deps = is_deps_change(files)
    flags, shared_all = path_flags(files)
    if shared_all:
        return emit_all(deps=deps)
    if paths_only:
        # No package selection requested; gates come from paths alone.
        return emit("ALL", deps, flags, node=True)

    packages, dependents = load_workspace()
    # Longest manifest-dir prefix wins (nested crates).
    packages.sort(key=lambda kv: len(kv[1]), reverse=True)
    import os
    top = subprocess.run(
        ["git", "rev-parse", "--show-toplevel"],
        capture_output=True, text=True,
    ).stdout.strip()
    root = top or os.getcwd()
    direct = set()
    for f in files:
        for name, manifest_dir in packages:
            rel = os.path.relpath(manifest_dir, root)
            if f == rel or f.startswith(rel.rstrip("/") + "/"):
                direct.add(name)
                break
    # Closure: direct packages plus everything that (transitively)
    # depends on them, so dependents' tests and lint still run.
    closure = set(direct)
    stack = list(direct)
    while stack:
        cur = stack.pop()
        for dep in dependents.get(cur, set()):
            if dep not in closure:
                closure.add(dep)
                stack.append(dep)

    if direct & MIDNIGHT_PACKAGES:
        flags["midnight"] = True
    if "mpc-contract" in direct:
        flags["contract"] = True
    if direct & COMPAT_PACKAGES:
        flags["compat"] = True
    if direct & FIXTURE_PACKAGES:
        flags["fixture"] = True
    if direct:
        flags["cluster"] = True

    if not closure:
        return emit("NONE", deps, flags)
    return emit(",".join(sorted(closure)), deps, flags, node="mpc-node" in closure)


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--base", help="diff base ref (two-tree) instead of a file list")
    ap.add_argument("--files-from", help="read changed files from this path ('-' = stdin)")
    ap.add_argument("--paths-only", action="store_true", help="path-prefix gates, no cargo metadata")
    ap.add_argument("--all", action="store_true", help="force full-workspace outputs")
    ap.add_argument("--strict", action="store_true", help="raise on error instead of ALL fallback")
    args = ap.parse_args()

    try:
        if args.all:
            emit_all()
            return
        if args.files_from:
            text = sys.stdin.read() if args.files_from == "-" else open(args.files_from).read()
            files = [ln.strip() for ln in text.splitlines() if ln.strip()]
        elif args.base:
            out = subprocess.run(
                ["git", "diff", "--name-only", args.base, "HEAD"],
                capture_output=True, text=True, check=True,
            ).stdout
            files = [ln.strip() for ln in out.splitlines() if ln.strip()]
        else:
            ap.error("--base, --files-from, or --all is required")
        compute(files, paths_only=args.paths_only)
    except Exception as exc:  # fail safe: full CI, never an empty selection
        if args.strict:
            raise
        print(f"affected-packages: fallback to ALL ({exc})", file=sys.stderr)
        emit_all()


if __name__ == "__main__":
    main()
