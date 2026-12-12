# Release profiles & deployment binary optimisation

The deployed `mpc-node` binary is built by the `Dockerfile` with `--profile prod`
(root `Cargo.toml`), not with the default `release` profile. This document states
the required deployment configuration and the rules around it.

## The `prod` profile

`[profile.prod]` (inherits `release`) must set:

| Setting | Value | Why |
|---|---|---|
| `opt-level` | `3` | Maximum optimisation; pinned explicitly so it cannot drift with Cargo defaults |
| `lto` | `fat` | Cross-crate inlining across all workspace crates and dependencies; the Cait-Sith `poke` paths are generic-heavy |
| `codegen-units` | `1` | Removes the partitioning ceiling on inlining |
| `panic` | `unwind` | Pinned explicitly. Supervisors rely on unwinding to restart single chains on panic (`stream/supervisor.rs`), drop single triple/presignature generator tasks (`utils::task::TaskMap`), and resubscribe the Midnight funding subscription; `abort` would collapse all of those to whole-node restarts (including crash loops when one peer's malformed message panics a generator task) for no measured gain. Do not switch to `abort` without revisiting those supervisors |
| `strip` | `symbols` | The symbol table must not ship in the image; `debug = 0` already removes debuginfo |
| `debug` | `0` | No debuginfo in the deployed binary |
| `incremental` | `false` | Pinned explicitly; incremental compilation must not leak into deployment builds |

### Scope rules

- `prod` is for the deployment binary only: the `Dockerfile` and `just build-prod`.
- Keep `release` as it is. Inner-loop builds (`just tf`, `just tc`, `just build
  test-node`) inherit `release` via the `fixture`/`cluster` profiles and must not
  pay the fat-LTO link cost on every test build.
- Do not run tests with `--profile prod`: they would only pay the fat-LTO link
  cost; test with the `release`-derived profiles (`fixture`/`cluster`).
- Leave `scripts/build-compat-binaries.sh` on `--release`: it builds the previous
  release tag in its own worktree, where the `prod` profile does not exist, and
  protocol compatibility does not depend on these flags.

## `target-cpu`

The `Dockerfile` build must pass the CPU baseline; dev machines must not get it
globally (no entry in `.cargo/config.toml`).

- amd64: `-C target-cpu=x86-64-v3` (AVX2, BMI1/2, FMA — every x86 server CPU
  since Haswell/Zen, 2013). Set it in the builder stage keyed on `TARGETARCH`.
  BuildKit (the default builder since Docker 23) fills the automatic platform
  args for every build, so a plain `docker build` on an amd64 host also
  produces a v3 binary — do not rely on a locally built image being
  portable-baseline. Only the legacy builder (`DOCKER_BUILDKIT=0`) leaves
  `TARGETARCH` empty and falls back to the generic baseline; arm64 builds
  likewise keep the generic baseline.
- Never use `target-cpu=native` in the image: the builder (a GitHub Actions
  runner) is not the runtime (a GCP node), so `native` can emit instructions the
  node lacks and the binary dies with `SIGILL` at startup.
- arm64: keep the generic baseline, which already includes NEON. Do not add an
  arm-specific `target-cpu` until deployment targets there are pinned down.
- Operator requirement that follows: amd64 nodes need a CPU with AVX2/BMI2
  (2013+; universal on GCP).

## Profile-guided optimisation

The Docker image build must apply PGO on top of `[profile.prod]`:

1. Install the `llvm-tools` rustup component in the builder (for `llvm-profdata`).
2. Build the trainer example instrumented:
   `cargo build --profile prod --package mpc-node --example pgo_trainer` with
   `-C profile-generate=<dir>` added to `RUSTFLAGS` (plus the `target-cpu` above).
3. Run `target/prod/examples/pgo_trainer`. It exercises the node's CPU-bound hot
   paths offline — Cait-Sith triple/presignature generation, derived-key
   signing, checkpoint CBOR plus digest, hashing, Ed25519 signing — with no
   network, Redis, or chain access, so it can run in the builder stage. The
   trainer binary is not shipped; only its counters are used.
4. Merge counters: `llvm-profdata merge -o merged.profdata <dir>/*.profraw`
   (binary at `$(rustc --print sysroot)/lib/rustlib/*/bin/llvm-profdata`).
5. Rebuild the node with `-C profile-use=<merged.profdata>` (plus the
   `target-cpu` above): `cargo build --profile prod --package mpc-node`.

Keep the trainer's workload representative of production hot paths as they
move; PGO spends its budget where the trainer spends time. Expect the builder
stage to take roughly twice a plain `--profile prod` build (instrumented
trainer build, training run, final build) — that cost is accepted for the
shipped binary. `just build-pgo` runs the same pipeline locally.

## Resource envelope

Fat LTO makes deployment builds slower and the link step heavier than a plain
`release` build. The deploy workflows run on standard `ubuntu-24.04` runners
(4 vCPU, 16 GB), so the `prod` link must fit that envelope. If a future
toolchain or dependency pushes it past what the runners can do, fall back to
`lto = "thin"` in `[profile.prod]` — an explicit, reviewed change — rather than
weakening the profile silently or dropping optimisation settings ad hoc.

## Deliberately not enabled

- **BOLT**: not used; the toolchain image ships no `llvm-bolt`, and post-link
  optimisation would need its own measurement pass.
- **A non-glibc global allocator** (jemalloc/mimalloc): the node uses glibc
  malloc with `MALLOC_ARENA_MAX=4` (see the `Dockerfile`). A different allocator
  changes memory retention under multi-day uptime and must wait for the L6 soak
  harness (bench.md) before adoption.
- **Hardware SHA-256 via `target-cpu`**: do not assume the baseline accelerates
  SHA-256. Enabling SHA-NI for checkpoint digests is a dependency-feature
  decision (`sha2`), tracked separately from this profile.
- **Global `x86-64-v3` for dev builds**: it would break older or non-standard
  dev machines and makes every local build pay for a deployment concern. It
  stays in the `Dockerfile` (and `just build-prod`) only.

## Reproducing the deployment binary

```sh
just build-prod          # --profile prod binary without PGO
just build-pgo           # exact image pipeline: trainer, merge, profile-use
ls -lh target/prod/mpc-node
```
