# Build optimization techniques

How deployment-binary optimization techniques work, how to apply them to
`mpc-node`, and how to evaluate whether one is worth adopting. This doc is
the technique catalogue; [release-profiles.md](release-profiles.md) states
which configuration the deployed image must build with today, and
[bench.md](bench.md) states the measurement-rigor rules (interleaved paired
A/B, pinned runners, statistical + practical significance, production
parity) that any evaluation here must follow. Where this doc and
`release-profiles.md` overlap, `release-profiles.md` is normative for what
ships.

## Cargo profiles and codegen flags

- `opt-level = 3` is the release ceiling; pin it explicitly in a deployment
  profile so a Cargo default change cannot silently weaken the image.
- `lto = "fat"` merges all crates into one optimization scope, enabling
  cross-crate inlining — the main lever for generic-heavy code such as the
  Cait-Sith protocol `poke` paths. `lto = "thin"` keeps most of that gain
  with parallel, cheaper linking. Choose fat for the shipped image; fall
  back to thin only if the link step outgrows the build runners (see
  `release-profiles.md` "Resource envelope").
- `codegen-units = 1` removes the default partitioning ceiling on inlining.
  It serializes codegen, so it belongs in deployment profiles only, never
  in the inner-loop (`dev`/`test`/`fixture`) profiles.
- `panic = "abort"` drops unwinding landing pads, but do not adopt it for
  `mpc-node` without revisiting the supervisors: the chain supervisor
  restarts a panicking chain with backoff (`stream/supervisor.rs`), the
  triple/presignature managers drop a panicking generator task and carry
  on (`utils::task::TaskMap`), the Midnight funding subscription
  resubscribes after a panicking attempt, and only core-task panics end
  the node (`cli/mod.rs`). `abort` collapses all of these to whole-node
  restarts — including crash loops when a deterministic input (a block, a
  malformed peer message panicking Cait-Sith generation) re-triggers the
  panic after every restart — and isolation measurements show no latency
  gain over `unwind` on the hot kernels. Pin `panic = "unwind"` in the
  deployment profile so the choice is explicit; never enable `abort` in
  profiles used to run tests in any case.
- `strip = "symbols"` removes the symbol table from the shipped binary
  (image size, pull time). It degrades symbolised backtraces to addresses;
  with `debug = 0` already removing debuginfo, that trade is accepted for
  the deployment image. Keep unstripped builds available locally for
  profiling.
- `incremental = false` is the release default; pin it in deployment
  profiles so it cannot drift.
- Per-package overrides (`[profile.dev.package.<crate>] opt-level = 3`,
  as already used for `curve25519-dalek`) are the tool for math-heavy
  dependencies in non-release profiles. Prefer scoping a deployment-only
  profile over raising the shared `release` profile: `fixture`/`cluster`
  inherit `release`, and the fast test loop must not pay deployment build
  costs.

For A/B experiments without editing manifests, profile settings can be
injected per build: `CARGO_PROFILE_RELEASE_LTO=fat`,
`CARGO_PROFILE_RELEASE_CODEGEN_UNITS=1`, `CARGO_PROFILE_RELEASE_PANIC=abort`,
`CARGO_PROFILE_RELEASE_STRIP=symbols`.

## `target-cpu` baselines

`target-cpu` selects the instruction-set baseline LLVM may emit. The
portable x86-64 levels:

| Level | Adds over previous | Earliest common CPUs |
|---|---|---|
| `x86-64` (v1) | SSE2 baseline | — |
| `x86-64-v2` | SSE4.2, POPCNT | Nehalem (2008) |
| `x86-64-v3` | AVX, AVX2, BMI1/2, F16C, FMA, LZCNT, MOVBE | Haswell / Zen (2013–2017) |
| `x86-64-v4` | AVX-512F/BW/CD/DQ/VL | Skylake-X / Ice Lake / Zen 4 (2016–2022, uneven fleet coverage) |

Rules:

- The builder is not the runtime. Images built in CI must never use
  `target-cpu=native`: it bakes the builder's newest extensions into the
  binary and a node without them dies with `SIGILL` at startup. `native`
  is only sound when builder and runtime are provably the same machine
  class.
- Pick the widest level every plausible deployment target satisfies
  (`x86-64-v3` for amd64 cloud fleets). Reject `x86-64-v4` until fleet
  coverage is established, regardless of local gains.
- Set the baseline where the deployment binary is built (the `Dockerfile`,
  `just build-pgo`/`build-prod`), never in `.cargo/config.toml`: a global
  setting makes dev machines pay for a deployment concern and can SIGILL
  on older hardware.
- Not every crate benefits compile-time: some (e.g. RustCrypto) select
  hardware paths by runtime CPUID detection, others by
  `cfg(target_feature = ...)`. Measure per kernel instead of assuming
  (see SHA-256 under "Crypto backends").
- arm64 keeps the generic baseline (NEON included) until deployment
  targets are pinned; do not copy the amd64 level logic across.

## Profile-guided optimization (PGO)

PGO feeds LLVM branch/layout statistics from a training run into the final
build (`-C profile-generate` → run → `llvm-profdata merge` →
`-C profile-use`). The required pipeline for the deployment image is stated
in `release-profiles.md`; technique guidance:

- The trainer must exercise production entry points, not synthetic
  stand-ins: protocol generation (`generate_triple_many`, presignatures),
  derived-key signing, checkpoint CBOR + digest, hashing. Functions the
  trainer never reaches get no profile and fall back to static heuristics.
- The trainer must run offline in the builder stage: in-process protocols
  via Cait-Sith's `run_protocol`, no network, Redis, or chain access, and
  a fixed iteration budget (tens of seconds) so image builds stay bounded.
- Build the trainer with the *same* profile and `target-cpu` as the final
  binary, or function hashes will mismatch and LLVM will discard counters.
- `llvm-profdata` ships in the `llvm-tools` rustup component, which the
  builder image must install explicitly.
- Expect per-function variance, including regressions from code-layout
  changes on individual kernels. Evaluate PGO per kernel (below), not by
  a single aggregate number, and keep the technique only if the protocol
  hot paths win in aggregate.
- PGO roughly doubles builder time (instrumented build + training + final
  build). That cost is paid on every image build; gating by build arg is
  the escape hatch if pipeline time becomes the binding constraint.

Linking the trainer (an example in the `mpc-node` crate) retains NEAR
contract host-function references from the library that the node binary
drops at link time; the example stubs those symbols (never called by
trainer paths). If that stub list becomes a maintenance burden, the
fallback is a trainer that does not link `mpc-node` at all, at the cost of
profiling only dependency code.

## Allocators and crypto backends

Evaluate both the same way: a variant bench binary differing in exactly
one choice, measured on allocation- and crypto-heavy kernels
(protocol generation, CBOR, hashing) under the deployment profile.

- Global allocator (`#[global_allocator]`): test candidates (mimalloc,
  jemalloc via `tikv-jemallocator`) behind a bench-crate feature first.
  Adoption bar is higher than a latency delta: memory retention under
  multi-day uptime is an L6 soak question (bench.md), and the node
  currently contains glibc arena growth with `MALLOC_ARENA_MAX=4` in the
  Dockerfile. Do not ship an allocator swap on micro-benchmarks alone.
- `sha2` backends: 0.11 selects at runtime by CPUID by default; the
  backend can be forced with `--cfg sha2_256_backend="x86-sha"` plus
  `-C target-feature=+sha,+sse4.1` (analogous cfg names exist for
  SHA-512/aarch64). Test the forced backend before concluding
  `target-cpu` does or does not unlock hardware hashing — and measure,
  because single-stream SHA-256 throughput may match the portable path
  on some CPUs.
- Linker choice (lld/mold) and `-C link-arg` ICF affect link time and
  binary layout, not codegen quality; treat them as builder ergonomics,
  not optimization techniques. BOLT is not used: the toolchain image
  ships no `llvm-bolt`.

## Evaluating a build change

Build-flag changes are measured, not argued. Protocol (consistent with
bench.md §4):

1. Standalone kernel crate pinned to the exact versions and features in
   `Cargo.lock` for the hot dependencies (`k256`, `curve25519-dalek`,
   `sha2`, `sha3`, `ciborium`, `cait-sith`), with one kernel per production
   hot path: secp256k1 mul/sign, Cait-Sith triple batch and presignature
   generation, CBOR round-trip, Keccak/SHA-256, allocation churn. Reuse
   the PGO trainer's workload where possible.
2. One clean build per configuration in separate target directories;
   configurations differ by exactly the flags under test (env
   `CARGO_PROFILE_*` overrides, `RUSTFLAGS`), including intermediate
   configurations for attribution (e.g. flag alone vs combined stack).
3. Correctness guardrail first: every kernel returns a checksum; outputs
   must be identical across configurations before latencies are compared.
4. Interleaved, order-rotated runs pinned with `taskset`, warmup excluded,
   at least 7 rounds; report median and minimum per-op latency. On shared
   VMs, sub-~3% deltas are noise.
5. Full-binary costs from clean builds (`/usr/bin/time -v`): build wall
   time, peak RSS, binary size. A technique that wins 5% but breaks the
   deploy-runner envelope is a reject or a pipeline change, not a merge.
6. Reject on any of: no significant gain on protocol kernels, a regression
   on a measured kernel without an accepted trade, portability risk
   (instruction baseline, allocator soak), or build cost without a
   corresponding latency win. Record rejections here when they close a
   recurring question (allocator swaps and forced SHA backends are the
   current examples).

## Alternatives considered

- **Encoding techniques in `release-profiles.md`**: rejected — that doc is
  deliberately the prescriptive record of what ships; technique rationale
  and evaluation protocol would bloat it and invite results tables to creep
  back in.
- **Encoding the evaluation protocol only in `bench.md`**: rejected —
  bench.md is the target harness design (most layers unimplemented) and
  this protocol is the interim method for build changes specifically; the
  two cross-link instead of merging.
