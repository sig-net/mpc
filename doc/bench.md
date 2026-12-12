# Benchmarking & Behavioral Tracking Design

This document defines the target design and operating logistics for benchmarking, performance regression detection, and behavioral tracking across `sig-net/mpc`. It covers the storage tier (`redis-bench`), protocol/runtime execution, P2P mesh transport, ingress/backlog scaling, chain egress/proving, memory ceilings, CI/CD comparison pipelines, production calibration, and optional bounded LLM-assisted triage.

> **Implementation status:** Only a subset of this design exists in the repository today ([`integration-tests/src/redis_harness/`](../integration-tests/src/redis_harness/), legacy `criterion` benches in [`integration-tests/benches/`](../integration-tests/benches/), and per-chain `--features bench` helpers). Everything else—the unified `bench-core` schema, deterministic micro-layer, remaining scenario harnesses, CI comparison workflow, persistent baseline store, workload profiles, soak gates, and optional LLM workflows—is **proposed target design**. See [Section 1](#1-current-state-vs-gaps) for the exact split.

## TL;DR

In an MPC signing network, production outages and tail-latency cliffs rarely stem from a single slow function; they happen at **queueing knees, $t$-of-$n$ straggler amplification, Redis single-threaded head-of-line stalls, Tokio worker starvation, allocator fragmentation, and RPC rate-limit walls**. Relying on isolated microbenchmarks or noisy single-run PR wall-clock comparisons misses these cliffs or floods maintainers with false alarms.

The target system rests on six principles:

1. **Multi-layer coverage aligned to production failure modes:** Seven complementary layers—from deterministic instruction-count micro-kernels up to multi-hour release soak tests—cover the full path from chain event ingestion to response settlement.
2. **Unified harness core & schema:** Every scenario harness shares one `bench-core` contract (workload profiles, open-loop pacing, synchronized `StartingGate`, HDR/raw sample export, runtime/memory probes, and SLA budget assertions).
3. **Noise-isolated measurement:** Shared cloud CI runners execute **deterministic** gates (instruction counts, heap allocations, retained RSS bounds, message-drop counts, RPC compute units) and paired A/B checks; **pinned bare-metal perf runners** own canonical wall-clock and tail-latency baselines.
4. **Longitudinal baseline storage, not ephemeral caches:** Results flow into an append-only time-series store indexed by commit, runner, and workload profile—catching slow multi-PR regressions ("death by a thousand +2% cuts") that per-PR thresholds miss and avoiding `actions/cache` eviction.
5. **Production telemetry calibration:** Live Prometheus metrics (`multichain_*`), GCP logs, and postmortem findings continuously update versioned `dev`/`testnet`/`mainnet` benchmark profiles, and every P0/P1 performance incident becomes a permanent scenario.
6. **Deterministic gates with optional LLM triage co-pilots:** Pure statistics (Mann-Whitney U / confidence intervals + practical delta thresholds) decide pass/fail and alerts; LLMs can optionally be wired in to correlate significant shifts with diffs/profiles, summarize release drift, translate incidents into scenarios, and review benchmark PR quality.

## Section Map

1. [Current State vs. Gaps](#1-current-state-vs-gaps)
2. [Critical Code Surface & Production Failure Modes](#2-critical-code-surface--production-failure-modes)
3. [Target 7-Layer Harness Architecture](#3-target-7-layer-harness-architecture)
4. [Measurement Rigor & Anti-Goodhart Rules](#4-measurement-rigor--anti-goodhart-rules)
5. [CI/CD Logistics, Baseline Governance & Release Gates](#5-cicd-logistics-baseline-governance--release-gates)
6. [Production Calibration & Incident Feedback Loop](#6-production-calibration--incident-feedback-loop)
7. [LLM Integration Architecture & Guardrails (Optional)](#7-llm-integration-architecture--guardrails-optional)
8. [Alternatives Considered](#8-alternatives-considered)

---

## 1. Current State vs. Gaps

| Layer / Component | Status in Repository (`develop`) | Target Design & Key Gaps |
|---|---|---|
| **Storage (`redis-bench`)** | **Implemented:** [`redis_bench.rs`](../integration-tests/src/bin/redis_bench.rs) + [`redis_harness/`](../integration-tests/src/redis_harness/) with 16 `BenchScenario` cases, `LatencySummary`, Redis `SLOWLOG`, `INFO memory`, JSON/CSV export, `just bench-redis`. | Unify onto `bench-core`; add `--warmup`, hypothesis tests / confidence intervals across repeats, CI delta workflow, and persistent baseline history. |
| **Cluster & Legacy `criterion`** | **Implemented:** [`integration-tests/benches/sign.rs`](../integration-tests/benches/sign.rs), [`store.rs`](../integration-tests/benches/store.rs), [`bench.sh`](../bench.sh), `#[cfg(feature = "bench")]` exact `Histogram` vectors in [`metrics/mod.rs`](../chain-signatures/node/src/metrics/mod.rs). | Boots full Docker/`ClusterSpawner` (now in the `mpc-stack` crate) stacks; slow and noisy for CI; `Histogram::exact` takes a `Mutex<Vec<f64>>` on every observation under `--features bench`. |
| **Chain Catchup & Proving** | **Implemented (manual):** [`chain-ethereum/src/bench.rs`](../chain-signatures/chain-ethereum/src/bench.rs) and [`chain-solana/src/bench.rs`](../chain-signatures/chain-solana/src/bench.rs) export RPC/timing counters (`rpc_inc`, `add_process_time`, etc.), exercised by runnable examples ([`chain-ethereum/examples/bench_catchup.rs`](../chain-signatures/chain-ethereum/examples/bench_catchup.rs), [`examples/bench_watchers.rs`](../chain-signatures/chain-ethereum/examples/bench_watchers.rs), [`chain-solana/examples/bench_catchup.rs`](../chain-signatures/chain-solana/examples/bench_catchup.rs)); [`chain-midnight/src/native.rs`](../chain-signatures/chain-midnight/src/native.rs) defines `mod bench::proving_cost`. | Manual env-var invocation against live/mock RPCs; needs deterministic RPC replay and automated CU/RPC/proving regression gates in CI. |
| **L0: Micro-Kernels & Contract Gas** | **Not yet implemented.** | Deterministic `iai-callgrind` / alloc-count microbenches (KDF, CBOR, `Checkpoint::digest`, Cait-Sith `poke`) + NEAR `mpc-contract` WASM gas/storage checks. |
| **L2: Ingress & Backlog (`ingress-bench`)** | **Not yet implemented.** | Benchmark 25k–50k `Backlog` scale (`snapshot`, `requeueable_requests`, `regress`), stream admission bursts, `Checkpoint` CBOR/digest cost, `ExecutionWatchIndex` scans, and burst KDF. |
| **L3: Protocol & Tokio (`protocol-bench`)** | **Not yet implemented.** | In-process `MpcSignProtocol` scenarios with Tokio runtime scheduling-lag probe, `try_send_lossy` drop tracking, warmup, and statistical CIs; export Tokio lag metrics in `mpc-node`. |
| **L4: P2P Mesh & WAN (`mesh-bench`)** | **Not yet implemented.** | WAN RTT/straggler/packet-loss/MTU curves, egress bandwidth capping, `Outbox` compaction tradeoffs, `MSG_TIMEOUT` margin, SLA budget gates, and exploratory HTTP/2 / QUIC evaluations alongside current HTTP/1.1 (`reqwest`). |
| **L5: Chain Egress (`publisher-bench`)** | **Not yet implemented.** | Multi-chain `respond_bidirectional` nonce pipelining, RPC CU/rate-limit bursts, duplicate publish races, and proving turnaround. |
| **L6: Memory & Release Soak (`memory-bench` + `soak-bench`)** | **Not yet implemented.** | Automated `VmRSS`/`VmHWM`/retained-RSS leak assertions (orphan inbox, posit flood, reorg churn, generator surge, `SyncTask` / `SyncUpdate`), `jemalloc` stats, and multi-hour `N` vs `N-1` soak gates. |
| **CI, Baseline Store & LLM Triage** | **Not yet implemented.** | Path-filtered Tier 1 PR delta reporting, pinned single-tenant Tier 2 perf runners, persistent time-series store (avoiding `actions/cache`'s 10 GB cap in [`doc/ci-caching.md`](ci-caching.md)), change-point detection, and gated LLM triage. |

---

## 2. Critical Code Surface & Production Failure Modes

Benchmark coverage must map directly to the subsystems where latency spikes, unbounded state, or resource contention break safety margins or liveness ([`doc/system-model.md`](system-model.md)).

### 2.1 Storage & Redis Atomicity (`storage/`)

- **Head-of-line blocking on Redis's single thread:** Multi-MB `Checkpoint` CBOR writes/reads (`CheckpointStorage`, `storage/checkpoint_storage.rs`) stall concurrent small `ProtocolStorage` operations (`peek_mine`, `take`, `insert`) by an order of magnitude when sharing a Redis instance.
- **Lua iteration & `ARGV` / `unpack` scaling:** `ProtocolStorage::peek_mine` (`storage/protocol_storage.rs`) scans past exclusion lists (`local_excluded`), degrading during round reorganization churn or near-exhaustion stockpiles. `remove_outdated` and `remove_holder_and_prune` must handle batches crossing Redis Lua's 4,096-element `unpack` boundary without event-loop stalls.
- **Keyspace proliferation & resharing cleanup:** Storing per-artifact holder sets as independent top-level keys (`:holders:<id>`) multiplies Redis dictionary entries. While `clear()` in `storage/protocol_storage.rs` already uses bounded Lua `UNLINK` batches (`BATCH = 1024`) rather than synchronous `DEL`, clearing or pruning large stockpiles (`clear()`, `remove_outdated`, `remove_holder_and_prune`) still drives $O(N)$ per-key work inside Lua.
- **Connection pool & disk stalls:** `deadpool_redis` checkout serialization under task bursts, `appendfsync` / `BGSAVE` stalls, and `CLIENT KILL` reconnect storms directly translate to `take`/`commit` tail spikes and indeterminate failures.

### 2.2 Tokio Runtime, Channels & Memory Ceilings (`protocol/`, `web/`, `logs.rs`)

- **Worker-thread starvation:** Synchronous CPU-heavy work (`protocol.poke()`, secp256k1 derivations, multi-MB CBOR serde, synchronous `prometheus::gather()`, unbuffered `std::io::stderr` writes in `logs.rs`, or per-message `tokio::spawn` in `/msg` in `web/mod.rs`) stalls Tokio worker threads.
- **Lossy inbox drops:** `MAX_MESSAGE_SUB_CHANNEL_SIZE` (`4 * 1024`, `protocol/message/sub.rs`) drops incoming protocol messages under `try_send_lossy` when stalled tasks fail to drain their inboxes, causing deterministic Cait-Sith protocols to time out.
- **Unbounded buffers & orphan leaks:** Large buffer caps (`MAX_MESSAGE_POSIT_SUB_CHANNEL_SIZE = 1 << 24`), un-evicted `Subscriber::unsubscribed` entries in `MessageInbox`, orphan `posit_mailboxes` once `dead_ids` rolls over, unbounded peer-initiated generator spawning, and `SyncTask` / `SyncUpdate` (`protocol/sync/mod.rs`) full-ID serialization bursts cause multi-GB RSS growth and rolling `OOMKilled` cascades.
- **Allocator fragmentation:** Cross-thread allocate/free patterns across Tokio workers under `glibc` `ptmalloc` retain fragmented arenas over multi-day uptimes unless tracked against `jemalloc` decay tuning (`VmRSS` vs `VmHWM`).
- **Async scheduling & pool hazards:** `spawn_system_metrics()` (`protocol/mod.rs`, invoked once in `cli/mod.rs`) permanently occupies one `spawn_blocking` thread for the process lifetime (requiring `rt.shutdown_background()` on shutdown), alongside missing `MissedTickBehavior` on periodic tickers (`outbox`, `mesh`, `sync`) and `tokio::select!` cancellation hazards (`next_governance`).

### 2.3 Front-of-Pipe Ingress & Backlog (`backlog/`, `stream/`)

- At large backlog depths ($|B| \ge 25{,}000$, e.g., during chain stalls or catchup), previously negligible per-item costs become multi-millisecond executor stalls:
  - `Checkpoint` CBOR encode/decode (multi-MB payloads).
  - `Checkpoint::digest()` per-entry heap allocations + CBOR hashing (`backlog/checkpoints.rs`).
  - `requeueable_requests()`, `snapshot()`, `regress()`, and `ExecutionWatchIndex` (`chain-integration-core/src/state.rs`) scans.
  - Burst `derive_user_address` secp256k1 scalar multiplications across hundreds of events on worker threads, plus `SignLimiter` queue saturation.

### 2.4 P2P Mesh, WAN Transport & Quorum Scaling (`mesh/`, `protocol/message/`, `web/`)

- **Round-trip amplification & `MSG_TIMEOUT` cliff:** Multi-round protocols (Cait-Sith triple and presignature generation) scale with WAN RTT and pause on the slowest participant in a $t$-of-$n$ quorum. Under packet loss, MTU fragmentation, or constrained egress bandwidth, round latency approaches or breaches `MSG_TIMEOUT` (`1s` in `web/mod.rs`).
- **Transport head-of-line blocking (exploratory evaluation):** Today `mpc-node` uses HTTP/1.1 (`reqwest` built without `http2`, and no QUIC dependency). Evaluating HTTP/2 stream multiplexing and QUIC alongside HTTP/1.1 under concurrent bursts, as well as the latency/bandwidth Pareto curve of the `Outbox` 10 ms flush ticker, tests whether switching transports is worth the migration cost.
- **Committee scaling ($O(N^2)$):** Scaling $(N, T)$ from $(3, 2)$ through $(8, 6)$ to $(12, 9)$ changes message fan-out, OT traffic, and CPU saturation nonlinearly.

### 2.5 Chain Ingress Catchup, Egress Publishing & Smart Contract Cost

- **Indexer catchup & RPC CU budgets:** `EthereumIndexer` `logsBloom` skip gating (`block_may_contain_logs` in `chain-ethereum/src/client.rs`), batch fetching, and single-block refetches (instrumented via `chain-ethereum/src/bench.rs` and `examples/bench_catchup.rs`), `SolanaIndexer` `getSignaturesForAddress` walk-back overhead and inactive-slot marker emission (`chain-solana/src/bench.rs`, `examples/bench_catchup.rs`), and watcher polling under 1,000+ pending `BidirectionalTx` entries (`chain-ethereum/examples/bench_watchers.rs`).
- **Response publishing & ZK proving (`respond_bidirectional`, `chain-*`):** Nonce pipelining, gas/fee estimation, duplicate attestation publish races, and Midnight ZKIR v2/v3 proving + DUST fee planning (`proving_cost` in `chain-midnight/src/native.rs`).
- **Contract WASM gas & state:** NEAR `mpc-contract` gas and storage byte growth on `sign`, `respond`, `vote_checkpoint`, and `migration.rs`.

---

## 3. Target 7-Layer Harness Architecture

The ideal benchmark suite isolates each layer cleanly while connecting end-to-end production behavior through shared telemetry and workload profiles:

```mermaid
flowchart LR
    subgraph L0["L0: Micro-Kernels (Deterministic)"]
        M1["Crypto KDF / Cait-Sith poke / Compact Hash"]
        M2["CBOR & Codec Serde / Checkpoint::digest"]
        M3["Contract WASM Gas (near-workspaces)"]
    end

    subgraph Pipeline["MPC Node Production Path"]
        L2["L2: ingress-bench<br/>Stream, Backlog 25k+, SignLimiter"]
        L1["L1: redis-bench<br/>ProtocolStorage Lua, CheckpointStorage, AOF/BGSAVE"]
        L3["L3: protocol-bench<br/>In-process MpcSignProtocol + TokioLagProbe"]
        L4["L4: mesh-bench<br/>WAN RTT, Loss, Stragglers, HTTP/1.1 + HTTP/2/QUIC eval"]
        L5["L5: publisher-bench & Chain Catchup<br/>CU/RPC Budgets, logsBloom, Nonces, Midnight Proving"]
        L2 --> L3
        L1 <--> L3
        L3 <--> L4
        L3 --> L5
    end

    subgraph L6["L6: Resource & Longitudinal Safety"]
        MEM["memory-bench<br/>VmRSS, VmHWM, Retained Leak Delta, jemalloc"]
        SOAK["soak-bench<br/>Multi-hour Drift & N / N-1 Compat Load"]
    end

    L0 -. "Feeds CPU/Alloc Ceilings" .-> Pipeline
    Pipeline -. "Calibrated by" .-> Profiles["profiles/{dev,testnet,mainnet}.toml"]
    Pipeline --> L6
```

### 3.1 Layer Responsibilities

| Layer | Binary / Tool | Environment | Primary Signal |
|---|---|---|---|
| **L0: Micro** | `criterion` / `iai-callgrind` + contract gas harness | No Docker; single-core deterministic | CPU instructions, L1/LLC misses, heap alloc bytes/count, NEAR TGas |
| **L1: Storage** | `redis-bench` (`integration-tests`) | Ephemeral `redis:7.4.12` (or pinned local tmpfs Redis) | Operation p50/p95/p99, goodput vs attempts, Redis `SLOWLOG`, fragmentation |
| **L2: Ingress** | `ingress-bench` (`integration-tests`) | In-process (`Backlog`, `Stream`, `ExecutionWatchIndex`) | Sort/digest/CBOR p99 at 25k–50k items, bytes/item (`Arc` sharing), admission throughput |
| **L3: Protocol & Runtime** | `protocol-bench` (`integration-tests`) | In-process `mpc-fixture` cluster | End-to-end triple/presig/sign goodput, `TokioLagProbe` p99, `try_send_lossy` drop count |
| **L4: Mesh & WAN** | `mesh-bench` (`integration-tests`) | Emulated WAN transport / netem + HTTP/1.1 (prod) & HTTP/2/QUIC (exploratory) | Latency vs RTT curves, packet-loss cliff, bytes/triple, `MSG_TIMEOUT` margin, transport switch evaluation |
| **L5: Chain Catchup & Egress** | `publisher-bench` + chain `examples/bench_*` / `proving_cost` | Mock/recorded RPC replay (CI) + local Anvil/TRE/sandbox | RPC round-trips, provider Compute Units (CU), blocks/s, publish turnaround, ZKIR prove ms |
| **L6: Memory & Soak** | `memory-bench` + `soak-bench` | In-process + Redis (short gate) / multi-node release soak | `VmRSS` slope, `VmHWM`, post-teardown retained bytes, ghost-artifact drift (`total - mine`) |

### 3.2 Shared `bench-core` Abstraction (Target Consolidation)

Instead of duplicating `StartingGate`, `MeasuredOp`, percentile math, CLI flags, and JSON/CSV writers per binary as new harnesses are added alongside [`redis_harness`](../integration-tests/src/redis_harness/), all harnesses should share a common library module (`integration-tests/src/bench_core/`):

- **Unified output schema (`BenchReport` v1):** Every binary emits one JSON envelope containing:
  - `meta`: `git_sha`, `branch`, `schema_version`, `rustc_version`, `features`, `allocator` (`glibc` vs `jemalloc`), `profile`, `host` (CPU model, core count, kernel, runner tier).
  - `config`: `participants`, `threshold`, `warmup`, `repeats`, `seed`, `workload_params`.
  - `operations`: `op_name`, `count`, `failures`, `indeterminate`, `attempts_ops_sec`, `goodput_ops_sec`, summary stats (`min`, `mean`, `p50`, `p90`, `p95`, `p99`, `max`), `ci95`, and optional `hdr_histogram_b64` / `raw_samples_ms`.
  - `diagnostics`: `tokio_lag` (`p50`/`p95`/`p99`/`max` + dropped message count), `memory` (`rss_before`, `vm_hwm`, `rss_after`, `retained_delta`, `allocator_active`/`resident`), `storage` (`slowlog`, `dbsize`, `frag_ratio`), and `network` (`bytes_tx`, `bytes_rx`, `rpc_cu`).
- **Composable traits & helpers:**
  - `StartingGate` for barrier-synchronized concurrent launches.
  - Open-loop Poisson / paced arrival scheduler (separate from closed-loop saturation loops) so queue buildup is measured accurately without **coordinated omission**.
  - Optional profiler hooks (`--profile-cpu`, `--profile-heap`) emitting collapsed stacks / `pprof` / `dhat` JSON alongside benchmark artifacts.
  - Native SLA budget evaluator (`--budget-file` / `--assert-budget`) decoupled from reporting formatting.

---

## 4. Measurement Rigor & Anti-Goodhart Rules

Wall-clock percentage diffs on noisy cloud VMs fail quickly in practice: teams ignore red banners once false positives pass ~10%. The ideal pipeline enforces five measurement rules:

1. **Separate deterministic checks from noisy wall-clock checks:**
   - Standard CI runners (`warp-ubuntu-latest-x64-4x`) can reliably gate **deterministic metrics**: `iai-callgrind` instruction counts & memory accesses, heap allocation counts/bytes, retained RSS after teardown (`memory-bench`), dropped P2P messages (`protocol-bench`), RPC CU/round-trip counts (`chain-*`), and NEAR WASM gas.
   - Wall-clock latency and tail percentiles (`p50`/`p95`/`p99`) belong on **single-tenant / pinned-CPU perf runners** (`performance` CPU governor, isolated cores, tmpfs for Redis, disabled swap) or **interleaved paired A/B execution** on the same host (running alternating base and head iterations rather than comparing today's PR against last week's cached run from a different VM).
2. **Require both statistical significance and practical magnitude:**
   - Run mandatory `--warmup` iterations plus `--repeats` $\ge 5$ (or high-sample HDR runs) and compute **non-parametric Mann-Whitney U** (or Welch's *t* / bootstrap 95% CIs over raw/HDR samples, never unweighted arithmetic means of per-repeat p99s).
   - Flag a regression or improvement **only when both hold**: statistical confidence $p < 0.01$ (non-overlapping CI) **and** practical delta exceeds threshold (e.g., notice at `> 10%`, severe warning at `> 15%`, or absolute floor `> 0.5 ms` so sub-millisecond noise on `10 µs` ops does not page maintainers).
3. **Never optimize latency by failing fast (Goodhart defense):**
   - Latency percentiles measure successful completions only, which means a bug that causes operations to fail or return `None` early can artificially improve p50/p99.
   - Every scenario **must** enforce a `goodput / attempts` floor and `failures == 0` (unless fault injection expects bounded errors) before latency deltas are eligible for an "IMPROVED" verdict.
4. **Tail amplification & runtime health are first-class signals:**
   - Report `p99 / p50` (tail amplification factor), `TokioLagProbe` p99, `failures + indeterminate`, and `VmHWM` alongside p50. A PR that keeps median latency flat while doubling Tokio schedule lag or RSS peak is a regression.
5. **Production feature & allocator parity:**
   - Benchmark binaries must match production build settings (`--release`, same `global_allocator`, same serialization defaults). Avoid `#[cfg(feature = "bench")]` instrumentation that introduces unrepresentative locks (`Mutex<Vec<f64>>` in `Histogram::observe`) on hot paths under wall-clock tests.

---

## 5. CI/CD Logistics, Baseline Governance & Release Gates

```mermaid
flowchart TD
    PR["Pull Request"] --> PathFilter{"Changed Paths<br/>& Impact Map"}
    PathFilter -->|"Micro + Affected Suites"| T1["Tier 1: PR Gate (< 4 min)<br/>- Deterministic iai/allocs + memory bounds<br/>- Paired A/B or Pinned Runner Latency<br/>- Budget/Failure Assertions"]
    T1 --> Stats["scripts/bench-compare.py<br/>Mann-Whitney U + Goodput Guard + Noise Filter"]
    Stats --> Report["Job Summary + Sticky PR Comment<br/>(Only >10% significant deltas shown; full table collapsed)"]
    Stats -->|"Significant Delta / Budget Breach"| LLM["LLM Triage Co-Pilot<br/>Correlates git diff + slowlog + flamegraph"]
    LLM --> Report

    Merge["Merge to develop / Nightly"] --> T2["Tier 2: Pinned Perf Runner (20-45 min)<br/>- Full 7-layer suite across profiles<br/>- Flamegraphs & dhat heap snapshots"]
    T2 --> Store[("Persistent Telemetry Store<br/>Parquet / JSONL + DuckDB / Dashboard")]
    Store --> Changepoint["Change-Point Detector<br/>(Catches gradual +2% creep)"]
    Store -->|"Base Lookup"| Stats

    Rel["Release Cut / Pre-Testnet & Mainnet"] --> T3["Tier 3: Multi-Hour Soak & Compat Gate<br/>- Sustained load + N vs N-1 rolling upgrade<br/>- RSS slope, ghost-artifact drift, CU/gas"]
```

### 5.1 Three-Tier Execution Cadence

- **Tier 1 — PR Gate (Fast with warm cache, every PR touching Rust / storage / protocol / chains / Cargo):**
  - **Build-time budget:** The `< 4 min` target assumes warm `Swatinem/rust-cache` ([`doc/ci-caching.md`](ci-caching.md)), building only the PR head once and comparing against Tier 2's stored baseline. Cold rebuilds take ~7–8 min per binary (per `doc/ci-caching.md`), and running a same-runner paired A/B comparison (building both `base_sha` and `head_sha`) exceeds 4 min—so paired A/B runs should be opt-in (e.g., label/`workflow_dispatch`) or fallback-only when no baseline exists.
  - **Path-to-Suite Impact Matrix** avoids running every heavy scenario on unrelated PRs:
    - `storage/` → `redis-bench` + storage microbenches + `memory-bench` (`SyncTask` / `SyncUpdate`).
    - `protocol/` or `web/` or `mesh/` → `protocol-bench` + `mesh-bench` + `memory-bench` + Tokio lag assertions.
    - `backlog/` or `stream/` → `ingress-bench` (25k backlog + heavy-tail) + `redis-bench` (`Checkpoint`).
    - `chain-*` → deterministic RPC replay CU/round-trip bench (`examples/bench_catchup.rs` / `examples/bench_watchers.rs`) + `publisher-bench` (+ `proving_cost` if `chain-midnight` changes).
    - `contract/` → NEAR WASM gas & state size check.
    - `Cargo.toml` / `Cargo.lock` / `Dockerfile` → full Tier 1 smoke + allocator check.
  - **PR UX:**
    - Non-blocking for noisy wall-clock deltas until dedicated perf hardware is in place; **blocking** for deterministic structural regressions (memory leak threshold exceeded, dropped P2P messages, RPC CU budget breach, instruction count jump $> 15\%$ without justification).
    - Single sticky PR comment updated in place (matched via a hidden HTML marker), collapsing stable rows inside `<details>` and surfacing only statistically significant shifts at the top.
  - **External / fork PR degraded mode:** Fork PRs (`github.event.pull_request.head.repo.fork`) run with read-only `GITHUB_TOKEN` and have no access to repository secrets, external telemetry stores, or PR comment writes (consistent with `.github/workflows/test-integration.yml`). On fork PRs, Tier 1 runs local deterministic checks and optional same-runner comparison against `base_sha`, skips store writes/PR comments/optional LLM calls cleanly, and publishes results solely to `$GITHUB_STEP_SUMMARY` and workflow artifacts so CI never blocks on missing permissions.

- **Tier 2 — Post-Merge `develop` & Nightly Suite (Comprehensive, pinned perf runner):**
  - Runs the full 7-layer matrix against `dev`, `testnet`, and `mainnet` workload profiles on dedicated single-tenant hardware.
  - Records canonical baselines and archives differential CPU flamegraphs (`pprof`) and heap profiles (`dhat`).
  - Runs change-point detection (e.g., CUSUM / E-divisive) across the last 30–90 commits to catch gradual creep below PR thresholds.

- **Tier 3 — Release Cut & Soak Gate (Proposed addition to [`doc/releasing.md`](releasing.md)):**
  - Today [`doc/releasing.md`](releasing.md) runs `Prod Compatibility Tests` and relies on manual testnet soaking; this design proposes adding an automated multi-hour sustained-load and mixed-version (`N` vs `N-1`) gate on release candidate cuts before `develop` → `testnet` → `mainnet` promotion, asserting:
    - Near-zero RSS slope after warmup (no multi-day OOM drift).
    - Bounded `multichain_num_triples_total - multichain_num_triples_mine` and Redis `DBSIZE` (no ghost artifact accumulation).
    - Zero message loss (`try_send_lossy` drops = 0) under target TPS.

### 5.2 Persistent Baseline & Artifact Storage (Replacing `actions/cache` Alone)

Per [`doc/ci-caching.md`](ci-caching.md), GitHub's `actions/cache` has a **10 GB per-repository LRU cap** shared with `workspace-full` (~3.3 GB) and `workspace-dev` (~0.9 GB). Storing benchmark baselines inside `actions/cache` risks silent eviction when dependency PRs churn, and 30-day workflow artifacts cannot power multi-month trend queries.

**Target storage design:**
- **Canonical Store:** Append-only JSONL / Parquet records in an external bucket (e.g., GCS bucket paired with a lightweight DuckDB / Grafana / GitHub Pages dashboard) or a dedicated orphan `bench-data` branch (for metadata + rolled-up summaries, keeping raw flamegraphs/samples in GCS).
- **Schema Partitioning:** Partition baselines strictly by `(runner_hardware_id, bench_schema_version, profile, rustc_version)`. Never compare a result from `warp-ubuntu-latest-x64-4x` against a bare-metal runner; if a runner profile has no baseline for `base_sha`, fall back to **same-runner paired A/B** execution on an ephemeral worktree of `base_sha`.

---

## 6. Production Calibration & Incident Feedback Loop

Synthetic benchmarks drift from reality whenever network sizes, backlog depths, or chain traffic shift. Close the loop between production and CI:

```mermaid
flowchart LR
    Prod["Live Networks (Dev / Testnet / Mainnet)<br/>Prometheus /metrics, GCP Logs, Pod RSS, RTT"] --> Snap["Profile Extractor<br/>Sanitized distributions (N, T, |Backlog|, Checkpoint MB, RTT matrix)"]
    Snap --> Profiles["profiles/{dev,testnet,mainnet}.toml<br/>Committed & Versioned in Repo"]
    Profiles --> Suites["7-Layer Benchmark Suites"]
    Incidents["Prod Incidents / Grafana Anomalies"] --> NewScen["Permanent Regression Scenario<br/>Added before Postmortem Closes"]
    NewScen --> Suites
    Suites --> NodeTelemetry["Shared Telemetry Contracts<br/>(Tokio Lag, Drop Counters, Redis Latency, RSS)"]
    NodeTelemetry -. "Deploy to Prod" .-> Prod
```

Three concrete rules keep benchmarks grounded:

1. **Versioned Workload Profiles (`profiles/*.toml`):** Instead of hardcoding `participants = 12, items = 300` in CLI defaults, maintain named profiles capturing sanitized live distributions (committee $(N, T)$, median/p99 backlog size, checkpoint payload size, stockpile targets, chain arrival rates, and inter-region RTT/egress caps).
2. **Production ↔ Harness Telemetry Parity:** Any metric a harness relies on to diagnose failure (e.g., Tokio worker scheduling lag, `try_send_lossy` message drops, allocator active vs resident bytes, RPC CU per block) should also be exported by `mpc-node` (`/metrics`), so production alerts and local benchmarks use identical signals.
3. **Incident-to-Scenario Rule:** Every P0/P1 production performance, memory, or timeout incident gets a deterministic reproducer scenario in the corresponding harness before closing the incident (e.g., testnet `OOMKilled` cascade → `memory-bench`; ghost artifact divergence → `redis-bench`/`protocol-bench`; `1.0s MSG_TIMEOUT` cliff under egress caps → `mesh-bench`).

---

## 7. LLM Integration Architecture & Guardrails (Optional)

LLM integration is **strictly optional**—all harnesses, CI gates, baseline storage, and soak checks operate independently without it. Where enabled, LLMs provide leverage around **understanding, triaging, and authoring benchmarks**, provided they never sit in the deterministic measurement or pass/fail path.

### 7.1 Strict Separation of Responsibilities

- **Deterministic Engine (Rust / Python):** Executes workloads, computes percentiles/HDR histograms, runs Mann-Whitney U / confidence intervals, enforces goodput and budget assertions, and decides `STABLE` / `DEGRADED` / `IMPROVED` / `FAIL`.
- **LLM Analyst / Generator:** Invoked asynchronously on anomalies, release cuts, or postmortems to interpret structured evidence and draft code/diagnostics.

### 7.2 Five Concrete Integration Points

1. **PR Regression Triage Co-Pilot (CI):**
   - *Trigger:* Only when Tier 1 flags a significant regression ($p < 0.01$ and $|\Delta| > 10\%$) or a deterministic budget failure (RSS leak, dropped messages, instruction jump).
   - *Inputs:* Bounded `git diff` of the PR, structured comparison JSON, Redis `SLOWLOG` / `TokioLagProbe` / allocator deltas, and top differential symbols from `pprof`/`dhat` (if captured).
   - *Output:* Appends an **AI-Assisted Triage** section to the sticky PR comment explaining *why* the change likely shifted the metric (citing exact `file:line` hunks and metric deltas) and suggesting the exact local reproduction or profiling command.
2. **Release Drift & Change-Point Digest (Biweekly):**
   - *Trigger:* Before each release cut (`doc/releasing.md`), or when Tier 2 change-point detection fires on `develop`.
   - *Inputs:* Time-series slice since the last tag (`A.B.C..HEAD`), PR titles/summaries at detected inflection commits, and per-layer trend slopes.
   - *Output:* A concise release-readiness performance brief highlighting cumulative gains, creeping regressions, and affected subsystems (`storage`, `backlog`, `mesh`, `chain-*`).
3. **Telemetry / Postmortem → Scenario & Profile Synthesizer:**
   - *Trigger:* Manual `/bench-synthesize` or incident follow-up workflow given sanitized Prometheus snapshots, GCP log summaries, and existing scenario code.
   - *Output:* Draft PR updating `profiles/*.toml` parameters or scaffolding a new `BenchScenario` + unit test matching the production anomaly.
4. **Benchmark Code Quality Reviewer (PR Review Guard):**
   - *Trigger:* PRs modifying [`integration-tests/src/redis_harness/`](../integration-tests/src/redis_harness/), future `*_harness/` modules, or [`integration-tests/benches/`](../integration-tests/benches/).
   - *Checks:* Flags classic benchmarking pitfalls—missing `std::hint::black_box`, setup/allocation inside timed loops, `#[tokio::test]` single-threaded flavor masking `block_in_place` panics, `Drop` latency leakage, closed-loop coordinated omission, or mocks bypassing real serialization/Lua paths.
5. **Offline Parameter & Pareto Explorer:**
   - *Trigger:* Scheduled/manual optimization runs on dedicated perf hardware.
   - *Role:* Orchestrates constrained parameter sweeps (e.g., `outbox` flush interval, batch flush size/window, `deadpool` max pool size, `jemalloc` `dirty_decay_ms`, `MSG_TIMEOUT`) across `mesh-bench` and `protocol-bench`, fits Pareto frontiers, and drafts data-backed tuning PRs.

### 7.3 Guardrails & Cost Controls

- **Prompt-injection isolation:** Never interpolate untrusted PR titles, PR bodies, or review comments as instructions. Feed only structured JSON telemetry and source diffs inside delimited read-only data blocks, with zero write/push credentials in the triage step.
- **Citation enforcement:** Triage summaries must reference actual changed file paths and observed metric keys; unsupported hypotheses are disallowed.
- **Bounded invocation:** Never run LLM calls on stable PRs (`STABLE` with zero budget violations); cap per-PR context size and token spend.

---

## 8. Alternatives Considered

| Choice | Alternative | Why Rejected |
|---|---|---|
| **7-layer targeted harnesses** | Only `criterion` microbenchmarks | Microbenches miss multi-task pool contention, Lua `UNLINK`/unpack limits, Tokio worker starvation, and $t$-of-$n$ stragglers—the exact mechanisms behind observed prod stalls and OOMs. |
| **In-process / single-container harnesses for Tier 1 PRs** | Full `ClusterSpawner` Docker cluster (`sign.rs`) on every PR | Spawning NEAR sandbox + Anvil/Solana/Midnight containers adds minutes of startup latency and high host-scheduling variance; keep full clusters for functional `cluster-test` and Tier 3 release soak/compat. |
| **Deterministic gates + paired/pinned wall-clock checks** | Hard-failing PRs on wall-clock % deltas from shared cloud VMs | Shared cloud VM jitter causes frequent false positives and alert fatigue. Gate PR merges only on deterministic signals (instructions, allocs, retained RSS, message drops, CU counts) and warn/inform on wall-clock deltas until pinned hardware runs them. |
| **Persistent telemetry store (GCS/DuckDB/`bench-data`)** | Storing baselines solely in GitHub `actions/cache` | `actions/cache` shares a 10 GB LRU pool with Cargo target caches (`doc/ci-caching.md`) and cannot answer multi-month trend or change-point queries. |
| **Real Redis container for `redis-bench`** | Pure-Rust in-memory Redis mock for performance measurement | In-memory mocks skip real TCP/RESP framing, Lua VM overhead, `BGSAVE` fork stalls, and AOF `fsync`; an embeddable in-memory Redis belongs to fast unit testing, not storage latency benchmarking. |
| **Deterministic stats + optional LLM triage** | Letting LLMs classify regression pass/fail | Non-deterministic scoring undermines CI trust; statistics must be reproducible code. |
