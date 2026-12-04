# mpc-chain-solana

Solana integration for the MPC chain-signatures stack. Provides the
[`SolanaIndexer`] that drives catchup over historical Solana slots, emits MPC
signing request/response events, and surfaces them through the
[`mpc-chain-integration-core`](../chain-integration-core) `ChainIndexer`
trait.

The indexer runs in two phases:

- **Catchup** — pure HTTP RPC: paged `getSignaturesForAddress` (newest-first
  walk-back) → deduplicated slot set → batched `getBlock` (50/chunk, 5
  concurrent) → `process_block` per slot.
- **Live** — interval polling of the finalized slot with the same catchup
  machinery.

## Program bindings

The types for the Signet program's instructions, accounts and events are
generated at compile time from its IDL, `idls/solana_signet_program.json`, by
Anchor's `declare_program!` (see `src/program.rs`). The program itself lives
in [`sig-net/solana-signet-program`](https://github.com/sig-net/solana-signet-program);
the current IDL is from commit `1d47697` (0.4.3).

The IDL is a copy, so refresh it when the program's interface changes:

1. Take `chain_signatures.json` from the `anchor build` output of the program
   version to track (the program's deploy workflow uploads it as an artifact).
2. Replace `idls/solana_signet_program.json` with it.
3. Update the commit and version above.

The IDL's `address` is the program id of the build it came from. The node
never reads it: the program id comes from `--sol-program-address`.

## Configuration

The node builds `SolConfig` from its `--sol-*` parameters, which
`mpc-node start --help` lists.

### Stall budgets

`ChainConfig` budgets (see `chain-signatures/primitives/src/chain.rs`),
consumed by the node's stream supervisor — not `SolConfig` fields:

| budget | value | trips on |
|---|---|---|
| `feed_stall_timeout_secs` | 60s | observed anchor slot frozen (lagging/frozen RPC replica) — fails `run()` immediately |
| `stall_timeout_secs` | 315s | no `ChainEvent::Block` dispatched — supervisor watchdog restart |

Restarts back off exponentially (1s → 30s). 

## Benchmarking catchup

The `bench` feature instruments the catchup path with global RPC counters and
timing. The report is emitted under the `mpc_chain_solana::bench` tracing
target via `bench::report_metrics`.

```sh
MPC_SOL_RPC_HTTP_URL=https://solana-devnet.g.alchemy.com/v2/<KEY> \
MPC_SOL_PROGRAM_ADDRESS=CMGYAEsqXw5z52R8fmMZwPYQARHPEkGbefJA2FmeHLMh \
START=375977077 END=377504390 \
RUST_LOG=mpc_chain_solana::bench=info \
cargo run -p mpc-chain-solana --example bench_catchup --features bench
```

The bench drives the production drain path (`drain_range`): catchup fetch +
processing for slots with program activity, **and** `Block` marker emission
for every drained inactive slot — the dominant event volume in sparse
ranges. There is no caching proxy layer (eRPC is EVM-only).

Only slots with program activity are fetched over RPC.

### Report fields

| field | meaning |
|---|---|
| `slots_per_sec` / `rpc_per_sec` | throughput over the catchup wall time |
| `sig_fetch_ms` | paged `getSignaturesForAddress` walk-back (newest → start) |
| `batch_fetch_ms` | batched `getBlock` POSTs (50/chunk, 5 concurrent) |
| `refetch_ms` | single-slot `getBlock` retries for slots missing from a batch |
| `process_ms` | per-slot parse + event emission |
| `marker_ms` | `Block` marker emission for drained inactive slots (channel sends + telemetry) |
| `walk_back` | pages fetched, signatures scanned vs. active slots — the ratio quantifies walk-back waste (pages past the range, or many sigs per slot) |
| `block_markers` | inactive-slot markers emitted through the event channel |
| `rpc_breakdown` | per-method logical requests vs. HTTP round-trips (batch sub-requests share one POST); counts attempted, not successful |

### Reference numbers

Devnet catchup over the program's full active history
(`START=375977077 END=377504390`, ~1.5M slots, `api.devnet.solana.com`,
`base64` transactions):

| metric | value |
|---|---|
| catchup wall time | 56.6 s |
| range drained | 1,527,313 slots (22 active) |
| `sig_fetch_ms` | 1993 |
| `batch_fetch_ms` | 932 |
| `refetch_ms` | 52189 |
| `process_ms` | 5 |
| `marker_ms` | 1453 (1.53M markers) |
| walk-back | 2 pages, 250 sigs → 22 slots (11.4x) |
| total RPC | 45 logical / 24 HTTP |

Notes:

- The public endpoint refused 21 of the 22 `getBlock` sub-requests of the
  batch with `429 Too many requests for a specific RPC call`, so the wall
  time is the one-by-one refetch with backoff. The same range on Alchemy
  devnet with `jsonParsed` transactions took 6.9 s (`batch_fetch_ms` 4431,
  no refetch, 24 logical / 3 HTTP).
- Devnet endpoints cap `getSignaturesForAddress` pages at **250** despite
  our 1000-signature request, so larger histories page more than
  `CATCHUP_PAGE_SIZE` implies.
- The dominant costs for this shape are the batched `getBlock` POST
  (`full` transaction details, `base64`).

### Environment variables

| var | required? | description |
|---|---|---|
| `MPC_SOL_RPC_HTTP_URL` | yes | Solana JSON-RPC endpoint |
| `MPC_SOL_PROGRAM_ADDRESS` | yes | signet program id (base58) |
| `END` | yes | exclusive end of the range (the anchor slot); must be finalized |
| `START` | yes | inclusive start of the range |
| `RUST_LOG` | no | tracing filter — `mpc_chain_solana::bench=info` for just the report |

## Features

| feature | description |
|---|---|
| `bench` | the `bench` module + RPC/timing counters in the catchup path; required by `examples/bench_catchup.rs` |
