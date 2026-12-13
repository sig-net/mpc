# Fuzzing and Chaos Testing Strategy

> **Implementation status:** This page is the strategy for a planned testing
> programme. It describes a design, not code that exists today. The only
> deliverable of the first change in the rollout is this document; every
> harness, target and workflow named in [§5 Rollout](#5-rollout-planned-work)
> is **planned — not implemented** until its own change lands. What exists
> today is named explicitly as current coverage in [§2](#2-scope-current-coverage-and-gaps).

This programme answers three different questions about hostile or unlucky
conditions, and it keeps them separate because each needs a different
technique, a different oracle and a different replay story:

- What happens when the bytes are hostile? (a parser meets input nobody
  constructed)
- What happens when the structure is generated? (a value is built by a
  generator instead of by a test author, and an invariant is checked)
- What happens when the schedule is hostile? (messages are delayed, dropped,
  reordered or duplicated, a node crashes and restarts, a chain reorgs —
  under a seed that replays the whole run)

The existing test conventions this builds on are in
[conventions.md §Testing](conventions.md#testing): tests live inline or in
`integration-tests/tests/cases/`, external prerequisites are marked
`#[ignore = "reason"]`, and inputs are injected so tests are deterministic
where they can be. The benchmarking programme in [bench.md](bench.md) already
insists on seeded, deterministic gates and on turning every production
incident into a permanent scenario (its §6, "Incident-to-Scenario Rule");
this programme applies the same rule to crashes and safety violations.

## TL;DR

- **Fuzzing** (coverage-guided, `cargo-fuzz`) targets byte parsers: arbitrary
  bytes must never panic, hang or allocate without bound.
- **Property testing** (`proptest`, planned — see [§5](#5-rollout-planned-work))
  targets generated values: round-trips and invariants must hold for every
  generated value, not only for the golden ones.
- **Chaos / deterministic simulation testing (DST)** (planned) targets the
  fixture cluster in `integration-tests/src/mpc_fixture/`: a seeded fault
  scheduler drives delay, drop, reorder, partition, crash-restart and reorg
  faults, and checkers assert the properties of
  [protocol-properties.md](protocol-properties.md) after the run.
- Rollout is a stack of five changes (§5). Nothing beyond this document is
  implemented by the first change.

## 1. Purpose and the fault-model distinction

The [system model](system-model.md) assumes safety under asynchrony — no
bounds on message delivery — and liveness only while the network is
synchronous long enough. Those are statements about scheduling. Parsers make
a different promise: production code must not panic on runtime inputs
([conventions.md](conventions.md#error-handling): "Avoid panics on runtime
inputs"). The three techniques below each enforce one kind of promise.

| Technique | Hostile element | What is generated or perturbed | Oracle (what a failure looks like) | Replay unit |
|---|---|---|---|---|
| Fuzzing | Hostile **input**: bytes | Arbitrary byte strings, coverage-guided mutation of seed corpora | Panic, hang, unbounded allocation, abort — never a wrong-but-accepted value by itself | The single crashing input file |
| Property testing | Hostile **structure**: values | Well-typed values from generators, plus targeted invalid values | A stated invariant fails: round-trip inequality, non-canonical acceptance, panic on a generated value | The shrunk generated value and its seed |
| Chaos / DST | Hostile **scheduling**: interleavings and faults | Delay, drop, reorder, duplicate, partition, crash-restart, reorg — driven by a seeded scheduler | A property of [protocol-properties.md](protocol-properties.md) is violated, or progress does not resume after the faults heal | The seed, which must replay the whole run deterministically |

The distinctions that matter operationally:

- Fuzzing answers "does this parser survive arbitrary bytes?" It does not
  check that an accepted value is the *right* value; that is what golden
  vectors and property tests are for.
- Property testing answers "does this invariant hold for all generated
  values?" Its generators are structure-aware, so it reaches states a byte
  mutator rarely assembles (a valid `Tx` with an unusual input count, a
  schema with a duplicate field name).
- Chaos/DST answers "does the system stay safe, and recover, under this
  schedule?" Its unit of reproduction is a seed, not an input file, which is
  why §4 spends the most space on determinism: an unseeded run cannot be
  replayed, and an unreplayable failure is only an anecdote.

```mermaid
flowchart LR
    subgraph today["Today (implemented)"]
        G["Golden / KAT vectors<br/>tests/golden.rs, inline tests"]
    end
    subgraph planned["Planned (this programme)"]
        P["Property tests<br/>proptest generators"]
        F["Fuzz targets<br/>cargo-fuzz, nightly"]
        C["Seeded chaos fixture<br/>mpc_fixture + fault scheduler"]
    end
    G --> P --> F --> C
    C -->|"crash input"| F
    F -->|"regression corpus"| G
```

## 2. Scope: current coverage and gaps

Entry points below are real symbols, verified against the code on `develop`.
"Planned technique" names the rollout step from §5 that closes the gap;
nothing in the right-hand column exists yet.

### 2.1 Wire codecs (first fuzz and property targets)

| Surface | Entry points | Current coverage | Gap | Planned technique |
|---|---|---|---|---|
| Tron wire (`mpc-tron-wire`) | `TronAddress` parse (`FromStr`, `chain-signatures/tron-wire/src/address.rs`), `to_unsigned_tron_tx` (`tx.rs`), `pb::Message` decode (`pb.rs`, `prost::Message`) | Golden tests against recorded mainnet transactions in `chain-signatures/tron-wire/tests/golden.rs` with fixtures under `tests/fixtures/` (`recorded_transactions_round_trip_byte_identically`, `signing_reproduces_recorded_signature_and_txid`, `parse_accepts_and_rejects`, `parse_requires_the_canonical_encoding`) | Golden vectors prove the recorded cases byte-exactly; nothing generates addresses, parameters or protobuf bytes outside them | Property tests (PR 2), then fuzz targets for `TronAddress` parse and `pb` decode (PR 4) |
| Zcash wire (`mpc-zcash-wire`) | `Tx::parse` / `Tx::serialize` (`chain-signatures/zcash-wire/src/tx.rs`), `signature::parse` (`signature.rs`), `ZcashCarrier::parse` (`carrier.rs`), `TxId` display hex (`TxId::to_display_hex` / `TxId::from_display_hex`) | Golden/KAT tests in `chain-signatures/zcash-wire/tests/golden.rs` against librustzcash/zebra vectors and recorded spends (`serialize_reproduces_the_vector_bytes`, `recorded_spend_round_trips_and_matches_zebra`), plus inline tests in `signature.rs` (`parse_preserves_high_s`, `parse_rejects_non_der_and_oversize`) and `carrier.rs` | The valid encodings are pinned; truncated, mutated and non-canonical encodings (non-minimal `CompactSize`, trailing bytes, oversize DER) are covered only by hand-written cases | Property tests (PR 2), then fuzz targets for `Tx::parse`, `signature::parse` and `ZcashCarrier::parse` (PR 4) |
| Midnight respond codec (`mpc-midnight-respond-codec`) | `validate_output_schema`, `executed_output` (`chain-signatures/midnight-respond-codec/src/lib.rs`) | Oracle replay: `replays_every_typescript_oracle_vector` over `tests/fixtures/midnight_respond_vectors.json` (see [midnight-api-conformance.md](midnight-api-conformance.md)) | The oracle corpus is fixed-shape; generated schemas (duplicate names, unsupported types, non-canonical JSON, padding after the first NUL) and generated return data are not swept | Property tests (PR 3), then a fuzz target for `validate_output_schema` (PR 4) |
| Compact hashing (`mpc-compact-hashing`) | `compute_attested_output_hash`, `compute_attestation_digest`, `compute_attestation_hash` (`chain-signatures/compact-hashing/src/lib.rs`) | Inline tests against compiled Compact and SDK domain vectors (`attestation_hash_matches_compiled_compact_oracle` over `chain-signatures/chain-midnight/fixtures/api-parity-vectors.json`, `attestation_hash_matches_sdk_domain_vector`, `attested_output_hash_leaves_the_width_to_the_digest`, `attestation_hash_binds_every_field_and_output_length`) | These functions take typed arrays and already-validated metadata; the gap is not parsing but sensitivity: every input field and the output length must change the digest, for generated values, not only the listed ones | Property tests (PR 3); no fuzz target planned — there is no byte parser here |

### 2.2 Planned later surfaces (not in the first rollout steps)

| Surface | Entry points | Current coverage | Gap | Planned technique |
|---|---|---|---|---|
| Checkpoint CBOR decode (`mpc-node` storage/backlog) | `decode_checkpoint` (`chain-signatures/node/src/storage/checkpoint_storage.rs`, `ciborium::from_reader` over stored bytes), and the same decode pattern in `chain-signatures/node/src/storage/cbor.rs` | Round-trip and migration tests in `backlog/tests.rs` and `backlog/migration.rs`; see [checkpoints.md](checkpoints.md) | Stored bytes are trusted today; a corrupt or hostile stored checkpoint (bit-rot, a peer-served checkpoint) reaches the decoder without a fuzz target | Follow-up after PR 4 (§5): a `Checkpoint` decode fuzz target, gated on the storage decode path staying `ciborium`-based |
| Chain RPC JSON parsers (per-chain crates) | Example: `serde_json::from_value` block parsing in `chain-signatures/chain-ethereum/src/client.rs`; Tron JSON types in `chain-signatures/chain-tron/src/types.rs` | Per-crate unit tests and `mockito`-based HTTP tests ([conventions.md](conventions.md#testing)); heavy live gates are `#[ignore]`d | Provider responses are untrusted input at scale, but each chain's shapes differ; a shared target would fuzz the wrong layer | Follow-up: one fuzz target per chain client, seeded from recorded provider responses, only where a parser is hand-written rather than derived |

Out of the initial scope by design: the NEAR contract ABI (`chain-signatures/contract`),
Cait-Sith internals in `chain-signatures/crypto`, and the node HTTP API in
`chain-signatures/node/src/web/`. §7 returns to what is excluded and why.

## 3. Invariants per surface

These are the oracles. A property test asserts them over generated values; a
fuzz target asserts the first four mechanically (no panic, no hang, bounded
allocation) on arbitrary bytes. Wording follows the code: where a codec
rejects non-canonical encodings, the invariant is stated for its canonical
form only.

### 3.1 All parsers (shared)

- Arbitrary bytes never panic, hang or allocate without bound — they return
  `Err`. This restates [conventions.md](conventions.md#error-handling) for
  test purposes: `.unwrap()` on parsed input is a failure the fuzzer is
  entitled to report.
- Truncated input errors; it is never accepted as a shorter valid value.
- Mutated input either errors or decodes to a value whose re-encoding is
  itself accepted (idempotent parse), never to a value that panics on use.

### 3.2 Tron wire

- `parse(TronAddress)` round-trips: for every generated 21-byte address with
  prefix `TRON_ADDRESS_PREFIX`, `to_string` then parse returns the same
  `TronAddress`; a wrong prefix or a bad checksum is `Err`
  (`ParseTronAddressError::Prefix`, `ParseTronAddressError::Checksum`).
- `to_unsigned_tron_tx` output decodes with `pb::Message` and re-encodes
  byte-identically (the byte-exactness the golden tests pin for recorded
  transactions, asserted here for generated parameters).
- Generated parameter sets that violate the documented bounds (for example
  an expiration span beyond `MAX_EXPIRATION_SPAN_MS`) are `Err`, not a
  clamped or wrapped transaction.

### 3.3 Zcash wire

- Where the encoding is canonical, `Tx::parse(Tx::serialize(tx)) == tx` and
  `Tx::serialize` of a parsed canonical transaction reproduces the input
  bytes — `ZcashCarrier::parse` already relies on exactly this check.
- Non-canonical input is rejected: non-minimal `CompactSize`, a wrong
  `V5_VERSION`/`VERSION_GROUP_ID`, non-empty shielded tail bytes, and
  trailing bytes after the transaction are all `Err`.
- `signature::parse` accepts high-S (consensus-valid) and rejects non-DER
  and oversize bodies (`MAX_DER_LEN`); `signature::encode` normalizes to
  low-S. The round-trip invariant is therefore asymmetric and is stated as:
  `parse(encode(r, s)) == (r, low_s(s))`, not identity on `s`.
- `TxId` hex round-trips through the display form:
  `TxId::from_display_hex(txid.to_display_hex()) == txid` for generated
  32-byte identifiers, and hex of any other length is `Err`.
- `ZcashCarrier::parse` never accepts a carrier whose transaction portion
  re-encodes differently from the input, and never accepts a coinbase-shaped
  prevout (all-zero `TxId` with `n == u32::MAX`).

### 3.4 Midnight respond codec

- `validate_output_schema` allocation and retained state are bounded by the
  input length: the schema is parsed once into fields, and validation runs
  `executed_output` on all-zero words, so generated schemas must not make
  validation allocate super-linearly in `output_schema.len()`.
- Whatever `executed_output` accepts, `validate_output_schema` accepts for
  the same `(is_contract_call, output_schema)` pair, and vice versa — the
  codec's own stated contract.
- Non-canonical schemas are refused: bytes after the first NUL that are not
  all NUL, non-compact JSON, duplicate or empty field names, the name
  `__proto__`, and unsupported ABI types are all `Err`.
- For accepted schemas and canonical return data, `executed_output` output
  length equals the sum of the field widths, and words past the declared
  fields do not change the output.

### 3.5 Compact hashing

- Sensitivity: changing any one of the `request_id`, the
  `AttestationMetadata` fields (`key_version`, `block_height`,
  `outcome_kind`) or the output length changes `compute_attestation_hash`,
  for generated values — generalizing `attestation_hash_binds_every_field_and_output_length`.
- Width is carried by the digest, not the hash: outputs differing only in
  trailing zero bytes may share `compute_attested_output_hash` (documented
  behaviour) but must differ under `compute_attestation_hash`.
- Only `Executed` carries output: `compute_attestation_hash` is `Err` for
  non-empty output under other outcome kinds, for every generated case.

## 4. Chaos and deterministic simulation testing (planned)

Status: **chaos phase 1 landed (PR 5) — seeded drop only.** `SeededDropFilter`
(`integration-tests/src/mpc_fixture/fixture_tasks.rs`) drops a seeded fraction
of one node's outgoing messages via
`MpcFixtureBuilder::with_seeded_drop_filter`; delay, reorder, duplicate,
partition, reorg, and the S1/S4/liveness checkers are planned follow-ups, not
implemented. The rest of this section designs the scheduler around the fixture
that already exists and names the determinism work that has to land before a
seed means anything.

### 4.1 Hook point: the existing fixture

`integration-tests/src/mpc_fixture/` already runs in-process MPC nodes
behind a mock network, and its builder already exposes the seams a fault
scheduler needs:

- Per-node outgoing message filtering: `MpcFixtureBuilder::with_outgoing_message_filter`
  installs a `MessageFilter` (`integration-tests/src/mpc_fixture/fixture_tasks.rs`)
  over every `SendMessage` a node sends — the drop hook. Today it is a
  static predicate supplied by a test; the scheduler makes it a
  time-varying, seeded decision.
- Chain-event filtering per node: `with_chain_event_filter` and `ChainEventFilter`
  (`builder.rs`), which drops or holds chain events for one node — the
  partition hook for the indexing side.
- Message observation: `with_message_collector` and the `CollectMessages`
  trait (`message_collector.rs`), which already record forwarded vs dropped
  per link — the scheduler's evidence trail and the checkers' input.
- Mock chains: `MockStream` / `MockIndexer` (`mock_stream.rs`) feed blocks
  to every node; `MockChain::set_filter` re-points delivery per node.

The planned change (PR 5, §5) adds one component on top of these hooks: a
seeded fault scheduler that owns the `MessageFilter` closures and the chain
event filters for a run, deciding per message and per event whether to
deliver now, deliver after a seeded delay, deliver twice, deliver out of
order, or drop — and per node whether to partition it, crash it and restart
it, on a seeded schedule. No node code changes: all faults are injected at
the fixture boundary, which is also what keeps the scheduler usable against
unmodified protocol code.

### 4.2 The determinism problem

A seeded scheduler is only half of DST. The run must be a function of the
seed, and today it is not: fixture and node code draw from unseeded sources
in several places, for example:

- `rand::thread_rng()` peer shuffling in `chain-signatures/node/src/backlog/consensus.rs`,
  and retry jitter in `chain-signatures/chain-integration-core/src/utils/retry/gate.rs`.
- `OsRng` in `integration-tests/src/containers.rs` (Cait-Sith triple dealing
  for container-backed setups) and `StdRng::from_entropy()` in
  `chain-signatures/keys/src/hpke.rs`.
- Wall-clock timeouts throughout the fixture (`FixtureConfig` timeouts in
  `builder.rs`) and production `MSG_TIMEOUT` behaviour: a "delay" fault
  measured in real milliseconds makes the same seed produce different runs
  on a loaded machine.

Planned approach, in order: (1) the scheduler owns a single seeded RNG and
every fault decision draws from it; (2) fixture-only randomness (key
generation for fixture nodes, peer shuffling during tests) is routed through
a seedable RNG injected by the builder, following the existing
clock-injection pattern of [conventions.md](conventions.md#testing)
(`Throttle::check_at` beside `Throttle::check`); (3) delays are logical —
the scheduler holds messages for a seeded number of *scheduler steps*, and
only then maps steps to durations, so replay does not depend on machine
load. Production randomness that is load-bearing for security (real key
generation, real signatures) stays unseeded; DST seeds the test harness
around it, and the checkers in §4.3 are written to hold regardless of which
valid keys or shares a given seeded run produced. Anything that cannot be
made a function of the seed is recorded in the run log (§4.4) or the run is
labelled non-replaying and kept out of the nightly gate.

### 4.3 Checkers

Checkers run at the end of a chaos run (and, for the safety ones, over the
recorded message log) and assert properties already stated in
[protocol-properties.md](protocol-properties.md). IDs below are that doc's,
cited as *protocol-properties S1* etc. — not to be confused with the
same-named IDs in [checkpoints.md](checkpoints.md):

- *protocol-properties S1* (one-shot artifacts consumed at most once): over
  the recorded log, no presignature is used in signature shares for more
  than one signature generation, and no triple pair for more than one
  presignature — including across crash-restart faults, which is where a
  resurrected share would show up.
- *protocol-properties S4* (instance-local agreement): any two honest
  participants reaching the generating phase of the same instance record
  the same participant list, or both abort.
- Liveness after heal ([protocol-properties.md](protocol-properties.md#4-liveness)):
  once the scheduler stops injecting faults and partitions heal, requests
  admitted during the fault window eventually complete — the run's own
  version of *L1, signature progress*, asserted with a bounded `just tf`-scale
  timeout, not the production bound.

Checkpoint agreement (*checkpoints S1*: correct nodes at a height hold the
same backlog) is checkable in the same harness once checkpoint traffic is
driven, and is the natural first checker for the reorg scenario in §4.4.

### 4.4 Scenarios and the nightly seed matrix

Planned scenarios, smallest first:

1. **Drop storm:** the scheduler drops a seeded fraction of messages for a
   bounded window, then heals; checker: liveness-after-heal.
2. **Partition:** one node (then a minority, then a threshold-sized subset)
   is cut off from all peers and from chain events, then healed; checkers:
   S1, S4, liveness-after-heal.
3. **Crash-restart:** a node is dropped mid-posit and restarted from its
   fixture state; checker: S1 (no artifact is consumed twice across the
   restart).
4. **Reorg:** the mock stream serves a conflicting finalized history. This
   needs an extension that does not exist today: `MockStream`
   (`mock_stream.rs`) only progresses block height forward
   (`progress_block_height`, `prepare_block_of_*`), so the planned change
   adds a reorg primitive that replaces suffix blocks, letting the node's
   existing regression path (`Backlog::regress`,
   `chain-signatures/node/src/backlog/mod.rs`) run under seeded timing.
   Checker: *checkpoints S1* after the nodes re-agree, plus no signed
   request from the orphaned suffix.

Nightly matrix (planned): a fixed set of scenario × seed-count combinations
run on a schedule, not per-PR — one seed per scenario per PR-sized run via
`just tf` remains possible during development, but the matrix that gates
"did we break determinism or safety under faults" runs nightly, with every
accepted seed added to a checked-in seed list so a failure is replayable by
command (§6). Seed counts grow only when a scenario's runtime budget (§7)
still fits the nightly window.

### 4.5 Exemplars

Prior art this design copies, one line each:

- FoundationDB's deterministic simulation testing — one seeded simulator
  drives the whole system and replays failures from the seed:
  <https://github.com/apple/foundationdb/blob/main/documentation/sphinx/source/testing.rst>.
- TigerBeetle's VOPR (view/operation simulator) — seeded clients against a
  simulated cluster with deterministic replay of every run:
  <https://github.com/tigerbeetle/tigerbeetle>.
- Malachite (Informal Systems) — model-based testing with Quint models and
  trace (ITF) checking of consensus executions:
  <https://github.com/informalsystems/malachite>.

## 5. Rollout (planned work)

The programme lands as a stack of five changes, each reviewable on its own
and each building on the previous branch. **Only the first row is this
change; rows 2–5 are planned — not implemented.** Stack discipline: PR 2
bases on PR 1's branch, PR 3 on PR 2's, and so on, until the stack lands in
order and each is re-based onto `develop`.

| Step | Change | Delivers |
|---|---|---|
| PR 1 | This document (`docs/fuzzing-and-chaos-testing-strategy`) | The strategy: fault-model distinction, scope, invariants, chaos design, rollout, triage rules. No code. |
| PR 2 | Property tests for the wire codecs (landed for `mpc-tron-wire` and `mpc-zcash-wire`) | `proptest` generators and round-trip/non-canonical property tests for `mpc-tron-wire` and `mpc-zcash-wire` (§2.1, §3.2, §3.3), following the dependency policy in [dependencies.md](dependencies.md). |
| PR 3 | Property tests for the Midnight codec and compact hashing (landed for `mpc-midnight-respond-codec` and `mpc-compact-hashing`) | Generators for output schemas and return data for `mpc-midnight-respond-codec`, sensitivity properties for `mpc-compact-hashing` (§3.4, §3.5). |
| PR 4 | `cargo-fuzz` targets, nightly (landed for `mpc-tron-wire` and `mpc-zcash-wire`) | Fuzz targets `tx_parse`/`address_parse` (Tron) and `tx_parse`/`signature_parse`/`carrier_parse` (Zcash), seeded from the golden corpora of §2.1 with a checked-in `seed-*` corpus per target (§6.1), run only by the nightly `.github/workflows/fuzz-nightly.yml` (schedule/`workflow_dispatch`, never a PR gate); crashes become regression corpus entries (§6). Fuzz targets for `mpc-midnight-respond-codec` and `mpc-compact-hashing` are an explicit follow-up, not part of PR 4. |
| PR 5 | Seeded chaos fixture — phase 1: seeded drop (landed): `SeededDropFilter` + `MpcFixtureBuilder::with_seeded_drop_filter` in `integration-tests`, with unit tests and one fixture signing test under seeded drops | Phase 1 only: seeded drop. Delay, reorder, duplicate, partition, reorg, the S1/S4/liveness checkers, the nightly seed matrix, and seedable fixture randomness remain planned follow-ups (§4). |

Follow-ups, explicitly **after** the stack and tracked separately:

- Checkpoint CBOR fuzz target (`decode_checkpoint`, §2.2).
- Per-chain RPC JSON fuzz targets (§2.2).
- A Kani pilot on one small, self-contained invariant (a compact-hashing
  sensitivity lemma is the natural candidate) to learn what proof costs here
  before committing to more. Planned evaluation only.
- A loom/shuttle evaluation for the message-passing core: loom-style
  checking needs the protocol code behind a tractable abstraction, which it
  is not today; the evaluation decides whether a shuttle-style async runtime
  swap in the fixture is worth more than the seeded scheduler. Planned
  evaluation only.

## 6. Running and triage

Commands today (per [conventions.md](conventions.md#testing) and the
`justfile`): unit tests via `just tu` or
`cargo nextest run -p <crate>`, fixture tests via `just tf`. The commands
below marked *planned* exist only after their rollout step lands.

| Phase | Run | Source of truth |
|---|---|---|
| Unit / golden tests (today) | `cargo test -p mpc-tron-wire` (likewise `mpc-zcash-wire`, `mpc-midnight-respond-codec`, `mpc-compact-hashing`), or `just tu <filter>` | `tests/golden.rs` per crate; inline `#[cfg(test)]` modules |
| Property tests (planned, PRs 2–3) | `cargo test -p <crate>` — `proptest` cases run as ordinary tests and shrink failures in place | Generators live beside the codec; a failure prints the shrunk value |
| Fuzz targets (planned, PR 4) | `cargo fuzz run <target>` locally; nightly workflow in CI with a fixed time budget per target | Seed corpus checked in per target (§6.1); nightly only, never a PR gate |
| Chaos runs (planned, PR 5) | `just tf <chaos-test>` with a seed from the checked-in seed list; the seed is printed at run start and on any failure | §4.4 matrix; a failing seed must replay with the same command |
| Full gate (today) | `just ci` with `RUSTFLAGS=-Dwarnings` | Unchanged by this programme; fuzz and chaos runs are additional signals, not replacements |

### 6.1 Corpus and seed policy

- Each fuzz target owns a checked-in seed corpus directory next to the
  target (the `cargo-fuzz` convention: a corpus directory per target under
  the crate's `fuzz/` tree). Seeds come from the golden fixtures of §2.1 —
  recorded transactions and oracle vectors are the highest-value starting
  points because they are already known-valid encodings.
- Every crash found by fuzzing, by a property test, or in production becomes
  two permanent artifacts before the fix: the minimized input in the
  target's regression corpus, and a test (or corpus entry) that replays it.
  This is [bench.md](bench.md)'s incident-to-scenario rule applied to
  crashes.
- Chaos seeds are checked in with the scenario that owns them; a seed that
  found a bug stays in the list after the fix as a regression seed.
- Corpora are inputs, not oracles: they prove "does not crash", never
  "decodes correctly". Correctness stays with the golden vectors and the
  property invariants of §3.

### 6.2 Finding SLA

- A parser crash (panic, abort, hang, unbounded allocation on any input
  reachable from the network, a chain, or stored state) files an issue the
  same day it is found, with the minimized input attached.
- The fix PR adds the regression corpus entry first (or with the fix, in the
  same PR), so the bug is reproducible on the base commit; a fix without a
  corpus entry is incomplete.
- Severity is judged by reachability, not by the harness: a crash reachable
  only from local storage corruption is lower priority than one reachable
  from a peer message or a provider response, because the latter is
  remotely triggerable.
- Chaos checker failures (S1, S4, liveness-after-heal) follow the same rule
  with the seed as the artifact: issue with the replay command, regression
  seed in the same PR as the fix.

### 6.3 What fuzzing and chaos runs do not cover

Fuzzing parsers and running seeded chaos scenarios find bugs; they do not
prove properties. In particular, neither technique proves the consensus
protocol correct: a clean nightly matrix is evidence about the scenarios
and seeds actually run, under the system model of
[system-model.md](system-model.md), not a proof of
[protocol-properties.md](protocol-properties.md) for all schedules. Proof
in the strong sense — model checking the posit and checkpoint protocols
against their stated properties, in the style of the Malachite/Quint
exemplar — is out of scope for this programme and is named as a follow-up
direction only via the Kani and loom/shuttle evaluations in §5. The
properties themselves remain the authority; testing checks the code against
them, it does not replace them.

## 7. Non-goals

- **No production-code changes for testability beyond the fixture seam.**
  The scheduler lives in `integration-tests`; if a chaos scenario seems to
  require a production hook, that is a design question for its own PR, not
  a rider on PR 5.
- **No PR-gating fuzz or chaos runs.** Coverage-guided fuzzing is
  time-boxed and non-deterministic in what it explores per unit time; it
  runs nightly. PR gates stay `just ci` plus, once landed, the property
  tests (which are ordinary deterministic tests).
- **No consensus proof.** See §6.3. Model checking is a separate programme
  with its own design doc if it is ever proposed.
- **No fuzzing of derived serde JSON shapes in the first rollout.**
  Hand-written parsers with canonical-form rules (§2) come first; derived
  types get targets only as follow-ups (§5).
- **No replacement of golden/KAT vectors.** Property and chaos testing
  generalize the vectors; they do not retire them. A codec change that
  breaks a recorded mainnet byte sequence must still fail its golden test.
- **No unseeded "chaos" in CI.** A run that cannot be replayed from a seed
  or a corpus entry is a local debugging aid, never a gate and never
  evidence in a PR description.

## 8. Alternatives considered

| Choice | Alternative | Why rejected |
|---|---|---|
| Three separate techniques (§1) | One tool for everything ("just fuzz the node") | Byte fuzzing cannot assert S1 or liveness; a chaos harness cannot explore parser byte-space efficiently. The fault models differ, so the oracles and replay units differ. |
| Seeded scheduler over the existing `mpc_fixture` | A new simulation binary or a full discrete-event rewrite | `mpc_fixture` already has the drop hook, chain-event filters, collectors and mock streams (§4.1); rebuilding them would spend the budget on plumbing instead of scenarios. |
| Logical (step-based) delays | Real-time sleeps in the scheduler | Real-time delays make replay load-dependent, which breaks the seed contract (§4.2) — the exact failure DST exists to avoid. |
| Nightly fuzz/chaos, PR-gated property tests | Gate PRs on short fuzz runs | Short runs explore little and flake on time budgets; property tests are deterministic and shrink locally, so they belong in `cargo test`. |
| Kani/loom as evaluated follow-ups | Adopt a verifier in PR 1–5 | Neither fits today's code shape without a prior abstraction investment (§5); piloting one invariant first prices that investment honestly. |
