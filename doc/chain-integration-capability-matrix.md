# Chain integration capability and settings matrix

Current and planned chain-integration capabilities, with settings classified as
static, deployment-wide, or node-local. The **chain integration playbook**
(follow-up PR) will describe how to add an integration.

The matrices use these labels for role availability and implementation status:

- **Config-gated:** the role is implemented and constructed when its chain
  configuration is present.
- **Always-on:** the runtime role is constructed regardless of optional chain
  configuration.
- **Static target support:** target preparation/signing remains registered
  independently of watcher configuration; config-dependent admission checks are
  called out explicitly.
- **Planned:** the row describes required work, not production behavior.
- **Not implemented:** the chain has no production implementation of this role.

## Settings

Settings are classified by whether they define protocol semantics, describe the
deployment, or configure one node.

- **S — static protocol semantics:** [chain identity](account-derivation.md#chain-identification),
  reused across dev/test networks, and deterministic request/response rules,
  including target signing schemes and `Unviable` support.
- **D — deployment-wide values:** values shared by every node, including
  contracts/programs, execution networks, [`checkpoint_interval`](checkpoints.md#7-implementation-status),
  finality/observation/response expectations, and stall/feed-stall budgets.
- **L — local operations:** endpoints, credentials, enablement, storage, and
  node-local worker timing/retry policy.

**S/D/L** describe sharing scope; suffixes show only the current delivery
mechanism: **· CLI/env** or **· constant**. A **D** value supplied through
CLI/env must still match on every node; a **D · constant** changes with a
release.

> **Example:** [`ChainConfig`](../chain-signatures/primitives/src/chain.rs) fields
> `expected_finality_time_secs`,
> `expected_observe_latency_secs`,
> `expected_response_time_secs`, `stall_timeout_secs`, and
> `feed_stall_timeout_secs` are **D · constant**: chain-wide release values, not per-node tuning.

## Consumer paths

- **C1 — source admission/supervision:**
  [`spawn_indexers`](../chain-signatures/node/src/cli/mod.rs) →
  [`run_supervised`](../chain-signatures/node/src/stream/supervisor.rs) →
  [`handle_chain_event`](../chain-signatures/node/src/stream/mod.rs) →
  [`process_sign_request`](../chain-signatures/node/src/stream/ops.rs) or a
  published-response processor.
- **C2 — target admission/construction:** `process_sign_request` →
  [`SignBidirectionalEventExt::validate`](../chain-signatures/node/src/sign_bidirectional/mod.rs);
  first-leg response →
  [`advance_bidirectional_to_execution`](../chain-signatures/node/src/stream/ops.rs) →
  [`to_bidirectional_tx`](../chain-signatures/node/src/sign_bidirectional/mod.rs) /
  [`sign_and_hash_transaction`](../chain-signatures/node/src/sign_bidirectional/signing.rs) →
  execution watch. [Target support](bidirectional-calls.md#8-implementation-status)
  is static (Ethereum and Tron; Zcash planned), independent of watcher
  configuration.
- **C3 — execution/final response:** watcher
  [`ExecutionConfirmed`](../chain-signatures/primitives/src/events.rs) →
  [`process_execution_confirmed`](../chain-signatures/node/src/stream/ops.rs) →
  `answer_execution` →
  [`respond_bidirectional::CompletedTx`](../chain-signatures/node/src/respond_bidirectional.rs) →
  final source-chain sign request.
- **C4 — publishing:**
  [`ChainStack::publishers`](../chain-signatures/node/src/cli/mod.rs) →
  [`RpcExecutor::dispatch_loop`](../chain-signatures/node/src/rpc/mod.rs) →
  `execute_publish` →
  [`ChainPublisher`](../chain-signatures/chain-integration-core/src/publish.rs).
  Publish failover uses the same path.
- **C5 — checkpoint voting and recovery:** source `ChainEvent::Block` →
  [`process_block_event`](../chain-signatures/node/src/stream/ops.rs) →
  [`Backlog::set_processed_block`](../chain-signatures/node/src/backlog/mod.rs) →
  `CheckpointDigest` →
  [`RpcExecutor::vote_checkpoint`](../chain-signatures/node/src/rpc/mod.rs) →
  [governance `vote_checkpoint`](../chain-signatures/contract/src/lib.rs).
  Settled digests read by `update_contract_data` flow through
  [`checkpoint_watchers`](../chain-signatures/node/src/cli/mod.rs) /
  `checkpoints_rx` into supervisor/backlog recovery. See the
  [checkpoint contract](checkpoints.md#2-digest-and-interfaces).

## Capability matrices

Source event production, source response construction/publishing (C4), target
transaction preparation/signing (C2), and target execution observation (C3)
vary independently. A chain can appear in both tables.

**Operational details:** test environments, fixture provenance, CI commands and
tiers, live validation, and chain-specific tool/vendor versions belong to the
playbook, not this matrix. The network columns below cover only identity and
selection.

### Source capabilities

| Source | Event production / request types | Response construction / publishing | Absent configuration | Networks / selection | Network-wide settings |
|---|---|---|---|---|---|
| **NEAR** (test only) | Test-only [plain](glossary.md#plain-sign-request); production not implemented. | Integration tests only; publisher always registered. | Not config-gated; test publisher is always-on. | Implicit: RPC **L** + `mpc_contract_id` **D**. | **S:** `near:mainnet`; no checkpoints. **D · CLI/env:** `mpc_contract_id`. |
| **Ethereum** | Plain | Config-gated publishing. | No source indexer or response publisher. | Explicit: `EthNetwork` **D · CLI/env** — Mainnet/Sepolia. | **S:** `eip155:1` identity. **D · CLI/env:** `contract_address`. **D · constant:** checkpoints every 20 blocks. |
| **Solana** | Plain + [bidirectional](glossary.md#bidirectional-request) | **S:** Borsh responses; config-gated publishing. | No source indexer or response publisher. | Implicit: RPC **L** + `program_address` **D**. | **S:** fixed mainnet identity. **D · CLI/env:** `program_address`. **D · constant:** checkpoints every 1200 slots. |
| **Canton** | Bidirectional only | **S:** ABI responses; config-gated publishing. | No source indexer or response publisher. | Implicit: ledger APIs **L** + signer IDs **D**. | **S:** synthetic `canton:global`. **D · CLI/env:** `signer_contract_id`, `signer_template_id`. **D · constant:** checkpoints every 50 offsets. |
| **Midnight** | Bidirectional only | **S:** Fab responses, attestation hashing, [`Unviable`](bidirectional-calls.md#2-vocabulary); config-gated publishing. | No source indexer or response publisher. | Node-reported `NetworkId`: Mainnet/Preprod/Preview/Stagenet. | **S:** `midnight:mainnet`. **D · CLI/env:** `central_address`, `responder_address`. **D · constant:** checkpoints every 120 blocks. |

Tron and planned Zcash have no source role.

### Target capabilities

For transaction identity, signing, execution proof, replay protection,
finality, and output semantics, see [Target-chain semantics](#target-chain-semantics).

| Target | Transaction preparation / signing (C2) | Unexecutable model (C3) | Execution observation (C3) | Absent configuration | Networks / selection | Network-wide settings |
|---|---|---|---|---|---|---|
| **Ethereum** | Static target support; signature-dependent txID; EIP-155 semantics via C2 (see below). | Observed nonce replacement resolves siblings; an unknown nonce taker produces no verdict. | Config-gated. | No execution watcher; the EIP-155 admission check is also skipped. | Explicit: `EthNetwork` **D · CLI/env** — Mainnet/Sepolia. | **S:** `eip155:1` target identity and signing semantics. |
| **Tron** | Static target support; flat txID; owner/expiry semantics via C2 (see below). | Validity-window expiry via absence walk; spans beyond its 24-hour walk cap receive no verdict. | Config-gated. | Admitted/signed requests remain `Executing` without execution/expiry watch. | Implicit: endpoint **L**. | **S:** `tron:mainnet` target identity and transaction/expiry semantics; no checkpoints. |
| **Zcash** (planned) | Planned static target support; flat txID (ZIP-244); single-input P2PKH family (see below). | Planned: same-source identical bytes refused at admission; a confirmed same-outpoint sibling with different bytes resolves ours; unknown spenders and cross-source aliases receive no verdict; no validity window. | Planned: config-gated. | Planned: admitted/signed requests remain `Executing` without execution/expiry watch. | Planned, explicit: `--zcash-network` **D · CLI/env** (required with the endpoint; checked against `chain` and the genesis block) — Mainnet/Testnet/Regtest. | **S:** `bip122:00040fe8ec8471911baa1db1266ea15` identity, ZIP-244 digests, branch-id table NU5–NU7 (grows per network upgrade). **D · constant:** `confirmations = 72` at NU7; no source checkpoints. |

NEAR, Solana, Canton, and Midnight have no target role.

### Source → target admission

Admission has no per-pair allowlist: each production bidirectional source can
target each implemented target, subject to the normal transaction and schema
validation. See
[bidirectional-calls implementation status](bidirectional-calls.md#8-implementation-status).

| Source | Ethereum target | Tron target |
|---|---|---|
| **Solana** | Yes | ? |
| **Canton** | Yes | ? |
| **Midnight** | Yes | Yes |

Examples of pair-specific real-stack integration tests:

- Solana → Ethereum:
  [`test_solana_eth_bidirectional_flow`](../integration-tests/tests/cases/chains.rs).
- Canton → Ethereum:
  [`test_canton_eth_bidirectional_flow`](../integration-tests/tests/cases/canton.rs).
- Midnight → Ethereum:
  [`midnight_to_ethereum_to_midnight_consumes_caller_response`](../integration-tests/tests/cases/midnight_stream.rs).

### Cross-role notes

- [Unexecutable outcomes](../chain-signatures/chain-integration-core/src/indexer.rs)
  are **S** target semantics: Midnight sources encode `Unviable`; other sources
  encode `Failed`. This is independent of watcher enablement.
- Source indexing and C4 publishing share one config gate on Ethereum, Solana,
  Canton, and Midnight.
- Ethereum watching also shares the source indexer/config. Tron configures only
  its watcher.
- NEAR is only the governance contract chain in production, not a supported
  production source or target. `NearGovernanceClient` is **always-on**: it reads
  protocol state/config/checkpoints and submits governance/checkpoint votes
  through `RpcExecutor`. The always-registered NEAR publisher is used only in
  integration tests and might be removed soon.
- Remaining configuration is **L**: per-node endpoints, credentials, enablement,
  storage, and node-local worker timing/retry policy. These live in the chain
  config and chain-crate defaults; Midnight also has node-local DUST storage.

## Target-chain semantics

How a target names, signs, proves, and finalizes a transaction. All **S**
unless marked. A *flat* transaction ID is computable from the unsigned bytes:
known at admission, identical for every signature, and shared by every request
with those bytes ([Section 2](bidirectional-calls.md#2-vocabulary)). *Finality*
is what the MPC treats as a final block
([Section 3.3](bidirectional-calls.md#33-assumptions)); it must be the same on
every node.

| Target | Transaction family | Transaction ID | Signing | Execution proof | Replay protection | Finality (**D**) | Output |
|---|---|---|---|---|---|---|---|
| **Ethereum** | EIP-1559 type 2: `to`, value, calldata, fees, nonce, access list | keccak256 of the signed RLP — one ID per signature | ECDSA over keccak256(unsigned RLP); `v, r, s` travel in the transaction | Receipt of an ID our own signature produced; `status`; return data decodes against the schema | Account nonce | Finalized blocks (~32-slot batches) | `debug_traceTransaction` top frame |
| **Tron** | `TriggerSmartContract`: reference block, timestamp/expiration, fee limit, contract, value, calldata; owner derived | sha256(raw) — flat: signatures do not change it | ECDSA over the txID; the raw bytes are the preimage; 65-byte `r‖s‖v` appended | Receipt of the flat ID; the owner address is inside the raw bytes, so a hit is this request's transaction; `receipt.result` classification | TaPoS reference block + `expiration` | Solidity router (~60 s) | `contractResult` |
| **Zcash** (planned) | One P2PKH input (outpoint, amount) + up to two P2PKH outputs + consensus branch id; single input because each input needs its own signature | ZIP-244 txid — flat: excludes `scriptSig` | ECDSA over the ZIP-244 signature digest: the txid tree plus the prevout amount and script, which the transaction does not carry (carrier trailer); DER ‖ `0x01` + pubkey in `scriptSig` | A flat-ID hit is a candidate only: per member, byte-equal unsigned body, derived-P2PKH binding, and a signature that verifies under that member's amount and script | Outpoint | k confirmations — 72 at NU7 (25 s blocks, ≈ 30 min) — with reorg checks (`in_active_chain`, block hash at height) | None: source-schema defaults |

- **Flat IDs and G4.** Tron and Zcash IDs are flat, so a node can look an
  execution up without its signature — but it registers watches only after the
  first-leg `Signature` event moves an entry to `Executing`. A shared, tracked
  discrepancy with [G4](bidirectional-calls.md#32-guarantees); the Zcash wording
  stays qualified until it is fixed for both.
- **Why only Zcash proves per member.** Tron signs the bytes the ID covers, so a
  flat-ID hit is this request's transaction. Zcash's signature digest adds data
  the ID does not cover (the prevout amount and script), so two requests can
  share an ID while differing in amount or key; a hit is attested only after the
  returned `scriptSig` verifies under that member's amount and derived key.
- **Upgrade cadence.** The Zcash branch-id table changes at every network
  upgrade; the family itself activates from a coordinated source height, never
  on deploy.
