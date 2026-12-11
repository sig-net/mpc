# Chain integration capability and settings matrix

Current and planned chain-integration capabilities, with settings classified as
static, deployment-wide, or node-local.

The matrices use these labels for role availability and implementation status:

- **Config-gated:** the role is implemented and constructed when its chain
  configuration is present.
- **Planned:** the row describes required work, not production behavior.

## Settings

Settings are classified by whether they define protocol semantics, describe the
deployment, or configure one node.

- **S - static protocol semantics:** [chain identity](account-derivation.md#chain-identification)
  (the mainnet CAIP-2 ID whatever network a deployment executes on, so Sepolia
  signs as `eip155:1`), and deterministic request/response rules: the
  [bidirectional-calls](bidirectional-calls.md) rules apply to every chain, but
  the signing scheme a target accepts and whether a source emits `Unviable` are fixed per chain.
- **D - deployment-wide values:** values shared by every node, including
  contracts/programs, execution networks, [`checkpoint_interval`](checkpoints.md#7-implementation-status),
  finality/observation/response expectations, and stall/feed-stall budgets.
- **L - local operations:** endpoints, credentials, enablement, storage, and
  node-local worker timing/retry policy.

**S/D/L** describe sharing scope, and suffixes show only the current delivery
mechanism: **· CLI/env** or **· constant**. A **D** value supplied through
CLI/env must still match on every node, and a **D · constant** changes with a
release.

> **Example:** [`ChainConfig`](../chain-signatures/primitives/src/chain.rs) fields
> `expected_finality_time_secs`,
> `expected_observe_latency_secs`,
> `expected_response_time_secs`, `stall_timeout_secs`, and
> `feed_stall_timeout_secs` are **D · constant**: chain-wide release values, not per-node tuning.

## Processing paths

The matrices use **C1–C5** for these processing paths. C1 and C4 cover plain
and bidirectional source flows, and C2 and C3 belong to the
[bidirectional MPC flow](bidirectional-calls.md#43-mpc-network).

- **C1 - source admission and supervision:** source indexers emit requests and
  response observations, and supervised streams admit requests and track progress.
- **C2 - target admission and construction:** validate the target, transaction,
  and schemas, then construct the signed transaction and register its execution
  watch after the first-leg response.
- **C3 - execution and final response:** produce the final source response from
  target observations. Unexecutable outcomes are `Unviable` for Midnight sources
  and `Failed` elsewhere.
- **C4 - publishing:** publish source responses with dispatch, retries, and
  failover.
- **C5 - checkpoint voting and recovery:** nodes vote on Ethereum, Solana,
  Canton, and Midnight checkpoints through the governance contract on NEAR.
  Settled checkpoints drive backlog recovery and supervision
  ([checkpoint contract](checkpoints.md#2-digest-and-interfaces)).

## Governance chain

NEAR is neither a source nor a target; it appears here only because the
[governance contract](glossary.md#governance-contract) is deployed on it, so
its settings are required rather than config-gated.

| Chain | Network selection | Settings |
|---|---|---|
| **NEAR** | Implicit: mainnet, no network flag. | **S:** `near:mainnet`, no checkpoints. **D · CLI/env:** `mpc_contract_id`. **L · CLI/env:** `--near-rpc`, `--account-id`, `--account-sk`. |

## Capability matrices

Apart from the governance chain above, a chain can be a source, a target, or
both. Source request/response handling (C1/C4), target signing (C2), and
execution watching (C3) are separate capabilities.

### Source capabilities

Source indexing and C4 publishing share one config gate on Ethereum, Solana,
Canton, and Midnight. Without it, both are disabled.

| Source | Request types | Responses | Network selection | Network-wide settings |
|---|---|---|---|---|
| **Ethereum** | Plain | Config-gated publishing. | Explicit: `EthNetwork` **D · CLI/env** - Mainnet/Sepolia. | **S:** `eip155:1` identity. **D · CLI/env:** `contract_address`. **D · constant:** checkpoints every 20 blocks. |
| **Solana** | Plain + [bidirectional](glossary.md#bidirectional-request) | **S:** Borsh responses, config-gated publishing. | Implicit: RPC **L** + `program_address` **D**. | **S:** fixed mainnet identity. **D · CLI/env:** `program_address`. **D · constant:** checkpoints every 1200 slots. |
| **Canton** | Bidirectional only | **S:** ABI responses, config-gated publishing. | Implicit: ledger APIs **L** + signer IDs **D**. | **S:** synthetic `canton:global`. **D · CLI/env:** `signer_contract_id`, `signer_template_id`. **D · constant:** checkpoints every 50 offsets. |
| **Midnight** | Bidirectional only | **S:** Fab responses, attestation hashing, [`Unviable`](bidirectional-calls.md#2-vocabulary), config-gated publishing. | Node-reported `NetworkId`: Mainnet/Preprod/Preview/Stagenet. | **S:** `midnight:mainnet`. **D · CLI/env:** `central_address`, `responder_address`. **D · constant:** checkpoints every 120 blocks. |

### Target capabilities

For transaction identity, signing, execution proof, replay protection,
finality, and output semantics, see [Target-chain semantics](#target-chain-semantics).

| Target | Target signing (C2) | Unexecutable model (C3) | Execution watcher (C3) | Without configuration | Network selection | Static identity |
|---|---|---|---|---|---|---|
| **Ethereum** | Implemented, signature-dependent txID, EIP-155 semantics via C2 (see below). | Observed nonce replacement resolves siblings, and an unknown nonce taker produces no verdict. | Config-gated with source configuration. | No execution watcher, and the EIP-155 admission check is also skipped. | Explicit: `EthNetwork` **D · CLI/env** - Mainnet/Sepolia. | `eip155:1` |
| **Tron** | Implemented, flat txID, owner/expiry semantics via C2 (see below). | Validity-window expiry via absence walk, and spans beyond its 24-hour walk cap receive no verdict. | Config-gated separately (watcher only). | Admitted/signed requests remain `Executing` without execution/expiry watch. | Implicit: endpoint **L**. | `tron:728126428` |
| **Zcash** (planned) | Planned: single-input P2PKH, ZIP-244 signing, and flat txID (see below). | Planned: outpoint-based sibling resolution. Unknown spenders and cross-source aliases receive no verdict. No validity window. | Planned: config-gated. | Planned: requests remain `Executing` without a watcher. | Planned, explicit: `--zcash-network` **D · CLI/env** - Mainnet/Testnet/Regtest. | `bip122:00040fe8ec8471911baa1db1266ea15` |


### Source → target admission

Admission does not restrict source → target pairs. The source must still
support the target's transaction format, and the pair must be tested. In the
table, `?` means support is unverified. See
[bidirectional-calls implementation status](bidirectional-calls.md#8-implementation-status).

| Source | Ethereum target | Tron target |
|---|---|---|
| **Solana** | Yes | ? |
| **Canton** | Yes | ? |
| **Midnight** | Yes | Yes |

## Target-chain semantics

How a target names, signs, proves, and finalizes a transaction. All **S**
unless marked. A *flat* transaction ID is computable from the unsigned bytes:
known at admission, identical for every signature, and shared by every request
with those bytes ([Section 2](bidirectional-calls.md#2-vocabulary)). *Finality*
is what the MPC treats as a final block
([Section 3.3](bidirectional-calls.md#33-assumptions)), and it must be the same on
every node.

| Target | Transaction family | Transaction ID | Signing | Execution proof | Replay protection | Finality (**D**) | Output |
|---|---|---|---|---|---|---|---|
| **Ethereum** | EIP-1559 type 2: `to`, value, calldata, fees, nonce, access list | keccak256 of the signed RLP, one ID per signature | ECDSA over keccak256(unsigned RLP), with `v, r, s` traveling in the transaction | Receipt of an ID our own signature produced, `status`, and return data that decodes against the schema | Account nonce | Finalized blocks (~32-slot batches) | `debug_traceTransaction` top frame |
| **Tron** | `TriggerSmartContract`: reference block, timestamp/expiration, fee limit, contract, value, calldata, owner derived | sha256(raw) - flat, signatures do not change it | ECDSA over the txID, with the raw bytes as the preimage, and 65-byte `r‖s‖v` appended | Receipt of the flat ID. The owner address is inside the raw bytes, so a hit is this request's transaction. `receipt.result` classification. | TaPoS reference block + `expiration` | Solidity router (~60 s) | `contractResult` |
| **Zcash** (planned) | Single-input P2PKH spend, up to two P2PKH outputs, and consensus branch ID | ZIP-244 txid - flat, excludes `scriptSig` | ECDSA over ZIP-244 sighash, with the carrier supplying the prevout amount and script | Flat-ID hit plus byte-equal unsigned body, derived-P2PKH binding, and per-member signature verification | Outpoint | 72 confirmations at NU7 (25 s blocks, ≈ 30 min), with active-chain and block-hash checks | None: source-schema defaults |
