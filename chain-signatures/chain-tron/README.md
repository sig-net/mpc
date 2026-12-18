# mpc-chain-tron

Tron integration for the MPC chain-signatures stack. Tron is a
**destination chain** for bidirectional signing (see
`doc/bidirectional-calls.md`): requests originate on the source chain,
nodes assemble and sign `TriggerSmartContract` transactions, a relayer
broadcasts them, and `TronWatcher` confirms execution by polling
solidified receipts. There is no Tron source indexer and no Tron
contract — the crate is the RPC client plus that execution watcher.
The transaction format — protobuf messages, canonical parsing, signing
derivations, address forms — lives in [`mpc-tron-wire`](../tron-wire).

Core pieces:

- `TronHttp` — wallet and solidity routers, with retry and TronGrid
  API-key support:

| method | endpoint | notes |
|---|---|---|
| `get_now_block` | `/wallet/getnowblock` | head block for ref-block fields |
| `get_genesis_block_id` | `/wallet/getblockbynum` | block 0's provider ID; the startup network identity check |
| `get_now_block_solidity` | `/walletsolidity/getnowblock` | solidified head; the expiry check |
| `broadcast_transaction` | `/wallet/broadcasthex` | `Accepted` / `AlreadyKnown` (`DUP_TRANSACTION_ERROR`) / `Rejected`; congestion errors retry |
| `get_account_balance` | `/wallet/getaccount` | sun; `{}` for accounts the chain has never seen reads as 0 |
| `get_transaction_info_solidity` | `/walletsolidity/gettransactioninfobyid` | `Ok(None)` = not solidified yet |

- `TronWatcher` — polls solidified receipts by txID and resolves
  `Executing` entries whose validity window closed as unexecutable,
  keyed off the backlog so a duplicate flat txID that displaced a watch
  still resolves; an entry found executed instead re-registers its
  watch and resolves through the receipt arm. The expiry attestation
  sits at the deterministic boundary — the first solidified block at
  or past the window's end — so every node signs the same message;
  the walk's bounds, deferrals, and cross-pass memoization are
  documented in `src/expiry.rs`.
  Implements `ChainIndexer` purely as the supervision vehicle (no
  block scanning, no catchup).

## Configuration

The node builds `TronConfig` from its `--tron-*` parameters, which
`mpc-node start --help` lists. `--tron-endpoint` requires `--tron-network`
(or `MPC_TRON_NETWORK`). There is no default, so a Nile deployment that
upgrades without it fails to start rather than silently running against
`mainnet`. Without an endpoint, or when the endpoint serves another network
than `--tron-network`, the node admits and signs Tron targets but nothing
confirms execution or expiry. Before any
watching begins, `TronWatcher` verifies the endpoint serves the configured
network by comparing block 0's provider-supplied ID against the network's
recorded constant (`TronNetwork::genesis_block_id`); a mismatch fails the
watcher's run, which the supervisor then restarts with backoff. This
verifies startup configuration only.

`request_timeout` (10s) and the HTTP `retry` backoff are fixed defaults.
Provider polls run at most `MAX_CONCURRENT_PROVIDER_REQUESTS` (8) at a
time — receipt polls, span derivation and the one block walk — and the
receipt pass finishes before the expiry pass starts.

## Live gate

`tests/live_gate.rs` exercises the full path — assembly, signing,
broadcast, settlement, execution watching, and the expiry leg (a refused
window-closed broadcast attesting `Unviable`) — against a real network
(default Nile). The same sequences run in CI against the recorded
responses in `tests/fixtures/nile/`, served verbatim except the receipt
`id` (the recording's txid belongs to the recording's key).

```sh
TRON_ENDPOINT=https://api.nileex.io \
TRON_PRIVATE_KEY=$(openssl rand -hex 32) \
cargo test -p mpc-chain-tron --test live_gate -- --ignored --nocapture
```

A key with no TRX stops after printing its address — fund it at the
[Nile faucet](https://nileex.io/join/getJoinPage) and re-run.

| env | required | notes |
|---|---|---|
| `TRON_ENDPOINT` | yes | wallet/solidity base URL |
| `TRON_PRIVATE_KEY` | yes | 32-byte hex; pays the fees, no token balance expected |
| `TRON_NETWORK` | no | expected network: `nile` (default), `mainnet`, or `tre`; block 0's served ID must match |
| `TRON_CONTRACT` | no | call target (base58 or hex); default Nile USDT |
| `TRON_TOKEN_ARTIFACT` | no | artifact to deploy via `deploycontract` and target (TRE leg) |
| `TRON_API_KEY` | no | `TRON-PRO-API-KEY` for TronGrid rate limits |
| `TRON_POLL_SECS`, `TRON_DEADLINE_SECS` | no | settle poll (3) and deadline (180) |

Probes: a USDT `transfer` must settle with a txID-matching receipt
(`SUCCESS` asserts the `Transfer` log; a token-less key reverts — both
classify); re-broadcasting the identical bytes must DUP-reject; a call
to a codeless address must come back `CONTRACT_VALIDATE_ERROR`.

### TRE (CI)

`just test-tron-tre` runs the same gate against [TRE](https://hub.docker.com/r/tronbox/tre),
the dockerized single-node java-tron dev chain: pinned `2.0.0`,
deterministic key `0x00…01`, `GateToken` deployed from
`tests/fixtures/tre/` via the node's `deploycontract` API. Rejection
classifications match Nile byte-for-byte and solidification is instant;
`tests/fixtures/nile/` pins the wire shapes, the TRE run covers
mempool admission, signature checks, and execution.

## Tests

Unit tests live with the code. `mpc-tron-wire`'s `tests/golden.rs`
replays recorded mainnet USDT transfers; this crate's
`tests/live_gate.rs` replays the recorded Nile responses above.
