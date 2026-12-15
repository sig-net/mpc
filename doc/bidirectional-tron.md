# Bidirectional calls: Tron

What a Tron target chain adds to the bidirectional calls design. Start at
[bidirectional-calls.md](bidirectional-calls.md), which defines the terms.
M6 is in
[bidirectional-design.md §1.3](bidirectional-design.md#13-mpc-network).

## 1. Inclusion rules

Tron rejects a transaction whose ID is already on chain. A block can include
a transaction only if the transaction's `expiration` is after the parent
block's timestamp, by at most 24 h (java-tron's
`MAXIMUM_TIME_UNTIL_EXPIRATION`), and the transaction's reference block is
on the chain. Each block takes a later 3-second slot than its parent.

## 2. History

Beyond History
([bidirectional-calls.md §3.3](bidirectional-calls.md#33-assumptions)),
Tron's expiry check (Section 4) also needs final blocks by height, with their
IDs and complete transaction lists.

## 3. Tron transaction

The request's `txParams` for Tron carries the transaction's fields: the
reference block fields (`ref_block_bytes`, `ref_block_hash`),
`timestamp`, `expiration` and `fee_limit`, the target contract, call
value and call data, the way `evmType2` carries chain id and nonce.
Nodes assemble the protobuf `raw` message from them, fixing the contract
type to `TriggerSmartContract` and setting `owner_address` from the
request's derived key. They neither fill nor refresh any field and read
nothing from Tron. The signed digest is sha256 of those bytes, which is
also the transaction ID
([bidirectional-calls.md §2](bidirectional-calls.md#2-vocabulary)).

The transaction for `txParamType = tronTriggerSmartContract`, a
`TriggerSmartContract` call.

| field | type | meaning |
|---|---|---|
| `refBlockBytes` | `bytes(2)` | the reference block height's low two bytes, big-endian |
| `refBlockHash` | `bytes(8)` | the reference block id's bytes 8..16 |
| `timestamp` | `u64` | milliseconds |
| `expiration` | `u64` | milliseconds |
| `feeLimit` | `u64` | sun |
| `contractAddress` | `bytes(21)` | the target contract, `0x41` followed by its 20-byte address |
| `callValue` | `u64` | sun |
| `calldata` | optional `{ selector: bytes(4), noWords: u16, words: bytes(32)[w] }` | absent for a plain transfer; `words` are canonical ABI words, `noWords` of them used |

The variable-length part is one capacity, `w` calldata words, plus a count
of how many leading slots are used.

The digest `D_tron(txParams)`:

```
noWords  = calldata present ? calldata.noWords  : 0
selector = calldata present ? calldata.selector : bytes(4) of zero
require noWords <= w

acc = H(E[
    HashDomain.tronTriggerSmartContractTxHeader: u8,
    refBlockBytes: bytes(2),
    refBlockHash: bytes(8),
    timestamp: u64,
    expiration: u64,
    feeLimit: u64,
    contractAddress: bytes(21),
    callValue: u64,
    calldata present: bool,
    selector: bytes(4),
    noWords: u16
])

for each calldata word at index < noWords, in order:
    acc = H(E[
        HashDomain.tronTriggerSmartContractTxWord: u8,
        acc: hash,
        word: bytes(32)
    ])

D = bytes32(acc)
```

The request id of a Tron request is
[bidirectional-wire.md §2](bidirectional-wire.md#2-request-id-requestidpreimagev1) with
`txParamsDigest = D_tron(txParams)`. `txParamType` names the type of
`txParams`, so a request whose `txParams` is a
`TronTriggerSmartContractTxParams` must have
`txParamType = tronTriggerSmartContract`, and is refused otherwise.

## 4. Tron expiry (M6)

By the inclusion rules in Section 1 (expiration at most 24 h after the parent
block, one block per later 3-second slot), every block that can include tx
lies in `[max(0, expiry_block(tx) - 28,800), expiry_block(tx)]`, since 24 h
holds 28,800 slots.

TaPoS can only shorten the walk. `refBlockBytes` gives the reference height
modulo 65,536, so at most one block in that window can be the reference. The
walk starts at that block when bytes `8..16` of its ID equal `refBlockHash`,
and at the window's start otherwise; that start through `expiry_block(tx)`
is the *packable span*.

`expiry_scan(tx)` returns Included on finding tx's ID, Absent only after
reading every block in the packable span with its complete transaction list
and finding no inclusion, and Deferred when a required read is unavailable
or incomplete.

Catch-up resumes the scan. The head only gates it, and the attestation
always carries `expiry_block(tx)`.

## 5. Output recovery

The MPC reads the executed transaction's receipt with
`/walletsolidity/gettransactioninfobyid`. The receipt's `contractResult` field carries the top call's return
data (the same bytes `callTracer`'s top frame yields on EVM). A client
retrieves the receipt, decodes that data with the request's
`outputDeserializationSchema` and re-serializes it in the source chain's
encoding, reproducing the MPC's conversions. Events are not read: a
contract that reports a result only through an event has no output, same as on EVM.

## 6. Notes

* Tron has no cancel transaction that uses up a request's replay protection
  ([bidirectional-design.md §3](bidirectional-design.md#3-notes)): a Tron
  entry lasts until `expiry_block(req.tx)`, however far its expiry. For a
  request made with `expiry_block(req.tx) <= last_seen[target]`, C3c
  ([bidirectional-design.md §1.1](bidirectional-design.md#11-library-inside-the-application-contract))
  drops the M6 response, so the MPC entry ends but the application entry
  stays outstanding. Applications must not submit such requests.

* A Tron transaction carries no chain id, so it commits to no network.
  Its reference block is a validity condition, like the EVM nonce, and
  the MPC signs without reading either. A transaction whose reference
  block is not on the watched network never executes there and is answered
  Unviable at `expiry_block(req.tx)`, but it can execute on a network that
  holds that block. This is harmless: every MPC
  deployment has its own root key, so the derived address holds nothing
  elsewhere.
* Future enhancement: indexed Tron expiry. An authoritative negative
  result from a full-history transaction-ID index synchronized through a
  final head past expiry could replace the packable walk while still
  attesting at `expiry_block(req.tx)`, settling expired requests without
  block reads and clearing the MPC backlog through normal Response handling.
  Today's
  empty response is inconclusive: provider lag, pruning and index
  completeness need vendor-backed guarantees before it can attest absence.
