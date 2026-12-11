# Bidirectional calls: EVM

What an EVM target chain adds to the bidirectional calls design. Start at
[bidirectional-calls.md](bidirectional-calls.md), which defines the terms.

## 1. History

On EVM the output is recovered by re-executing the transaction on its parent
block's state, which full nodes prune, so the providers must keep archive
state (History,
[bidirectional-calls.md §3.3](bidirectional-calls.md#33-assumptions)).

## 2. EVM type 2 transaction: EvmType2TxParams

The transaction for `txParamType = evmType2`, an EIP-1559 transaction.
Every variable-length part is a capacity the requesting contract fixes (`w`
calldata words, `e` access-list entries, `k` storage keys per entry) plus a
count of how many leading slots are used. Field order is the EIP-1559 RLP
order.

| field | type | meaning |
|---|---|---|
| `chainId` | `u64` | EIP-155 chain id |
| `nonce` | `u64` | nonce of the derived account |
| `maxPriorityFeePerGas` | `u128` | wei |
| `maxFeePerGas` | `u128` | wei |
| `gasLimit` | `u64` | |
| `to` | `bytes(20)` | recipient |
| `value` | `u128` | wei |
| `calldata` | optional `{ selector: bytes(4), noWords: u16, words: bytes(32)[w] }` | absent for a plain transfer; `words` are canonical ABI words, `noWords` of them used |
| `accessListEntryCount` | `u8` | used entries |
| `accessList` | `{ address: bytes(20), storageKeyCount: u8, storageKeys: bytes(32)[k] }[e]` | EIP-2930 entries, `storageKeyCount` keys used per entry |

The digest `D_evmType2(txParams)`:

```
noWords  = calldata present ? calldata.noWords  : 0
selector = calldata present ? calldata.selector : bytes(4) of zero
require noWords <= w,
        accessListEntryCount <= e,
        and storageKeyCount <= k for every used entry

acc = H(E[
    HashDomain.evmType2TxHeader: u8,
    chainId: u64,
    nonce: u64,
    maxPriorityFeePerGas: u128,
    maxFeePerGas: u128,
    gasLimit: u64,
    to: bytes(20),
    value: u128,
    calldata present: bool,
    selector: bytes(4),
    noWords: u16,
    accessListEntryCount: u8
])

for each calldata word at index < noWords, in order:
    acc = H(E[
        HashDomain.evmType2TxWord: u8,
        acc: hash,
        word: bytes(32)
    ])

for each access-list entry at index < accessListEntryCount, in order:
    keys = hash zero
    for each storage key at index < entry.storageKeyCount, in order:
        keys = H(E[
            HashDomain.evmType2TxStorageKey: u8,
            keys: hash,
            key: bytes(32)
        ])
    acc = H(E[
        HashDomain.evmType2TxAccessEntry: u8,
        acc: hash,
        entry.address: bytes(20),
        entry.storageKeyCount: u8,
        keys: hash
    ])

D = bytes32(acc)
```

Each count is hashed beside its entries, so the encoding commits to its
length. Slots past a count are skipped, and an absent calldata contributes
only its absence.

The request id of an EVM type 2 request is
[bidirectional-wire.md §2](bidirectional-wire.md#2-request-id-requestidpreimagev1) with
`txParamsDigest = D_evmType2(txParams)`. `txParamType` names the type of
`txParams`, so a request whose `txParams` is an `EvmType2TxParams` must have
`txParamType = evmType2`, and is refused otherwise.

## 3. Signature form

When converting a high-`s` signature to low-`s`, replace `s` with
`n - s` (where `n` is the curve's group order) and flip the recovery parity
bit together. EVM transactions require the low-`s` form. The recovery flag
must match the supplied `s`, even if `bigR` retains the nonce point from
before that conversion.

## 4. Output recovery

The MPC reads a mined call's return data with the `debug_traceTransaction`
RPC method, using `callTracer`'s top call frame. A client retrieves that
data, decodes it with the request's `outputDeserializationSchema` and
re-serializes it in the source chain's encoding, which that schema
determines, reproducing the MPC's conversions.

## 5. Finding an execution without its signature

A way around G4's exception (iii) that this design does not use
([bidirectional-design.md §3](bidirectional-design.md#3-notes)): a binary
search on the account's nonce over block heights finds the block where
req.tx's nonce was used up, and with it the transaction that used it. The
archive state that History requires on EVM (Section 1) serves the account
state at old blocks this needs.
