# Bidirectional calls: wire structures

Part of the bidirectional calls design. Start at
[bidirectional-calls.md](bidirectional-calls.md), which defines the terms
and the guarantees G1 to G5.

The structures the library, the signet contract and the MPC agree on. They
are source-chain neutral: the fields, which of them each hash covers and
the order it walks them, over an abstract hash `H` and encoding `E`. Each
source chain binds `H` and `E` in its own SDK.

Naming: the `V1` suffix marks the types a contract stores or the signet
contract emits and the functions that hash, verify or construct them.
Shared vocabulary (`RequestId`, `OutputKind`, `Signature`, the enums, the
transaction parameter structures) carries none, nor do the signet
contract's entry points.

`OutputKind`, `HashDomain` and `TxParamType` are hashed by position. Their
variant indices are permanent, and variants may only be appended.

Types: `u8` to `u128` unsigned integers, `bool`, `bytes(N)`, `address` (a
source-chain contract), `enum`, `T[n]` a vector of capacity n, `hash` the
native output of `H`. `E[a: t, ...]` encodes a typed tuple, `bytes32(h)` is
a hash's 32-byte form.

Every protocol hash input starts with a `HashDomain` tag, encoded as `u8`.
The single append-only enum has at most 256 variants and assigns these indices:

| variant | u8 |
|---|---|
| `requestId` | 0 |
| `attestationDigest` | 1 |
| `evmType2TxHeader` | 2 |
| `evmType2TxWord` | 3 |
| `evmType2TxAccessEntry` | 4 |
| `evmType2TxStorageKey` | 5 |
| `attestedOutput` | 6 |
| `tronTriggerSmartContractTxHeader` | 7 |
| `tronTriggerSmartContractTxWord` | 8 |
| `zcashUnshieldedTxHeader` | 9 |
| `zcashUnshieldedTxOutput` | 10 |

`E` must preserve the leading tag: inputs with different tags must have
different encodings, including when their remaining tuple shapes differ.
Within each domain, `E` must encode the declared fields of one tuple
shape unambiguously.
The tags distinguish hash domains and fold steps. The counts commit to
the number of used entries within each step sequence.

The names of [bidirectional-calls.md
§2](bidirectional-calls.md#2-vocabulary) map onto the fields below as
follows.

| [§2](bidirectional-calls.md#2-vocabulary) | field |
|---|---|
| req.sender | `sender` |
| req.tx | `txParamType` with `txParams` |
| req.target | `executionDest` |
| req.key | `keyVersion`, `path`, `algo` |
| req.schema | `outputDeserializationSchema` |
| rid | `RequestId` |
| height, outcome | `blockHeight`, `outputKind` with the serialized output |

## 1. Request: SignBidirectionalEventV1

The request a contract makes. The fields marked "in rid" name the
execution and enter the request id (Section 2).

| field | type | in rid | meaning |
|---|---|---|---|
| `keyVersion` | `u8` | yes | MPC key version, at least `MIN_MPC_KEY_VERSION` |
| `sender` | `address` | yes | the requesting contract |
| `path` | `bytes(32)` | yes | key derivation path |
| `algo` | `enum MPCSignatureAlgorithm` | yes | [signing scheme](glossary.md#signing-scheme) |
| `txParamType` | `enum TxParamType` | yes | which transaction structure `txParams` holds |
| `txParams` | per `txParamType` ([EVM](bidirectional-evm.md#2-evm-type-2-transaction-evmtype2txparams), [Tron](bidirectional-tron.md#3-tron-transaction), [transparent Zcash](bidirectional-zcash.md#2-transparent-zcash-transaction)) | as its digest | the transaction |
| `executionDest` | `bytes(64)` | yes | CAIP-2 id of the target chain family in ASCII, zero padded, matched exactly; one fixed id per family, `eip155:1` for every Ethereum network, `tron:728126428` for every Tron network and `bip122:00040fe8ec8471911baa1db1266ea15d` for every Zcash network. Which network the MPC executes on is set per deployment. An id contains no zero byte, so the padding is unambiguous |
| `signatureDest` | `enum MPCDestination` | no | reserved, request construction refuses any value except `unused` |
| `params` | `bytes(64)` | no | reserved, request construction refuses any non-zero byte |
| `outputDeserializationSchema` | `bytes` | no | how the MPC decodes the execution output |
| `respondSerializationSchema` | `bytes` | no | no longer used where the MPC derives the response encoding from `outputDeserializationSchema` and the source chain's types; integrations not yet migrated still read it |

Enums: `MPCSignatureAlgorithm { ecdsa, reserved }`,
`MPCDestination { unused, reserved }`, `TxParamType { evmType2,
tronTriggerSmartContract, zcashUnshielded }`.

`RequestId` is `bytes(32)`. `Signature` is the MPC's ECDSA signature:
`bigR`, an affine point `{ x: bytes(32), y: bytes(32) }`, `s: bytes(32)`
and `recoveryId: u8`, the recovery flag that recovers the signer from the
supplied signature, with coordinates and `s` encoded as big-endian SEC1
values. EVM's form is in
[bidirectional-evm.md](bidirectional-evm.md#3-signature-form).

## 2. Request id: RequestIdPreimageV1

The preimage is Section 1's first seven fields, in that order, with
`txParams` replaced by `txParamsDigest: bytes(32)`, the transaction type's
digest `D` of `txParams`. `txParamType` names the type of `txParams`. A
request whose `txParams` is not of that type is refused.

```
rid = bytes32(H(E[
    HashDomain.requestId: u8,
    preimage: RequestIdPreimageV1
]))
```

`D` is defined with each transaction type
([EVM](bidirectional-evm.md#2-evm-type-2-transaction-evmtype2txparams),
[Tron](bidirectional-tron.md#3-tron-transaction),
[transparent Zcash](bidirectional-zcash.md#2-transparent-zcash-transaction)). It covers the entries up
to their declared counts and nothing else, so one transaction has one rid
whatever capacities the requester compiled its structure with and whatever
bytes sit in unused slots.

## 3. Responses

The MPC publishes these responses to a `SignBidirectionalEventV1` request.

### 3.1 Signature Responded Event

`SignatureRespondedEventV1`, the signature a request asked for:

| field | type | meaning |
|---|---|---|
| `requestId` | `RequestId` | the request it answers |
| `signature` | `Signature` | over the transaction the request describes, by the request's key |

### 3.2 Respond Bidirectional Event

`RespondBidirectionalEventV1` attests the requested transaction's outcome:
`executed`, `failed` or `unviable`. The first two
attest execution of the request's transaction, under any of its signatures.
An `unviable` outcome attests that a different transaction used up the
requested transaction's replay protection, or that the transaction expired
without being included
(M6, [bidirectional-design.md §1.3](bidirectional-design.md#13-mpc-network)).

The event carries:

| field | type | meaning |
|---|---|---|
| `requestId` | `RequestId` | the request it settles |
| `blockHeight` | `u64` | height of the final target chain block, in that chain's numbering |
| `outputKind` | `enum OutputKind { executed, failed, unviable }` | the outcome's kind |
| `serializedOutputLength` | `u64` | byte width of the serialized output |
| `outputHash` | `bytes(32)` | hash of the serialized output |
| `digest` | `bytes(32)` | the [attestation digest](#321-attestation-digest) |
| `signature` | `Signature` | over `digest`, by the attestation key of `requestId`'s contract at the request's key version |

A verifier recomputes `digest` from the other fields and checks `signature`
against that; it does not trust the carried `digest`.

#### 3.2.1 Attestation Digest

The attestation digest covers a hash of the serialized output the
request's schema produced (empty for `failed` and `unviable`), so anyone
can check an event without the output:

```
outputHash = bytes32(H(E[
    HashDomain.attestedOutput: u8,
    serializedOutput: bytes(serializedOutputLength)
]))

digest = bytes32(H(E[
    HashDomain.attestationDigest: u8,
    requestId: bytes(32),
    blockHeight: u64,
    outputKind: enum,
    serializedOutputLength: u64,
    outputHash: bytes(32)
]))
```

A verifier holding the output checks that its hash equals `outputHash`
and its width equals `serializedOutputLength`. The hash alone is not
enough, since `E` need not encode a byte string's width: in Compact, the
outputs `01` and `0100` have the same `outputHash`. The signed digest
covers `serializedOutputLength`, which tells them apart.

#### 3.2.2 Output Recovery

The output itself travels off chain. A client recovers it from the target
chain and delivers to the application contract the exact serialized output
the MPC attested. The client reads the call's return data the way the MPC
does, decodes it with the request's `outputDeserializationSchema`, and
re-serializes it in the source chain's encoding, which that schema
determines. Events are not read: a contract that reports a result only
through an event has no output. Each target chain says how the MPC reads the
return data ([EVM](bidirectional-evm.md#4-output-recovery),
[Tron](bidirectional-tron.md#5-output-recovery),
[transparent Zcash](bidirectional-zcash.md#6-output-recovery)). On Midnight, a node may
also serve the output from a public cache
([midnight-publisher.md](midnight-publisher.md#output-cache)).

For `failed` and `unviable`, the serialized output is empty. On Midnight, an
`executed` output is Compact's serialisation of the output schema's values:
the two version bytes `00 00`, then the Borsh encoding of each
output-schema field in schema order, so a `bool` is the 3 bytes `000001`.
A Midnight call without a return value, or a plain transfer, requires an
empty output schema and attests the version bytes alone. ABI and Borsh
sources encode a default per respond-schema field in both cases (`true` for
a `bool` and `"non_function_call_success"` for a `string`) and refuse any
other field type. Whichever route supplies the bytes, they remain untrusted
until the application contract's library recomputes the attestation digest
and verifies the signature against the attestation key
([bidirectional-design.md
§1.1](bidirectional-design.md#11-library-inside-the-application-contract)).
Incorrect or forged bytes fail verification.
