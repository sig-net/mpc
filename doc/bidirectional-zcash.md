# Bidirectional calls: Transparent Zcash

What a transparent Zcash target chain adds to the bidirectional calls
design. Start at [bidirectional-calls.md](bidirectional-calls.md), which
defines the terms. M3 and M6 are in
[bidirectional-design.md §1.3](bidirectional-design.md#13-mpc-network).

## 1. History

Beyond History
([bidirectional-calls.md §3.3](bidirectional-calls.md#33-assumptions)),
the finality and authorization checks (Sections 3 and 5) require providers
to serve every final transaction by ID, however old. Startup verifies the
configured network and genesis block identity before watching.

## 2. Transparent Zcash transaction

The transaction for `txParamType = zcashUnshielded` is an unshielded
P2PKH spend; a shielded format would need its own structure.

This version is deliberately single-input, matching the one-signature
response, so a payment is capped by the largest UTXO at the derived
address. Multi-input support will use a new `txParamType` variant.

| field | type | meaning |
|---|---|---|
| `consensusBranchId` | `u32` | network-upgrade epoch the request expects inclusion in; admission accepts only the deployment's accepted set (below) |
| `nExpiryHeight` | `u32` | last target chain height at which the transaction can be included (ZIP-203) |
| `input` | `{ prevoutTxid: bytes(32), prevoutN: u32, amount: u64 }` | one spent UTXO; zatoshi; txid in serialized byte order, reversed for display |
| `outputs` | `{ address: bytes(20), value: u64 }[2]`, with `noOutputs: u16` | P2PKH hash160 payloads and zatoshi values; `noOutputs` slots used |

The digest `D_zcashUnshielded(txParams)`:

```
require 0 < nExpiryHeight <= 499_999_999,
        1 <= noOutputs <= 2,
        input.amount <= MAX_MONEY,
        0 < output.value <= MAX_MONEY for every used output,
        and the checked sum of used output values <= input.amount
require input is not the null outpoint (zero prevoutTxid, prevoutN 0xffffffff),
        which marks a coinbase input and spends nothing

acc = H(E[
    HashDomain.zcashUnshieldedTxHeader: u8,
    consensusBranchId: u32,
    nExpiryHeight: u32,
    input.prevoutTxid: bytes(32),
    input.prevoutN: u32,
    input.amount: u64,
    noOutputs: u16
])

for each output at index < noOutputs, in order:
    acc = H(E[
        HashDomain.zcashUnshieldedTxOutput: u8,
        acc: hash,
        output.address: bytes(20),
        output.value: u64
    ])

D = bytes32(acc)
```

`MAX_MONEY` is 2.1 × 10^15 zatoshi. Unused slots are not hashed. The
request id follows
[bidirectional-wire.md §2](bidirectional-wire.md#2-request-id-requestidpreimagev1)
with `txParamsDigest = D`.

The assembler fixes version 5 with the overwintered bit,
`versionGroupId 0x26A7270A`, zero lock time, the request's
`nExpiryHeight`, `nSequence 0xffffffff`, an empty `scriptSig`, and empty
Sapling and Orchard bundles. Admission requires canonical encoding, one
input spending a P2PKH prevout, and one or two P2PKH outputs. The
transaction can be included at `nExpiryHeight` or earlier, never in a
later block (ZIP-203), so M6 applies once that height is final.

The node assembles `req.tx` canonically from `txParams` and
the request's derived key: `unsigned_v5_tx ‖ amount: u64 LE ‖
prevout_script: bytes(25)`, where `amount` is `input.amount` and
`prevout_script` is the derived key's canonical P2PKH,
`76 a9 14 ‖ HASH160(key) ‖ 88 ac`. The 33-byte trailer supplies the
ZIP-244 signing context absent from the unsigned transaction. It is
derived data: outside `D_zcashUnshielded` and the request id, and admission
refuses a request whose trailer is not this canonical one.

ZIP-244 uses personalized BLAKE2b-256. Its txid excludes `scriptSig` and
authorization data, while the signature digest commits to the trailer's
amount and script. Signed bytes, internal txid, reversed display hex and
`auth_digest` are distinct; `auth_digest` is never a lookup key. The MPC
emits a strict-DER low-S signature of at most 72 bytes, followed by
`0x01` (`SIGHASH_ALL`); `scriptSig` pushes it and the compressed pubkey.

Admission accepts only branch ids from the deployment's accepted set,
without an RPC lookup: the epoch live when Zcash is activated (NU7
`0x77190ad9` on Mainnet today), and then the scheduled successor from a
coordinated source height before its Zcash activation.
The known ids, each from its deployment ZIP, are NU5 `0xc2d6d0b4`
(ZIP-252), NU6 `0xc8e71055` (ZIP-253), NU6.1 `0x4dec4df0` (ZIP-255),
NU6.2 `0x5437f330` (ZIP-257), NU6.3 `0x37a5165b` (ZIP-258) and NU7
`0x77190ad9` (ZIP-259). A later id joins the accepted set only from a
Final deployment ZIP under which version 5 remains valid. A request whose
id goes stale at an upgrade before it is included can never execute. It is
answered Unviable at `expiry_block(req.tx)` when M6 establishes
non-inclusion, or earlier when another request from the same key spends
its outpoint (Section 4), which a resubmission under the new id that keeps
the outpoint does.

At a coordinated source height before Zcash activation, admission switches
from the outgoing id to the new id. Already admitted outgoing-id requests
stay watched and can execute until activation. New-id requests are admitted
and signed, but their transactions cannot be included before activation
(ZIP-200).

Consensus requires only `sum(outputs) <= input.amount`. Relay policy
(ZIP-317) sets a conventional fee: at least 2000 zatoshi for this shape
from `FEE_REDUCTION_HEIGHT` (3,590,000 on Mainnet) under Revision 2
(Proposed, ZIP-2009), and 10,000 before it. Admission checks the sum
against `input.amount` (through D) but no fee; an underpaying request
may stay pending where no node relays it.

## 3. Finality

At NU7 a transparent transaction is final at k = 72 confirmations
([bidirectional-calls.md §3.3](bidirectional-calls.md#33-assumptions)),
chosen to match the 30-minute budget other targets assume, at about 30 min
at 25-second spacing (ZIP-218, applied by ZIP-259). The MPC reads it with
Zebra's `getrawtransaction <txid> 1`: `in_active_chain` true, an
inclusion height and block hash, a tip at least `height + k - 1` that
has not moved during the check, the block hash at that height matching,
and raw bytes that recompute to the txid; confirmations are recomputed
from the tip, not taken from the reply. Malformed replies, inactive
transactions, future heights, and inconsistent observations stay pending.

## 4. Replay protection

The spent outpoint is the replay protection
([bidirectional-calls.md §3.3](bidirectional-calls.md#33-assumptions)). An
unanswered request conflicts only with a request on the same source and
target CAIP-2, with the same derived key and outpoint, whose carrier
differs. Same-source requests with an identical carrier are refused at
admission. A same-source request with the same transaction ID but a
different carrier is admitted and conflicts as above, so a corrected retry
settles the earlier request as the loser.

This rule does not resolve cross-source txid matches or spends by unknown
or unwatched transactions. A spent or unknown outpoint is also inconclusive
for `gettxout` at expiry, so these requests stay pending unless another
rule resolves them.

## 5. Authorizing an execution (M3)

For each final txid candidate, the node fetches the signed raw
transaction once per ID. For each request watching that ID, it:

1. Decodes the single canonical P2PKH `scriptSig` into a strict-DER
   signature, its trailing `SIGHASH_ALL` byte, and a compressed pubkey.
2. Compares the transaction with `scriptSig` removed to the exact
   unsigned bytes in the request carrier.
3. Requires the carrier's prevout script and pushed pubkey to match the
   request's derived P2PKH address.
4. Recomputes the request-specific ZIP-244 sighash from the carrier's
   amount and script, and verifies the signature. Consensus-valid high-S
   signatures are accepted even though the MPC emits low-S.

A final transaction with the request's txid that fails these checks for
it yields neither success nor conflict on its own; the request stays
pending unless another request is authorized on that ID, in which case
Section 4 applies.

## 6. Output recovery

A plain P2PKH transfer has no return data. For `Executed`, the MPC uses
the source schema's plain-transfer encoding in
[bidirectional-wire.md §3.2.2](bidirectional-wire.md#322-output-recovery);
`Failed` and `Unviable` are empty. A client then follows that section's
output recovery.

## 7. Notes

* A Zcash transaction carries no chain id, so it commits to no network:
  its branch id is the same on Mainnet, Testnet and regtest. A transaction
  that has not executed is answered Unviable at `expiry_block(req.tx)` when
  M6 establishes non-inclusion (Section 2), but it can execute on a network
  where it is valid. This direction is harmless: every MPC deployment has
  its own root key, so the derived address holds nothing elsewhere. The
  network is fixed by each deployment's configuration, not by the request.
