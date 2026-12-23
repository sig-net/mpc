# Bidirectional calls: entities, API, guarantees

*Status: partly implemented (Section 4).*

## TL;DR

A contract on the source chain asks for a transaction to be signed and
executed on a target chain, and is told the outcome at most once. The
response is final when it comes: the transaction executed, it reverted, or
it can never execute. Until then nothing arrives. A transaction that never
executes is answered only when another request's transaction takes its
place or its validity window closes; otherwise it is never answered. The
rest of this doc and the docs below say what the MPC, the signet contract
and the library have to do for that to hold.

Documents:

* This doc: the entities (Section 1), the terms (Section 2), what an
  application gets and what is assumed of the chains (Section 3), and what
  is implemented (Section 4).
* [bidirectional-design.md](bidirectional-design.md): the library, the
  signet contract and the MPC network with their properties C1 to C4 and
  M1 to M6, why these deliver G1 to G5, and the limits of the design.
* [bidirectional-wire.md](bidirectional-wire.md): the canonical structures
  on the wire.
* [bidirectional-evm.md](bidirectional-evm.md),
  [bidirectional-tron.md](bidirectional-tron.md) and
  [bidirectional-zcash.md](bidirectional-zcash.md) give what each target
  chain adds.

## 1. Entities and happy path

* *Source chain*: where the application contract lives and where requests,
  signatures and responses are published.
* *Target chain*: where the signed transaction executes. One contract
  may use several.
* *Application contract*: the contract a developer writes on the source
  chain. "The contract" below means this one.
* *Library*: code we ship, embedded in the application contract. Everything
  in [bidirectional-design.md
  §1.1](bidirectional-design.md#11-library-inside-the-application-contract)
  runs inside the application contract's own transactions and storage. A
  contract that bypasses the library is on its own.
* *Signet contract*: our contract on the source chain, through which
  requests, signatures and responses are published. It holds no
  per-application state. On Midnight it is two contracts
  ([bidirectional-design.md §1.2](bidirectional-design.md#12-signet-contract-per-source-chain)).
* *MPC network*: the nodes that sign and attest.
* *Broadcaster*: whoever submits the signed transaction to the target
  chain. Untrusted; the design does not depend on who it is.

Happy path:

1. The application contract calls the library, which records the request
   and asks the signet contract to emit it.
2. The MPC signs the transaction, publishes the signature on the source
   chain, and starts looking for the transaction on the target chain.
3. Any entity can broadcast the signed transaction to the target chain.
4. When the transaction is in a final target-chain block, the MPC attests
   the outcome and publishes the attestation to the signet contract.
5. Once delivered to the application contract, the library accepts or drops
   it, and on acceptance runs the contract's response handler.

## 2. Vocabulary

* *Transaction*: the bytes of an unsigned target chain transaction.
* *Transaction ID*: the identifier under which the target chain records
  a submitted transaction, computable from the transaction, and on some
  chains its signature, in the encoding that chain accepts. One
  transaction can be signed more than once, e.g., after a restart. Where
  the transaction ID covers the signature (EVM, Solana), each signature
  gives a different transaction ID; where it covers only the unsigned
  bytes (Tron, Zcash from version 5), signatures don't affect the
  transaction ID. Replay protection (Section 3.3) lets at most one of
  them execute, and all of them belong to the same request.
* *Request*: what the contract asks for, the tuple (sender, tx, target, key,
  schema): the contract that makes it, the transaction, its target chain,
  the key parameters to sign it with (a derivation path, key version and
  [signing scheme](glossary.md#signing-scheme)), and the schema of its
  output. The MPC decodes the output with that schema and encodes the
  response from it, in the source chain's types. Written `req`, with fields
  `req.sender`, `req.tx`, `req.target`, `req.key` and `req.schema`
  ([bidirectional-wire.md](bidirectional-wire.md) maps them to the fields on
  the wire). A request is *made* when the contract passes it to
  `sign_bidirectional` (Section 3.1), the library sets `req.sender` to the
  contract and accepts it; a refused attempt makes nothing. The same tuple
  can be made again, and then it is the same request.
* *Request ID*: rid(req.sender, req.tx, req.target, req.key), a
  collision-resistant hash in a length-committing encoding, so within one
  source chain two requests have the same rid exactly when they agree on all
  four. One execution has one rid ([bidirectional-design.md
  §2](bidirectional-design.md#2-why-the-guarantees-hold-sketch)).
* *Admitted*: the MPC has found a request authentic and processable
  ([bidirectional-design.md §1.3](bidirectional-design.md#13-mpc-network))
  and added it to its backlog. Only an admitted request is ever signed or
  attested.
* *Publish*: to submit a signature or an attestation to the signet
  contract, which anyone may do. It is *published* once the event carrying
  it is final on the source chain.
* *Outcome*: a pair (kind, data), with three kinds.

  | kind | what happened to req.tx | data |
  |---|---|---|
  | Executed | included in a final target chain block, succeeded, and its return data decodes against req.schema | the decoded return data |
  | Failed | included in a final target chain block and reverted | empty |
  | Unviable | can never be included, because a transaction whose unsigned bytes are not req.tx, from the same key, has already used up req.tx's replay protection, or because req.tx's validity window has closed | empty |

  Empty data is a zero-length field; the kind is the whole information.
  Every outcome is final: once req.tx has executed, its replay protection
  is used up or its validity window has closed, no later block changes
  that. A transaction nobody broadcasts is answered only once its window
  closes, and on chains without one it goes unanswered.

  A transaction that succeeded but whose return data does not decode against
  req.schema, because the schema is wrong or the target contract changed its
  return type, has no outcome. The MPC reports nothing, stops watching the
  request and logs why ([bidirectional-design.md
  §1.3](bidirectional-design.md#13-mpc-network)). A node cannot tell a wrong
  schema from a changed contract, and the contract could not act on bytes it
  cannot decode.
* *Expiry block*: for a transaction with an expiry, `expiry_block(tx)` is
  the first final target chain block at or past its expiry.
* *Attestation*: a statement (rid, height, outcome) signed with the
  attestation key of rid's contract at the request's key version. The MPC
  nodes sign `attestationDigest(rid, att)` ([bidirectional-wire.md
  §3.2.1](bidirectional-wire.md#321-attestation-digest)), where
  `att = (height, outcome.kind, outcome.data)`. The digest commits to its
  domain tag and the output length, so no signed statement can be read as
  two different outcomes. `height` is the height, in the target chain's own
  numbering (a slot on Solana), of the final block that holds the
  transaction the outcome describes: req.tx for Executed and Failed, the
  transaction that used up its replay protection for Unviable, or
  `expiry_block(req.tx)` for an expired req.tx.
* *Attestation key*: the key the MPC derives for a contract at a key
  version, used for nothing but attestations to that contract: under the
  attestation [purpose](glossary.md#purpose-of-the-key), from key version 2
  (account-derivation.md).
* *Response*: an attestation delivered to the contract that made rid's
  request.

How a request ends, as seen by the application contract:

* *Refused*: the library rejects it inside `sign_bidirectional`, and the
  caller learns it from the return value.
* *Accepted*: the library takes a response as the answer to the request,
  removes the request and runs the contract's response handler (Section
  3.1). A response the library does not accept is dropped without a trace:
  there is no rejected ending, and the contract is not told.
* *Unanswered*: no response is ever accepted, because none is ever
  published (the transaction neither executes nor becomes unviable after
  the request was made, its output does not decode, the transaction that
  executes or uses up its replay protection carries a signature that is
  never published, or the MPC did not admit the request) or because every
  published one is dropped.

A request is *outstanding* from the moment it is made until a response to it
is accepted; the library records it as an entry in `outstanding`
([bidirectional-design.md
§1.1](bidirectional-design.md#11-library-inside-the-application-contract)).
An unanswered request is outstanding forever, and from inside the contract
this is indistinguishable from a response that has not arrived yet.

A request with the rid of an outstanding one is refused
([bidirectional-design.md
§1.1](bidirectional-design.md#11-library-inside-the-application-contract)),
whether it is the same request made again or one that differs in its schema
only. A retry needs a different transaction. Once a request was answered,
the application must not make one with its rid again. The library cannot
refuse it without remembering every answered rid, and it is never answered:
its execution happens-before the second making, so the causal-order
guarantee (Section 3.2) forbids accepting it.

*Happens-before*, for one application contract, is the smallest transitive
relation with these edges:

* on one chain, an earlier block, transaction or step within a transaction
  happens-before a later one;
* across chains, a target chain block happens-before the source transaction
  in which this contract accepts a response attesting that block.

Nothing else is an edge. A request being made does not happen-before its
execution, a dropped response adds no edge, and another contract's
acceptance adds none for this contract. Target chain state reaches this
contract only through the responses it accepts, and the causal-order
guarantee in Section 3.2 is a promise about that channel.

## 3. API and guarantees

### 3.1 API offered to the application contract

```
sign_bidirectional(
    transaction: SerializedTransaction,
    target: ChainId,
    key:         (DerivationPath, KeyVersion, SigningScheme),
    schema:      OutputSchema,
) -> RequestId | Refused
// the four arguments and the calling contract as sender are the request,
// written req below

// implemented by the application contract, called by the library
on_response(rid: RequestId, outcome: (kind, data))
```

The application configures the library with its attestation public key
(Section 2) and adds each new key version.

### 3.2 Guarantees

G1 to G3 are safety, G4 and G5 are liveness. G2 and G4 together give
"exactly one accepted response per request that G4 covers".

* G1 Causal order. The answer to a request is always about something newer
  than everything you had been told when you made it. Precisely: an
  accepted response to req reports target chain state that does not
  happen-before req was made.
* G2 At most once. The result of each execution is reported to you at most
  once. Precisely: for each execution, at most one response reporting it
  as the outcome of its own transaction is ever accepted, however often
  its request is made and however often it is attested. All such
  attestations carry one rid, so this is a statement about that rid.
* G3 Integrity and finality. What you are told is true, final, and about
  your transaction. Precisely: an accepted response to req carries the
  true, final outcome of req.tx, never of another transaction.
* G4 Delivery. If your transaction runs, you are told, as long as your
  schema fits its output and your handler does not fail. One fault on
  the MPC side can also leave a request unanswered, and anyone can repair
  it. Precisely: if the MPC admitted req and req.tx is included in a
  final target block after req was made, a response to req is eventually
  accepted
  unless (i) the return data does not decode against req.schema, (ii) the
  response handler fails, or (iii) the transaction's ID depends on its
  signature and that signature is never published.
* G5 Unviable. If another of your requests takes this one's place and is
  answered, or your transaction expires after the request was made without
  having run, you are told that it can never run.
  Precisely: suppose the MPC admitted req, and either (a) the transaction
  of another request has the same replay protection as req.tx on the same
  target chain, the same account and nonce on EVM for instance, is included
  after req was made, and that request is answered Executed or Failed; or
  (b) req.tx has an expiry, no block up to `expiry_block(req.tx)` includes
  req.tx, and `expiry_block(req.tx)` became final after req was made. Then a
  response to req saying Unviable is eventually accepted, unless the
  response handler fails.

G4's exceptions (i) and (ii) are in the application's hands: a schema that
does not match what the target contract returns, and a handler that
fails. Exception (iii) is not, and anyone can repair it (Lost signatures,
[bidirectional-design.md §3](bidirectional-design.md#3-notes)).

Beyond G5, nothing is promised for a transaction that never executes, for
a request the MPC does not admit, or for a request made again after its
transaction ran. Reporting any of them needs machinery the rest of this
design does without. G1 and G2 do not cover transactions that executed
before the contract upgraded to this library.

### 3.3 Assumptions

* Finality. A block the MPC treats as final (on Tron, solidified) stays
  in the chain. The MPC reads requests and attests outcomes only from
  such blocks. On targets with probabilistic finality, finality is an
  application-level assumption of k confirmations, not a chain event. k
  is configured identically across a deployment, and is changed — or
  re-derived when a target's block spacing changes — only through a
  coordinated release.
* Replay protection. Executing a transaction uses up its replay protection:
  the account nonce on EVM, the durable nonce on Solana. Each can be used up
  only once, and a transaction whose replay protection is used up can never
  execute. So the same bytes, however often they are signed, execute at most
  once, and a different transaction using the same nonce blocks ours for
  good. A Solana transaction with a recent blockhash has no such protection;
  see [bidirectional-design.md §3](bidirectional-design.md#3-notes). Solana
  is not a target today, it appears as a design case in this doc. Tron's
  replay protection and inclusion rules are in
  [bidirectional-tron.md](bidirectional-tron.md#1-inclusion-rules). On
  UTXO-style targets, a transaction spends outputs of earlier transactions
  (outpoints), and an outpoint can be spent at most once, which protects
  against replay. A [transparent Zcash transaction](bidirectional-zcash.md#2-transparent-zcash-transaction)
  spends exactly one outpoint, and the backlog compares requests by that
  outpoint within one target chain. Formats spending multiple outpoints
  additionally need a conflict rule for overlapping outpoint sets; opaque
  single-key comparison is insufficient.
* Progress. All source and target chains keep producing final blocks.
  An outage delays delivery and changes nothing else. A correct node
  processes final blocks faster than the chains produce them, so it
  reaches the head from wherever it starts.
* History. A node can look up any final target chain transaction and its
  receipt by transaction ID, however old, and recover its output
  ([bidirectional-wire.md
  §3.2.2](bidirectional-wire.md#322-output-recovery)). Some clients keep a
  bounded transaction index by default, so the providers the nodes use must
  serve the full history. EVM, Tron and Zcash add requirements of their own
  ([bidirectional-evm.md](bidirectional-evm.md#1-history),
  [bidirectional-tron.md](bidirectional-tron.md#2-history),
  [bidirectional-zcash.md](bidirectional-zcash.md#1-history)).
* One network per chain id. A chain id names a chain family, e.g., `eip155:1`
  for every Ethereum network, and an MPC deployment watches one network
  per family. So within a deployment an id names one network, and no two
  ids name the same one. Otherwise the same transaction could be made once
  under each id: two rids and two entries for one execution, with
  last_seen split between the ids.

### 3.4 What a target chain provides

Every target chain provides:

* a transaction ID (Section 2);
* replay protection (Section 3.3);
* a `txParams` structure and its digest `D`
  ([bidirectional-wire.md §2](bidirectional-wire.md#2-request-id-requestidpreimagev1));
* where transactions expire, `expiry_block` and a check that no block up to
  it includes the transaction
  (M6, [bidirectional-design.md §1.3](bidirectional-design.md#13-mpc-network));
* output recovery: how the MPC reads a call's return data
  ([bidirectional-wire.md §3.2.2](bidirectional-wire.md#322-output-recovery));
* provider network identity: Ethereum's chain ID, Tron's genesis block ID,
  or Zcash's configured network and genesis identity
  ([bidirectional-zcash.md §1](bidirectional-zcash.md#1-history)). A node
  verifies it before watching to reject startup misconfiguration.

[bidirectional-evm.md](bidirectional-evm.md),
[bidirectional-tron.md](bidirectional-tron.md) and
[bidirectional-zcash.md](bidirectional-zcash.md) give them for EVM, Tron
and transparent Zcash.

## 4. Implementation status

Target chains are Ethereum, Tron and Zcash (pending) (`Chain::supports_bidirectional_signing`).
Source chains are Midnight, Solana and Canton.

Still to change:

* `local` keeps the latest signature and the latest attestation per request.
* Unviable from another request's response, on Solana and Canton.
* Refusing non-canonical request fields.
* A root key of its own for each key version after 2.
* Tron: enable requests only after every node has target-state-independent
  admission ([bidirectional-design.md §1.3](bidirectional-design.md#13-mpc-network))
  and startup provider identity verification. Emission stays gated throughout
  rollout; no activation height is needed without existing requests.
* Solana and Canton: structures of
  [bidirectional-wire.md](bidirectional-wire.md), and Unviable.
* Transparent Zcash: implement [bidirectional-zcash.md](bidirectional-zcash.md),
  activating admission at a coordinated source height after the MPC network
  upgrade, with enough correct nodes watching it to meet the response
  threshold.
* Transparent Zcash: expiry settlement needs a fallback for requests whose
  input outpoint is spent or unknown, because `gettxout` then cannot prove
  non-inclusion ([bidirectional-zcash.md §4](bidirectional-zcash.md#4-replay-protection)).
