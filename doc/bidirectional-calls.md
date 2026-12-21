# Bidirectional calls: entities, API, properties

*Status: partly implemented (Section 8).*

## TL;DR

A contract on the source chain asks for a transaction to be signed and
executed on a target chain, and is told the outcome at most once. The
response is final when it comes: the transaction executed, it reverted, or
it can never execute. Until then nothing arrives. A transaction that never
executes is answered only when another request's transaction takes its
place or its validity window closes; otherwise it is never answered. The
rest of the document is what the
MPC, the signet contract and the library have to do for that to hold.

Organization:

* Section 1 names the entities and walks through the happy path.
* Section 2 defines the terms.
* Section 3 states what an application gets and what is assumed of the chains.
* Section 4 describes the library, signet contract and MPC nodes.
* Section 5 argues that Section 4 delivers Section 3.
* Section 6 collects notes: limits of the design and what is still open.
* Section 7 gives the canonical structures on the wire.
* Section 8 says which of it is implemented.

## 1. Entities and happy path

* *Source chain*: where the application contract lives and where requests,
  signatures and responses are published.
* *Target chain*: where the signed transaction executes. One contract
  may use several.
* *Application contract*: the contract a developer writes on the source
  chain. "The contract" below means this one.
* *Library*: code we ship, embedded in the application contract. Everything
  in Section 4.1 runs inside the application contract's own
  transactions and storage. A contract that bypasses the library is on its
  own.
* *Signet contract*: our contract on the source chain, through which
  requests, signatures and responses are published. It holds no per-
  application state. On Midnight it is two contracts: requests are notified
  to the Signet singleton, and signatures and attestations are published to
  the signet responder (Section 4.2).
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
  output. The MPC decodes the output
  with that schema and encodes the response from it, in the source chain's
  types. Written `req`, with fields `req.sender`, `req.tx`, `req.target`,
  `req.key` and `req.schema` (Section 7 maps them to the fields on the wire,
  `req.target` is `executionDest`). A request is *made* when the contract
  passes it to `sign_bidirectional` (Section 3.1), the library sets
  `req.sender` to the contract and accepts it; a refused attempt makes
  nothing. The same tuple can be made again, and then it is the same
  request.
* *Request ID*: rid(req.sender, req.tx, req.target, req.key), a collision-
  resistant hash in a length-committing encoding, so within one source
  chain two requests have the same rid exactly when they agree on all four.
  One execution has one rid (Section 5).
* *Admitted*: the MPC has found a request authentic and processable
  (Section 4.3) and added it to its backlog. Only an admitted request is
  ever signed or attested.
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

  A transaction that succeeded but whose return data does not decode
  against req.schema, because the schema is wrong or the target
  contract changed its return type, has no outcome. The MPC reports
  nothing, stops watching the request and logs why (Section 4.3). A node
  cannot tell a wrong schema from a changed contract, and the contract
  could not act on bytes it cannot decode.
* *Expiry block*: for a transaction with an expiry, `expiry_block(tx)` is
  the first final target chain block at or past its expiry.
* *Attestation*: a statement (rid, height, outcome) signed with the
  attestation key of rid's contract at the request's key version. The MPC
  nodes sign `attestationDigest(rid, att)` as defined in
  [Section 7.5.2.1](#7521-attestation-digest), where
  `att = (height, outcome.kind, outcome.data)`. The digest commits to its
  domain tag and the output length, so no signed statement can be read as
  two different outcomes. `height` is the height, in the target
  chain's own numbering (a slot on Solana),
  of the final block that holds the transaction the outcome describes:
  req.tx for Executed and Failed, the transaction that used up its replay
  protection for Unviable, or `expiry_block(req.tx)` for an expired req.tx.
* *Attestation key*: the key the MPC derives for a contract at a key
  version, used for nothing but attestations to that contract: under the
  attestation [purpose](glossary.md#purpose-of-the-key) from key version 2, under a
  reserved path before it (account-derivation.md).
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

A request is *outstanding* from the moment it is made until a response to
it is accepted; the library records it as an entry in `outstanding`
(Section 4.1). An unanswered request is outstanding forever, and from
inside the contract this is indistinguishable from a response that has not
arrived yet.

A request with the rid of an outstanding one is refused (Section 4.1),
whether it is the same request made again or one that differs in its
schema only. A retry needs a different transaction. Once a request was
answered, the application must not make one with its rid again. The
library cannot refuse it without remembering every answered rid, and it
is never answered: its execution happens-before the second making, so the
causal-order guarantee (Section 3.2) forbids accepting it.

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
fails. Exception (iii) is not. It concerns e.g., EVM target chains, where a
transaction can only be looked up once its signature is known. The
signature stays unknown if every correct node of the signing round loses
it before publishing it, or if a faulty node of the round withholds its
share, so that only it learns the signature, and keeps it to itself. A
faulty node can do that in any round of exactly t nodes it takes part
in. The fix is simple:
the executed transaction carries its signature, and anyone can publish it
(Section 6).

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
  the account nonce on EVM, the durable nonce on Solana. Each can be used
  up only once, and a transaction whose replay protection is used up can
  never execute. So the same bytes, however often they are signed, execute
  at most once, and a different transaction using the same nonce blocks
  ours for good. A Solana transaction with a recent blockhash has no such
  protection; see Section 6. Solana is not a target today, it appears as a
  design case in this doc. Tron rejects a transaction whose ID is already
  on chain. A block can include a transaction only if the transaction's
  `expiration` is after the parent block's timestamp, by at most 24 h
  (java-tron's `MAXIMUM_TIME_UNTIL_EXPIRATION`), and the transaction's
  reference block is on the chain. Each block takes a later 3-second slot
  than its parent. On UTXO-style targets, a transaction spends outputs of
  earlier transactions (outpoints), and an outpoint can be spent at most
  once, which protects against replay. A transparent Zcash transaction
  (Section 7.6) spends exactly one outpoint, and the backlog compares
  requests by that outpoint within one target chain. Formats spending multiple outpoints additionally need a conflict rule for overlapping outpoint sets; opaque single-key comparison is insufficient.
* Progress. All source and target chains keep producing final blocks.
  An outage delays delivery and changes nothing else. A correct node
  processes final blocks faster than the chains produce them, so it
  reaches the head from wherever it starts.
* History. A node can look up any final target chain transaction and its
  receipt by transaction ID, however old, and recover its output (Section
  7.5.2.2). Some clients keep a bounded transaction index by default, so
  the providers the nodes use must serve the full history. Chain-specific
  requirements:
  * EVM. The output is recovered by re-executing the transaction on its
    parent block's state, which full nodes prune, so providers must keep
    archive state.
  * Tron. The expiry check (Section 7.4) also needs final blocks by height,
    with their IDs and complete transaction lists.
  * Zcash. The finality and authorization checks (Section 7.6) require
    providers to serve every final transaction by ID, however old.
* One network per chain id. A chain id names a chain family, e.g., `eip155:1`
  for every Ethereum network, and an MPC deployment watches one network
  per family. So within a deployment an id names one network, and no two
  ids name the same one. Otherwise the same transaction could be made once
  under each id: two rids and two entries for one execution, with
  last_seen split between the ids.

## 4. Pseudocode and properties per entity

Each entity is an event handler over its own state. `drop` means the event
has no effect.

### 4.1 Library (inside the application contract)

The behavior the application contract has to show. Marked `SDK` is what
`@sig-net/midnight` supplies; the rest is code the integrator guide gives
each contract to include, and C1 to C4 hold for a contract that does.

```
state (per application contract):
    attestation_key: KeyVersion -> PublicKey                // Section 3.1
    last_seen:   ChainId -> Height                          // 0 when starting
    outstanding: RequestId -> Entry
    Entry = { target: ChainId, known: Height, key_version: KeyVersion }
    // a rid is a hash and cannot yield target or key_version

on sign_bidirectional(req) from the application logic:
    req.sender = self
    rid = request_id(req)                                  // SDK
    if rid in outstanding
      or req.key.key_version not in attestation_key:       // C1
        return Refused
    outstanding[rid] = { req.target, known: last_seen[req.target],   // C2
                         req.key.key_version }
    signet.sign_bidirectional(rid, req)
    return rid

on response(rid, att = (height, kind, data), sig):
    if rid not in outstanding:                             // C3a
        drop
    e = outstanding[rid]
    if not verify(                                         // SDK, with
        sig,                                               // attestationDigest
        attestationDigest(rid, att),
        attestation_key[e.key_version]
    ):                                                     // C3b
        drop
    if height <= e.known:                                  // C3c
        drop
    last_seen[e.target] = max(last_seen[e.target], height) // C3d
    delete outstanding[rid]                                // C4
    self.on_response(rid, (kind, data))
```

The check is here and not in the MPC because the nodes have no agreed
mapping between source and target chain heights, so no node can say what the
target looked like when a request was made; the contract can, from the
responses it has accepted. On chains where `response` and the
application's handler run in one transaction, a failing handler reverts
the whole transaction, C3d and C4 included: the entry stays outstanding and
the same response can be delivered again (Section 6).

The library relies on its state surviving contract upgrades and
migrations: a contract that keeps its key and loses `outstanding` and
`last_seen` will accept a response to a request it already answered
when a request with a rid used earlier is made again.
It also relies on every published response eventually reaching `response`.
Who delivers it is in Section 4.2.

Properties:

* C1 A request is refused while an entry with the same rid is outstanding,
  and if the library has no attestation key for its key version.
* C2 Every outstanding entry records last_seen[target] at creation.
* C3 A response is accepted only if it verifies, an entry for its rid is
  outstanding, and its height is strictly above that entry's recorded
  height. Acceptance raises last_seen to at least that height.
* C4 Entries are removed by acceptance only. No timers.

### 4.2 Signet contract (per source chain)

It holds no per-application state, verifies nothing, and anyone may call
it. It records the caller of `sign_bidirectional` as `req.sender` in the
event it emits, which is what `authentic` in Section 4.3 rests on. Where a
chain's signet contract cannot see its caller, the event carries the sender
the calling contract names, and `authentic` rests instead on the MPC
checking, from the transaction itself, that the named sender made the
call. It emits three events:

* `SignRequest { rid, req }`, when a contract asks for a
  signature.
* `Signature { rid, signature }`, when a signature is published, for the
  broadcaster and for nodes that were not in the signing round.
* `Response { rid, att, sig }`, when an attestation is published.
  Where the chain allows it, the contract's `response` handler is called in
  the same transaction, with a bounded gas allowance, since it runs on the
  MPC's gas, and without letting its failure suppress the event. The
  library verifies what it receives (C3), so anyone may call `response`
  directly, which is how a response is delivered where the signet contract
  cannot call it, and again after a failed handler.

On Midnight the singleton emits `SignRequest` as a notification that names
the requesting contract, and the MPC reads the request itself from the
requesting contract's state (Sections 4.3 and 6). A second contract, the
signet responder, emits `Signature` and `Response`.
[midnight-publisher.md](midnight-publisher.md) says how the node publishes
to the responder and which events the MPC reads from each contract.

### 4.3 MPC network

Written as if the network were one process; the real one is a threshold
protocol whose result is what this process outputs, and Section 5 says what
that rests on. The state below is per source chain, so a rid from one chain
never meets a rid from another.

Admission depends only on req, its final source-chain evidence, and the
backlog and deployment configuration at that source height. It reads no
target-chain state and no clock, so nonces, reference blocks and expiry play
no part: an admitted transaction may already be expired, or expire
arbitrarily late. Target-chain checks and watching come after admission.

```

state:
    backlog: RequestId -> Entry
    Entry = { req, tx_ids: Set<TxId>, unviable_at: Height? }
    // backlog is a function of the finalized source chain only,
    // the same on every correct node that processed the same height

    local: RequestId -> Local
    Local = { issued: Set<Signature>,         // participated in signing
              outcome: Found(att) | Parked,   // read on target chain
              attestation: (att, sig) }       // participated in attesting
    // outcome and attestation are empty at first
    // local may differ between nodes that processed the same height

on SignRequest { rid, req } finalized on the source chain:
    if not authentic(rid, req):                           // M1
        drop
    if rid in backlog or not processable(req):            // M2
        drop
    backlog[rid] = { req, tx_ids: {}, unviable_at: none }
    signature = threshold_sign(req.tx, derived_key(req.sender, req.key))   // M1
    local[rid].issued.add(signature)       // stored before publishing
    publish_signature(rid, signature)

authentic(rid, req): bool
    the request provably comes from req.sender, and rid recomputes from it

processable(req): bool
    req.target parses to a chain this MPC can watch
    key derivation is valid: parameters canonical, key derivable for the
      source chain, a key version the MPC supports
    below key version 2, whose derivation paths name no purpose (M1):
      req.key's path is not the attestation key's
    req.tx is non-empty, parses as an unsigned transaction in target's
      format, commits to the network this MPC watches for target (EVM:
      carries that network's chain id; not required on Tron or Zcash, which
      have none), has replay protection (Section 3.3), and attaching any
      signature yields a well-formed signed transaction
    req.schema is well formed: it is empty, or it parses and names only
      types the MPC can decode from target and encode for the source chain
    on Midnight, the caller contract's state at the request's block, which
      holds the request, is at most `MAX_CALLER_STATE_BYTES` once
      hex-decoded, and so is its state at the parent block when the
      notification comes from a partially successful transaction
      (Section 6)

on Signature { rid, signature } finalized on the source chain:
    e = backlog[rid] if rid in backlog
    if e and signature verifies over e.req.tx
      under derived_key(e.req.sender, e.req.key):
        e.tx_ids.add(txid(signature, e.req.tx))

on target chain head at height h finalized on chain target:
    for (rid, e) in backlog for target and no local[rid].outcome:
        if txid ignores the signature on target:
            ours = { txid(e.req.tx) }
        else:
            ours = e.tx_ids
        if some id in ours has receipt r in a final block at height h':  // M3
            for (rid', e') in backlog for target, other than rid, with e's
              account and e.req.tx's replay protection, unsigned bytes
              other than e.req.tx, and no local[rid'].outcome:
                attest(rid', (h', Unviable, empty))             // M4
            if decode(r, e.req.schema) gives (kind, data):
                attest(rid, (h', kind, data))
            else:
                local[rid].outcome = Parked, log why        // M3
        else if txid ignores the signature on target
          and expiry_block(e.req.tx) <= h
          and expiry_scan(e.req.tx) is Absent:                 // M6
            attest(rid, (expiry_block(e.req.tx), Unviable, empty))

attest(rid, att):
    e = backlog[rid]
    local[rid].outcome = Found(att)
    sig = threshold_sign(
        attestationDigest(rid, att),
        attestation_key(e.req.sender, e.req.key.key_version)
    )                                                   // M5
    local[rid].attestation = (att, sig)    // stored before publishing
    publish_response(e.req.sender, rid, att, sig)

on Response { rid, att, sig } finalized on the source chain:
    e = backlog[rid] if rid in backlog
    if e and sig verifies over attestationDigest(rid, att)
      under attestation_key(e.req.sender, e.req.key.key_version):
        if att.kind is Executed or Failed:        // e.req.tx was included
            for (rid', e') in backlog for e.req.target, other than rid,
              with e's account and e.req.tx's replay protection, and
              unsigned bytes other than e.req.tx:
                e'.unviable_at = att.height                     // M4
                if no local[rid'].outcome:
                    attest(rid', (att.height, Unviable, empty))
        delete backlog[rid], local[rid]
```

A node is *caught up* on a source chain when it has processed it up to its
finalized head. A node that is behind, after a restart for instance, does
not start to sign, attest or publish while it runs the handlers above: its
backlog still holds requests the chain has already answered, and it cannot
tell which of the signatures and attestations it holds are already
published. Once caught up, it acts on each entry only for what is missing:
it does not sign an entry that has a published signature, one it holds, or
an `unviable_at`, and does not attest an entry it holds an attestation for.
It attests Unviable for an `unviable_at` with no outcome, and runs the
expiry check again for an entry with `expiry_block(req.tx)` final and no
outcome.

The MPC looks for a request's execution by transaction ID, under every
signature published for the request, in any final block, so a node that
starts looking late still finds it. A signature a node took part in
producing is looked for once it is published, which every node reads. An
execution under a signature that is never published is not found (see
Section 6 for alternatives), except where the transaction ID ignores the
signature: there it needs none.

When the transaction of one request is included, every other request
waiting on the same account and replay protection can never execute, and
the MPC attests Unviable for each, at that transaction's height, once it
has recovered that transaction's output, decodable or not. A node
learns of it in one of two ways: it finds the execution itself, or it
reads the `Response` that reports it. The second reaches every node that
reads the source chain, and is recorded in the entry, since a node rebased
onto a checkpoint never reads that `Response`. A node attests on reading
it, and if it is behind or was rebased, from the entry once caught up.

A repeated attestation has the same content (Section 5) and is dropped
(C3a).

A node has to be able to check a `Response` from the event alone, since a
`Response` removes the request on every node. The event of Section 7
carries a hash of the output for that.

Storing before publishing is best effort. A node whose storing operation fails
logs it and publishes anyway. After a restart a node may therefore sign that
request a second time.

Properties:

* M1 The MPC signs a request only if it provably comes from the contract it
  names, with a key derived from that contract under the bidirectional
  [purpose](glossary.md#purpose-of-the-key). No request is signed with an attestation
  key; otherwise a contract could have its own attestation key sign an
  arbitrary hash and forge a response to itself. No request on another
  signing API is signed with a bidirectional request's key; otherwise it
  could have a transaction signed that uses up a bidirectional request's
  replay protection unnoticed (Section 6). The MPC picks a key's purpose
  from the signing API a request comes on, never from its fields (Distinct
  keys, Section 5). Key version 1's derivation paths name no purpose: there
  the attestation key lies under a reserved path that no request on any signing API may
  name (`processable`). Nothing keeps a bidirectional request's key from
  another signing API at key version 1: where one maps the same contract,
  path and key version to the same key, M1 holds only from key version 2.
* M2 The MPC drops a request that is not authentic, that it cannot
  process, or whose rid is already in the backlog, and keeps nothing for
  it. A rid already in the backlog is the same transaction, already being
  watched, so nothing is lost.
* M3 The MPC attests Executed or Failed only from the receipt of a
  transaction in a final block that was sent by the request's own account
  and whose unsigned transaction matches the one in req.tx. A
  signature-independent transaction ID only locates a candidate; the
  target's authorization rule must bind it to the request
  ([transparent Zcash](#763-authorizing-an-execution-m3)). Only the
  network can send from that account. If the transaction succeeded but its
  return data does not decode, the MPC attests nothing, and the entry
  stays in the backlog, parked and unwatched.
* M4 The MPC attests Unviable for a replay-protection conflict only when
  another request's transaction, from the same account, on the same
  target chain, with the same replay protection and other unsigned bytes,
  was included in a final block: a node finds that execution itself, or
  reads a `Response` saying Executed or Failed. It attests at that block's
  height. Transparent Zcash's [conflict rule](#762-replay-protection)
  uses the spent outpoint and compares the whole `req.tx`, so a
  same-txid retry with a different `input.amount` still conflicts.
* M5 An attestation binds rid, height, kind and data, with data's length
  in the hash, and describes only target chain state final at that height.
* M6 Where the transaction ID does not depend on the signature, the MPC
  attests Unviable for an expired request only if no block up to
  `expiry_block(req.tx)` includes req.tx, and attests at that height. Tron
  checks this with the [expiry scan](#tron-expiry-m6).

## 5. Why the guarantees hold (sketch)

The sketches treat the MPC as one process, as Section 4.3 writes it. Three
properties of the network make that legitimate. None is specific to this
design. The network is n nodes, at most f of them faulty, the rest
correct, with a signing threshold t, under the bounds of [system-model.md](system-model.md).

* Threshold ([system-model.md](system-model.md)). Fewer than t nodes cannot
  produce a signature or an attestation, correct nodes alone can, and
  correct nodes eventually produce and publish what a request in their
  backlog needs.
* Agreement. Correct nodes hold the same backlog at a source height, so
  they admit the same requests and hold the same published signatures for
  them, and they compute the same attestation for a rid, as a function of
  final target chain state and the request's schema only.
  This needs a node to start processing a source chain at or before the
  oldest outstanding request, or from a backlog the correct nodes agreed
  on at its start height; otherwise it never admits the older requests.
* Distinct keys (account-derivation.md). The derivation path contains the
  source chain's id and the requesting contract, so different (source
  chain, contract, key parameters) derive different keys, where the key
  parameters are a key's purpose, a request's derivation path, key version
  and signing scheme. The id names a chain family, so the same contract
  address on two networks of one family derives the same key; a
  deployment watches one network per family (Section 3.3), so within it
  the key still names one contract. So an executed transaction's account
  tells the MPC which contract and key parameters asked for it. Assumed
  here: two signing schemes never share a key. Key versions 0, 1 and 2
  share a root key and differ by their derivation paths; every later key
  version has a root key of its own, and `processable` refuses a key
  version without its root key.

* G1, in short: an execution this contract has already accepted is at or below
  last_seen, so a request made later records it as known and C3c drops any
  response about it. In full: an accepted response to req describes a
  target chain block at height h (M5) with h > e.known (C3c). Suppose that
  block happens-before the making of req. The only edges into the source chain
  are this contract's acceptances, so the path runs along the target
  chain to a block at height h'' >= h, from there to the transaction in which
  this contract accepted a response attesting h'', and along the source chain
  to the making of req. That acceptance raised last_seen[target] to at least
  h'' (C3d) before req recorded it (C2; C3d runs before the handler), so
  e.known >= h and C3c drops the response. Contradiction. The diagram shows
  the case where the accepted response answered an earlier making of the same
  request.

```mermaid
flowchart LR
  subgraph A["Chain A (source)"]
    direction LR
    A12["A12<br/>req made"] --> A13["A13<br/>exec(req')"] --> A14["A14"] --> A15["A15<br/>resp(req, o)"] --> A16["A16<br/>req made again"]
  end
  subgraph B["Chain B (target)"]
    direction LR
    B46["B46"] --> B47["B47<br/>req' made"] --> B48["B48<br/>exec(req)"] --> B49["B49"] --> B50["B50<br/>resp(req', o')"]
  end
  B48 --> A15
  A13 --> B50
  A12 -.-> B48
  B47 -.-> A13
  style A16 stroke:#c00,color:#c00
```

Caption: Solid arrows are happens-before for the two contracts involved,
one on each chain; dashed arrows are cross-chain requests, which are
deliberately not part of the relation. The second making of req at A16 has
a path from B48 through A15; the first at A12 has none.

* G2, in short: one execution has one rid, so a second entry for it was
  created after the first acceptance and records a height at or above the
  execution. In full: suppose two responses reporting the same execution
  (height h) are accepted by entries e1 and e2. An accepted response is for a
  rid the MPC admitted (C3b), so its key parameters are canonical (M2) and its
  target names one chain (Section 3.3). Both then carry the same rid: the
  execution fixes the transaction and the target, and its account fixes
  the contract and key (distinct keys, above). By C1 they were not outstanding
  together, so e2 was created after e1 was removed, after the first
  acceptance. By C3d last_seen[target] was already at least h then, so by C2
  e2.known >= h, and C3c drops the second response. Contradiction. The
  execution itself happening at most once is the replay-protection assumption,
  not something the library enforces.

* G3: the attestation key binds the source chain and the contract (M1), the
  attestation binds the rid (M5), the rid binds the transaction (a length-
  committing hash), and the MPC reports only the receipt of a transaction
  with req.tx's bytes from req.tx's account (M3). So the reported receipt
  is req.tx's own, and final (M5, finality assumption). For Unviable, M4
  attests only when another transaction from req.tx's account with the
  same replay protection was included in a final block. The node saw it
  itself, or a response reported it, and that response is true by M3.
  Such a transaction blocks req.tx for good (Section 3.3). For an expired
  req.tx, M6 attests only when no block up to `expiry_block(req.tx)`
  includes it, which needs no signature, and no later block can include it.

* G4, in three steps.
  1. The execution is above e.known: e.known is a height some accepted
     response attested before req was made (C2, C3d), hence final by then
     (M5), and the execution came after.
  2. It is attested: no exception applies, so the signature is published
     and the return data decodes. Every correct node then holds the
     signature (agreement, above) and finds the execution by its
     transaction ID (Section 4.3), whenever it started looking, and
     correct nodes compute the same attestation and publish it (threshold
     and agreement, above).
  3. It is accepted: by C4 the entry is still outstanding unless a
     response for the rid of req was accepted first, and any such response
     reports this execution too, since at most one signature executes and
     an execution and an Unviable exclude each other (replay protection,
     Section 3.3, or M6 for expiry),
     and M3 attests only that receipt. So a response reporting the
     execution passes C3 and is accepted.

* G5 (a): the other request's `Response` is final on the source chain,
  so every correct node reads it, and can check it from the event alone. Req is
  still in each node's backlog unless it was answered before. Each node
  attests Unviable for req at the height in that response (M4), and they
  agree. The other transaction was included after req was made, so that
  height is above e.known, as in step 1 of G4, and the library accepts
  the response (C3).

  G5 (b): every node derives the same `expiry_block(req.tx)` and checks,
  without a signature, that no block up to it includes req.tx (M6); History
  supplies the reads (Section 3.3), so correct nodes attest Unviable at
  `expiry_block(req.tx)`. That block became final after req was made, so the
  response is above e.known and the library accepts it (C3). Admission
  establishes no cross-chain clock relation.

## 6. Notes

* The Midnight caller state limit. A node reads the caller state, the
  requesting contract's ledger state, to find the request. `processable`
  bounds its decoded size by `MAX_CALLER_STATE_BYTES`, so admission does
  not follow each node's RPC response cap. A read the RPC node refuses for
  size is a drop only if the refusing cap fits every state within the
  limit; a smaller cap is that node's misconfiguration and holds the block.
  The limit binds admission only; the publisher's read of the signet
  responder is exempt.
* Solana with a recent blockhash has no replay protection in the sense of
  Section 3.3. It can be made to work if the MPC remembers completed rids
  for as long as a differently signed copy could still execute, about a
  minute.
* Lost signatures. An execution under a signature that is not published
  is not found, and its request goes unanswered. That takes every correct
  node of a signing round losing the signature before it publishes it, or
  a faulty node of the round withholding its share and keeping the
  signature to itself. The remedy needs nothing new: the executed
  transaction carries its signature, and anyone may publish it, after
  which every node finds the execution.
* Finding an execution without its signature. Where the transaction ID is
  computed from the unsigned bytes alone (Tron, transparent Zcash), a node
  needs no signature and G4's exception (iii) does not arise. On EVM and
  Solana it does. EVM offers a way around it that this
  design does not use: a binary search on the account's nonce over block
  heights finds the block where req.tx's nonce was used up, and with it
  the transaction that used it. The archive state that History requires
  on EVM serves the account state at old blocks this needs. On Solana,
  listing the account's transactions does the same.
* Other signing APIs. A request on another signing API, a plain sign
  request for instance, names only a payload hash, so the MPC could not
  find a transaction it signed. With the same key as a bidirectional
  request, it could use up that request's replay protection and leave it
  unanswered. From key version 2, separate purposes (M1) keep the keys
  apart, and no key under the bidirectional purpose signed anything
  earlier. At key version 1 nothing keeps them apart, and this risk is
  accepted: a contract that needs the separation makes its requests at
  key version 2.
* Agreement has no enforcement point. A change to `authentic`,
  `processable` or the attestation function must apply only to requests
  made at or after a source height the upgrade names; applied to requests
  in flight, it leaves them unanswered. Nothing in a request names the
  function version, so a misconfigured node splits the network silently.
* A failing `on_response`. The entry stays outstanding and the MPC has
  closed the request (Section 4.3), so the re-delivery is anyone calling
  `response` again. Removing the entry before the handler runs is not an
  alternative, since C3a would then drop the re-delivery.
* A key version can be retired only once no entry that recorded it is
  outstanding, and an unanswered request is outstanding forever. Until
  then a compromised key can forge responses to the requests made under
  it (C3b). Key versions 0, 1 and 2 share a root key, so retiring one of
  them does not take a compromised root key out of the others. A forged response with a
  large height also raises `last_seen` for its target, so the library
  then drops genuine responses on that target for requests of every key
  version (C3c, C3d).
* The MPC's backlog and the library's `outstanding` can grow without
  bound. An entry lives until a verified Response, and a request whose
  signature nobody broadcasts, or whose output does not decode (M3),
  never produces one. A cancel transaction that uses up the replay
  protection, itself requested through `sign_bidirectional`, ends both
  entries (G5), so an application has a way out on chains with account-level
  replay protection, unless the request's replay protection was used up
  before the request was made: then it can never execute, and no later
  transaction takes its place. Nothing bounds the entries nobody clears.
  Tron has no such cancel: a Tron entry lasts until `expiry_block(req.tx)`,
  however far its expiry. For a request made with
  `expiry_block(req.tx) <= last_seen[target]`, C3c drops the M6 response, so
  the MPC entry ends but the application entry stays outstanding.
  Applications must not submit such requests.
* A Tron transaction carries no chain id, so it commits to no network, and
  neither does a Zcash one: its branch id is the same on Mainnet, Testnet
  and regtest. A Tron reference block is a validity condition, like the
  EVM nonce, and the MPC signs without reading it. A transaction whose
  reference block is not on the watched network never executes there and
  is answered Unviable at `expiry_block(req.tx)`, but it can execute on a
  network that holds that block. This is harmless: every MPC deployment
  has its own root key, so the derived address holds nothing elsewhere.
  A Zcash transaction that has not executed is answered Unviable at
  `expiry_block(req.tx)` when M6 establishes non-inclusion (Section 7.6),
  but it can execute on a network where it is valid. The network is fixed
  by each deployment's configuration, not by the request.
* Future enhancement: indexed Tron expiry. An authoritative negative
  result from a full-history transaction-ID index synchronized through a
  final head past expiry could replace the packable walk while still
  attesting at `expiry_block(req.tx)`, settling expired requests without
  block reads and clearing the MPC backlog through normal Response handling.
  Today's
  empty response is inconclusive: provider lag, pruning and index
  completeness need vendor-backed guarantees before it can attest absence.

## 7. Canonical Protocol Structures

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

The names of Section 2 map onto the fields below as follows.

| Section 2 | field |
|---|---|
| req.sender | `sender` |
| req.tx | `txParamType` with `txParams` |
| req.target | `executionDest` |
| req.key | `keyVersion`, `path`, `algo` |
| req.schema | `outputDeserializationSchema` |
| rid | `RequestId` |
| height, outcome | `blockHeight`, `outputKind` with the serialized output |

### 7.1 Request: SignBidirectionalEventV1

The request a contract makes. The first seven fields name the execution
and enter the request id, in this order. The rest are protocol fields and
stay out.

| field | type | in rid | meaning |
|---|---|---|---|
| `keyVersion` | `u8` | yes | MPC key version, at least 1 |
| `sender` | `address` | yes | the requesting contract |
| `path` | `bytes(32)` | yes | key derivation path; at key version 1 the reserved response-key path is refused |
| `algo` | `enum MPCSignatureAlgorithm` | yes | [signing scheme](glossary.md#signing-scheme) |
| `txParamType` | `enum TxParamType` | yes | which transaction structure `txParams` holds |
| `txParams` | per `txParamType` (7.3, 7.4, 7.6) | as its digest | the transaction |
| `executionDest` | `bytes(64)` | yes | CAIP-2 id of the target chain family in ASCII, zero padded, matched exactly; one fixed id per family, `eip155:1` for every Ethereum network, `tron:728126428` for every Tron network and `bip122:00040fe8ec8471911baa1db1266ea15d` for every Zcash network. Which network the MPC executes on is set per deployment. An id contains no zero byte, so the padding is unambiguous |
| `signatureDest` | `enum MPCDestination` | no | reserved, request construction refuses any value except `unused` |
| `params` | `bytes(64)` | no | reserved, request construction refuses any non-zero byte |
| `outputDeserializationSchema` | `bytes` | no | how the MPC decodes the execution output |
| `respondSerializationSchema` | `bytes` | no | no longer used where the MPC derives the response encoding from `outputDeserializationSchema` and the source chain's types; integrations not yet migrated still read it |

Enums: `MPCSignatureAlgorithm { ecdsa, reserved }`,
`MPCDestination { unused, reserved }`,
`TxParamType { evmType2, tronTriggerSmartContract, zcashUnshielded }`.

`RequestId` is `bytes(32)`. `Signature` is the MPC's ECDSA signature:
`bigR`, an affine point `{ x: bytes(32), y: bytes(32) }`, `s: bytes(32)`
and `recoveryId: u8`, the recovery flag that recovers the signer from the
supplied signature, with coordinates and `s` encoded as big-endian SEC1
values. When converting a high-`s` signature to low-`s`, replace `s` with
`n - s` (where `n` is the curve's group order) and flip the recovery parity
bit together. EVM transactions require the low-`s` form. The recovery flag
must match the supplied `s`, even if `bigR` retains the nonce point from
before that conversion.

### 7.2 Request id: RequestIdPreimageV1

The preimage is 7.1's first seven fields, in that order, with `txParams`
replaced by `txParamsDigest: bytes(32)`, the transaction type's digest `D`
of `txParams`.

```
rid = bytes32(H(E[
    HashDomain.requestId: u8,
    preimage: RequestIdPreimageV1
]))
```

`D` is defined with each transaction type (7.3, 7.4, 7.6). It covers
the entries up to their declared counts and nothing else, so one transaction
has one rid whatever capacities the requester compiled its structure with
and whatever bytes sit in unused slots.

### 7.3 EVM type 2 transaction: EvmType2TxParams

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

The request id of an EVM type 2 request is 7.2 with
`txParamsDigest = D_evmType2(txParams)`. `txParamType` names the type of
`txParams`, so a request whose `txParams` is an `EvmType2TxParams` must have
`txParamType = evmType2`, and is refused otherwise.

### 7.4 Tron transaction

The request's `txParams` for Tron carries the transaction's fields: the
reference block fields (`ref_block_bytes`, `ref_block_hash`),
`timestamp`, `expiration` and `fee_limit`, the target contract, call
value and call data, the way `evmType2` carries chain id and nonce.
Nodes assemble the protobuf `raw` message from them, fixing the contract
type to `TriggerSmartContract` and setting `owner_address` from the
request's derived key. They neither fill nor refresh any field and read
nothing from Tron. The signed digest is sha256 of those bytes, which is
also the transaction ID (Section 2).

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

The request id of a Tron request is 7.2 with
`txParamsDigest = D_tron(txParams)`. `txParamType` names the type of
`txParams`, so a request whose `txParams` is a
`TronTriggerSmartContractTxParams` must have
`txParamType = tronTriggerSmartContract`, and is refused otherwise.

#### Tron expiry (M6)

By the Tron rules in Section 3.3 (expiration at most 24 h after the parent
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

### 7.5 Responses

The MPC publishes these responses to a `SignBidirectionalEventV1` request.

#### 7.5.1 Signature Responded Event

`SignatureRespondedEventV1`, the signature a request asked for:

| field | type | meaning |
|---|---|---|
| `requestId` | `RequestId` | the request it answers |
| `signature` | `Signature` | over the transaction the request describes, by the request's key |

#### 7.5.2 Respond Bidirectional Event

`RespondBidirectionalEventV1` attests the requested transaction's outcome:
`executed`, `failed` or `unviable`. The first two
attest execution of the request's transaction, under any of its signatures.
An `unviable` outcome attests that a different transaction used up the
requested transaction's replay protection, or that the transaction expired
without being included (M6).

The event carries:

| field | type | meaning |
|---|---|---|
| `requestId` | `RequestId` | the request it settles |
| `blockHeight` | `u64` | height of the final target chain block, in that chain's numbering |
| `outputKind` | `enum OutputKind { executed, failed, unviable }` | the outcome's kind |
| `serializedOutputLength` | `u64` | byte width of the serialized output |
| `outputHash` | `bytes(32)` | hash of the serialized output |
| `digest` | `bytes(32)` | the [attestation digest](#7521-attestation-digest) |
| `signature` | `Signature` | over `digest`, by the attestation key of `requestId`'s contract at the request's key version |

A verifier recomputes `digest` from the other fields and checks `signature`
against that; it does not trust the carried `digest`.

##### 7.5.2.1 Attestation Digest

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

##### 7.5.2.2 Output Recovery

The output itself travels off chain. Clients are responsible for recovering
it from the target chain so they can deliver the exact serialized
output the MPC attested to the application contract. Each target chain
integration must document how the MPC obtains the output so clients can
follow the same procedure. The recovery method is chain-specific.

###### EVM

The MPC reads a mined call's return data with the `debug_traceTransaction`
RPC method, using `callTracer`'s top call frame. A client retrieves that
data, decodes it with the request's `outputDeserializationSchema` and
re-serializes it in the source chain's encoding, which that schema
determines, reproducing the MPC's conversions.

###### Tron

The MPC reads the executed transaction's receipt with
`/walletsolidity/gettransactioninfobyid`. The receipt's `contractResult` field carries the top call's return
data (the same bytes `callTracer`'s top frame yields on EVM). A client
retrieves the receipt, decodes that data with the request's
`outputDeserializationSchema` and re-serializes it in the source chain's
encoding, reproducing the MPC's conversions. Events are not read: a
contract that reports a result only through an event has no output, same as on EVM.

###### Transparent Zcash

A plain P2PKH transfer has no return data. For `Executed`, the MPC uses
the source schema's plain-transfer encoding described below; `Failed`
and `Unviable` are empty.

As a convenience, MPC nodes may serve the serialized output they attest in
a public cache. This helps dApp developers who lack access to a node that
supports the required recovery method. For example, EVM RPC providers often
make `debug_traceTransaction` available only on paid tiers.

A node configured to provide this cache writes the serialized output to
`v1/<networkId>/<signetContractAddress>/<requestId>.bin` before posting
the attestation to the source chain. Here `networkId` identifies the source
network and `signetContractAddress` its signet contract (on Midnight, the
singleton, not the responder). Clients can fetch
the bytes by request ID from the endpoint advertised for their deployment
and retry while they are not yet available. Providing a cache is optional.

For `failed` and `unviable`, the serialized output is empty. So is a
Midnight output for an `executed` call without a return value or for a
plain transfer; both require an empty output schema there. ABI and Borsh
sources instead encode a default per respond-schema field in both cases —
`true` for a `bool` and `"non_function_call_success"` for a `string` —
and refuse any other field type.
Whichever route supplies the bytes, they remain untrusted until the
application contract's library recomputes the attestation digest and
verifies the signature against the attestation key (Section 4.1). Incorrect
or forged bytes fail verification.

### 7.6 Transparent Zcash transaction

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
request id follows Section 7.2 with `txParamsDigest = D`.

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
Final deployment ZIP under which version 5 remains valid. A request whose id goes
stale at an upgrade before it is included can never execute. It is
answered Unviable at `expiry_block(req.tx)` when M6 establishes
non-inclusion, or earlier when another request from the same key spends
its outpoint (Section 7.6.2), which a resubmission under the new id that
keeps the outpoint does.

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

#### 7.6.1 Finality

At NU7 a transparent transaction is final at k = 72 confirmations
(Section 3.3), chosen to match the 30-minute budget other targets assume,
at about 30 min at 25-second spacing (ZIP-218, applied by ZIP-259). The
MPC reads it with
Zebra's `getrawtransaction <txid> 1`: `in_active_chain` true, an
inclusion height and block hash, a tip at least `height + k - 1` that
has not moved during the check, the block hash at that height matching,
and raw bytes that recompute to the txid; confirmations are recomputed
from the tip, not taken from the reply. Malformed replies, inactive
transactions, future heights, and inconsistent observations stay pending.

#### 7.6.2 Replay protection

The spent outpoint is the replay protection (Section 3.3). An
unanswered request conflicts only with a request on the same source and
target CAIP-2, with the same derived key and outpoint, whose carrier
differs. Same-source requests with an identical
carrier are refused at admission. A same-source request with the same
transaction ID but a different carrier is admitted and conflicts as above,
so a corrected retry settles the earlier request as the loser.
This rule does not resolve cross-source txid matches or spends by unknown
or unwatched transactions. A spent or unknown outpoint is also inconclusive
for `gettxout` at expiry, so these requests stay pending unless another
rule resolves them.

#### 7.6.3 Authorizing an execution (M3)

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
pending unless another request is authorized on that ID, in which
case Section 7.6.2 applies.

## 8. Implementation status

Target chains are Ethereum, Tron and Zcash (pending) (`Chain::supports_bidirectional_signing`).
Source chains are Midnight, Solana and Canton.

Refusing key version 0 at admission applies at once, not from a source
height (Section 6): a key version 0 bidirectional request on Solana
or Canton still waiting for its response gets none. A deployment
confirms none is pending before it upgrades to a node that refuses them.

Still to change:

* `local` keeps the latest signature and the latest attestation per request.
* Unviable from another request's response, on Solana and Canton.
* Refusing non-canonical request fields.
* Signing at key version 2 (account-derivation.md), once the SDKs support
  it: the key derivation and the MPC's choice of purpose are in place.
* A root key of its own for each key version after 2.
* Tron: apply target-state-independent admission (Section 4.3) on every node
  before enabling requests, with emission gated throughout rollout. No
  activation height is needed without existing requests.
* Solana and Canton: structures of Section 7, and Unviable.
* Transparent Zcash: implement Section 7.6, activating admission at a
  coordinated source height after the MPC network upgrade, with enough
correct nodes watching it to meet the response threshold.
* Transparent Zcash: expiry settlement needs a fallback for requests whose
  input outpoint is spent or unknown, because `gettxout` then cannot prove
  non-inclusion (Section 7.6.2).
