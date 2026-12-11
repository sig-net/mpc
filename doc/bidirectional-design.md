# Bidirectional calls: design and why it holds

Part of the bidirectional calls design. Start at
[bidirectional-calls.md](bidirectional-calls.md), which defines the terms
and the guarantees G1 to G5. This doc covers the library, the signet
contract and the MPC network, why they deliver G1 to G5, and the limits of
the design.

## 1. Pseudocode and properties per entity

Each entity is an event handler over its own state. `drop` means the event
has no effect.

### 1.1 Library (inside the application contract)

The behavior the application contract has to show. Marked `SDK` is what
`@sig-net/midnight` supplies; the rest is code the integrator guide gives
each contract to include, and C1 to C4 hold for a contract that does.

```
state (per application contract):
    attestation_key: KeyVersion -> PublicKey                // bidirectional-calls.md §3.1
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
the same response can be delivered again (Section 3).

The library relies on its state surviving contract upgrades and
migrations: a contract that keeps its key and loses `outstanding` and
`last_seen` will accept a response to a request it already answered
when a request with a rid used earlier is made again.
It also relies on every published response eventually reaching `response`.
Who delivers it is in Section 1.2.

Properties:

* C1 A request is refused while an entry with the same rid is outstanding,
  and if the library has no attestation key for its key version.
* C2 Every outstanding entry records last_seen[target] at creation.
* C3 A response is accepted only if it verifies, an entry for its rid is
  outstanding, and its height is strictly above that entry's recorded
  height. Acceptance raises last_seen to at least that height.
* C4 Entries are removed by acceptance only. No timers.

### 1.2 Signet contract (per source chain)

It holds no per-application state, verifies nothing, and anyone may call
it. It records the caller of `sign_bidirectional` as `req.sender` in the
event it emits, which is what `authentic` in Section 1.3 rests on. Where a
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
requesting contract's state (Sections 1.3 and 3). A second contract, the
signet responder, emits `Signature` and `Response`.
[midnight-publisher.md](midnight-publisher.md) says how the node publishes
to the responder and which events the MPC reads from each contract.

### 1.3 MPC network

Written as if the network were one process; the real one is a threshold
protocol whose result is what this process outputs, and Section 2 says what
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
      source chain, a key version the MPC supports and at least 2, the
      first whose derivation paths name the purpose (M1)
    req.tx is non-empty, parses as an unsigned transaction in target's
      format, commits to the network this MPC watches for target (EVM:
      carries that network's chain id; not required on Tron, which has
      none), has replay protection (bidirectional-calls.md §3.3), and attaching any
      signature yields a well-formed signed transaction
    req.schema is well formed: it is empty, or it parses and names only
      types the MPC can decode from target and encode for the source chain
    on Midnight, the caller contract's state at the request's block, which
      holds the request, is at most `MAX_CALLER_STATE_BYTES` once
      hex-decoded, and so is its state at the parent block when the
      notification comes from a partially successful transaction
      (Section 3)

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
Section 3 for alternatives), except where the transaction ID ignores the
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

A repeated attestation has the same content (Section 2) and is dropped
(C3a).

A node has to be able to check a `Response` from the event alone, since a
`Response` removes the request on every node. The event of
[bidirectional-wire.md](bidirectional-wire.md) carries a hash of the output
for that.

Storing before publishing is best effort. A node whose storing operation fails
logs it and publishes anyway. After a restart a node may therefore sign that
request a second time.

Properties:

* M1 The MPC signs a request only if it provably comes from the contract it
  names, with a key derived from that contract under the bidirectional
  [purpose](glossary.md#purpose-of-the-key). No request is signed with an
  attestation key; otherwise a contract could have its own attestation key
  sign an arbitrary hash and forge a response to itself. No request on
  another signing API is signed with a bidirectional request's key;
  otherwise it could have a transaction signed that uses up a bidirectional
  request's replay protection unnoticed (Section 3). The MPC picks a key's
  purpose from the signing API a request comes on, never from its fields
  (Distinct keys, Section 2). Bidirectional requests need key version 2, the
  first whose derivation paths name the purpose.
* M2 The MPC drops a request that is not authentic, that it cannot
  process, or whose rid is already in the backlog, and keeps nothing for
  it. A rid already in the backlog is the same transaction, already being
  watched, so nothing is lost.
* M3 The MPC attests Executed or Failed only from the receipt of a
  transaction in a final block that was sent by the request's own account
  and whose unsigned bytes are req.tx. Only the network can send from
  that account. If the transaction succeeded but its return data does not
  decode, the MPC attests nothing, and the entry stays in the backlog,
  parked and unwatched.
* M4 The MPC attests Unviable for a replay-protection conflict only when
  another request's transaction, from the same account, on the same
  target chain, with the same replay protection and other unsigned bytes,
  was included in a final block: a node finds that execution itself, or
  reads a `Response` saying Executed or Failed. It attests at that block's
  height.
* M5 An attestation binds rid, height, kind and data, with data's length
  in the hash, and describes only target chain state final at that height.
* M6 Where the transaction ID does not depend on the signature, the MPC
  attests Unviable for an expired request only if no block up to
  `expiry_block(req.tx)` includes req.tx, and attests at that height. Tron
  checks this with the [expiry scan](bidirectional-tron.md#4-tron-expiry-m6).

## 2. Why the guarantees hold (sketch)

The sketches treat the MPC as one process, as Section 1.3 writes it. Three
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
  source chain's id and the requesting contract, so different (source chain,
  contract, key parameters) derive different keys, where the key parameters
  are a key's purpose, a request's derivation path, key version and signing
  scheme. The id names a chain family, so the same contract address on two
  networks of one family derives the same key; a deployment watches one
  network per family ([bidirectional-calls.md
  §3.3](bidirectional-calls.md#33-assumptions)), so within it the key still
  names one contract. So an executed transaction's account tells the MPC
  which contract and key parameters asked for it. Assumed here: two signing
  schemes never share a key. Key versions 0, 1 and 2 share a root key and
  differ by their derivation paths; every later key version has a root key
  of its own, and `processable` refuses a key version without its root key.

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
  (height h) are accepted by entries e1 and e2. An accepted response is for
  a rid the MPC admitted (C3b), so its key parameters are canonical (M2) and
  its target names one chain ([bidirectional-calls.md
  §3.3](bidirectional-calls.md#33-assumptions)). Both then carry the same
  rid: the execution fixes the transaction and the target, and its account
  fixes the contract and key (distinct keys, above). By C1 they were not
  outstanding together, so e2 was created after e1 was removed, after the
  first acceptance. By C3d last_seen[target] was already at least h then, so
  by C2 e2.known >= h, and C3c drops the second response. Contradiction. The
  execution itself happening at most once is the replay-protection
  assumption, not something the library enforces.

* G3: the attestation key binds the source chain and the contract (M1), the
  attestation binds the rid (M5), the rid binds the transaction (a length-
  committing hash), and the MPC reports only the receipt of a transaction
  with req.tx's bytes from req.tx's account (M3). So the reported receipt is
  req.tx's own, and final (M5, finality assumption). For Unviable, M4
  attests only when another transaction from req.tx's account with the same
  replay protection was included in a final block. The node saw it itself,
  or a response reported it, and that response is true by M3. Such a
  transaction blocks req.tx for good ([bidirectional-calls.md
  §3.3](bidirectional-calls.md#33-assumptions)). For an expired req.tx, M6
  attests only when no block up to `expiry_block(req.tx)` includes it, which
  needs no signature, and no later block can include it.

* G4, in three steps.
  1. The execution is above e.known: e.known is a height some accepted
     response attested before req was made (C2, C3d), hence final by then
     (M5), and the execution came after.
  2. It is attested: no exception applies, so the signature is published
     and the return data decodes. Every correct node then holds the
     signature (agreement, above) and finds the execution by its
     transaction ID (Section 1.3), whenever it started looking, and
     correct nodes compute the same attestation and publish it (threshold
     and agreement, above).
  3. It is accepted: by C4 the entry is still outstanding unless a response
     for the rid of req was accepted first, and any such response reports
     this execution too, since at most one signature executes and an
     execution and an Unviable exclude each other (replay protection,
     [bidirectional-calls.md §3.3](bidirectional-calls.md#33-assumptions),
     or M6 for expiry), and M3 attests only that receipt. So a response
     reporting the execution passes C3 and is accepted.

* G5 (a): the other request's `Response` is final on the source chain,
  so every correct node reads it, and can check it from the event alone. Req is
  still in each node's backlog unless it was answered before. Each node
  attests Unviable for req at the height in that response (M4), and they
  agree. The other transaction was included after req was made, so that
  height is above e.known, as in step 1 of G4, and the library accepts
  the response (C3).

  G5 (b): every node derives the same `expiry_block(req.tx)` and checks,
  without a signature, that no block up to it includes req.tx (M6); History
  supplies the reads ([bidirectional-calls.md
  §3.3](bidirectional-calls.md#33-assumptions)), so correct nodes attest
  Unviable at `expiry_block(req.tx)`. That block became final after req was
  made, so the response is above e.known and the library accepts it (C3).
  Admission establishes no cross-chain clock relation.

## 3. Notes

* The Midnight caller state limit. A node reads the caller state, the
  requesting contract's ledger state, to find the request. `processable`
  bounds its decoded size by `MAX_CALLER_STATE_BYTES`, so admission does
  not follow each node's RPC response cap. A read the RPC node refuses for
  size is a drop only if the refusing cap fits every state within the
  limit; a smaller cap is that node's misconfiguration and holds the block.
  The limit binds admission only; the publisher's read of the signet
  responder is exempt.
* Solana with a recent blockhash has no replay protection in the sense of
  [bidirectional-calls.md §3.3](bidirectional-calls.md#33-assumptions). It
  can be made to work if the MPC remembers completed rids for as long as a
  differently signed copy could still execute, about a minute.
* Lost signatures. An execution under a signature that is not published
  is not found, and its request goes unanswered. That takes every correct
  node of a signing round losing the signature before it publishes it, or
  a faulty node of the round withholding its share and keeping the
  signature to itself. The remedy needs nothing new: the executed
  transaction carries its signature, and anyone may publish it, after
  which every node finds the execution.
* Finding an execution without its signature. Where the transaction ID is
  computed from the unsigned bytes alone (Tron, for instance), a node needs
  no signature and G4's exception (iii) does not arise. On EVM and Solana it
  does. EVM offers a way around it that this design does not use
  ([bidirectional-evm.md
  §5](bidirectional-evm.md#5-finding-an-execution-without-its-signature)).
  On Solana, listing the account's transactions does the same.
* Other signing APIs. A request on another signing API, a plain sign
  request for instance, names only a payload hash, so the MPC could not
  find a transaction it signed. With the same key as a bidirectional
  request, it could use up that request's replay protection and leave it
  unanswered. Separate purposes (M1) keep the keys apart, since
  bidirectional requests need key version 2.
* Agreement has no enforcement point. A change to `authentic`,
  `processable` or the attestation function must apply only to requests
  made at or after a source height the upgrade names; applied to requests
  in flight, it leaves them unanswered. Nothing in a request names the
  function version, so a misconfigured node splits the network silently.
* A failing `on_response`. The entry stays outstanding and the MPC has
  closed the request (Section 1.3), so the re-delivery is anyone calling
  `response` again. Removing the entry before the handler runs is not an
  alternative, since C3a would then drop the re-delivery.
* A key version can be retired only once no entry that recorded it is
  outstanding, and an unanswered request is outstanding forever. Until then
  a compromised key can forge responses to the requests made under it (C3b).
  Key versions 0, 1 and 2 share a root key, so retiring one of them does not
  take a compromised root key out of the others. A forged response with a
  large height also raises `last_seen` for its target, so the library then
  drops genuine responses on that target for requests of every key version
  (C3c, C3d).
* The MPC's backlog and the library's `outstanding` can grow without bound.
  An entry lives until a verified Response, and a request whose signature
  nobody broadcasts, or whose output does not decode (M3), never produces
  one. A cancel transaction that uses up the replay protection, itself
  requested through `sign_bidirectional`, ends both entries (G5), so an
  application has a way out on chains with account-level replay protection,
  unless the request's replay protection was used up before the request was
  made: then it can never execute, and no later transaction takes its place.
  Nothing bounds the entries nobody clears. Tron has no such cancel
  ([bidirectional-tron.md §6](bidirectional-tron.md#6-notes)).
* Tron-specific notes are in
  [bidirectional-tron.md](bidirectional-tron.md#6-notes).
