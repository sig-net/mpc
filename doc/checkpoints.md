# Checkpoints

## TL;DR

The backlog is a node's map, one per source chain, of the requests it has admitted and that are not yet finished there, with what the source chain says about them.
Checkpoints keep these maps in sync across nodes and they let a joining or rejoining node catch up without replaying every block.

### Approach
Checkpoints are due at fixed heights, the same grid for every node.
A node reaching a checkpoint height votes in the governance contract for a digest of its backlog at that height.
The contract settles that height once t nodes, the signing threshold, have voted for the same digest: it records that digest as the agreed checkpoint for the height, and only a reset changes it.
Every node polls for what settled and rebases onto it, from its own store if it created that checkpoint and from a peer if not, so everything it indexes from then on descends from it.
A node that has run as far ahead of its base as it may stops and waits for a settlement.

*Status: partly implemented (Section 7).*

## 1. Background

The model, n nodes of which at most f are faulty, crash-recovery, and the signing threshold t, is that of [system-model.md](system-model.md).
Protocol upgrades, committee and threshold changes are out of scope of this doc.

A correct node keeps up: it indexes faster than the chain produces blocks, so it reaches the head from wherever it starts.
Its provider still serves all blocks above the node's base, and the state needed to process them, since a process start re-indexes from there.
The governance chain is assumed live and readable throughout.

Requests, signatures, executions, attestations and the source and target chains are those of [bidirectional-calls.md](bidirectional-calls.md).

Vocabulary, per node per source chain:

* **Boundary**: heights fall into intervals of a fixed length; a boundary is where a new interval starts.
  Every correct node uses the same interval, a per-chain constant in the node (`backlog::checkpoint_interval`) with no per-node override.

* **Checkpoint height**: the first processed height in a new interval, so the boundary itself unless the chain skipped that height.

* **Processed height**: the last height whose block the node has finished processing, its events applied to the backlog.
  The indexer reports heights in order, with all their events; a chain may skip heights where nothing happened, and the indexers of correct nodes report the same heights.
  Apart from the indexer, only a re-index (see Base) moves it, back or forward.

* **Caught up**: the node has processed every block up to the finalized head its provider reported when its indexer last started.
  Acting waits for it, so that a node behind the head does not spend presignatures, posit rounds and peer messages on requests the chain has already answered.

* **Backlog**: one *entry* per request admitted and not *finished*, that is, not yet removed by a finalized source-chain event.
  An entry holds the request id (rid) as its key, the request as the chain gave it, and, for a bidirectional request, `tx_ids`, the transaction IDs that signatures for it published in finalized blocks on the source chain give, and `unviable_at`, the height at which a `Response` for another request says its replay protection was used up.
  A plain sign request is finished by its first published signature, so its entry has neither.
  * Only finalized source-chain events change the backlog: for a bidirectional request, the handlers of [bidirectional-design.md §1.3](bidirectional-design.md#13-mpc-network); for a plain sign request, its admission and its first published signature.
  * Nothing read from a target chain changes the backlog, and neither does anything the node produced itself.
  * Everything else a node keeps about a request is *node-local*. A node stores in `local` the signatures and attestations it took part in producing and what it read on the target chain. A node tries to persist signatures and attestations before publishing them. `local` does not go into checkpoints.

* **Acting**: for each entry in the backlog, doing whatever it still needs: signing, looking for the execution, attesting, publishing.
  Taking part in a signing that a peer started is acting too.
  It covers what [bidirectional-design.md §1.3](bidirectional-design.md#13-mpc-network) does on admission, on a target chain block and on a `Response`.

* **Checkpoint**: a height and a snapshot of the backlog at that height.
  Its *digest* binds the chain, the height and the entries over a canonical encoding (Section 2).

  * **Settled**: a digest the governance contract has fixed for a height.

  * **Base**: the settled checkpoint a node indexes from, held durably.
    A backlog *descends from* a checkpoint if the node built it by applying blocks on top of that checkpoint's backlog.
    *Rebasing* onto a checkpoint makes it the base.
    *Re-indexing* sets the backlog and the processed height to the base and indexes on from there.

  * **Genesis checkpoint**: the checkpoint with an empty backlog at the chain's start height, which the governance contract holds.
    Every node builds this checkpoint locally instead of fetching it from a peer.
    Until the contract settles its first checkpoint, nodes treat the genesis checkpoint as settled.

## 2. Digest and interfaces

### The digest

```
digest(height, backlog) = H(
    chain                            // CAIP-2 id
    height
    for each entry, in rid order:
        rid
        request
        tx_ids
        unviable_at
)
```

The request goes in whole because the rid does not cover all of it, e.g., the schema.
`tx_ids` and `unviable_at` go in because a node rebased onto a checkpoint never reads the `Signature` and `Response` events below its height again.
A peer that served a checkpoint without a transaction ID would leave that node looking for too few executions: each signature fixes one transaction ID to look for, and a request can have several, one per signing round whose signature was published ([bidirectional-calls.md](bidirectional-calls.md), Section 2).

Each entry is encoded as the CBOR of these fields, which puts a length before every variable-length field.
The order must be fixed too: entries go in rid order, and an entry's transaction IDs in the order of their bytes.

### Governance contract

```
vote_checkpoint(CheckpointDigest)      // carries chain, height and digest;
                                       // accepted from committee nodes only

latest_checkpoint(chain) -> (resets, CheckpointDigest)?
  // none until something has settled; resets counts the chain's resets

reset_checkpoints([(chain, height)])   // contract account only; not for mainnet

```

The contract is the only writer of settled checkpoint digests.
It settles a height when one digest has votes from t nodes or through a reset; without a reset it settles a height at most once, and its settled height never decreases.
A vote arriving at or below the settled height is rejected, and votes it holds at or below a newly settled height are dropped in the settlement step.
The contract counts each node at most once per digest, so voting again for the same digest adds nothing; a node may still vote for several digests at one height.

Any settlement threshold of at least f+1 votes guarantees that at least one node that voted for a settled digest is correct, since at most f are faulty, and that one correct voter is all S1's induction needs.
The contract uses t, the signing threshold, as a margin against bugs, which the model does not cover: a node that rebases onto a settled checkpoint adopts its requests, and at f+1 the faulty nodes and one correct node with a bug could settle a wrong checkpoint, while at t the bug has to be on t - f correct nodes.

A reset is an emergency operation: it drops unfinished requests (Section 6).
`reset_checkpoints` settles the checkpoint with an empty backlog at the given height, which may be at or below the settled one, drops all votes for the chain and increases its reset count.
A settlement is newer than another if its reset count is higher, or the counts are equal and its height is higher.
A node that reads a higher reset count starts over from what is settled, whatever it built.

### Peer

```
get_checkpoint(chain, digest) -> Checkpoint
  // reply with the Checkpoint matching the chain and digest, if
  // held in `stored`
```

## 3. Properties, per source chain

Between resets these hold with the reset's checkpoint in the place of genesis.

### Safety

**S1 Agreement.** The backlog at a height is a deterministic function of the node's base and the finalized blocks since, so correct nodes at a height hold the same backlog.

**S2 Validity.** Every settled `(chain, height, digest)` was created by at least t - f ≥ 1 correct nodes, each descending from a settled checkpoint below it.

**S3 Containment.** (i) A node that has seen in the contract, since its process started, a settled checkpoint it does not hold does not start to act or cast a new vote until it holds that one or a newer settled one.
(ii) Once a node has built `MAX_PENDING` checkpoints above its base, it cannot process further blocks until it rebases.

**S4 Sufficiency.** A node holding only a settled checkpoint and its key share can do the same as a node that indexed from genesis but didn't participate in signing: join signing rounds, find executions, attest, and vote at the next boundary.
The exception is answering a request whose replay protection another request used up, on a source chain whose `Response` does not carry the outcome and height yet (Section 6).

### Liveness, during a long-enough synchronous interval

**L1 Settlement.** Checkpoints keep settling, as long as t correct nodes pass the next boundary, agree there, and can store what they vote for.

**L2 Convergence.** A node whose backlog disagrees with a settled checkpoint finds out at the next settlement it sees, and ends up holding a settled checkpoint and indexing on from it, given a reachable node holding one and a fetch that finishes before the next settlement.

## 4. Design

Described for one node, one source chain; `backlog` is the node's backlog.

`persist` writes `stored` and `resets` durably in one step and is retried until it succeeds.
`vote(c)` calls `vote_checkpoint` with c's chain, height and digest, and is retried until the contract has recorded the vote or has settled that height or a later one, or the node re-indexes or reads a higher reset count.

### Per-chain node state

```
Checkpoint = (Height, Digest, snapshot of backlog)

persistent:
    stored    {Height -> {Digest -> Checkpoint}}
                                       // at the lowest height only the base;
                                       // above: those the node may have voted
                                       // for or was based on
    resets    Count                    // reset count of the base
    local     RequestId -> Local       // node-local, as in
                                       // bidirectional-design.md

initially stored = {start height -> {genesis digest -> genesis checkpoint}}, resets = 0
base = the checkpoint at the lowest height in stored

in memory:
    backlog           RequestId -> Entry
    processed_height  Height
    caught_up         bool               // the indexer has delivered every
                                         // block up to the head it read when
                                         // it last started
    want              (Height, Digest)?  // a settled checkpoint the node read
                                         // and does not hold; unset on start
    built             Height -> Digest   // what the node built at each height
                                         // since it last re-indexed
```

### Handlers

Process start
```
on process start:
  re_index()                              // from the base
  handle one poll                         // before the first block
```
Indexing
```
on the indexer having delivered every block up to the finalized head
it read when it started:
  caught_up = true
  act_if_caught_up()

on the next finalized block b above processed_height:
  if want is set or at_cap():             // leave b unprocessed; indexing
    stop the indexer ; return             // resumes at b after a rebase
  passed = a boundary is in (processed_height, height(b)]
  next = backlog with b applied           // add/change/remove entries
  if passed:
    d = digest(height(b), next)
    c = (height(b), d, next)
    stored[c.height][d] = c ; persist     // warn if the height holds
                                          // another digest
    built[c.height] = d                   // counts toward the cap
    vote(c)                               // again if already stored
  backlog, processed_height = next, height(b)
  act_if_caught_up()
```
Polling the governance contract
```
on settlement poll period expiry:
  resets, (h, d) = contract.latest_checkpoint(chain)
  if none, or it is not newer than the newest read so far:
    return                  // e.g. a lagging RPC replica; on start the
                            // newest is (resets, base.height)
  if resets is higher than in that read: built = {}   // votes were dropped
  c = (h, d, {}) if d == digest(h, {}), else stored[h][d]
  if c exists: rebase(c)
  else: want = (h, d)       // asks peers, see below
```
A peer's reply
```
on receiving a peer's reply c:
  if want == (c.height, digest(c.height, c.backlog)):
    rebase(c)
```

Handlers run one at a time on the state above.
The indexer delivers the blocks above `processed_height`; stopping or starting it, in a handler or after a provider error or stall, sets `caught_up` to false and changes nothing else, and what a stopped indexer delivered is dropped.
What a handler starts, a contract call, a signing round, a request to a peer, need not finish inside the handler, and a step already started or queued may finish or be aborted when the node stops acting.

A node that rebases forward skips the `Response` events that delete node-local records ([bidirectional-design.md §1.3](bidirectional-design.md#13-mpc-network)), so a caught-up node deletes the records of requests that are not in its backlog.
A node that takes a stale head for the real head deletes a record too early and later signs or sends a second time, which [bidirectional-design.md](bidirectional-design.md) makes harmless (C3a, replay protection).

### Rebase and re-index

```
rebase(c):                                        // c settled
  aligned = (built[c.height] == c's digest)       // backlog descends from c
  stored[c.height] = {c}                          // c becomes the base
  resets = that of the newest read
  drop stored and built below c.height
  persist
  want = none
  if not aligned: re_index()
  start the indexer if it is stopped
  act_if_caught_up()

at_cap():
  built holds at least MAX_PENDING heights above base.height

act_if_caught_up():                               // between blocks too
  if caught_up and want is unset and not at_cap():
    delete local[rid] where rid not in backlog
    act on backlog

re_index():                                       // start over from base
  stop the indexer
  backlog, processed_height = base.backlog, base.height
  built = {}
  start the indexer
```

### Asking peers

While `want` is set the node keeps asking peers for `get_checkpoint(chain, d)`, with d the digest in `want` when it asks, and allows more time on each retry.
A reply that no longer matches `want` is dropped.
Asking for a height below the settled one can come back without a checkpoint, since holders drop it on rebasing onto a later one.
The next poll that reads the newest settlement overwrites `want`, so the poll period bounds how long the node asks for the wrong checkpoint.

## 5. Why the properties hold

### *S1, correct nodes at a height hold the same backlog.*
Two things change the backlog.
One is applying the events of the next finalized block, a deterministic step that reads the block and the backlog and nothing else.
The other is rebasing onto a settled checkpoint, whose backlog some correct node built the first way.
A rebase keeps the node's own backlog when the checkpoint it built at that height since it last re-indexed is the settled one.
Since that re-index the backlog has passed each height once, so that checkpoint was built from the current backlog, and re-indexing from it would change nothing.

The argument is an induction over heights.
Nodes that hold the same backlog at one height and apply the same block hold the same backlog at the next, and nothing node-local enters along the way.
The induction starts from a base the nodes share: genesis, or a settled checkpoint, which a correct node built the same way from a settled checkpoint below it (S2).
What it rests on is the blocks being the same, and a node whose provider gave it something else is faulty ([system-model.md](system-model.md)).
It also needs every node to reach the same verdict on an event from the event alone, which a `Response` does not yet allow (Section 6).

Acting ahead of agreement can at worst publish or send twice, which [bidirectional-design.md](bidirectional-design.md) makes harmless (C3a, replay protection).

### *S2, a settled digest is created by a correct node, chained from genesis.*
A settled digest has votes from t nodes.
At most f < t of them are faulty, so at least t - f are correct, and a correct node votes only for a checkpoint it built itself, from its base and the blocks after it.
The digest covers the entries, so a checkpoint that matches it holds that backlog, and a peer serving it can substitute nothing.
The base of that node is a settled checkpoint or genesis, so by induction over settled heights the chain goes back to genesis.
A vote a correct node cast before it rebased or re-indexed stays valid: it is for a checkpoint built the same way from an earlier base.

### *S3, nodes act and vote inside a window around settled height.*
For (i): when a poll reads a newer settled checkpoint the node does not hold, it sets `want`, which stays set until the node has rebased onto that checkpoint.
The indexing handler does nothing while `want` is set, and the rule on acting covers the time between blocks, so the node neither indexes, starts to act nor casts a new vote until it holds that checkpoint or a newer settled one.
A process start clears `want`, and a first poll that reads a lagging RPC replica can miss a settlement the node saw before.
The node then builds on an older settlement until a poll reads the newest one, and (ii) still bounds it.
For (ii): at the cap a node processes no block past the highest height in `built`, so it creates no checkpoint at a new height.
The base is a settled height, so the distance is measured from agreement rather than from wherever the node started.
A rebase lifts both waits.

### *S4, a settled checkpoint is enough to take part.*
Each thing a node does for a request reads the entry and nothing older than the checkpoint.
Signing and joining a round read the request, which gives the key and the bytes to sign, and `tx_ids`, whose being empty says that no signature is final yet.
Finding an execution reads `tx_ids`, and attesting reads the request's schema.
Voting reads the backlog, which the node builds from the checkpoint and the blocks after it (S1).
Attesting Unviable follows from the execution or the `Response` of another request ([bidirectional-design.md §1.3](bidirectional-design.md#13-mpc-network)).
After a `Response` it reads `unviable_at`; after an execution, the other request is still in the backlog until its own `Response`, and a node that has not recorded its outcome finds the execution again from that entry's `tx_ids`.
What the checkpoint cannot give back is node-local: a node that lost its storage has lost the signatures it issued and not yet seen published.
They are not lost to the network where another correct node was in the round, which keeps and publishes its own ([bidirectional-design.md §3](bidirectional-design.md#3-notes)).

### *L1, checkpoints keep settling.*
Correct nodes agree (S1), so what is left is how many are up:

* t votes out of the n - f correct nodes leaves n - f - t of them free to be down, none at t = n - f.
* Votes persist until the height settles, a reset or their node leaves the committee, so nodes need not be up together.
* A node catching up votes at every boundary it passes rather than waiting for the head.
* A vote is retried until the contract has it, and a process start re-indexes and so votes again for what it builds.

### *L2, a node that disagrees with a settled checkpoint ends up holding one.*
Rebasing replaces the backlog wholesale rather than reconciling entry by entry, so a node behind and a node that diverged both take the settled checkpoint and index on from it.

Retention keeps that checkpoint available: a node stores a checkpoint before it votes for it and keeps it until it rebases at or past its height.
So the t voters of a settled digest hold it, at least t - f of them correct, until they rebase onto a later one, which a fetcher's next poll then asks for instead.
Where no node can produce a checkpoint at all there is no recovery here (Section 6).

## 6. Limits and failure modes

### Inside the model

* Settlement stalls when fewer than t nodes reach a boundary and vote.
  At t = n - f one correct node down is enough.
* Signing stalls while more than n - t nodes are faulty or not acting: catching up, at the cap, or missing a settled checkpoint.
* A node whose every fetch takes longer than the time between two settlements never holds the newest one and does not resume indexing.
* Nothing bounds the size of a checkpoint.
  A flood of requests makes checkpoints large to store, vote on and serve.
* Nothing bounds the contract's vote store.
  A faulty node may vote at any height and for any number of digests.
* A reset drops the unfinished requests admitted up to the reset height, and they are never answered.
  A later request is not answered either if it needs replay protection that a dropped request used up.
* After a reset to a height above the source chain's head, no checkpoint settles until the chain reaches that height.
* Votes cast after a reset can override it.
  A node that has not read the reset yet keeps voting for checkpoints it built before the reset, and the contract accepts these votes, because a vote carries no reset count.
  If t such votes are for the same checkpoint, that checkpoint settles and all nodes continue from it, ignoring the reset.
  If another reset in between made the nodes delete that checkpoint, they all stop and wait.
  In both cases the operator must reset again.

### Dependencies on features not implemented yet

* `unviable_at` needs the outcome and height a `Response` reports, which only Midnight's carries so far.
  On the other source chains a node that starts from a checkpoint taken after another request's answer holds no trace of it and cannot attest.

### Outside the model: nodes build different backlogs

* A node whose own checkpoint at a settled height differs from the settled one is the sign of a bug and worth alerting on.
* No digest reaches t.
  Nodes run to the cap and stop: only S3 still holds.
  There is no in-band way out.
  A process start re-indexes from the base, so a release with the fix rebuilds the checkpoints and the next settlement realigns the nodes.
  Each release that changes the digest can add up to `MAX_PENDING` checkpoints while nothing settles.
  The earlier ones stay, since their votes can still settle them, so a node needs storage for both.
  If storage is full, `persist` keeps retrying and the node makes no progress until it has room.
* A node that wrongly takes a request for finished deletes its record, with the signatures it issued.
* Every copy of a settled checkpoint may be lost.
  Retention (Section 5, L2) makes it unlikely; rebuilding it by indexing (Options) is the way out.

### Options

Each closes one of the limits above, at a price.

* Index to a settled checkpoint instead of only fetching it: a node below `want` keeps indexing from its base, without acting or voting and exempt from the cap, and holds the checkpoint once it builds the same digest (S1).
  A node that is only behind then needs no peer, and a lost checkpoint can be rebuilt, given providers that serve the blocks.
  A node whose backlog differs still needs a peer.
* One vote per node and height in the contract, the newest replacing an older one, so a faulty node has one vote per height.
  It needs a contract change and an order on votes the contract can check.
* Re-index at the cap: a node at the cap that sees more than 2f votes at the first boundary above its base settle nothing re-indexes from its base, on a growing backoff.
  It needs one vote per node and height, since otherwise faulty nodes can trigger it at will.

## 7. Implementation status

The code differs from the design as listed below, grouped by component.

Code under `chain-signatures/`: the contract in `contract/src/lib.rs`; the node in `node/src/`, mainly `backlog/checkpoints.rs`, `backlog/consensus.rs`, `storage/checkpoint_storage.rs`, `stream/supervisor.rs` and `stream/recovery.rs`.
`MAX_PENDING` is `MAX_PENDING_CHECKPOINTS` there and the poll period is `UPDATE_INTERVAL`.

### Contract

1. Start height (§1 Genesis checkpoint).
   Now: the contract holds no start height, and a node with nothing stored starts indexing at the first block it reads (Canton at the start of the ledger).
   Design: the contract holds each chain's start height, and a node with nothing stored builds the genesis checkpoint there and indexes from it.
2. Resetting checkpoints (§2).
   Now: the contract account can call `reset_checkpoints`, which settles an empty checkpoint at the height before the given one, and counts no resets.
   Design: resets as in §2, and no reset option on mainnet.

### Node: checkpoint store

9. Store (§4).
   Now: `latest` holds the base and `pending` one checkpoint per height. The cap counts `pending`; process starts resume from it and only re-vote for those checkpoints. Rebasing onto a checkpoint the node did not build clears `pending`. A failed store of a built checkpoint is retried in place, and a different digest at a stored height is refused and not voted for.
   Design: the store, cap and handlers of §4.

### Node: votes

10. Vote retry (§4).
    Now: a vote is retried without limit, but an RPC error classed as terminal ends it, and only a process start or a rebase below its height votes for that checkpoint again.
    Design: a vote is retried until the contract has recorded it or has settled that height or a later one, or the node re-indexes or reads a higher reset count.

### Node: asking peers

11. Asking peers (§4).
    Now: the wait between rounds of requests is fixed.
    Design: more time on each retry.
