# Posit state machines

Describes the current implementation of the signature posit (Sections 1 to 8,
`chain-signatures/node/src/protocol/request/`) and of the presignature and
triple posits (Section 9, `protocol/posit.rs`). The cait-sith math is not
described here.

The top level state machine matches the `SignPhase` enum. Each
phase then gets its own diagram showing what happens inside it and where it can
leave. States drawn grey and dashed in a detail diagram belong to another phase;
they are there to show where the edges land.

## 1. Top level

```mermaid
stateDiagram-v2
    [*] --> Organizing
    Organizing --> Posit: proposer elected
    Posit --> Generating: participant set fixed
    Generating --> Done: signature produced

    Organizing --> Organizing: new round
    Posit --> Organizing: new round
    Generating --> Organizing: new round

    Done --> [*]
```

A task enters `Organizing` when `SignatureSpawner` spawns it for a request, at
round 0. That is usually a newly indexed request, but not always: on restart or
after catchup, `requeue_pending_sign_requests` re-sends every backlog entry
for which `signs_at_catchup` holds (no signature yet, source-chain response still
outstanding), and each is spawned the same way. A restored `SignBidirectional` or `RespondBidirectional` request that fails validation is not spawned and stays pending. If governance is
not `Running`, the request is retained and `spawn_tasks` starts it once
governance is; a respawn on a governance change re-enters `Organizing` at the
round carried in `SignEntry.round`, not 0.

Every recoverable failure calls `state.reorganize()`: bump the round, reset the
round timeout, release the proposer's permit if held, re-enter `Organizing`.
Within a task, nothing else returns to an earlier phase; a closed proposer semaphore or a failed hand-off (§4) ends the task instead. The detail
diagrams below say what triggers each one.

### State each node keeps

Running these machines needs little memory. Per in-flight request a node holds:

- **the current phase** — where it is in the diagrams above;
- **`r`, the round** — the one real driver: it fixes the proposer and the round
  timeout, identically on every node and without messaging (§5);
- **`highest_seen_round`** — the largest round any peer has mentioned, so one
  bump can jump straight to it;
- **the round's timeout clock**, and, for a proposer, its concurrency permit;
- **a one-slot-per-sender buffer** of messages for a future round (§5).

Three things reset this state.

A **new round** starts when a recoverable failure sends the task back to the
organizing phase while it keeps running. It resets the timeout clock and
releases the permit; `r`, `highest_seen_round` and the buffer all carry across.

A **respawn** is a governance change: the committee this node signs with
changed in membership, threshold, epoch, or by leaving the running state.
Every in-flight task is aborted and rebuilt, but `r` survives; the round clock
restarts (§6).

A **node restart** loses everything: the state lives only in memory and the
request re-enters from the backlog at 0, so a node that restarts alone is
behind its peers.

Five things are held per node rather than kept per request: (i) the mesh's active set, used to select presignatures with shares held by reachable and up-to-date nodes, (ii) dead_ids, a bounded record of the `MAX_DEAD_IDS` most recently retired requests, (iii) the proposer permits, `MAX_CONCURRENT_PROPOSERS` per chain, (iv) the early Proposes, peers' Proposes for requests without a running task yet (untracked, or held for governance), per sender and bounded by `EARLY_PROPOSES_PER_SENDER`, and (v) the spent shares (`SpentShares`), the presignatures named in a START, per owner and bounded by `SPENT_SHARES_PER_OWNER`. A posit arriving for a dead id is dropped. Without it, a late Propose would be kept as an early Propose that no task will ever read.

## 2. Inside Organizing

```mermaid
stateDiagram-v2
    state "<b>Waiting for participants</b><br/>1. round timeout starts ticking<br/>2. wait for t active peers<br/>3. determine role" as WaitingForParticipants
    state "<b>Reserving</b><br/>1. take one of the chain's 4 permits<br/>2. reserve a presignature with at least t active holders<br/>3. send PROPOSE to those active holders" as Reserving
    state "<b>Sitting out</b><br/>1. release the permit<br/>2. wait for the round to end" as SittingOut
    state "Posit" as PositOut

    [*] --> WaitingForParticipants
    WaitingForParticipants --> Reserving: I am the proposer
    WaitingForParticipants --> PositOut: I am a deliberator
    Reserving --> PositOut: PROPOSE sent

    WaitingForParticipants --> WaitingForParticipants: mesh channel closed
    Reserving --> SittingOut: reservation deadline passed (§6)
    SittingOut --> WaitingForParticipants: round over

    classDef outside fill:#eef1f4,stroke:#9aa4b0,color:#48525e,stroke-dasharray:5 3
    class PositOut outside
```

`Waiting for participants` has no timeout of its own. It blocks on
`mesh_state.changed()` until `t` peers are active, and returns early only if the
mesh channel closes.

The round timeout `round_timeout(r)` is already running while it waits, because
it started when the round began. If the wait outlasts the round timeout, the
states after it get no time at all: the proposer's wait for a permit and a
presignature, and the [deliberator](glossary.md#deliberator)'s wait for `PROPOSE`, fail on the first poll, and round `r` ends without a
`PROPOSE` going out. The next round restarts the clock, so the cost is one wasted
round, with a different proposer.

A posit needs at least `ROUND_TIMEOUT_FLOOR`, the shortest round (§6), but
permits are granted first come, first served, so under a backlog they reach
proposers near the end of their round. A proposer that still lacks a permit or
a presignature at its reservation deadline (§6) therefore sits out the
rest of the round, so its next round starts with everyone else's.

## 3. Inside Posit

Posit is two independent machines, one per role; a node runs exactly one for
round `r`, chosen by `is_proposer`: the proposer elected for `r` (§5).
Each starts at `Organizing` and ends at `Generating` (agreement) or back at
`Organizing` (new round).

### 3a. Proposer

```mermaid
stateDiagram-v2
    state "Organizing" as OrgIn
    state "<b>PROPOSE sent</b>
    1. tally ACCEPT and REJECT
    2. with t or more ACCEPTs, after all replies or ACCEPT_POSIT_TIMEOUT, commit the presignature
    3. send START, listing the accepters, to the whole PROPOSE set" as ProposeSent
    state "Generating" as GenOut

    OrgIn --> ProposeSent: proposer, PROPOSE sent
    ProposeSent --> GenOut: START sent
    ProposeSent --> OrgIn: too many REJECTs, timeout, or commit failed

    classDef outside fill:#eef1f4,stroke:#9aa4b0,color:#48525e,stroke-dasharray:5 3
    class OrgIn,GenOut outside
```

### 3b. Deliberator

```mermaid
stateDiagram-v2
    state "Organizing" as OrgIn

    state "<b>Waiting for PROPOSE</b>
    1. wait for PROPOSE from the elected proposer
    2. reject any other proposer for r" as WaitingForPropose

    state "<b>PROPOSE received</b>
    1. check I hold proposed presignature
    2. send ACCEPT to the proposer" as ProposeReceived

    state "<b>Waiting for START</b>
    1. wait for START from the proposer" as WaitingForStart

    state "Generating" as GenOut

    OrgIn --> WaitingForPropose: deliberator
    WaitingForPropose --> ProposeReceived: PROPOSE from elected proposer
    ProposeReceived --> WaitingForStart: ACCEPT sent
    ProposeReceived --> WaitingForPropose: presignature missing, REJECT MissingArtifact sent
    WaitingForStart --> GenOut: START with at least t participants

    WaitingForPropose --> OrgIn: no PROPOSE in time
    WaitingForStart --> OrgIn: START below t, or no START in max(remaining timeout, 2x ACCEPT_POSIT_TIMEOUT)

    classDef outside fill:#eef1f4,stroke:#9aa4b0,color:#48525e,stroke-dasharray:5 3
    class OrgIn,GenOut outside
```

Timeout details are in §6.

`PROPOSE received` is the only instantaneous state; the others can hold for the
full round timeout.

The edge back from `PROPOSE received` to `Waiting for PROPOSE` is not an abort:
the round is not bumped. A deliberator that lacks the presignature sends
`REJECT MissingArtifact` and resumes waiting for a `PROPOSE` that a correct proposer
will not resend, so it sits out the rest of the round and leaves via the timeout.

### Who each message goes to

None of the four messages is a cluster-wide broadcast.

| Message | Recipients |
|---|---|
| `PROPOSE` | the holders of the reserved presignature intersected with the active set, not all members |
| `ACCEPT` | the proposer only |
| `START` | the whole `PROPOSE` set; it lists the accepters, and only those sign |
| `REJECT` | whoever sent the message being rejected |

Any `START` from the owner means that the presignature is spent, so no share of
it may stay in storage. `SignatureSpawner` notes the id before the message is
routed, whatever state the request is in, and a periodic sweep deletes the share
if the sender owns it: at once if `START` leaves the node out, after
`Timeouts::signature_generation` if it lists the node, which has then used its
share or got `START` too late. An id whose share is still generating, or whose
deletion failed, stays for the next sweep. The task of a node left out is not
told: it stays in its round and joins later ones with another presignature.

A member outside the `PROPOSE` set is never told that round `r` is running. It
sits in `Waiting for PROPOSE` until its timeout expires and bumps to `r+1`,
where it may be elected proposer and reserve a *second* presignature for a
request that is already being signed. Holders still generating reject it with
`AlreadyGenerating`, which can end the round early (§8.3); holders that already
finished drop it (`dead_ids`), so the proposer holds its reservation until the
round times out.

The tally is keyed on `PositCounter::participants` and `process_action`
drops senders outside that set, so a reply from a member the proposer did not
address cannot move `enough_rejects` or `meets_totality`.

A member's `REJECT` replaces its earlier `ACCEPT`, and a later `ACCEPT` is
ignored, as in [§9](#9-triple-and-presignature-posits).

No message carries the outcome of a round, so an excluded member cannot tell
"round `r` succeeded without me" from "round `r` still running". It keeps
rotating: it burns the round for every peer still waiting, and in the rounds
where it is elected proposer it takes one of the `MAX_CONCURRENT_PROPOSERS` (4)
permits, per chain and proposer-only, so a deliberator holds none, and reserves a
presignature that it returns to the pool on timeout. The permit is therefore
held intermittently rather than for the whole wait, and the steady cost is the
wasted rounds and the repeated reservations.

## 4. Inside Generating

```mermaid
stateDiagram-v2
    state "<b>Acquiring</b><br/>1. the proposer already holds its committed presignature, the deliberator fetches it from storage<br/>2. build the generator" as Acquiring
    state "<b>Signing</b><br/>1. poke cait-sith, relay SendMany and SendPrivate<br/>2. answer late PROPOSE with REJECT AlreadyGenerating, or StaleRound if the sender is behind<br/>3. Action Return carries big_r and s" as Signing
    state "<b>Recording</b><br/>1. reconstruct against the derived key<br/>2. mark the request publishing in the backlog<br/>3. proposer submits it" as Recording
    state "Posit" as PositIn
    state "Done" as DoneOut
    state "Organizing" as OrgOut

    PositIn --> Acquiring: START agreed

    Acquiring --> Signing: presignature in hand
    Signing --> Recording: Action Return
    Recording --> DoneOut: Complete Ok
    Recording --> DoneOut: hand-off failed, Complete Err

    Acquiring --> OrgOut: deliberator take failed, or generator build failed
    Signing --> OrgOut: poke error, receive timeout, or inbox closed

    classDef outside fill:#eef1f4,stroke:#9aa4b0,color:#48525e,stroke-dasharray:5 3
    class PositIn,DoneOut,OrgOut outside
```

`Recording` has no exit to a new round. `SignEntry::advance` reconstructs the
signature and marks the backlog in one step. If that fails, nothing is
submitted and the task ends in `Complete(Err(Aborted))`. An entry still pending
generation, as after an invalid signature, waits for a restart or catchup to requeue
it. The entry may also be gone or already advanced; this attempt then needs no requeue.

Only the proposer submits, though every node reconstructs the signature and
marks the backlog. Any participant may later republish a marked entry through
publish failover (`protocol/publish_failover.rs`), outside this machine.

The round timeout does not reach here, but generation is not untimed: every
`recv` in the generator is wrapped in a deadline measured from when the
generator was built, and expiry aborts the attempt into a new round. That is one
generation-wide deadline, not a per-round one.

## 5. Bumping rounds

A node in `Posit` at round `r` runs every incoming posit message, carrying its sender's
round `r'`, through a three-way test, except a `REJECT` as in rule 3 below; `Generating` answers only a late `PROPOSE` (§4).

```mermaid
stateDiagram-v2
    state peer_round <<choice>>
    [*] --> peer_round
    peer_round --> REJECT: peer_round r' < r<br/>reply REJECT StaleRound(r)
    peer_round --> Buffer: peer_round r' > r<br/>keep one message per sender
    peer_round --> Process: peer_round r' = r
    REJECT --> [*]
    Buffer --> [*]
    Process --> [*]
```

Three rules make this work:

1. A node never jumps forward to a peer's round on sight. If it did, any peer
   could name a round that makes itself proposer and do so every time. It
   finishes its own round first and only catches up at the next bump.
2. A `StaleRound` REJECT carries the rejector's round, so the lagging node
   catches up in one bump instead of one round at a time.
3. A REJECT is never answered with a REJECT, otherwise two nodes ping-pong. In
   `Waiting for PROPOSE` a REJECT skips the test: the node records the round a
   `StaleRound` carries, then drops the message.

Buffering keeps one slot per sender, and a message above `highest_seen_round`
clears the whole buffer and raises `highest_seen_round` to `r'`; one below it is
dropped. On replay the node takes senders in arbitrary order, and only once
`highest_seen_round == r`, in `Waiting for PROPOSE`.

One slot per sender means a second message from the same sender for the same
round overwrites the first, in arrival order. Two layers do this: the ingress
`PositMailbox`, which overwrites whenever the new round is `>=` the buffered
one, and the per-round buffer above. The design argument for why one slot
suffices is that a sender never has two active messages for one round: to a
proposer a peer sends only ACCEPT or REJECT, and to a deliberator the proposer
sends PROPOSE and then START, where a START only reaches the mailbox of a node
it lists, whose ACCEPT the proposer already received.

**That argument assumes per-sender delivery order, which this system does not
have.** Posit messages travel over HTTP, so two messages from one sender can
arrive in either order, and neither buffer detects it: the later arrival simply
overwrites the earlier and the loser is dropped without a trace. Causality makes
the bad interleaving unlikely rather than impossible — START follows the node's
own ACCEPT, which follows PROPOSE, so losing the START needs a second PROPOSE
for the same round. The consequence is a lost round, not a wrong signature
(§8.4).

The two round-surviving variables, in detail:

| Variable | Lives in | Changes when |
|---|---|---|
| `r` — round | `SignState.round`, mirrored into `SignEntry.round` (`Arc<AtomicUsize>`) | a new round: `r := max(r+1, highest_seen_round)`. Never decreases while the request is admitted, and survives a task respawn. |
| `highest_seen_round` | `SignState` | a peer message, a `StaleRound` reject, or a late `PROPOSE` answered from `Generating` reports a round above it. Raising it also clears the buffer. A respawn resets it to 0. |

Both the proposer and the round length follow from `r` alone, with no messaging,
which is why agreeing on `r` is all the nodes need:

- proposer of the round: `participants[(entropy[0] + r) % n]` (`organize.rs`)
- round length: `round_timeout(r)` (§6)

## 6. The round timeout

`round_timeout(r)` starts when the round begins: at the round bump
(`bump_round`), or at task spawn. A respawn at carried round `r` gets
`max(round_timeout(r), 20s)`, because the skew a respawn injects does not shrink
with the round. The clock starts before `t` participants are known, and every
state shares whatever is left of it.

Round 0 gets 20s. Round 1 starts at a 2s floor (`ROUND_TIMEOUT_FLOOR`) and each later round grows 1.15x,
up to a 600s ceiling. Short early rounds rotate quickly past dead proposers;
long later rounds outlast the skew between nodes that indexed the request at
different times.

| State | Time limit |
|---|---|
| Waiting for participants | none |
| Reserving | round timeout, less `ROUND_TIMEOUT_FLOOR`, or half of it if no more than `ROUND_TIMEOUT_FLOOR` is left |
| Sitting out | rest of the round timeout |
| Waiting for PROPOSE | round timeout |
| PROPOSE sent | round timeout |
| Waiting for START | round timeout, but at least `2 * ACCEPT_POSIT_TIMEOUT` |
| Acquiring, Signing | the generation protocol's own timeouts |

`Waiting for START` is the only state with a floor under its wait. That floor
outlasts the proposer's `ACCEPT_POSIT_TIMEOUT` wait, which keeps an `ACCEPT` binding.
A `START` that arrives after the accepter's own wait has expired finds it gone, and
the generation then waits for it until it times out.

## 7. Invariants

- **Rounds are monotone while a request is admitted**, including across a respawn
  (`carried_round`). Peers read a round reset as time travel; `set_round` is the
  only write path.
- **At most one proposer per round**: exactly one node is elected. Election reads only `r`, membership and entropy — never
  the local active set.
- **`ACCEPT` is sent at most once per round of a task**, on the edge out of
  `PROPOSE received`; a deliberator that never gets a `PROPOSE` sends nothing.
- **The proposer's `START` set is a subset of the accepters**, so every node in
  `Generating` has agreed to the same presignature for the same round.
- **The proposer commits its presignature before `START` goes out.** Accepters
  take theirs from storage the moment they see `START`, so a proposer that
  announced first and then failed to commit would spend their copies on a round
  it had already left.
- **`Generating` is not preempted by a new round**; a node only leaves it by
  finishing or failing, or when the spawner aborts the task, as it can in any phase.

## 8. Observations the model surfaces

1. **No way to leave the state machine except by generating.** No round cap, no
   cross-round deadline, and `round_timeout` saturates at 600s. The one failure
   terminal (`Complete(Err(Aborted))`) needs a closed proposer semaphore, which
   nothing closes, or a failed hand-off (§4), which leaves a still-generating entry for the
   next requeue, so no request ever fails from inside the machine. This is
   the desired behavior.
2. **A late accepter burns a full round.** A node that catches up mid-round
   sends `ACCEPT` after the proposer already sent `START`. The proposer is
   in `Generating` and drops `ACCEPT` there, so the late node waits out its
   timeout in `Waiting for START` and only rejoins at `r+1`.
3. **`REJECT MissingArtifact` can cost a whole round.** The proposer selects the presignature's holders that are active, itself included, and that set is only guaranteed to reach t. It abandons the round once the rejects exceed the set's size minus t. So at exactly threshold size it has no slack at all: every one of the other t−1 members must accept, and one reject ends the round. With k members of slack it takes k+1. Only if the rejects end the round does the proposer send each `MissingArtifact` rejector back through state sync.
4. **One slot per sender assumes an ordering which is not guaranteed.**
   Buffers are overwritten on arrival, so the later of two messages for one
   round wins and the other is dropped silently. Causality makes this unlikely
   (§5). Redelivery is mostly covered: `MessageInbox` drops a resent batch
   while its signature is among the last `MAX_CACHE_SIZE` seen. That cache is in
   memory, so after eviction or a restart a resent batch is processed again.
5. **`Done` overstates completion.** `Complete(Ok)` fires once the publish is
   queued, before any on-chain confirmation. The publish/confirm lifecycle, publish
   failover included, lives in the backlog and the chain streams, not in this
   machine.
6. **`Waiting for participants` is unbounded**, and whatever time it spends is
   subtracted from the round that follows.

## 9. Triple and presignature posits

Generations are agreed on by a simpler posit: no rounds, no rotating proposer.
Each of the two pipelines runs its posits in one serial loop (`triple.rs`,
`presignature.rs`) that handles incoming posit messages, a stockpile tick and an
expiry tick. On the stockpile tick, the owner of the new artifact proposes at
most one generation, while it owns fewer than its floor: `min_mine_triple_pairs`
triple pairs or `min_mine_presignatures` presignatures. The counts that decide this are read from storage on the
expiry tick, and cached; the stockpile tick itself touches storage only when it
tries to propose (for presignatures, every tick below the floor with at least t active nodes
and room under the cap), so a node at its CPU quota is not starved of the loop by its own
bookkeeping. Generations in flight count only toward the cap, which is checked live, not toward the floor,
so a node can overshoot its floor by up to `max_mine_generations`, and further when slots free up before
the next expiry tick refreshes the count. A triple is proposed to all active nodes. A
presignature uses a triple pair the owner holds, reserved in memory, and is
proposed to the pair's active holders; its id is the pair's hash, so a retry of
the same pair reuses the id.

- **Owner.** Starts once every node it proposed to has replied and at least t
  accepted, or at the first expiry tick after the posit timeout if at least t
  accepted; otherwise it aborts silently at that tick, even if rejects ruled out
  t accepts earlier, and the pair returns to the pool. Until then the attempt
  holds one of its `max_mine_generations` slots. To start, it claims its generation slot
  (presignatures: also commits the pair), then sends `START` listing the nodes that accepted;
  if the claim fails, it drops the attempt without a message.
- **Deliberator.** On `PROPOSE` records an entry and replies `ACCEPT`; a
  repeated `PROPOSE` from the same owner is accepted again and restarts the
  entry's clock. The entry is dropped once the posit timeout plus a margin has
  passed since the latest `PROPOSE`, so it outlives the owner's wait. `START`
  from the owner of a live entry starts the generation; without one it is
  answered with a `REJECT`, which the owner, already generating, cannot act on.
- **Checks.** Only a `PROPOSE` is answered after checks, in this order: id (presignatures);
  already generating; load (generations running or accepted have reached `AcceptLimits::ongoing`,
  or the cached pool count has reached `AcceptLimits::generated`, both set with headroom above
  the network's cap and floors; skipped for a repeated `PROPOSE`); already stored;
  pair known (presignatures). A `REJECT` answers the first that fails. `START` relies on the generation-start refusal below.
  `ACCEPT` and `REJECT` are never answered.

The owner counts each node once: a `REJECT` replaces that node's `ACCEPT`,
and a later `ACCEPT` is ignored. Otherwise a late `ACCEPT` from an earlier
attempt on the same presignature id could put a node that refused into
`START`. Votes do not name their attempt, so a late `ACCEPT` that arrives
before the node's `REJECT` still counts. A willing node left out only keeps
its entry until it expires.

Every node listed in `START` must contribute. If one does not, the generation runs
to its generation timeout (a node constant) and its inputs are consumed. A node
refuses to start a generation for an id that is already running or in use (taken from storage by a running protocol); only the
`PROPOSE` checks look at storage. On start, the presignature owner removes its
reserved pair from storage; a deliberator takes its share, polling until the
generation timeout if it has not arrived yet.
