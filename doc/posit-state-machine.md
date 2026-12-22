# Signature posits

A **posit** is how nodes agree on a presignature and who will use it to sign
one request. Each node runs its own signing task. A **round** is one attempt
by that task. Nodes can be in different rounds for the same request.

## 1. One successful round

Suppose signing needs three nodes (`t = 3`). Alice is the proposer. She
reserves a presignature held by herself, Bob and Carol. Bob and Carol are
the **deliberators**. Alice counts herself as the first acceptance.

```mermaid
sequenceDiagram
    participant A as Alice
    participant B as Bob
    participant C as Carol
    A->>B: PROPOSE presignature P
    A->>C: PROPOSE presignature P
    B->>A: ACCEPT
    C->>A: ACCEPT
    Note over A: Commit P
    A->>B: START with Alice, Bob and Carol
    A->>C: START with Alice, Bob and Carol
    Note over A,C: Each takes part in signing and records the result
    Note over A: Schedule publication
```

**The point of commitment is different for each role.** Alice can release
her reservation until she commits it. She commits before sending `START`
because Bob and Carol take their shares from storage on receipt. Once signing
starts, everyone listed must contribute, even if the list exceeds `t`.

[Triple and presignature posits](artifact-posits.md) replenish the stock
used here. They have their own agreement rules.

## 2. Organizing

Each round starts a clock and waits for at least `t` active participants.
The wait itself is unbounded and uses up the round budget. A closed mesh
channel starts a new round.

Every node elects the same proposer for the same membership, request entropy
and round `r`. The index in the ordered committee is `(entropy[0] + r) % n`,
where `n` is the committee size. Local availability affects whom the proposer
invites. It never changes the election.

| Role | Next step |
| --- | --- |
| Proposer | Acquire one of the chain's four proposer permits. Reserve an owned presignature with at least `t` active holders, including itself. Send `PROPOSE` to the other active holders. |
| Deliberator | Wait for the elected proposer's `PROPOSE`. No permit is needed. |

If the proposer misses its [reservation deadline](#6-the-round-timeout),
it releases any permit and waits out the round. A closed permit semaphore
ends the task with an error.

## 3. Agreeing on participants

### Proposer

Count one vote per invited holder. Ignore outsiders. A `REJECT` overrides
an earlier `ACCEPT` and prevents a later acceptance from counting.

| Condition | Action |
| --- | --- |
| Fewer than `t` acceptances are still possible | Report peers that rejected with `MissingArtifact` for state sync and start a new round. |
| At least `t` acceptances and either all replies are in or the 500 ms collection window has elapsed | Commit the reservation. On success send `START` to all other accepters. On failure start a new round without sending `START`. |
| Round expires first | Release the reservation and start a new round. |

With exactly three holders in the example, one rejection ends the round.
With a fourth holder, Alice can proceed after one rejection. If she has only
two acceptances at 500 ms, she can still wait for a third until the round ends.

### Deliberator

| Message in this round | Action |
| --- | --- |
| `PROPOSE` from another node while awaiting the elected proposer | Reject with `InvalidRequest` and keep waiting. |
| Elected proposer names a missing share | Reject with `MissingArtifact` and keep waiting for a proposal. |
| Elected proposer names a share held locally | Send `ACCEPT` once and switch to waiting for `START`. |
| `START` from the elected proposer after acceptance | Enter generation if the list has at least `t` participants. Otherwise start a new round. |

Either wait expiring starts a new round. A holder outside the invitation
list never hears the result. A late accepter can also miss `START` because
the proposer has already fixed the participant list. Both can rotate into
another round while their peers are signing.

## 4. Generating and finishing

The proposer already has its committed share. Each deliberator takes its
share, then each participant builds and runs the signing protocol. The
generator measures receive deadlines from its creation. A new round
message cannot interrupt generation.

| Outcome | What happens locally |
| --- | --- |
| Share unavailable, generator setup or execution fails, inbox closes or receive times out | Start a new round. |
| Signature produced | Reconstruct and verify it, then advance the backlog entry to publishing. |
| Hand-off fails | End the task with `Complete(Err(Aborted))`. An invalid signature can leave work pending. The entry may also have disappeared or advanced to another leg. |
| Hand-off succeeds | End with `Complete(Ok)`. Only the proposer schedules an asynchronous send to the RPC worker. |

Success means the local backlog advanced. The RPC send can still fail.
Publication, failover and on-chain confirmation continue outside the task.

## 5. Bumping rounds

A retry releases the proposer permit, resets the clock and sets
`r = max(r + 1, highest_seen_round)` with saturating addition. There is no
round limit. Learning a higher round affects the **next retry** so a peer
cannot force an immediate change of proposer.

During agreement, compare the message round with the local round.

| Message round | Action |
| --- | --- |
| Older | Reply with `StaleRound(r)` unless the message is itself a rejection. |
| Equal | Apply the rules for the current role and wait. |
| Newer | Keep messages for the highest future round seen, one per sender. |

A `StaleRound` reply echoes the original message round and carries the
rejector's current round separately. Record that hint first. While waiting
for `PROPOSE`, discard all rejections after this step, before comparing rounds.

Raising the highest seen round clears the previous future buffer. Only a
deliberator waiting for `PROPOSE` replays it, once the local round matches.
Organizing leaves messages in the mailbox. While signing or recording,
answer only `PROPOSE`. Reply with `StaleRound` for an older proposal, otherwise
record its round and reply with `AlreadyGenerating`.

**Delivery order matters.** The ingress mailbox keeps one message per sender
and replaces it on an equal or higher round. A second proposal for the same
round, for example after a respawn, can overwrite an unread `START`. The
original proposal was already consumed to send `ACCEPT`. The inbox filters
duplicate signed batches while their signatures remain in its in-memory cache.

## 6. The round timeout

Production round 0 gets 20 s. Round 1 gets 2 s (`ROUND_TIMEOUT_FLOOR`).
Each later round grows by 15% up to 600 s. A respawn gets at least the
round 0 budget. Test builds with `test-feature` use 5 s initially and a 30 s cap.

| Wait | Budget |
| --- | --- |
| Permit and reservation together | With more than 2 s remaining, leave 2 s for agreement. Otherwise spend at most half the remaining time. |
| Proposal or proposer tally | Remaining round time. The proposer's 500 ms collection window starts after sending proposals. |
| Start after accepting | The greater of remaining time and 1 s (`2 * ACCEPT_POSIT_TIMEOUT`). |
| Signing | Separate signature generation timeout. |

For example, if the proposer enters reservation with 800 ms left, it can
spend 400 ms preparing. A deliberator accepting with 100 ms left still waits
a full second. These are local clocks. If the proposer reaches threshold
after an early accepter has moved on, generation can time out.

## 7. Task lifetime and recovery

The spawner can abort a task in any phase, including generation.

| Event | Round on entry | Highest seen and future buffer |
| --- | --- | --- |
| First admission or admission after retirement | 0 | Zero and empty |
| Retry within the task | Advance as in [§5](#5-bumping-rounds) | Retained |
| Governance respawn | Resume the carried round | Zero and empty |
| Process restart | 0 on re-admission | Zero and empty |

Governance changes can rebuild the task. Requests wait while governance
is outside `Running`. An on-chain completion, chain rebase or transition to
the next bidirectional leg can retire a task. The spawner ignores duplicate
admissions of the same tracked leg.

At catchup, a candidate must still need generation and await a response
(`signs_at_catchup`). Restored requests must also pass Midnight validation.
A failed hand-off alone never schedules an immediate retry.

For requests without a running task, the spawner keeps early proposals
bounded per sender by `EARLY_PROPOSES_PER_SENDER`. It drops messages for
recently retired IDs tracked in the bounded `dead_ids` cache.

## Implementation

The [request driver](../chain-signatures/node/src/protocol/request/mod.rs)
owns admission and recovery. Follow [organizing](../chain-signatures/node/src/protocol/request/organize.rs),
[agreement](../chain-signatures/node/src/protocol/request/posit.rs) and
[generation](../chain-signatures/node/src/protocol/request/task.rs) for one attempt.
[Round state](../chain-signatures/node/src/protocol/request/state.rs) carries retries.
