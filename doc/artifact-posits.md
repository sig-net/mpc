# Triple and presignature posits

Nodes generate triple pairs, use the pairs to generate presignatures, then
use presignatures to [sign requests](posit-state-machine.md). Each generation
has a fixed owner. There are no numbered rounds or rotating proposers.

| Generation | Owner invites | ID | Stock floor |
| --- | --- | --- | --- |
| Triple pair | All active nodes | Random | `min_mine_triple_pairs` |
| Presignature | Active holders of an owned triple pair | Hash of the pair ID | `min_mine_presignatures` |

## When to propose

Each pipeline checks stock every 100 ms. It can propose at most once per
tick and needs all three conditions.

- At least the threshold `t` of nodes are active.
- The cached count of owned artifacts is below the floor.
- Open proposals plus running generations owned by this node are below
  `max_mine_generations`.

The last count is live. Storage counts refresh at startup and on the
one-second expiry tick. Several generations can finish and free slots
before the next refresh, so the concurrency cap does not bound the total
overshoot above the floor.

For presignatures, each eligible tick also searches storage for a pair
with at least `t` active holders. The owner reserves the pair in memory
and leaves it in storage until agreement succeeds.

## How an attempt ends

1. The owner sends `PROPOSE` and counts itself as accepted. Each invited
   node checks the proposal and replies with `ACCEPT` or `REJECT`.
2. Once everyone replies and at least `t` accept, the owner starts.
   Otherwise it waits for the first expiry tick after 10 s, even when
   too many peers have rejected. The attempt occupies a slot throughout.
3. At expiry, at least `t` acceptances let the owner start. Otherwise it
   silently drops the attempt and releases any pair reservation.
4. To start, the owner claims a generation slot and, for a presignature,
   commits the reserved pair. Failure stops the attempt before `START`.
   On success the owner sends `START` listing the accepters to the other
   accepters. Every listed node must contribute.

Each peer counts once. A rejection overrides an acceptance. Retrying the
same pair reuses its ID, and replies carry no attempt number. A delayed
acceptance can therefore count before the current rejection arrives.

## What an invited node checks

Check a proposal in order and reject on the first failure.

1. For a presignature, verify the ID matches the pair ID.
2. Reject a generation already running.
3. For a new posit, reject if either load limit below has been reached.
4. Reject an artifact already in storage.
5. For a presignature, require a known pair, either stored, generating or in use.

For a committee of size `n`, the limits are `2 × n × max_mine_generations`
for running generations plus open posits, and `2 × n × floor` for cached
total stock. A repeat for an open ID skips only these load checks.

After the checks, accept a new proposal or refresh the same owner's entry.
Reject a conflicting owner. An accepted entry expires on the first expiry
tick after 12 s since its latest acceptance. This gives the owner a 2 s margin.

A valid `START` must name the receiver and come from the owner of a live
accepted entry. Otherwise reply with a rejection. The generation slot
checks the output ID against the in-memory generating and in-use sets.
It does not repeat the storage lookup.

For a presignature, the invited node polls for its pair share every 200 ms
for up to the configured generation timeout. Once the generator is built,
its own timeout starts afresh. A missing participant can stall generation
until timeout, consuming the inputs already taken.

See the [shared vote tracker](../chain-signatures/node/src/protocol/posit.rs),
[triple spawner](../chain-signatures/node/src/protocol/triple.rs) and
[presignature spawner](../chain-signatures/node/src/protocol/presignature.rs).
