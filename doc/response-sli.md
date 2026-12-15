# Response SLI

[`DelayMonitor`](../chain-signatures/node/src/stream/delay_monitor/mod.rs)
measures how often this node sees a verified response within the
[source chain](glossary.md#source-chain)'s `sli_response_budget_secs()`.
A [bidirectional request](glossary.md#bidirectional-request) can have two
separately timed legs. Each leg is identified by `(Chain, SignId, RequestKind)`.

## Counting a leg

The timer starts at local indexing. A response that the node verifies and
applies before the deadline counts as `in_time`. At the deadline an
unanswered leg counts as delayed. A later response records `expired` latency.
For a given node, chain and kind, divide the number of `in_time` observations
by the sum of `in_time` and delayed counts over the same interval. Including
`expired` in the denominator would count a delayed leg twice.

When a different transaction takes the nonce before the first leg has
a recorded signature, that leg owes no response. It counts only if its
deadline had already passed. A quarantine leaves an existing unanswered
timer running until the deadline or process exit.

## What survives a restart

Each node stores two decisions in the Redis hash
`{account_id}:response-sli:v1`. These records are local to the node and
stay outside [checkpoint](checkpoints.md) digests and peer transfers.

| Decision | Effect on a pending leg |
| --- | --- |
| `Remembered::Delayed` | Skip another delay. Use the saved indexing time for a later live response's `expired` latency. |
| `Remembered::Superseded` | Keep the first leg excluded if replay rebuilds it. |

Replay consumes a saved delay without reporting response latency. At source
catch-up the monitor prunes decisions for missing requests and watches the
remaining unanswered legs. A pending request keeps its second-leg decision
even if the target chain has yet to replay execution.

| Timer at restart | What happens at catch-up |
| --- | --- |
| Local backlog retains the indexing time | Use the remaining budget. Count an overdue leg only if its deadline fell during this process. |
| Request indexed again after the last checkpoint, or second leg rebuilt | Use the new indexing time. |
| Peer checkpoint lacks an indexing time | Start a full budget when the watch is registered. |
| Request already left the backlog | The old timer is lost, even on clean shutdown. |

A rebase in the same process suspends pending timers and preserves their
original deadlines. Persisting every timer across restarts would also
require writes for ordinary on-time requests.

## Failure handling

The writer wakes on a decision change and coalesces updates for the same
leg. It deletes decisions on resolution or removal. A failed write or more
than `MAX_CHANGED_LEGS` distinct pending changes triggers a comparison with
Redis. The writer then updates only differing fields. This bounds queued
deletions during an outage.

If the initial read fails, signing continues. The monitor remembers new
supersessions and skips ambiguous observations until the read succeeds.
`multichain_response_sli_recovering` stays at 1 through the rescan of
already caught-up sources. Invalid fields are discarded individually.

Shutdown stops the streams and waits for any pending write and the
deadline worker before a final bounded flush. Persistence is best effort.
A crash or failed write can lose a decision, so a delayed leg may be
counted again. Redis writes and Prometheus observations are independent.
