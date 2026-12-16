# Response SLI

The response service level indicator (SLI) measures how often a node verifies a response and applies it to its [backlog](checkpoints.md) before the deadline.
This page describes the node's [`DelayMonitor`](../chain-signatures/node/src/stream/delay_monitor/mod.rs).

## What a node measures

Each node measures the request legs it watches independently of its peers.
The deadline is the time the node indexed the request plus the source chain's [`sli_response_budget_secs()`](../chain-signatures/primitives/src/chain.rs).
For a [bidirectional call](bidirectional-calls.md), the first leg ends when the node verifies the signature and advances the request to execution.
The second leg gets its own budget when the node creates the request to sign the outcome.
Time spent waiting for execution falls between the two budgets.

The in-time rate is `in_time / (in_time + delayed)`.
For a given node, source chain and `RequestKind`, use the counts over the same interval.
For a watched leg, the node records the following outcomes.

- A response verified and applied before the deadline records an `in_time` sample for `SignRequestStep::Total`.
- A leg still unanswered at the deadline counts as `delayed`, even if no response ever arrives.
- A response at or after the deadline records `expired` latency. If the timer has yet to run, the response handler also counts the delay. The `expired` sample adds no further failure to the denominator.

## Decisions kept across restarts

The monitor keeps two decisions in `Remembered` so that rebuilding a pending request does not start another watch for the same leg.

| Decision | What the node observed | Effect on a later response |
| --- | --- | --- |
| `Delayed { indexed }` | The node already counted the delay. | A live response records `expired` latency from the original indexing time. |
| `Superseded` | Another transaction took the nonce before the node recorded a first-leg signature. | The node stops expecting a first-leg response. A later signature adds no latency sample. Any delay already counted stands. |

A local checkpoint can preserve the indexing time, but it cannot tell the node whether it counted the delay.
Replay can also give the same request a fresh indexing time.

The order in which chains catch up matters for `Superseded`.
Suppose the target chain reports that another transaction took the nonce just after the node took a source checkpoint.
After a restart, the source can catch up from that checkpoint while the target is still replaying.
Without the saved decision, the node could start a first-leg watch and count a delay before it sees the same execution again.

## Storage and recovery

The [writer](../chain-signatures/node/src/stream/delay_monitor/persistence.rs) stores decisions in the Redis hash `{account_id}:response-sli:v1`.
Each field identifies a source chain, request ID and `RequestKind`.
These records are local to the node and stay outside checkpoint digests and peer transfers.

The writer combines pending changes to the same leg. An ordinary on-time response causes no decision write.
After an uncertain write or a queue overflow, the writer compares the saved decisions with memory and writes the differences.
Valid records for an unconfigured chain survive startup and full rescans until the node can reconcile that chain again.

The node tries to load decisions before starting its streams.
If the read fails, signing continues while the writer retries.
While waiting for the read, the monitor skips new watches and retains supersessions, which take precedence over saved delays.
Responses completed during that gap are never counted retrospectively.
Once the read succeeds, the monitor can register watches as it reconciles each chain.
It logs recovery completion after scanning all chains that have already caught up.

## Catch-up and rebase

At source catch-up, the monitor checks the recovered backlog.
It discards decisions for requests that are gone and starts watches for eligible unanswered legs.
During startup replay, a response can clear a saved delay without recording latency.

When the running node [rebases](checkpoints.md), it suspends watches for pending requests on that source chain.
At catch-up it discards suspended watches for requests absent from the replacement backlog.
Watches that resume keep their original deadlines.
A response verified and applied during replay resolves a suspended watch against its original deadline.
A second-leg watch can resume while the target chain is still replaying the execution that recreates the leg.

A quarantine or final settlement can remove a request while a leg is still unanswered.
The monitor clears its saved decisions but lets the open watch run to its deadline.
If it expires, the node counts the delay once and discards the watch.

## Limits

- A process restart loses active timers. A local indexing time preserves the remaining budget for a leg rebuilt at catch-up. Re-indexing a request, rebuilding a second leg or adopting a peer checkpoint without local timing can give the leg a fresh budget.
- The monitor skips deadlines before process start, including those crossed during downtime. A request that already left the backlog has no timer to rebuild. See [#1732](https://github.com/sig-net/mpc/issues/1732) for the restart cases.
- Shutdown attempts a bounded final flush after loading saved decisions. If shutdown occurs before a successful read, it preserves the existing Redis records and can lose supersessions observed while waiting for recovery.
- A crash or failed write can lose a decision because Redis writes and Prometheus observations are independent.
