# Response SLI

Each node measures signing responses by source chain and request leg. The budget starts
when the node indexes the request or creates the response leg after observing execution.
An answered leg within its budget counts as `in_time`. An unanswered leg counts as
`delayed` once it reaches its deadline. The in-time rate is
`in_time / (in_time + delayed)`. A late response can also record an `expired`
latency sample, which does not add another failure to the rate.
See [#1732](https://github.com/sig-net/mpc/issues/1732) for the SLI design.

## Decisions that survive a restart

| Decision | Effect during recovery |
| --- | --- |
| `Delayed { indexed }` | The node already counted the delay. Recovery skips a new watch. A later live response records `expired` latency from the original indexing time. |
| `Superseded` | A competing transaction took the nonce before a first-leg signature was recorded. Recovery skips its watch even if the source chain catches up before the destination replays the execution. A delay counted before supersession remains counted. |

The node stores these decisions in the Redis hash `{account_id}:response-sli:v1`,
keyed by source chain, request ID and leg kind. The records are local to the node
and stay outside checkpoint digests and peer transfers. A background writer
coalesces changes by leg. An ordinary on-time response produces no decision write.
After an uncertain write or a queue overflow, the writer compares Redis with the
current decisions and applies the differences.

A response or request removal clears decisions whose legs no longer need them.
At catch-up the monitor also removes decisions for requests absent from the
recovered backlog. Valid records for unconfigured chains stay in Redis until
those chains are configured and can reconcile their backlogs.

## Catch-up and rebase

Startup tries to load saved decisions before starting the streams. If that read
fails, the monitor pauses SLI observations and retries in the background while
signing continues. It logs recovery completion after loading the decisions and
reconciling chains that already caught up. Replayed responses can clear saved
decisions without recording latency.

An in-process rebase suspends pending watches while the source backlog is
rebuilt. At catch-up, the monitor drops watches for departed requests and
resumes relevant watches with their original deadlines.

## Restart and crash limits

- Active watches are rebuilt from the recovered backlog. A local indexing
  timestamp preserves the remaining budget. Replay, a rebuilt response leg, or
  a peer checkpoint without local timing can start a new budget.
- Deadlines before process start are skipped, including deadlines crossed
  during downtime. A timer whose request already left the backlog is lost on
  restart.
- Shutdown attempts a bounded final Redis flush. A crash or failed write can
  lose a decision. Redis writes and Prometheus observations are independent.
