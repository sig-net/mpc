# **Protocol Properties** 

Goals:

* capture *what must hold* in the MPC node coordination layer and *why* to be able to reason about simplifications that improve robustness

Protocol properties defined below are separated into

* safety (nothing bad ever happens: no key leak, no unrequested signature)  
* liveness (every request eventually completes), and  
* efficiency (we try not to waste artifacts or rounds doing it). Some waste is acceptable as long as it stays bounded.

Not all of the below is implemented. Where a property or invariant is only partly enforced today, the gap is named where it is claimed.

## 1\. Request lifecycle and its objects

* Sign request flow  
  1. request is finalized on the [source chain](glossary.md#source-chain) 
  2. indexed by each node's own indexer; the request\_id is a deterministic function of the request, so every node derives the same one  
  3. a per-node task organizes rounds (attempts) until one generation [instance](glossary.md#instance) produces a signature  
  4. the signature is submitted to the [signet contract](glossary.md#signet-contract) on the source chain
  5. the contract emits an event for the submission without checking anything  
  6. downstream process is responsible for event verification and exactly once semantics 

Each round of a request tries to establish a signature instance; since the [artifact](glossary.md#artifact) tentatively picked for this round can differ round to round, rounds are usually different instances. If a round is not successful, a new [proposer](glossary.md#proposer) is chosen deterministically (rotating over the nodes). Only [posit](glossary.md#posit) messages name the round; generation messages name only (sign\_id, presignature\_id), so two rounds that re-pick the same [presignature](glossary.md#presignature) (possible when the first aborted before committing it) share one name.

## 2\. System model

Moved to [system-model.md](system-model.md).

## 3\. Safety properties

* **S1. One-shot artifacts are consumed at most once:** No presignature is used in signature shares for more than one signature generation, and no [triple pair](glossary.md#triple-pair) for more than one presignature.
* **S2. Only indexed requests are signed:** An honest node contributes a signature share only to requests its own indexer delivered from a finalized chain state.  
* **S3. Membership and epochs change only on-chain:** No honest node adopts a committee other than from finalized contract state, and no node processes requests under a non-Running state. 
* **S4. Instance-local agreement:** Any two honest participants that reach the generating phase of the same instance use the same participant list or they abort.

Violating any of these is unacceptable in any execution within the fault bound of [system-model.md](system-model.md). See Appendix for more details, including enforcing mechanisms.

## 4\. Liveness

Progress is guaranteed during a sufficiently long synchronous interval, never at a fixed time. The precise bounds and the enforcing mechanisms are in the Appendix.

* **L1. Signature progress:** during a long-enough δ-synchronous interval with ≥ t correct committee members online, a usable presignature ([owner](glossary.md#owner) and [holders](glossary.md#holder) online), and ≥ t of that presignature's holders having indexed the request, the request produces a signature within bounded time (O(f \+ p)·∆timeout \+ one generation round, where p counts the members that are offline or own no usable presignature). That such a presignature keeps existing is L2.  
* **L2. Artifact supply:** during a long-enough synchronous interval with ≥ t members (itself included) in the node's active set, a node below its artifact floor eventually completes a generation, given its inputs (none for a triple pair, one owned triple pair for a presignature).   
* **L3. Settlement:** once a signature is produced, it is eventually accepted on-chain.  
* **L4. Mesh convergence:** during a long-enough synchronous interval, every correct, reachable committee member (re)enters each correct node's active set within bounded time. 

## 5\. Efficiency targets

E1. Amortized ≈ 1 presignature consumed per settled signature. 

E2. ≈ 1 generation instance per request at a time. 

Mechanisms striving towards these targets are deterministic proposer rotation and the posit round.

Duplicate instances, duplicate on-chain responses, and wasted rounds are correct but wasteful. The contract keeps no request state, so every response emits another event and the downstream consumer is the one that has to deduplicate (§1). Consequently, any mechanism that serves only E-properties may be lossy, heuristic, or deleted; it must be judged on cost, not correctness.

## 6\. Design Invariants

Incomplete list of general, implementation-independent rules (the *how*) that keep the properties above (the *what*) true.
 
* D1. The chain is the sole arbiter. Request settlement and membership live on-chain. The off-chain layer must remain safe under arbitrary duplication, reordering, loss, and retry of its own actions. *Serves S2, S3 (safety-critical agreement is delegated to the chain) and is necessary for D4.*  
* D2. Anything two nodes must compute identically (shared input, e.g. "who proposes in round r") may depend only on contract state, request data (including the chain-fixed entropy), and the round number, never on the local failure detector or local clocks. Rationale: local views differ by design; deriving shared roles from them silently reintroduces the agreement problem this layer avoids. Two caveats: shared is not the same as unbiasable, since a requester who controls the transaction controls the entropy and with it the first proposer; and "not local clocks" constrains the mapping from shared inputs to roles, not the round number itself, which each node advances on its own timeouts (nodes disagreeing about the current round is expected and is repaired by buffering future-round messages and by stale-round rejects). *Serves L1.*

* D3. One-shot resources are single-writer. Consumption is initiated only by the recorded owner; every holder deletes on first use, durably before emitting anything derived from the artifact.  Losing an artifact (e.g., due to a crash) is acceptable; reusing one is not. The code orders the delete correctly, so "durably" rests on the store's configuration, and today's does not fully back it: a host crash can lose a second of acknowledged deletes, which weakens S1's crash argument since a resurrected share can honestly serve a second request. *Serves S1.*  
* D4. Abort anywhere, retry fresh. Every phase must be abortable without cleanup obligations on peers, and retried with fresh resources or resources provably safe to reuse (i.e., derived only from D2's shared inputs, never from this attempt's own messages or local view, and never a D3 one-shot artifact). No step may assume any peer observed a previous attempt. *Serves L1, L2 and protects S1 on retry.*  
* D5. Local state is bounded. Any map, buffer, or cache keyed on something peers or requests can produce without limit must carry a size bound and an eviction rule. Rationale: memory-driven restarts are churn, and churn is what the liveness bounds spend themselves absorbing, so an unbounded structure turns a remote peer's behavior into a local restart. For a sign id without a running task (untracked, or held for governance), only Proposes are kept, per sender and capped at `EARLY_PROPOSES_PER_SENDER`; a full store drops that sender's oldest, so a sender can only push out its own. One older than `ROUND_TIMEOUT_CEILING` is for an ended round and is not delivered (§S2). A new epoch drops them all, since they name presignatures of the old one. Of a sign START, the presignature id is kept too, per owner and capped at `SPENT_SHARES_PER_OWNER`, oldest out first, until its share is deleted. *Serves L1, L2, L4.*


# **Protocol Appendix: Property Details**

### S1. One-shot artifacts are consumed at most once

*Property.* No presignature is used in signature shares for more than one signature generation, and no triple pair for more than one presignature.

*Rationale.* Two ECDSA signatures on one nonce are two equations in the two unknowns (k, x): the private key follows. The per-request re-randomization does not change that, since the delta is public and both signatures share the same underlying k; it only makes the two *derived* signatures distinct, which is why even two requests with equal payloads count as different.

*Enforcement*: ensured by the single-writer rule of §D3, applied locally at every holder and needing no agreement. Only the artifact's recorded owner can open an instance on it, which each holder checks itself rather than trusting the proposer, though only when it takes its share (§S4). Taking is what burns it: when generation starts the proposer removes the artifact from storage and every [deliberator](glossary.md#deliberator) takes its own share, so a later attempt finds nothing at any holder that already served one, and the removal must reach durable storage before anything derived from the artifact is sent or a crash resurrects the share. Every message names its instance and is fed only to the instance it names, so an attempt cannot pick up shares meant for another (§D4).

Per-holder deletion is enough because lists intersect. Two **disjoint** sets of honest holders could otherwise each serve their own first request on one artifact. Both instances need a participant list of at least t (the posit phase starts an instance only once t nodes including the proposer have accepted), any two such lists share at least 2t − n members, and f \< 2t − n ([system-model.md](system-model.md)) leaves at least one of those shared members honest. That holder burned the artifact on the first instance and refuses the second, which therefore never reaches t shares. Consuming one artifact twice would take f ≥ 2t − n, outside the model.

### S2. Only indexed requests are signed

*Property.* An honest node contributes a signature share only to requests its own indexer delivered from a finalized chain state.

*Rationale.* A node that signs anything its own chain view did not finalize gives peers a way to obtain signatures for transactions no user ever requested.

*Enforcement*: signature tasks are spawned exclusively from local indexer output, and posit messages for unknown sign ids are never answered directly: only Proposes are kept, per sender and capped, until the request has a running task (§D5). Each mailbox holds one message per sender. Recently-completed ids are capped by the `MAX_DEAD_IDS` LRU. 

### S3. Membership and epochs change only on-chain

*Property.* No honest node adopts a committee other than from finalized contract state, and no node processes requests under a non-Running state.

*Rationale.* Every other safety claim here is stated in terms of n, t and the committee, so a node acting on an unfinalized committee quietly voids the fault bound the rest of the document argues against.

*Enforcement*: 
The contract's ProtocolState is Initializing, Running, or Resharing. Initializing yields no committee at all; Resharing yields the incoming membership, threshold, and epoch with the Running flag clear; only Running yields a committee cleared for work. A node's committee is its local snapshot of that state as reported by the chain's RPC provider. Sign tasks are held whenever the flag is clear.

### S4. Instance-local agreement

*Property.* Any two honest participants that reach the generating phase of the same instance use the same participant list or they abort.

*Rationale.* Each node's computations depend on its participant list, so nodes working from different lists cannot combine into a valid signature, and catching the divergence turns a guaranteed dead end into a clean abort.

*Enforcement*: An instance is identified by (sign\_id, presignature\_id) for signing, and analogously by artifact id for triple/presignature generation. The instance's proposer alone determines the participant list and sends it in START, and only the listed nodes join; anything inconsistent is rejected and the instance aborts (§D4). Only the presignature's owner can consume it (§D3), but that check runs at take time, so a non-owner can drive a posit as far as START; the instance then dies when every holder's take fails. No agreement *across* instances is claimed: two rounds of the same request may overlap, and safety does not depend on that never happening.

This holds even against a Byzantine proposer: A malicious proposer can send divergent lists to different honest accepters, but each honest node uses the list it was told and different nodes were told different lists, so they never reconstruct a valid signature: the combine fails and the instance aborts. The worst outcome is an abort, never a bad signature. 

### L1. Signature progress.

*Property.* During a long-enough δ-synchronous interval with ≥ t correct committee members online, a usable presignature (owner and holders online), and ≥ t of that presignature's holders having indexed the request, the request produces a signature within bounded time (O(f \+ p)·∆timeout \+ one generation round, where p counts the members that are offline or own no usable presignature). That such a presignature keeps existing is L2.

A round only makes progress if the proposer that round elects owns a usable presignature, since a proposer proposes one of its own. Rotation is what turns "some node owns one" into "some round has one", which is why the bound is stated over rounds and not over a single attempt. Rotation is blind to who holds what, so it passes correct proposers with nothing to propose exactly as it passes faulty ones: that is the p in the bound, and where one node owns the only usable presignature it is n − 1 rounds.

∆timeout is not a constant: the round budget follows the shared schedule `round_timeout(r)` (a generous round 0, then geometric growth from a short floor to a hard ceiling), so rotating past the f \+ p proposers that cannot deliver costs the sum of `round_timeout` over the failed rounds. That sum is dominated by the round-0 budget while that count is small (20 s, then 2 s, 2.3 s, 2.6 s, ...): the ceiling is reached only after tens of rounds, so (f \+ p) times the ceiling is a bound, not an estimate.

*Rationale.* This is the property a user actually observes: a request that never reaches a signature is indistinguishable from the service being down.

*Enforcement*: 
The proposer starts as soon as every invitee has answered (ACCEPT or REJECT) and at least t have accepted, so with everyone honest and up-and-running the signature is produced at network speed in one generation round, independent of ∆timeout. Silent invitees do not hold the round hostage: 500 ms after it sends PROPOSE the proposer goes ahead with whoever accepted, as long as that is still t. An alternative proposer gets a chance after ∆timeout.

Proposer election is a pure function of shared inputs (`proposer_per_round` over round, membership, entropy) and the deadline `round_timeout(r)` depends only on the round `r`. Therefore peers in the same round agree on the proposer and the deadline (D2). A round advance is only ever triggered locally (deadline, enough rejects, abort), but the round it advances to is the highest a peer has shown us, so a node that falls behind catches up in one bump by learning the rejector's current round rather than climbing one round per attempt. 

Three caveats remain: (i) organizing waits for the local active set to reach t (this node included) with no timeout of its own, so a wrongly short failure-detector view stalls the request while it lasts; (ii) the timeout is capped at a ceiling of 10 minutes; since two nodes can only transact while both are inside the same round, that ceiling less the messages a round has to fit is what caps the combined δ and indexing skew the schedule can absorb; (iii) a node proposes for at most 4 requests per chain at a time, and a proposer that cannot get a slot early enough to leave the posit `ROUND_TIMEOUT_FLOOR` burns the round, so a burst of requests this node is elected for costs rounds even with a perfectly healthy network.

### L2. Artifact supply.

*Property.* During a long-enough synchronous interval with ≥ t members (itself included) in the node's active set and `max_mine_generations` no larger than the floors, a node below its artifact floor eventually completes a generation, given its inputs (none for a triple pair, one owned triple pair for a presignature).

*Rationale.* L1 assumes a usable presignature is there to consume, so without supply that precondition eventually fails and signing stops while the network is otherwise perfectly healthy.

*Enforcement*: 
A node re-proposes every 100 ms while it is below its floor (`min_mine_triple_pairs` for triple pairs, `min_mine_presignatures` for presignatures) and has fewer than `max_mine_generations` open attempts; an attempt closes when its generation finishes or its proposal expires, not on rejects.  
A deliberator refuses any proposal while the pool holds more than the network's floors need, or while it runs or has accepted more generations than the network's cap (`max_mine_generations` per node) allows, each with a margin for stale counts and both judged from cached counts, so one node cannot push work onto the rest without bound.  
Generation is skipped entirely while \< t nodes are in the active set, so the failure detector gates supply though never correctness.

### L3. Settlement

*Property.* Once a signature is produced, it is eventually accepted on-chain, whether or not the instance's proposer stays online.

*Rationale.* A signature that never reaches the chain is worth no more to the user than no signature at all, while the presignature spent producing it is gone either way.

*Enforcement*: The proposer publishes when generation finishes and retries indefinitely with backoff capped at 60 s. Every other participant holds the same finished signature, and publishes it itself once its own deadline passes without the response being observed on chain: a delay drawn uniformly from `[L, L + m·L/d]`, for `L` the lag until a published response is observed, `m` the participants and `d` the duplicate responses accepted per failover. The `L` offset keeps the happy path at one response; the window costs `d` extra in expectation when the proposer is silent. Duplicates are harmless, since both chains' respond entrypoints are bare event emitters and a repeated response is ignored on every node.

The draw counts from the later of a stamp stored with the entry and the node's first catch-up since it started or rebased, so nodes restarting or rebasing together stay spread over the window instead of all publishing at the first block. A stream restart within a process keeps that count, so a stall every node's stream sees can still bring their deadlines together. The sweep runs on block arrival, once the node has caught up, so a node that has not read the window being judged holds fire. One node with a healthy stream is enough, if it stays up for the observe lag plus its draw.

The `1 + d` cost is what a failover pays when the failover response lands, since every node still waiting observes it within `L` and drops the entry. If no response can land at all, each of the `m` participants publishes once as its own deadline passes, spread over the window.

### L4. Mesh convergence

*Property.* During a long-enough synchronous interval, every correct, reachable committee member (re)enters each correct node's active set within bounded time.

*Rationale.* Without it a reconnecting node never resumes work, so an ordinary restart becomes an indefinite local outage instead of a transient one.

*Enforcement.* A peer reporting Running waits in Syncing, outside the active set, until a sync round-trip succeeds; for a correct, reachable peer in a synchronous interval it does, so the property holds. The bound is the poll interval, the round-trip, and the batch it rides in: syncs run concurrently but report as one group, each call bounded by `SYNC_TIMEOUT`, so a fast peer activates at the slowest peer's pace. A peer that becomes reachable just after a batch starts is not picked up by it either, since only one batch runs at a time, which puts the worst case at roughly two `SYNC_TIMEOUT`s. Per-peer reporting would cut that to the peer's own round-trip.

### Authenticated channels

*Assumption* ([system-model.md](system-model.md)). A message a node accepts was sent by the committee member it names.

*Enforcement*: every batch of peer messages is encrypted to the recipient's key and signed by the sender. The inbox decrypts it and checks the signature against the sender's key in the participant map built from the node's contract state. A batch from a sender outside that map is dropped, not kept for later, so peers cannot grow the inbox (§D5).

Two cases need a message from a sender the node does not know yet:

* Key generation sends each message once, and a peer can start it before this node has read any contract state. The inbox therefore leaves messages in its channel until the first contract state arrives. Candidates cannot change while the contract is initializing, so from then on every key generation sender is known.
* In a resharing, a peer that has not seen the resharing yet drops a new participant's Ready. Ready repeats every 10 s, and a node sends it once more when it starts the protocol, so no peer waits for the resharing timeout because of a dropped Ready.
