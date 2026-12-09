# MPC Node Specification

This document describes how an MPC node is supposed to interact with other
nodes, in a way that the network can execute signature requests in a stable and
reliable manner.

It's a high level specification, describing the distributed algorithms and
messages. The lifecycle of a protocol invocation (proposal, rounds, timeouts)
is specified in [posit-state-machine.md](posit-state-machine.md).

## Definitions

### Protocols

The MPC network has three protocols that it serves.

- Triple Generation
- Presignature Generation
- Signature

These are distributed algorithms. The execution of such an algorithm across the
network will be called `protocol invocation` in this document.

When using the presignature generation protocol, this specification ensures no
triple is used more than once as an input. Likewise, the signature protocol must
only use each presignature once. This is a security assumption of the
cryptographic protocol.


### Participant Roles

Each protocol invocation has a list of `Participants`; one of them, the
[proposer](glossary.md#proposer), starts it. For triple and presignature
generation the proposer becomes the [owner](glossary.md#owner) of the new
artifact; for a signature the proposer is instead elected for the round.

Only an artifact's owner decides about it, and only an invocation the owner
proposes can consume it. Within an invocation the proposer alone fixes the
participant list; the other participants follow. This keeps two nodes from
deciding differently on the same invocation. It is not Byzantine
fault-tolerant, and does not try to be.

## Triple and Presignature State Machine

Triple pairs (T) and presignatures (P) are persistently stored on each node. They go through
the following lifecycle. Nodes must keep track of them in order for state sync
to work.

```mermaid
stateDiagram-v2
    [*] --> Generating: ON receive INIT(generate)
    Generating --> Available: ON generating protocol success
    Generating --> [*]: ON generating protocol failed
    Available --> Using: ON removal from DB = receive INIT(consume) (start of following protocol)
    Using --> [*]: ON consuming protocol finish
```

### States

`init` and `done` are implicit states. Both are represented by not having any
information about the P or T in storage. All other states must be explicitly
stored and ideally persisted.

#### Generating

A P or T in the `Generating` state has an active protocol invocation that will
generate it on success. It is treated the same way as `Available` for state
sync. But the storage does not actually hold the P or T, yet.

#### Available

In the `Available` phase, a P or T share is currently ready to be used in a
protocol. This state always implies that the P or T is available in state. As
soon as it is removed from persistent storage, we must persist the state change
to `Using`.

#### Using

A P or T in the `Using` state is currently being used in a protocol invocation.
We need to track this in order for state sync to not delete any data that's
still in use.

Only transition from `Using` to `done` when either the protocol finishes
successfully, or we hit the global protocol timeout. Once that transition
happens, the node can delete all info about the P or T and its ID from
persistent storage.


## Participant Selection

When a proposer selects a list of participants for a new protocol invocation, it should check these conditions:

- Participants must be online
- Participants must hold the relevant P and T shares

To enable the first, nodes keep a connection status for every peer, described
in [Mesh](mesh.md). For the second part, they keep a directory of each owned P
and T with a list of share holders, specified below.

### Share holder directory

An owner of a P and a T must always know which peers are holding a share of it.
It should keep this information up-to-date in a directory that's fully persisted.


```
# Example directory of node A

Triple 0: [Node B, Node C, Node D]
Triple 1: [Node B, Node C, Node D]
Triple 2: [Node B, Node D]
```

Note that this directory only contains entries for inputs owned by the node.

To keep this list up-to-date, nodes implement [state sync](state-sync.md).
