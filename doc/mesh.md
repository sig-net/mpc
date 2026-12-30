# Mesh

## Node connection status

```mermaid
stateDiagram-v2
    Offline --> Syncing: ON ping answer with active node state
    Offline --> Inactive: ON ping answer with inactive node state
    Inactive --> Syncing: ON ping answer with active node state
    Syncing --> Active: ON sync response handled
    Active --> Syncing: ON desync report
    Syncing --> Inactive: ON ping answer with inactive node state
    Active --> Inactive: ON ping answer with inactive node state
    Inactive --> Offline: ON ping fail or protocol version mismatch
    Syncing --> Offline: ON ping fail or protocol version mismatch
    Active --> Offline: ON ping fail or protocol version mismatch
```

Nodes keep pinging each other, checking their peers status.

Peers that don't respond, or answer with a different `PROTOCOL_VERSION`, are marked as `Offline`.
A peer that leaves the participant set is dropped from the mesh whatever its status, without a ping.

Peers that respond but indicate in their status response that they are not actively participating in the MPC network, are marked as `Inactive`, also when they were `Syncing` or `Active`.

Peers that respond and are participating in the MPC network are first listed as
`Syncing` and receive a sync request. Only after the response for that has been
answered, can the connection status transition to `Active`. Only peers with a
connection status `Active` are valid for inclusion in the participant list of
any protocol invocations. An `Active` peer goes back to `Syncing` when we learn
our record of what it stores is wrong, see [state sync](state-sync.md).
