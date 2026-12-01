# Operational Model

This document defines the operational model of the MPC network: **what we do today**, **the ideal target state we are working toward**, and **how operational changes are handled case by case**.

It serves as the hub for the operational docs under [`doc/`](README.md#operations). Where a mechanism or policy already exists, this page links to it; where capabilities are not yet implemented or formalized, they are marked as **Target / Gap**.

## TL;DR

- **One size does not fit all.** Operational handling depends on what changes: node-only logic, contract/wire schemas, deterministic consensus inputs (like entropy), local durable state, or partner-facing interfaces.
- **Today**, we have a disciplined biweekly release flow, contract-first rolling upgrades, expand-and-contract compatibility, and `Prod Compatibility Tests` ([releasing.md](releasing.md)), alongside protocol-level recovery primitives ([checkpoints.md](checkpoints.md), [state-sync.md](state-sync.md)).
- **The main gaps** are around *non-code* operational complexity: local storage migrations and rollback rules, operator upgrade SLAs, partner change/deprecation timelines, external chain/RPC & funding operations, SLOs/alerting, and incident/compromise playbooks.

**Contents:**
- [1. Today vs. Ideal Target](#1-today-vs-ideal-target)
- [2. Case-by-Case Change Classification](#2-case-by-case-change-classification)
- [3. Operational Dimensions & Gaps](#3-operational-dimensions--gaps)
- [4. Operational Doc Map](#4-operational-doc-map)

---

## 1. Today vs. Ideal Target

| Dimension | Today | Ideal Target (Gaps to Close) |
|---|---|---|
| **Releasing & Versioning** | SemVer, GitLab flow (`develop` -> `testnet` -> `mainnet`), biweekly Tuesday cadence, upstream-first hotfixes ([releasing.md](releasing.md)). | Same cadence, plus automated release readiness checks (soak health gate, partner compatibility sign-off) before mainnet promotion. |
| **Upgrades & Compatibility** | Contract upgraded first, then rolling node upgrades. Expand-and-contract across $N \to N+1$ enforced by `Prod Compatibility Tests` ([releasing.md](releasing.md)). | Explicit compatibility matrix covering **contract ↔ node**, **node ↔ node**, **node ↔ local storage**, and **node ↔ partner** across supported versions. |
| **Migrations & Rollback** | Wire/contract compatibility is tested, but local durable state (DB schemas, key-share stores) and rollback boundaries are handled ad hoc. | Every release classifies its DB/state migrations as *backward-compatible (rollback-safe)* or *one-way*; documented restore/resync procedures when rollback is impossible. |
| **Operator & Governance Coordination** | Governance parameters live on-chain (`GovernanceInfo`); contract changes take effect on poll without restart ([node-configuration.md](node-configuration.md), [system-model.md](system-model.md)). | Defined operator upgrade windows/SLAs, automated version-skew monitoring across the committee, and rehearsed runbooks for joins, kicks, threshold updates, and pauses. |
| **Partner Interoperability** | Coordinated ad hoc per partner/chain integration. | Versioned partner interfaces, minimum deprecation windows, staging parity, and agreed response/change SLAs so partner timelines never block critical security or liveness fixes. |
| **Network Liveness & Availability** | Protocol tolerates $f$ faults ($n \ge 3f + 1$) and asynchronous delays for safety, with $\delta$-synchrony for liveness ([system-model.md](system-model.md)); nodes use [mesh.md](mesh.md), [checkpoints.md](checkpoints.md), and [state-sync.md](state-sync.md). | Active capacity & pool headroom management (presignatures/triples), automated RPC failover/diversity checks, upstream chain fork/upgrade tracking, and funded wallet alerting (e.g. [midnight-publisher.md](midnight-publisher.md)). |
| **Observability & Incident Response** | Structured log policy ([logging.md](logging.md)) and `/metrics` endpoint ([node-configuration.md](node-configuration.md)). | Defined SLIs/SLOs (signing latency, active set size, checkpoint lag, pool depth), tiered alerts, severity levels, and tested degraded-mode / key-compromise playbooks. |

---

## 2. Case-by-Case Change Classification

How we ship or respond to an operational event depends on its **blast radius** and **coupling**:

```mermaid
flowchart TD
    A["Proposed change or event"] --> B{"Touches partner API<br/>or external contract?"}
    B -- Yes --> C["Case E: Partner-coupled<br/>Versioned interface + deprecation window + SLA"]
    B -- No --> D{"Changes deterministic<br/>signing/checkpoint inputs?"}
    D -- Yes --> E["Case C: Height-activated /<br/>Coordinated activation"]
    D -- No --> F{"Changes wire, contract,<br/>or local DB schema?"}
    F -- "Wire or contract" --> G["Case B: Two-phase<br/>Expand-and-contract (N -> N+1)"]
    F -- "Local DB / state" --> H["Case D: Storage migration<br/>Verify rollback or resync path"]
    F -- No --> I{"Urgent prod bug<br/>or hard break?"}
    I -- "Hotfix" --> J["Case F: Hotfix or<br/>coordinated pause"]
    I -- "Routine" --> K["Case A: Standard rolling<br/>node release"]
```

### Summary of Operational Cases

- **Case A — Node-only, backward-compatible change**
  - *Examples:* Internal bug fixes, performance improvements, logging/metrics, constant tuning ([node-configuration.md](node-configuration.md)).
  - *Handling:* Standard biweekly release -> testnet soak -> rolling mainnet node upgrade ([releasing.md](releasing.md)).
- **Case B — Contract or node-to-node wire change**
  - *Examples:* New contract views/methods, modified peer message payloads.
  - *Handling:* Two-phase expand-and-contract across releases $N$ and $N+1$. Contract upgrades first; `Prod Compatibility Tests` must pass ([releasing.md](releasing.md)).
- **Case C — Consensus / determinism-sensitive change**
  - *Examples:* Entropy derivation changes ([delta-derivation.md](delta-derivation.md)), checkpoint digest format ([checkpoints.md](checkpoints.md)).
  - *Handling:* **Never** a naive rolling upgrade. Must activate at a fixed block height or via coordinated transition; otherwise nodes diverge on digests and stall.
- **Case D — Local durable state / storage migration** *(Target / Gap)*
  - *Examples:* On-disk DB schema changes, key-share store format updates.
  - *Handling:* Must be dual-readable/rollback-safe during the soak and rollout window, or explicitly flagged as one-way with a verified snapshot/resync fallback ([state-sync.md](state-sync.md), [checkpoints.md](checkpoints.md)).
- **Case E — Partner-coupled change** *(Target / Gap)*
  - *Examples:* Changes affecting downstream/upstream callers, cross-chain contracts, or partner-operated relayers/indexers.
  - *Handling:* Versioned interfaces with a defined deprecation window, pre-release testing in a shared staging/testnet environment, and explicit partner acknowledgment before removing legacy behavior.
- **Case F — Emergency / Hotfix / Hard break**
  - *Examples:* Critical liveness or security bug in production, or an intentional non-rolling protocol break.
  - *Handling:* Upstream-first hotfix ([releasing.md](releasing.md)), or—if rolling compatibility cannot be preserved—coordinated governance pause (`Running` -> paused), synchronized upgrade, and `Prod Compatibility Tests` exception with team alignment.

---

## 3. Operational Dimensions & Gaps

### 3.1 Versioning, Releasing & Upgrading
- **Current state:** Well-defined for code and smart contracts in [releasing.md](releasing.md). Configuration is cleanly separated across env/CLI, contract (`GovernanceInfo`), feature flags (`unstable-<name>`), and compile-time constants ([node-configuration.md](node-configuration.md)).
- **Target / Gap:**
  - Formalize how long an older node version may remain on the network before falling outside the supported $N / N+1$ compatibility window.
  - Define release-readiness gates beyond CI (e.g., minimum soak metrics on testnet before promoting to `mainnet`).

### 3.2 Durable State, Migrations & Rollback
- **Current state:** [system-model.md](system-model.md) assumes durable storage survives node restarts intact. [checkpoints.md](checkpoints.md) and [state-sync.md](state-sync.md) provide protocol-level recovery for backlogs and share-holder directories.
- **Target / Gap:**
  - **Storage compatibility policy:** Define whether local DB migrations must be backward-compatible for at least one release so a bad node upgrade can be rolled back cleanly.
  - **Rollback vs. forward-fix matrix:** Smart-contract upgrades and one-way DB migrations generally cannot be rolled back; document when operators must roll back vs. wait for a hotfix vs. restore from backup/resync.
  - **Backup & disaster recovery:** Define what state *must* be backed up (key shares) vs. what can be reconstructed from peers and chains (checkpoints, presignatures, triples).

### 3.3 Operator & Governance Coordination
- **Current state:** Governance contracts manage committee membership, threshold $t$, epoch, and `Running` state ([system-model.md](system-model.md)).
- **Target / Gap:**
  - **Operator upgrade SLAs:** Expected turnaround for routine biweekly upgrades vs. urgent hotfixes, and escalation if committee version skew threatens the $N \to N+1$ window.
  - **Governance runbooks:** Step-by-step verification checklists for member joins, kicks, threshold adjustments, key resharing/epoch transitions, and emergency pauses.

### 3.4 Partner Interoperability
- **Current state:** No unified operational policy exists for partner-facing changes.
- **Target / Gap:**
  - **Change classification & lead times:** Distinguish backward-compatible additions from breaking partner changes, with minimum notice and deprecation windows.
  - **Response SLAs & ownership:** Clear escalation contacts and expected turnaround times when a partner must deploy a change or respond to an incident.
  - **Contract/API versioning & staging parity:** How partner integrations are validated on testnet before mainnet promotion.

### 3.5 Network Liveness, Availability & External Chain Dependencies
- **Current state:** Protocol safety holds under asynchrony and liveness holds under $\delta$-synchrony with $n \ge 3f + 1$ ([system-model.md](system-model.md)). Each node relies on its own chain indexers and RPC providers; some chains also require node-side funding wallets (e.g., [midnight-publisher.md](midnight-publisher.md)).
- **Target / Gap:**
  - **RPC diversity & failover:** Avoid correlated failures where multiple nodes share the same misleading or down RPC provider (which counts against $f$ in [system-model.md](system-model.md)).
  - **Upstream chain lifecycle:** Playbook for supported-chain hard forks, finality changes, or RPC deprecations.
  - **Funding & resource budgets:** Monitoring and automated alerting for publisher/relayer gas balances and triple/presignature pool depletion.

### 3.6 Observability, SLOs & Incident / Security Response
- **Current state:** [logging.md](logging.md) defines log levels and [secret-management.md](secret-management.md) defines in-memory secret hygiene.
- **Target / Gap:**
  - **SLIs & SLOs:** Define concrete healthy/degraded/critical thresholds (signing success rate and latency, mesh active set size, checkpoint lag, triple/presignature pool headroom).
  - **Incident & degraded-mode playbooks:** What to do when active nodes approach $n - f$, when checkpoints stall, or when a chain indexer falls behind.
  - **Security compromise response:** Playbook for suspected key-share or node compromise (immediate isolation/kick + reshare, RPC rotation, or contract pause).

---

## 4. Operational Doc Map

Existing operational docs:
- [Releasing](releasing.md) — branches, SemVer, rolling upgrades, expand-and-contract, release cadence, hotfixes.
- [Node configuration](node-configuration.md) — configuration sources, precedence, and parameter rules.
- [Secret management](secret-management.md) — in-memory secret handling.
- [Logging](logging.md) — log level policy and OTLP outputs.

Planned spoke docs to extract as each gap is formalized *(not yet created)*:
- **Migrations & Recovery** — local storage compatibility, rollback rules, backup/restore, and resync procedures.
- **Partner Interoperability** — versioning, deprecation windows, staging validation, and partner SLAs.
- **SLOs & Incident Playbooks** — alerting thresholds, degraded-mode operations, governance emergency actions, and key-compromise response.
