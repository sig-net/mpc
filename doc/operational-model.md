# Operational Model

This document defines the operational model of the MPC network: **what we do today**, **the ideal target state we are working toward**, and **how operational changes are handled case by case**.

It serves as the hub for the operational docs under [`doc/`](README.md#operations). Where a mechanism or policy already exists, this page links to it; where capabilities are not yet implemented or formalized, they are marked as **Target / Gap**.

## TL;DR

- **One size does not fit all.** Operational handling depends on what changes: node-only logic, contract/wire schemas, deterministic consensus inputs (like entropy), local durable state, or partner-facing interfaces.
- **Today**, we have a disciplined biweekly release flow, contract-first rolling upgrades, expand-and-contract compatibility, and `Prod Compatibility Tests` ([releasing.md](releasing.md)), alongside protocol-level recovery primitives ([checkpoints.md](checkpoints.md), [state-sync.md](state-sync.md)).
- **The main gaps** are around *non-code* operational complexity: local storage migrations and rollback rules, operator upgrade SLAs, partner change/deprecation timelines, rebuilding pending checkpoints across deterministic rule changes, documenting where external infra/SLO definitions live, and incident/compromise playbooks.

**Contents:**
- [1. Today vs. Ideal Target](#1-today-vs-ideal-target)
- [2. Change & Event Decision Matrix](#2-change--event-decision-matrix)
- [3. Operational Dimensions & Gaps](#3-operational-dimensions--gaps)
- [4. Enforcement & Automation](#4-enforcement--automation)
- [5. Operational Doc Map](#5-operational-doc-map)

---

## 1. Today vs. Ideal Target

| Dimension | Today | Ideal Target (Gaps to Close) |
|---|---|---|
| **Releasing & Versioning** | SemVer, GitLab flow (`develop` -> `testnet` -> `mainnet`), biweekly Tuesday cadence, upstream-first hotfixes ([releasing.md](releasing.md)). | Same cadence, plus automated release readiness checks (soak health gate, partner compatibility sign-off) before mainnet promotion. |
| **Upgrades & Compatibility** | Contract upgraded first, then rolling node upgrades. Expand-and-contract across $N \to N+1$ enforced by `Prod Compatibility Tests` ([releasing.md](releasing.md)). | Explicit compatibility matrix covering **contract ↔ node**, **node ↔ node**, **node ↔ local storage**, and **node ↔ partner** across supported versions; clean pending-checkpoint rebuilds for determinism changes (i.e., [PR #1735](https://github.com/sig-net/mpc/pull/1735)). |
| **Migrations & Rollback** | Wire/contract compatibility is tested, but local durable state (DB schemas, key-share stores) and rollback boundaries are handled ad hoc. | Every release classifies its DB/state migrations as *backward-compatible (rollback-safe)* or *one-way*; documented restore/resync procedures when rollback is impossible. |
| **Operator & Governance Coordination** | Governance parameters live on-chain (`GovernanceInfo`); contract changes take effect on poll without restart ([node-configuration.md](node-configuration.md), [system-model.md](system-model.md)). | Defined operator upgrade windows/SLAs, automated version-skew monitoring across the committee, and rehearsed runbooks for joins, kicks, threshold updates, and pauses. |
| **Partner Interoperability** | Coordinated ad hoc per partner/chain integration. | Versioned partner interfaces, minimum deprecation windows, staging parity, and agreed response/change SLAs so partner timelines never block critical security or liveness fixes. |
| **Network Liveness & Availability** | Protocol tolerates $f$ faults ($n \ge 3f + 1$) and asynchronous delays for safety, with $\delta$-synchrony for liveness ([system-model.md](system-model.md)); nodes use [mesh.md](mesh.md), [checkpoints.md](checkpoints.md), and [state-sync.md](state-sync.md). RPC failover, chain ops, and funding alerts are defined outside this repo. | Documented index in this repo pointing to where external RPC, chain-fork, and funding-wallet configs/alerts live. |
| **Observability & Incident Response** | Structured log policy ([logging.md](logging.md)) and `/metrics` endpoint ([node-configuration.md](node-configuration.md)). SLIs/SLOs are defined outside this repo. | Index pointing to external SLI/SLO definitions, plus **in-repo** degraded-mode incident playbooks and key-compromise response runbooks. |

---

## 2. Change & Event Decision Matrix

How we ship or respond to an operational event depends on its **blast radius** and **coupling**. If a change spans multiple rows (e.g., a contract change that also affects a partner API), apply the stricter requirements from each matching row.

| Change / Event | Examples | Rollout / Response Strategy | Compatibility & Verification | Reference |
|---|---|---|---|---|
| **Node-only, backward-compatible** | Bug fixes, perf work, logging/metrics, constant tuning | Standard biweekly release -> testnet soak -> rolling mainnet node upgrade | Existing CI + soak | [releasing.md](releasing.md), [node-configuration.md](node-configuration.md) |
| **Contract or node-to-node wire** | New contract views/methods, modified peer payloads | Two-phase **expand-and-contract** ($N \to N+1$); contract upgrades first, then rolling node upgrade | `Prod Compatibility Tests` | [releasing.md](releasing.md) |
| **Consensus / determinism-sensitive** | Entropy derivation, checkpoint digest format | **Today:** Cannot be a naive rolling upgrade (currently calls for fixed-height activation).<br>**Target:** Lower the pending checkpoint cap and rebuild the latest pending checkpoint across the upgrade instead of tracking per-chain heights in perpetuity. | Mixed-version digest & checkpoint recovery tests (i.e., [PR #1735](https://github.com/sig-net/mpc/pull/1735)) | [delta-derivation.md](delta-derivation.md), [checkpoints.md](checkpoints.md) |
| **Local durable state / DB migration** *(Target / Gap)* | On-disk DB schema changes, key-share store format updates | Dual-readable / rollback-safe during soak & rollout, or explicitly marked one-way with snapshot/resync fallback | Downgrade test or verified restore/resync | [state-sync.md](state-sync.md), [checkpoints.md](checkpoints.md) |
| **Partner-coupled** *(Target / Gap)* | Downstream/upstream caller changes, cross-chain contracts, partner relayers/indexers | Versioned interfaces, minimum deprecation window, and partner sign-off before removing legacy behavior | Shared staging/testnet validation | — |
| **Emergency / Hotfix / Hard break** | Critical prod bug or intentional non-rolling break | Upstream-first hotfix; or, if rolling compatibility cannot hold, coordinated governance pause (`Running` -> paused) and synchronized upgrade | Hotfix CI or explicit `Prod Compatibility Tests` exception | [releasing.md](releasing.md) |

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
- **Current state:** Protocol safety holds under asynchrony and liveness holds under $\delta$-synchrony with $n \ge 3f + 1$ ([system-model.md](system-model.md)). Each node relies on its own chain indexers and RPC providers; some chains also require node-side funding wallets (e.g., [midnight-publisher.md](midnight-publisher.md)). RPC diversity/failover, upstream chain monitoring, and funding/resource budget alerting are already defined outside this repository.
- **Target / Gap:**
  - **External ops index:** Add a pointer document (or section) in this repo outlining where RPC diversity/failover configs, upstream chain lifecycle handling, and funding/resource alerts live.

### 3.6 Observability, SLOs & Incident / Security Response
- **Current state:** [logging.md](logging.md) defines log levels and [secret-management.md](secret-management.md) defines in-memory secret hygiene. SLIs and SLOs are already defined outside this repository.
- **Target / Gap:**
  - **External SLO index:** Document where the SLI/SLO definitions and dashboards live alongside the external ops index above.
  - **Incident & degraded-mode playbooks:** What to do when active nodes approach $n - f$, when checkpoints stall, or when a chain indexer falls behind.
  - **Security compromise response:** Playbook for suspected key-share or node compromise (immediate isolation/kick + reshare, RPC rotation, or contract pause).

---

## 4. Enforcement & Automation

### Implemented Today
- **PR metadata & design gate:** [lint-pr-title.yml](../.github/workflows/lint-pr-title.yml) checks Conventional Commit titles against `## Breaking changes` and ensures `## Design` has no leftover placeholder.
- **Wire & contract compatibility:** [test-prod-compatibility.yml](../.github/workflows/test-prod-compatibility.yml) runs `Prod Compatibility Tests` against the latest release tag.

### Planned Automations *(Target / Gap)*

**In-repo CI & release gates:**
- **Path-aware PR checks** *(extends `lint-pr-title.yml`)*:
  - *Storage/DB changes:* Require a migration classification (rollback-safe vs. one-way + resync path).
  - *Determinism-sensitive changes:* Require explicit acknowledgment of how pending checkpoints/digests are handled across the upgrade.
  - *Partner-facing interfaces:* Flag external ABI or response-codec changes for partner compatibility and deprecation review.
- **Storage upgrade & rollback test** *(extends `test-prod-compatibility.yml`)*: Seed local durable state on release $N$, upgrade to $N+1$, and verify downgrade/rollback safety (or the documented one-way resync path).
- **Expand-and-contract deprecation tracker:** Compare `origin/mainnet` version against `#[deprecated]` compatibility shims to flag legacy code ready for removal in $N+1$.
- **Promotion & release-gate checks** *(for `promote/*-mainnet` PRs)*: Verify the branch matches `origin/testnet`, enforce minimum soak age, and block if open regression/blocker issues exist.
- **Docs integrity check:** Verify all relative links/anchors in `doc/*.md` resolve and every doc is indexed in [doc/README.md](README.md).

**External ops / infra automations** *(outside this repo)*:
- **Committee version-skew monitor:** Alert when any validator lags $>1$ release behind `mainnet`, threatening the $N \to N+1$ compatibility window.
- **Automated soak health gate:** Check external SLO dashboards (signing success/latency, checkpoint lag, active set size, pool headroom, publisher gas balances) before promoting `testnet` $\to$ `mainnet`.

---

## 5. Operational Doc Map

Existing operational docs:
- [Releasing](releasing.md) — branches, SemVer, rolling upgrades, expand-and-contract, release cadence, hotfixes.
- [Node configuration](node-configuration.md) — configuration sources, precedence, and parameter rules.
- [Secret management](secret-management.md) — in-memory secret handling.
- [Logging](logging.md) — log level policy and OTLP outputs.

Planned spoke docs to extract as each gap is formalized *(not yet created)*:
- **Migrations & Recovery** — local storage compatibility, rollback rules, backup/restore, and resync procedures.
- **Partner Interoperability** — versioning, deprecation windows, staging validation, and partner SLAs.
- **External Ops & SLO Index** — where RPC failover, chain lifecycle, funding alerts, and SLI/SLO definitions live outside this repo.
- **Incident & Compromise Playbooks** — degraded-mode operations, governance emergency actions, and key-compromise response.
