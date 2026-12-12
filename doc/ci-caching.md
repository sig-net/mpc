# CI rust-cache policy

How `Swatinem/rust-cache` is wired across workflows.

## Cache scoping rules

- A run restores caches saved on **its own branch** or on **develop**. Caches
  saved on PR branches or merge-queue refs (`gh-readonly-queue/...`, unique per
  attempt) are invisible to every other run.
- Saves are per-scope: a PR run uploads its own copy of a key even if an
  identical entry exists on develop. Unchecked, that is ~3 GB per PR.
- Storage is capped at 10 GB (LRU eviction). A cold rebuild costs ~7–8 min.

## Entries

| Key | Contents | Size | Used by |
|---|---|---|---|
| `workspace-full` | dev tree + release `mpc-node` | ~3.3 GB | midnight, cluster-test, fixture-test, canton, prod-compat |
| `workspace-dev` | dev tree only | ~0.9 GB | unit, anvil tests, TS seam, deploy-dev-contract |

Two keys so a dev-only job can't claim a fresh key first and leave the
release-building workflows cold.

## Save policy

Every rust-cache call site uses:

```yaml
save-if: ${{ github.event_name != 'merge_group' &&
    (github.event_name != 'pull_request' || steps.depchange.outputs.changed == 'true') }}
```

preceded by a `depchange` step that diffs the PR against develop and sets
`changed=true` when any dependency-defining file is touched (`Cargo.lock`,
any `Cargo.toml`, `.cargo/**`, `rust-toolchain*`, `.github/workflows/*`).

- **merge_group**: never saves — merge-queue refs are unique per attempt.
- **pull_request**: saves only for dependency-changing PRs. Clean PRs restore
  from develop and upload nothing; dep-bump PRs keep a branch copy so their
  later pushes stay warm.
- **push (develop) / workflow_dispatch**: always save — this seeds the
  develop-scope entries. `test-chain-midnight.yml` (full) and `test-unit.yml` (dev) trigger on
  `push: develop` when dependency files or their own workflow file change.

After a develop merge that changes `Cargo.lock`, PRs may run cold until the
seeding push completes; `workflow_dispatch` on midnight/unit re-seeds instantly.

## PR fast lane (job gating)

A `changes` job in `test-unit.yml`, `test-integration.yml`,
`test-chain-midnight.yml`, and `test-prod-compatibility.yml` runs
`scripts/affected-packages.py` over the PR diff (two-tree diff against
the PR's base branch, like the old depchange step) and emits package
selections and
suite gates. On `pull_request` events:

- Unit lint/tests run only for the changed packages plus their dependents
  (`-p …` args), split into parallel jobs (`fmt`, `clippy`, `unit`,
  `unit-node-test-feature`, `doctests`); contract migrations and Midnight
  sandbox tests run only when their area changed.
- `Fixture Tests` / `Cluster Integration Tests` / `Midnight Real-Stack Tests`
  / `Prod Compatibility Tests` run only when their inputs changed.

Gating is job-level (`if:` on `needs.changes.outputs.…`), never
workflow-level `paths:` on `pull_request`: a job skipped by `if:` reports
`skipped`, which satisfies a required check, while a workflow filtered out
by `paths:` reports nothing and blocks the PR forever. The required
`Lint & Unit Tests` context is preserved by the `lint-and-test` aggregator
job, which fails unless every needed job succeeded or was gate-skipped
(the `changes` job itself must succeed; the script falls back to the full
workspace on any error).

`merge_group`, `push` to `develop`, `workflow_dispatch`, and PRs targeting
`testnet`/`mainnet` bypass all gates (the script emits `--all`), so the
merge queue always runs the full suites. The `deps` output replaces—not
changes—the per-job depchange detection used for the cache `save-if`
policy above.

The unit-family jobs in `test-unit.yml` link with mold
(`RUSTFLAGS=-D warnings -C link-arg=-fuse-ld=mold`). Because the rust-cache
key hashes `RUSTFLAGS`, those jobs use a mold variant of the
`workspace-dev` entry; budget roughly one extra `workspace-dev`-sized
entry, seeded by the first dep-changing run. `workspace-full` jobs do not
use mold, to avoid duplicating the ~3.3 GB entry.

## Troubleshooting

rust-cache's key embeds a hash of `rustc -vV`, `rustup toolchain list` and
`CARGO*`/`CC*`/`CMAKE*`/`RUST*` env vars, none of which are repo files. If
restores go cold without a lockfile change, check the rust-cache log for which
key it computed — a changed environment hash splits the key and causes junk
entries.
