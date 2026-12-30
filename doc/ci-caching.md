# CI rust-cache policy

How `Swatinem/rust-cache` is wired across workflows.

## Cache scoping rules

- PRs can restore caches from their own merge ref, their base branch, or the
  default branch (`develop`). Merge-queue runs (`gh-readonly-queue/...`, unique
  per attempt) only restore from `develop`.
- Caches saved by a PR are only reusable by that same PR, while still counting
  toward the repository's shared storage limit (~1.6 to 2.3 GiB compressed per
  saved Rust entry).
- Storage is capped at 10 GB by default (LRU eviction, plus 7-day unused TTL).
  A cold rebuild costs ~7 to 10 min.

## Entries

| Profile | Contents | Compressed size | Used by |
|---|---|---|---|
| `workspace-full` | integration test tree + release `mpc-node` | ~1.6 to 2.2 GiB | midnight, cluster-test, fixture-test, canton, prod-compat |
| `workspace-dev` | workspace check/test tree (Clippy + unit tests) | ~2.3 GiB | unit, anvil, tre, deploy-dev-contract |

Two profiles so a dev-only job cannot claim a fresh key first and leave the
release-building workflows cold.

Every `Swatinem/rust-cache` invocation goes through the local composite action
`.github/actions/rust-cache/action.yml`, which:

- Sets `shared-key` to `<profile>-<recipe_hash>`, where `<recipe_hash>` is
  `hashFiles()` over `.github/actions/rust-cache/action.yml`,
  `.github/actions/rust-cache/seed-<profile>.sh`, `build-contract.sh`, and
  `scripts/install-cargo-near.sh`. Editing one profile's seed script invalidates
  only that profile; editing `build-contract.sh`, `scripts/install-cargo-near.sh`,
  or `action.yml` invalidates both.
- Sets `cache-bin: false` so restoring a cache never overwrites pinned CLI
  binaries (`just`, `cargo-nextest`, `cargo-near`, `near-cli-rs`) installed in
  `~/.cargo/bin`, and defaults `save-if` to `false` so consumers are
  restore-only by default.

Keep `.github/actions/rust-cache/seed-workspace-dev.sh` aligned with
`just lint` and `just test-unit`, and
`.github/actions/rust-cache/seed-workspace-full.sh` aligned with
`just build contract`, `just build test-node`, and `just build tests` in
`justfile`.

## Save policy

`.github/workflows/seed-caches.yml` is the **only** writer for `workspace-dev`
and `workspace-full`:

- **Triggers**: every `push` to `develop`, a daily `schedule` fallback, and
  `workflow_dispatch` (gated to `github.ref == 'refs/heads/develop'`).
- **Concurrency**: one group per profile (`seed-caches-workspace-dev`,
  `seed-caches-workspace-full`) with `cancel-in-progress: false` and
  `fail-fast: false`, so rapid merges coalesce without cancelling an active
  compile and a failure in one profile does not block the other.
- **Fast check**: after checking out the repo and setting up the Rust toolchain
  (needed to compute the cache key), each job runs `./.github/actions/rust-cache`
  with `lookup-only: true`. When an exact match exists on `develop`, the job
  skips installing build tools (`pkg-config`, `cargo-near`), downloading caches,
  and compiling. On a miss (lockfile/toolchain update, recipe change, eviction,
  or expiration), it restores any prefix-matching `develop` cache, runs
  `.github/actions/rust-cache/seed-<profile>.sh`, and saves the new entry.

Every consumer workflow (`test-unit.yml`, `test-integration.yml`,
`test-chain-midnight.yml`, `test-prod-compatibility.yml`,
`test-chain-canton.yml`, `deploy-dev-contract.yml`) uses `save-if: false`:

- **PRs and `merge_group`**: restore from `develop` and upload no Rust caches.
  PRs that change `Cargo.lock` still restore `develop`'s compatible cache via
  prefix fallback and recompile the affected crates (`rust-toolchain` or
  compiler-flag PRs rebuild cold until merged).
- **Non-Rust Midnight caches**: `test-chain-midnight.yml` keeps a
  `push: develop` trigger scoped to `.compact`, `compile.mjs`,
  `package-lock.json`, and its own workflow file to seed `real-stack-contracts`,
  `compact`, and `npm`.

## Troubleshooting

`rust-cache`'s fallback `restoreKey` prefix embeds a hash of `rustc -vV`,
`rustup toolchain list`, and `CARGO*`/`CC*`/`CFLAGS*`/`CXX*`/`CMAKE*`/`RUST*`
env vars before the lockfile hash. If a consumer job differs in any of these
(for example, installing a second Rust toolchain before `rust-cache` or
omitting `RUSTFLAGS: -D warnings`), even prefix fallback from `develop` misses.
Keep the toolchain setup and `RUSTFLAGS` before `rust-cache` aligned with
`seed-caches.yml`; check the `rust-cache` step log to compare computed keys.
