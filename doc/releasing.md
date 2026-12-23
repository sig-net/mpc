# Releasing

## Branches

[GitLab flow](https://about.gitlab.com/topics/version-control/what-is-gitlab-flow/) with environment branches and upstream-first hotfixes. A release is cut on `develop` and promoted to `testnet`, then to `mainnet`:

```mermaid
%%{init: {'gitGraph': {'mainBranchName': 'develop'}}}%%
gitGraph
    commit id: "chore: release 1.20.0" tag: "1.20.0"
    branch testnet
    commit id: "release 1.20.0 to testnet"
    branch mainnet
    commit id: "release 1.20.0 to mainnet"
    checkout develop
    commit id: "feat: a"
    commit id: "chore: release 1.21.0" tag: "1.21.0"
    checkout testnet
    merge develop id: "release 1.21.0 to testnet"
    checkout develop
    commit id: "feat: b"
    checkout mainnet
    merge testnet id: "release 1.21.0 to mainnet"
```

| Branch    | Contains                         |
|-----------|----------------------------------|
| `develop` | Integration branch; all PRs land here |
| `testnet` | The release on testnet           |
| `mainnet` | The release on mainnet           |

Code moves downstream only.

`testnet` and `mainnet` are protected: nobody can push to them directly, admins included. They change only by merging a PR, either a promotion PR or a hotfix cherry-pick PR.

`develop` only allows squash merges, through the merge queue, so each PR becomes a single commit.

`testnet` and `mainnet` only allow merge commits. A merge commit keeps the `develop` commits with their original SHAs, so git knows they are already on the branch and each promotion PR shows only what is new. Squash or rebase merges would create copies, and every promotion PR would show all past commits again and conflict with them.

## Versioning

We use [semantic versioning](https://semver.org/). The version is `version` under `[workspace.package]` in the root `Cargo.toml`. Tags are the bare version, e.g. `1.21.0`.

Every tag has a GitHub release. Its notes are the PR description up to the Checklist, followed by the list of PRs merged since the previous version A.B.C, which GitHub generates. Right after the PR merges:

```sh
git tag X.Y.Z <commit> && git push origin X.Y.Z
gh pr view <pr> --json body --jq .body | sed -e '/^## Checklist/,$d' -e '/^- \[ \] /d' -e 's/^- \[[xX]\] /- /' | gh release create X.Y.Z --verify-tag --title X.Y.Z --generate-notes --notes-start-tag A.B.C --notes-file -
```

- Release: the commit is the release commit on `develop`, the PR is the release PR.
- Hotfix: the commit is the merge commit of the hotfix PR on `testnet` or `mainnet`, the PR is the hotfix PR.

Promotion to testnet or mainnet does not create a tag. The version on a branch is the `version` line of its `Cargo.toml`, e.g. `git show origin/mainnet:Cargo.toml | grep ^version`; the latest release on `develop` is `git describe --tags --abbrev=0 origin/develop`.

### Rolling upgrades and compatibility

Network deployments follow a standard rolling rollout so that the cluster remains online and signing throughout the upgrade:
1. **Contract upgrade**: The release manager upgrades the MPC smart contract on-chain first.
2. **Rolling node upgrade**: Nodes are then upgraded one by one to the new release.

Because existing nodes are still running the previous release when the contract upgrades, **the code itself makes the rolling upgrade automatic**:
- **Wire and serialization compatibility**:
   * The contract must continue supporting queries, views (`View`), and calls expected by the previous release binary.
   * Node-to-node protocol messages must also interoperate across adjacent versions.
- **CI enforcement**: The `Prod Compatibility Tests` workflow is a **required check**. It spins up a mixed cluster pairing current code against the latest release tag to verify that contract updates and rolling node restarts succeed without downtime.
  - *Exception*: If a future release intentionally introduces a hard, non-rolling break requiring coordinated downtime, the CI check can be explicitly modified or disabled for that release with team alignment.
- **Two-phase deprecation (expand-and-contract)**:
  1. **Phase 1 (Release $N$):** Introduce the new schema while keeping the legacy format (or wire emulation) intact and marked `#[deprecated]`. The contract/node accepts and/or emits both formats.
  2. **Phase 2 (Release $N+1$):** Once release $N$ is deployed on testnet and mainnet, release $N+1$'s compatibility test baseline advances to release $N$. The legacy format and its deprecated code can then be safely removed.

*Exception: an entropy change must not be a rolling upgrade unless it activates at a fixed height.*

## Release flow

Every second Tuesday is a **release day**. On it, in this order:

1. [Promote to mainnet](#step-1-promote-to-mainnet) the release that soaked on testnet, and [deploy](#deploying) it.
2. [Cut the next release](#step-2-cut-the-release) on `develop`.
3. [Promote it to testnet](#step-3-promote-to-testnet), and [deploy](#deploying) it.
4. [Update dependencies](#step-4-update-dependencies) on `develop`, for the next release.
5. [Soak](#step-5-soak) the release on testnet until the next release day.

Release day is done only after steps 1 to 4: a merged promotion PR is not a deployment, and the dependency PR is opened that day even though it ships with the next release.

### Step 1: Promote to mainnet

1. Push a `promote/X.Y.Z-mainnet` branch at the `testnet` commit that finished the soak:
   ```sh
   git fetch origin
   git switch -c promote/X.Y.Z-mainnet origin/testnet
   git push origin promote/X.Y.Z-mainnet
   ```
2. Open a PR from `promote/X.Y.Z-mainnet` to `mainnet` and merge it with a merge commit:
   ```sh
   gh pr create --base mainnet --title "chore: release X.Y.Z to mainnet" --body "Promotes X.Y.Z to mainnet after N days on testnet with no open regression issue. Release notes: https://github.com/sig-net/mpc/releases/tag/X.Y.Z"
   ```
   Never promote from `develop` or open the PR from `testnet` directly, so `mainnet` gets exactly what was soaked.
3. [Deploy](#deploying) to mainnet.

### Step 2: Cut the release

1. Bump the version, run `cargo check` to update `Cargo.lock`, and open a PR against `develop` from the [release template](../.github/PULL_REQUEST_TEMPLATE/release.md):
   ```sh
   gh pr create --base develop --title "chore: release X.Y.Z" --body-file .github/PULL_REQUEST_TEMPLATE/release.md
   ```
2. Complete the template and merge. The squash commit on `develop` is the **release commit**; the PR page shows its SHA.
3. Tag the release commit and publish the GitHub release, see [Versioning](#versioning).

### Step 3: Promote to testnet

1. Push a `promote/X.Y.Z` branch at the tag. Commits merged to `develop` after the release commit wait for the next release:
   ```sh
   git fetch origin
   git switch -c promote/X.Y.Z X.Y.Z
   git push origin promote/X.Y.Z
   ```
2. Open a PR from `promote/X.Y.Z` to `testnet` and merge it with a merge commit:
   ```sh
   gh pr create --base testnet --title "chore: release X.Y.Z to testnet" --body "Promotes X.Y.Z to testnet. Release notes: https://github.com/sig-net/mpc/releases/tag/X.Y.Z"
   ```
   Don't open it from `develop`: the PR would pick up anything merged to `develop` while it is open.
3. [Deploy](#deploying) to testnet.
4. Go on to [Step 4](#step-4-update-dependencies).

### Step 4: Update dependencies

On release day, after the testnet deploy, open the routine dependency update PR ([U2](dependencies.md#updating)) against `develop`: `cargo update` and the latest patch digest of each image, nothing else. It does not change the release just cut; it ships with the next one, so its updates get a full soak on testnet.

### Step 5: Soak

The release stays on testnet until the next release day, at least 7 days. It is ready for mainnet when no open issue labeled `regression` points at it. Anyone who sees a regression on testnet, from alerts, dashboards or reports, opens such an issue. A [hotfix](#hotfixes) closes it. A hotfix that changes what runs on testnet, the node binary or the contract, restarts the 7 days. A hotfix that changes only CI, tests, tooling or docs does not touch what is running, so the soak continues from the original promotion and the testnet image is not rebuilt. The promotion PR to mainnet still names the hotfix version, since `mainnet` gets the branch.

Out-of-schedule releases to `testnet` are possible but discouraged. If a feature cannot wait, cut a release and promote it to `testnet`; it replaces the soaking release, which never reaches `mainnet`. This restarts the 7 days and can postpone the mainnet promotion by up to 7 days.

## Deploying

A merge to `testnet` or `mainnet` changes only the branch; nothing runs it until it is deployed. After each promotion or hotfix merge, with `<network>` being `testnet` or `mainnet`:

1. Upgrade the contract, `v1.sig-net.testnet` or `v1.sig-net.near`, before any node, see [Rolling upgrades](#rolling-upgrades-and-compatibility). _To be documented: the upgrade command and who signs it._
2. Build and push the node image from the branch. A reviewer of the `prod` environment approves the run:
   ```sh
   gh workflow run deploy-prod-nodes.yml -R sig-net/mpc --ref <network> -f network=<network>
   ```
   It pushes `multichain-<network>:latest` and `multichain-<network>:<commit>` to `europe-west1-docker.pkg.dev/near-cs-<network>/multichain-public/`.
3. Roll out the nodes:
   - **testnet**: the nodes in `sig-kustomize` follow `:latest` through Keel and restart on their own.
   - **mainnet**: the nodes, ours in `sig-kustomize` and the partner VMs from `mpc-infrastructure`, run the image pinned by the signed release manifest `gs://chain-signatures-mainnet/channels/stable/manifest.json`, not `:latest`. Pushing the image changes nothing until a manifest for it is published with [Publish Release](https://github.com/sig-net/chain-signatures-publisher/actions/workflows/publish-release.yml):
     ```sh
     image=europe-west1-docker.pkg.dev/near-cs-mainnet/multichain-public/multichain-mainnet
     digest=$(gcloud artifacts docker images list $image --include-tags --filter="tags:$(git rev-parse origin/mainnet)" --format='value(version)')
     gh workflow run publish-release.yml -R sig-net/chain-signatures-publisher -f environment=mainnet -f channel=stable -f container_image=$image@$digest -f promote=true
     ```
     The manifest also carries the nodes' managed env: if the release adds or changes an env var or secret, update `env/mainnet.env` in `chain-signatures-publisher` first; `env/mainnet.k8s.env` overrides it for our Kubernetes node only.
4. Check the rollout:
   - **mainnet**: the manifest pins the new digest: `gcloud storage cat gs://chain-signatures-mainnet/channels/stable/manifest.json | grep -o 'multichain-mainnet@sha256:[0-9a-f]*' | sort -u`.
   - Every node reports the new version in `multichain_node_version`, e.g. `1025000000` for 1.25.0.

## Hotfixes

Fixes land on `develop` first, then get cherry-picked downstream, so `develop` never loses a fix. The only exception is a bug that no longer exists on `develop` (see below). Each hotfix bumps the patch version of the release it fixes, CI-only hotfixes included, so the branch and the tag always say what is on it; `develop` never gets patch bumps, so the next promotion PR conflicts on the version line: take the version from the promote branch. For example, a hotfix for 1.21.0 on `testnet`:

```mermaid
%%{init: {'gitGraph': {'mainBranchName': 'develop'}}}%%
gitGraph
    commit id: "chore: release 1.21.0" tag: "1.21.0"
    branch testnet
    commit id: "release 1.21.0 to testnet"
    checkout develop
    commit id: "feat: a"
    commit id: "fix: b"
    checkout testnet
    branch hotfix/1.21.1
    cherry-pick id: "fix: b"
    commit id: "fix: hotfix 1.21.1"
    checkout testnet
    merge hotfix/1.21.1 tag: "1.21.1"
```

### Bug on testnet

For example, `testnet` has 1.21.0:

1. Merge the fix to `develop` as a normal PR.
2. Branch off `testnet` and cherry-pick the fix. `-x` records the original commit in the message, since the cherry-pick gets a new SHA:
   ```sh
   git fetch origin
   git switch -c hotfix/1.21.1 origin/testnet
   git cherry-pick -x <fix-commit>
   ```
3. Bump the version to `1.21.1`, run `cargo check` to update `Cargo.lock`, and commit as `fix: hotfix 1.21.1`.
4. Push the branch and open a PR to `testnet` from the [hotfix template](../.github/PULL_REQUEST_TEMPLATE/hotfix.md):
   ```sh
   gh pr create --base testnet --title "fix: hotfix 1.21.1 to testnet" --body-file .github/PULL_REQUEST_TEMPLATE/hotfix.md
   ```
5. Complete the template and merge it with a merge commit.
6. Tag the merge commit and publish the GitHub release, see [Versioning](#versioning).
7. [Deploy](#deploying), unless the hotfix changes only CI, tests, tooling or docs.

If `mainnet` has the same bug and it cannot wait for the next release day, hotfix it too, as below.

### Bug on mainnet

Same steps against `mainnet`, with the mainnet release's patch version, e.g. 1.20.0 to `1.20.1`.

Then hotfix `testnet` the same way, with its own patch version (e.g. `1.21.1`), unless the release there already contains the fix. Otherwise the next promotion would bring the bug back to `mainnet`.

### When the cherry-pick doesn't apply

- If `develop` has changed the surrounding code, resolve the conflicts on the hotfix branch and point reviewers to the `develop` commit so they can compare.
- If the bug no longer exists on `develop`, write the fix directly on the hotfix branch and say why in the PR description.
