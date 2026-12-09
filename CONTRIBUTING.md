# Contributing

## Pull requests

- Branch off `develop` and open the PR against `develop`. How it reaches testnet and mainnet is in [Releasing](doc/releasing.md).
- PR titles follow [Conventional Commits](https://www.conventionalcommits.org/) (`feat`, `fix`, `chore`, `docs`, `refactor`, `perf`, `test`, `build`, `ci`, `revert`, `style`), with `!` before the colon if the PR has a breaking change. The title becomes the squash commit message.
- Fill in the [PR template](.github/pull_request_template.md). CI checks the **Breaking changes** section against the title and that the **Design** section has no placeholder left. Non-trivial changes start with a design doc under [`doc/`](doc/), and the PR updates it if the design changes.
- Large new features or behavior changes go behind a cargo feature of the node crate named `unstable-<name>`, off by default, until they are ready. Each unstable feature has its own flag so they can be enabled independently. Stabilizing means removing the flag.
- A PR that adds or updates a dependency, a tool, an action or an image follows the [dependency policy](doc/dependencies.md).

## Code

- Follow [code style](doc/style.md) for readability, shallow nesting, early returns, and idiomatic Rust.
- Follow [codebase conventions](doc/conventions.md) for crate layout, error handling, builders, concurrency, observability, and testing.
- Run `just ci` (with `RUSTFLAGS=-Dwarnings` to match CI) before opening a PR.

## Documentation

These rules apply to the pages under [`doc/`](doc/).

- Constants, types and states appear as in the code, in backticks (`MAX_OUTBOX_PAYLOAD_LIMIT`, `ReservedKind::Using`), not paraphrased.
- What is not implemented is marked: design options sit under a heading that says so, and a gap says what the code does today.
- Docs don't link GitHub issues or PRs: a doc describes the system as it is, and links go stale. The issue links to the doc section it changes instead.
- Don't copy lists the code already produces. Flags, env vars and metrics are in `--help` and `/metrics`; the doc says where to look and explains only what that output does not (sources, precedence, semantics).
- Diagrams are Mermaid, not generated images.
- A term is defined once, in the doc that introduces it, and other pages link to that definition. The [glossary](doc/glossary.md) collects all terms.
- A property is stated once, in the doc of the mechanism that enforces it. Its ID is local to that doc; another doc cites it with the doc's name and a link (checkpoints S1).
- It is good practice for a design doc to mention the alternatives it considered and why they were rejected.

### Structuring a page

There is no fixed template. Pick what suits the page; these docs are good models:

- [checkpoints.md](doc/checkpoints.md) and [bidirectional-calls.md](doc/bidirectional-calls.md) for a new mechanism or anything with a safety argument: entities and vocabulary, interfaces, assumptions, properties, the design, why the properties hold, limits.
- [posit-state-machine.md](doc/posit-state-machine.md) for existing code that is a state machine: Mermaid diagrams state by state, then invariants.

What helps:

- A TL;DR and a short map of the sections for a long page.
- An opening that names the code the page describes and says whether it describes the implementation or a design.
- Assumptions before the properties that rest on them.
