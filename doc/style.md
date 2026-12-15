# Code Style

How Rust code in this repository is structured and written so it stays readable, predictable, and easy to review.

For repository-specific patterns (crate layout, error types, builders, concurrency, logging, and tests), see [conventions.md](conventions.md).

## Low cognitive load

Code is read and reviewed far more often than it is written. Keep every function easy to scan without holding a large mental stack.

- **Keep nesting shallow (2–3 levels max).** Deeply nested `if`, `match`, and `for` blocks hide the main logic and force readers to track accumulated conditions. Flatten control flow with early returns, `let ... else`, `?`, or a well-named helper.
- **Keep functions short and single-purpose.** Split a function when a block has its own distinct responsibility, accumulates too many local variables, or needs section comments (`// step 1: ...`) to stay clear. Each function should read at a uniform level of abstraction.
- **Name things for what they represent.** Prefer domain names (`pending_votes`, `watchdog_timeout`, `is_caught_up`) over container or generic names (`items`, `data`, `res`). Short names (`i`, `tx`, `rx`, `ctx`) are fine only where the scope is tiny or the abbreviation is standard across the codebase.
- **Avoid needless indirection.** Do not introduce single-implementation traits, wrapper structs, or speculative generics when a concrete type or plain function is clearer. Extract a helper when it removes real duplication or isolates a complex sub-step, not just to move three lines into another function.
- **Do not duplicate logic.** When two branches or functions differ only by a parameter, constant, or type, extract a shared helper or parameterize the difference.

## Happy-path control flow

Put error checks, preconditions, and edge cases at the top and exit early so the primary ("happy") execution path stays at the lowest indentation level.

- **Guard and return early.** Use `if !cond { return ...; }`, `continue`, and `?` instead of wrapping the main body in `else`.
- **Prefer `let ... else`.** Bind the inner value at the outer scope and return or `continue` in the `else` arm rather than nesting inside `if let Some(x) = ...` or `match`.
- **Keep `else` rare after a returning `if`.** If the `if` branch ends with `return`, `break`, or `continue`, drop the `else` and continue at the outer indentation level.

```rust
// bad: main path buried four levels deep
async fn dispatch(rx: &mut Receiver<Option<Event>>, state: &State) -> anyhow::Result<()> {
    if let Some(Some(event)) = rx.recv().await {
        if state.is_ready() {
            match state.validate(&event) {
                Ok(cmd) => {
                    if let Err(err) = state.send(cmd).await {
                        return Err(err);
                    }
                }
                Err(err) => return Err(err.into()),
            }
        }
    }
    Ok(())
}

// good: guards exit early; the happy path stays flat
async fn dispatch(rx: &mut Receiver<Option<Event>>, state: &State) -> anyhow::Result<()> {
    let Some(Some(event)) = rx.recv().await else {
        return Ok(());
    };
    if !state.is_ready() {
        return Ok(());
    }

    let cmd = state.validate(&event)?;
    state.send(cmd).await?;
    Ok(())
}
```

## Idiomatic Rust

- **Make invalid states unrepresentable.** Prefer an `enum` over paired `Option`s or boolean flags, newtypes over bare primitives (`SignId`, `TronAddress`, `Duration`), and typestates when lifecycle phases expose different operations (such as `ProtocolStorage<A, Initializing>` vs. `ProtocolStorage<A, Ready>`).
- **Match exhaustively when variants matter.** Avoid catch-all `_ =>` arms on domain enums (`Chain`, `ChainEvent`, `RegressionOutcome`) so adding a new variant produces a compile error at every site that needs to handle it.
- **Borrow at function boundaries.** Take `&str`, `&[T]`, `&Url`, or `&AccountId` unless the function needs ownership. Do not `.clone()` values just to satisfy the borrow checker when reordering borrows or passing references works cleanly.
- **Keep iterator chains readable.** Standard combinators (`filter_map`, `then_some`, `map_or`, `Entry`, `get_or_insert_with`) are great when concise. When a chain needs nested `?`, async `.await`, or multi-statement closures, write a `for` loop with `continue` and `?` instead.
- **Derive standard traits deliberately.** Derive `Debug`, `Clone`, `Copy`, `PartialEq`, and `Eq` where they make sense, except on secret-bearing types (see [secret-management.md](secret-management.md)).
- **Stay clean under `rustfmt` and Clippy.** Code must pass `just fmt` (or `just fmt-check`) and `just lint` (CI runs with `RUSTFLAGS=-Dwarnings`). Any `#[allow(...)]` or `#[expect(...)]` attribute requires a `reason = "..."` explaining why the lint does not apply, enforced by clippy's `allow_attributes_without_reason` (denied in `[workspace.lints]`). Prefer `#[expect(...)]`: it warns when the lint stops firing, so stale suppressions surface instead of rotting. Use `#[allow(...)]` only where whether the lint fires depends on the feature configuration.

## Comments and documentation

- **Explain *why*, not *what*.** Reserve inline comments for invariants, ordering constraints, non-obvious edge cases, and reasons an alternative was rejected. If code needs a comment just to explain what it does, simplify or rename the code first.
- **Document public items and constants (`///`).** Give public types, traits, functions, non-obvious struct fields, and constants concise doc comments. Constants for timeouts, limits, and capacities state both their unit and why that value was chosen ([node-configuration.md](node-configuration.md)).
- **Justify invariants.** Every `.expect("...")` in production code states why the condition cannot fail at runtime; every `TODO` names what resolves it rather than leaving a bare reminder.
