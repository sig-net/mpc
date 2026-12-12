# MPC fixture inputs (throwaway test vectors)

`3_nodes_2_threshold.json` and `5_nodes_4_threshold.json` are pregenerated
inputs for the in-process fixture tests that load them via `include_str!` in
`input.rs`. They contain **throwaway test vectors only**:

- private key shares and the matching public key,
- triples (shares of `a`, `b`, `c` plus their public commitments),
- presignatures and signature shares (where present).

Every value was generated for these tests alone. Nothing here protects real
funds, a deployed network, a CI credential or any production key material.
The fixtures are deliberately checked in so tests are deterministic and need
no setup; they are never loaded by `mpc-node` outside the test harness.

Because these are key-looking hex strings in committed files, treat them as
fixtures, not examples to copy into configs or deployments. If a future version
of the gitleaks default rules flags these two files, add an allowlist entry
scoped to exactly these paths in the root `.gitleaks.toml` — never a wildcard
over `integration-tests/` or production code — and keep this note in sync.

## Other throwaway values in tests

The same rule applies to the hardcoded values in redaction/golden unit tests
(e.g. the debug-redaction tests in `chain-signatures/keys/src/hpke.rs`,
`chain-signatures/chain-ethereum/src/config.rs` and
`chain-signatures/chain-tron/src/config.rs`, the golden-value tests in
`integration-tests/src/actions/mod.rs` and
`chain-signatures/node/src/sign_bidirectional/eth_tx.rs`, and the fake leak
string in `integration-tests/src/log_tripwire.rs`). They exist only to assert
that secret material is never printed, or that a known signature is
reproduced. The `.gitleaks.toml` allowlist entries for them match the exact
test value and file; adding a new value elsewhere will still fail the scan.
