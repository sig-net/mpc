# Fixtures

Except where a section says otherwise, the fixtures come from one local `midnight-integration` capture chain at `c171225731f5ca07028fcd6caa6ced853ed139ef`, running `@sig-net/midnight-contract@0.20.0-rc.1`. Its singleton address was `b116cd0482b84922e761278a25d1ee2305fd6d630f0d48954d2af6537f8e214e`, its caller address was `e4ae041a1c3f1538902c6a8f5aedb1e791b66cef7a715114153f3bba44a87eb6`, and all three captured events carry request id `1cd10eb1f4fa5c665084d24a7982b09aa321886dce77d85b5f6feee0687a414b`.

`caller-post-state-156.mn` is the caller's raw `contract-state[v8]` blob at the notify block, with its request index at ledger field 4. `golden-state-caller-156.json` is this crate's native decode of those bytes. The golden is a regression snapshot of our decoder and pinned ledger crates, not independent evidence that the decode is correct; the raw transaction fixtures are the producer evidence for the event names and payloads.

## Capture provenance

`ContractCall` addresses below render the pallet bytes as the ASCII tag `midnight:contract-address[v2]:` followed by the hex-encoded 32-byte address suffix; the suffixes and event order are exact.

| Fixture | Recorded finalized block | Extrinsic | Midnight status and ledger transaction hash | `ContractCall` addresses in event order | Decoded event locator |
|---|---:|---:|---|---|---|
| `notify-tx-156.mn` | `dc5fcc9c954d8e65937cdb3c6904809cde15bfce3f11a2a2ab4b4bb379a59a3e` at 156 | 4 | `TxApplied`, `f3dbadf75d4deab3a944c5493658cf35ee80dbb7cd928777dc528b149ae582d2` | `midnight:contract-address[v2]:e4ae041a1c3f1538902c6a8f5aedb1e791b66cef7a715114153f3bba44a87eb6`, then `midnight:contract-address[v2]:b116cd0482b84922e761278a25d1ee2305fd6d630f0d48954d2af6537f8e214e` | call 1, emission 0, `SignBidirectionalEvent` |
| `respond-tx-161.mn` | `4fcf501af455ebbde39bb70e6d06245a3c581239c47185cefad0f034ce4adc25` at 161 | 4 | `TxApplied`, `9444aa6304257d0ae278531a3c70ee0baa508c197369024fb14463f987b06745` | `midnight:contract-address[v2]:b116cd0482b84922e761278a25d1ee2305fd6d630f0d48954d2af6537f8e214e` | call 0, emission 0, `SignatureRespondedEvent` |
| `respond-bidirectional-tx-181.mn` | `b375f617cf94b19c0f75703dfa943da5dd9c64f97aaa5568517df57d4c8e675f` at 181 | 4 | `TxApplied`, `5291b70cbdfe7a095828a2c6c94cf5b89f7eb2a94e22c2c4953d7706067ef17a` | `midnight:contract-address[v2]:b116cd0482b84922e761278a25d1ee2305fd6d630f0d48954d2af6537f8e214e` | call 0, emission 0, `RespondBidirectionalEvent` |

These files are not inclusion proofs. They pin the transcript and payload half of a future audit. The live reader's proof seed additionally carries the node-reported genesis hash, block number and hash, SCALE header, complete ordered block body, and complete `System::Events` bytes. A later auditor can corroborate those objects against another node, verify the body against the header's extrinsics root, and rerun the transcript decoder without changing the V1 locator. Proving `System::Events` against the header's state root additionally requires a storage read proof, which the V1 seed does not carry.

The indexer was used only as a capture aid to locate the three transaction heights. The production Rust read path does not query or trust the indexer.

## Recapture procedure

1. In `midnight-integration`, install Compact `0.33.0-rc.2`, compile the contracts, start the stack with `docker compose up -d`, and run `yarn test:integration-tests:signet-caller-evm-e2e` to exercise notify, respond, and respond-bidirectional against the 0.20 singleton.
2. Record `MIDNIGHT_SIGNET_CONTRACT_ADDRESS`, `MIDNIGHT_CALLER_CONTRACT_ADDRESS`, and the request id from the e2e output. Use the indexer transaction query only to locate the three block heights; it is not part of the captured data's production read path.
3. Before each capture, confirm through the node's finalized-head RPC that the chosen height is finalized; `capture_block_fixtures` does not enforce this. Then run that ignored test with `MIDNIGHT_NODE_URL`, `MIDNIGHT_CAPTURE_BLOCK`, `MIDNIGHT_CAPTURE_SINGLETON`, and a fresh `MIDNIGHT_CAPTURE_OUT_DIR`. Set `MIDNIGHT_CAPTURE_CALLER` on the notify height so the same run also captures caller state. The tool refuses to replace an existing output and prints the block hash, extrinsic index, status, ledger transaction hash, and ordered `ContractCall` addresses.
4. Rename the three `tx-<height>-<extrinsic-index>.mn` files to the event-specific names in the table. The crate currently has no checked-in golden-generation entry point: add and review an explicit generator around `as_golden_json` before replacing the caller golden. Review every recorded height, hash, address, request id, call index, event kind, payload offset, status, and `ContractCall` row before committing a replacement capture.

## Applied fallible vault captures

The three `fallible-*.mn` fixtures are unchanged proven transaction bytes extracted from extrinsic 4 of a local real-MPC vault suite using `midnight-examples` revision `028c6acd780af40cf8128ddfbffa36744ed9981c`, published Signet packages `0.21.0-rc.9`, ledger WASM `1.0.0-rc.3`, and node runtime `2.0.0-d9729c13`. The singleton is `4daa9701226222a9db302dfb6f347f48c947278a4dc93812a79494f4086a0172`; the vault caller is `ea86c03175c6ad122b76f865946e91ee6d778b9fafa8b35e0a6528e6d7964556`. Each captured node event sequence reports the vault call, singleton call, and `TxApplied` for that extrinsic. These fixtures establish successful fallible-only singleton notifications, not partial-success handling or inclusion-proof verification.

| Fixture | Block hash | Physical segment | Request ID | Ledger transaction hash / SHA-256 of bytes |
|---|---|---:|---|---|
| `fallible-deposit-tx-432.mn` | `e2395173ce6b3d52da2570a675818fa1af31d9df4c4ebe8a5ff5594ed480b945` | 49592 | `ee3385dda706877d30e802a0df57c228310016889104b8fb361c830a58d1e500` | `ba41ac43f2cfa97e32357877b85210a7f2105f4930b60515e19aa9ec00bb0f5d` |
| `fallible-withdraw-tx-458.mn` | `6599956fe7f15db082cae342d790338db4dd9b881e90cebceeaec2c1f2d32526` | 18314 | `2b39323a4680ccb0b379e61e4887375190e2d5e14f8f2c0ac81d7df4ca6ba400` | `c776ab2b5696e61e16e01f1ca53aad654a0e1dadd031337f5a6ce68dcf16a9bc` |
| `fallible-supply-tx-368.mn` | `1b0e6b6282cdb4d3a6032173f69af771c502987e400dcd02753f41413636a224` | 10005 | `32aeb17a73a84173bce929c0225a50b2c6ffcc55a97d2c6787204fcc7cba9600` | `03112b9982c9593952e2f14a477fae05f0cfc5b3dac6ae3bf05105ee1f54e910` |

All three events have native call index 1, fallible phase, emission index 0, and kind `SignBidirectionalEvent`. The corresponding vault entrypoints are `startDeposit`, `startWithdraw`, and `startSupply`.

`fallible-block-432-metadata.scale` and `fallible-block-432-events.scale` are the captured node's raw `state_getMetadata` and `System.Events` storage bytes for block 432. They allow the reader tests to decode the actual `TxApplied` association at extrinsic 4. Tests that substitute `TxPartialSuccess` or change the status event's transaction hash use synthetic status records; they do not demonstrate node acceptance of those combinations.

The `Noop(0)` regression test appends a no-op to the captured singleton's fallible transcript and updates the synthetic `TxApplied` hash. It verifies that execution produces the same events and effects, and that the contract proof's public inputs remain unchanged. It runs the VM without the declared gas bound: ledger 9.1.0.1 prices the captured writes below the transcript's declared deletions and refuses `noop 0` as not normalized, so a node no longer accepts either transcript.

The checkpoint regression test inserts `Ckpt` markers before, between and after the captured event instructions, then updates the synthetic `TxApplied` hash. It verifies that the reader recovers the same event and call location. It does not assert that the modified program preserves proof inputs or satisfies the original gas limit.

Both tests exercise the production reader with modified copies of the captured transaction. They do not reseal the intent, pay changed fees or establish node acceptance. The checked-in capture files remain unchanged.

To recapture, run the real vault integration suite, record the node block hash, block body, metadata and `System.Events` at the selected hash, decode `Midnight.send_mn_transaction` using that metadata, and save the argument bytes without reserialization. Confirm the node event status, ledger transaction hash, singleton address, native call ordinal, physical segment and payload against the same capture. These files contain neither GRANDPA finality proofs nor storage read proofs; the captures below do.

## Finality and state proofs

Three captures of the public Preview node, `https://rpc.preview.midnight.network`, taken on 2026-12-22 and 2026-12-23 at runtime `2001100`. The verifier's tests check them as the indexer does. The JSON files hold the RPC answers unchanged, under names of our own.

| Fixture | Content |
|---|---|
| `preview-block-648658.json` | The finalized head `finalizedHead` (`chain_getFinalizedHead`), its `header` and `extrinsics` (`chain_getBlock`), its `finalityProof` (`grandpa_proveFinality`, signed by 5 of the 6 authorities of set 7613), a `stateProof` (`state_getReadProof`) that covers `System.Events` and the `systemEvents` that `state_getStorage` served |
| `preview-set-change-648492.json` | Block 648491, the last but one of set 7612: its `hash`, `header`, a `stateProof` of `Grandpa.Authorities` and `Grandpa.CurrentSetId`, and its `finalityProof`, which is for block 648492 and carries that block's header with the change to set 7613; `nextStateProof` proves the same two entries at block 648492. Both sets have the same six keys, so a change of members is only covered by the synthetic chains in `src/proofs/testing.rs` |
| `preview-runtime-2001100-code-proof.scale` | The trie nodes of `state_getReadProof` for `:code` and `:pending_code` at block 669140, `0xe7efa258f2da2f82fd9e215d63ebac72728b5176332f16ec059869ea78aa02fe`, as a SCALE `Vec<Vec<u8>>`. The test compares the metadata this code gives with the SHA-256 of what `state_getMetadata` served at the same block |

To recapture, call the named methods at one finalized block; for the change of set at the last but one block of a set, whose finality proof is for the block after it, and read `nextStateProof` there. Then update what the tests pin: the block numbers, the set ids and size, the state root, the code's length and version, and the SHA-256 of its metadata.

## Publisher fixtures

`initial-responder-state.mn` is the responder's synthesized initial state, never a chain capture: the empty ledger plus the two verifier keys of the `@sig-net/midnight-responder` package `midnight-devtools` installs, written by its `npm run gen:initial-state`. The native publisher's build tests read it as the deployed contract.

`dust-events-undeployed.json` is every `dustLedgerEvents` item (`id`, `maxId`, `raw`) a local `undeployed` stack served at finalized block `0x03684af0efbb73e8cd0f6f108f037165cacb380c2022d862cf798581d1ea488e`, on `midnightntwrk/midnight-node:2.0.0-rc.4` and `midnightntwrk/indexer-standalone:4.4.0-pre-alpha.16-l91r3-n2r3-bridge-and-events-epics-contract-zswap-16c656df`. The stack's genesis wallet funded and registered the wallet of seed `04` × 32, which then paid three respond fees. The funding wallet's tests replay it.

`dust-events-preview-ledger-8.json` is the first two `dustLedgerEvents` items (`id`, `maxId`, `raw`) the Midnight Preview indexer serves, ids 1 and 30. Ledger 8, which Preview ran before ledger 9, wrote them, with the header `midnight:event[v9]:` at protocol version 1000000; Preview's first ledger-9 event, `midnight:event[v14]:` at protocol version 2001100, has id 2876. The funding wallet's tests use them as events its replay passes over.

