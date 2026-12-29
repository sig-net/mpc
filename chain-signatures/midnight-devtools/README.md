# Midnight devtools

TypeScript test tooling for the MPC node's Midnight integration. Nothing here ships in the node image: the node builds, proves and posts its responses in Rust ([doc/midnight-publisher.md](../../doc/midnight-publisher.md)).

## What it holds

- `devtools/real-stack/driver.ts`: the fixture driver the `integration-tests` Midnight cases spawn. It funds the role wallets from the local genesis wallet (or checks the funded wallets it is given on a deployed network), deploys the singleton, the responder and the Compact caller contracts, submits requests as a client would, and reads the responses from the responder.
- `devtools/real-stack/generate-api-parity-vectors.ts`: compiles `api-parity-oracle.compact` against the pinned `@sig-net/midnight` and writes `chain-midnight/fixtures/api-parity-vectors.json`.
- `devtools/generate-midnight-respond-vectors.ts`: writes the `midnight-respond-codec` test vectors.
- `devtools/gen-initial-state.ts`: writes `chain-midnight/fixtures/initial-responder-state.mn`, the responder's initial state with the installed package's verifier keys.
- `devtools/bootstrap-live.ts`: funds a deployer wallet and deploys a fresh responder on a live network.
- `devtools/real-stack/vault.ts` and `tron-vault.ts`, with their `vault-*.ts` and `tron-*.ts` helpers: drive `erc20-vault.compact` and `tron-vault.compact`, unmodified copies of the vaults of sig-net/midnight-examples, with the real MPC. Each request is started and sent (by its start, or by the ERC20 vault's send circuit of that action), executed on the target chain, recorded on the vault with `recordAttestation`, and completed with the output the driver rebuilds from the EVM or Tron return data with `executedEvmRespondOutput`, which the vault proves equal in length and hash to the output the MPC attested. `vault.ts` also drives the ERC20 vault's partially successful deposit (`runVaultPartialSend`).
- `devtools/real-stack/provenance.json`: the vaults' source commit, `575d83b95e937c718b06906650b1b3f87b4e4f07`, the compiler they are compiled with, `0.38.0`, the Signet library they were written against, `@sig-net/midnight@0.28.0-rc.3`, and each file's SHA-256. Here they are compiled against the pinned `@sig-net/midnight`, like the caller.
- `devtools/real-stack/fallible.ts` and `adversarial.ts`: build the transactions that place singleton notifications in guaranteed and fallible transcripts, and the partially successful shapes from the partial-success review; `placement.ts` reads where the ledger will run each call.

The installed `@sig-net/midnight-responder` package is also where local runs and the real-stack tests read the responder's proving artifacts from (`node_modules/@sig-net/midnight-responder/dist/managed`).

## Development

Run commands from this directory with Node.js 22.13 or newer. Every Compact compile here names its compiler, `compact compile +0.38.0`, so it runs compactc 0.38.0 whatever the Compact launcher's default compiler is.

```sh
npm ci
npm run format:check
npm run lint
npm run typecheck
```

`npm run compile:real-stack-caller` compiles the real-stack caller and the API parity oracle, `npm run compile:real-stack-vault` the ERC20 vault and `npm run compile:real-stack-tron-vault` the Tron vault; run all three before `npm run typecheck:real-stack`. `npm run gen:api-parity-vectors`, `npm run gen:midnight-respond-vectors` and `npm run gen:initial-state` regenerate the fixtures above.
