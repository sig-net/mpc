import { fileURLToPath } from "node:url";
import type { MidnightProviders } from "@midnight-ntwrk/midnight-js/types";
import { makeCompiledContract } from "@sig-net/midnight-contract-deploy";
import { Contract, type Witnesses } from "./managed/tron-vault/contract/index.js";
import type { VaultPrivateState } from "./vault-contract.js";

const tronVaultWitnesses: Witnesses<VaultPrivateState> = {
  callerSecretKey: ({ privateState }): [VaultPrivateState, Uint8Array] => [
    privateState,
    privateState.secretKey,
  ],
  // Compact cannot divide: the circuit checks the quotient it is given.
  unitsOfBase: ({ privateState }, base, factor): [VaultPrivateState, bigint] => [
    privateState,
    base / factor,
  ],
};

export type TronVaultContract = Contract<VaultPrivateState>;
type TronVaultCircuitId = keyof TronVaultContract["provableCircuits"] & string;
type TronVaultPrivateStateId = "rust-real-stack-tron-vault";
export const TRON_VAULT_PRIVATE_STATE_ID: TronVaultPrivateStateId = "rust-real-stack-tron-vault";
export type TronVaultProviders = MidnightProviders<
  TronVaultCircuitId,
  TronVaultPrivateStateId,
  VaultPrivateState
>;

export const tronVaultManagedPath = fileURLToPath(new URL("./managed/tron-vault", import.meta.url));

export const tronVaultCompiledContract = makeCompiledContract<TronVaultContract, VaultPrivateState>(
  "rust-real-stack-tron-vault",
  Contract,
  tronVaultWitnesses,
  tronVaultManagedPath,
);
