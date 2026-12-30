import {
  encodeContractKeyLocation,
  hashVerifierKey,
  type PublicDataProvider,
} from "@midnightntwrk/midnight-js/types";
import {
  communicationCommitmentRandomness,
  ContractCallPrototype,
  ContractState,
  Intent,
  Transaction,
  type UnprovenTransaction,
} from "@midnightntwrk/ledger-v9";
import type { CallPlacement } from "./placement.js";

/** The chain a vault request's transaction executes on. */
export enum TargetChain {
  Ethereum = "ethereum",
  Tron = "tron",
}

/** One request a vault run sent through the MPC and settled. */
export interface VaultOperation {
  operation: string;
  chain: TargetChain;
  requestId: string;
  /** Placement of the transaction whose singleton call notified the request. */
  placement: CallPlacement[];
  /** The executed transaction's hash (EVM) or id (Tron), hex. */
  transaction: string;
  /** The block height the attestation commits to. */
  blockHeight: number;
  /** Serialized output the attestation signs, hex. */
  output: string;
  /** From the notifying send's finalisation to the MPC signature's first read. */
  sendToSignatureMs: number;
  /** From the transaction's broadcast to the verified attestation's first read. */
  broadcastToAttestationMs: number;
}

export const diagnostics = (message: string) => process.stderr.write(`vault: ${message}\n`);

export async function poll<T>(description: string, read: () => Promise<T | undefined>): Promise<T> {
  const deadline = Date.now() + 480_000;
  while (Date.now() < deadline) {
    const value = await read();
    if (value !== undefined) return value;
    await new Promise((resolve) => setTimeout(resolve, 2_000));
  }
  throw new Error(`timed out waiting for ${description}`);
}

type PrototypeParameters = ConstructorParameters<typeof ContractCallPrototype>;

/** What a call built by `createUnprovenCallTx` gives its transaction. */
export interface UnprovenVaultCall {
  public: { partitionedTranscript: [PrototypeParameters[4], PrototypeParameters[4]] };
  private: {
    privateTranscriptOutputs: PrototypeParameters[5];
    input: PrototypeParameters[6];
    output: PrototypeParameters[7];
  };
}

/**
 * The transaction of a vault's `circuitId` call, with its ledger work wholly in the fallible
 * section, so a call that fails when applied leaves the guaranteed section of the transaction it
 * is merged into committed.
 */
export async function fallibleCallTransaction(
  publicDataProvider: PublicDataProvider,
  networkId: string,
  vaultAddress: string,
  circuitId: string,
  call: UnprovenVaultCall,
  ttlMs: number,
): Promise<UnprovenTransaction> {
  const [guaranteed, fallible] = call.public.partitionedTranscript;
  if (guaranteed && fallible) {
    throw new Error(`${circuitId} has both a guaranteed and a fallible transcript`);
  }
  const raw = await publicDataProvider.queryContractState(vaultAddress);
  // The ledger's ContractCallPrototype takes only its own ContractOperation.
  const operation = raw?.contractState.deserialize({ v9: ContractState }).operation(circuitId);
  if (!operation?.verifierKey) throw new Error(`${circuitId} has no verifier key on chain`);
  const prototype = new ContractCallPrototype(
    vaultAddress,
    circuitId,
    operation,
    undefined,
    guaranteed ?? fallible,
    call.private.privateTranscriptOutputs,
    call.private.input,
    call.private.output,
    communicationCommitmentRandomness(),
    encodeContractKeyLocation({
      contractAddress: vaultAddress,
      circuitId,
      verifierKeyHash: hashVerifierKey(operation.verifierKey),
    }),
  );
  return Transaction.fromPartsRandomized(
    networkId,
    undefined,
    undefined,
    Intent.new(new Date(Date.now() + ttlMs)).addCall(prototype),
  );
}
