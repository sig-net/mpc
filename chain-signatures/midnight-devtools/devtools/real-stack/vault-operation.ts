import {
  encodeContractKeyLocation,
  hashVerifierKey,
  type PublicDataProvider,
} from "@midnight-ntwrk/midnight-js/types";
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

/** What a `flushQueue` call built by `createUnprovenCallTx` gives its transaction. */
export interface UnprovenFlushCall {
  public: { partitionedTranscript: [PrototypeParameters[4], PrototypeParameters[4]] };
  private: {
    privateTranscriptOutputs: PrototypeParameters[5];
    input: PrototypeParameters[6];
    output: PrototypeParameters[7];
  };
}

/**
 * The transaction of a vault's `flushQueue` call, with its ledger work wholly in the fallible
 * section: midnight-js sections a call before the wallet adds its fee payment, and a
 * guaranteed flush plus that payment can exceed the node's time-to-dismiss cap. Mirrors
 * submitFlush in the vault packages.
 */
export async function flushTransaction(
  publicDataProvider: PublicDataProvider,
  networkId: string,
  vaultAddress: string,
  call: UnprovenFlushCall,
  ttlMs: number,
): Promise<UnprovenTransaction> {
  const [guaranteed, fallible] = call.public.partitionedTranscript;
  const raw = await publicDataProvider.queryContractState(vaultAddress);
  // The ledger's ContractCallPrototype takes only its own ContractOperation.
  const operation = raw?.contractState.deserialize({ v9: ContractState }).operation("flushQueue");
  if (!operation?.verifierKey) throw new Error("flushQueue has no verifier key on chain");
  const prototype = new ContractCallPrototype(
    vaultAddress,
    "flushQueue",
    operation,
    undefined,
    guaranteed ?? fallible,
    call.private.privateTranscriptOutputs,
    call.private.input,
    call.private.output,
    communicationCommitmentRandomness(),
    encodeContractKeyLocation({
      contractAddress: vaultAddress,
      circuitId: "flushQueue",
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
