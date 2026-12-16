import { randomBytes } from "node:crypto";
import { join } from "node:path";
import {
  ContractState as RuntimeContractState,
  rawTokenType,
} from "@midnight-ntwrk/compact-runtime";
import {
  createCallTxOptions,
  createUnprovenCallTx,
  findDeployedContract,
  submitCallTx,
  submitTx,
  type FoundContract,
} from "@midnight-ntwrk/midnight-js/contracts";
import { LedgerTransaction, SucceedEntirely } from "@midnight-ntwrk/midnight-js/types";
import type { WalletFacade } from "@midnightntwrk/wallet-sdk-facade";
import {
  deriveAccountKeys,
  withSyncedWalletFacade,
  type AccountKeys,
  type MidnightNodeConfig,
} from "@sig-net/midnight-contract-deploy";
import {
  asciiPadded,
  assembleCalldata,
  broadcastTronTransaction,
  bytesToHex,
  contractAddressFromHex,
  deriveMidnightResponseKey,
  deriveTronAddress,
  deserializeEvmOutput,
  evmTraceOutputFromTronReceipt,
  executedEvmRespondOutput,
  getSolidifiedTronReferenceBlock,
  hexToBytes,
  isEvmContractCall,
  OutputKind,
  requestIdHex,
  respondBidirectionalEventToCircuitInput,
  signBidirectionalEventToUnsignedTronTransaction,
  SIGNET_DEFAULT_KEY_VERSION,
  signetEventSourceFromIndexer,
  SignetRequestResponseReader,
  tronAddressFromEvm,
  TronBroadcastOutcome,
  TronExecutionResult,
  tronReceiptExecutionResult,
  tronRequestTimeWindow,
  type RequestIdHex,
  type RespondBidirectionalEvent,
  type Secp256k1Point,
  type TronAddress,
} from "@sig-net/midnight";
import { recoverAddress, Signature } from "ethers";
import {
  FlushChannel,
  ledger,
  pureCircuits,
  type FlushSlot,
  type TokenFees,
  type TxWindow,
} from "./managed/tron-vault/contract/index.js";
import type { CallPlacement } from "./placement.js";
import { TronChain } from "./tron-chain.js";
import {
  TRON_VAULT_PRIVATE_STATE_ID,
  tronVaultCompiledContract,
  tronVaultManagedPath,
  type TronVaultContract,
  type TronVaultProviders,
} from "./tron-vault-contract.js";
import { buildVaultProviders } from "./vault-contract.js";
import { deployVault } from "./vault-deploy.js";
import {
  diagnostics,
  flushTransaction,
  poll,
  TargetChain,
  type VaultOperation,
} from "./vault-operation.js";
import { walletCacheEnv } from "./wallet-cache.js";

type VaultLedger = ReturnType<typeof ledger>;

/** Each action's request map: its ledger field and compiled ledger path. */
const REQUEST_MAPS = {
  deposit: { field: "bidirectionalDepositMap", path: [2, 0] },
  withdraw: { field: "bidirectionalWithdrawMap", path: [2, 2] },
} as const;
type VaultAction = keyof typeof REQUEST_MAPS;

const FLUSH_WIDTH = 10;
const FLUSH_TTL_MS = 5 * 60_000;
const DEPOSIT_AMOUNT = 300_000n;
const WITHDRAW_AMOUNT = 100_000n;
const WITHDRAW_FEE = 1_000n;
// One coin unit is one base unit of the run's TRC-20.
const TOKEN_FACTOR = 1n;
const NO_FEES: TokenFees = { withdraw: 0n, swap: 0n, supply: 0n, redeem: 0n };
// What the user's Tron account may burn for its deposit transfer. The vault's account burns
// up to the vault's own withdraw fee limit. TRE prices energy, so both accounts hold TRX.
const DEPOSIT_FEE_LIMIT = 100_000_000n;
const ACCOUNT_TRX = 2_000_000_000n;
const WINDOW_MS = 3_600_000n;

export interface TronVaultRunInput {
  config: MidnightNodeConfig;
  artifactDir: string;
  centralAddress: string;
  responderAddress: string;
  mpcPublicKey: string;
  deployerSeed: string;
  userSeed: string;
  userFacade: WalletFacade;
  tronRpcUrl: string;
  tronFunderKey: string;
  /** The TRC-20 artifact the run deploys: `name`, `abi` and creation `bytecode`. */
  tronTokenArtifact: string;
}

/** The outcome of {@link runVaultTron}. */
export interface VaultTronRunResult {
  vaultAddress: string;
  /** The deployed TRC-20, 21-byte hex. */
  tronToken: string;
  operations: VaultOperation[];
  /** The vault's last-seen Tron height before and after the withdraw's attestation is flushed. */
  lastSeen: { before: number; after: number };
  /** The refusal of the withdraw's request offered to `completeDeposit`. */
  wrongActionRefusal: string;
  /** The withdraw recipient's TRC-20 balance around the withdraw. */
  recipient: { address: string; before: number; after: number };
}

/** A request its start circuit queued. */
interface StartedRequest {
  operation: VaultAction;
  requestId: Uint8Array;
  /** The Tron account the MPC signs the request's transaction with, 21-byte hex. */
  signer: string;
}

interface SentRequest extends StartedRequest {
  id: RequestIdHex;
  placement: CallPlacement[];
  /** When the send that notified the request finalised. */
  sentAt: number;
}

/** A request whose transaction executed, with the output the MPC must attest. */
interface ExecutedRequest extends SentRequest {
  transaction: string;
  blockHeight: number;
  output: Uint8Array;
  signedAt: number;
  broadcastAt: number;
}

interface AttestedRequest extends ExecutedRequest {
  event: RespondBidirectionalEvent;
}

// Attestation slots first, so the request slots behind them record those heights as
// their lastSeen, then empty slots to the width.
function flushSlots(
  requestIds: readonly Uint8Array[],
  attestationIds: readonly Uint8Array[],
): FlushSlot[] {
  const count = requestIds.length + attestationIds.length;
  if (count > FLUSH_WIDTH) throw new Error(`a flush takes at most ${String(FLUSH_WIDTH)} items`);
  return [
    ...attestationIds.map((requestId) => ({ channel: FlushChannel.attestation, requestId })),
    ...requestIds.map((requestId) => ({ channel: FlushChannel.request, requestId })),
    ...Array.from({ length: FLUSH_WIDTH - count }, () => ({
      channel: FlushChannel.empty,
      requestId: new Uint8Array(32),
    })),
  ];
}

// The error a call the vault must refuse fails with.
async function refusal(attempt: () => Promise<unknown>): Promise<string> {
  try {
    await attempt();
  } catch (error) {
    return error instanceof Error ? error.message : String(error);
  }
  throw new Error("the vault accepted a call it must refuse");
}

class TronVaultRun {
  private lastPlacement: CallPlacement[] = [];
  private readonly operations: VaultOperation[] = [];
  private readonly tron: TronChain;
  private readonly userSecret: Uint8Array;
  private providers!: TronVaultProviders;
  private vault!: FoundContract<TronVaultContract>;
  private vaultAddress!: string;
  private responseKey!: Secp256k1Point;
  private vaultTron!: TronAddress;
  private userTron!: TronAddress;

  constructor(private readonly input: TronVaultRunInput) {
    this.tron = new TronChain(input.tronRpcUrl, input.tronFunderKey);
    this.userSecret = hexToBytes(input.userSeed);
  }

  private async readLedger(): Promise<VaultLedger> {
    const state = await this.providers.publicDataProvider.queryContractState(this.vaultAddress);
    if (!state) throw new Error(`no vault state at ${this.vaultAddress}`);
    return ledger(state.contractState.deserialize({ v9: RuntimeContractState }).data);
  }

  // The colour of the vault coins of the 21-byte `token`, as its listing stores it.
  private async tokenType(token: Uint8Array): Promise<string> {
    const listing = (await this.readLedger()).allowedTokens.lookup(token.subarray(1));
    return rawTokenType(listing.colour, this.vaultAddress);
  }

  // Minted coins reach the wallet once it syncs the settling block.
  private async expectBalance(token: Uint8Array, expected: bigint): Promise<void> {
    const tokenType = await this.tokenType(token);
    await poll(`shielded balance ${expected} of ${bytesToHex(token)}`, async () => {
      const state = await this.input.userFacade.waitForSyncedState();
      return (state.shielded.balances[tokenType] ?? 0n) === expected ? true : undefined;
    });
  }

  private reader(action: VaultAction): SignetRequestResponseReader {
    return new SignetRequestResponseReader({
      requesterContractAddress: this.vaultAddress,
      requesterRequestsPath: REQUEST_MAPS[action].path,
      responderContractAddress: this.input.responderAddress,
      publicDataProvider: this.providers.publicDataProvider,
      eventSource: signetEventSourceFromIndexer({ queryUrl: this.input.config.indexerUrl }),
    });
  }

  private providersFor(
    facade: WalletFacade,
    keys: AccountKeys,
    database: string,
  ): TronVaultProviders {
    return buildVaultProviders(
      tronVaultManagedPath,
      facade,
      keys,
      this.input.config,
      join(this.input.artifactDir, database),
      (placement) => {
        this.lastPlacement = placement;
      },
    );
  }

  // The user's secret is also the vault's deployer identity, which gates the configuration
  // circuits; the deployer wallet only pays for the deploy and receives the fee coins.
  async deployAndInitialise(): Promise<void> {
    const { config, mpcPublicKey } = this.input;
    const deployerKeys = deriveAccountKeys(this.input.deployerSeed, config.networkId);
    const deployerEnv = walletCacheEnv(this.input.artifactDir, "deployer", this.input.deployerSeed);
    await withSyncedWalletFacade(deployerKeys, config, "deployer", deployerEnv, async (facade) => {
      const providers = this.providersFor(facade, deployerKeys, "tron-vault-deployer.leveldb");
      diagnostics("deploying the Tron vault");
      this.vaultAddress = await deployVault(
        { compiledContract: tronVaultCompiledContract, managedPath: tronVaultManagedPath },
        facade,
        deployerKeys,
        providers.publicDataProvider,
        config.networkId,
        { secretKey: this.userSecret },
        pureCircuits.deployerCommitment(this.userSecret),
        contractAddressFromHex(this.input.centralAddress),
      );
    });
    this.responseKey = deriveMidnightResponseKey(mpcPublicKey, this.vaultAddress);
    this.vaultTron = deriveTronAddress(
      mpcPublicKey,
      this.vaultAddress,
      bytesToHex(asciiPadded("vault", 32)),
    );
    // A deposit signs under the depositor's commitment in this vault.
    this.userTron = deriveTronAddress(
      mpcPublicKey,
      this.vaultAddress,
      bytesToHex(
        pureCircuits.userCommitment(this.userSecret, contractAddressFromHex(this.vaultAddress)),
      ),
    );
    this.providers = this.providersFor(
      this.input.userFacade,
      deriveAccountKeys(this.input.userSeed, config.networkId),
      "tron-vault-user.leveldb",
    );
    this.vault = await findDeployedContract(this.providers, {
      contractAddress: this.vaultAddress,
      compiledContract: tronVaultCompiledContract,
      privateStateId: TRON_VAULT_PRIVATE_STATE_ID,
      initialPrivateState: { secretKey: this.userSecret },
    });
    diagnostics("initialising the Tron vault");
    const feeRecipient = deployerKeys.shieldedSecretKeys;
    await this.vault.callTx.initialise(
      this.vaultTron.bytes.subarray(1),
      this.responseKey,
      SIGNET_DEFAULT_KEY_VERSION,
      await this.tron.solidifiedHeight(),
      // No TRC-20 of the run reports success as false.
      new Uint8Array(20),
      { bytes: hexToBytes(feeRecipient.coinPublicKey) },
      hexToBytes(feeRecipient.encryptionPublicKey),
    );
    const configured = await this.readLedger();
    if (
      !configured.initialised ||
      configured.mpcKeyVersion !== SIGNET_DEFAULT_KEY_VERSION ||
      bytesToHex(configured.vaultTronAddress) !== bytesToHex(this.vaultTron.bytes.subarray(1))
    ) {
      throw new Error("the Tron vault did not initialise");
    }
  }

  // The flush's ledger work goes wholly in the fallible section (see flushTransaction).
  private async flush(
    requestIds: readonly Uint8Array[],
    attestationIds: readonly Uint8Array[],
  ): Promise<void> {
    const call = await createUnprovenCallTx(this.providers, {
      ...createCallTxOptions(
        tronVaultCompiledContract,
        "flushQueue",
        this.vaultAddress,
        TRON_VAULT_PRIVATE_STATE_ID,
        undefined,
        [flushSlots(requestIds, attestationIds)],
      ),
      privateStateId: TRON_VAULT_PRIVATE_STATE_ID,
    });
    const unprovenTx = await flushTransaction(
      this.providers.publicDataProvider,
      this.input.config.networkId,
      this.vaultAddress,
      call,
      FLUSH_TTL_MS,
    );
    const finalized = await submitTx(this.providers, {
      unprovenTx: LedgerTransaction.seal("v9", "Unproven", unprovenTx),
      circuitId: "flushQueue",
    });
    if (finalized.status !== SucceedEntirely) {
      throw new Error(`the flush finalized as ${finalized.status}`);
    }
  }

  // Flushes the started request into the output buffer, then sends it.
  private async flushAndSend(request: StartedRequest): Promise<SentRequest> {
    await this.flush([request.requestId], []);
    if (!(await this.readLedger()).outputRequestBuffer.member(request.requestId)) {
      throw new Error(`the flush did not move the ${request.operation}`);
    }
    if (request.operation === "deposit") {
      await this.vault.callTx.sendDeposit(request.requestId);
    } else {
      await this.vault.callTx.sendWithdraw(request.requestId);
    }
    const sentAt = Date.now();
    const id = requestIdHex(request.requestId);
    const placement = this.lastPlacement;
    const phase = placement.some((call) => call.fallibleNotifications.includes(id))
      ? "fallible"
      : placement.some((call) => call.guaranteedNotifications.includes(id))
        ? "guaranteed"
        : "missing";
    diagnostics(`${request.operation} notified ${id} in the ${phase} transcript`);
    return { ...request, id, placement, sentAt };
  }

  // Waits for the MPC signature of the request, checks it recovers to the request's derived
  // owner, broadcasts the transaction and rebuilds the output the MPC attests from its
  // solidified receipt.
  private async execute(request: SentRequest): Promise<ExecutedRequest> {
    const reader = this.reader(request.operation);
    const record = await reader.getTronTriggerSmartContractSignatureRequest(request.id);
    const unsigned = signBidirectionalEventToUnsignedTronTransaction(
      record,
      this.input.mpcPublicKey,
    );
    if (bytesToHex(unsigned.owner.bytes) !== request.signer) {
      throw new Error(`the ${request.operation} is owned by ${unsigned.owner.base58}`);
    }
    const signedTransaction = await poll(`${request.operation} signature`, () =>
      reader.getSignedTronTransaction(request.id, this.input.mpcPublicKey),
    );
    const signedAt = Date.now();
    // The signed protobuf ends with the one 65-byte [r || s || v] signature.
    const signature = signedTransaction.subarray(signedTransaction.length - 65);
    const v = signature.at(64);
    if (v === undefined) throw new Error(`the ${request.operation}'s transaction is too short`);
    const recovered = recoverAddress(
      unsigned.txId,
      Signature.from({
        r: `0x${bytesToHex(signature.subarray(0, 32))}`,
        s: `0x${bytesToHex(signature.subarray(32, 64))}`,
        yParity: (v >= 27 ? v - 27 : v) === 0 ? 0 : 1,
      }),
    );
    if (bytesToHex(tronAddressFromEvm(recovered)) !== request.signer) {
      throw new Error(`the ${request.operation}'s signature recovers to ${recovered}`);
    }
    const broadcastAt = Date.now();
    const outcome = await broadcastTronTransaction(this.tron.rpcUrl, signedTransaction);
    diagnostics(
      `${request.operation} broadcast ${bytesToHex(unsigned.txId)}: ${TronBroadcastOutcome[outcome]}`,
    );
    const receipt = await this.tron.receipt(unsigned.txId);
    if (tronReceiptExecutionResult(receipt) !== TronExecutionResult.Succeeded) {
      throw new Error(`the ${request.operation} ran ${String(receipt.receiptResult)}`);
    }
    const output = executedEvmRespondOutput(
      record.outputDeserializationSchema,
      isEvmContractCall(assembleCalldata(record.txParams.calldata)),
      evmTraceOutputFromTronReceipt(receipt.body),
    );
    const decoded = deserializeEvmOutput(
      pureCircuits.vaultOutputSchema(),
      receipt.contractResult.at(0) ?? new Uint8Array(),
    );
    if (decoded.success !== true) throw new Error(`the ${request.operation} returned false`);
    diagnostics(`${request.operation} executed in Tron block ${receipt.blockNumber}`);
    return {
      ...request,
      transaction: bytesToHex(unsigned.txId),
      blockHeight: Number(receipt.blockNumber),
      output,
      signedAt,
      broadcastAt,
    };
  }

  // Waits for an attestation that verifies against the response key at the executed height.
  private async attest(request: ExecutedRequest): Promise<AttestedRequest> {
    const event = await poll(`${request.operation} attestation`, () =>
      this.reader(request.operation).getVerifiedRespondBidirectionalEvent(
        request.id,
        request.output,
        this.responseKey,
      ),
    );
    const attestedAt = Date.now();
    if (event.outputKind !== OutputKind.executed) {
      throw new Error(`the ${request.operation} attested ${OutputKind[event.outputKind]}`);
    }
    if (event.blockHeight !== BigInt(request.blockHeight)) {
      throw new Error(`the ${request.operation} attested height ${event.blockHeight}`);
    }
    this.operations.push({
      operation: request.operation,
      chain: TargetChain.Tron,
      requestId: request.id,
      placement: request.placement,
      transaction: request.transaction,
      blockHeight: request.blockHeight,
      output: bytesToHex(request.output),
      sendToSignatureMs: request.signedAt - request.sentAt,
      broadcastToAttestationMs: attestedAt - request.broadcastAt,
    });
    return { ...request, event };
  }

  // Sends the started request, executes its transaction on Tron while a pusher keeps TRE
  // packing blocks, and waits for the MPC's attestation.
  private async settleOnTron(request: StartedRequest): Promise<AttestedRequest> {
    const sent = await this.flushAndSend(request);
    return this.tron.withBlocks(async () => this.attest(await this.execute(sent)));
  }

  // Queues the attestation and flushes it, ready for the complete circuit.
  private async queueAndFlush(request: AttestedRequest): Promise<void> {
    await this.vault.callTx.queueAttestation(
      respondBidirectionalEventToCircuitInput(request.event),
    );
    await this.flush([], [request.requestId]);
    if (!(await this.readLedger()).outputAttestationBuffer.member(request.requestId)) {
      throw new Error(`the flush left the ${request.operation}'s attestation queued`);
    }
  }

  // The solidified head cannot be reorganised away, so its TaPoS reference stays valid.
  private async window(): Promise<TxWindow> {
    const reference = await getSolidifiedTronReferenceBlock(this.tron.rpcUrl);
    return {
      refBlockBytes: reference.refBlockBytes,
      refBlockHash: reference.refBlockHash,
      ...tronRequestTimeWindow(reference.timestamp, WINDOW_MS),
    };
  }

  /**
   * A deposit signed with the user's Tron account funds a vault coin, then a withdraw signed
   * with the vault's own Tron account pays a fresh recipient. The withdraw's request is
   * offered to `completeDeposit` before its own complete.
   */
  async run(): Promise<VaultTronRunResult> {
    const { tron } = this;
    const vaultTron = this.vaultTron.bytes;
    const userTron = this.userTron.bytes;

    diagnostics("deploying and allowing the TRC-20, funding the Tron accounts");
    const token = await tron.deploy(this.input.tronTokenArtifact);
    await this.vault.callTx.addAllowedToken(
      token.subarray(1),
      { ...NO_FEES, withdraw: WITHDRAW_FEE },
      TOKEN_FACTOR,
    );
    await tron.sendTrx(userTron, ACCOUNT_TRX);
    await tron.sendTrx(vaultTron, ACCOUNT_TRX);
    await tron.sendToken(token, userTron, DEPOSIT_AMOUNT);

    diagnostics("starting the deposit");
    const depositStarted = await this.vault.callTx.startDeposit(
      { ...(await this.window()), feeLimit: DEPOSIT_FEE_LIMIT },
      { tokenAddress: token.subarray(1), amount: DEPOSIT_AMOUNT },
    );
    const vaultTokenBefore = await tron.balanceOf(token, vaultTron);
    const deposit = await this.settleOnTron({
      operation: "deposit",
      requestId: depositStarted.private.result,
      signer: bytesToHex(userTron),
    });
    if ((await tron.balanceOf(token, vaultTron)) - vaultTokenBefore !== DEPOSIT_AMOUNT) {
      throw new Error("the deposit did not move the TRC-20 into the vault's Tron account");
    }
    await this.queueAndFlush(deposit);
    const noRecipient = {
      is_some: false,
      value: {
        is_left: true,
        left: { bytes: new Uint8Array(32) },
        right: { bytes: new Uint8Array(32) },
      },
    };
    await this.vault.callTx.completeDeposit(
      deposit.requestId,
      deposit.output,
      randomBytes(32),
      noRecipient,
    );
    await this.expectBalance(token, DEPOSIT_AMOUNT);

    diagnostics("starting the withdraw");
    const recipient = tronAddressFromEvm(randomBytes(20));
    const recipientBefore = await tron.balanceOf(token, recipient);
    await this.input.userFacade.waitForSyncedState();
    const configured = await this.readLedger();
    // The fee coin goes to the fee recipient, so its output needs that recipient's key.
    const withdrawStarted = await submitCallTx(this.providers, {
      ...createCallTxOptions(
        tronVaultCompiledContract,
        "startWithdraw",
        this.vaultAddress,
        TRON_VAULT_PRIVATE_STATE_ID,
        new Map([
          [
            bytesToHex(configured.feeRecipientCoinPublicKey.bytes),
            bytesToHex(configured.feeRecipientEncryptionPublicKey),
          ],
        ]),
        [
          {
            tokenAddress: token.subarray(1),
            amount: WITHDRAW_AMOUNT,
            destAddress: recipient.subarray(1),
          },
          await this.window(),
          {
            nonce: randomBytes(32),
            color: hexToBytes(await this.tokenType(token)),
            value: WITHDRAW_AMOUNT + WITHDRAW_FEE,
          },
        ],
      ),
      privateStateId: TRON_VAULT_PRIVATE_STATE_ID,
    });
    const vaultTokenBeforeWithdraw = await tron.balanceOf(token, vaultTron);
    const withdraw = await this.settleOnTron({
      operation: "withdraw",
      requestId: withdrawStarted.private.result,
      signer: bytesToHex(vaultTron),
    });
    const recipientAfter = await tron.balanceOf(token, recipient);
    if (recipientAfter - recipientBefore !== WITHDRAW_AMOUNT * TOKEN_FACTOR) {
      throw new Error(`the withdraw paid ${recipientAfter - recipientBefore}`);
    }
    if (vaultTokenBeforeWithdraw - (await tron.balanceOf(token, vaultTron)) !== WITHDRAW_AMOUNT) {
      throw new Error("the withdraw did not leave the vault's Tron account");
    }

    // The flush folds the attested height into the vault's last-seen height.
    const before = Number((await this.readLedger()).lastSeen);
    if (withdraw.blockHeight <= before) {
      throw new Error(`the withdraw attested ${withdraw.blockHeight}, not above ${before}`);
    }
    await this.queueAndFlush(withdraw);
    const after = Number((await this.readLedger()).lastSeen);
    if (after !== withdraw.blockHeight) {
      throw new Error(`the flush moved the last-seen height from ${before} to ${after}`);
    }

    diagnostics("offering the withdraw's request to completeDeposit");
    const wrongActionRefusal = await refusal(() =>
      this.vault.callTx.completeDeposit(
        withdraw.requestId,
        withdraw.output,
        randomBytes(32),
        noRecipient,
      ),
    );
    diagnostics(`refused: ${wrongActionRefusal}`);

    await this.vault.callTx.completeWithdraw(withdraw.requestId, withdraw.output, randomBytes(32));
    // The burn stands: no refund coin is minted back.
    await this.expectBalance(token, DEPOSIT_AMOUNT - WITHDRAW_AMOUNT - WITHDRAW_FEE);
    const settled = await this.readLedger();
    const leftovers = Object.entries({
      inputRequestBuffer: settled.inputRequestBuffer.size(),
      outputRequestBuffer: settled.outputRequestBuffer.size(),
      inputAttestationBuffer: settled.inputAttestationBuffer.size(),
      outputAttestationBuffer: settled.outputAttestationBuffer.size(),
      depositSettleViews: settled.depositSettleViews.size(),
      withdrawSettleViews: settled.withdrawSettleViews.size(),
      ...Object.fromEntries(
        Object.values(REQUEST_MAPS).map(({ field }) => [field, settled[field].size()]),
      ),
    }).filter(([, size]) => size !== 0n);
    if (leftovers.length > 0) {
      throw new Error(
        `the vault kept ${JSON.stringify(leftovers, (_, v: unknown) => (typeof v === "bigint" ? String(v) : v))}`,
      );
    }

    return {
      vaultAddress: this.vaultAddress,
      tronToken: bytesToHex(token),
      operations: this.operations,
      lastSeen: { before, after },
      wrongActionRefusal,
      recipient: {
        address: bytesToHex(recipient),
        before: Number(recipientBefore),
        after: Number(recipientAfter),
      },
    };
  }
}

/**
 * Deploys the Tron vault and a TRC-20 on a TRE chain, then runs a deposit and a withdraw
 * through the MPC and settles each.
 */
export async function runVaultTron(input: TronVaultRunInput): Promise<VaultTronRunResult> {
  const run = new TronVaultRun(input);
  await run.deployAndInitialise();
  return run.run();
}
