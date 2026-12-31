import { randomBytes } from "node:crypto";
import { join } from "node:path";
import { ContractState, rawTokenType } from "@midnightntwrk/compact-runtime-v1";
import {
  createCallTxOptions,
  findDeployedContract,
  submitCallTx,
  type FoundContract,
} from "@midnightntwrk/midnight-js/contracts";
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
  ledger,
  pureCircuits,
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
import { diagnostics, poll, TargetChain, type VaultOperation } from "./vault-operation.js";
import { walletCacheEnv } from "./wallet-cache.js";

/**
 * Deploys the Tron vault and a TRC-20 on a TRE chain, then runs a deposit and a withdraw
 * through the MPC and settles each.
 */
export async function runVaultTron(input: TronVaultRunInput): Promise<VaultTronRunResult> {
  const run = new TronVaultRun(input);
  await run.deployAndInitialise();
  return run.run();
}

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
  /** The withdraw recipient's TRC-20 balance around the withdraw. */
  recipient: { address: string; before: number; after: number };
}

type VaultLedger = ReturnType<typeof ledger>;

/** Each action's request map: its ledger field and compiled ledger path. */
const REQUEST_MAPS = {
  deposit: { field: "bidirectionalDepositMap", path: [2, 0] },
  withdraw: { field: "bidirectionalWithdrawMap", path: [2, 2] },
} as const;
type VaultAction = keyof typeof REQUEST_MAPS;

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

/** A request its start circuit sent to the MPC. */
interface SentRequest {
  operation: VaultAction;
  requestId: Uint8Array;
  id: RequestIdHex;
  /** The Tron account the MPC signs the request's transaction with, 21-byte hex. */
  signer: string;
  placement: CallPlacement[];
  /** When the start that notified the request finalised. */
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
    return ledger(state.contractState.deserialize({ v9: ContractState }).data);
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
  // circuits. The deployer wallet only pays for the deploy and receives the fee coins.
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

  // Runs a start circuit, which sends its request to the MPC, and reads where the send's
  // transaction notified it.
  private async start(
    operation: VaultAction,
    signer: Uint8Array,
    submit: () => Promise<Uint8Array>,
  ): Promise<SentRequest> {
    const requestId = await submit();
    const sentAt = Date.now();
    const id = requestIdHex(requestId);
    const placement = this.lastPlacement;
    const phase = placement.some((call) => call.fallibleNotifications.includes(id))
      ? "fallible"
      : placement.some((call) => call.guaranteedNotifications.includes(id))
        ? "guaranteed"
        : "missing";
    diagnostics(`${operation} notified ${id} in the ${phase} transcript`);
    return { operation, requestId, id, signer: bytesToHex(signer), placement, sentAt };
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

  // Executes the sent request's transaction on Tron while a pusher keeps TRE packing blocks,
  // and waits for the MPC's attestation.
  private async settleOnTron(request: SentRequest): Promise<AttestedRequest> {
    return this.tron.withBlocks(async () => this.attest(await this.execute(request)));
  }

  // The run's completes need the attestation recorded as executed, which a stale one never is.
  private async recordAttestation(request: AttestedRequest): Promise<void> {
    await this.vault.callTx.recordAttestation(
      respondBidirectionalEventToCircuitInput(request.event),
    );
    const { attestations } = await this.readLedger();
    if (!attestations.member(request.requestId)) {
      throw new Error(`the vault holds no attestation of the ${request.operation}`);
    }
    const recorded = attestations.lookup(request.requestId).outputKind;
    if (recorded !== OutputKind.executed) {
      throw new Error(
        `the vault recorded the ${request.operation} ${OutputKind[recorded] ?? String(recorded)}`,
      );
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
   * with the vault's own Tron account pays a fresh recipient.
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
    const depositTx = { ...(await this.window()), feeLimit: DEPOSIT_FEE_LIMIT };
    const depositSent = await this.start("deposit", userTron, async () => {
      const started = await this.vault.callTx.startDeposit(depositTx, {
        tokenAddress: token.subarray(1),
        amount: DEPOSIT_AMOUNT,
      });
      return started.private.result;
    });
    const vaultTokenBefore = await tron.balanceOf(token, vaultTron);
    const deposit = await this.settleOnTron(depositSent);
    if ((await tron.balanceOf(token, vaultTron)) - vaultTokenBefore !== DEPOSIT_AMOUNT) {
      throw new Error("the deposit did not move the TRC-20 into the vault's Tron account");
    }
    await this.recordAttestation(deposit);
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
    const withdrawArgs = [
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
    ] as const;
    const withdrawSent = await this.start("withdraw", vaultTron, async () => {
      // The fee coin goes to the fee recipient, so its output needs that recipient's key.
      const started = await submitCallTx(this.providers, {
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
          [...withdrawArgs],
        ),
        privateStateId: TRON_VAULT_PRIVATE_STATE_ID,
      });
      return started.private.result;
    });
    const vaultTokenBeforeWithdraw = await tron.balanceOf(token, vaultTron);
    const withdraw = await this.settleOnTron(withdrawSent);
    const recipientAfter = await tron.balanceOf(token, recipient);
    if (recipientAfter - recipientBefore !== WITHDRAW_AMOUNT * TOKEN_FACTOR) {
      throw new Error(`the withdraw paid ${recipientAfter - recipientBefore}`);
    }
    if (vaultTokenBeforeWithdraw - (await tron.balanceOf(token, vaultTron)) !== WITHDRAW_AMOUNT) {
      throw new Error("the withdraw did not leave the vault's Tron account");
    }

    await this.recordAttestation(withdraw);
    await this.vault.callTx.completeWithdraw(withdraw.requestId, withdraw.output, randomBytes(32));
    // The burn stands: no refund coin is minted back.
    await this.expectBalance(token, DEPOSIT_AMOUNT - WITHDRAW_AMOUNT - WITHDRAW_FEE);
    const settled = await this.readLedger();
    const leftovers = Object.entries({
      requests: settled.requests.size(),
      lastSeen: settled.lastSeen.size(),
      attestations: settled.attestations.size(),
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
      recipient: {
        address: bytesToHex(recipient),
        before: Number(recipientBefore),
        after: Number(recipientAfter),
      },
    };
  }
}
