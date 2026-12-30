import { randomBytes } from "node:crypto";
import { join } from "node:path";
import {
  ContractState as RuntimeContractState,
  rawTokenType,
} from "@midnightntwrk/compact-runtime-v1";
import {
  createUnprovenCallTx,
  findDeployedContract,
  type CallTxOptionsWithPrivateStateId,
  type FoundContract,
} from "@midnightntwrk/midnight-js/contracts";
import { LedgerTransaction } from "@midnightntwrk/midnight-js/types";
import { Transaction, type UnprovenTransaction } from "@midnightntwrk/ledger-v9";
import type { WalletFacade } from "@midnightntwrk/wallet-sdk-facade";
import {
  deriveAccountKeys,
  withSyncedWalletFacade,
  type AccountKeys,
  type MidnightNodeConfig,
} from "@sig-net/midnight-contract-deploy";
import {
  asciiPadded,
  bytesToHex,
  contractAddressFromHex,
  deriveEvmAddress,
  deriveMidnightResponseKey,
  deserializeEvmOutput,
  EvmTraceOutputKind,
  executedEvmRespondOutput,
  hexToBytes,
  OutputKind,
  requestIdHex,
  SIGNET_DEFAULT_KEY_VERSION,
  respondBidirectionalEventToCircuitInput,
  signetEventSourceFromIndexer,
  SignetRequestResponseReader,
  type RequestIdHex,
  type RespondBidirectionalEvent,
  type Secp256k1Point,
} from "@sig-net/midnight";
import { JsonRpcProvider } from "ethers";
import {
  Action,
  ledger,
  pureCircuits,
  type GasParams,
  type TokenFees,
} from "./managed/erc20-vault/contract/index.js";
import { placementOf, type CallPlacement } from "./placement.js";
import {
  buildVaultProviders,
  VAULT_PRIVATE_STATE_ID,
  vaultCompiledContract,
  vaultManagedPath,
  type VaultContract,
  type VaultProviders,
} from "./vault-contract.js";
import { deployVault } from "./vault-deploy.js";
import { VaultEvm, type VaultTargets } from "./vault-evm.js";
import {
  diagnostics,
  fallibleCallTransaction,
  poll,
  TargetChain,
  type VaultOperation,
} from "./vault-operation.js";
import { walletCacheEnv } from "./wallet-cache.js";

/** Deploys the vault against local EVM targets and runs every request kind it sends. */
export async function runVault(input: VaultRunInput): Promise<VaultRunResult> {
  const run = new VaultRun(input);
  try {
    await run.deployAndInitialise();
    return await run.run();
  } finally {
    run.close();
  }
}

/** Deploys the vault, then runs CertiK SNA-07's shape on it, a partially successful deposit. */
export async function runVaultPartialSend(input: VaultRunInput): Promise<VaultPartialSendResult> {
  const run = new VaultRun(input);
  try {
    await run.deployAndInitialise();
    return await run.partialSend();
  } finally {
    run.close();
  }
}

export interface VaultRunInput {
  config: MidnightNodeConfig;
  artifactDir: string;
  centralAddress: string;
  responderAddress: string;
  mpcPublicKey: string;
  evmRpcUrl: string;
  evmFunderKey: string;
  deployerSeed: string;
  userSeed: string;
  userFacade: WalletFacade;
}

/** The outcome of {@link runVaultPartialSend}. */
export interface VaultPartialSendResult {
  vaultAddress: string;
  requestId: string;
  status: string;
  /** The indexer's per-segment results, `transactionResult.segments`. */
  segments: [number, string][];
  blockHeight: number;
  txHash: string;
  placement: CallPlacement[];
  /** Whether the vault's deposit map holds the request after the transaction. */
  committed: boolean;
  /** Whether the same `startDeposit` again fails with "Request already sent". */
  retryRejected: boolean;
  retryError?: string;
}

export interface VaultRunResult {
  vaultAddress: string;
  targets: VaultTargets;
  operations: VaultOperation[];
}

type VaultHandle = FoundContract<VaultContract>;
type VaultCircuitId = keyof VaultContract["provableCircuits"] & string;
type VaultCircuitArgs<K extends VaultCircuitId> =
  Parameters<VaultContract["provableCircuits"][K]> extends [unknown, ...infer Args] ? Args : never;
type VaultLedger = ReturnType<typeof ledger>;

/** Each action's request map: its ledger field and compiled ledger path. */
const REQUEST_MAPS = {
  [Action.approve]: { field: "bidirectionalApproveMap", path: [2, 3] },
  [Action.deposit]: { field: "bidirectionalDepositMap", path: [2, 5] },
  [Action.withdraw]: { field: "bidirectionalWithdrawMap", path: [2, 7] },
  [Action.swap]: { field: "bidirectionalSwapMap", path: [2, 9] },
  [Action.supply]: { field: "bidirectionalSupplyMap", path: [2, 11] },
  [Action.redeem]: { field: "bidirectionalRedeemMap", path: [2, 13] },
} as const;
type VaultAction = keyof typeof REQUEST_MAPS;
/** The actions whose request is started under an input index and sent by a separate circuit. */
type IndexedAction = Exclude<VaultAction, Action.deposit>;

// The stale call's intent must outlive the proving of the transaction it rides in.
const STALE_CALL_TTL_MS = 30 * 60_000;
const CHAIN_ID = 31337n;
const DEPOSIT_GAS: GasParams = {
  gasLimit: 100_000n,
  maxFeePerGas: 30_000_000_000n,
  maxPriorityFeePerGas: 1_000_000_000n,
};
const SWAP_FEE = 500n;
const WITHDRAW_AMOUNT = 100_000n;
const SWAP_AMOUNT_OUT = 1_000_000n;
const SWAP_AMOUNT_IN_MAXIMUM = 1_650_000n;
const SUPPLY_AMOUNT = 1_000_000n;
const DEPOSIT_AMOUNT = WITHDRAW_AMOUNT + SWAP_AMOUNT_IN_MAXIMUM + SUPPLY_AMOUNT;
// Donated to the wrapper before the redeem, so the redeemed assets exceed the shares.
const REDEEM_YIELD = 50_000n;
const NO_FEES: TokenFees = { withdraw: 0n, swap: 0n, supply: 0n, redeem: 0n };

/** A request the run starts, before the MPC knows of it. */
interface PlannedRequest {
  operation: string;
  action: VaultAction;
  /** The EVM account the MPC signs the request's transaction with. */
  signer: string;
  outputSchema: Uint8Array;
}

/** A request started under `inIndex` for its send circuit. */
interface IndexedRequest extends PlannedRequest {
  action: IndexedAction;
  inIndex: bigint;
}

interface SentRequest extends PlannedRequest {
  requestId: RequestIdHex;
  placement: CallPlacement[];
  /** When the transaction that notified the request finalised. */
  sentAt: number;
}

/** A request whose transaction executed, with the output the MPC must attest. */
interface ExecutedRequest extends SentRequest {
  transaction: string;
  blockHeight: number;
  decoded: Record<string, unknown>;
  output: Uint8Array;
  signedAt: number;
  broadcastAt: number;
}

interface AttestedRequest extends ExecutedRequest {
  event: RespondBidirectionalEvent;
}

function attestedOf(attested: Map<string, AttestedRequest>, operation: string): AttestedRequest {
  const request = attested.get(operation);
  if (request === undefined) throw new Error(`no attested ${operation}`);
  return request;
}

/** A fresh input index for a start circuit: 64 random bits. */
function newInputIndex(): bigint {
  return randomBytes(8).readBigUInt64BE();
}

class VaultRun {
  private lastPlacement: CallPlacement[] = [];
  private readonly operations: VaultOperation[] = [];
  private readonly evm: VaultEvm;
  private readonly userSecret: Uint8Array;
  private providers!: VaultProviders;
  private vault!: VaultHandle;
  private vaultAddress!: string;
  private targets!: VaultTargets;
  private responseKey!: Secp256k1Point;
  private vaultEvm!: string;
  private userEvm!: string;

  constructor(private readonly input: VaultRunInput) {
    this.evm = new VaultEvm(
      new JsonRpcProvider(input.evmRpcUrl, undefined, { cacheTimeout: -1 }),
      input.evmFunderKey,
    );
    this.userSecret = hexToBytes(input.userSeed);
  }

  private async readLedger(): Promise<VaultLedger> {
    const state = await this.providers.publicDataProvider.queryContractState(this.vaultAddress);
    if (!state) throw new Error(`no vault state at ${this.vaultAddress}`);
    return ledger(state.contractState.deserialize({ v9: RuntimeContractState }).data);
  }

  private tokenType(token: string): string {
    return rawTokenType(
      pureCircuits.vaultTokenDomainSeparator(hexToBytes(token)),
      this.vaultAddress,
    );
  }

  private coin(token: string, value: bigint) {
    return { nonce: randomBytes(32), color: hexToBytes(this.tokenType(token)), value };
  }

  private async shieldedBalance(token: string): Promise<bigint> {
    const state = await this.input.userFacade.waitForSyncedState();
    return state.shielded.balances[this.tokenType(token)] ?? 0n;
  }

  // Minted coins reach the wallet once it syncs the settling block.
  private async expectBalance(token: string, expected: bigint): Promise<void> {
    await poll(`shielded balance ${expected} of ${token}`, async () =>
      (await this.shieldedBalance(token)) === expected ? true : undefined,
    );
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

  // The user's secret is also the vault's deployer identity, which gates the
  // configuration and approval circuits, and the deployer wallet only pays for the deploy.
  async deployAndInitialise(): Promise<void> {
    const { config } = this.input;
    this.targets = await this.evm.deployTargets();
    const deployerKeys = deriveAccountKeys(this.input.deployerSeed, config.networkId);
    const deployerEnv = walletCacheEnv(this.input.artifactDir, "deployer", this.input.deployerSeed);
    await withSyncedWalletFacade(deployerKeys, config, "deployer", deployerEnv, async (facade) => {
      const providers = this.providersFor(facade, deployerKeys, "vault-deployer.leveldb");
      diagnostics("deploying the vault");
      this.vaultAddress = await deployVault(
        { compiledContract: vaultCompiledContract, managedPath: vaultManagedPath },
        facade,
        deployerKeys,
        providers.publicDataProvider,
        config.networkId,
        { secretKey: this.userSecret },
        pureCircuits.deployerCommitment(this.userSecret),
        contractAddressFromHex(this.input.centralAddress),
      );
    });
    this.responseKey = deriveMidnightResponseKey(this.input.mpcPublicKey, this.vaultAddress);
    this.vaultEvm = deriveEvmAddress(
      this.input.mpcPublicKey,
      this.vaultAddress,
      bytesToHex(asciiPadded("vault", 32)),
    );
    this.providers = this.providersFor(
      this.input.userFacade,
      deriveAccountKeys(this.input.userSeed, config.networkId),
      "vault-user.leveldb",
    );
    this.vault = await findDeployedContract(this.providers, {
      contractAddress: this.vaultAddress,
      compiledContract: vaultCompiledContract,
      privateStateId: VAULT_PRIVATE_STATE_ID,
      initialPrivateState: { secretKey: this.userSecret },
    });
    diagnostics("initialising the vault");
    // The run charges no fees, and the deployer wallet is the fee recipient the vault requires.
    const feeRecipient = deployerKeys.shieldedSecretKeys;
    await this.vault.callTx.initialise(
      hexToBytes(this.vaultEvm),
      hexToBytes(this.targets.router),
      hexToBytes(this.targets.usdc),
      hexToBytes(this.targets.stata),
      CHAIN_ID,
      this.responseKey,
      SIGNET_DEFAULT_KEY_VERSION,
      BigInt(await this.evm.provider.getBlockNumber()),
      NO_FEES,
      NO_FEES,
      { bytes: hexToBytes(feeRecipient.coinPublicKey) },
      hexToBytes(feeRecipient.encryptionPublicKey),
    );
    // initialise allows the stata underlying, and the swap buys the output token.
    await this.vault.callTx.addAllowedToken(hexToBytes(this.targets.output), NO_FEES);
    const configured = await this.readLedger();
    if (
      !configured.initialised ||
      configured.evmChainId !== CHAIN_ID ||
      !configured.allowedTokens.member(hexToBytes(this.targets.output))
    ) {
      throw new Error("the vault did not initialise");
    }
    this.userEvm = deriveEvmAddress(
      this.input.mpcPublicKey,
      this.vaultAddress,
      bytesToHex(
        pureCircuits.userCommitment(this.userSecret, contractAddressFromHex(this.vaultAddress)),
      ),
    );
    await this.evm.fundGas(this.vaultEvm);
    await this.evm.fundGas(this.userEvm);
    await this.evm.mint(this.targets.usdc, this.userEvm, DEPOSIT_AMOUNT);
  }

  private providersFor(facade: WalletFacade, keys: AccountKeys, database: string): VaultProviders {
    return buildVaultProviders(
      vaultManagedPath,
      facade,
      keys,
      this.input.config,
      join(this.input.artifactDir, database),
      (placement) => {
        this.lastPlacement = placement;
      },
    );
  }

  // Reads the placement of the transaction just proven, which must be the one that notified
  // the request.
  private notified(request: PlannedRequest, requestId: RequestIdHex, sentAt: number): SentRequest {
    const placement = this.lastPlacement;
    const phase = placement.some((call) => call.fallibleNotifications.includes(requestId))
      ? "fallible"
      : placement.some((call) => call.guaranteedNotifications.includes(requestId))
        ? "guaranteed"
        : "missing";
    diagnostics(`${request.operation} notified ${requestId} in the ${phase} transcript`);
    return { ...request, requestId, placement, sentAt };
  }

  private sendCircuit(action: IndexedAction) {
    const calls = this.vault.callTx;
    switch (action) {
      case Action.approve:
        return calls.sendApprove;
      case Action.withdraw:
        return calls.sendWithdraw;
      case Action.swap:
        return calls.sendSwap;
      case Action.supply:
        return calls.sendSupply;
      case Action.redeem:
        return calls.sendRedeem;
    }
  }

  // Sends each started request, reading its request id from the sentRequests entry its send
  // recorded under its input index.
  private async send(started: readonly IndexedRequest[]): Promise<SentRequest[]> {
    const sent: SentRequest[] = [];
    for (const request of started) {
      await this.sendCircuit(request.action)(request.inIndex);
      const sentAt = Date.now();
      const state = await this.readLedger();
      const ids = [...state.sentRequests]
        .filter(([, entry]) => entry.inIndex.is_some && entry.inIndex.value === request.inIndex)
        .map(([id]) => id);
      const [requestId] = ids;
      if (requestId === undefined || ids.length !== 1) {
        throw new Error(`${request.operation} recorded ${String(ids.length)} request ids`);
      }
      if (!state[REQUEST_MAPS[request.action].field].member(requestId)) {
        throw new Error(`${request.operation} recorded no request event`);
      }
      sent.push(this.notified(request, requestIdHex(requestId), sentAt));
    }
    return sent;
  }

  // Waits for every MPC signature and executes the transactions in nonce order on the EVM.
  private async executeEvm(
    requests: readonly SentRequest[],
    beforeExecution?: () => Promise<void>,
  ): Promise<ExecutedRequest[]> {
    const signed = await Promise.all(
      requests.map(async (request) => {
        const transaction = await poll(`${request.operation} signature`, () =>
          this.reader(request.action).getSignedEvmTransaction(request.requestId, request.signer),
        );
        return { request, transaction, signedAt: Date.now() };
      }),
    );
    await beforeExecution?.();
    signed.sort((a, b) =>
      a.request.signer === b.request.signer
        ? a.transaction.nonce - b.transaction.nonce
        : a.request.signer.localeCompare(b.request.signer),
    );
    const executed: ExecutedRequest[] = [];
    for (const { request, transaction, signedAt } of signed) {
      const broadcastAt = Date.now();
      const receipt = await this.evm.execute(transaction);
      const returnData = await this.evm.returnData(receipt.hash);
      const decoded = deserializeEvmOutput(request.outputSchema, returnData);
      if ("success" in decoded && decoded.success !== true) {
        throw new Error(`${request.operation} returned false`);
      }
      diagnostics(`${request.operation} executed in EVM block ${receipt.blockNumber}`);
      executed.push({
        ...request,
        transaction: receipt.hash,
        blockHeight: receipt.blockNumber,
        decoded,
        output: executedEvmRespondOutput(request.outputSchema, true, {
          kind: EvmTraceOutputKind.Output,
          returnData,
        }),
        signedAt,
        broadcastAt,
      });
    }
    return executed;
  }

  // Waits for an attestation that verifies against the response key at the executed height.
  private async attest(request: ExecutedRequest): Promise<AttestedRequest> {
    const event = await poll(`${request.operation} attestation`, () =>
      this.reader(request.action).getVerifiedRespondBidirectionalEvent(
        request.requestId,
        request.output,
        this.responseKey,
      ),
    );
    const attestedAt = Date.now();
    if (event.outputKind !== OutputKind.executed) {
      throw new Error(`${request.operation} attested ${OutputKind[event.outputKind]}`);
    }
    if (event.blockHeight !== BigInt(request.blockHeight)) {
      throw new Error(`${request.operation} attested height ${event.blockHeight}`);
    }
    this.operations.push({
      operation: request.operation,
      chain: TargetChain.Ethereum,
      requestId: request.requestId,
      placement: request.placement,
      transaction: request.transaction,
      blockHeight: request.blockHeight,
      output: bytesToHex(request.output),
      sendToSignatureMs: request.signedAt - request.sentAt,
      broadcastToAttestationMs: attestedAt - request.broadcastAt,
    });
    return { ...request, event };
  }

  // A stale attestation is recorded as unviable, which this run must never meet.
  private async record(request: AttestedRequest): Promise<void> {
    await this.vault.callTx.recordAttestation(
      respondBidirectionalEventToCircuitInput(request.event),
    );
    const attestations = (await this.readLedger()).attestations;
    const id = hexToBytes(request.requestId);
    if (!attestations.member(id)) throw new Error(`${request.operation} recorded no attestation`);
    const kind = attestations.lookup(id).outputKind;
    if (kind !== OutputKind.executed) {
      throw new Error(`the vault recorded ${request.operation} as ${OutputKind[kind]}`);
    }
  }

  // Executes every request on the EVM, waits for the attestations that verify against the
  // response key, then records each on the vault, ready for the complete circuits.
  private async executeAll(
    requests: readonly SentRequest[],
    beforeExecution?: () => Promise<void>,
  ): Promise<Map<string, AttestedRequest>> {
    const attested: AttestedRequest[] = [];
    for (const request of await this.executeEvm(requests, beforeExecution)) {
      attested.push(await this.attest(request));
    }
    for (const request of attested) await this.record(request);
    return new Map(attested.map((request) => [request.operation, request]));
  }

  // A complete removes the request from its event map, sentRequests, attestations and lastSeen.
  private async removed(request: SentRequest): Promise<void> {
    const state = await this.readLedger();
    const id = hexToBytes(request.requestId);
    if (
      state[REQUEST_MAPS[request.action].field].member(id) ||
      state.sentRequests.member(id) ||
      state.attestations.member(id) ||
      state.lastSeen.member(id)
    ) {
      throw new Error(`${request.operation} still holds the settled request ${request.requestId}`);
    }
  }

  async run(): Promise<VaultRunResult> {
    const transferSchema = pureCircuits.vaultOutputSchema();
    const { usdc, output, stata } = this.targets;
    const wallet = this.input.userFacade;

    // One deposit funds every later leg, and both approvals execute beside it.
    diagnostics("starting the deposit and approvals");
    const depositPlan: PlannedRequest = {
      operation: "deposit",
      action: Action.deposit,
      signer: this.userEvm,
      outputSchema: transferSchema,
    };
    const started = await this.vault.callTx.startDeposit(
      BigInt(await this.evm.provider.getTransactionCount(this.userEvm)),
      DEPOSIT_GAS,
      { erc20Address: hexToBytes(usdc), amount: DEPOSIT_AMOUNT },
    );
    const depositSentAt = Date.now();
    const depositSent = this.notified(
      depositPlan,
      requestIdHex(started.private.result),
      depositSentAt,
    );
    const approvals: IndexedRequest[] = [
      {
        operation: "approveRouter",
        action: Action.approve,
        inIndex: newInputIndex(),
        signer: this.vaultEvm,
        outputSchema: transferSchema,
      },
      {
        operation: "approveStata",
        action: Action.approve,
        inIndex: newInputIndex(),
        signer: this.vaultEvm,
        outputSchema: transferSchema,
      },
    ];
    const [routerStart, stataStart] = approvals as [IndexedRequest, IndexedRequest];
    await this.vault.callTx.startApproveRouter(routerStart.inIndex, hexToBytes(usdc));
    await this.vault.callTx.startApproveStata(stataStart.inIndex);
    const openingSent = [depositSent, ...(await this.send(approvals))];
    const vaultBefore = await this.evm.balanceOf(usdc, this.vaultEvm);
    const openingSettled = await this.executeAll(openingSent);
    if ((await this.evm.balanceOf(usdc, this.vaultEvm)) - vaultBefore !== DEPOSIT_AMOUNT) {
      throw new Error("the deposit did not move the ERC20 into the vault account");
    }
    const deposit = attestedOf(openingSettled, "deposit");
    await this.vault.callTx.completeDeposit(
      hexToBytes(deposit.requestId),
      deposit.output,
      randomBytes(32),
      {
        is_some: false,
        value: {
          is_left: true,
          left: { bytes: new Uint8Array(32) },
          right: { bytes: new Uint8Array(32) },
        },
      },
    );
    for (const operation of ["approveRouter", "approveStata"]) {
      const approval = attestedOf(openingSettled, operation);
      await this.vault.callTx.completeApprove(hexToBytes(approval.requestId), approval.output);
      await this.removed(approval);
    }
    await this.removed(deposit);
    await this.expectBalance(usdc, DEPOSIT_AMOUNT);

    diagnostics("starting the withdraw, swap and supply");
    const legs: IndexedRequest[] = [
      {
        operation: "withdraw",
        action: Action.withdraw,
        inIndex: newInputIndex(),
        signer: this.vaultEvm,
        outputSchema: transferSchema,
      },
      {
        operation: "swap",
        action: Action.swap,
        inIndex: newInputIndex(),
        signer: this.vaultEvm,
        outputSchema: pureCircuits.swapOutputSchema(),
      },
      {
        operation: "supply",
        action: Action.supply,
        inIndex: newInputIndex(),
        signer: this.vaultEvm,
        outputSchema: pureCircuits.supplyOutputSchema(),
      },
    ];
    const [withdrawStart, swapStart, supplyStart] = legs as [
      IndexedRequest,
      IndexedRequest,
      IndexedRequest,
    ];
    await this.vault.callTx.startWithdraw(
      withdrawStart.inIndex,
      {
        erc20Address: hexToBytes(usdc),
        amount: WITHDRAW_AMOUNT,
        destEvmAddress: hexToBytes(this.userEvm),
      },
      this.coin(usdc, WITHDRAW_AMOUNT),
    );
    // Each surrendered coin is split from the wallet's change of the previous one.
    await wallet.waitForSyncedState();
    await this.vault.callTx.startSwap(
      swapStart.inIndex,
      {
        erc20AddressIn: hexToBytes(usdc),
        erc20AddressOut: hexToBytes(output),
        fee: SWAP_FEE,
        amountOut: SWAP_AMOUNT_OUT,
        amountInMaximum: SWAP_AMOUNT_IN_MAXIMUM,
      },
      this.coin(usdc, SWAP_AMOUNT_IN_MAXIMUM),
    );
    await wallet.waitForSyncedState();
    await this.vault.callTx.startSupply(
      supplyStart.inIndex,
      { amount: SUPPLY_AMOUNT },
      this.coin(usdc, SUPPLY_AMOUNT),
    );
    const legsSent = await this.send(legs);
    const userBefore = await this.evm.balanceOf(usdc, this.userEvm);
    const settled = await this.executeAll(legsSent);
    const withdraw = attestedOf(settled, "withdraw");
    const swap = attestedOf(settled, "swap");
    const supply = attestedOf(settled, "supply");
    if ((await this.evm.balanceOf(usdc, this.userEvm)) - userBefore !== WITHDRAW_AMOUNT) {
      throw new Error("the withdraw did not pay the destination");
    }
    const amountIn = await this.evm.quoteSwap(this.targets.router, SWAP_AMOUNT_OUT);
    if (swap.decoded.amountIn !== amountIn) throw new Error("the swap attested another amountIn");
    const shares = supply.decoded.shares;
    if (shares !== SUPPLY_AMOUNT) throw new Error(`the supply attested ${String(shares)} shares`);
    await this.vault.callTx.completeWithdraw(
      hexToBytes(withdraw.requestId),
      withdraw.output,
      randomBytes(32),
    );
    await this.vault.callTx.completeSwap(
      hexToBytes(swap.requestId),
      swap.output,
      randomBytes(32),
      randomBytes(32),
    );
    await this.vault.callTx.completeSupply(
      hexToBytes(supply.requestId),
      supply.output,
      randomBytes(32),
    );
    await this.removed(withdraw);
    await this.removed(swap);
    await this.removed(supply);
    const usdcAfterLegs = DEPOSIT_AMOUNT - WITHDRAW_AMOUNT - amountIn - SUPPLY_AMOUNT;
    await this.expectBalance(usdc, usdcAfterLegs);
    await this.expectBalance(output, SWAP_AMOUNT_OUT);
    await this.expectBalance(stata, SUPPLY_AMOUNT);

    diagnostics("starting the redeem");
    const redeemStart: IndexedRequest = {
      operation: "redeem",
      action: Action.redeem,
      inIndex: newInputIndex(),
      signer: this.vaultEvm,
      outputSchema: pureCircuits.redeemOutputSchema(),
    };
    await this.vault.callTx.startRedeem(
      redeemStart.inIndex,
      { shares: SUPPLY_AMOUNT },
      this.coin(stata, SUPPLY_AMOUNT),
    );
    const redeemSent = await this.send([redeemStart]);
    let assets = 0n;
    const redeem = attestedOf(
      await this.executeAll(redeemSent, async () => {
        await this.evm.mint(usdc, stata, REDEEM_YIELD);
        assets = await this.evm.previewRedeem(stata, SUPPLY_AMOUNT);
      }),
      "redeem",
    );
    if (assets <= SUPPLY_AMOUNT || redeem.decoded.assets !== assets) {
      throw new Error(`the redeem attested ${String(redeem.decoded.assets)}, expected ${assets}`);
    }
    await this.vault.callTx.completeRedeem(
      hexToBytes(redeem.requestId),
      redeem.output,
      randomBytes(32),
    );
    await this.removed(redeem);
    await this.expectBalance(usdc, usdcAfterLegs + assets);
    await this.expectBalance(stata, 0n);

    return { vaultAddress: this.vaultAddress, targets: this.targets, operations: this.operations };
  }

  // Builds one call of the user's wallet, unproven, against the vault's current state.
  private async buildCall<K extends VaultCircuitId>(circuitId: K, args: VaultCircuitArgs<K>) {
    // The options type's conditional argument member cannot be resolved for a generic circuit id.
    const options = {
      compiledContract: vaultCompiledContract,
      contractAddress: this.vaultAddress,
      circuitId,
      privateStateId: VAULT_PRIVATE_STATE_ID,
      args,
    } as unknown as CallTxOptionsWithPrivateStateId<VaultContract, K>;
    const built = await createUnprovenCallTx(this.providers, options);
    const unproven = built.private.unprovenTx;
    if (unproven.era !== "v9") throw new Error(`${circuitId} built a ${unproven.era} transaction`);
    return { built, tx: unproven.deserialize({ v9: Transaction }) };
  }

  /**
   * CertiK SNA-07's shape on the real vault: the user's own wallet starts a deposit in one
   * intent, beside a `startApproveRouter` proven before its index was started, which fails
   * when applied and notifies nobody.
   * The deposit commits, so the transaction partially succeeds, and the same `startDeposit`
   * again is refused.
   */
  async partialSend(): Promise<VaultPartialSendResult> {
    const usdc = hexToBytes(this.targets.usdc);
    const inIndex = newInputIndex();
    diagnostics("building the stale startApproveRouter");
    const staleCall = await this.buildCall("startApproveRouter", [inIndex, usdc]);
    await this.vault.callTx.startApproveRouter(inIndex, usdc);
    const depositArgs = [
      BigInt(await this.evm.provider.getTransactionCount(this.userEvm)),
      DEPOSIT_GAS,
      { erc20Address: usdc, amount: DEPOSIT_AMOUNT },
    ] as const;
    // The ledger orders two intents' calls to one contract by segment, and refuses a fallible
    // call ahead of a guaranteed one, so the deposit's segment must be the lower.
    const intentSegmentsOf = (tx: UnprovenTransaction) => {
      const segments = [...(tx.intents?.keys() ?? [])];
      if (segments.length === 0) throw new Error("the transaction has no intents");
      return segments;
    };
    let parts: { deposit: UnprovenTransaction; stale: UnprovenTransaction } | undefined;
    let requestId: Uint8Array | undefined;
    for (let attempt = 0; attempt < 32 && parts === undefined; attempt += 1) {
      const { built, tx: deposit } = await this.buildCall("startDeposit", [...depositArgs]);
      requestId = built.private.result;
      const highest = Math.max(...intentSegmentsOf(deposit));
      for (let restamp = 0; restamp < 8 && parts === undefined; restamp += 1) {
        const stale = await fallibleCallTransaction(
          this.providers.publicDataProvider,
          this.input.config.networkId,
          this.vaultAddress,
          "startApproveRouter",
          staleCall.built,
          STALE_CALL_TTL_MS,
        );
        if (Math.min(...intentSegmentsOf(stale)) > highest) parts = { deposit, stale };
      }
    }
    if (parts === undefined || requestId === undefined) {
      throw new Error("could not order the deposit's segment below the stale call's");
    }
    diagnostics(`submitting the deposit ${bytesToHex(requestId)} beside the stale call`);
    const tx = parts.deposit.merge(parts.stale);
    const placement = placementOf(tx);
    const proven = await this.providers.proofProvider.proveTx(
      LedgerTransaction.seal("v9", "Unproven", tx),
    );
    const balanced = await this.providers.walletProvider.balanceTx(proven);
    const txId = await this.providers.midnightProvider.submitTx(balanced);
    const finalized = await this.providers.publicDataProvider.watchForTxData(txId);
    const after = await this.readLedger();
    let retryError: string | undefined;
    try {
      await this.vault.callTx.startDeposit(...depositArgs);
    } catch (error) {
      retryError = error instanceof Error ? error.message : String(error);
    }
    return {
      vaultAddress: this.vaultAddress,
      requestId: requestIdHex(requestId),
      status: String(finalized.status),
      // A copy of fallible.ts's `segmentsOf`, whose module imports the caller's managed contract:
      // delete it once `segmentsOf` lives in a module of its own.
      segments: [...(finalized.segmentStatusMap ?? new Map<number, unknown>())].map(
        ([segment, status]) => [segment, String(status)] as [number, string],
      ),
      blockHeight: finalized.blockHeight,
      txHash: String(finalized.txHash),
      placement,
      committed: after.bidirectionalDepositMap.member(requestId),
      retryRejected: retryError?.includes("Request already sent") ?? false,
      retryError,
    };
  }

  close(): void {
    this.evm.provider.destroy();
  }
}
