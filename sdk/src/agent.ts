/**
 * @module agent
 *
 * `AgentExecutor` — the runtime component that signs and submits transactions
 * on behalf of an AI agent within the bounds of a `DelegatedPolicy`.
 *
 * Client-side checks provide fast feedback to the caller, but the on-chain
 * lock script is the ultimate enforcer. Even if every client-side guard is
 * bypassed, the chain will reject any transaction that violates the policy.
 */

import { ccc } from "@ckb-ccc/core";
import type { DelegatedPolicy, DelegatedWallet, Hex } from "./types.js";
import { deserializePolicy } from "./policy.js";
import {
  InsufficientBudgetError,
  WhitelistViolationError,
  RpcError,
  WardenError,
} from "./types.js";
import { getDeployedScriptOutPoint } from "./wallet.js";

// ---------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------

/** Number of shannons in one CKB. */
const SHANNONS_PER_CKB = 100_000_000n;

/** Offset of `spent_total` in the serialized policy (per POLICY_SCHEMA.md). */
const SPENT_TOTAL_OFFSET = 78;

// ---------------------------------------------------------------------------
// Transfer result
// ---------------------------------------------------------------------------

/** Result returned by a successful `AgentExecutor.transfer()` call. */
export interface TransferResult {
  /** The on-chain transaction hash. */
  readonly txHash: string;
  /** Amount transferred in shannons. */
  readonly amountShannons: bigint;
  /** Updated cumulative spent total in shannons. */
  readonly newSpentTotal: bigint;
}

// ---------------------------------------------------------------------------
// Budget snapshot
// ---------------------------------------------------------------------------

/** Snapshot of the agent's remaining budget. */
export interface BudgetSnapshot {
  /** Shannons remaining in the rolling 24h window (client estimate). */
  readonly dailyRemaining: bigint;
  /** Shannons remaining over the lifetime of the policy. */
  readonly totalRemaining: bigint;
  /** Daily limit from the policy (shannons). */
  readonly dailyLimit: bigint;
  /** Total limit from the policy (shannons). */
  readonly totalLimit: bigint;
  /** Cumulative shannons spent so far (from on-chain cell data). */
  readonly spentTotal: bigint;
  /** Client-side tracked daily spend (shannons). */
  readonly dailySpent: bigint;
}

// ---------------------------------------------------------------------------
// Transaction history entry
// ---------------------------------------------------------------------------

/** A single entry in the delegated wallet's transaction history. */
export interface TransactionHistoryEntry {
  /** The on-chain transaction hash. */
  readonly txHash: string;
  /** Shannons spent in this transaction. */
  readonly amount: bigint;
  /** Block number (if confirmed). */
  readonly blockNumber: bigint | null;
}

// ---------------------------------------------------------------------------
// AgentExecutor
// ---------------------------------------------------------------------------

/**
 * Executes transactions on behalf of an agent within the bounds of a
 * `DelegatedPolicy`.
 *
 * The executor holds the agent's private key and a handle to the on-chain
 * delegated wallet cell. It performs client-side budget checks for fast
 * feedback, then builds, signs, and submits the CKB transaction. The lock
 * script is the ultimate enforcer — even if client-side validation is
 * bypassed, the chain rejects invalid spends.
 *
 * @example
 * ```ts
 * const agent = new AgentExecutor(wallet, agentPrivateKey, client);
 * const result = await agent.transfer(recipientAddress, 10n);
 * console.log(`Sent in tx ${result.txHash}`);
 * ```
 */
export class AgentExecutor {
  private readonly wallet: DelegatedWallet;
  private readonly agentSigner: ccc.SignerCkbPrivateKey;
  private readonly client: ccc.Client;

  /**
   * Client-side tracker for daily spend in the current rolling window.
   * Reset when the window rolls over. This is a best-effort estimate;
   * the lock script is the authority.
   */
  private dailySpent: bigint = 0n;

  /**
   * Timestamp (ms) when `dailySpent` was last reset.
   * Used to approximate the 24h rolling window client-side.
   */
  private dailyWindowStart: number = Date.now();

  /**
   * The latest known `cellOutPoint` for the policy cell.
   * Updated after every successful transfer (the old cell is consumed
   * and a new change cell is created at a new outpoint).
   */
  private currentOutPoint: { txHash: Hex; index: number };

  /**
   * Cache of the current on-chain policy (updated after each transfer).
   */
  private currentPolicy: DelegatedPolicy;

  /**
   * Create an `AgentExecutor`.
   *
   * @param wallet - The delegated wallet handle from `createDelegatedWallet()`.
   * @param agentPrivateKey - The agent's secp256k1 private key (32 bytes, hex).
   * @param client - Optional CCC client. Defaults to testnet.
   */
  constructor(
    wallet: DelegatedWallet,
    agentPrivateKey: string,
    client?: ccc.Client,
  ) {
    this.wallet = wallet;
    this.client = client ?? new ccc.ClientPublicTestnet();
    this.agentSigner = new ccc.SignerCkbPrivateKey(this.client, agentPrivateKey);
    this.currentOutPoint = {
      txHash: wallet.cellOutPoint.txHash as Hex,
      index: wallet.cellOutPoint.index,
    };
    this.currentPolicy = wallet.policy;
  }

  /**
   * Transfer CKB from the delegated wallet to a recipient address.
   *
   * The amount is specified in **whole CKB** (e.g., `10n` = 10 CKB).
   * Internally converted to shannons before building the transaction.
   *
   * @param recipientAddress - A CKB address string (testnet or mainnet).
   * @param amountCkb - Amount in whole CKB units (must be > 0).
   * @returns A `TransferResult` with the tx hash and updated budget.
   * @throws {InsufficientBudgetError} If the transfer would exceed daily or total limits.
   * @throws {WhitelistViolationError} If the recipient is not whitelisted.
   * @throws {PolicyExpiredError} If the policy has expired (client-side estimate).
   * @throws {RpcError} If the CKB RPC call fails.
   */
  async transfer(recipientAddress: string, amountCkb: bigint): Promise<TransferResult> {
    const amountShannons = amountCkb * SHANNONS_PER_CKB;

    // -- Client-side pre-checks (fast feedback) --
    this.validateTransferAmount(amountShannons);
    this.validateDailyLimit(amountShannons);
    this.validateTotalLimit(amountShannons);

    try {
      // -- 1. Resolve the recipient's lock script from their address --
      const recipientAddrObj = await ccc.Address.fromString(recipientAddress, this.client);
      const recipientLock = recipientAddrObj.script;

      // Whitelist check (client-side).
      this.validateWhitelist(recipientLock);

      // -- 2. Fetch the current policy cell --
      const policyCellData = await this.fetchPolicyCellData();
      const onChainPolicy = deserializePolicy(policyCellData);
      this.currentPolicy = onChainPolicy;

      // Re-validate total limit with fresh on-chain data.
      this.validateTotalLimit(amountShannons);

      // -- 3. Compute new spent_total for the change cell --
      const newSpentTotal = onChainPolicy.spentTotal + amountShannons;

      // -- 4. Build the updated policy bytes for the change cell --
      const changePolicyBytes = this.buildChangeCellData(policyCellData, newSpentTotal);
      const changePolicyHex = ccc.hexFrom(changePolicyBytes);

      // -- 5. Build lock script for the change cell (same lock as input) --
      const delegatedLock = new ccc.Script(
        ccc.hexFrom(this.wallet.lockScript.codeHash),
        this.wallet.lockScript.hashType,
        ccc.hexFrom(this.wallet.lockScript.args),
      );

      // -- 6. Build the transaction --
      const tx = ccc.Transaction.default();

      // Add the policy cell as input.
      tx.addInput({
        previousOutput: {
          txHash: this.currentOutPoint.txHash,
          index: this.currentOutPoint.index,
        },
      });

      // Add the lock script binary as a cell dep.
      const scriptOutPoint = getDeployedScriptOutPoint();
      if (scriptOutPoint) {
        tx.addCellDeps({
          outPoint: {
            txHash: scriptOutPoint.txHash,
            index: scriptOutPoint.index,
          },
          depType: "code",
        });
      }

      // Output 0: recipient receives amountShannons.
      tx.addOutput(
        { lock: recipientLock, capacity: amountShannons },
        "0x",
      );

      // Output 1: change cell — same lock script, updated policy data.
      // Capacity = input capacity - amountShannons (adjusted later by fee logic).
      // We set capacity to 0 here; it will be calculated from occupied size.
      const changeOutput = ccc.CellOutput.from(
        { lock: delegatedLock },
        changePolicyHex,
      );
      tx.addOutput(
        { lock: delegatedLock, capacity: changeOutput.capacity },
        changePolicyHex,
      );

      // -- 7. Complete inputs from the agent signer if more CKB is needed for fees --
      //    The primary input is the policy cell, but we may need additional
      //    cells to cover the transaction fee. We use completeFeeBy to handle
      //    this. However, we route the fee change to output 1 (the change cell)
      //    to keep the policy cell's capacity as high as possible.
      await tx.completeFeeChangeToOutput(this.agentSigner, 1);

      // -- 8. Prepare witness with 65-byte placeholder for signing --
      await tx.prepareSighashAllWitness(delegatedLock, 65, this.client);

      // -- 9. Sign the transaction with the agent's private key --
      const signedTx = await this.agentSigner.signOnlyTransaction(tx);

      // -- 10. Submit to the network --
      const txHash = await this.client.sendTransaction(signedTx);

      // -- 11. Update client-side state --
      // The change cell (output 1) becomes the new policy cell.
      this.currentOutPoint = { txHash: txHash as Hex, index: 1 };
      this.currentPolicy = {
        ...onChainPolicy,
        spentTotal: newSpentTotal,
      };
      this.dailySpent += amountShannons;

      return {
        txHash,
        amountShannons,
        newSpentTotal,
      };
    } catch (err: unknown) {
      if (err instanceof WardenError) throw err;
      throw new RpcError(
        `Transfer failed: ${err instanceof Error ? err.message : String(err)}`,
      );
    }
  }

  /**
   * Query the current budget from on-chain data combined with
   * client-side daily tracking.
   *
   * @returns A `BudgetSnapshot` with remaining daily and total budgets.
   * @throws {RpcError} If the CKB RPC call fails.
   */
  async checkBudget(): Promise<BudgetSnapshot> {
    try {
      const policyCellData = await this.fetchPolicyCellData();
      const onChainPolicy = deserializePolicy(policyCellData);
      this.currentPolicy = onChainPolicy;

      // Roll the daily window if 24h have elapsed.
      this.rollDailyWindowIfNeeded();

      const dailyRemaining = onChainPolicy.dailyLimitCkb > this.dailySpent
        ? onChainPolicy.dailyLimitCkb - this.dailySpent
        : 0n;

      const totalRemaining = onChainPolicy.totalLimitCkb > onChainPolicy.spentTotal
        ? onChainPolicy.totalLimitCkb - onChainPolicy.spentTotal
        : 0n;

      return {
        dailyRemaining,
        totalRemaining,
        dailyLimit: onChainPolicy.dailyLimitCkb,
        totalLimit: onChainPolicy.totalLimitCkb,
        spentTotal: onChainPolicy.spentTotal,
        dailySpent: this.dailySpent,
      };
    } catch (err: unknown) {
      if (err instanceof WardenError) throw err;
      throw new RpcError(
        `Failed to check budget: ${err instanceof Error ? err.message : String(err)}`,
      );
    }
  }

  /**
   * Get the transaction history for this delegated wallet.
   *
   * Queries the CKB indexer for transactions involving the delegated
   * lock script. Returns the most recent transactions first.
   *
   * @param limit - Maximum number of entries to return. Default 20.
   * @returns An array of `TransactionHistoryEntry` objects.
   * @throws {RpcError} If the CKB RPC call fails.
   */
  async getTransactionHistory(limit = 20): Promise<TransactionHistoryEntry[]> {
    try {
      const lockScript: ccc.ScriptLike = {
        codeHash: this.wallet.lockScript.codeHash,
        hashType: this.wallet.lockScript.hashType,
        args: this.wallet.lockScript.args,
      };

      const entries: TransactionHistoryEntry[] = [];
      let count = 0;

      for await (const txResult of this.client.findTransactions(
        {
          script: lockScript,
          scriptType: "lock",
          scriptSearchMode: "exact",
          groupByTransaction: true,
        },
        "desc",
        limit,
      )) {
        if (count >= limit) break;

        entries.push({
          txHash: txResult.txHash,
          amount: 0n, // Amount requires fetching full tx; kept as 0 for index queries.
          blockNumber: txResult.blockNumber != null
            ? BigInt(txResult.blockNumber.toString())
            : null,
        });
        count += 1;
      }

      return entries;
    } catch (err: unknown) {
      if (err instanceof WardenError) throw err;
      throw new RpcError(
        `Failed to get transaction history: ${err instanceof Error ? err.message : String(err)}`,
      );
    }
  }

  /**
   * Get the current policy as last seen on-chain (or after the most
   * recent transfer).
   */
  getPolicy(): DelegatedPolicy {
    return this.currentPolicy;
  }

  /**
   * Get the current cell outpoint of the policy cell.
   * This changes after every transfer (the old cell is consumed and
   * a new change cell is produced).
   */
  getCurrentOutPoint(): { txHash: Hex; index: number } {
    return { ...this.currentOutPoint };
  }

  // -----------------------------------------------------------------------
  // Private — validation
  // -----------------------------------------------------------------------

  /**
   * Validate that the transfer amount is positive.
   * @throws {InsufficientBudgetError} if amount <= 0.
   */
  private validateTransferAmount(amountShannons: bigint): void {
    if (amountShannons <= 0n) {
      throw new InsufficientBudgetError("Transfer amount must be positive.");
    }
  }

  /**
   * Client-side daily limit check.
   * @throws {InsufficientBudgetError} if the transfer would bust the daily window.
   */
  private validateDailyLimit(amountShannons: bigint): void {
    this.rollDailyWindowIfNeeded();
    const policy = this.currentPolicy;

    if (this.dailySpent + amountShannons > policy.dailyLimitCkb) {
      const remainingCkb = (policy.dailyLimitCkb - this.dailySpent) / SHANNONS_PER_CKB;
      throw new InsufficientBudgetError(
        `Transfer would exceed daily limit. ` +
        `Daily remaining: ${remainingCkb} CKB (${policy.dailyLimitCkb - this.dailySpent} shannons).`,
      );
    }
  }

  /**
   * Client-side total limit check.
   * @throws {InsufficientBudgetError} if the transfer would bust the total cap.
   */
  private validateTotalLimit(amountShannons: bigint): void {
    const policy = this.currentPolicy;

    if (policy.spentTotal + amountShannons > policy.totalLimitCkb) {
      const remainingCkb = (policy.totalLimitCkb - policy.spentTotal) / SHANNONS_PER_CKB;
      throw new InsufficientBudgetError(
        `Transfer would exceed total limit. ` +
        `Total remaining: ${remainingCkb} CKB (${policy.totalLimitCkb - policy.spentTotal} shannons).`,
      );
    }
  }

  /**
   * Client-side whitelist check.
   * @throws {WhitelistViolationError} if the recipient is not whitelisted.
   */
  private validateWhitelist(recipientLock: ccc.Script): void {
    const policy = this.currentPolicy;
    if (policy.whitelist.length === 0) {
      return; // Empty whitelist = any destination allowed.
    }

    // Compute the lock hash of the recipient's lock script.
    const recipientLockHash = ccc.hashCkb(recipientLock.toBytes());
    const recipientLockHashBytes = ccc.bytesFrom(recipientLockHash);

    const isAllowed = policy.whitelist.some((entry) => {
      if (entry.length !== recipientLockHashBytes.length) return false;
      return entry.every((byte, i) => byte === recipientLockHashBytes[i]);
    });

    if (!isAllowed) {
      throw new WhitelistViolationError(
        `Recipient lock hash ${recipientLockHash} is not in the policy whitelist.`,
      );
    }
  }

  // -----------------------------------------------------------------------
  // Private — on-chain data
  // -----------------------------------------------------------------------

  /**
   * Fetch the raw cell data for the current policy cell from the chain.
   *
   * @returns The raw policy bytes as a `Uint8Array`.
   * @throws {RpcError} If the cell cannot be found or fetched.
   */
  private async fetchPolicyCellData(): Promise<Uint8Array> {
    const lockScript: ccc.ScriptLike = {
      codeHash: this.wallet.lockScript.codeHash,
      hashType: this.wallet.lockScript.hashType,
      args: this.wallet.lockScript.args,
    };

    // Try to find the live cell by iterating cells with the lock script.
    for await (const cell of this.client.findCellsByLock(lockScript, undefined, true)) {
      if (
        cell.outPoint.txHash === this.currentOutPoint.txHash &&
        cell.outPoint.index === BigInt(this.currentOutPoint.index)
      ) {
        return ccc.bytesFrom(cell.outputData);
      }
    }

    // If we couldn't find the cell by exact outpoint match, return the
    // first cell with our lock script. This handles the case where the
    // indexer hasn't caught up yet or the outpoint tracking drifted.
    for await (const cell of this.client.findCellsByLock(lockScript, undefined, true)) {
      return ccc.bytesFrom(cell.outputData);
    }

    throw new RpcError(
      `Policy cell not found on chain at outpoint ${this.currentOutPoint.txHash}:${this.currentOutPoint.index}.`,
    );
  }

  /**
   * Build the change cell data by copying the input cell data and
   * updating only the `spent_total` field.
   *
   * This is the change-cell pattern described in POLICY_SCHEMA.md Section 5.
   *
   * @param inputCellData - The raw cell data from the consumed policy cell.
   * @param newSpentTotal - The new cumulative spent total.
   * @returns A new `Uint8Array` with the updated spent_total.
   */
  private buildChangeCellData(
    inputCellData: Uint8Array,
    newSpentTotal: bigint,
  ): Uint8Array {
    // Copy the input data verbatim.
    const output = new Uint8Array(inputCellData);

    // Overwrite the spent_total field (offset 78, 8 bytes, little-endian).
    const view = new DataView(output.buffer, output.byteOffset, output.byteLength);
    view.setBigUint64(SPENT_TOTAL_OFFSET, newSpentTotal, true);

    return output;
  }

  /**
   * Roll the daily spend window if 24 hours have elapsed since the
   * last reset.
   */
  private rollDailyWindowIfNeeded(): void {
    const TWENTY_FOUR_HOURS_MS = 24 * 60 * 60 * 1000;
    const now = Date.now();

    if (now - this.dailyWindowStart >= TWENTY_FOUR_HOURS_MS) {
      this.dailySpent = 0n;
      this.dailyWindowStart = now;
    }
  }
}
