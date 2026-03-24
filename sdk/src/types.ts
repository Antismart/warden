/**
 * @module types
 *
 * Core type definitions for the Warden Delegated Spending Agent SDK.
 * Every interface, type alias, and error class used across the SDK is
 * defined here so that consumers get a single, auditable source of truth.
 */

// ---------------------------------------------------------------------------
// Primitive aliases
// ---------------------------------------------------------------------------

/** Hex-encoded string (with or without `0x` prefix). */
export type Hex = string;

/** CKB network selector. */
export type Network = "testnet" | "mainnet";

// ---------------------------------------------------------------------------
// Policy
// ---------------------------------------------------------------------------

/**
 * A delegated spending policy that defines exactly what an agent is allowed
 * to do on-chain. Serialized to bytes, stored in CKB cell data, and enforced
 * by the lock script on every spend attempt.
 *
 * See `POLICY_SCHEMA.md` for the canonical byte layout.
 */
export interface DelegatedPolicy {
  /** Schema version. Must be `1`. */
  readonly version: 1;

  /**
   * BLAKE2b-256 hash of the owner's lock script (32 bytes).
   * Only the owner can revoke the delegation or recover funds.
   */
  readonly ownerLockHash: Uint8Array;

  /**
   * blake160 of the agent's compressed secp256k1 public key (20 bytes).
   * The lock script recovers the signer from the witness and compares
   * its blake160 against this value.
   */
  readonly agentPubkeyHash: Uint8Array;

  /**
   * Maximum CKB spendable per rolling 24-hour epoch window, in
   * **shannons** (1 CKB = 10^8 shannons).
   */
  readonly dailyLimitCkb: bigint;

  /**
   * Hard cap on total CKB spend over the policy lifetime, in shannons.
   * Once `spentTotal` reaches this value the policy is exhausted.
   */
  readonly totalLimitCkb: bigint;

  /**
   * CKB epoch after which this policy expires, encoded as
   * `EpochNumberWithFraction` (see POLICY_SCHEMA.md section 3.6).
   */
  readonly expiryEpoch: bigint;

  /** Whether the agent may transfer UDT / xUDT tokens (not just CKB). */
  readonly allowTokenTransfers: boolean;

  /**
   * Cumulative shannons spent so far. Starts at 0, updated on-chain via
   * the change-cell pattern. This field is NOT set by the user at
   * construction time.
   */
  readonly spentTotal: bigint;

  /**
   * Allowed destination lock hashes. Each entry is 32 bytes.
   * An empty array means any destination is permitted.
   */
  readonly whitelist: ReadonlyArray<Uint8Array>;
}

// ---------------------------------------------------------------------------
// Wallet handle
// ---------------------------------------------------------------------------

/**
 * Handle to a deployed delegated wallet cell on CKB.
 * Returned by `createDelegatedWallet()` and consumed by `AgentExecutor`.
 */
export interface DelegatedWallet {
  /** The full CKB lock script protecting the delegated cell. */
  readonly lockScript: {
    readonly codeHash: Hex;
    readonly hashType: "type" | "data" | "data1" | "data2";
    readonly args: Hex;
  };

  /** BLAKE2b-256 hash of the deployed lock script binary (the code_hash). */
  readonly codeHash: Hex;

  /** The policy governing this wallet. */
  readonly policy: DelegatedPolicy;

  /** On-chain outpoint of the live policy cell. */
  readonly cellOutPoint: {
    readonly txHash: Hex;
    readonly index: number;
  };
}

// ---------------------------------------------------------------------------
// SDK configuration
// ---------------------------------------------------------------------------

/** Options passed to `createDelegatedWallet`. */
export interface WalletOptions {
  /** Target CKB network. */
  readonly network: Network;

  /** Override the default CKB RPC endpoint. */
  readonly rpcUrl?: string;
}

// ---------------------------------------------------------------------------
// Error hierarchy
// ---------------------------------------------------------------------------

/**
 * Base error class for the Warden SDK.
 * Every SDK function throws a subclass of this -- never a bare `Error` and
 * never `unknown`.
 */
export class WardenError extends Error {
  /** Stable machine-readable error name. */
  override readonly name: string = "WardenError";

  constructor(message: string) {
    super(message);
    // Restore prototype chain broken by extending built-in Error.
    Object.setPrototypeOf(this, new.target.prototype);
  }

  /**
   * Map a numeric lock-script error code (returned on-chain) to the
   * corresponding `WardenError` subclass instance.
   *
   * @param code - The `i8` error code from the CKB lock script.
   * @returns A concrete `WardenError` subclass with a descriptive message.
   */
  static fromLockScriptCode(code: number): WardenError {
    switch (code) {
      case 1:
        return new TransactionRejectedError(
          "Invalid signature: witness signature does not match agent_pubkey_hash or owner_lock_hash (lock script code 1)."
        );
      case 2:
        return new PolicyExpiredError(
          "Policy expired: current epoch is at or past the policy's expiry_epoch (lock script code 2)."
        );
      case 3:
        return new InsufficientBudgetError(
          "Daily limit exceeded: transaction spend plus rolling 24h spend exceeds daily_limit_ckb (lock script code 3)."
        );
      case 4:
        return new InsufficientBudgetError(
          "Total limit exceeded: new spent_total would exceed total_limit_ckb (lock script code 4)."
        );
      case 5:
        return new SerializationError(
          "Unsupported policy version: version byte is not 0x01 (lock script code 5)."
        );
      case 6:
        return new SerializationError(
          "Invalid policy data: cell data is too short or contains an invalid field value (lock script code 6)."
        );
      case 7:
        return new TransactionRejectedError(
          "Missing change cell: no valid change cell found in outputs and signer is not the owner (lock script code 7)."
        );
      case 8:
        return new TransactionRejectedError(
          "Spent-total mismatch: change cell spent_total does not equal old value plus actual spend (lock script code 8)."
        );
      case 9:
        return new WhitelistViolationError(
          "Whitelist violation: an output destination lock hash is not in the policy whitelist (lock script code 9)."
        );
      case 10:
        return new TransactionRejectedError(
          "Token transfers not allowed: allow_token_transfers is false but an input has a type script (lock script code 10)."
        );
      case 11:
        return new TransactionRejectedError(
          "Change cell tampered: change cell data differs from input in fields other than spent_total (lock script code 11)."
        );
      default:
        return new WardenError(
          `Unknown lock script error code ${code}. This may indicate a version mismatch between the SDK and the on-chain lock script.`
        );
    }
  }
}

/** Thrown when a policy fails builder-time validation. */
export class PolicyValidationError extends WardenError {
  override readonly name = "PolicyValidationError" as const;
}

/** Thrown when serialization or deserialization of policy bytes fails. */
export class SerializationError extends WardenError {
  override readonly name = "SerializationError" as const;
}

/** Thrown when a submitted transaction is rejected by the lock script. */
export class TransactionRejectedError extends WardenError {
  override readonly name = "TransactionRejectedError" as const;
}

/** Thrown when a transfer would exceed the daily or total budget. */
export class InsufficientBudgetError extends WardenError {
  override readonly name = "InsufficientBudgetError" as const;
}

/** Thrown when the policy's expiry epoch has passed. */
export class PolicyExpiredError extends WardenError {
  override readonly name = "PolicyExpiredError" as const;
}

/** Thrown when a destination is not in the policy's whitelist. */
export class WhitelistViolationError extends WardenError {
  override readonly name = "WhitelistViolationError" as const;
}

/** Thrown when a CKB RPC call fails. */
export class RpcError extends WardenError {
  override readonly name = "RpcError" as const;

  /** The underlying HTTP status code, if available. */
  readonly statusCode?: number;

  constructor(message: string, statusCode?: number) {
    super(message);
    this.statusCode = statusCode;
  }
}
