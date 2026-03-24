/**
 * @module warden-sdk
 *
 * Delegated Spending Agent SDK for CKB.
 *
 * Public API surface — re-exports from internal modules.
 * Import from `"warden-sdk"` in application code.
 */

// Policy builder & serialization
export { PolicyBuilder, serializePolicy, deserializePolicy } from "./policy.js";

// Types (re-exported as type-only where applicable)
export type {
  DelegatedPolicy,
  DelegatedWallet,
  WalletOptions,
  Network,
  Hex,
} from "./types.js";

// Error classes (value exports — these are instantiated at runtime)
export {
  WardenError,
  PolicyValidationError,
  SerializationError,
  TransactionRejectedError,
  InsufficientBudgetError,
  PolicyExpiredError,
  WhitelistViolationError,
  RpcError,
} from "./types.js";

// Wallet deployment & creation
export {
  createDelegatedWallet,
  deployLockScript,
  setDeployedCodeHash,
  getDeployedCodeHash,
  getDeployedScriptOutPoint,
  createClient,
  estimateMinimumCapacity,
} from "./wallet.js";

// Agent executor
export { AgentExecutor } from "./agent.js";

// Agent executor result types
export type {
  TransferResult,
  BudgetSnapshot,
  TransactionHistoryEntry,
} from "./agent.js";
