# Warden

**On-chain enforced spending limits for AI agents on CKB.**

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](../LICENSE)
[![CKB Testnet](https://img.shields.io/badge/CKB-Testnet-green.svg)](https://pudge.explorer.nervos.org/)

Warden is an open-source SDK that lets developers give AI agents scoped, on-chain-enforced spending mandates on CKB. An agent can transact autonomously within its policy limits, but the CKB lock script makes it **physically impossible** for the agent to exceed its permissions -- even if compromised.

---

## Why This Matters

On most blockchains, delegating spending authority means trusting a smart contract not to drain your funds. CKB is different. Every asset on CKB is protected by a **lock script** -- a program that must return success before any cell can be spent. Warden turns this into a programmable policy system:

1. You define exactly what the agent can do (daily limit, total cap, whitelist, expiry).
2. The policy is committed to on-chain cell data.
3. The lock script enforces every constraint on every transaction.
4. No trust required. The chain is the enforcer.

This is the correct foundation for autonomous agents that handle real funds.

---

## Quick Start

### Install

```bash
npm install warden-sdk
```

### Create a policy, deploy a wallet, and make a transfer

```typescript
import {
  PolicyBuilder,
  createDelegatedWallet,
  deployLockScript,
  AgentExecutor,
} from "warden-sdk";
import { ccc } from "@ckb-ccc/core";

// 1. Build a spending policy
const policy = new PolicyBuilder()
  .ownerLockHash(ownerLockHash)       // 32-byte BLAKE2b-256 of owner's lock script
  .agentPubkeyHash(agentPubkeyHash)   // 20-byte blake160 of agent's secp256k1 pubkey
  .dailyLimit(100n)                    // 100 CKB per day
  .totalLimit(1000n)                   // 1,000 CKB lifetime cap
  .expiresInDays(30)                   // Policy valid for 30 days
  .build();

// 2. Deploy the lock script binary (one-time)
const ownerSigner = new ccc.SignerCkbPrivateKey(client, ownerPrivateKey);
await deployLockScript(lockScriptBinary, ownerSigner, { network: "testnet" });

// 3. Create the delegated wallet cell
const wallet = await createDelegatedWallet(policy, ownerSigner, {
  network: "testnet",
});

// 4. Give the agent its executor
const agent = new AgentExecutor(wallet, agentPrivateKey, client);
const result = await agent.transfer(recipientAddress, 10n); // 10 CKB
console.log(`Transaction: ${result.txHash}`);
```

Every step above is enforced by the chain. If the agent tries to exceed its daily limit, the lock script rejects the transaction with error code `21` (`DailyLimitExceeded`).

---

## How It Works

```
User                     SDK                       CKB Chain
  |                       |                           |
  |-- define policy ----->|                           |
  |                       |-- deploy lock script ---->|
  |                       |-- create wallet cell ---->|
  |                       |                           |
  |   Agent               |                           |
  |     |-- transfer() -->|                           |
  |                       |-- build transaction ----->|
  |                       |   (sign with agent key)   |
  |                       |                           |
  |                       |   Lock script runs:       |
  |                       |   1. Verify signature     |
  |                       |   2. Check expiry         |
  |                       |   3. Check token rules    |
  |                       |   4. Check whitelist      |
  |                       |   5. Check daily limit    |
  |                       |   6. Check total limit    |
  |                       |   7. Validate change cell |
  |                       |                           |
  |                       |<--- tx confirmed ---------|
  |     |<-- result ------|                           |
```

The lock script is the source of truth. The SDK performs client-side checks for fast feedback, but the chain is the ultimate enforcer.

---

## API Reference

### `PolicyBuilder`

Fluent builder for constructing a validated `DelegatedPolicy`. All fields are validated at build time.

```typescript
const policy = new PolicyBuilder()
  .ownerLockHash(hash)           // Required. 32-byte Uint8Array.
  .agentPubkeyHash(hash)         // Required. 20-byte Uint8Array.
  .dailyLimit(100n)              // Required. Whole CKB units, must be > 0.
  .totalLimit(1000n)             // Required. Whole CKB units, must be >= dailyLimit.
  .expiresInDays(30)             // Required (or use expiresAtEpoch).
  .whitelist([lockHash1])        // Optional. Array of 32-byte lock hashes. Empty = any destination.
  .allowTokenTransfers(true)     // Optional. Default: false.
  .build();                      // Returns DelegatedPolicy. Throws PolicyValidationError on invalid input.
```

**Methods:**

| Method | Parameters | Description |
|---|---|---|
| `ownerLockHash(hash)` | `Uint8Array` (32 bytes) | BLAKE2b-256 hash of the owner's lock script. Rejects all-zeros. |
| `agentPubkeyHash(hash)` | `Uint8Array` (20 bytes) | blake160 of the agent's compressed secp256k1 public key. Rejects all-zeros. |
| `dailyLimit(ckb)` | `bigint` | Max CKB spendable per rolling 24-hour window. Converted to shannons internally. |
| `totalLimit(ckb)` | `bigint` | Hard cap on lifetime spend. Must be >= `dailyLimit`. |
| `expiresInDays(days)` | `number` | Approximate expiry using ~6 epochs/day. For precision, use `expiresAtEpoch()`. |
| `expiresAtEpoch(epoch)` | `bigint` | Raw CKB `EpochNumberWithFraction` value. Use when you have queried the chain. |
| `whitelist(hashes)` | `Uint8Array[]` | Lock hashes of permitted destinations. Max 256 entries. Accumulates across calls. |
| `allowTokenTransfers(allow)` | `boolean` | Whether the agent may transfer UDT/xUDT tokens. Default `false`. |
| `build()` | -- | Validates all fields, returns an immutable `DelegatedPolicy`. |

---

### `deployLockScript()`

Deploy the compiled RISC-V lock script binary to CKB. This is a one-time operation per lock script version.

```typescript
import { deployLockScript } from "warden-sdk";
import fs from "node:fs";

const binary = fs.readFileSync("path/to/delegated-lock");
const { txHash, outPoint } = await deployLockScript(binary, ownerSigner, {
  network: "testnet",
});
// The code hash and outpoint are automatically registered for subsequent calls.
```

**Parameters:**

| Parameter | Type | Description |
|---|---|---|
| `scriptBinary` | `Uint8Array` | The raw RISC-V lock script binary. |
| `signer` | `ccc.Signer` | A funded CCC signer that pays for the deployment cell. |
| `options` | `WalletOptions` | `{ network: "testnet" | "mainnet", rpcUrl?: string }` |

**Returns:** `{ txHash: string, outPoint: { txHash: string, index: number } }`

---

### `createDelegatedWallet()`

Create a delegated wallet cell on CKB. The cell's data encodes the policy; the cell's lock script points to the deployed delegated lock.

```typescript
import { createDelegatedWallet } from "warden-sdk";

const wallet = await createDelegatedWallet(policy, ownerSigner, {
  network: "testnet",
});
// wallet.cellOutPoint — the on-chain location of the policy cell
// wallet.lockScript   — the full lock script protecting the cell
// wallet.policy       — the policy governing this wallet
```

**Parameters:**

| Parameter | Type | Description |
|---|---|---|
| `policy` | `DelegatedPolicy` | A validated policy from `PolicyBuilder.build()`. |
| `ownerSigner` | `ccc.Signer` | The owner's funded signer. |
| `options` | `WalletOptions` | Network and optional RPC URL. |

**Returns:** `DelegatedWallet` -- a handle consumed by `AgentExecutor`.

**Throws:** `WardenError` if the lock script has not been deployed. `RpcError` on CKB RPC failure.

---

### `AgentExecutor`

Executes transactions on behalf of an agent within policy bounds. Holds the agent's private key and tracks the on-chain policy cell.

```typescript
import { AgentExecutor } from "warden-sdk";

const agent = new AgentExecutor(wallet, agentPrivateKey, client);
```

**Constructor Parameters:**

| Parameter | Type | Description |
|---|---|---|
| `wallet` | `DelegatedWallet` | Handle from `createDelegatedWallet()`. |
| `agentPrivateKey` | `string` | The agent's secp256k1 private key (hex). |
| `client` | `ccc.Client` (optional) | CCC client. Defaults to testnet. |

#### `agent.transfer(recipientAddress, amountCkb)`

Transfer CKB from the delegated wallet to a recipient.

```typescript
const result = await agent.transfer(
  "ckt1qzda0cr08m85hc8jlnfp3zer7xulejywt49kt2rr0vthywaa50xws...",
  10n // 10 CKB
);
console.log(result.txHash);         // On-chain transaction hash
console.log(result.amountShannons); // Amount transferred in shannons
console.log(result.newSpentTotal);  // Updated cumulative spend
```

**Throws:**
- `InsufficientBudgetError` -- daily or total limit would be exceeded
- `WhitelistViolationError` -- recipient not in the policy whitelist
- `RpcError` -- CKB RPC call failed

#### `agent.checkBudget()`

Query the remaining budget from on-chain data.

```typescript
const budget = await agent.checkBudget();
console.log(`Daily remaining: ${budget.dailyRemaining} shannons`);
console.log(`Total remaining: ${budget.totalRemaining} shannons`);
console.log(`Spent so far:    ${budget.spentTotal} shannons`);
```

**Returns:** `BudgetSnapshot` with fields `dailyRemaining`, `totalRemaining`, `dailyLimit`, `totalLimit`, `spentTotal`, `dailySpent`.

#### `agent.getTransactionHistory(limit?)`

Query the CKB indexer for transactions involving this delegated wallet.

```typescript
const history = await agent.getTransactionHistory(10);
for (const entry of history) {
  console.log(`${entry.txHash} — block ${entry.blockNumber}`);
}
```

**Returns:** `TransactionHistoryEntry[]` with fields `txHash`, `amount`, `blockNumber`.

#### `agent.getPolicy()`

Returns the current `DelegatedPolicy` as last seen on-chain or after the most recent transfer.

#### `agent.getCurrentOutPoint()`

Returns the current cell outpoint of the policy cell. This changes after every transfer.

---

### Utility Functions

| Function | Description |
|---|---|
| `serializePolicy(policy)` | Serialize a `DelegatedPolicy` to its canonical byte representation. |
| `deserializePolicy(data)` | Deserialize raw cell data back into a `DelegatedPolicy`. |
| `setDeployedCodeHash(codeHash, outPoint?)` | Manually register a previously deployed lock script. |
| `getDeployedCodeHash()` | Get the current deployed code hash, or `null`. |
| `getDeployedScriptOutPoint()` | Get the outpoint of the deployed script binary, or `null`. |
| `createClient(options)` | Create a CCC client for the specified network. |
| `estimateMinimumCapacity(policy)` | Calculate the minimum CKB capacity required for a delegated wallet cell. |

---

### Error Classes

Every SDK function throws a subclass of `WardenError` -- never a bare `Error` and never `unknown`.

| Class | When Thrown |
|---|---|
| `WardenError` | Base class. Also thrown for unknown lock script error codes. |
| `PolicyValidationError` | `PolicyBuilder` field validation fails. |
| `SerializationError` | Policy serialization or deserialization fails. |
| `TransactionRejectedError` | Lock script rejects the transaction (signature, change cell, token rules). |
| `InsufficientBudgetError` | Transfer would exceed daily or total limit. |
| `PolicyExpiredError` | Policy expiry epoch has passed. |
| `WhitelistViolationError` | Destination not in the policy whitelist. |
| `RpcError` | CKB RPC call fails. Includes optional `statusCode` field. |

Lock script error codes are mapped to SDK errors via `WardenError.fromLockScriptCode(code)`:

```typescript
try {
  await agent.transfer(recipient, 200n);
} catch (err) {
  if (err instanceof InsufficientBudgetError) {
    console.log("Over budget:", err.message);
  }
}
```

---

## Policy Schema

The `DelegatedPolicy` is serialized to a fixed binary format stored as CKB cell data. The lock script reads this format directly.

| Field | Offset | Size | Type |
|---|---|---|---|
| `version` | 0 | 1 | `u8` (must be `1`) |
| `owner_lock_hash` | 1 | 32 | `[u8; 32]` |
| `agent_pubkey_hash` | 33 | 20 | `[u8; 20]` |
| `daily_limit_ckb` | 53 | 8 | `u64 LE` (shannons) |
| `total_limit_ckb` | 61 | 8 | `u64 LE` (shannons) |
| `expiry_epoch` | 69 | 8 | `u64 LE` (EpochNumberWithFraction) |
| `allow_token_transfers` | 77 | 1 | `u8` (`0` or `1`) |
| `spent_total` | 78 | 8 | `u64 LE` (shannons) |
| `whitelist_count` | 86 | 4 | `u32 LE` |
| `whitelist` | 90 | N * 32 | `[[u8; 32]; N]` |

Minimum size: 90 bytes (no whitelist). See [POLICY_SCHEMA.md](./POLICY_SCHEMA.md) for the full specification, encoding details, epoch format, and test vectors.

---

## Lock Script Verification Checks

The on-chain lock script enforces these checks on every transaction. If any check fails, the transaction is rejected and the error code is returned.

| # | Check | Error Code | Description |
|---|---|---|---|
| 1 | **Signature** | 10-13 | The witness must contain a valid 65-byte secp256k1 signature from the agent or owner. |
| 2 | **Owner escape hatch** | -- | If the signer is the owner, all policy checks are bypassed (emergency recovery). |
| 3 | **Expiry** | 20 | Current CKB epoch must be less than `expiry_epoch`. |
| 4 | **Token transfers** | 24 | If `allow_token_transfers` is false, no input may have a type script. |
| 5 | **Whitelist** | 23 | If whitelist is non-empty, all non-change outputs must be in the whitelist. |
| 6 | **Spending limits** | 21, 22, 30, 31 | Daily limit, total limit, change-cell presence, and `spent_total` integrity. |

See [ARCHITECTURE.md](./ARCHITECTURE.md) for the full technical deep-dive.

---

## Demo

The demo connects the Warden SDK to the Claude API, showing a real autonomous agent that makes CKB payments within its policy limits.

### Run it

```bash
export ANTHROPIC_API_KEY=sk-ant-...
npm run demo
```

### What it shows

1. The agent receives a natural language task (e.g., "Pay Alice 20 CKB, then pay Bob 30 CKB").
2. Claude interprets the task and calls `transfer()`, `check_budget()`, and `get_transaction_history()` via tool use.
3. The mock agent enforces the same policy checks the on-chain lock script would.
4. Console output shows each transaction hash, recipient, amount, and remaining budget.
5. If a transfer exceeds the daily or total limit, the agent explains the rejection.

Select a specific demo scenario:

```bash
npm run demo -- 0   # Scheduled Payments (default)
npm run demo -- 1   # Budget Management
```

---

## Development

### Prerequisites

- **Rust** (with `riscv64imac-unknown-none-elf` target for the lock script)
- **Node.js** >= 18
- **npm** >= 9

### Project structure

```
warden/
  contracts/delegated-lock/    Rust lock script (RISC-V binary)
  sdk/                         TypeScript SDK (warden-sdk)
  demo/                        Claude-powered agent demo
  tests/                       Unit and integration tests
  docs/                        Documentation (you are here)
```

### Build the lock script

```bash
cd contracts/delegated-lock
cargo build --target riscv64imac-unknown-none-elf --release
```

### Build the SDK

```bash
cd sdk
npm install
npm run build
```

### Run tests

```bash
# Unit tests
npm test

# Integration tests (requires CKB Testnet)
npm run test:integration
```

---

## Architecture

For a technical deep-dive into the lock script verification pipeline, the change-cell pattern, signature verification, and the security model, see [ARCHITECTURE.md](./ARCHITECTURE.md).

---

## License

[MIT](../LICENSE)

---

*Built for the Claw & Order: CKB AI Agent Hackathon.*
*Stack: Rust, TypeScript, CKB, Claude API.*
