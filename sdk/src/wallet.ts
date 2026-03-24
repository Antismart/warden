/**
 * @module wallet
 *
 * Deployment and creation of delegated wallet cells on CKB.
 *
 * `deployLockScript()` publishes the compiled lock script binary to the chain.
 * `createDelegatedWallet()` creates a cell whose data encodes a `DelegatedPolicy`
 * and whose lock points to the deployed delegated lock script.
 *
 * Both functions operate via the CCC SDK and require a funded `ccc.Signer`.
 */

import { ccc } from "@ckb-ccc/core";
import type { DelegatedPolicy, DelegatedWallet, WalletOptions } from "./types.js";
import { serializePolicy } from "./policy.js";
import { RpcError, WardenError } from "./types.js";

// ---------------------------------------------------------------------------
// Deployed code hash registry
// ---------------------------------------------------------------------------

/**
 * The blake2b-256 hash of the deployed lock script binary (data hash).
 * Must be set via `setDeployedCodeHash()` or returned from `deployLockScript()`
 * before calling `createDelegatedWallet()`.
 */
let DEPLOYED_CODE_HASH: string | null = null;

/**
 * The on-chain outpoint where the lock script binary lives.
 * Required as a cell dep in every transaction that uses the lock.
 */
let DEPLOYED_SCRIPT_OUT_POINT: { txHash: string; index: number } | null = null;

/**
 * Register the code hash of the deployed lock script.
 * This must be called before `createDelegatedWallet()`.
 *
 * @param codeHash - The blake2b-256 hash of the lock script binary (hex, 0x-prefixed).
 * @param scriptOutPoint - The on-chain outpoint of the cell containing the script binary.
 */
export function setDeployedCodeHash(
  codeHash: string,
  scriptOutPoint?: { txHash: string; index: number },
): void {
  DEPLOYED_CODE_HASH = codeHash;
  if (scriptOutPoint) {
    DEPLOYED_SCRIPT_OUT_POINT = scriptOutPoint;
  }
}

/**
 * Get the current deployed code hash, or `null` if not yet set.
 */
export function getDeployedCodeHash(): string | null {
  return DEPLOYED_CODE_HASH;
}

/**
 * Get the on-chain outpoint of the deployed script binary, or `null` if not set.
 */
export function getDeployedScriptOutPoint(): { txHash: string; index: number } | null {
  return DEPLOYED_SCRIPT_OUT_POINT;
}

// ---------------------------------------------------------------------------
// Client factory
// ---------------------------------------------------------------------------

/**
 * Create a CCC client for the specified network.
 *
 * @param options - Network and optional RPC URL override.
 * @returns A `ccc.Client` connected to the requested CKB network.
 */
export function createClient(options: WalletOptions): ccc.Client {
  if (options.rpcUrl) {
    // ClientJsonRpc accepts a URL string directly.
    return new ccc.ClientPublicTestnet({ url: options.rpcUrl });
  }
  return options.network === "testnet"
    ? new ccc.ClientPublicTestnet()
    : new ccc.ClientPublicMainnet();
}

// ---------------------------------------------------------------------------
// Lock script deployment
// ---------------------------------------------------------------------------

/**
 * Deploy the compiled lock script binary to CKB.
 *
 * The binary is stored in a cell's data field, locked by the deployer's
 * default lock. The blake2b-256 hash of the binary becomes the `code_hash`
 * used in every delegated lock script instance.
 *
 * After successful deployment, `DEPLOYED_CODE_HASH` and
 * `DEPLOYED_SCRIPT_OUT_POINT` are automatically set.
 *
 * @param scriptBinary - The raw RISC-V lock script binary (`.elf` / flat binary).
 * @param signer - A funded CCC signer that will pay for the deployment cell.
 * @param options - Network / RPC options.
 * @returns The transaction hash and the outpoint of the deployment cell.
 */
export async function deployLockScript(
  scriptBinary: Uint8Array,
  signer: ccc.Signer,
  options: WalletOptions,
): Promise<{ txHash: string; outPoint: { txHash: string; index: number } }> {
  try {
    // Compute the data hash of the binary — this becomes the code_hash.
    const dataHash = ccc.hashCkb(scriptBinary);

    // Build a transaction with one output: the script binary cell.
    // The cell is locked by the signer's default lock so only the
    // deployer can consume it (though it will be referenced as a
    // cell dep, not consumed, during normal operation).
    const deployerAddress = await signer.getRecommendedAddressObj();
    const deployerLock = deployerAddress.script;

    const outputDataHex = ccc.hexFrom(scriptBinary);

    const tx = ccc.Transaction.from({
      outputs: [{ lock: deployerLock }],
      outputsData: [outputDataHex],
    });

    // Auto-calculate capacity for the output based on occupied size.
    // CellOutput.from with capacity=0 and outputData auto-calculates.
    tx.outputs[0] = ccc.CellOutput.from(
      { lock: deployerLock },
      outputDataHex,
    );

    // Complete inputs (gather enough CKB from the signer's cells).
    await tx.completeInputsByCapacity(signer);

    // Add fee and change.
    await tx.completeFeeBy(signer);

    // Send the transaction.
    const txHash = await signer.sendTransaction(tx);

    // The script cell is at output index 0.
    const outPoint = { txHash, index: 0 };

    // Auto-register the deployment.
    DEPLOYED_CODE_HASH = dataHash;
    DEPLOYED_SCRIPT_OUT_POINT = outPoint;

    return { txHash, outPoint };
  } catch (err: unknown) {
    if (err instanceof WardenError) throw err;
    throw new RpcError(
      `Failed to deploy lock script: ${err instanceof Error ? err.message : String(err)}`,
    );
  }
}

// ---------------------------------------------------------------------------
// Delegated wallet creation
// ---------------------------------------------------------------------------

/**
 * Build the 40-byte script args for the delegated lock script.
 *
 * Layout (per POLICY_SCHEMA.md Section 4):
 *   bytes [0..20):  agent_pubkey_hash
 *   bytes [20..40): blake160(owner_lock_hash)
 *
 * @param policy - The policy whose identity fields are used.
 * @returns A 40-byte `Uint8Array` suitable for the lock script args.
 */
function buildScriptArgs(policy: DelegatedPolicy): Uint8Array {
  const args = new Uint8Array(40);

  // First 20 bytes: agent_pubkey_hash (already 20 bytes in the policy).
  args.set(policy.agentPubkeyHash, 0);

  // Next 20 bytes: blake160 of the full 32-byte owner_lock_hash.
  // blake160 = first 20 bytes of blake2b-256.
  const ownerHashHex = ccc.hashCkb(policy.ownerLockHash);
  const ownerHashBytes = ccc.bytesFrom(ownerHashHex);
  args.set(ownerHashBytes.slice(0, 20), 20);

  return args;
}

/**
 * Create a delegated wallet by deploying a cell whose data field encodes
 * the policy and whose lock script is the delegated lock.
 *
 * This is the primary entry point for setting up agent spending on CKB.
 *
 * @param policy - A fully-validated `DelegatedPolicy` (from `PolicyBuilder.build()`).
 * @param ownerSigner - A funded CCC signer representing the wallet owner.
 * @param options - Network / RPC options.
 * @returns A `DelegatedWallet` handle consumed by `AgentExecutor`.
 * @throws {WardenError} If the lock script has not been deployed yet.
 * @throws {RpcError} If a CKB RPC call fails.
 */
export async function createDelegatedWallet(
  policy: DelegatedPolicy,
  ownerSigner: ccc.Signer,
  options: WalletOptions,
): Promise<DelegatedWallet> {
  if (!DEPLOYED_CODE_HASH) {
    throw new WardenError(
      "Lock script not deployed. Call setDeployedCodeHash() or deployLockScript() first.",
    );
  }

  try {
    // 1. Serialize the policy to bytes.
    const policyBytes = serializePolicy(policy);
    const policyDataHex = ccc.hexFrom(policyBytes);

    // 2. Build lock script args (40 bytes).
    const scriptArgs = buildScriptArgs(policy);
    const argsHex = ccc.hexFrom(scriptArgs);

    // 3. Construct the delegated lock script.
    //    hash_type = "data1" because code_hash is the data hash of the binary.
    const lockScript = new ccc.Script(
      ccc.hexFrom(DEPLOYED_CODE_HASH),
      "data1",
      argsHex,
    );

    // 4. Build the output cell.
    //    Capacity is auto-calculated from occupied size + data size.
    const output = ccc.CellOutput.from({ lock: lockScript }, policyDataHex);

    // 5. Build the transaction.
    const tx = ccc.Transaction.from({
      outputs: [output],
      outputsData: [policyDataHex],
    });

    // 6. Add the lock script binary as a cell dep (code dep).
    //    This is not strictly needed at creation time (the lock only runs
    //    when the cell is *consumed*), but we include it for completeness
    //    if the outpoint is known.
    if (DEPLOYED_SCRIPT_OUT_POINT) {
      tx.addCellDeps({
        outPoint: {
          txHash: DEPLOYED_SCRIPT_OUT_POINT.txHash,
          index: DEPLOYED_SCRIPT_OUT_POINT.index,
        },
        depType: "code",
      });
    }

    // 7. Complete inputs from the owner's wallet.
    await tx.completeInputsByCapacity(ownerSigner);

    // 8. Add transaction fee + change.
    await tx.completeFeeBy(ownerSigner);

    // 9. Send.
    const txHash = await ownerSigner.sendTransaction(tx);

    // 10. The delegated cell is output index 0.
    const cellOutPoint = { txHash, index: 0 };

    return {
      lockScript: {
        codeHash: lockScript.codeHash,
        hashType: lockScript.hashType,
        args: lockScript.args,
      },
      codeHash: lockScript.codeHash,
      policy,
      cellOutPoint,
    };
  } catch (err: unknown) {
    if (err instanceof WardenError) throw err;
    throw new RpcError(
      `Failed to create delegated wallet: ${err instanceof Error ? err.message : String(err)}`,
    );
  }
}

/**
 * Calculate the minimum CKB capacity required for a delegated wallet cell.
 *
 * This is useful for pre-checking that the owner has enough balance before
 * attempting to create the wallet.
 *
 * @param policy - The policy to estimate capacity for.
 * @returns The minimum capacity in shannons.
 */
export function estimateMinimumCapacity(policy: DelegatedPolicy): bigint {
  const policyBytes = serializePolicy(policy);
  // Cell overhead: 8 (capacity) + 33 (code_hash + hash_type) + args_length + data_length
  // Script args = 40 bytes. Lock script occupied = 33 + 40 = 73 bytes.
  // Base cell = 8 bytes for capacity field.
  // Total occupied = 8 + 73 + policyBytes.length
  const occupiedBytes = 8 + 33 + 40 + policyBytes.length;
  // CKB capacity is denominated in shannons; 1 byte of occupied space = 1 CKB = 10^8 shannons.
  return BigInt(occupiedBytes) * 100_000_000n;
}
