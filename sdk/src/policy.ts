/**
 * @module policy
 *
 * PolicyBuilder — fluent builder for constructing a `DelegatedPolicy`.
 * serializePolicy / deserializePolicy — byte-level (de)serialization that
 * matches the on-chain Rust lock script format exactly.
 *
 * Byte layout reference: `docs/POLICY_SCHEMA.md`.
 */

import type { DelegatedPolicy } from "./types.js";
import { PolicyValidationError, SerializationError } from "./types.js";

// ---------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------

/** Number of shannons in one CKB. */
const SHANNONS_PER_CKB = 100_000_000n;

/** Minimum serialized policy size (no whitelist entries). */
const MIN_POLICY_BYTES = 90;

/** Size of a single whitelist entry (BLAKE2b-256 hash). */
const WHITELIST_ENTRY_BYTES = 32;

/** Maximum number of whitelist entries the builder will accept. */
const MAX_WHITELIST_ENTRIES = 256;

/** Size of the owner lock hash field in bytes. */
const OWNER_LOCK_HASH_BYTES = 32;

/** Size of the agent pubkey hash field in bytes. */
const AGENT_PUBKEY_HASH_BYTES = 20;

// Byte offsets (from POLICY_SCHEMA.md section 2)
const OFF_VERSION = 0;
const OFF_OWNER_LOCK_HASH = 1;
const OFF_AGENT_PUBKEY_HASH = 33;
const OFF_DAILY_LIMIT = 53;
const OFF_TOTAL_LIMIT = 61;
const OFF_EXPIRY_EPOCH = 69;
const OFF_ALLOW_TOKEN_TRANSFERS = 77;
const OFF_SPENT_TOTAL = 78;
const OFF_WHITELIST_COUNT = 86;
const OFF_WHITELIST_DATA = 90;

// ---------------------------------------------------------------------------
// Epoch helpers
// ---------------------------------------------------------------------------

/**
 * Encode an epoch number (with index=0, length=1) into the
 * `EpochNumberWithFraction` u64 format used by CKB.
 *
 * ```
 * value = epoch_number | (epoch_index << 24) | (epoch_length << 40)
 * ```
 *
 * Setting index=0, length=1 means "the start of that epoch".
 *
 * @param epochNumber - The epoch number to encode.
 * @returns The packed u64 value.
 */
function encodeEpochStart(epochNumber: bigint): bigint {
  // epoch_number occupies bits [23:0]
  // epoch_index = 0 occupies bits [39:24]
  // epoch_length = 1 occupies bits [55:40]
  return epochNumber | (0n << 24n) | (1n << 40n);
}

// ---------------------------------------------------------------------------
// PolicyBuilder
// ---------------------------------------------------------------------------

/**
 * Fluent builder for constructing a validated `DelegatedPolicy`.
 *
 * Usage:
 * ```ts
 * const policy = new PolicyBuilder()
 *   .ownerLockHash(ownerHash)
 *   .agentPubkeyHash(agentHash)
 *   .dailyLimit(100n)   // 100 CKB
 *   .totalLimit(1000n)  // 1000 CKB
 *   .expiresInDays(30)
 *   .build();
 * ```
 */
export class PolicyBuilder {
  private _ownerLockHash?: Uint8Array;
  private _agentPubkeyHash?: Uint8Array;
  private _dailyLimit?: bigint;
  private _totalLimit?: bigint;
  private _expiryEpoch?: bigint;
  private _whitelist: Uint8Array[] = [];
  private _allowTokenTransfers: boolean = false;

  /**
   * Set the owner's lock script hash. Must be exactly 32 bytes.
   *
   * @param hash - BLAKE2b-256 hash of the owner's lock script.
   * @returns `this` for method chaining.
   */
  ownerLockHash(hash: Uint8Array): this {
    if (hash.length !== OWNER_LOCK_HASH_BYTES) {
      throw new PolicyValidationError(
        `ownerLockHash must be exactly ${OWNER_LOCK_HASH_BYTES} bytes, got ${hash.length}.`
      );
    }
    if (hash.every((b) => b === 0)) {
      throw new PolicyValidationError(
        "ownerLockHash must not be all zeros — no owner could sign for it."
      );
    }
    this._ownerLockHash = new Uint8Array(hash);
    return this;
  }

  /**
   * Set the agent's public key hash (blake160). Must be exactly 20 bytes.
   *
   * @param hash - blake160 of the agent's compressed secp256k1 public key.
   * @returns `this` for method chaining.
   */
  agentPubkeyHash(hash: Uint8Array): this {
    if (hash.length !== AGENT_PUBKEY_HASH_BYTES) {
      throw new PolicyValidationError(
        `agentPubkeyHash must be exactly ${AGENT_PUBKEY_HASH_BYTES} bytes, got ${hash.length}.`
      );
    }
    if (hash.every((b) => b === 0)) {
      throw new PolicyValidationError(
        "agentPubkeyHash must not be all zeros — no agent could authenticate."
      );
    }
    this._agentPubkeyHash = new Uint8Array(hash);
    return this;
  }

  /**
   * Set the daily spending limit in whole CKB units.
   * Internally converted to shannons (multiplied by 10^8).
   *
   * @param ckb - Maximum CKB per rolling 24-hour epoch window. Must be > 0.
   * @returns `this` for method chaining.
   */
  dailyLimit(ckb: bigint): this {
    if (ckb <= 0n) {
      throw new PolicyValidationError(
        `dailyLimit must be greater than 0, got ${ckb}.`
      );
    }
    this._dailyLimit = ckb * SHANNONS_PER_CKB;
    return this;
  }

  /**
   * Set the total (lifetime) spending limit in whole CKB units.
   * Internally converted to shannons (multiplied by 10^8).
   *
   * @param ckb - Hard cap on total spend. Must be > 0.
   * @returns `this` for method chaining.
   */
  totalLimit(ckb: bigint): this {
    if (ckb <= 0n) {
      throw new PolicyValidationError(
        `totalLimit must be greater than 0, got ${ckb}.`
      );
    }
    this._totalLimit = ckb * SHANNONS_PER_CKB;
    return this;
  }

  /**
   * Set the policy expiry as a number of days from now.
   * Approximates the CKB epoch based on ~4 hours per epoch (6 epochs/day).
   *
   * @param days - Number of days until the policy expires. Must be > 0.
   * @returns `this` for method chaining.
   */
  expiresInDays(days: number): this {
    if (!Number.isFinite(days) || days <= 0) {
      throw new PolicyValidationError(
        `expiresInDays requires a positive number of days, got ${days}.`
      );
    }
    // CKB produces roughly 6 epochs per day (~4 hours per epoch).
    // We use a conservative estimate; the exact epoch can be refined
    // by querying the chain at deployment time.
    const EPOCHS_PER_DAY = 6;
    // We don't know the current epoch here, so we store a relative
    // offset. The build() method will encode it. For now we store
    // the raw epoch number assuming epoch 0 start; the caller should
    // add the current epoch before deploying.
    //
    // Since we can't query the chain in a pure builder, we store
    // the epoch count as an absolute number. Callers should use
    // expiresAtEpoch() with a chain-queried current epoch for
    // production use. This convenience method is best-effort.
    const epochOffset = BigInt(Math.ceil(days * EPOCHS_PER_DAY));
    // Store as a sentinel — we encode with index=0, length=1 at build time.
    // Note: In production the SDK wallet creation function will add the
    // current on-chain epoch to this offset.
    this._expiryEpoch = encodeEpochStart(epochOffset);
    return this;
  }

  /**
   * Set the expiry as a raw CKB epoch (already in `EpochNumberWithFraction`
   * u64 encoding). Use this when you have queried the chain for the current
   * epoch and computed the exact target.
   *
   * @param epoch - The packed `EpochNumberWithFraction` value.
   * @returns `this` for method chaining.
   */
  expiresAtEpoch(epoch: bigint): this {
    if (epoch <= 0n) {
      throw new PolicyValidationError(
        `expiresAtEpoch must be a positive value, got ${epoch}.`
      );
    }
    this._expiryEpoch = epoch;
    return this;
  }

  /**
   * Add destination lock hashes to the whitelist. Each entry must be
   * exactly 32 bytes. May be called multiple times; entries accumulate.
   *
   * @param lockHashes - Array of 32-byte BLAKE2b-256 lock script hashes.
   * @returns `this` for method chaining.
   */
  whitelist(lockHashes: Uint8Array[]): this {
    for (const hash of lockHashes) {
      if (hash.length !== WHITELIST_ENTRY_BYTES) {
        throw new PolicyValidationError(
          `Each whitelist entry must be exactly ${WHITELIST_ENTRY_BYTES} bytes, got ${hash.length}.`
        );
      }
    }
    this._whitelist.push(...lockHashes.map((h) => new Uint8Array(h)));
    if (this._whitelist.length > MAX_WHITELIST_ENTRIES) {
      throw new PolicyValidationError(
        `Whitelist may contain at most ${MAX_WHITELIST_ENTRIES} entries, got ${this._whitelist.length}.`
      );
    }
    return this;
  }

  /**
   * Allow or deny UDT/xUDT token transfers. Defaults to `false`.
   *
   * @param allow - `true` to permit token transfers; `false` to restrict
   *                to plain CKB capacity only.
   * @returns `this` for method chaining.
   */
  allowTokenTransfers(allow: boolean): this {
    this._allowTokenTransfers = allow;
    return this;
  }

  /**
   * Validate all fields and build the final `DelegatedPolicy` object.
   *
   * @returns A fully validated, immutable `DelegatedPolicy`.
   * @throws {PolicyValidationError} if any required field is missing or invalid.
   */
  build(): DelegatedPolicy {
    if (!this._ownerLockHash) {
      throw new PolicyValidationError(
        "ownerLockHash is required. Call .ownerLockHash(hash) before .build()."
      );
    }
    if (!this._agentPubkeyHash) {
      throw new PolicyValidationError(
        "agentPubkeyHash is required. Call .agentPubkeyHash(hash) before .build()."
      );
    }
    if (this._dailyLimit === undefined) {
      throw new PolicyValidationError(
        "dailyLimit is required. Call .dailyLimit(ckb) before .build()."
      );
    }
    if (this._totalLimit === undefined) {
      throw new PolicyValidationError(
        "totalLimit is required. Call .totalLimit(ckb) before .build()."
      );
    }
    if (this._expiryEpoch === undefined) {
      throw new PolicyValidationError(
        "expiry is required. Call .expiresInDays(n) or .expiresAtEpoch(e) before .build()."
      );
    }
    if (this._totalLimit < this._dailyLimit) {
      throw new PolicyValidationError(
        `totalLimit (${this._totalLimit} shannons) must be >= dailyLimit (${this._dailyLimit} shannons).`
      );
    }

    return {
      version: 1,
      ownerLockHash: new Uint8Array(this._ownerLockHash),
      agentPubkeyHash: new Uint8Array(this._agentPubkeyHash),
      dailyLimitCkb: this._dailyLimit,
      totalLimitCkb: this._totalLimit,
      expiryEpoch: this._expiryEpoch,
      allowTokenTransfers: this._allowTokenTransfers,
      spentTotal: 0n,
      whitelist: this._whitelist.map((h) => new Uint8Array(h)),
    };
  }
}

// ---------------------------------------------------------------------------
// Serialization
// ---------------------------------------------------------------------------

/**
 * Serialize a `DelegatedPolicy` to its canonical byte representation.
 * The output is byte-identical to the Rust lock script's expected format
 * (see `POLICY_SCHEMA.md` section 2).
 *
 * @param policy - A validated `DelegatedPolicy` object.
 * @returns A `Uint8Array` ready to be stored as CKB cell data.
 * @throws {SerializationError} if any field has an unexpected size.
 */
export function serializePolicy(policy: DelegatedPolicy): Uint8Array {
  // Validate field sizes before writing bytes.
  if (policy.ownerLockHash.length !== OWNER_LOCK_HASH_BYTES) {
    throw new SerializationError(
      `ownerLockHash must be ${OWNER_LOCK_HASH_BYTES} bytes, got ${policy.ownerLockHash.length}.`
    );
  }
  if (policy.agentPubkeyHash.length !== AGENT_PUBKEY_HASH_BYTES) {
    throw new SerializationError(
      `agentPubkeyHash must be ${AGENT_PUBKEY_HASH_BYTES} bytes, got ${policy.agentPubkeyHash.length}.`
    );
  }
  for (let i = 0; i < policy.whitelist.length; i++) {
    if (policy.whitelist[i].length !== WHITELIST_ENTRY_BYTES) {
      throw new SerializationError(
        `whitelist[${i}] must be ${WHITELIST_ENTRY_BYTES} bytes, got ${policy.whitelist[i].length}.`
      );
    }
  }

  const whitelistCount = policy.whitelist.length;
  const totalSize = MIN_POLICY_BYTES + whitelistCount * WHITELIST_ENTRY_BYTES;
  const buffer = new ArrayBuffer(totalSize);
  const view = new DataView(buffer);
  const bytes = new Uint8Array(buffer);

  // version (u8, offset 0)
  view.setUint8(OFF_VERSION, policy.version);

  // owner_lock_hash ([u8; 32], offset 1)
  bytes.set(policy.ownerLockHash, OFF_OWNER_LOCK_HASH);

  // agent_pubkey_hash ([u8; 20], offset 33)
  bytes.set(policy.agentPubkeyHash, OFF_AGENT_PUBKEY_HASH);

  // daily_limit_ckb (u64 LE, offset 53)
  view.setBigUint64(OFF_DAILY_LIMIT, policy.dailyLimitCkb, true);

  // total_limit_ckb (u64 LE, offset 61)
  view.setBigUint64(OFF_TOTAL_LIMIT, policy.totalLimitCkb, true);

  // expiry_epoch (u64 LE, offset 69)
  view.setBigUint64(OFF_EXPIRY_EPOCH, policy.expiryEpoch, true);

  // allow_token_transfers (u8, offset 77)
  view.setUint8(OFF_ALLOW_TOKEN_TRANSFERS, policy.allowTokenTransfers ? 1 : 0);

  // spent_total (u64 LE, offset 78)
  view.setBigUint64(OFF_SPENT_TOTAL, policy.spentTotal, true);

  // whitelist_count (u32 LE, offset 86)
  view.setUint32(OFF_WHITELIST_COUNT, whitelistCount, true);

  // whitelist entries ([u8; 32] each, starting at offset 90)
  for (let i = 0; i < whitelistCount; i++) {
    bytes.set(policy.whitelist[i], OFF_WHITELIST_DATA + i * WHITELIST_ENTRY_BYTES);
  }

  return bytes;
}

// ---------------------------------------------------------------------------
// Deserialization
// ---------------------------------------------------------------------------

/**
 * Deserialize raw CKB cell data back into a `DelegatedPolicy` object.
 * Validates structural integrity (lengths, version, field ranges) but does
 * NOT perform business-logic checks (e.g., whether the expiry is in the future).
 *
 * @param data - The raw cell data bytes.
 * @returns A validated `DelegatedPolicy`.
 * @throws {SerializationError} if the data is malformed.
 */
export function deserializePolicy(data: Uint8Array): DelegatedPolicy {
  // Check minimum length.
  if (data.length < MIN_POLICY_BYTES) {
    throw new SerializationError(
      `Policy data must be at least ${MIN_POLICY_BYTES} bytes, got ${data.length}.`
    );
  }

  const view = new DataView(data.buffer, data.byteOffset, data.byteLength);

  // version
  const version = view.getUint8(OFF_VERSION);
  if (version !== 1) {
    throw new SerializationError(
      `Unsupported policy version ${version}. Only version 1 is supported.`
    );
  }

  // allow_token_transfers
  const allowTokenTransfersByte = view.getUint8(OFF_ALLOW_TOKEN_TRANSFERS);
  if (allowTokenTransfersByte !== 0 && allowTokenTransfersByte !== 1) {
    throw new SerializationError(
      `allow_token_transfers must be 0 or 1, got ${allowTokenTransfersByte}.`
    );
  }

  // whitelist_count
  const whitelistCount = view.getUint32(OFF_WHITELIST_COUNT, true);
  const expectedLength = MIN_POLICY_BYTES + whitelistCount * WHITELIST_ENTRY_BYTES;

  if (data.length < expectedLength) {
    throw new SerializationError(
      `Policy data declares ${whitelistCount} whitelist entries requiring ${expectedLength} bytes, but only ${data.length} bytes available.`
    );
  }
  if (data.length !== expectedLength) {
    throw new SerializationError(
      `Policy data length mismatch: expected exactly ${expectedLength} bytes (90 + ${whitelistCount} * 32), got ${data.length}.`
    );
  }

  // Fixed fields.
  const ownerLockHash = new Uint8Array(
    data.slice(OFF_OWNER_LOCK_HASH, OFF_OWNER_LOCK_HASH + OWNER_LOCK_HASH_BYTES)
  );
  const agentPubkeyHash = new Uint8Array(
    data.slice(OFF_AGENT_PUBKEY_HASH, OFF_AGENT_PUBKEY_HASH + AGENT_PUBKEY_HASH_BYTES)
  );
  const dailyLimitCkb = view.getBigUint64(OFF_DAILY_LIMIT, true);
  const totalLimitCkb = view.getBigUint64(OFF_TOTAL_LIMIT, true);
  const expiryEpoch = view.getBigUint64(OFF_EXPIRY_EPOCH, true);
  const spentTotal = view.getBigUint64(OFF_SPENT_TOTAL, true);

  // Whitelist entries.
  const whitelist: Uint8Array[] = [];
  for (let i = 0; i < whitelistCount; i++) {
    const start = OFF_WHITELIST_DATA + i * WHITELIST_ENTRY_BYTES;
    whitelist.push(new Uint8Array(data.slice(start, start + WHITELIST_ENTRY_BYTES)));
  }

  return {
    version: 1,
    ownerLockHash,
    agentPubkeyHash,
    dailyLimitCkb,
    totalLimitCkb,
    expiryEpoch,
    allowTokenTransfers: allowTokenTransfersByte === 1,
    spentTotal,
    whitelist,
  };
}
