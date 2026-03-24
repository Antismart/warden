# DelegatedPolicy Binary Schema

**Version:** 1.0
**Status:** Canonical specification
**Audience:** Implementors of the Rust lock script (`contracts/delegated-lock`) and the TypeScript SDK (`sdk/`)

This document defines the exact byte layout of a `DelegatedPolicy` as stored in CKB cell data, and the script args format used for address derivation. Both the on-chain Rust lock script and the off-chain TypeScript SDK MUST serialize and deserialize according to this spec. Any deviation is a bug.

---

## 1. Conventions

- **All multi-byte integers are little-endian (LE).**
- Byte offsets are zero-indexed.
- `Hex` means a hex-encoded byte string. When written in this doc, the `0x` prefix is included for clarity; in serialized form the raw bytes are stored without prefix.
- `[u8; N]` means exactly N raw bytes.
- 1 CKB = 100,000,000 shannons (10^8).
- "blake160" means the first 20 bytes of a BLAKE2b-256 hash (CKB's standard truncated hash).

---

## 2. Cell Data Layout

The policy is stored as the **entire data field** of a CKB cell. There is no length prefix or envelope; the cell data IS the policy bytes.

```
Offset   Size (bytes)   Field                   Type
------   ------------   ---------------------   ---------------------------
0        1              version                 u8
1        32             owner_lock_hash         [u8; 32]
33       20             agent_pubkey_hash       [u8; 20]
53       8              daily_limit_ckb         u64 LE
61       8              total_limit_ckb         u64 LE
69       8              expiry_epoch            u64 LE
77       1              allow_token_transfers   u8
78       8              spent_total             u64 LE
86       4              whitelist_count         u32 LE
90       N * 32         whitelist               [[u8; 32]; N]
```

**Minimum cell data size:** 90 bytes (when `whitelist_count` = 0).
**Size with N whitelist entries:** 90 + (N * 32) bytes.

---

## 3. Field Reference

### 3.1 `version` (offset 0, 1 byte)

The schema version. MUST be `0x01`. Any other value causes the lock script to abort with error code `ERROR_UNSUPPORTED_VERSION` (code 5).

This field exists so that a future v2 policy format can coexist on-chain. Lock scripts MUST check this byte first and reject unknown versions immediately.

**Valid values:** `0x01`

---

### 3.2 `owner_lock_hash` (offset 1, 32 bytes)

The BLAKE2b-256 hash of the owner's full lock script (code_hash + hash_type + args, serialized per Molecule `Script` encoding, then hashed). This is the same value returned by `CKB_SOURCE_INPUT` cell's `lock().calc_script_hash()`.

**Purpose:** Identifies the owner who created this delegation. The lock script uses this to implement the owner escape hatch: if the transaction witness contains a valid signature against the owner's lock, ALL policy checks are bypassed. This allows the owner to revoke the delegation or recover funds at any time.

**Valid values:** Any 32 bytes. An all-zeros value is technically valid but nonsensical (no owner could sign for it). Implementations SHOULD reject all-zeros during policy construction as a safety check.

---

### 3.3 `agent_pubkey_hash` (offset 33, 20 bytes)

The blake160 of the agent's compressed secp256k1 public key (33 bytes compressed -> BLAKE2b-256 -> take first 20 bytes).

**Purpose:** Identifies which agent key is authorized to spend from this cell. The lock script verifies that the transaction witness contains a valid secp256k1 signature whose recovered public key blake160-hashes to this value.

**Derivation:**
```
compressed_pubkey: [u8; 33]   // 0x02 or 0x03 prefix + 32 bytes X coordinate
hash = blake2b_256(compressed_pubkey)
agent_pubkey_hash = hash[0..20]
```

**Valid values:** Any 20 bytes. All-zeros SHOULD be rejected during construction.

---

### 3.4 `daily_limit_ckb` (offset 53, 8 bytes)

Maximum amount the agent may spend in any rolling 24-hour epoch window, denominated in **shannons** (1 CKB = 10^8 shannons). Encoded as a u64 in little-endian byte order.

**Purpose:** Rate-limits agent spending. Even if the total limit is high, the agent cannot drain it in a single burst.

**Enforcement:** The lock script sums the capacity of all outputs in the current transaction that are NOT sent back to the same delegated lock script (i.e., not change cells), and checks that this sum, combined with other recent spends within the epoch window, does not exceed `daily_limit_ckb`.

**Valid values:** 1 through 2^64 - 1. A value of 0 means the agent cannot spend anything (the policy is effectively frozen). Implementations SHOULD warn if set to 0.

**Example:** 100 CKB = 10,000,000,000 shannons = `0x00_00_00_02_54_0B_E4_00` big-endian = bytes `00 E4 0B 54 02 00 00 00` little-endian.

---

### 3.5 `total_limit_ckb` (offset 61, 8 bytes)

Absolute maximum the agent may ever spend across the entire lifetime of this policy, in **shannons**, u64 LE.

**Purpose:** Hard cap. Once `spent_total` reaches `total_limit_ckb`, the policy is exhausted. The lock script MUST reject any further agent-signed transactions (owner can still recover via escape hatch).

**Valid values:** Must be >= `daily_limit_ckb` for the policy to be useful. Implementations SHOULD enforce this during construction. Range: 1 through 2^64 - 1.

**Example:** 1000 CKB = 100,000,000,000 shannons = `0x00_00_00_17_48_76_E8_00` big-endian = bytes `00 E8 76 48 17 00 00 00` little-endian.

---

### 3.6 `expiry_epoch` (offset 69, 8 bytes)

The CKB epoch after which this policy is no longer valid. Encoded using CKB's `EpochNumberWithFraction` format as a u64 LE.

#### CKB EpochNumberWithFraction Encoding

CKB epochs are not simple integers. Each epoch has a variable number of blocks, and CKB encodes a precise position within an epoch using a packed 64-bit value with three fields:

| Bits    | Width   | Field         | Description                                        |
|---------|---------|---------------|----------------------------------------------------|
| [23:0]  | 24 bits | epoch_number  | The epoch number                                   |
| [39:24] | 16 bits | epoch_index   | Block index within the epoch (numerator)           |
| [55:40] | 16 bits | epoch_length  | Total blocks in the epoch (denominator)            |
| [63:56] | 8 bits  | (reserved)    | Must be 0                                          |

The packing formula is:

```
value = epoch_number | (epoch_index << 24) | (epoch_length << 40)
```

**For policy expiry, we typically only care about the epoch number.** Setting `epoch_index = 0` and `epoch_length = 1` means "the start of epoch N":

```
expiry at epoch 1000:
  epoch_number = 1000 = 0x3E8
  epoch_index  = 0
  epoch_length = 1
  value = 0x3E8 | (0 << 24) | (1 << 40)
        = 0x000001_0000_0003E8
        = 0x00000100000003E8
```

Stored as u64 LE: `E8 03 00 00 00 01 00 00`.

**Enforcement:** The lock script reads the current epoch from the CKB header and rejects the transaction if `current_epoch >= expiry_epoch` (using CKB's rational epoch comparison, not raw integer comparison).

**Valid values:** Any epoch in the future at time of policy creation. Implementations SHOULD reject expiry epochs in the past.

---

### 3.7 `allow_token_transfers` (offset 77, 1 byte)

Whether the agent is permitted to transfer UDT (User Defined Token) / xUDT cells, not just CKB capacity.

| Value  | Meaning                                                       |
|--------|---------------------------------------------------------------|
| `0x00` | Agent may only spend plain CKB capacity cells                 |
| `0x01` | Agent may also spend cells carrying UDT/xUDT token balances   |

**Valid values:** `0x00` or `0x01`. Any other value causes the lock script to abort with `ERROR_INVALID_POLICY_DATA` (code 6).

**Enforcement:** When this byte is `0x00`, the lock script checks that none of the consumed inputs (protected by this lock) contain type scripts. If a type script is present on an input cell, the transaction is rejected.

---

### 3.8 `spent_total` (offset 78, 8 bytes)

Cumulative total shannons the agent has spent through this policy. Starts at 0 when the policy is first created. Updated via the change-cell pattern (see Section 5). u64 LE.

**This field is NOT set by the user.** It is initialized to 0 at policy creation and incremented on-chain by the lock script validation logic (indirectly -- via the change-cell pattern).

**Valid values at creation:** `0x00 0x00 0x00 0x00 0x00 0x00 0x00 0x00`.

---

### 3.9 `whitelist_count` (offset 86, 4 bytes)

The number of whitelist entries that follow. u32 LE. If 0, the agent may send to any destination.

**Valid values:** 0 through 2^32 - 1. Practically limited by CKB cell capacity constraints (each entry adds 32 bytes to cell data, which requires additional CKB capacity to store). Implementations SHOULD cap at a reasonable number (e.g., 256) during construction.

---

### 3.10 `whitelist` (offset 90, N * 32 bytes)

An array of `whitelist_count` lock script hashes (each 32 bytes). These are the only destinations the agent is allowed to send funds to.

**Enforcement:**
- If `whitelist_count == 0`: no restriction. The agent may send to any address.
- If `whitelist_count > 0`: every output cell in the transaction (except the change cell returned to this same lock) MUST have a lock script hash that matches one of the whitelist entries. Any output to an unlisted destination causes the lock script to abort with `ERROR_WHITELIST_VIOLATION` (code 9).

**Entry format:** Each entry is the 32-byte BLAKE2b-256 hash of the destination's lock script (same derivation as `owner_lock_hash`).

---

## 4. Script Args Layout

The CKB script args are used for address derivation and quick identification. They are set when the cell is created and never change.

```
Offset   Size (bytes)   Field                  Type
------   ------------   --------------------   -----------
0        20             agent_pubkey_hash      [u8; 20]
20       20             owner_lock_hash_160    [u8; 20]
```

**Total size:** 40 bytes, fixed.

- `agent_pubkey_hash`: Identical to the value at cell data offset 33. Duplicated here so that the address encodes who the agent is.
- `owner_lock_hash_160`: The blake160 of the full 32-byte `owner_lock_hash` (i.e., take the 32-byte hash from cell data offset 1, BLAKE2b-256 it again, take first 20 bytes). This allows address-level identification of the owner without embedding the full 32 bytes in the script args.

---

## 5. The Change-Cell Pattern (spent_total Tracking)

CKB cells are immutable. Once created, their data cannot be modified in place. To update `spent_total`, the lock script enforces a **change-cell pattern**:

1. The agent's transaction consumes the existing policy cell as an input.
2. The transaction creates a new output cell with the **same lock script** (same code_hash, same args).
3. The new cell's data MUST be byte-identical to the consumed cell's data, **except** for the `spent_total` field (offset 78-85).
4. The new `spent_total` MUST equal `old_spent_total + amount_spent_in_this_tx`.
5. The lock script verifies this arithmetic on-chain. If the new `spent_total` exceeds `total_limit_ckb`, the transaction is rejected.
6. The new `spent_total` MUST be strictly greater than the old value (no rollbacks).

**SDK responsibility:** When constructing a transaction, the SDK must:
- Read the current policy cell's data to get the current `spent_total`.
- Calculate `new_spent_total = current_spent_total + transfer_amount`.
- Check `new_spent_total <= total_limit_ckb` (fail fast before submitting).
- Construct the change cell with updated `spent_total` in the cell data.
- Ensure all other policy bytes are copied verbatim.

**Lock script responsibility:** The lock script must:
- Locate the corresponding output cell (same lock script hash).
- Verify all policy bytes match except `spent_total`.
- Verify `new_spent_total == old_spent_total + actual_spend`.
- Verify `new_spent_total <= total_limit_ckb`.
- Reject if no valid change cell is found (this means the policy cell is being destroyed, which only the owner may do).

---

## 6. Error Codes

The lock script returns these error codes on validation failure. Each code maps to a specific check.

| Code | Name                          | Condition                                                        |
|------|-------------------------------|------------------------------------------------------------------|
| 1    | `ERROR_INVALID_SIGNATURE`     | Witness signature does not match `agent_pubkey_hash` or `owner_lock_hash` |
| 2    | `ERROR_POLICY_EXPIRED`        | Current epoch >= `expiry_epoch`                                  |
| 3    | `ERROR_DAILY_LIMIT_EXCEEDED`  | Transaction spend + rolling 24h spend > `daily_limit_ckb`        |
| 4    | `ERROR_TOTAL_LIMIT_EXCEEDED`  | `new_spent_total` would exceed `total_limit_ckb`                 |
| 5    | `ERROR_UNSUPPORTED_VERSION`   | `version` byte is not `0x01`                                     |
| 6    | `ERROR_INVALID_POLICY_DATA`   | Cell data is too short, or a field contains an invalid value      |
| 7    | `ERROR_MISSING_CHANGE_CELL`   | No valid change cell found in outputs (and signer is not owner)   |
| 8    | `ERROR_SPENT_TOTAL_MISMATCH`  | Change cell `spent_total` does not equal old + actual spend       |
| 9    | `ERROR_WHITELIST_VIOLATION`   | Output destination not in whitelist                               |
| 10   | `ERROR_TOKEN_NOT_ALLOWED`     | `allow_token_transfers` is 0 but input has a type script          |
| 11   | `ERROR_CHANGE_CELL_TAMPERED`  | Change cell data differs from input in fields other than `spent_total` |

---

## 7. Validation Checklist

Both the Rust lock script and the TypeScript SDK MUST enforce these checks. The lock script is the ultimate authority; the SDK performs them as a courtesy to fail fast.

1. Cell data length >= 90 bytes.
2. Cell data length == 90 + (`whitelist_count` * 32). If not, reject (`ERROR_INVALID_POLICY_DATA`).
3. `version` == 1.
4. `allow_token_transfers` is 0 or 1.
5. `daily_limit_ckb` > 0 (SDK warning only; lock script does not reject 0).
6. `total_limit_ckb` >= `daily_limit_ckb` (SDK warning only).
7. `expiry_epoch` is in the future (SDK check; lock script checks against block header).
8. `spent_total` <= `total_limit_ckb` (invariant -- should always hold if lock script is correct).

---

## 8. Test Vectors

### 8.1 Minimal Policy (No Whitelist)

**Parameters:**
- version: 1
- owner_lock_hash: `0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa`
- agent_pubkey_hash: `0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb` (20 bytes of `0xbb`)
- daily_limit_ckb: 100 CKB = 10,000,000,000 shannons = 0x2540BE400
- total_limit_ckb: 1000 CKB = 100,000,000,000 shannons = 0x174876E800
- expiry_epoch: epoch 1000, index 0, length 1 = `0x00000100000003E8`
- allow_token_transfers: true (0x01)
- spent_total: 0
- whitelist_count: 0

**Hex (90 bytes):**
```
01                                                              # version = 1
aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa  # owner_lock_hash (32 bytes)
bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb                        # agent_pubkey_hash (20 bytes)
00e40b5402000000                                                # daily_limit_ckb = 10000000000 LE
00e8764817000000                                                # total_limit_ckb = 100000000000 LE
e803000000010000                                                # expiry_epoch = epoch 1000 LE
01                                                              # allow_token_transfers = true
0000000000000000                                                # spent_total = 0
00000000                                                        # whitelist_count = 0
```

**Concatenated (no whitespace):**
```
01aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb00e40b540200000000e87648
17000000e80300000001000001000000000000000000000000
```

**Byte count verification:** 1 + 32 + 20 + 8 + 8 + 8 + 1 + 8 + 4 = 90 bytes.

---

### 8.2 Policy with 2 Whitelist Entries, Token Transfers Denied

**Parameters:**
- version: 1
- owner_lock_hash: `0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa`
- agent_pubkey_hash: `0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb` (20 bytes of `0xbb`)
- daily_limit_ckb: 50 CKB = 5,000,000,000 shannons = 0x12A05F200
- total_limit_ckb: 500 CKB = 50,000,000,000 shannons = 0xBA43B7400
- expiry_epoch: epoch 2000, index 0, length 1 = `0x00000100000007D0`
- allow_token_transfers: false (0x00)
- spent_total: 0
- whitelist_count: 2
- whitelist[0]: `0xcccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc`
- whitelist[1]: `0xdddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd`

**Hex (154 bytes):**
```
01                                                              # version = 1
aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa  # owner_lock_hash (32 bytes)
bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb                        # agent_pubkey_hash (20 bytes)
00f2052a01000000                                                # daily_limit_ckb = 5000000000 LE
00743ba40b000000                                                # total_limit_ckb = 50000000000 LE
d007000000010000                                                # expiry_epoch = epoch 2000 LE
00                                                              # allow_token_transfers = false
0000000000000000                                                # spent_total = 0
02000000                                                        # whitelist_count = 2
cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc  # whitelist[0] (32 bytes)
dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd  # whitelist[1] (32 bytes)
```

**Concatenated (no whitespace):**
```
01aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
aabbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb00f2052a0100000000743b
a40b000000d00700000001000000000000000000000002000000cccccccccccc
ccccccccccccccccccccccccccccccccccccccccccccccccccccdddddddddddd
dddddddddddddddddddddddddddddddddddddddddddddddddddd
```

**Byte count verification:** 90 + (2 * 32) = 154 bytes.

---

### 8.3 Verifying the Shannons Encoding

To confirm your LE encoding is correct, verify these known values:

| CKB Amount | Shannons (decimal)    | Shannons (hex BE)    | Bytes (LE, 8 bytes)          |
|------------|-----------------------|----------------------|------------------------------|
| 1 CKB      | 100,000,000           | 0x0000000005F5E100   | `00 E1 F5 05 00 00 00 00`   |
| 50 CKB     | 5,000,000,000         | 0x000000012A05F200   | `00 F2 05 2A 01 00 00 00`   |
| 100 CKB    | 10,000,000,000        | 0x00000002540BE400   | `00 E4 0B 54 02 00 00 00`   |
| 500 CKB    | 50,000,000,000        | 0x0000000BA43B7400   | `00 74 3B A4 0B 00 00 00`   |
| 1000 CKB   | 100,000,000,000       | 0x000000174876E800   | `00 E8 76 48 17 00 00 00`   |

---

## 9. Implementation Notes

### For the Rust Lock Script

- Use `ckb_std::high_level::load_cell_data` to read cell data.
- Parse fixed fields with direct byte slicing: `data[0]` for version, `data[1..33]` for owner_lock_hash, etc.
- Use `u64::from_le_bytes()` for all integer fields.
- Use `u32::from_le_bytes()` for whitelist_count.
- Reject early: check data length before accessing any field.
- Load the current epoch via `ckb_std::high_level::load_header` from the transaction's header deps.

### For the TypeScript SDK

- Use `DataView` with `getUint8`, `getBigUint64(offset, true)` (the `true` means little-endian), and `getUint32(offset, true)`.
- When constructing policy bytes, use `DataView.setBigUint64(offset, value, true)`.
- For hex conversion of hashes, use a well-tested utility (e.g., `@ckb-ccc/core` hex helpers). Do not hand-roll hex encoding.
- Validate total byte length matches `90 + whitelist_count * 32` after deserialization and before serialization.

### Cross-Implementation Parity Checks

Both implementations MUST produce **byte-identical** output for the same logical policy. To verify:

1. Serialize the test vector 8.1 parameters in both Rust and TypeScript.
2. Compare the resulting byte arrays. They must match exactly.
3. Deserialize the test vector 8.1 hex in both languages.
4. Compare every field value. They must match exactly.

If they diverge, the bug is in whichever implementation does not match this spec.

---

## 10. Security Considerations

- **spent_total is not trusted input.** The lock script must verify it against the previous cell's value plus the actual spend amount. A malicious agent could craft a transaction that sets `spent_total` to 0 in the change cell, effectively resetting their budget. The lock script MUST catch this via `ERROR_SPENT_TOTAL_MISMATCH`.
- **Whitelist entries are lock hashes, not addresses.** A lock hash uniquely identifies a lock script. Two different addresses can have the same lock hash only if they have identical lock scripts (code_hash + hash_type + args). This is the correct level of granularity.
- **The owner escape hatch has no policy checks.** This is by design. The owner is the ultimate authority. If the owner's key is compromised, the delegation is also compromised. Users should protect their owner key with the same care as any wallet key.
- **Cell data size affects CKB capacity.** Each byte of cell data requires 1 shannon of cell capacity. A 90-byte policy requires at least 90 bytes of capacity on top of the base cell cost (61 bytes for cell structure + lock script size). SDKs should calculate minimum capacity accurately.

---

*This specification is the contract between the on-chain and off-chain layers of the Warden Delegated Spending Agent SDK. When in doubt, this document is authoritative. When this document is ambiguous, file an issue.*
