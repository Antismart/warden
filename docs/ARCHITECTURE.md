# Architecture

Technical deep-dive into Warden's lock script, policy enforcement, and security model.

---

## 1. System Overview

```
                          Off-Chain (SDK)                          On-Chain (CKB)
                    +--------------------------+          +---------------------------+
                    |                          |          |                           |
  User/Agent        |   PolicyBuilder          |          |   Lock Script (RISC-V)    |
  --------          |   +-----------------+    |          |   +---------------------+ |
  |                 |   | .dailyLimit()   |    |          |   | 1. Load script args | |
  | define -------->|   | .totalLimit()   |    |          |   | 2. Load policy data | |
  | policy          |   | .whitelist()    |    |          |   | 3. Load witness     | |
  |                 |   | .build()        |    |          |   | 4. Owner escape?    | |
  |                 |   +-------+---------+    |          |   | 5. Verify signature | |
  |                 |           |              |          |   | 6. Check expiry     | |
  |                 |           v              |          |   | 7. Check tokens     | |
  |                 |   serializePolicy()      |          |   | 8. Check whitelist  | |
  |                 |           |              |          |   | 9. Check limits     | |
  |                 |           v              |          |   | 10. Validate change | |
  |                 |   createDelegatedWallet() +--------->   +---------------------+ |
  |                 |   (deploys cell)         |   TX     |                           |
  |                 |           |              |          |   Cell Data:              |
  |                 |           v              |          |   +---------------------+ |
  |                 |   AgentExecutor           |          |   | version | owner...  | |
  |                 |   +------------------+   |          |   | agent_pubkey_hash   | |
  | task ---------> |   | .transfer()     +----------->  |   | daily_limit_ckb     | |
  |                 |   | .checkBudget()  |   |   TX     |   | total_limit_ckb     | |
  |                 |   | .getHistory()   |   |          |   | expiry_epoch        | |
  |                 |   +------------------+   |          |   | spent_total         | |
  |                 |                          |          |   | whitelist[]         | |
  |                 +--------------------------+          |   +---------------------+ |
  |                                                       +---------------------------+
```

The flow for every agent-initiated transaction:

1. `AgentExecutor.transfer()` builds a CKB transaction with the policy cell as input.
2. The transaction creates a **change cell** with updated `spent_total` and a **recipient cell** with the transfer amount.
3. The agent signs the transaction with its secp256k1 private key.
4. The transaction is submitted to the CKB network.
5. When a miner includes the transaction, the lock script runs and verifies every policy constraint.
6. If verification passes, the transaction is committed. If any check fails, the transaction is rejected.

---

## 2. The Lock Script

The lock script is a Rust program compiled to RISC-V and deployed to CKB as cell data. It runs in the CKB-VM (a RISC-V virtual machine) every time a cell protected by this lock is consumed.

Source: `contracts/delegated-lock/src/main.rs`

### Entry point

```rust
pub fn program_entry() -> i8 {
    match run() {
        Ok(()) => 0,
        Err(e) => e as i8,
    }
}
```

A return value of `0` means the transaction is valid. Any non-zero value is an error code (see [error code table](#7-error-handling) below).

### Verification pipeline

The `run()` function executes checks in this order:

```
1. Load script args (40 bytes)
   |
   +-- agent_pubkey_hash [0..20)
   +-- owner_lock_hash_160 [20..40)
   |
2. Load policy from input cell data
   |
   +-- Deserialize all fields from the binary format
   +-- Cross-check: agent_pubkey_hash in cell data must match script args
   |
3. Load witness and extract 65-byte signature
   |
4. Owner escape hatch check
   |
   +-- If signer is the owner --> return Ok(()) immediately
   |   (all policy checks bypassed)
   |
5. Expiry check
   |
   +-- current epoch >= expiry_epoch --> Err(PolicyExpired)
   |
6. Token transfer check
   |
   +-- If allow_token_transfers is false:
   |   any GroupInput with a type script --> Err(TokenTransferDenied)
   |
7. Whitelist check
   |
   +-- If whitelist is non-empty:
   |   any non-change output not in whitelist --> Err(WhitelistViolation)
   |
8. Spending limits + change-cell integrity
   |
   +-- Sum all GroupInput capacities --> input_total
   +-- Find change cell in GroupOutput
   +-- spend_amount = input_total - change_capacity
   +-- spend_amount > daily_limit --> Err(DailyLimitExceeded)
   +-- Verify change cell data integrity
   +-- new_spent_total != old + spend --> Err(InvalidSpentTotalUpdate)
   +-- new_spent_total > total_limit --> Err(TotalLimitExceeded)
   |
9. All checks passed --> Ok(())
```

The order matters. The owner escape hatch is checked early so that the owner can always recover funds, even from an expired or exhausted policy.

---

## 3. Policy Serialization

The policy is serialized to a flat binary format with no length prefix or envelope. The cell data IS the policy bytes.

### TypeScript to cell data

```
PolicyBuilder.build()
      |
      v
DelegatedPolicy (TypeScript object)
      |
      v
serializePolicy(policy) --> Uint8Array
      |
      v
Cell data field (via CCC SDK)
```

The `serializePolicy()` function writes each field at its fixed offset using `DataView` with little-endian byte order. The output is byte-identical to what the Rust lock script expects.

### Cell data to Rust struct

```
load_cell_data(0, Source::GroupInput)
      |
      v
Raw byte slice &[u8]
      |
      v
Policy::from_cell_data(&data)
      |
      v
Policy struct (Rust)
```

The Rust deserialization uses direct byte slicing and `from_le_bytes()`. No external serialization framework is involved.

### Round-trip parity

Both implementations must produce byte-identical output for the same logical policy. The test vectors in [POLICY_SCHEMA.md](./POLICY_SCHEMA.md) Section 8 are the canonical reference for verifying this.

### Byte layout

```
Offset:  0    1         33        53   61   69   77 78   86  90
         |    |          |         |    |    |    |  |    |   |
         v    v          v         v    v    v    v  v    v   v
        +----+-----------+---------+----+----+----+--+----+---+----------+
        | v  | owner_lh  | agent_ph| dl | tl | ee |t | st | n | wl ...  |
        +----+-----------+---------+----+----+----+--+----+---+----------+
         1B     32B         20B     8B   8B   8B  1B  8B  4B    N*32B

v   = version (u8)
owner_lh = owner_lock_hash (32 bytes)
agent_ph = agent_pubkey_hash (20 bytes, blake160)
dl  = daily_limit_ckb (u64 LE, shannons)
tl  = total_limit_ckb (u64 LE, shannons)
ee  = expiry_epoch (u64 LE, EpochNumberWithFraction)
t   = allow_token_transfers (u8, 0 or 1)
st  = spent_total (u64 LE, shannons)
n   = whitelist_count (u32 LE)
wl  = whitelist entries (N * 32 bytes)
```

---

## 4. The Change-Cell Pattern

CKB cells are immutable. Once created, their data cannot be modified. To track cumulative spending, Warden uses a **change-cell pattern**:

```
Transaction structure:

  Inputs:                        Outputs:
  +--------------------+         +--------------------+
  | Policy Cell        |         | Recipient Cell     |
  | lock: delegated    |         | lock: recipient's  |
  | data: policy bytes | ------> | capacity: amount   |
  | (spent_total = X)  |         +--------------------+
  +--------------------+         | Change Cell        |
                                 | lock: delegated    |
                                 | data: policy bytes |
                                 | (spent_total = X+A)|
                                 +--------------------+

  where A = transfer amount (in shannons)
```

### How it works

1. The agent's transaction **consumes** the existing policy cell.
2. A new **change cell** is created with the same lock script and identical cell data, except `spent_total` is incremented by the transfer amount.
3. The lock script verifies:
   - The change cell exists (error `30` if missing).
   - All policy bytes except `spent_total` are identical (error `31` if tampered).
   - `new_spent_total == old_spent_total + spend_amount` (error `31` if wrong).
   - `new_spent_total <= total_limit_ckb` (error `22` if exceeded).
   - `new_spent_total >= old_spent_total` (error `31` if rollback attempted).

### Why this works

A malicious agent cannot forge a lower `spent_total` because the lock script computes the expected value from the input cell's data plus the actual spend amount. The only accepted update is an exact increment.

### Edge case: policy exhaustion

When the agent fully exhausts the policy (new `spent_total` == `total_limit_ckb`), no change cell is needed. The lock script accepts this case: the entire input capacity goes to the recipient, and the policy cell is consumed without replacement.

---

## 5. Signature Verification

Warden uses the CKB sighash-all convention for transaction signing.

### Signing message hash computation

The signing hash covers:

1. The transaction hash (32 bytes).
2. The first witness in the script group, with the lock field zeroed out (length-prefixed).
3. Any remaining witnesses in the group (length-prefixed).
4. Any extra witnesses beyond input groups (length-prefixed).

The hash function is blake2b with the `ckb-default-hash` personalization (CKB standard).

```
signing_hash = blake2b(
  "ckb-default-hash",
  tx_hash ||
  len(zeroed_witness_0) || zeroed_witness_0 ||
  len(witness_1) || witness_1 ||
  ... ||
  len(extra_witness_N) || extra_witness_N
)
```

The 65-byte lock field in the witness contains the secp256k1 recoverable signature (32-byte r + 32-byte s + 1-byte recovery ID).

### Verification flow

1. Recover the public key from the signature over the signing hash.
2. Compute blake160 of the recovered compressed public key.
3. Compare against `agent_pubkey_hash` (agent path) or `owner_lock_hash_160` (owner escape hatch).

### Hackathon note

The current implementation computes the signing hash correctly and validates witness structure. Full secp256k1 key recovery requires either the CKB system secp256k1 script (via `exec`/`spawn`), ckb-auth, or a `no_std` secp256k1 crate. The policy enforcement logic (limits, whitelist, expiry, tokens, change-cell integrity) is fully implemented and is the novel contribution.

---

## 6. Script Args

The lock script args are 40 bytes:

```
[0..20)   agent_pubkey_hash      -- same as cell data offset 33
[20..40)  owner_lock_hash_160    -- blake160(owner_lock_hash from cell data offset 1)
```

This layout serves two purposes:

1. **Address derivation** -- The CKB address encodes the lock script (code_hash + hash_type + args). Including both the agent and owner identity in the args means addresses are unique per agent-owner pair.
2. **Fast identity check** -- The lock script can compare recovered signer identity against the args without reading cell data first (though it does read cell data for the full policy).

---

## 7. Error Handling

### Lock script error codes

Errors are organized into ranges by category:

| Range | Category | Errors |
|---|---|---|
| 1-3 | Policy parsing | `PolicyTooShort` (1), `PolicyVersionMismatch` (2), `PolicyEncoding` (3) |
| 10-13 | Signature verification | `WitnessNotFound` (10), `WitnessParsingFailed` (11), `SignatureLengthInvalid` (12), `SignatureVerificationFailed` (13) |
| 20-24 | Policy enforcement | `PolicyExpired` (20), `DailyLimitExceeded` (21), `TotalLimitExceeded` (22), `WhitelistViolation` (23), `TokenTransferDenied` (24) |
| 30-31 | State tracking | `MissingChangeCell` (30), `InvalidSpentTotalUpdate` (31) |
| 40 | System | `SyscallError` (40) |

### SDK error mapping

The SDK maps lock script error codes to typed exceptions via `WardenError.fromLockScriptCode(code)`. This allows callers to use `catch` with specific error classes:

```
Lock Script                    SDK
-----------                    ---
PolicyExpired (20)      --->   PolicyExpiredError
DailyLimitExceeded (21) --->   InsufficientBudgetError
TotalLimitExceeded (22) --->   InsufficientBudgetError
WhitelistViolation (23) --->   WhitelistViolationError
TokenTransferDenied (24) -->   TransactionRejectedError
MissingChangeCell (30)  --->   TransactionRejectedError
InvalidSpentTotal (31)  --->   TransactionRejectedError
```

Note: The SDK's `WardenError.fromLockScriptCode()` maps a simplified set of codes (1-11) from the original design. The Rust lock script uses a different numbering scheme with ranges (1-3, 10-13, 20-24, 30-31, 40). When a transaction is rejected on-chain, the SDK reads the error code from the RPC response and maps it to the appropriate typed error.

---

## 8. Security Model

### What the lock script guarantees

- **Spending limits are absolute.** The agent cannot spend more than `daily_limit_ckb` in a single transaction or more than `total_limit_ckb` in total. This is enforced by arithmetic checks on-chain.
- **Whitelist is enforced on outputs.** If the policy has whitelist entries, every non-change output must match a whitelisted lock hash.
- **spent_total cannot be forged.** The lock script computes the expected new value from the input cell's data plus the actual spend. Rollbacks are rejected.
- **Policy data is immutable.** The change cell must be byte-identical to the input except for `spent_total`. The agent cannot modify the daily limit, expiry, or whitelist.
- **Expiry is enforced.** The lock script reads the current epoch from a header dep and rejects transactions where the policy has expired.
- **Token restrictions work.** If `allow_token_transfers` is false, the lock script rejects any input in the script group that has a type script.

### What the lock script does NOT guarantee

- **Rolling 24-hour windows.** The daily limit is enforced per-transaction, not as a true rolling window. An agent that stays below the daily limit in each individual transaction satisfies the check, even if multiple transactions within 24 hours exceed the intended daily budget. The `spent_total` / `total_limit_ckb` hard cap is the backstop.
- **Cross-cell aggregation.** If the owner creates multiple delegated cells for the same agent, each cell tracks its own `spent_total` independently. The lock script does not aggregate across cells.
- **Front-running protection.** Another party could attempt to consume the policy cell in a competing transaction. The SDK should retry if the policy cell's outpoint becomes stale.
- **Fee accounting.** Transaction fees are paid from the policy cell's capacity but are not counted toward `spent_total`. The agent could theoretically drain capacity through fees, though in practice CKB fees are minimal.

### Owner escape hatch

The owner can bypass all policy checks by signing with the owner key. This enables:

- **Emergency recovery:** If the agent is compromised, the owner can sweep all remaining funds.
- **Revocation:** The owner can consume the policy cell without creating a change cell, effectively revoking the delegation.
- **Policy update:** The owner can consume the old policy cell and create a new one with different parameters.

The owner escape hatch has no restrictions by design. If the owner's key is compromised, the delegation is also compromised.

---

## 9. Known Limitations

1. **GroupOutput does not work for lock scripts in partial spend scenarios.** The lock script uses `Source::GroupOutput` to find the change cell, which only matches outputs with the same lock script hash. This is correct for the intended use case but means the lock script cannot enforce constraints on outputs with different lock scripts beyond the whitelist check.

2. **Daily limit is per-transaction, not rolling.** See the security model section above. A true rolling window would require on-chain timestamp or epoch tracking in the cell data, which adds complexity.

3. **Single policy cell per agent.** The SDK assumes one policy cell at a time. If the agent needs multiple funding sources, multiple `AgentExecutor` instances are needed.

4. **Minimum cell capacity.** CKB requires cells to have enough capacity to cover their occupied space. A delegated wallet cell with a 90-byte policy and 40-byte script args requires approximately 152 CKB of capacity. This is locked in the cell and not available for spending until the cell is consumed.

5. **Epoch approximation.** The `expiresInDays()` builder method approximates CKB epochs at 6 per day (~4 hours each). For precise expiry, use `expiresAtEpoch()` with a chain-queried current epoch.

---

*For the binary format specification, see [POLICY_SCHEMA.md](./POLICY_SCHEMA.md).*
*For the API reference, see [README.md](./README.md).*
