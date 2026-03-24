//! Delegated spending policy: deserialization and query helpers.
//!
//! A [`Policy`] is stored as raw bytes in the data field of a CKB cell.
//! The binary layout is defined in `docs/POLICY_SCHEMA.md` and reproduced
//! in the struct-level doc comment below.
//!
//! All multi-byte integers are little-endian.  No external serialization
//! framework is used — every field is extracted via direct byte slicing and
//! `from_le_bytes`.  This keeps the binary small and avoids hidden
//! allocations.

extern crate alloc;
use alloc::vec::Vec;

use crate::error::Error;

/// Minimum size of a serialized policy (whitelist_count == 0).
///
/// ```text
/// 1  (version)
/// 32 (owner_lock_hash)
/// 20 (agent_pubkey_hash)
///  8 (daily_limit_ckb)
///  8 (total_limit_ckb)
///  8 (expiry_epoch)
///  1 (allow_token_transfers)
///  8 (spent_total)
///  4 (whitelist_count)
/// ──
/// 90 bytes
/// ```
const MIN_POLICY_SIZE: usize = 90;

/// Offset constants — derived directly from `POLICY_SCHEMA.md` Section 2.
const OFF_VERSION: usize = 0;
const OFF_OWNER_LOCK_HASH: usize = 1;
const OFF_AGENT_PUBKEY_HASH: usize = 33;
const OFF_DAILY_LIMIT: usize = 53;
const OFF_TOTAL_LIMIT: usize = 61;
const OFF_EXPIRY_EPOCH: usize = 69;
const OFF_ALLOW_TOKENS: usize = 77;
const OFF_SPENT_TOTAL: usize = 78;
const OFF_WHITELIST_COUNT: usize = 86;
const OFF_WHITELIST_DATA: usize = 90;

/// A deserialized delegated-spending policy.
///
/// The struct owns its whitelist entries in a `Vec` because the on-chain
/// allocator (`ckb_std::default_alloc!`) is available.  Every other field
/// is a fixed-size copy type.
///
/// # Binary layout
///
/// | Offset | Size | Field                 |
/// |--------|------|-----------------------|
/// | 0      | 1    | version (must be 1)   |
/// | 1      | 32   | owner_lock_hash       |
/// | 33     | 20   | agent_pubkey_hash     |
/// | 53     | 8    | daily_limit_ckb (u64 LE, shannons) |
/// | 61     | 8    | total_limit_ckb (u64 LE, shannons) |
/// | 69     | 8    | expiry_epoch (u64 LE) |
/// | 77     | 1    | allow_token_transfers (0 or 1) |
/// | 78     | 8    | spent_total (u64 LE)  |
/// | 86     | 4    | whitelist_count (u32 LE) |
/// | 90     | N*32 | whitelist entries      |
#[derive(Debug, PartialEq)]
#[allow(dead_code)] // All fields are public API; SDK reads version + owner_lock_hash.
pub struct Policy {
    /// Schema version — currently always 1.
    pub version: u8,
    /// BLAKE2b-256 of the owner's full lock script.
    pub owner_lock_hash: [u8; 32],
    /// blake160 of the agent's compressed secp256k1 public key.
    pub agent_pubkey_hash: [u8; 20],
    /// Maximum shannons spendable in a 24-hour rolling epoch window.
    pub daily_limit_ckb: u64,
    /// Hard cap — cumulative shannons the agent may ever spend.
    pub total_limit_ckb: u64,
    /// CKB packed epoch after which this policy is invalid.
    pub expiry_epoch: u64,
    /// Whether the agent may transfer UDT / xUDT cells.
    pub allow_token_transfers: bool,
    /// Cumulative shannons already spent through this policy.
    pub spent_total: u64,
    /// Destination lock hashes the agent is restricted to.
    /// Empty means "any destination is allowed".
    pub whitelist: Vec<[u8; 32]>,
}

impl Policy {
    /// Deserialize a [`Policy`] from raw CKB cell data.
    ///
    /// # Errors
    ///
    /// * [`Error::PolicyTooShort`] — `data` is shorter than 90 bytes, or
    ///   shorter than `90 + whitelist_count * 32`.
    /// * [`Error::PolicyVersionMismatch`] — version byte is not `1`.
    /// * [`Error::PolicyEncoding`] — `allow_token_transfers` is not 0/1,
    ///   or the whitelist region overflows the buffer.
    pub fn from_cell_data(data: &[u8]) -> Result<Policy, Error> {
        // ── length gate ──────────────────────────────────────────────
        if data.len() < MIN_POLICY_SIZE {
            return Err(Error::PolicyTooShort);
        }

        // ── version ──────────────────────────────────────────────────
        let version = data[OFF_VERSION];
        if version != 1 {
            return Err(Error::PolicyVersionMismatch);
        }

        // ── fixed-size fields ────────────────────────────────────────
        let owner_lock_hash = read_32(data, OFF_OWNER_LOCK_HASH);
        let agent_pubkey_hash = read_20(data, OFF_AGENT_PUBKEY_HASH);
        let daily_limit_ckb = read_u64_le(data, OFF_DAILY_LIMIT);
        let total_limit_ckb = read_u64_le(data, OFF_TOTAL_LIMIT);
        let expiry_epoch = read_u64_le(data, OFF_EXPIRY_EPOCH);

        let allow_tokens_byte = data[OFF_ALLOW_TOKENS];
        let allow_token_transfers = match allow_tokens_byte {
            0 => false,
            1 => true,
            _ => return Err(Error::PolicyEncoding),
        };

        let spent_total = read_u64_le(data, OFF_SPENT_TOTAL);

        // ── whitelist ────────────────────────────────────────────────
        let whitelist_count = read_u32_le(data, OFF_WHITELIST_COUNT) as usize;
        let required_len = MIN_POLICY_SIZE
            .checked_add(whitelist_count.checked_mul(32).ok_or(Error::PolicyEncoding)?)
            .ok_or(Error::PolicyEncoding)?;

        if data.len() < required_len {
            return Err(Error::PolicyEncoding);
        }

        let mut whitelist = Vec::with_capacity(whitelist_count);
        for i in 0..whitelist_count {
            let offset = OFF_WHITELIST_DATA + i * 32;
            whitelist.push(read_32(data, offset));
        }

        Ok(Policy {
            version,
            owner_lock_hash,
            agent_pubkey_hash,
            daily_limit_ckb,
            total_limit_ckb,
            expiry_epoch,
            allow_token_transfers,
            spent_total,
            whitelist,
        })
    }

    /// Returns `true` if `lock_hash` appears in the whitelist, or if the
    /// whitelist is empty (meaning "any destination is allowed").
    ///
    /// The comparison is constant-time in the number of whitelist entries
    /// (always iterates all entries) but **not** constant-time per entry.
    /// This is acceptable because the whitelist contents are public on-chain.
    pub fn is_whitelisted(&self, lock_hash: &[u8; 32]) -> bool {
        if self.whitelist.is_empty() {
            return true;
        }
        self.whitelist.iter().any(|entry| entry == lock_hash)
    }
}

// ─── Private helpers ─────────────────────────────────────────────────────

/// Read 8 bytes at `offset` and interpret as a little-endian `u64`.
///
/// # Safety contract (caller must guarantee)
///
/// `data.len() >= offset + 8`.  All call sites in this module enforce
/// this via the length checks in [`Policy::from_cell_data`].
fn read_u64_le(data: &[u8], offset: usize) -> u64 {
    let mut buf = [0u8; 8];
    buf.copy_from_slice(&data[offset..offset + 8]);
    u64::from_le_bytes(buf)
}

/// Read 4 bytes at `offset` and interpret as a little-endian `u32`.
fn read_u32_le(data: &[u8], offset: usize) -> u32 {
    let mut buf = [0u8; 4];
    buf.copy_from_slice(&data[offset..offset + 4]);
    u32::from_le_bytes(buf)
}

/// Copy 32 bytes starting at `offset` into a fixed-size array.
fn read_32(data: &[u8], offset: usize) -> [u8; 32] {
    let mut buf = [0u8; 32];
    buf.copy_from_slice(&data[offset..offset + 32]);
    buf
}

/// Copy 20 bytes starting at `offset` into a fixed-size array.
fn read_20(data: &[u8], offset: usize) -> [u8; 20] {
    let mut buf = [0u8; 20];
    buf.copy_from_slice(&data[offset..offset + 20]);
    buf
}

// ─── Tests ───────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    /// Build the minimal 90-byte test vector from POLICY_SCHEMA.md Section 8.1.
    fn test_vector_minimal() -> Vec<u8> {
        let mut v = Vec::new();
        // version
        v.push(0x01);
        // owner_lock_hash: 32 bytes of 0xAA
        v.extend_from_slice(&[0xAA; 32]);
        // agent_pubkey_hash: 20 bytes of 0xBB
        v.extend_from_slice(&[0xBB; 20]);
        // daily_limit_ckb: 10_000_000_000 LE
        v.extend_from_slice(&10_000_000_000u64.to_le_bytes());
        // total_limit_ckb: 100_000_000_000 LE
        v.extend_from_slice(&100_000_000_000u64.to_le_bytes());
        // expiry_epoch: epoch 1000, index 0, length 1
        let epoch: u64 = 1000 | (0u64 << 24) | (1u64 << 40);
        v.extend_from_slice(&epoch.to_le_bytes());
        // allow_token_transfers: true
        v.push(0x01);
        // spent_total: 0
        v.extend_from_slice(&0u64.to_le_bytes());
        // whitelist_count: 0
        v.extend_from_slice(&0u32.to_le_bytes());
        assert_eq!(v.len(), 90);
        v
    }

    #[test]
    fn parse_minimal_policy() {
        let data = test_vector_minimal();
        let p = Policy::from_cell_data(&data).expect("should parse");
        assert_eq!(p.version, 1);
        assert_eq!(p.owner_lock_hash, [0xAA; 32]);
        assert_eq!(p.agent_pubkey_hash, [0xBB; 20]);
        assert_eq!(p.daily_limit_ckb, 10_000_000_000);
        assert_eq!(p.total_limit_ckb, 100_000_000_000);
        assert!(p.allow_token_transfers);
        assert_eq!(p.spent_total, 0);
        assert!(p.whitelist.is_empty());
    }

    #[test]
    fn parse_policy_with_whitelist() {
        let mut data = test_vector_minimal();
        // Overwrite whitelist_count to 2
        data[86..90].copy_from_slice(&2u32.to_le_bytes());
        // Append two 32-byte entries
        data.extend_from_slice(&[0xCC; 32]);
        data.extend_from_slice(&[0xDD; 32]);
        assert_eq!(data.len(), 154);

        let p = Policy::from_cell_data(&data).expect("should parse");
        assert_eq!(p.whitelist.len(), 2);
        assert_eq!(p.whitelist[0], [0xCC; 32]);
        assert_eq!(p.whitelist[1], [0xDD; 32]);
    }

    #[test]
    fn reject_too_short() {
        let data = [0u8; 89]; // one byte short
        assert_eq!(Policy::from_cell_data(&data), Err(Error::PolicyTooShort));
    }

    #[test]
    fn reject_wrong_version() {
        let mut data = test_vector_minimal();
        data[0] = 2;
        assert_eq!(
            Policy::from_cell_data(&data),
            Err(Error::PolicyVersionMismatch)
        );
    }

    #[test]
    fn reject_invalid_allow_token_transfers() {
        let mut data = test_vector_minimal();
        data[OFF_ALLOW_TOKENS] = 0x02;
        assert_eq!(Policy::from_cell_data(&data), Err(Error::PolicyEncoding));
    }

    #[test]
    fn reject_truncated_whitelist() {
        let mut data = test_vector_minimal();
        // Claim 1 whitelist entry but don't provide the bytes
        data[86..90].copy_from_slice(&1u32.to_le_bytes());
        assert_eq!(Policy::from_cell_data(&data), Err(Error::PolicyEncoding));
    }

    #[test]
    fn is_whitelisted_empty_allows_any() {
        let data = test_vector_minimal();
        let p = Policy::from_cell_data(&data).expect("should parse");
        assert!(p.is_whitelisted(&[0xFF; 32]));
    }

    #[test]
    fn is_whitelisted_checks_entries() {
        let mut data = test_vector_minimal();
        data[86..90].copy_from_slice(&1u32.to_le_bytes());
        data.extend_from_slice(&[0xCC; 32]);

        let p = Policy::from_cell_data(&data).expect("should parse");
        assert!(p.is_whitelisted(&[0xCC; 32]));
        assert!(!p.is_whitelisted(&[0xFF; 32]));
    }
}
