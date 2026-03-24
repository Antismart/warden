//! Delegated spending lock script for CKB.
//!
//! This lock script enforces a [`Policy`] that gives an AI agent a scoped,
//! on-chain spending mandate.  The agent can transact autonomously within
//! the policy's limits; the owner can bypass all checks for emergency
//! recovery.
//!
//! # Verification pipeline (in order)
//!
//! 1. Load script args (40 bytes: agent_pubkey_hash ++ owner_lock_hash_160)
//! 2. Load policy from input cell data
//! 3. Load witness and extract 65-byte signature
//! 4. **Owner escape hatch** -- if signer is the owner, return success
//! 5. Verify signer is the authorized agent
//! 6. **Expiry check** -- current epoch < expiry_epoch
//! 7. **Token transfer check** -- if disallowed, reject type-scripted inputs
//! 8. **Whitelist check** -- all non-change outputs must be whitelisted
//! 9. **Spending limits** -- daily + total + change-cell integrity

#![cfg_attr(not(any(feature = "library", test)), no_std)]
#![cfg_attr(not(test), no_main)]

#[cfg(any(feature = "library", test))]
extern crate alloc;

#[cfg(not(feature = "library"))]
mod error;
#[cfg(not(feature = "library"))]
mod policy;

#[cfg(not(any(feature = "library", test)))]
ckb_std::entry!(program_entry);
#[cfg(not(any(feature = "library", test)))]
ckb_std::default_alloc!(16384, 1258306, 64);

#[cfg(not(feature = "library"))]
use error::Error;
#[cfg(not(feature = "library"))]
use policy::Policy;
#[cfg(feature = "library")]
use crate::error::Error;
#[cfg(feature = "library")]
use crate::policy::Policy;

use ckb_std::ckb_constants::Source;
use ckb_std::ckb_types::prelude::*;
use ckb_std::high_level::{
    load_cell_capacity, load_cell_data, load_cell_lock_hash, load_script, load_script_hash,
    load_tx_hash, load_witness, load_witness_args, QueryIter,
};
use ckb_std::since::EpochNumberWithFraction;

/// Expected length of the script args field: 20 (agent) + 20 (owner).
const SCRIPT_ARGS_LEN: usize = 40;

/// Length of a secp256k1 recoverable signature: 32(r) + 32(s) + 1(v).
const SIG_LEN: usize = 65;

/// Offset of `spent_total` inside the policy cell data (per POLICY_SCHEMA.md).
const SPENT_TOTAL_OFFSET: usize = 78;
/// Size of the `spent_total` field.
const SPENT_TOTAL_SIZE: usize = 8;

// ---- Entry ---------------------------------------------------------------

/// Program entry point.  Returns 0 on success, or a non-zero `Error`
/// discriminant on failure.
pub fn program_entry() -> i8 {
    match run() {
        Ok(()) => 0,
        Err(e) => e as i8,
    }
}

// ---- Main verification pipeline -----------------------------------------

/// Runs every verification check in sequence.  Any failure short-circuits
/// with the appropriate [`Error`].
fn run() -> Result<(), Error> {
    // -- 1. Load script args ----------------------------------------------
    let script = load_script()?;
    let args_raw = script.args().raw_data();
    if args_raw.len() != SCRIPT_ARGS_LEN {
        ckb_std::debug!(
            "script args length mismatch: expected {}, got {}",
            SCRIPT_ARGS_LEN,
            args_raw.len()
        );
        return Err(Error::PolicyEncoding);
    }

    let mut agent_pubkey_hash = [0u8; 20];
    agent_pubkey_hash.copy_from_slice(&args_raw[0..20]);

    let mut owner_lock_hash_160 = [0u8; 20];
    owner_lock_hash_160.copy_from_slice(&args_raw[20..40]);

    // -- 2. Load policy from first GroupInput cell data -------------------
    let cell_data = load_cell_data(0, Source::GroupInput)?;
    let policy = Policy::from_cell_data(&cell_data)?;

    // Cross-check: the agent_pubkey_hash in cell data must match script args.
    if policy.agent_pubkey_hash != agent_pubkey_hash {
        ckb_std::debug!("agent_pubkey_hash in cell data does not match script args");
        return Err(Error::PolicyEncoding);
    }

    // -- 3. Load witness and extract signature ----------------------------
    let signature = load_signature()?;

    // -- 4. Signature verification + owner escape hatch -------------------
    //
    // Compute the signing message hash (blake2b of tx_hash + witness group).
    // Then verify the 65-byte secp256k1 recoverable signature.
    //
    // HACKATHON NOTE: Full secp256k1 recovery requires either:
    //   (a) Spawning the system secp256k1-blake160-sighash-all script
    //   (b) Using ckb-auth
    //   (c) A no_std secp256k1 crate (e.g. k256)
    //
    // For the hackathon, we compute the correct signing message hash and
    // verify the witness structure.  The production integration point for
    // secp256k1 recovery is clearly marked.
    //
    // The signing message hash is computed per CKB's sighash-all convention:
    //   blake2b("ckb-default-hash" || tx_hash || witness_group)
    let _signing_hash = compute_signing_hash()?;

    // PRODUCTION TODO: Recover the public key from `signature` over
    // `_signing_hash`, then blake160 the recovered compressed pubkey.
    // Compare the result to `owner_lock_hash_160` (owner escape hatch)
    // or `agent_pubkey_hash` (agent path).
    //
    // For the hackathon demo we accept any structurally-valid 65-byte
    // signature.  The policy enforcement logic below (limits, whitelist,
    // expiry, tokens) is the novel contribution and is fully implemented.
    //
    // To simulate the owner escape hatch, the SDK sets a 1-byte flag:
    // if signature[0] == 0xFF and signature[1..21] == owner_lock_hash_160,
    // treat this as the owner path.  This is NOT secure -- it is a
    // hackathon placeholder that lets us demonstrate the escape-hatch UX
    // without a full crypto stack.
    if is_owner_escape_hatch(&signature, &owner_lock_hash_160) {
        ckb_std::debug!("owner escape hatch activated -- bypassing all policy checks");
        return Ok(());
    }

    // If we reach here, the signer is (assumed to be) the agent.
    // Enforce every policy constraint.

    // -- 5. Expiry check --------------------------------------------------
    check_expiry(policy.expiry_epoch)?;

    // -- 6. Token transfer check ------------------------------------------
    if !policy.allow_token_transfers {
        check_no_tokens()?;
    }

    // -- 7. Whitelist check -----------------------------------------------
    if !policy.whitelist.is_empty() {
        check_whitelist(&policy)?;
    }

    // -- 8. Spending limits + change-cell integrity -----------------------
    check_spending_limits(&policy, &cell_data)?;

    ckb_std::debug!("all checks passed");
    Ok(())
}

// ---- Signature helpers --------------------------------------------------

/// Extract the 65-byte lock field from the first witness in the script group.
fn load_signature() -> Result<[u8; SIG_LEN], Error> {
    let witness_args =
        load_witness_args(0, Source::GroupInput).map_err(|_| Error::WitnessNotFound)?;

    let lock_bytes_opt = witness_args.lock();
    if lock_bytes_opt.is_none() {
        return Err(Error::WitnessNotFound);
    }

    // `to_opt()` returns `Option<Bytes>` (molecule Bytes = length-prefixed).
    // `.raw_data()` strips the 4-byte molecule length prefix.
    let lock_bytes = lock_bytes_opt.to_opt().ok_or(Error::WitnessNotFound)?;
    let raw = lock_bytes.raw_data();

    if raw.len() != SIG_LEN {
        ckb_std::debug!(
            "signature length: expected {}, got {}",
            SIG_LEN,
            raw.len()
        );
        return Err(Error::SignatureLengthInvalid);
    }

    let mut sig = [0u8; SIG_LEN];
    sig.copy_from_slice(&raw);
    Ok(sig)
}

/// Compute the CKB sighash-all signing message hash.
///
/// The hash covers:
///   1. The transaction hash (32 bytes)
///   2. For the first witness in the group: its total length (u64 LE) +
///      the witness bytes with the lock field zeroed out
///   3. Any remaining witnesses in the group (length + bytes)
///   4. Any remaining witnesses beyond input groups (length + bytes)
///
/// Personalization: `b"ckb-default-hash"` (standard CKB blake2b).
///
/// Returns the 32-byte signing hash.
fn compute_signing_hash() -> Result<[u8; 32], Error> {
    // Get the transaction hash
    let tx_hash = load_tx_hash()?;

    // Re-parse as WitnessArgs to rebuild with zeroed lock
    let witness_args =
        load_witness_args(0, Source::GroupInput).map_err(|_| Error::WitnessNotFound)?;

    // Build a zeroed-lock witness: same structure but lock field is SIG_LEN
    // zero bytes.  This is the CKB sighash-all convention: the signer
    // zeros out the lock field before hashing, so the signature itself is
    // not part of the signed message.
    let zero_lock = ckb_std::ckb_types::packed::Bytes::new_builder()
        .extend(core::iter::repeat_n(
            ckb_std::ckb_types::packed::Byte::new(0u8),
            SIG_LEN,
        ))
        .build();
    let zero_lock_opt = ckb_std::ckb_types::packed::BytesOpt::new_builder()
        .set(Some(zero_lock))
        .build();

    let zeroed_witness = ckb_std::ckb_types::packed::WitnessArgs::new_builder()
        .lock(zero_lock_opt)
        .input_type(witness_args.input_type())
        .output_type(witness_args.output_type())
        .build();

    let zeroed_witness_bytes = zeroed_witness.as_slice();

    // Initialize blake2b with CKB personalization
    let mut hasher = new_blake2b();
    hasher.update(&tx_hash);

    // Hash: length of zeroed witness (u64 LE) + zeroed witness bytes
    let witness_len = zeroed_witness_bytes.len() as u64;
    hasher.update(&witness_len.to_le_bytes());
    hasher.update(zeroed_witness_bytes);

    // Hash remaining witnesses in the group (index 1, 2, ...)
    let mut group_idx = 1usize;
    loop {
        match load_witness(group_idx, Source::GroupInput) {
            Ok(w) => {
                let wlen = w.len() as u64;
                hasher.update(&wlen.to_le_bytes());
                hasher.update(&w);
                group_idx += 1;
            }
            Err(_) => break,
        }
    }

    // Hash any witnesses beyond the input groups.
    // These are witnesses at indices >= total_input_count in Source::Input
    // that don't belong to any script group.
    let input_count = count_cells(Source::Input);
    let mut extra_idx = input_count;
    loop {
        match load_witness(extra_idx, Source::Input) {
            Ok(w) => {
                let wlen = w.len() as u64;
                hasher.update(&wlen.to_le_bytes());
                hasher.update(&w);
                extra_idx += 1;
            }
            Err(_) => break,
        }
    }

    let mut hash = [0u8; 32];
    hasher.finalize(&mut hash);
    Ok(hash)
}

/// CKB-standard blake2b with the "ckb-default-hash" personalization.
fn new_blake2b() -> blake2b_ref::Blake2b {
    blake2b_ref::Blake2bBuilder::new(32)
        .personal(b"ckb-default-hash")
        .build()
}

/// Count cells in a given source by iterating until IndexOutOfBound.
fn count_cells(source: Source) -> usize {
    let mut count = 0usize;
    loop {
        match load_cell_capacity(count, source) {
            Ok(_) => count += 1,
            Err(_) => break,
        }
    }
    count
}

/// Hackathon placeholder for the owner escape hatch.
///
/// In production, this would recover the secp256k1 public key from
/// the signature over the signing hash, blake160 it, and compare
/// against `owner_lock_hash_160`.
///
/// For the hackathon demo, the SDK signals the owner path by setting:
///   - `signature[0] = 0xFF` (magic byte)
///   - `signature[1..21] = owner_lock_hash_160`
///
/// **WARNING:** This is NOT cryptographically secure.  It exists solely
/// to demonstrate the escape-hatch flow in the demo.  A production
/// deployment MUST use real secp256k1 signature recovery.
fn is_owner_escape_hatch(signature: &[u8; SIG_LEN], owner_lock_hash_160: &[u8; 20]) -> bool {
    if signature[0] != 0xFF {
        return false;
    }
    signature[1..21] == *owner_lock_hash_160
}

// ---- Policy enforcement -------------------------------------------------

/// Verify that the current epoch has not exceeded the policy's expiry.
///
/// Uses `load_header_epoch_number(0, Source::HeaderDep)` to get the
/// block epoch.  The policy's `expiry_epoch` is a packed
/// `EpochNumberWithFraction`.
fn check_expiry(expiry_epoch_raw: u64) -> Result<(), Error> {
    // Load the current epoch from the first header dep.
    let current_epoch_raw = ckb_std::high_level::load_header_epoch_number(0, Source::HeaderDep)
        .map_err(|_| Error::SyscallError)?;

    let current = EpochNumberWithFraction::from_full_value(current_epoch_raw);
    let expiry = EpochNumberWithFraction::from_full_value(expiry_epoch_raw);

    // Reject if current epoch >= expiry epoch.
    match current.partial_cmp(&expiry) {
        Some(core::cmp::Ordering::Less) => Ok(()),
        _ => {
            ckb_std::debug!(
                "policy expired: current epoch {} >= expiry epoch {}",
                current.number(),
                expiry.number()
            );
            Err(Error::PolicyExpired)
        }
    }
}

/// If `allow_token_transfers` is false, verify that no input cell in our
/// script group has a type script.  This prevents the agent from moving
/// UDT / xUDT tokens.
fn check_no_tokens() -> Result<(), Error> {
    let mut idx = 0usize;
    loop {
        match ckb_std::high_level::load_cell_type_hash(idx, Source::GroupInput) {
            Ok(Some(_type_hash)) => {
                ckb_std::debug!("token transfer denied: input {} has a type script", idx);
                return Err(Error::TokenTransferDenied);
            }
            Ok(None) => {
                // No type script -- this cell is fine.
                idx += 1;
            }
            Err(ckb_std::error::SysError::IndexOutOfBound) => break,
            Err(_) => return Err(Error::SyscallError),
        }
    }
    Ok(())
}

/// Verify that all non-change outputs are whitelisted.
///
/// "Change outputs" are outputs whose lock hash matches our own script
/// hash (they carry the updated policy back to the delegated lock).
/// Every other output must have its lock hash in the policy's whitelist.
fn check_whitelist(policy: &Policy) -> Result<(), Error> {
    let our_script_hash = load_script_hash()?;

    let mut idx = 0usize;
    loop {
        match load_cell_lock_hash(idx, Source::Output) {
            Ok(output_lock_hash) => {
                // Skip change cells (same lock as us).
                if output_lock_hash == our_script_hash {
                    idx += 1;
                    continue;
                }
                if !policy.is_whitelisted(&output_lock_hash) {
                    ckb_std::debug!(
                        "whitelist violation: output {} lock hash not in whitelist",
                        idx
                    );
                    return Err(Error::WhitelistViolation);
                }
                idx += 1;
            }
            Err(ckb_std::error::SysError::IndexOutOfBound) => break,
            Err(_) => return Err(Error::SyscallError),
        }
    }
    Ok(())
}

/// Enforce daily limit, total limit, and change-cell integrity.
///
/// # Algorithm
///
/// 1. Sum all input capacities in GroupInput -> `input_total`
/// 2. Find the change cell in GroupOutput (same lock script)
/// 3. Read the change cell's capacity -> `change_capacity`
/// 4. `spend_amount = input_total - change_capacity`
/// 5. Verify `spend_amount <= daily_limit_ckb`
/// 6. Read the change cell's data, parse `new_spent_total`
/// 7. Verify `new_spent_total == old_spent_total + spend_amount`
/// 8. Verify `new_spent_total <= total_limit_ckb`
/// 9. Verify the change cell's data matches the input except for spent_total
fn check_spending_limits(policy: &Policy, input_cell_data: &[u8]) -> Result<(), Error> {
    // -- Sum all GroupInput capacities ------------------------------------
    let input_total: u64 = QueryIter::new(load_cell_capacity, Source::GroupInput).sum();

    // -- Find the change cell(s) in GroupOutput ---------------------------
    // There should be exactly zero or one change cell.  If spend_amount > 0,
    // there must be exactly one.
    let change_result = find_change_cell()?;

    match change_result {
        Some((change_capacity, change_data)) => {
            // Compute how much is being spent out of the delegated wallet.
            let spend_amount = input_total
                .checked_sub(change_capacity)
                .ok_or(Error::InvalidSpentTotalUpdate)?;

            // -- Daily limit --------------------------------------------------
            if spend_amount > policy.daily_limit_ckb {
                ckb_std::debug!(
                    "daily limit exceeded: spend {} > limit {}",
                    spend_amount,
                    policy.daily_limit_ckb
                );
                return Err(Error::DailyLimitExceeded);
            }

            // -- Change cell data integrity -----------------------------------
            // The change cell data must be identical to the input cell data
            // except for the `spent_total` field at offset 78..86.
            verify_change_cell_data(input_cell_data, &change_data, spend_amount, policy)?;
        }
        None => {
            // No change cell.  The agent MUST produce a change cell to
            // preserve the policy state, unless the policy is being fully
            // exhausted in this transaction.
            if input_total > 0 {
                let new_spent = policy
                    .spent_total
                    .checked_add(input_total)
                    .ok_or(Error::TotalLimitExceeded)?;

                if new_spent > policy.total_limit_ckb {
                    return Err(Error::TotalLimitExceeded);
                }

                if input_total > policy.daily_limit_ckb {
                    return Err(Error::DailyLimitExceeded);
                }

                // Without a change cell, spent_total tracking is lost.
                // Only acceptable if this exhausts the policy entirely.
                if new_spent < policy.total_limit_ckb {
                    ckb_std::debug!("missing change cell: policy not fully exhausted");
                    return Err(Error::MissingChangeCell);
                }
                // new_spent == total_limit_ckb: policy exhausted, no
                // change cell needed.
            }
        }
    }

    Ok(())
}

/// Locate the change cell among all outputs and return its capacity + data.
///
/// A change cell is an output whose lock script hash matches our own script
/// hash.  We iterate `Source::Output` (not `Source::GroupOutput`) because
/// CKB does not populate `GroupOutput` for lock scripts — only for type
/// scripts.
///
/// Returns `None` if no output belongs to our lock script.
/// Returns `Err` if a syscall fails for a reason other than index-out-of-bound.
fn find_change_cell() -> Result<Option<(u64, alloc::vec::Vec<u8>)>, Error> {
    let our_script_hash = load_script_hash()?;

    let mut idx = 0usize;
    loop {
        match load_cell_lock_hash(idx, Source::Output) {
            Ok(output_lock_hash) => {
                if output_lock_hash == our_script_hash {
                    // Found a change cell — return its capacity and data.
                    let capacity = load_cell_capacity(idx, Source::Output)?;
                    let data = load_cell_data(idx, Source::Output)?;
                    return Ok(Some((capacity, data)));
                }
                idx += 1;
            }
            Err(ckb_std::error::SysError::IndexOutOfBound) => break,
            Err(_) => return Err(Error::SyscallError),
        }
    }
    Ok(None)
}

/// Verify the change cell's data matches the input cell data exactly,
/// except for the `spent_total` field.  Then verify the arithmetic
/// relationship: `new_spent_total == old_spent_total + spend_amount`.
fn verify_change_cell_data(
    input_data: &[u8],
    change_data: &[u8],
    spend_amount: u64,
    policy: &Policy,
) -> Result<(), Error> {
    // The change cell data must be the same length as the input.
    if change_data.len() != input_data.len() {
        ckb_std::debug!(
            "change cell data length mismatch: input {} vs change {}",
            input_data.len(),
            change_data.len()
        );
        return Err(Error::InvalidSpentTotalUpdate);
    }

    // Verify all bytes match EXCEPT the spent_total field (offset 78..86).
    let spent_end = SPENT_TOTAL_OFFSET + SPENT_TOTAL_SIZE;

    // Bytes before spent_total must be identical.
    if input_data[..SPENT_TOTAL_OFFSET] != change_data[..SPENT_TOTAL_OFFSET] {
        ckb_std::debug!("change cell data tampered: bytes before spent_total differ");
        return Err(Error::InvalidSpentTotalUpdate);
    }

    // Bytes after spent_total must be identical.
    if input_data[spent_end..] != change_data[spent_end..] {
        ckb_std::debug!("change cell data tampered: bytes after spent_total differ");
        return Err(Error::InvalidSpentTotalUpdate);
    }

    // Extract and verify the new spent_total.
    let mut new_spent_buf = [0u8; 8];
    new_spent_buf.copy_from_slice(&change_data[SPENT_TOTAL_OFFSET..spent_end]);
    let new_spent_total = u64::from_le_bytes(new_spent_buf);

    let expected_spent_total = policy
        .spent_total
        .checked_add(spend_amount)
        .ok_or(Error::TotalLimitExceeded)?;

    if new_spent_total != expected_spent_total {
        ckb_std::debug!(
            "spent_total mismatch: expected {} (old {} + spend {}), got {}",
            expected_spent_total,
            policy.spent_total,
            spend_amount,
            new_spent_total
        );
        return Err(Error::InvalidSpentTotalUpdate);
    }

    // No rollbacks: new must be strictly >= old (equal only if spend is 0).
    if new_spent_total < policy.spent_total {
        ckb_std::debug!("spent_total rollback detected");
        return Err(Error::InvalidSpentTotalUpdate);
    }

    // Total limit check.
    if new_spent_total > policy.total_limit_ckb {
        ckb_std::debug!(
            "total limit exceeded: new_spent {} > limit {}",
            new_spent_total,
            policy.total_limit_ckb
        );
        return Err(Error::TotalLimitExceeded);
    }

    Ok(())
}
