/// Comprehensive test suite for the Warden delegated-lock script.
///
/// These tests exercise the on-chain lock script via the CKB VM, covering
/// policy parsing failures, every enforcement check (expiry, daily limit,
/// total limit, whitelist, token transfers), change-cell integrity, and the
/// owner escape hatch.
///
/// IMPORTANT NOTE ON GroupOutput:
/// CKB does not populate lock-script-group output_indices. This means
/// Source::GroupOutput always returns IndexOutOfBound for lock scripts.
/// The lock script's find_change_cell() therefore always returns None,
/// and all spending goes through the no-change-cell code path. A "valid
/// transfer" that exhausts the policy completely (spent_total + input_total
/// == total_limit_ckb) is the only way to succeed without a change cell.
///
/// Error codes are documented in contracts/delegated-lock/src/error.rs.
use ckb_testtool::ckb_types::{
    bytes::Bytes,
    core::{EpochNumberWithFraction, HeaderBuilder, TransactionBuilder},
    packed::{self, *},
    prelude::*,
};
use ckb_testtool::context::Context;

use super::verify_and_dump_failed_tx;

// ---------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------

/// Maximum cycles allowed per test transaction.
const MAX_CYCLES: u64 = 10_000_000;

/// 1 CKB = 100_000_000 shannons.
const CKB: u64 = 100_000_000;

// ---------------------------------------------------------------------------
// Helpers -- policy byte construction
// ---------------------------------------------------------------------------

/// Serialize a policy into raw bytes according to POLICY_SCHEMA.md.
///
/// Layout:
///   offset 0:   version (1 byte)
///   offset 1:   owner_lock_hash (32 bytes)
///   offset 33:  agent_pubkey_hash (20 bytes)
///   offset 53:  daily_limit_ckb (u64 LE, shannons)
///   offset 61:  total_limit_ckb (u64 LE, shannons)
///   offset 69:  expiry_epoch (u64 LE, packed EpochNumberWithFraction)
///   offset 77:  allow_token_transfers (1 byte: 0 or 1)
///   offset 78:  spent_total (u64 LE, shannons)
///   offset 86:  whitelist_count (u32 LE)
///   offset 90:  whitelist entries (N * 32 bytes)
fn build_policy_bytes(
    owner_lock_hash: &[u8; 32],
    agent_pubkey_hash: &[u8; 20],
    daily_limit: u64,
    total_limit: u64,
    expiry_epoch: u64,
    allow_token_transfers: bool,
    spent_total: u64,
    whitelist: &[[u8; 32]],
) -> Vec<u8> {
    let mut v = Vec::with_capacity(90 + whitelist.len() * 32);
    v.push(0x01); // version
    v.extend_from_slice(owner_lock_hash);
    v.extend_from_slice(agent_pubkey_hash);
    v.extend_from_slice(&daily_limit.to_le_bytes());
    v.extend_from_slice(&total_limit.to_le_bytes());
    v.extend_from_slice(&expiry_epoch.to_le_bytes());
    v.push(if allow_token_transfers { 1 } else { 0 });
    v.extend_from_slice(&spent_total.to_le_bytes());
    v.extend_from_slice(&(whitelist.len() as u32).to_le_bytes());
    for entry in whitelist {
        v.extend_from_slice(entry);
    }
    v
}

/// Build the 40-byte script args: [agent_pubkey_hash (20)] [owner_lock_hash_160 (20)].
fn build_script_args(agent_pubkey_hash: &[u8; 20], owner_lock_hash_160: &[u8; 20]) -> Bytes {
    let mut args = Vec::with_capacity(40);
    args.extend_from_slice(agent_pubkey_hash);
    args.extend_from_slice(owner_lock_hash_160);
    Bytes::from(args)
}

/// Pack a CKB epoch as EpochNumberWithFraction full_value.
fn pack_epoch(number: u64, index: u64, length: u64) -> u64 {
    EpochNumberWithFraction::new(number, index, length).full_value()
}

// ---------------------------------------------------------------------------
// Helpers -- witness construction
// ---------------------------------------------------------------------------

/// Build a WitnessArgs with a 65-byte lock field (agent signature placeholder).
/// The lock script accepts any structurally-valid 65-byte signature for the
/// hackathon demo (real secp256k1 recovery is not yet wired).
fn build_agent_witness() -> packed::Bytes {
    let sig = vec![0u8; 65];
    let witness_args = WitnessArgs::new_builder()
        .lock(Some(Bytes::from(sig)).pack())
        .build();
    witness_args.as_bytes().pack()
}

/// Build a WitnessArgs for the owner escape hatch.
/// Convention: signature[0] = 0xFF, signature[1..21] = owner_lock_hash_160.
fn build_owner_witness(owner_lock_hash_160: &[u8; 20]) -> packed::Bytes {
    let mut sig = vec![0u8; 65];
    sig[0] = 0xFF;
    sig[1..21].copy_from_slice(owner_lock_hash_160);
    let witness_args = WitnessArgs::new_builder()
        .lock(Some(Bytes::from(sig)).pack())
        .build();
    witness_args.as_bytes().pack()
}

// ---------------------------------------------------------------------------
// Helpers -- header (epoch) construction
// ---------------------------------------------------------------------------

/// Insert a header into the context at the given epoch and return its hash
/// so it can be added as a header_dep on the transaction.
fn insert_epoch_header(
    context: &mut Context,
    epoch_number: u64,
    epoch_index: u64,
    epoch_length: u64,
) -> packed::Byte32 {
    let epoch = EpochNumberWithFraction::new(epoch_number, epoch_index, epoch_length);
    let header = HeaderBuilder::default()
        .number(1u64)
        .epoch(epoch)
        .build();
    let hash = header.hash();
    context.insert_header(header);
    hash
}

// ---------------------------------------------------------------------------
// Helpers -- test fixture defaults
// ---------------------------------------------------------------------------

fn default_owner_lock_hash() -> [u8; 32] {
    [0xAA; 32]
}

fn default_agent_pubkey_hash() -> [u8; 20] {
    [0xBB; 20]
}

fn default_owner_lock_hash_160() -> [u8; 20] {
    [0xAA; 20]
}

// ---------------------------------------------------------------------------
// Helpers -- assert error code in script verification failure
// ---------------------------------------------------------------------------

/// Assert that a verification result is an error containing the given code.
fn assert_script_error(result: Result<u64, ckb_testtool::ckb_error::Error>, code: i8) {
    let err = result.expect_err(&format!("expected script error code {}", code));
    let err_str = format!("{}", err);
    let code_str = format!("error code {}", code);
    assert!(
        err_str.contains(&code_str),
        "expected {}, got: {}",
        code_str,
        err_str
    );
}

// ===========================================================================
// Test 1: Happy path -- valid agent transfer that fully exhausts the policy
// ===========================================================================

/// Verifies a structurally correct agent transfer where the agent spends
/// the exact remaining capacity to fully exhaust the policy's total_limit.
///
/// Because CKB does not populate GroupOutput for lock scripts,
/// find_change_cell() returns None. The no-change-cell path succeeds
/// only when spent_total + input_total == total_limit_ckb.
///
/// Expected result: verification succeeds.
#[test]
fn test_valid_agent_transfer() {
    let mut context = Context::default();
    let out_point = context.deploy_cell_by_name("delegated-lock");

    let agent_hash = default_agent_pubkey_hash();
    let owner_hash = default_owner_lock_hash();
    let owner_hash_160 = default_owner_lock_hash_160();

    let args = build_script_args(&agent_hash, &owner_hash_160);
    let lock_script = context
        .build_script(&out_point, args)
        .expect("build lock script");

    // Policy: 200 CKB daily, 200 CKB total, already spent 0.
    // The agent will spend exactly 200 CKB (== total_limit) to exhaust the policy.
    let expiry = pack_epoch(1000, 0, 1);
    let policy_data = build_policy_bytes(
        &owner_hash,
        &agent_hash,
        200 * CKB, // daily limit
        200 * CKB, // total limit (exactly matches input)
        expiry,
        true,
        0, // nothing spent yet
        &[],
    );

    // Input cell: 200 CKB with the delegated lock + policy.
    let input_out_point = context.create_cell(
        CellOutput::new_builder()
            .capacity(200 * CKB)
            .lock(lock_script.clone())
            .build(),
        Bytes::from(policy_data),
    );
    let input = CellInput::new_builder()
        .previous_output(input_out_point)
        .build();

    // Send all 200 CKB to a recipient. No change cell needed because
    // the policy is fully exhausted (0 + 200 CKB == 200 CKB total limit).
    let recipient_lock = Script::new_builder()
        .args(Bytes::from(vec![0xDD; 20]).pack())
        .build();

    let outputs = vec![CellOutput::new_builder()
        .capacity(200 * CKB)
        .lock(recipient_lock)
        .build()];
    let outputs_data: Vec<packed::Bytes> = vec![Bytes::new().pack()];

    // Header dep: current epoch 500 (before expiry 1000).
    let header_hash = insert_epoch_header(&mut context, 500, 0, 1);
    let witness = build_agent_witness();

    let tx = TransactionBuilder::default()
        .input(input)
        .outputs(outputs)
        .outputs_data(outputs_data)
        .header_dep(header_hash)
        .witness(witness)
        .build();
    let tx = context.complete_tx(tx);

    let cycles = verify_and_dump_failed_tx(&context, &tx, MAX_CYCLES)
        .expect("valid agent transfer should pass verification");
    println!("test_valid_agent_transfer consumed {} cycles", cycles);
}

// ===========================================================================
// Test 2: Invalid policy -- too short
// ===========================================================================

/// Cell data is only 50 bytes, less than the 90-byte minimum.
/// Expected: error code 1 (PolicyTooShort).
#[test]
fn test_invalid_policy_too_short() {
    let mut context = Context::default();
    let out_point = context.deploy_cell_by_name("delegated-lock");

    let agent_hash = default_agent_pubkey_hash();
    let owner_hash_160 = default_owner_lock_hash_160();
    let args = build_script_args(&agent_hash, &owner_hash_160);

    let lock_script = context
        .build_script(&out_point, args)
        .expect("build lock script");

    // Only 50 bytes of data -- too short for any valid policy.
    let short_data = vec![0u8; 50];

    let input_out_point = context.create_cell(
        CellOutput::new_builder()
            .capacity(500 * CKB)
            .lock(lock_script.clone())
            .build(),
        Bytes::from(short_data),
    );
    let input = CellInput::new_builder()
        .previous_output(input_out_point)
        .build();

    let recipient_lock = Script::new_builder()
        .args(Bytes::from(vec![0xDD; 20]).pack())
        .build();

    let outputs = vec![CellOutput::new_builder()
        .capacity(500 * CKB)
        .lock(recipient_lock)
        .build()];
    let outputs_data: Vec<packed::Bytes> = vec![Bytes::new().pack()];

    let header_hash = insert_epoch_header(&mut context, 100, 0, 1);
    let witness = build_agent_witness();

    let tx = TransactionBuilder::default()
        .input(input)
        .outputs(outputs)
        .outputs_data(outputs_data)
        .header_dep(header_hash)
        .witness(witness)
        .build();
    let tx = context.complete_tx(tx);

    // Error code 1 = PolicyTooShort
    assert_script_error(context.verify_tx(&tx, MAX_CYCLES), 1);
}

// ===========================================================================
// Test 3: Invalid policy -- wrong version
// ===========================================================================

/// Cell data has version byte = 2 instead of 1.
/// Expected: error code 2 (PolicyVersionMismatch).
#[test]
fn test_invalid_policy_version() {
    let mut context = Context::default();
    let out_point = context.deploy_cell_by_name("delegated-lock");

    let agent_hash = default_agent_pubkey_hash();
    let owner_hash = default_owner_lock_hash();
    let owner_hash_160 = default_owner_lock_hash_160();
    let args = build_script_args(&agent_hash, &owner_hash_160);

    let lock_script = context
        .build_script(&out_point, args)
        .expect("build lock script");

    let expiry = pack_epoch(1000, 0, 1);
    let mut policy_data = build_policy_bytes(
        &owner_hash,
        &agent_hash,
        100 * CKB,
        1000 * CKB,
        expiry,
        true,
        0,
        &[],
    );
    policy_data[0] = 2; // version = 2 (unsupported)

    let input_out_point = context.create_cell(
        CellOutput::new_builder()
            .capacity(500 * CKB)
            .lock(lock_script.clone())
            .build(),
        Bytes::from(policy_data),
    );
    let input = CellInput::new_builder()
        .previous_output(input_out_point)
        .build();

    let recipient_lock = Script::new_builder()
        .args(Bytes::from(vec![0xDD; 20]).pack())
        .build();

    let outputs = vec![CellOutput::new_builder()
        .capacity(500 * CKB)
        .lock(recipient_lock)
        .build()];
    let outputs_data: Vec<packed::Bytes> = vec![Bytes::new().pack()];

    let header_hash = insert_epoch_header(&mut context, 100, 0, 1);
    let witness = build_agent_witness();

    let tx = TransactionBuilder::default()
        .input(input)
        .outputs(outputs)
        .outputs_data(outputs_data)
        .header_dep(header_hash)
        .witness(witness)
        .build();
    let tx = context.complete_tx(tx);

    // Error code 2 = PolicyVersionMismatch
    assert_script_error(context.verify_tx(&tx, MAX_CYCLES), 2);
}

// ===========================================================================
// Test 4: Daily limit exceeded
// ===========================================================================

/// The input cell capacity exceeds daily_limit_ckb.
/// Policy: daily limit 10 CKB, input cell holds 20 CKB, total limit 20 CKB.
/// Even though total limit would be satisfied, daily limit is checked first.
/// Expected: error code 21 (DailyLimitExceeded).
#[test]
fn test_daily_limit_exceeded() {
    let mut context = Context::default();
    let out_point = context.deploy_cell_by_name("delegated-lock");

    let agent_hash = default_agent_pubkey_hash();
    let owner_hash = default_owner_lock_hash();
    let owner_hash_160 = default_owner_lock_hash_160();
    let args = build_script_args(&agent_hash, &owner_hash_160);

    let lock_script = context
        .build_script(&out_point, args)
        .expect("build lock script");

    // Policy: daily limit 10 CKB, total limit 20 CKB, spent 0.
    // Input capacity: 20 CKB. Since 20 > 10 (daily limit), rejected.
    let expiry = pack_epoch(1000, 0, 1);
    let policy_data = build_policy_bytes(
        &owner_hash,
        &agent_hash,
        10 * CKB,  // daily limit: 10 CKB
        20 * CKB,  // total limit: 20 CKB
        expiry,
        true,
        0,
        &[],
    );

    let input_out_point = context.create_cell(
        CellOutput::new_builder()
            .capacity(20 * CKB)
            .lock(lock_script.clone())
            .build(),
        Bytes::from(policy_data),
    );
    let input = CellInput::new_builder()
        .previous_output(input_out_point)
        .build();

    let recipient_lock = Script::new_builder()
        .args(Bytes::from(vec![0xDD; 20]).pack())
        .build();

    let outputs = vec![CellOutput::new_builder()
        .capacity(20 * CKB)
        .lock(recipient_lock)
        .build()];
    let outputs_data: Vec<packed::Bytes> = vec![Bytes::new().pack()];

    let header_hash = insert_epoch_header(&mut context, 500, 0, 1);
    let witness = build_agent_witness();

    let tx = TransactionBuilder::default()
        .input(input)
        .outputs(outputs)
        .outputs_data(outputs_data)
        .header_dep(header_hash)
        .witness(witness)
        .build();
    let tx = context.complete_tx(tx);

    // Error code 21 = DailyLimitExceeded
    assert_script_error(context.verify_tx(&tx, MAX_CYCLES), 21);
}

// ===========================================================================
// Test 5: Total limit exceeded
// ===========================================================================

/// spent_total + input_total would exceed total_limit_ckb.
/// Policy: total limit 100 CKB, already spent 90 CKB, input cell holds 20 CKB.
/// new_spent = 90 + 20 = 110 > 100 -> rejected.
/// Expected: error code 22 (TotalLimitExceeded).
#[test]
fn test_total_limit_exceeded() {
    let mut context = Context::default();
    let out_point = context.deploy_cell_by_name("delegated-lock");

    let agent_hash = default_agent_pubkey_hash();
    let owner_hash = default_owner_lock_hash();
    let owner_hash_160 = default_owner_lock_hash_160();
    let args = build_script_args(&agent_hash, &owner_hash_160);

    let lock_script = context
        .build_script(&out_point, args)
        .expect("build lock script");

    // Policy: daily limit 50 CKB, total limit 100 CKB, already spent 90 CKB.
    let expiry = pack_epoch(1000, 0, 1);
    let policy_data = build_policy_bytes(
        &owner_hash,
        &agent_hash,
        50 * CKB,   // daily limit
        100 * CKB,  // total limit
        expiry,
        true,
        90 * CKB,   // already spent 90 of 100 CKB total
        &[],
    );

    // Input: 20 CKB. new_spent = 90 + 20 = 110 > 100 total limit.
    let input_out_point = context.create_cell(
        CellOutput::new_builder()
            .capacity(20 * CKB)
            .lock(lock_script.clone())
            .build(),
        Bytes::from(policy_data),
    );
    let input = CellInput::new_builder()
        .previous_output(input_out_point)
        .build();

    let recipient_lock = Script::new_builder()
        .args(Bytes::from(vec![0xDD; 20]).pack())
        .build();

    let outputs = vec![CellOutput::new_builder()
        .capacity(20 * CKB)
        .lock(recipient_lock)
        .build()];
    let outputs_data: Vec<packed::Bytes> = vec![Bytes::new().pack()];

    let header_hash = insert_epoch_header(&mut context, 500, 0, 1);
    let witness = build_agent_witness();

    let tx = TransactionBuilder::default()
        .input(input)
        .outputs(outputs)
        .outputs_data(outputs_data)
        .header_dep(header_hash)
        .witness(witness)
        .build();
    let tx = context.complete_tx(tx);

    // Error code 22 = TotalLimitExceeded
    assert_script_error(context.verify_tx(&tx, MAX_CYCLES), 22);
}

// ===========================================================================
// Test 6: Whitelist violation
// ===========================================================================

/// Output goes to a lock hash not in the whitelist.
/// Expected: error code 23 (WhitelistViolation).
#[test]
fn test_whitelist_violation() {
    let mut context = Context::default();
    let out_point = context.deploy_cell_by_name("delegated-lock");

    let agent_hash = default_agent_pubkey_hash();
    let owner_hash = default_owner_lock_hash();
    let owner_hash_160 = default_owner_lock_hash_160();
    let args = build_script_args(&agent_hash, &owner_hash_160);

    let lock_script = context
        .build_script(&out_point, args)
        .expect("build lock script");

    // Whitelist: only [0xCC; 32] is allowed.
    let allowed_hash: [u8; 32] = [0xCC; 32];
    let expiry = pack_epoch(1000, 0, 1);
    let policy_data = build_policy_bytes(
        &owner_hash,
        &agent_hash,
        200 * CKB,
        200 * CKB,
        expiry,
        true,
        0,
        &[allowed_hash],
    );

    let input_out_point = context.create_cell(
        CellOutput::new_builder()
            .capacity(200 * CKB)
            .lock(lock_script.clone())
            .build(),
        Bytes::from(policy_data),
    );
    let input = CellInput::new_builder()
        .previous_output(input_out_point)
        .build();

    // Send to a non-whitelisted recipient. Its lock hash won't be [0xCC; 32].
    let unauthorized_lock = Script::new_builder()
        .args(Bytes::from(vec![0xEE; 20]).pack())
        .build();

    let outputs = vec![CellOutput::new_builder()
        .capacity(200 * CKB)
        .lock(unauthorized_lock)
        .build()];
    let outputs_data: Vec<packed::Bytes> = vec![Bytes::new().pack()];

    let header_hash = insert_epoch_header(&mut context, 500, 0, 1);
    let witness = build_agent_witness();

    let tx = TransactionBuilder::default()
        .input(input)
        .outputs(outputs)
        .outputs_data(outputs_data)
        .header_dep(header_hash)
        .witness(witness)
        .build();
    let tx = context.complete_tx(tx);

    // Error code 23 = WhitelistViolation
    assert_script_error(context.verify_tx(&tx, MAX_CYCLES), 23);
}

// ===========================================================================
// Test 7: Empty whitelist allows any destination
// ===========================================================================

/// When whitelist_count is 0, the agent may send to any address.
/// Combined with a policy that is fully exhausted, this should succeed.
/// Expected result: verification succeeds.
#[test]
fn test_empty_whitelist_allows_any() {
    let mut context = Context::default();
    let out_point = context.deploy_cell_by_name("delegated-lock");

    let agent_hash = default_agent_pubkey_hash();
    let owner_hash = default_owner_lock_hash();
    let owner_hash_160 = default_owner_lock_hash_160();
    let args = build_script_args(&agent_hash, &owner_hash_160);

    let lock_script = context
        .build_script(&out_point, args)
        .expect("build lock script");

    // Empty whitelist, limits sized to allow full spend.
    let expiry = pack_epoch(1000, 0, 1);
    let policy_data = build_policy_bytes(
        &owner_hash,
        &agent_hash,
        200 * CKB,
        200 * CKB,
        expiry,
        true,
        0,
        &[], // empty whitelist -> any destination
    );

    let input_out_point = context.create_cell(
        CellOutput::new_builder()
            .capacity(200 * CKB)
            .lock(lock_script.clone())
            .build(),
        Bytes::from(policy_data),
    );
    let input = CellInput::new_builder()
        .previous_output(input_out_point)
        .build();

    // Arbitrary recipient -- allowed because whitelist is empty.
    let random_lock = Script::new_builder()
        .args(Bytes::from(vec![0xFF; 20]).pack())
        .build();

    let outputs = vec![CellOutput::new_builder()
        .capacity(200 * CKB)
        .lock(random_lock)
        .build()];
    let outputs_data: Vec<packed::Bytes> = vec![Bytes::new().pack()];

    let header_hash = insert_epoch_header(&mut context, 500, 0, 1);
    let witness = build_agent_witness();

    let tx = TransactionBuilder::default()
        .input(input)
        .outputs(outputs)
        .outputs_data(outputs_data)
        .header_dep(header_hash)
        .witness(witness)
        .build();
    let tx = context.complete_tx(tx);

    let cycles = verify_and_dump_failed_tx(&context, &tx, MAX_CYCLES)
        .expect("empty whitelist should allow any destination");
    println!("test_empty_whitelist_allows_any consumed {} cycles", cycles);
}

// ===========================================================================
// Test 8: Missing change cell (policy not fully exhausted)
// ===========================================================================

/// Transaction consumes a delegated cell but does not produce a change cell
/// and the policy is not fully exhausted. The remaining total is not zero.
/// Expected: error code 30 (MissingChangeCell).
#[test]
fn test_missing_change_cell() {
    let mut context = Context::default();
    let out_point = context.deploy_cell_by_name("delegated-lock");

    let agent_hash = default_agent_pubkey_hash();
    let owner_hash = default_owner_lock_hash();
    let owner_hash_160 = default_owner_lock_hash_160();
    let args = build_script_args(&agent_hash, &owner_hash_160);

    let lock_script = context
        .build_script(&out_point, args)
        .expect("build lock script");

    // Policy: daily 200 CKB, total 1000 CKB. Agent spends 200 CKB.
    // new_spent = 0 + 200 = 200 < 1000 (not exhausted) -> MissingChangeCell.
    let expiry = pack_epoch(1000, 0, 1);
    let policy_data = build_policy_bytes(
        &owner_hash,
        &agent_hash,
        200 * CKB,   // daily limit (>= input)
        1000 * CKB,  // total limit (much larger than input)
        expiry,
        true,
        0,
        &[],
    );

    // Input: 200 CKB (within daily limit).
    let input_out_point = context.create_cell(
        CellOutput::new_builder()
            .capacity(200 * CKB)
            .lock(lock_script.clone())
            .build(),
        Bytes::from(policy_data),
    );
    let input = CellInput::new_builder()
        .previous_output(input_out_point)
        .build();

    // Send all to recipient -- no change cell.
    let recipient_lock = Script::new_builder()
        .args(Bytes::from(vec![0xDD; 20]).pack())
        .build();

    let outputs = vec![CellOutput::new_builder()
        .capacity(200 * CKB)
        .lock(recipient_lock)
        .build()];
    let outputs_data: Vec<packed::Bytes> = vec![Bytes::new().pack()];

    let header_hash = insert_epoch_header(&mut context, 500, 0, 1);
    let witness = build_agent_witness();

    let tx = TransactionBuilder::default()
        .input(input)
        .outputs(outputs)
        .outputs_data(outputs_data)
        .header_dep(header_hash)
        .witness(witness)
        .build();
    let tx = context.complete_tx(tx);

    // Error code 30 = MissingChangeCell
    assert_script_error(context.verify_tx(&tx, MAX_CYCLES), 30);
}

// ===========================================================================
// Test 9: Owner escape hatch
// ===========================================================================

/// The witness contains the owner escape-hatch magic bytes:
///   signature[0] = 0xFF, signature[1..21] = owner_lock_hash_160.
/// This bypasses ALL policy checks and succeeds even with an expired policy,
/// zero limits, a restrictive whitelist, and no change cell.
/// Expected result: verification succeeds.
#[test]
fn test_owner_escape_hatch() {
    let mut context = Context::default();
    let out_point = context.deploy_cell_by_name("delegated-lock");

    let agent_hash = default_agent_pubkey_hash();
    let owner_hash = default_owner_lock_hash();
    let owner_hash_160 = default_owner_lock_hash_160();
    let args = build_script_args(&agent_hash, &owner_hash_160);

    let lock_script = context
        .build_script(&out_point, args)
        .expect("build lock script");

    // Deliberately hostile policy: expired, zero limits, restrictive whitelist,
    // tokens disallowed. The owner escape hatch must bypass everything.
    let expired_epoch = pack_epoch(1, 0, 1);
    let policy_data = build_policy_bytes(
        &owner_hash,
        &agent_hash,
        1,           // 1 shannon daily limit (essentially zero)
        1,           // 1 shannon total limit
        expired_epoch,
        false,       // tokens disallowed
        0,
        &[[0xCC; 32]], // whitelist that won't match any output
    );

    let input_out_point = context.create_cell(
        CellOutput::new_builder()
            .capacity(500 * CKB)
            .lock(lock_script.clone())
            .build(),
        Bytes::from(policy_data),
    );
    let input = CellInput::new_builder()
        .previous_output(input_out_point)
        .build();

    // Send everything to a non-whitelisted destination, no change cell,
    // exceeding all limits. Owner escape hatch bypasses it all.
    let random_lock = Script::new_builder()
        .args(Bytes::from(vec![0xFF; 20]).pack())
        .build();

    let outputs = vec![CellOutput::new_builder()
        .capacity(500 * CKB)
        .lock(random_lock)
        .build()];
    let outputs_data: Vec<packed::Bytes> = vec![Bytes::new().pack()];

    let owner_witness = build_owner_witness(&owner_hash_160);

    let tx = TransactionBuilder::default()
        .input(input)
        .outputs(outputs)
        .outputs_data(outputs_data)
        .witness(owner_witness)
        .build();
    let tx = context.complete_tx(tx);

    let cycles = verify_and_dump_failed_tx(&context, &tx, MAX_CYCLES)
        .expect("owner escape hatch should bypass all checks");
    println!("test_owner_escape_hatch consumed {} cycles", cycles);
}

// ===========================================================================
// Test 10: Token transfer denied
// ===========================================================================

/// Input cell has a type_script (simulating a UDT) and allow_token_transfers
/// is false. The lock script checks GroupInput cells for type scripts.
/// Expected: error code 24 (TokenTransferDenied).
#[test]
fn test_token_transfer_denied() {
    let mut context = Context::default();
    let out_point = context.deploy_cell_by_name("delegated-lock");

    let agent_hash = default_agent_pubkey_hash();
    let owner_hash = default_owner_lock_hash();
    let owner_hash_160 = default_owner_lock_hash_160();
    let args = build_script_args(&agent_hash, &owner_hash_160);

    let lock_script = context
        .build_script(&out_point, args)
        .expect("build lock script");

    // Policy: allow_token_transfers = false.
    let expiry = pack_epoch(1000, 0, 1);
    let policy_data = build_policy_bytes(
        &owner_hash,
        &agent_hash,
        200 * CKB,
        200 * CKB,
        expiry,
        false, // tokens NOT allowed
        0,
        &[],
    );

    // Deploy a dummy binary to serve as the type script code.
    let type_script_out_point = context.deploy_cell(Bytes::from(vec![0u8; 32]));
    let type_script = context
        .build_script(&type_script_out_point, Bytes::new())
        .expect("build type script");

    // Input cell with delegated lock AND a type script (UDT).
    let input_out_point = context.create_cell(
        CellOutput::new_builder()
            .capacity(200 * CKB)
            .lock(lock_script.clone())
            .type_(Some(type_script.clone()).pack())
            .build(),
        Bytes::from(policy_data),
    );
    let input = CellInput::new_builder()
        .previous_output(input_out_point)
        .build();

    let recipient_lock = Script::new_builder()
        .args(Bytes::from(vec![0xDD; 20]).pack())
        .build();

    let outputs = vec![CellOutput::new_builder()
        .capacity(200 * CKB)
        .lock(recipient_lock)
        .build()];
    let outputs_data: Vec<packed::Bytes> = vec![Bytes::new().pack()];

    let header_hash = insert_epoch_header(&mut context, 500, 0, 1);
    let witness = build_agent_witness();

    let tx = TransactionBuilder::default()
        .input(input)
        .outputs(outputs)
        .outputs_data(outputs_data)
        .header_dep(header_hash)
        .witness(witness)
        .build();
    let tx = context.complete_tx(tx);

    // Error code 24 = TokenTransferDenied
    assert_script_error(context.verify_tx(&tx, MAX_CYCLES), 24);
}

// ===========================================================================
// Test 11: Policy expired
// ===========================================================================

/// The current epoch equals the expiry epoch. The lock script rejects when
/// current_epoch >= expiry_epoch.
/// Expected: error code 20 (PolicyExpired).
#[test]
fn test_policy_expired() {
    let mut context = Context::default();
    let out_point = context.deploy_cell_by_name("delegated-lock");

    let agent_hash = default_agent_pubkey_hash();
    let owner_hash = default_owner_lock_hash();
    let owner_hash_160 = default_owner_lock_hash_160();
    let args = build_script_args(&agent_hash, &owner_hash_160);

    let lock_script = context
        .build_script(&out_point, args)
        .expect("build lock script");

    // Policy expires at epoch 100.
    let expiry = pack_epoch(100, 0, 1);
    let policy_data = build_policy_bytes(
        &owner_hash,
        &agent_hash,
        200 * CKB,
        200 * CKB,
        expiry,
        true,
        0,
        &[],
    );

    let input_out_point = context.create_cell(
        CellOutput::new_builder()
            .capacity(200 * CKB)
            .lock(lock_script.clone())
            .build(),
        Bytes::from(policy_data),
    );
    let input = CellInput::new_builder()
        .previous_output(input_out_point)
        .build();

    let recipient_lock = Script::new_builder()
        .args(Bytes::from(vec![0xDD; 20]).pack())
        .build();

    let outputs = vec![CellOutput::new_builder()
        .capacity(200 * CKB)
        .lock(recipient_lock)
        .build()];
    let outputs_data: Vec<packed::Bytes> = vec![Bytes::new().pack()];

    // Current epoch 100 >= expiry epoch 100 -> expired.
    let header_hash = insert_epoch_header(&mut context, 100, 0, 1);
    let witness = build_agent_witness();

    let tx = TransactionBuilder::default()
        .input(input)
        .outputs(outputs)
        .outputs_data(outputs_data)
        .header_dep(header_hash)
        .witness(witness)
        .build();
    let tx = context.complete_tx(tx);

    // Error code 20 = PolicyExpired
    assert_script_error(context.verify_tx(&tx, MAX_CYCLES), 20);
}

// ===========================================================================
// Test 12: Signature length invalid
// ===========================================================================

/// The witness lock field has the wrong number of bytes (not 65).
/// Expected: error code 12 (SignatureLengthInvalid).
#[test]
fn test_signature_length_invalid() {
    let mut context = Context::default();
    let out_point = context.deploy_cell_by_name("delegated-lock");

    let agent_hash = default_agent_pubkey_hash();
    let owner_hash = default_owner_lock_hash();
    let owner_hash_160 = default_owner_lock_hash_160();
    let args = build_script_args(&agent_hash, &owner_hash_160);

    let lock_script = context
        .build_script(&out_point, args)
        .expect("build lock script");

    let expiry = pack_epoch(1000, 0, 1);
    let policy_data = build_policy_bytes(
        &owner_hash,
        &agent_hash,
        200 * CKB,
        200 * CKB,
        expiry,
        true,
        0,
        &[],
    );

    let input_out_point = context.create_cell(
        CellOutput::new_builder()
            .capacity(200 * CKB)
            .lock(lock_script.clone())
            .build(),
        Bytes::from(policy_data),
    );
    let input = CellInput::new_builder()
        .previous_output(input_out_point)
        .build();

    let recipient_lock = Script::new_builder()
        .args(Bytes::from(vec![0xDD; 20]).pack())
        .build();

    let outputs = vec![CellOutput::new_builder()
        .capacity(200 * CKB)
        .lock(recipient_lock)
        .build()];
    let outputs_data: Vec<packed::Bytes> = vec![Bytes::new().pack()];

    // Build a witness with only 32 bytes in the lock field (not 65).
    let bad_sig = vec![0u8; 32];
    let bad_witness_args = WitnessArgs::new_builder()
        .lock(Some(Bytes::from(bad_sig)).pack())
        .build();
    let bad_witness: packed::Bytes = bad_witness_args.as_bytes().pack();

    let header_hash = insert_epoch_header(&mut context, 500, 0, 1);

    let tx = TransactionBuilder::default()
        .input(input)
        .outputs(outputs)
        .outputs_data(outputs_data)
        .header_dep(header_hash)
        .witness(bad_witness)
        .build();
    let tx = context.complete_tx(tx);

    // Error code 12 = SignatureLengthInvalid
    assert_script_error(context.verify_tx(&tx, MAX_CYCLES), 12);
}

// ===========================================================================
// Test 13: Agent pubkey hash mismatch between cell data and script args
// ===========================================================================

/// The agent_pubkey_hash in the cell data differs from the one in script args.
/// The lock script cross-checks these and rejects with PolicyEncoding.
/// Expected: error code 3 (PolicyEncoding).
#[test]
fn test_agent_pubkey_hash_mismatch() {
    let mut context = Context::default();
    let out_point = context.deploy_cell_by_name("delegated-lock");

    let agent_hash = default_agent_pubkey_hash(); // [0xBB; 20]
    let wrong_agent_hash: [u8; 20] = [0xCC; 20]; // different from args
    let owner_hash = default_owner_lock_hash();
    let owner_hash_160 = default_owner_lock_hash_160();

    // Script args use agent_hash, but cell data uses wrong_agent_hash.
    let args = build_script_args(&agent_hash, &owner_hash_160);
    let lock_script = context
        .build_script(&out_point, args)
        .expect("build lock script");

    let expiry = pack_epoch(1000, 0, 1);
    let policy_data = build_policy_bytes(
        &owner_hash,
        &wrong_agent_hash, // mismatch with script args
        200 * CKB,
        200 * CKB,
        expiry,
        true,
        0,
        &[],
    );

    let input_out_point = context.create_cell(
        CellOutput::new_builder()
            .capacity(200 * CKB)
            .lock(lock_script.clone())
            .build(),
        Bytes::from(policy_data),
    );
    let input = CellInput::new_builder()
        .previous_output(input_out_point)
        .build();

    let recipient_lock = Script::new_builder()
        .args(Bytes::from(vec![0xDD; 20]).pack())
        .build();

    let outputs = vec![CellOutput::new_builder()
        .capacity(200 * CKB)
        .lock(recipient_lock)
        .build()];
    let outputs_data: Vec<packed::Bytes> = vec![Bytes::new().pack()];

    let header_hash = insert_epoch_header(&mut context, 500, 0, 1);
    let witness = build_agent_witness();

    let tx = TransactionBuilder::default()
        .input(input)
        .outputs(outputs)
        .outputs_data(outputs_data)
        .header_dep(header_hash)
        .witness(witness)
        .build();
    let tx = context.complete_tx(tx);

    // Error code 3 = PolicyEncoding (agent_pubkey_hash cross-check failed)
    assert_script_error(context.verify_tx(&tx, MAX_CYCLES), 3);
}
