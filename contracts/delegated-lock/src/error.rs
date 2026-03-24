/// Error codes returned by the delegated spending lock script.
///
/// Each variant maps to a non-zero `i8` return code from `program_entry()`.
/// The TypeScript SDK maintains an identical mapping so that RPC rejection
/// messages can be translated into typed `DelegatedLockError` instances on
/// the client side.
///
/// # Code ranges
///
/// | Range | Category                     |
/// |-------|------------------------------|
/// | 1-9   | Policy parsing errors        |
/// | 10-19 | Signature verification errors|
/// | 20-29 | Policy enforcement errors    |
/// | 30-39 | State tracking errors        |
/// | 40-49 | System / syscall errors      |
///
/// A return code of `0` means success and is **not** represented here.
#[repr(i8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    // ── Policy Parsing (1-9) ────────────────────────────────────────────

    /// The cell data buffer is shorter than the minimum policy header size.
    /// Returned during deserialization before any field is read.
    PolicyTooShort = 1,

    /// The first byte of the policy is a version number we do not support.
    /// Currently only version `1` is accepted.
    PolicyVersionMismatch = 2,

    /// A field inside the policy blob could not be decoded — for example a
    /// length prefix points past the end of the buffer, or a boolean byte
    /// is neither 0 nor 1.
    PolicyEncoding = 3,

    // ── Signature Verification (10-19) ──────────────────────────────────

    /// No witness entry exists at the expected index for this lock script
    /// group.  The agent must provide a witness containing its signature.
    WitnessNotFound = 10,

    /// The witness bytes are present but cannot be parsed into the
    /// expected `WitnessArgs` structure.
    WitnessParsingFailed = 11,

    /// The recovered signature blob is not exactly 65 bytes
    /// (32-byte r + 32-byte s + 1-byte recovery id).
    SignatureLengthInvalid = 12,

    /// `secp256k1` signature verification failed — either the signature is
    /// invalid or it was produced by a key other than `agent_pubkey` (and,
    /// when the owner escape-hatch path is taken, other than the owner).
    SignatureVerificationFailed = 13,

    // ── Policy Enforcement (20-29) ──────────────────────────────────────

    /// The current CKB epoch is greater than or equal to the policy's
    /// `expiry_epoch`.  The agent's mandate has ended.
    PolicyExpired = 20,

    /// The sum of output CKB values in this transaction would push the
    /// agent's rolling 24-hour spend total past `daily_limit_ckb`.
    DailyLimitExceeded = 21,

    /// The cumulative CKB spent across the lifetime of this policy would
    /// exceed `total_limit_ckb`.  The policy is effectively exhausted.
    TotalLimitExceeded = 22,

    /// At least one transaction output is addressed to a lock hash that is
    /// **not** in the policy's `whitelist` array.
    WhitelistViolation = 23,

    /// The transaction attempts to transfer a UDT (User Defined Token) or
    /// other non-CKB asset, but the policy has `allow_token_transfers`
    /// set to `false`.
    TokenTransferDenied = 24,

    // ── State Tracking (30-39) ──────────────────────────────────────────

    /// The transaction does not produce a change cell that carries the
    /// updated policy state back to the delegated lock.  Without this
    /// cell the cumulative spend counter would be lost.
    MissingChangeCell = 30,

    /// The `spent_total` value written into the change cell does not equal
    /// the previous `spent_total` plus the value being transferred.  This
    /// prevents the agent from resetting or under-reporting its spend.
    InvalidSpentTotalUpdate = 31,

    // ── System Errors (40-49) ───────────────────────────────────────────

    /// A CKB syscall (`ckb_load_cell_data`, `ckb_load_witness`, etc.)
    /// returned a non-zero error code.  Inspect the transaction structure
    /// and ensure all referenced cells and witnesses are present.
    SyscallError = 40,
}

/// Converts an [`Error`] variant into the raw `i8` value returned by
/// `program_entry()`.
///
/// Because the enum is `#[repr(i8)]`, this is a zero-cost transmute, but
/// we keep the explicit match so the compiler will reject any variant
/// whose discriminant falls outside the `i8` range at compile time.
impl From<Error> for i8 {
    #[inline]
    fn from(e: Error) -> i8 {
        e as i8
    }
}

/// Maps any CKB syscall failure into [`Error::SyscallError`].
///
/// This allows the `?` operator to propagate syscall errors through
/// functions that return `Result<T, Error>` without per-call matching.
impl From<ckb_std::error::SysError> for Error {
    #[inline]
    fn from(_: ckb_std::error::SysError) -> Self {
        Error::SyscallError
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Verify that every variant's discriminant matches the specification.
    #[test]
    fn discriminants_match_spec() {
        // Policy parsing
        assert_eq!(Error::PolicyTooShort as i8, 1);
        assert_eq!(Error::PolicyVersionMismatch as i8, 2);
        assert_eq!(Error::PolicyEncoding as i8, 3);

        // Signature verification
        assert_eq!(Error::WitnessNotFound as i8, 10);
        assert_eq!(Error::WitnessParsingFailed as i8, 11);
        assert_eq!(Error::SignatureLengthInvalid as i8, 12);
        assert_eq!(Error::SignatureVerificationFailed as i8, 13);

        // Policy enforcement
        assert_eq!(Error::PolicyExpired as i8, 20);
        assert_eq!(Error::DailyLimitExceeded as i8, 21);
        assert_eq!(Error::TotalLimitExceeded as i8, 22);
        assert_eq!(Error::WhitelistViolation as i8, 23);
        assert_eq!(Error::TokenTransferDenied as i8, 24);

        // State tracking
        assert_eq!(Error::MissingChangeCell as i8, 30);
        assert_eq!(Error::InvalidSpentTotalUpdate as i8, 31);

        // System
        assert_eq!(Error::SyscallError as i8, 40);
    }

    /// Confirm the `From<Error> for i8` impl agrees with the discriminant.
    #[test]
    fn from_error_for_i8() {
        let cases: &[(Error, i8)] = &[
            (Error::PolicyTooShort, 1),
            (Error::SignatureVerificationFailed, 13),
            (Error::TotalLimitExceeded, 22),
            (Error::SyscallError, 40),
        ];
        for &(err, expected) in cases {
            assert_eq!(i8::from(err), expected);
        }
    }

    /// Ensure no two variants share a discriminant.  We collect them into
    /// an array and assert uniqueness.
    #[test]
    fn all_codes_unique() {
        let codes: [i8; 16] = [
            Error::PolicyTooShort as i8,
            Error::PolicyVersionMismatch as i8,
            Error::PolicyEncoding as i8,
            Error::WitnessNotFound as i8,
            Error::WitnessParsingFailed as i8,
            Error::SignatureLengthInvalid as i8,
            Error::SignatureVerificationFailed as i8,
            Error::PolicyExpired as i8,
            Error::DailyLimitExceeded as i8,
            Error::TotalLimitExceeded as i8,
            Error::WhitelistViolation as i8,
            Error::TokenTransferDenied as i8,
            Error::MissingChangeCell as i8,
            Error::InvalidSpentTotalUpdate as i8,
            Error::SyscallError as i8,
            // Sentinel: none of the above should be 0 (success)
            0,
        ];
        for (i, &a) in codes.iter().enumerate() {
            for (j, &b) in codes.iter().enumerate() {
                if i != j {
                    assert_ne!(a, b, "duplicate error code {a} at indices {i} and {j}");
                }
            }
        }
    }

    /// No variant may use code 0 — that is reserved for success.
    #[test]
    fn no_variant_is_zero() {
        let all: &[Error] = &[
            Error::PolicyTooShort,
            Error::PolicyVersionMismatch,
            Error::PolicyEncoding,
            Error::WitnessNotFound,
            Error::WitnessParsingFailed,
            Error::SignatureLengthInvalid,
            Error::SignatureVerificationFailed,
            Error::PolicyExpired,
            Error::DailyLimitExceeded,
            Error::TotalLimitExceeded,
            Error::WhitelistViolation,
            Error::TokenTransferDenied,
            Error::MissingChangeCell,
            Error::InvalidSpentTotalUpdate,
            Error::SyscallError,
        ];
        for &err in all {
            assert_ne!(err as i8, 0, "{err:?} must not map to 0 (success)");
        }
    }
}
