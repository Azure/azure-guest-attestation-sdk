// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Dedicated error types for TPM 2.0 operations.
//!
//! [`TpmError`] is the primary error type returned by all public-facing
//! TPM operations. It distinguishes between TPM response codes, wire-format
//! parsing failures, input validation issues, and I/O transport errors.

use crate::types::TpmCommandCode;
use std::fmt;
use std::io;

/// Unified error type for TPM 2.0 operations.
///
/// This enum covers the full range of failures that can occur when
/// communicating with a TPM device:
///
/// - [`TpmError::Tpm`] — the TPM returned a non-zero response code
/// - [`TpmError::Unmarshal`] — a response could not be parsed
/// - [`TpmError::Validation`] — input parameters failed validation
/// - [`TpmError::Io`] — underlying device I/O error
#[derive(Debug)]
pub enum TpmError {
    /// The TPM returned a non-zero response code.
    ///
    /// Contains the raw response code, a human-readable decoded description,
    /// and the command that triggered it (if known).
    Tpm {
        /// Raw TPM 2.0 response code (e.g. `0x0000_018B`).
        rc: u32,
        /// Human-readable classification of the response code.
        description: String,
        /// The TPM command that produced this error.
        command: Option<TpmCommandCode>,
    },

    /// Failed to parse a TPM response (truncated, malformed, etc.).
    Unmarshal {
        /// Description of what was being parsed when the error occurred.
        context: String,
    },

    /// Input validation failed before any TPM command was sent.
    Validation {
        /// Description of what validation check failed.
        message: String,
    },

    /// Underlying I/O error from the TPM device transport.
    Io(io::Error),
}

impl fmt::Display for TpmError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            TpmError::Tpm {
                rc,
                description,
                command,
            } => {
                if let Some(cmd) = command {
                    write!(
                        f,
                        "TPM error 0x{rc:08x} (command={cmd:?}/0x{:08x}): {description}",
                        *cmd as u32
                    )
                } else {
                    write!(f, "TPM error 0x{rc:08x}: {description}")
                }
            }
            TpmError::Unmarshal { context } => {
                write!(f, "TPM unmarshal error: {context}")
            }
            TpmError::Validation { message } => {
                write!(f, "TPM validation error: {message}")
            }
            TpmError::Io(err) => {
                write!(f, "TPM I/O error: {err}")
            }
        }
    }
}

impl std::error::Error for TpmError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            TpmError::Io(err) => Some(err),
            _ => None,
        }
    }
}

impl From<io::Error> for TpmError {
    fn from(err: io::Error) -> Self {
        TpmError::Io(err)
    }
}

/// Convert a [`TpmError`] into an [`io::Error`] for backward compatibility
/// with callers that expect `io::Result`.
impl From<TpmError> for io::Error {
    fn from(err: TpmError) -> Self {
        match err {
            TpmError::Io(io_err) => io_err,
            TpmError::Tpm { .. } => io::Error::other(err),
            TpmError::Unmarshal { .. } => {
                io::Error::new(io::ErrorKind::InvalidData, err.to_string())
            }
            TpmError::Validation { .. } => {
                io::Error::new(io::ErrorKind::InvalidInput, err.to_string())
            }
        }
    }
}

/// Convenience alias for results using [`TpmError`].
pub type TpmResult<T> = Result<T, TpmError>;

impl TpmError {
    /// Classify a raw TPM response code and retain its originating command.
    pub(crate) fn from_response_code(rc: u32, command: TpmCommandCode) -> Self {
        Self::tpm_rc(rc, decode_tpm_rc(rc), Some(command))
    }

    /// Create a TPM response code error.
    pub(crate) fn tpm_rc(rc: u32, description: String, command: Option<TpmCommandCode>) -> Self {
        TpmError::Tpm {
            rc,
            description,
            command,
        }
    }

    /// Create an unmarshal error.
    #[cfg_attr(
        not(test),
        expect(dead_code, reason = "used as call sites migrate from io::Error")
    )]
    pub(crate) fn unmarshal(context: impl Into<String>) -> Self {
        TpmError::Unmarshal {
            context: context.into(),
        }
    }

    /// Create a validation error.
    #[cfg_attr(
        not(test),
        expect(dead_code, reason = "used as call sites migrate from io::Error")
    )]
    pub(crate) fn validation(message: impl Into<String>) -> Self {
        TpmError::Validation {
            message: message.into(),
        }
    }

    /// Extract the TPM response code if this is a `Tpm` variant.
    pub fn tpm_rc_code(&self) -> Option<u32> {
        match self {
            TpmError::Tpm { rc, .. } => Some(*rc),
            _ => None,
        }
    }
}

/// Decode a TPM2 response code into a human-readable classification. Based on
/// TPM 2.0 Part 2 spec (response code structure). This is intentionally
/// partial; unknown codes are still surfaced with structural hints.
fn decode_tpm_rc(rc: u32) -> String {
    // Quick special cases
    if rc == 0 {
        return "SUCCESS".to_string();
    }

    // Format bit (bit 7)
    let is_format1 = (rc & 0x80) != 0; // TPM_RC_FMT1
    // Parameter / session / handle indicator bits
    let is_session = (rc & 0x800) != 0; // TPM_RC_S (bit 11)
    let is_handle = (rc & 0x100) != 0; // TPM_RC_H (bit 8)
    // If format1 and neither session nor handle bits set => parameter code
    let is_parameter = is_format1 && !is_session && !is_handle;
    let index = if is_format1 {
        ((rc >> 8) & 0x7) as u8
    } else {
        0
    };
    let base = (rc & 0x3F) as u16; // lower 6 bits for FMT1, also useful subset for FMT0 mapping

    // Vendor or warning codes (bit 10 for warnings in spec, we just surface)
    let is_warning = (rc & 0x900) == 0x900; // simplistic detection (bit 11 clear? / combine) – best-effort

    // Known Format 1 base codes (partial set) mapping
    let fmt1_name = match base {
        0x01 => "ASYMMETRIC",
        0x02 => "ATTRIBUTES",
        0x03 => "HASH",
        0x04 => "VALUE",
        0x05 => "HIERARCHY",
        0x07 => "KEY_SIZE",
        0x08 => "MGF",
        0x09 => "MODE",
        0x0A => "TYPE",
        0x0B => "HANDLE",
        0x0C => "KDF",
        0x0D => "RANGE",
        0x0E => "AUTH_FAIL",
        0x0F => "NONCE",
        0x10 => "PP",
        0x12 => "SCHEME",
        0x15 => "SIZE",
        0x16 => "SYMMETRIC",
        0x17 => "CURVE",
        0x18 => "KEY",
        _ => "UNKNOWN_FMT1_BASE",
    };

    // Selected Format 0 codes (subset focusing on NV + common)
    let fmt0_name = match rc & 0x7F {
        // mask to low 7 bits when format0
        0x01 => "INITIALIZE",
        0x03 => "SEQUENCE",
        0x09 => "HMAC",
        0x0B => "DISABLED",
        0x12 => "COMMAND_SIZE",
        0x14 => "COMMAND_CODE",
        0x15 => "AUTH_SIZE",
        0x16 => "AUTH_CONTEXT",
        0x20 => "NV_RANGE",
        0x22 => "NV_SIZE",
        0x24 => "NV_LOCKED",
        0x25 => "NV_AUTHORIZATION",
        0x26 => "NV_UNINITIALIZED",
        0x28 => "NV_SPACE",
        0x2C => "NV_DEFINED",
        _ => "UNKNOWN_FMT0_BASE",
    };

    if is_format1 {
        let target = if is_parameter {
            "PARAM"
        } else if is_handle {
            "HANDLE"
        } else if is_session {
            "SESSION"
        } else {
            "BASE"
        };
        return format!(
            "FMT1 base={fmt1_name}({base:#04x}) target={target} index={index} warning={is_warning}"
        );
    }
    // Format 0
    format!("FMT0 base={fmt0_name}({:#04x})", rc & 0x7F)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn response_code_classification_is_preserved() {
        for (rc, expected) in [
            (0x101, "FMT0 base=INITIALIZE(0x01)"),
            (
                0x84,
                "FMT1 base=VALUE(0x04) target=PARAM index=0 warning=false",
            ),
            (
                0x18b,
                "FMT1 base=HANDLE(0x0b) target=HANDLE index=1 warning=false",
            ),
            (0x7f, "FMT0 base=UNKNOWN_FMT0_BASE(0x7f)"),
        ] {
            let error = TpmError::from_response_code(rc, TpmCommandCode::PcrRead);
            match error {
                TpmError::Tpm {
                    rc: actual,
                    description,
                    command,
                } => {
                    assert_eq!(actual, rc);
                    assert_eq!(description, expected);
                    assert_eq!(command, Some(TpmCommandCode::PcrRead));
                }
                other => panic!("expected TPM error, got {other:?}"),
            }
        }
    }

    #[test]
    fn tpm_error_display_with_command() {
        let err = TpmError::tpm_rc(
            0x0000_018B,
            "FMT1 HANDLE".to_string(),
            Some(TpmCommandCode::NvReadPublic),
        );
        let s = err.to_string();
        assert!(s.contains("0x0000018b"));
        assert!(s.contains("NvReadPublic"));
        assert!(s.contains("FMT1 HANDLE"));
    }

    #[test]
    fn tpm_error_display_without_command() {
        let err = TpmError::tpm_rc(0x101, "INITIALIZE".to_string(), None);
        let s = err.to_string();
        assert!(s.contains("0x00000101"));
        assert!(s.contains("INITIALIZE"));
        assert!(!s.contains("command="));
    }

    #[test]
    fn unmarshal_error_display() {
        let err = TpmError::unmarshal("response truncated at offset 14");
        assert!(err.to_string().contains("response truncated"));
    }

    #[test]
    fn validation_error_display() {
        let err = TpmError::validation("PCR index 24 out of range (0-23)");
        assert!(err.to_string().contains("PCR index 24"));
    }

    #[test]
    fn io_error_conversion() {
        let io_err = io::Error::new(io::ErrorKind::NotFound, "no TPM device");
        let tpm_err = TpmError::from(io_err);
        assert!(matches!(tpm_err, TpmError::Io(_)));
        assert!(tpm_err.to_string().contains("no TPM device"));
    }

    #[test]
    fn tpm_error_to_io_error() {
        let err = TpmError::validation("test");
        let io_err: io::Error = err.into();
        assert_eq!(io_err.kind(), io::ErrorKind::InvalidInput);
    }

    #[test]
    fn tpm_rc_code_extraction() {
        let err = TpmError::tpm_rc(0x922, "test".into(), None);
        assert_eq!(err.tpm_rc_code(), Some(0x922));

        let err2 = TpmError::validation("test");
        assert_eq!(err2.tpm_rc_code(), None);
    }
}
