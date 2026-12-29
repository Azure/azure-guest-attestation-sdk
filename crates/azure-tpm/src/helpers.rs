// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

#![expect(
    missing_docs,
    reason = "internal implementation; documentation deferred"
)]

//! Response-code interpretation and diagnostic formatting.
//!
//! Command encoding belongs to [`crate::wire::frame`].

use crate::error::TpmError;
use crate::types::TpmCommandCode;
use std::io;

/// Parse a TPM response code, associating it with a specific command.
pub(crate) fn parse_tpm_rc_with_cmd(resp: &[u8], command: TpmCommandCode) -> io::Result<()> {
    if resp.len() < 10 {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "TPM response too short",
        ));
    }
    // Basic length check first so we don't decode nonsense
    let declared = u32::from_be_bytes([resp[2], resp[3], resp[4], resp[5]]) as usize;
    if declared != resp.len() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "response length mismatch (declared {declared} actual {})",
                resp.len()
            ),
        ));
    }
    let rc = u32::from_be_bytes([resp[6], resp[7], resp[8], resp[9]]);
    if rc != 0 {
        let decoded = decode_tpm_rc(rc);
        return Err(io::Error::other(TpmError::tpm_rc(
            rc,
            decoded,
            Some(command),
        )));
    }
    Ok(())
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

pub(crate) fn tpm_rc_from_io_error(e: &io::Error) -> Option<u32> {
    if let Some(inner) = e.get_ref() {
        if let Some(te) = inner.downcast_ref::<TpmError>() {
            return te.tpm_rc_code();
        }
    }
    None
}

// Removed unused interpret_auth_string / hex_decode_lossy utilities.

pub fn hex_fmt(bytes: &[u8]) -> String {
    use std::fmt::Write;
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(s, "{b:02x}");
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::TpmError;
    use crate::types::{TPM_ST_NO_SESSIONS, TpmCommandCode};

    // -----------------------------------------------------------------------
    // hex_fmt tests
    // -----------------------------------------------------------------------

    #[test]
    fn hex_fmt_empty() {
        assert_eq!(hex_fmt(&[]), "");
    }

    #[test]
    fn hex_fmt_single_byte() {
        assert_eq!(hex_fmt(&[0xff]), "ff");
        assert_eq!(hex_fmt(&[0x00]), "00");
        assert_eq!(hex_fmt(&[0x0a]), "0a");
    }

    #[test]
    fn hex_fmt_multiple_bytes() {
        assert_eq!(hex_fmt(&[0xde, 0xad, 0xbe, 0xef]), "deadbeef");
        assert_eq!(hex_fmt(&[0x01, 0x23, 0x45, 0x67]), "01234567");
    }

    // -----------------------------------------------------------------------
    // parse_tpm_rc_with_cmd tests
    // -----------------------------------------------------------------------

    #[test]
    fn parse_tpm_rc_success() {
        // Build a valid 10-byte response with rc=0
        let mut resp = Vec::new();
        resp.extend_from_slice(&TPM_ST_NO_SESSIONS.to_be_bytes());
        resp.extend_from_slice(&10u32.to_be_bytes()); // size
        resp.extend_from_slice(&0u32.to_be_bytes()); // rc = 0
        assert!(parse_tpm_rc_with_cmd(&resp, TpmCommandCode::PcrRead).is_ok());
    }

    #[test]
    fn parse_tpm_rc_too_short() {
        let resp = vec![0u8; 5];
        let err = parse_tpm_rc_with_cmd(&resp, TpmCommandCode::PcrRead).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);
        assert!(err.to_string().contains("too short"));
    }

    #[test]
    fn parse_tpm_rc_length_mismatch() {
        let mut resp = Vec::new();
        resp.extend_from_slice(&TPM_ST_NO_SESSIONS.to_be_bytes());
        resp.extend_from_slice(&20u32.to_be_bytes()); // declared=20
        resp.extend_from_slice(&0u32.to_be_bytes());
        // actual length is 10, declared is 20
        let err = parse_tpm_rc_with_cmd(&resp, TpmCommandCode::PcrRead).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert!(err.to_string().contains("length mismatch"));
    }

    #[test]
    fn parse_tpm_rc_nonzero_rc() {
        let mut resp = Vec::new();
        resp.extend_from_slice(&TPM_ST_NO_SESSIONS.to_be_bytes());
        resp.extend_from_slice(&10u32.to_be_bytes());
        resp.extend_from_slice(&0x00000101u32.to_be_bytes()); // some error code
        let err = parse_tpm_rc_with_cmd(&resp, TpmCommandCode::PcrRead).unwrap_err();
        // Should contain the decoded error
        let inner = err.get_ref().unwrap();
        let tpm_err = inner.downcast_ref::<TpmError>().unwrap();
        assert_eq!(tpm_err.tpm_rc_code(), Some(0x00000101));
    }

    // -----------------------------------------------------------------------
    // tpm_rc_from_io_error tests
    // -----------------------------------------------------------------------

    #[test]
    fn tpm_rc_from_io_error_with_tpm_error() {
        let tpm_err = TpmError::tpm_rc(0x00000922, "test".into(), Some(TpmCommandCode::Quote));
        let io_err = io::Error::other(tpm_err);
        assert_eq!(tpm_rc_from_io_error(&io_err), Some(0x00000922));
    }

    #[test]
    fn tpm_rc_from_io_error_without_tpm_error() {
        let io_err = io::Error::other("plain error");
        assert_eq!(tpm_rc_from_io_error(&io_err), None);
    }

    // -----------------------------------------------------------------------
    // TpmError Display tests
    // -----------------------------------------------------------------------

    #[test]
    fn tpm_error_display_with_command() {
        let err = TpmError::tpm_rc(
            0x0000_0922,
            "test description".into(),
            Some(TpmCommandCode::Quote),
        );
        let s = format!("{err}");
        assert!(s.contains("0x00000922"));
        assert!(s.contains("Quote"));
        assert!(s.contains("test description"));
    }

    #[test]
    fn tpm_error_display_without_command() {
        let err = TpmError::tpm_rc(0x0000_0101, "INITIALIZE".into(), None);
        let s = format!("{err}");
        assert!(s.contains("0x00000101"));
        assert!(s.contains("INITIALIZE"));
        assert!(!s.contains("command="));
    }

    // -----------------------------------------------------------------------
    // decode_tpm_rc tests (tested indirectly via parse_tpm_rc_with_cmd)
    // -----------------------------------------------------------------------

    #[test]
    fn decode_tpm_rc_format0_initialize() {
        // RC 0x00000101 should map to FMT0 INITIALIZE
        let mut resp = Vec::new();
        resp.extend_from_slice(&TPM_ST_NO_SESSIONS.to_be_bytes());
        resp.extend_from_slice(&10u32.to_be_bytes());
        resp.extend_from_slice(&0x00000101u32.to_be_bytes());
        let err = parse_tpm_rc_with_cmd(&resp, TpmCommandCode::PcrRead).unwrap_err();
        let inner = err.get_ref().unwrap();
        let tpm_err = inner.downcast_ref::<TpmError>().unwrap();
        assert!(tpm_err.to_string().contains("INITIALIZE"));
    }

    #[test]
    fn decode_tpm_rc_format1_value_parameter() {
        // FMT1 base=VALUE(0x04), PARAM target: bit 7 set, no handle bit (8) or session bit (11)
        let rc: u32 = 0x84; // format1, base=VALUE, no handle/session bits => PARAM
        let mut resp = Vec::new();
        resp.extend_from_slice(&TPM_ST_NO_SESSIONS.to_be_bytes());
        resp.extend_from_slice(&10u32.to_be_bytes());
        resp.extend_from_slice(&rc.to_be_bytes());
        let err = parse_tpm_rc_with_cmd(&resp, TpmCommandCode::PcrRead).unwrap_err();
        let inner = err.get_ref().unwrap();
        let tpm_err = inner.downcast_ref::<TpmError>().unwrap();
        let desc = tpm_err.to_string();
        assert!(desc.contains("FMT1"));
        assert!(desc.contains("VALUE"));
        assert!(desc.contains("PARAM"));
    }

    #[test]
    fn decode_tpm_rc_format1_handle() {
        // FMT1 with handle bit (bit 8) set
        let rc: u32 = 0x18B; // format1, handle, base=HANDLE(0x0B)
        let mut resp = Vec::new();
        resp.extend_from_slice(&TPM_ST_NO_SESSIONS.to_be_bytes());
        resp.extend_from_slice(&10u32.to_be_bytes());
        resp.extend_from_slice(&rc.to_be_bytes());
        let err = parse_tpm_rc_with_cmd(&resp, TpmCommandCode::PcrRead).unwrap_err();
        let inner = err.get_ref().unwrap();
        let tpm_err = inner.downcast_ref::<TpmError>().unwrap();
        let desc = tpm_err.to_string();
        assert!(desc.contains("FMT1"));
        assert!(desc.contains("HANDLE"));
    }

    #[test]
    fn decode_tpm_rc_success() {
        let mut resp = Vec::new();
        resp.extend_from_slice(&TPM_ST_NO_SESSIONS.to_be_bytes());
        resp.extend_from_slice(&10u32.to_be_bytes());
        resp.extend_from_slice(&0u32.to_be_bytes());
        assert!(parse_tpm_rc_with_cmd(&resp, TpmCommandCode::PcrRead).is_ok());
    }
}
