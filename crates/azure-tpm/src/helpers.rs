// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

#![expect(
    missing_docs,
    reason = "internal implementation; documentation deferred"
)]

//! Compatibility error extraction and diagnostic formatting.
//!
//! Command framing and response checks belong to [`crate::wire::frame`].

use crate::error::TpmError;
use std::io;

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
    use crate::types::TpmCommandCode;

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
}
