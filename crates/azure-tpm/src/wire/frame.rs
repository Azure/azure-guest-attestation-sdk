// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! TPM command framing and response checks, independent of device I/O.
//!
//! Handles identify command operands; authorization is a separate wire area.
//! For example, `TPM2_PolicyPCR` has a session handle as an operand but does
//! not require an authorization area.
//!
//! ```
//! use azure_tpm::{types::TpmCommandCode, wire::frame};
//!
//! let bytes = frame::Command::new(TpmCommandCode::ReadPublic, &[0x8100_0003], None)
//!     .to_bytes(|_| {});
//! assert_eq!(hex::encode(bytes), "80010000000e0000017381000003");
//! ```

use crate::error::TpmError;
use crate::types::{
    TPM_RS_PW, TPM_ST_NO_SESSIONS, TPM_ST_SESSIONS, TpmCommandCode, TpmMarshal, TpmResponseHeader,
    TpmUnmarshal,
};
use std::{fmt, io};

const RESPONSE_HEADER_SIZE: usize = 10;

/// Authorization area to encode after the command handles.
///
/// `None` in [`Command::new`] omits the area entirely. `Some` always writes
/// a sessions tag and authorization size, even if the supplied list is empty.
/// This encoder does not validate which authorizations a command requires.
#[derive(Clone, Copy)]
pub enum Authorization<'a> {
    /// One password session per value, in authorization-handle order.
    ///
    /// `&[&[]]` encodes one empty password; `&[]` encodes zero sessions.
    Passwords(&'a [&'a [u8]]),
    /// Existing sessions with caller-supplied attributes and authorization bytes.
    ///
    /// Nonces are always empty, matching the policy-session encoding supported
    /// by this crate. This is not a general HMAC-session implementation:
    /// no nonce generation, HMAC computation or session lifecycle is performed.
    Sessions(&'a [SessionEntry<'a>]),
}

impl Authorization<'_> {
    fn entries(&self) -> impl Iterator<Item = SessionEntry<'_>> {
        let (passwords, sessions): (&[&[u8]], &[SessionEntry<'_>]) = match self {
            Self::Passwords(passwords) => (passwords, &[]),
            Self::Sessions(sessions) => (&[], sessions),
        };
        passwords
            .iter()
            .map(|auth| SessionEntry {
                handle: TPM_RS_PW,
                auth,
                attrs: 0,
            })
            .chain(sessions.iter().map(|session| SessionEntry {
                handle: session.handle,
                auth: session.auth,
                attrs: session.attrs,
            }))
    }
}

impl fmt::Debug for Authorization<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Passwords(passwords) => f
                .debug_struct("Passwords")
                .field("count", &passwords.len())
                .finish_non_exhaustive(),
            Self::Sessions(sessions) => f.debug_tuple("Sessions").field(sessions).finish(),
        }
    }
}

/// A pre-existing session's authorization entry, encoded with an empty nonce.
pub struct SessionEntry<'a> {
    /// Session handle, not an operand in the command's handle area.
    pub handle: u32,
    /// Caller-supplied authorization value or HMAC; empty for an unkeyed policy session.
    pub auth: &'a [u8],
    /// TPM session attributes to put on the wire.
    pub attrs: u8,
}

impl fmt::Debug for SessionEntry<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SessionEntry")
            .field("handle", &format_args!("{:#010x}", self.handle))
            .field("auth_len", &self.auth.len())
            .field("attrs", &format_args!("{:#04x}", self.attrs))
            .finish()
    }
}

/// Borrowed command framing inputs, without parameters or device access.
#[derive(Debug)]
pub struct Command<'a> {
    code: TpmCommandCode,
    handles: &'a [u32],
    authorization: Option<Authorization<'a>>,
}

impl<'a> Command<'a> {
    /// Describe a command's code, operand handles and optional authorization.
    ///
    /// Handles and authorization entries must already be in TPM wire order.
    pub fn new(
        code: TpmCommandCode,
        handles: &'a [u32],
        authorization: Option<Authorization<'a>>,
    ) -> Self {
        Self {
            code,
            handles,
            authorization,
        }
    }

    /// Encode the header, handles, optional authorization and supplied parameters.
    ///
    /// The closure appends parameters after the framing areas. The total command
    /// size is filled in after it returns. Authorization requirements and session
    /// state remain the caller's responsibility.
    ///
    /// # Panics
    ///
    /// Panics if the summed authorization entry sizes overflow `u32`
    /// (far beyond any TPM command limit).
    #[expect(
        clippy::expect_used,
        reason = "preserves the existing overflow guard; encoding a wrong authorization size is worse"
    )]
    pub fn to_bytes(&self, marshal_params: impl FnOnce(&mut Vec<u8>)) -> Vec<u8> {
        let mut buf = Vec::new();
        let tag = if self.authorization.is_some() {
            TPM_ST_SESSIONS
        } else {
            TPM_ST_NO_SESSIONS
        };
        tag.marshal(&mut buf);
        0u32.marshal(&mut buf); // commandSize, filled after parameters
        (self.code as u32).marshal(&mut buf);
        for handle in self.handles {
            handle.marshal(&mut buf);
        }
        if let Some(authorization) = &self.authorization {
            // TPMS_AUTH_COMMAND: handle(4), empty nonce size(2), attributes(1),
            // authorization size(2), then authorization bytes.
            const EMPTY_NONCE_ENTRY_SIZE: u32 = 4 + 2 + 1 + 2;
            let size = authorization
                .entries()
                .try_fold(0u32, |size, entry| {
                    size.checked_add(EMPTY_NONCE_ENTRY_SIZE + entry.auth.len() as u32)
                })
                .expect("auth area size overflow");
            size.marshal(&mut buf);
            for entry in authorization.entries() {
                entry.handle.marshal(&mut buf);
                0u16.marshal(&mut buf); // nonceSize
                entry.attrs.marshal(&mut buf);
                (entry.auth.len() as u16).marshal(&mut buf);
                buf.extend_from_slice(entry.auth);
            }
        }
        marshal_params(&mut buf);
        let size = buf.len() as u32;
        buf[2..6].copy_from_slice(&size.to_be_bytes());
        buf
    }
}

/// A successful TPM response with a complete header and exact declared length.
///
/// Tags, command-specific fields and session authentication are not validated
/// by this frame. The body borrows the original response bytes.
pub struct Response<'a> {
    header: TpmResponseHeader,
    bytes: &'a [u8],
}

impl<'a> Response<'a> {
    /// Parse the outer response once, retaining its header and borrowed body.
    ///
    /// The command supplies context for TPM errors; responses do not echo a
    /// command code. A nonzero return code becomes an [`io::Error`] containing
    /// a downcastable [`TpmError`].
    pub fn parse(bytes: &'a [u8], command: TpmCommandCode) -> io::Result<Self> {
        let (header_bytes, _) = bytes
            .split_at_checked(RESPONSE_HEADER_SIZE)
            .ok_or_else(|| {
                io::Error::new(io::ErrorKind::UnexpectedEof, "TPM response too short")
            })?;
        let mut cursor = 0;
        let header = TpmResponseHeader {
            tag: u16::unmarshal(header_bytes, &mut cursor)?,
            size: u32::unmarshal(header_bytes, &mut cursor)?,
            return_code: u32::unmarshal(header_bytes, &mut cursor)?,
        };
        let declared = header.size as usize;
        if declared != bytes.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "response length mismatch (declared {declared} actual {})",
                    bytes.len()
                ),
            ));
        }
        if header.return_code != 0 {
            return Err(io::Error::other(TpmError::from_response_code(
                header.return_code,
                command,
            )));
        }
        Ok(Self { header, bytes })
    }

    /// Borrow the original complete response, including its header.
    pub fn as_bytes(&self) -> &'a [u8] {
        self.bytes
    }

    /// Return the parsed header and bytes after it, without copying.
    ///
    /// The body includes any response handles, parameters and authorization area.
    pub fn into_parts(self) -> (TpmResponseHeader, &'a [u8]) {
        (self.header, &self.bytes[RESPONSE_HEADER_SIZE..])
    }
}

impl fmt::Debug for Response<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Response")
            .field("header", &self.header)
            .field("body_len", &(self.bytes.len() - RESPONSE_HEADER_SIZE))
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::TpmCommandCode;

    #[test]
    fn response_retains_the_header_and_borrows_the_body() {
        let bytes = [0x80, 2, 0, 0, 0, 12, 0, 0, 0, 0, 0xaa, 0xbb];
        let response = Response::parse(&bytes, TpmCommandCode::PcrRead).unwrap();
        assert!(!format!("{response:?}").contains("[170, 187]"));
        let (header, body) = response.into_parts();
        assert_eq!(header.tag, TPM_ST_SESSIONS);
        assert_eq!(header.size, 12);
        assert_eq!(header.return_code, 0);
        assert_eq!(body, &[0xaa, 0xbb]);
        assert!(std::ptr::eq(body, &bytes[10..]));
    }

    #[test]
    fn no_authorization_has_no_authorization_area() {
        let bytes = Command::new(TpmCommandCode::PcrRead, &[], None)
            .to_bytes(|buf| buf.extend_from_slice(&[0xaa, 0xbb]));
        assert_eq!(hex::encode(bytes), "80010000000c0000017eaabb");

        let bytes = Command::new(TpmCommandCode::ReadPublic, &[0x8000_0001], None).to_bytes(|_| {});
        assert_eq!(hex::encode(bytes), "80010000000e0000017380000001");
    }

    #[test]
    fn password_authorization_preserves_handle_and_parameter_order() {
        let bytes = Command::new(
            TpmCommandCode::Certify,
            &[0x8000_0000, 0x8000_0001],
            Some(Authorization::Passwords(&[&[0xaa], &[0xbb, 0xcc]])),
        )
        .to_bytes(|buf| buf.extend_from_slice(&[0xdd, 0xee]));
        assert_eq!(
            hex::encode(bytes),
            concat!(
                "80020000002d00000148800000008000000100000015",
                "400000090000000001aa",
                "400000090000000002bbcc",
                "ddee"
            )
        );
    }

    #[test]
    fn empty_password_still_encodes_one_password_session() {
        let bytes = Command::new(
            TpmCommandCode::Quote,
            &[0x8000_0000],
            Some(Authorization::Passwords(&[&[]])),
        )
        .to_bytes(|_| {});
        assert_eq!(
            hex::encode(bytes),
            "80020000001b000001588000000000000009400000090000000000"
        );
    }

    #[test]
    fn existing_sessions_keep_attributes_auth_and_empty_nonces() {
        let sessions = [
            SessionEntry {
                handle: 0x0200_0000,
                auth: &[0xde, 0xad],
                attrs: 0x21,
            },
            SessionEntry {
                handle: 0x0300_0001,
                auth: &[],
                attrs: 0x01,
            },
        ];
        let bytes = Command::new(
            TpmCommandCode::Unseal,
            &[0x8000_0001],
            Some(Authorization::Sessions(&sessions)),
        )
        .to_bytes(|buf| buf.push(0xaa));
        assert_eq!(
            hex::encode(bytes),
            concat!(
                "8002000000270000015e8000000100000014",
                "020000000000210002dead",
                "030000010000010000",
                "aa"
            )
        );
    }

    #[test]
    fn explicit_empty_authorization_is_distinct_from_none() {
        for authorization in [Authorization::Passwords(&[]), Authorization::Sessions(&[])] {
            let bytes =
                Command::new(TpmCommandCode::Unseal, &[], Some(authorization)).to_bytes(|_| {});
            assert_eq!(hex::encode(bytes), "80020000000e0000015e00000000");
        }
    }

    #[test]
    fn debug_redacts_passwords_and_session_auth() {
        let secret = b"secret-password";
        let sessions = [SessionEntry {
            handle: 0x0300_0001,
            auth: secret,
            attrs: 1,
        }];
        for authorization in [
            Authorization::Passwords(&[secret]),
            Authorization::Sessions(&sessions),
        ] {
            let command = Command::new(TpmCommandCode::Unseal, &[], Some(authorization));
            let debug = format!("{command:?}");
            assert!(!debug.contains("secret-password"));
            assert!(!debug.contains("115, 101, 99"));
        }
    }

    // -----------------------------------------------------------------------
    // build_command_no_sessions tests
    // -----------------------------------------------------------------------

    #[test]
    fn build_command_no_sessions_no_handles_no_params() {
        let cmd = Command::new(TpmCommandCode::FlushContext, &[], None).to_bytes(|_| {});
        assert_eq!(cmd.len(), 10);
        // Tag
        assert_eq!(&cmd[0..2], &TPM_ST_NO_SESSIONS.to_be_bytes());
        // Size matches actual length
        let size = u32::from_be_bytes([cmd[2], cmd[3], cmd[4], cmd[5]]);
        assert_eq!(size as usize, cmd.len());
        // Command code
        assert_eq!(
            &cmd[6..10],
            &(TpmCommandCode::FlushContext as u32).to_be_bytes()
        );
    }

    #[test]
    fn build_command_no_sessions_with_handles() {
        let handle: u32 = 0x80000001;
        let cmd = Command::new(TpmCommandCode::ReadPublic, &[handle], None).to_bytes(|_| {});
        // 10 (header) + 4 (handle) = 14
        assert_eq!(cmd.len(), 14);
        let size = u32::from_be_bytes([cmd[2], cmd[3], cmd[4], cmd[5]]);
        assert_eq!(size, 14);
        // Handle at offset 10
        assert_eq!(
            u32::from_be_bytes([cmd[10], cmd[11], cmd[12], cmd[13]]),
            handle
        );
    }

    #[test]
    fn build_command_no_sessions_with_params() {
        let cmd = Command::new(TpmCommandCode::PcrRead, &[], None).to_bytes(|buf| {
            buf.extend_from_slice(&[0xAA, 0xBB, 0xCC]);
        });
        // 10 (header) + 3 (params) = 13
        assert_eq!(cmd.len(), 13);
        assert_eq!(&cmd[10..13], &[0xAA, 0xBB, 0xCC]);
    }

    // -----------------------------------------------------------------------
    // build_command_pw_sessions tests
    // -----------------------------------------------------------------------

    #[test]
    fn build_command_pw_sessions_empty_auth() {
        let handle: u32 = 0x80000000;
        let cmd = Command::new(
            TpmCommandCode::Quote,
            &[handle],
            Some(Authorization::Passwords(&[&[]])),
        )
        .to_bytes(|_| {});
        // 10 (header) + 4 (handle) + 4 (auth area size) + 9 (pw session: 4+2+1+2+0) = 27
        assert_eq!(cmd.len(), 27);
        assert_eq!(&cmd[0..2], &TPM_ST_SESSIONS.to_be_bytes());
        let size = u32::from_be_bytes([cmd[2], cmd[3], cmd[4], cmd[5]]);
        assert_eq!(size as usize, cmd.len());
        // Handle
        assert_eq!(
            u32::from_be_bytes([cmd[10], cmd[11], cmd[12], cmd[13]]),
            handle
        );
        // Auth area size = 9
        let auth_area_size = u32::from_be_bytes([cmd[14], cmd[15], cmd[16], cmd[17]]);
        assert_eq!(auth_area_size, 9);
        // Session handle = TPM_RS_PW
        assert_eq!(
            u32::from_be_bytes([cmd[18], cmd[19], cmd[20], cmd[21]]),
            TPM_RS_PW
        );
    }

    #[test]
    fn build_command_pw_sessions_with_auth_value() {
        let auth = [0x01, 0x02, 0x03, 0x04];
        let cmd = Command::new(
            TpmCommandCode::Unseal,
            &[0x80000001],
            Some(Authorization::Passwords(&[&auth])),
        )
        .to_bytes(|_| {});
        // 10 + 4 + 4 + (4+2+1+2+4) = 31
        assert_eq!(cmd.len(), 31);
        // Auth area size = 4+2+1+2+4 = 13
        let auth_area_size = u32::from_be_bytes([cmd[14], cmd[15], cmd[16], cmd[17]]);
        assert_eq!(auth_area_size, 13);
    }

    #[test]
    fn build_command_pw_sessions_multiple_sessions() {
        let auth1 = [0xAA];
        let auth2 = [0xBB, 0xCC];
        let cmd = Command::new(
            TpmCommandCode::Certify,
            &[0x80000000, 0x80000001],
            Some(Authorization::Passwords(&[&auth1, &auth2])),
        )
        .to_bytes(|_| {});
        // 10 + 8 (2 handles) + 4 (auth area size) + 10 (session1: 4+2+1+2+1) + 11 (session2: 4+2+1+2+2) = 43
        assert_eq!(cmd.len(), 43);
        let auth_area_size = u32::from_be_bytes([cmd[18], cmd[19], cmd[20], cmd[21]]);
        assert_eq!(auth_area_size, 10 + 11);
    }

    // -----------------------------------------------------------------------
    // build_command_custom_sessions tests
    // -----------------------------------------------------------------------

    #[test]
    fn build_command_custom_sessions_single() {
        let session = SessionEntry {
            handle: 0x02000000,
            auth: &[],
            attrs: 0x01,
        };
        let cmd = Command::new(
            TpmCommandCode::Unseal,
            &[0x80000001],
            Some(Authorization::Sessions(&[session])),
        )
        .to_bytes(|_| {});
        // 10 + 4 (handle) + 4 (auth area size) + 9 (session: 4+2+1+2+0) = 27
        assert_eq!(cmd.len(), 27);
        // Session attributes byte
        assert_eq!(cmd[24], 0x01);
    }

    #[test]
    fn build_command_custom_sessions_with_auth() {
        let session = SessionEntry {
            handle: 0x02000000,
            auth: &[0xDE, 0xAD],
            attrs: 0x21,
        };
        let cmd = Command::new(
            TpmCommandCode::Unseal,
            &[0x80000001],
            Some(Authorization::Sessions(&[session])),
        )
        .to_bytes(|_| {});
        // 10 + 4 + 4 + (4+2+1+2+2) = 29
        assert_eq!(cmd.len(), 29);
        // Auth size = 2
        let auth_size = u16::from_be_bytes([cmd[25], cmd[26]]);
        assert_eq!(auth_size, 2);
        assert_eq!(&cmd[27..29], &[0xDE, 0xAD]);
    }

    // -----------------------------------------------------------------------
    // Response parsing tests
    // -----------------------------------------------------------------------

    #[test]
    fn response_success() {
        // Build a valid 10-byte response with rc=0
        let mut resp = Vec::new();
        resp.extend_from_slice(&TPM_ST_NO_SESSIONS.to_be_bytes());
        resp.extend_from_slice(&10u32.to_be_bytes()); // size
        resp.extend_from_slice(&0u32.to_be_bytes()); // rc = 0
        assert!(Response::parse(&resp, TpmCommandCode::PcrRead).is_ok());
    }

    #[test]
    fn response_too_short() {
        for size in 0..10 {
            let resp = vec![0u8; size];
            let err = Response::parse(&resp, TpmCommandCode::PcrRead).unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);
            assert_eq!(err.to_string(), "TPM response too short");
        }
    }

    #[test]
    fn response_length_mismatch() {
        let mut resp = Vec::new();
        resp.extend_from_slice(&TPM_ST_NO_SESSIONS.to_be_bytes());
        resp.extend_from_slice(&20u32.to_be_bytes());
        resp.extend_from_slice(&0u32.to_be_bytes());
        for declared in [9u32, 20] {
            resp[2..6].copy_from_slice(&declared.to_be_bytes());
            let err = Response::parse(&resp, TpmCommandCode::PcrRead).unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::InvalidData);
            assert_eq!(
                err.to_string(),
                format!("response length mismatch (declared {declared} actual 10)")
            );
        }
    }

    #[test]
    fn response_nonzero_rc() {
        let mut resp = Vec::new();
        resp.extend_from_slice(&TPM_ST_NO_SESSIONS.to_be_bytes());
        resp.extend_from_slice(&10u32.to_be_bytes());
        resp.extend_from_slice(&0x00000101u32.to_be_bytes()); // some error code
        let err = Response::parse(&resp, TpmCommandCode::PcrRead).unwrap_err();
        // Should contain the decoded error
        let inner = err.get_ref().unwrap();
        let tpm_err = inner.downcast_ref::<TpmError>().unwrap();
        assert_eq!(err.kind(), io::ErrorKind::Other);
        assert_eq!(tpm_err.tpm_rc_code(), Some(0x00000101));
        match tpm_err {
            TpmError::Tpm {
                description,
                command,
                ..
            } => {
                assert_eq!(description, "FMT0 base=INITIALIZE(0x01)");
                assert_eq!(*command, Some(TpmCommandCode::PcrRead));
            }
            other => panic!("expected embedded TPM error, got {other:?}"),
        }
        assert_eq!(
            err.to_string(),
            "TPM error 0x00000101 (command=PcrRead/0x0000017e): FMT0 base=INITIALIZE(0x01)"
        );
    }
}
