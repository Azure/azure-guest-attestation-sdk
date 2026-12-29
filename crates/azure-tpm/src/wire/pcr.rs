// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! `TPM2_PCR_Read` messages (TCG TPM 2.0 Library, Part 3: Commands).
//!
//! Use [`crate::pcr`] to select registers and [`crate::TpmCommandExt::read_pcrs_for_alg`]
//! to collect values across partial responses.
//!
//! ```
//! use azure_tpm::{pcr, wire};
//!
//! let selection = pcr::SelectionList::from_pcrs(&[0, 7]);
//! let command = wire::pcr::ReadCommand::new(selection);
//! // TPM2_PCR_Read without sessions, one SHA-256 bank, PCRs 0 and 7.
//! assert_eq!(hex::encode(command.to_bytes()), "8001000000140000017e00000001000b03810000");
//! ```

use crate::pcr::{Selection, SelectionList};
use crate::types::{DigestList, TpmCommandCode, TpmMarshal, TpmResponseHeader, TpmUnmarshal};
use crate::wire::frame;
use std::io;

/// A single `TPM2_PCR_Read` command.
#[derive(Debug, Clone)]
pub struct ReadCommand {
    /// Banks and PCRs requested by the caller.
    pub pcr_select: SelectionList,
}

impl ReadCommand {
    /// Request the given PCR selections.
    pub fn new(pcr_select: SelectionList) -> Self {
        Self { pcr_select }
    }

    /// Encode the complete command, which takes no handles or sessions.
    pub fn to_bytes(&self) -> Vec<u8> {
        <Self as super::Command>::to_bytes(self)
    }
}

impl super::Command for ReadCommand {
    const CODE: TpmCommandCode = TpmCommandCode::PcrRead;
    type Response = ReadResponse;

    fn to_bytes(&self) -> Vec<u8> {
        frame::Command::new(Self::CODE, &[], None).to_bytes(|buf| self.pcr_select.marshal(buf))
    }

    fn decode_response(response: frame::Response<'_>) -> io::Result<Self::Response> {
        ReadResponse::decode(response)
    }
}

/// Parameters returned by a single `TPM2_PCR_Read`.
#[derive(Debug, Clone)]
pub struct ReadResponseParameters {
    /// TPM PCR update counter at the time of the read.
    pub update_counter: u32,
    /// PCRs actually returned, which may be a subset of the request.
    pub selections: Vec<Selection>,
    /// Digests in the order of the returned selections.
    pub digests: Vec<Vec<u8>>,
}

impl TpmUnmarshal for ReadResponseParameters {
    fn unmarshal(d: &[u8], c: &mut usize) -> io::Result<Self> {
        Ok(Self {
            update_counter: u32::unmarshal(d, c)?,
            selections: SelectionList::unmarshal(d, c)?.0,
            digests: DigestList::unmarshal(d, c)?.0,
        })
    }
}

/// A single `TPM2_PCR_Read` response.
#[derive(Debug, Clone)]
pub struct ReadResponse {
    /// TPM response header.
    pub header: TpmResponseHeader,
    /// Update counter, returned selections and PCR values.
    pub parameters: ReadResponseParameters,
}

impl ReadResponse {
    /// Decode a response including its header, rejecting TPM errors and
    /// inconsistent session parameter sizes.
    ///
    /// This standalone decoder retains its historical header errors and length
    /// tolerance. Use [`crate::TpmCommandExt::execute`] for exact frame lengths
    /// and structured TPM errors with command context.
    pub fn from_bytes(bytes: &[u8]) -> io::Result<Self> {
        let (header, cursor) = TpmResponseHeader::parse(bytes)?;
        if header.return_code != 0 {
            return Err(io::Error::other(format!(
                "PcrRead returned error 0x{:08x}",
                header.return_code
            )));
        }
        Self::decode_body(header, &bytes[cursor..])
    }

    /// Decode PCR fields from a length-checked, successful response frame.
    ///
    /// Session parameter sizes are checked, but session authentication is not
    /// performed. A single response may contain only part of the selection.
    pub fn decode(response: frame::Response<'_>) -> io::Result<Self> {
        let (header, body) = response.into_parts();
        if body.len() < 4 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "PCR_Read response too short",
            ));
        }
        Self::decode_body(header, body)
    }

    fn decode_body(header: TpmResponseHeader, bytes: &[u8]) -> io::Result<Self> {
        let mut cursor = 0;
        let mut param_size = None;
        if header.has_sessions() {
            let size = u32::unmarshal(bytes, &mut cursor)? as usize;
            if size > bytes.len() - cursor {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "PcrRead response parameter size exceeds buffer",
                ));
            }
            param_size = Some(size);
        }

        let param_start = cursor;
        let parameters = ReadResponseParameters::unmarshal(bytes, &mut cursor)?;
        if param_size.is_some_and(|size| cursor - param_start != size) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "PcrRead response parameter size mismatch",
            ));
        }

        Ok(Self { header, parameters })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{ALG_SHA256, TPM_ST_NO_SESSIONS};

    #[test]
    fn pcr_read_from_bytes_preserves_standalone_errors() {
        for (response, kind, message) in [
            (
                "",
                io::ErrorKind::UnexpectedEof,
                "TPM response header truncated",
            ),
            (
                "80010000000b00000000",
                io::ErrorKind::InvalidData,
                "TPM response size larger than buffer",
            ),
            (
                "80010000000a00000101",
                io::ErrorKind::Other,
                "PcrRead returned error 0x00000101",
            ),
            ("80010000000a00000000", io::ErrorKind::UnexpectedEof, "u32"),
        ] {
            let err = ReadResponse::from_bytes(&hex::decode(response).unwrap()).unwrap_err();
            assert_eq!(err.kind(), kind);
            assert_eq!(err.to_string(), message);
        }
    }

    #[test]
    fn pcr_read_from_bytes_preserves_length_tolerance() {
        let mut response = hex::decode("800100000016000000000000002a0000000000000000").unwrap();
        response.push(0xff);
        for declared in [10u32, 22] {
            response[2..6].copy_from_slice(&declared.to_be_bytes());
            let parsed = ReadResponse::from_bytes(&response).unwrap();
            assert_eq!(parsed.header.size, declared);
            assert_eq!(parsed.parameters.update_counter, 42);
            assert!(parsed.parameters.selections.is_empty());
            assert!(parsed.parameters.digests.is_empty());
        }
    }

    #[test]
    fn pcr_read_session_parameter_size() {
        // Header, parameter size, then an update counter and two empty lists.
        let mut response = [
            0x80, 2, 0, 0, 0, 26, 0, 0, 0, 0, 0, 0, 0, 12, 0, 0, 0, 42, 0, 0, 0, 0, 0, 0, 0, 0,
        ];
        let parsed = ReadResponse::from_bytes(&response).unwrap();
        assert_eq!(parsed.parameters.update_counter, 42);
        let checked = frame::Response::parse(&response, TpmCommandCode::PcrRead).unwrap();
        let parsed = ReadResponse::decode(checked).unwrap();
        assert_eq!(parsed.parameters.update_counter, 42);

        for (size, kind) in [
            (11, io::ErrorKind::InvalidData),
            (13, io::ErrorKind::UnexpectedEof),
        ] {
            response[13] = size;
            assert_eq!(
                ReadResponse::from_bytes(&response).unwrap_err().kind(),
                kind
            );
            let checked = frame::Response::parse(&response, TpmCommandCode::PcrRead).unwrap();
            assert_eq!(ReadResponse::decode(checked).unwrap_err().kind(), kind);
        }
    }

    #[test]
    fn pcr_read_response_unmarshal() {
        let mut body = Vec::new();
        42u32.marshal(&mut body); // update counter
        SelectionList(vec![Selection {
            hash_alg: ALG_SHA256,
            size_of_select: 3,
            select: [1, 0, 0],
        }])
        .marshal(&mut body);
        // TPML_DIGEST count=1, digest size=32 (all zero)
        1u32.marshal(&mut body);
        (32u16).marshal(&mut body);
        body.extend_from_slice(&[0u8; 32]);
        let mut response = Vec::new();
        response.extend_from_slice(&TPM_ST_NO_SESSIONS.to_be_bytes());
        let total_size = (10 + body.len()) as u32;
        response.extend_from_slice(&total_size.to_be_bytes());
        response.extend_from_slice(&0u32.to_be_bytes());
        response.extend_from_slice(&body);

        let parsed = ReadResponse::from_bytes(&response).expect("pcr read resp");
        assert_eq!(parsed.parameters.update_counter, 42);
        assert_eq!(parsed.parameters.selections.len(), 1);
        assert_eq!(parsed.parameters.digests.len(), 1);
        assert_eq!(parsed.parameters.digests[0].len(), 32);
    }
}
