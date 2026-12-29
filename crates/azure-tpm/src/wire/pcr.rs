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
//! assert!(command.handle_values().is_empty());
//! ```

use crate::pcr::{Selection, SelectionList};
use crate::types::{
    DigestList, TpmCommandCode, TpmCommandHeader, TpmMarshal, TpmResponseHeader, TpmUnmarshal,
};
use std::io;

/// Empty handle area: `TPM2_PCR_Read` takes no handles.
#[derive(Debug, Clone)]
pub struct ReadCommandHandles;

impl ReadCommandHandles {
    /// Return the handles in wire order.
    pub fn to_array(&self) -> [u32; 0] {
        []
    }
}

/// Parameters of a `TPM2_PCR_Read` command.
#[derive(Debug, Clone)]
pub struct ReadCommandParameters {
    /// Banks and PCRs requested by the caller.
    pub pcr_select: SelectionList,
}

impl TpmMarshal for ReadCommandParameters {
    fn marshal(&self, buf: &mut Vec<u8>) {
        self.pcr_select.marshal(buf);
    }
}

/// A single `TPM2_PCR_Read` command.
#[derive(Debug, Clone)]
pub struct ReadCommand {
    /// Command header, with size filled in during framing.
    pub header: TpmCommandHeader,
    /// Empty handle area.
    pub handles: ReadCommandHandles,
    /// Requested PCR selections.
    pub parameters: ReadCommandParameters,
}

impl ReadCommand {
    /// Build a command without authorization sessions.
    pub fn new(pcr_select: SelectionList) -> Self {
        Self {
            header: TpmCommandHeader::no_sessions(TpmCommandCode::PcrRead),
            handles: ReadCommandHandles,
            parameters: ReadCommandParameters { pcr_select },
        }
    }

    /// Return the empty handle area for command framing.
    pub fn handle_values(&self) -> [u32; 0] {
        self.handles.to_array()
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
    pub fn from_bytes(bytes: &[u8]) -> io::Result<Self> {
        let (header, mut cursor) = TpmResponseHeader::parse(bytes)?;
        if header.return_code != 0 {
            return Err(io::Error::other(format!(
                "PcrRead returned error 0x{:08x}",
                header.return_code
            )));
        }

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
    fn pcr_read_session_parameter_size() {
        // Header, parameter size, then an update counter and two empty lists.
        let mut response = [
            0x80, 2, 0, 0, 0, 26, 0, 0, 0, 0, 0, 0, 0, 12, 0, 0, 0, 42, 0, 0, 0, 0, 0, 0, 0, 0,
        ];
        let parsed = ReadResponse::from_bytes(&response).unwrap();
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
