// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Session policy messages (TCG TPM 2.0 Library, Part 3: Commands).
//!
//! `TPM2_PolicyPCR` updates an existing policy session. Its handle names
//! the session being updated, not an authorization session for this command.

use crate::pcr;
use crate::types::{Tpm2bBytes, TpmCommandCode, TpmCommandHeader, TpmMarshal};
use crate::wire::frame;
use std::io;

/// Handle area of `TPM2_PolicyPCR`.
#[derive(Debug, Clone)]
pub struct PolicyPcrCommandHandles {
    /// Policy or trial session to update.
    pub session_handle: u32,
}

impl PolicyPcrCommandHandles {
    /// Handles in TPM wire order.
    pub fn to_array(&self) -> [u32; 1] {
        [self.session_handle]
    }
}

/// PCR assertion for a policy session.
#[derive(Debug, Clone)]
pub struct PolicyPcrCommandParameters {
    /// Expected digest of the selected PCR values, or an empty buffer.
    pub pcr_digest: Tpm2bBytes,
    /// Banks and registers covered by the assertion.
    pub pcr_selection: pcr::SelectionList,
}

impl TpmMarshal for PolicyPcrCommandParameters {
    fn marshal(&self, buf: &mut Vec<u8>) {
        self.pcr_digest.marshal(buf);
        self.pcr_selection.marshal(buf);
    }
}

/// A `TPM2_PolicyPCR` command.
#[derive(Debug, Clone)]
pub struct PolicyPcrCommand {
    /// Command header before framing.
    pub header: TpmCommandHeader,
    /// Session to update.
    pub handles: PolicyPcrCommandHandles,
    /// Digest and PCR selections.
    pub parameters: PolicyPcrCommandParameters,
}

impl PolicyPcrCommand {
    /// Assert the given PCR policy without an authorization area.
    pub fn new(session_handle: u32, parameters: PolicyPcrCommandParameters) -> Self {
        Self {
            header: TpmCommandHeader::no_sessions(<Self as super::Command>::CODE),
            handles: PolicyPcrCommandHandles { session_handle },
            parameters,
        }
    }

    /// Handles in TPM wire order.
    pub fn handle_values(&self) -> [u32; 1] {
        self.handles.to_array()
    }
}

impl super::Command for PolicyPcrCommand {
    const CODE: TpmCommandCode = TpmCommandCode::PolicyPCR;
    type Response = ();

    fn to_bytes(&self) -> Vec<u8> {
        frame::Command::new(Self::CODE, &self.handle_values(), None)
            .to_bytes(|buf| self.parameters.marshal(buf))
    }

    fn decode_response(_response: frame::Response<'_>) -> io::Result<Self::Response> {
        Ok(())
    }
}
