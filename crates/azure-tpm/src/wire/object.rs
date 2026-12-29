// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! `TPM2_CreatePrimary` messages (TCG TPM 2.0 Library, Part 3: Commands).
//!
//! [`CreatePrimaryCommand`] takes an RSA public template. Both
//! [`crate::TpmCommandExt::create_primary`] and
//! [`crate::TpmCommandExt::create_primary_ecc`] use [`CreatePrimaryResponse`].

use crate::pcr;
use crate::types::{
    Hierarchy, Tpm2bBytes, Tpm2bPublic, Tpm2bSensitiveCreate, TpmCommandCode, TpmCommandHeader,
    TpmMarshal, TpmResponseHeader, TpmUnmarshal,
};
use std::io;

/// Handle area of `TPM2_CreatePrimary`.
#[derive(Debug, Clone)]
pub struct CreatePrimaryCommandHandles {
    /// Hierarchy under which to create the primary object.
    pub hierarchy: Hierarchy,
}

impl CreatePrimaryCommandHandles {
    /// Handles in TPM wire order.
    pub fn to_array(&self) -> [u32; 1] {
        [self.hierarchy.handle()]
    }
}

/// Inputs for primary object creation.
#[derive(Debug, Clone)]
pub struct CreatePrimaryCommandParameters {
    /// Authorization value and sensitive creation data.
    pub in_sensitive: Tpm2bSensitiveCreate,
    /// RSA public template.
    pub in_public: Tpm2bPublic,
    /// Caller data to include in the creation data.
    pub outside_info: Tpm2bBytes,
    /// PCRs recorded at creation, not an authorization policy.
    pub creation_pcr: pcr::SelectionList,
}

impl TpmMarshal for CreatePrimaryCommandParameters {
    fn marshal(&self, buf: &mut Vec<u8>) {
        self.in_sensitive.marshal(buf);
        self.in_public.marshal(buf);
        self.outside_info.marshal(buf);
        self.creation_pcr.marshal(buf);
    }
}

/// A `TPM2_CreatePrimary` command with an RSA template.
#[derive(Debug, Clone)]
pub struct CreatePrimaryCommand {
    /// Command header before framing.
    pub header: TpmCommandHeader,
    /// Parent hierarchy.
    pub handles: CreatePrimaryCommandHandles,
    /// Template and creation inputs.
    pub parameters: CreatePrimaryCommandParameters,
}

impl CreatePrimaryCommand {
    /// Request a primary object in the given hierarchy.
    pub fn new(hierarchy: Hierarchy, parameters: CreatePrimaryCommandParameters) -> Self {
        Self {
            header: TpmCommandHeader::sessions(TpmCommandCode::CreatePrimary),
            handles: CreatePrimaryCommandHandles { hierarchy },
            parameters,
        }
    }

    /// Handles in TPM wire order.
    pub fn handle_values(&self) -> [u32; 1] {
        self.handles.to_array()
    }
}

/// Handle returned by `TPM2_CreatePrimary`.
#[derive(Debug, Clone)]
pub struct CreatePrimaryResponseHandles {
    /// Transient handle of the created object.
    pub object_handle: u32,
}

/// Public area and creation evidence returned by the TPM.
#[derive(Debug, Clone)]
pub struct CreatePrimaryResponseParameters {
    /// Public area of the new object.
    pub out_public: Tpm2bPublic,
    /// Encoded `TPMS_CREATION_DATA`.
    pub creation_data: Tpm2bBytes,
    /// Digest of the creation data.
    pub creation_hash: Tpm2bBytes,
    /// Encoded `TPMT_TK_CREATION`, including the tag and hierarchy.
    pub creation_ticket: Vec<u8>,
    /// TPM name of the object.
    pub name: Tpm2bBytes,
    /// Qualified name field read by this decoder.
    pub qualified_name: Tpm2bBytes,
}

impl CreatePrimaryResponseParameters {
    fn unmarshal(d: &[u8], c: &mut usize) -> io::Result<Self> {
        let _param_size = u32::unmarshal(d, c)?;

        let out_public = Tpm2bPublic::unmarshal(d, c)?;
        let creation_data = Tpm2bBytes::unmarshal(d, c)?;
        let creation_hash = Tpm2bBytes::unmarshal(d, c)?;
        if *c + 2 + 4 > d.len() {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "ticket header",
            ));
        }
        let start = *c;
        *c += 2 + 4;
        Tpm2bBytes::unmarshal(d, c)?;
        let creation_ticket = d[start..*c].to_vec();
        let name = Tpm2bBytes::unmarshal(d, c)?;
        let qualified_name = Tpm2bBytes::unmarshal(d, c)?;
        Ok(CreatePrimaryResponseParameters {
            out_public,
            creation_data,
            creation_hash,
            creation_ticket,
            name,
            qualified_name,
        })
    }
}

/// A `TPM2_CreatePrimary` response.
#[derive(Debug, Clone)]
pub struct CreatePrimaryResponse {
    /// TPM response header.
    pub header: TpmResponseHeader,
    /// Created object handle.
    pub handles: CreatePrimaryResponseHandles,
    /// Public area and creation evidence.
    pub parameters: CreatePrimaryResponseParameters,
}

impl CreatePrimaryResponse {
    /// Decode a complete response, rejecting TPM errors and truncated fields.
    pub fn from_bytes(bytes: &[u8]) -> io::Result<Self> {
        let (header, mut cursor) = TpmResponseHeader::parse(bytes)?;
        if header.return_code != 0 {
            return Err(io::Error::other(format!(
                "CreatePrimary returned error 0x{:08x}",
                header.return_code
            )));
        }
        if cursor + 4 > bytes.len() {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "CreatePrimary response missing object handle",
            ));
        }
        let object_handle = u32::from_be_bytes([
            bytes[cursor],
            bytes[cursor + 1],
            bytes[cursor + 2],
            bytes[cursor + 3],
        ]);
        cursor += 4;

        let parameters = CreatePrimaryResponseParameters::unmarshal(bytes, &mut cursor)?;

        Ok(CreatePrimaryResponse {
            header,
            handles: CreatePrimaryResponseHandles { object_handle },
            parameters,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{TPM_ST_SESSIONS, rsa_unrestricted_sign_decrypt_public};

    #[test]
    fn create_primary_response_unmarshal() {
        // Synthesize a minimal CreatePrimaryResponse parameter section after header.
        // Layout: handle, paramSize, outPublic, creationData, creationHash, ticket, name, qualifiedName.
        let handle: u32 = 0x8100_0001;
        let pub_area = rsa_unrestricted_sign_decrypt_public();
        // Build the parameter area (excluding handle + paramSize) first so we can compute paramSize.
        let mut param_tail = Vec::new();
        pub_area.marshal(&mut param_tail); // TPM2B_PUBLIC
        // creationData (empty TPM2B -> size=0)
        (0u16).marshal(&mut param_tail);
        // creationHash (empty TPM2B)
        (0u16).marshal(&mut param_tail);
        // TPM_ST_CREATION, owner hierarchy, sized digest.
        let ticket = [0x80, 0x21, 0x40, 0, 0, 1, 0, 2, 0xab, 0xcd];
        param_tail.extend_from_slice(&ticket);
        // name (empty TPM2B_NAME)
        (0u16).marshal(&mut param_tail);
        // qualifiedName (empty TPM2B_NAME)
        (0u16).marshal(&mut param_tail);

        let param_size = param_tail.len() as u32;
        let mut params = Vec::new();
        handle.marshal(&mut params);
        param_size.marshal(&mut params);
        params.extend_from_slice(&param_tail);

        let mut response = Vec::new();
        response.extend_from_slice(&TPM_ST_SESSIONS.to_be_bytes());
        let total_size = (10 + params.len()) as u32;
        response.extend_from_slice(&total_size.to_be_bytes());
        response.extend_from_slice(&0u32.to_be_bytes()); // SUCCESS
        response.extend_from_slice(&params);

        let parsed = CreatePrimaryResponse::from_bytes(&response).expect("create primary parse");
        assert_eq!(parsed.header.tag, TPM_ST_SESSIONS);
        assert_eq!(parsed.handles.object_handle, handle);
        assert_eq!(parsed.parameters.out_public.inner.key_bits, 2048);
        assert!(parsed.parameters.creation_data.0.is_empty());
        assert!(parsed.parameters.creation_hash.0.is_empty());
        assert_eq!(parsed.parameters.creation_ticket, ticket);
        assert!(parsed.parameters.name.0.is_empty());
        assert!(parsed.parameters.qualified_name.0.is_empty());
    }
}
