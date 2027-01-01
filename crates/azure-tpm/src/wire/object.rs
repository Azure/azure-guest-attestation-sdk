// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! `TPM2_CreatePrimary` messages (TCG TPM 2.0 Library, Part 3: Commands).
//!
//! [`CreatePrimaryCommand`] takes an RSA public template;
//! [`CreatePrimaryEccCommand`] takes an ECC template. Both
//! [`crate::TpmCommandExt::create_primary`] and
//! [`crate::TpmCommandExt::create_primary_ecc`] use [`CreatePrimaryResponse`],
//! parameterized by the corresponding RSA or ECC public-area type.

use crate::pcr;
use crate::types::{
    Hierarchy, Tpm2bBytes, Tpm2bPublic, Tpm2bPublicEcc, Tpm2bSensitiveCreate, TpmCommandCode,
    TpmCommandHeader, TpmMarshal, TpmResponseHeader, TpmUnmarshal,
};
use crate::wire::frame;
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
///
/// Debug output omits `in_sensitive`, including any cached encoding.
#[derive(Clone)]
pub struct CreatePrimaryCommandParameters<P = Tpm2bPublic> {
    /// Authorization value and sensitive creation data.
    pub in_sensitive: Tpm2bSensitiveCreate,
    /// Public template (RSA by default).
    pub in_public: P,
    /// Caller data to include in the creation data.
    pub outside_info: Tpm2bBytes,
    /// PCRs recorded at creation, not an authorization policy.
    pub creation_pcr: pcr::SelectionList,
}

impl<P: std::fmt::Debug> std::fmt::Debug for CreatePrimaryCommandParameters<P> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CreatePrimaryCommandParameters")
            .field("in_public", &self.in_public)
            .field("outside_info", &self.outside_info)
            .field("creation_pcr", &self.creation_pcr)
            .finish_non_exhaustive()
    }
}

impl<P: TpmMarshal> TpmMarshal for CreatePrimaryCommandParameters<P> {
    fn marshal(&self, buf: &mut Vec<u8>) {
        self.in_sensitive.marshal(buf);
        self.in_public.marshal(buf);
        self.outside_info.marshal(buf);
        self.creation_pcr.marshal(buf);
    }
}

/// A `TPM2_CreatePrimary` command with an RSA template.
#[derive(Debug, Clone)]
pub struct CreatePrimaryCommand<'a> {
    /// Command header before framing.
    pub header: TpmCommandHeader,
    /// Parent hierarchy.
    pub handles: CreatePrimaryCommandHandles,
    /// Template and creation inputs.
    pub parameters: CreatePrimaryCommandParameters,
    authorization: Option<frame::Authorization<'a>>,
}

impl<'a> CreatePrimaryCommand<'a> {
    /// Request a primary object in the given hierarchy.
    pub fn new(hierarchy: Hierarchy, parameters: CreatePrimaryCommandParameters) -> Self {
        Self {
            header: TpmCommandHeader::no_sessions(<Self as super::Command>::CODE),
            handles: CreatePrimaryCommandHandles { hierarchy },
            parameters,
            authorization: None,
        }
    }

    /// Set borrowed authorization without taking ownership of a TPM session.
    pub fn with_authorization(mut self, authorization: frame::Authorization<'a>) -> Self {
        self.authorization = Some(authorization);
        self.header.tag = crate::types::TPM_ST_SESSIONS;
        self
    }

    /// Handles in TPM wire order.
    pub fn handle_values(&self) -> [u32; 1] {
        self.handles.to_array()
    }
}

impl super::Command for CreatePrimaryCommand<'_> {
    const CODE: TpmCommandCode = TpmCommandCode::CreatePrimary;
    type Response = CreatePrimaryResponse;

    fn to_bytes(&self) -> Vec<u8> {
        frame::Command::new(Self::CODE, &self.handle_values(), self.authorization)
            .to_bytes(|buf| self.parameters.marshal(buf))
    }

    fn decode_response(response: frame::Response<'_>) -> io::Result<Self::Response> {
        tracing::trace!(target: "guest_attest", response = %crate::helpers::hex_fmt(response.as_bytes()), "Create Primary Response");
        let (header, body) = response.into_parts();
        if body.len() < 4 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "CreatePrimary short response",
            ));
        }
        CreatePrimaryResponse::decode_body(header, body)
    }
}

/// A `TPM2_CreatePrimary` command with an ECC template.
///
/// Debug output omits creation parameters, which can contain sensitive data.
#[derive(Clone)]
pub struct CreatePrimaryEccCommand<'a> {
    /// Command header before framing.
    pub header: TpmCommandHeader,
    /// Parent hierarchy.
    pub handles: CreatePrimaryCommandHandles,
    /// Template and creation inputs.
    pub parameters: CreatePrimaryCommandParameters<Tpm2bPublicEcc>,
    authorization: Option<frame::Authorization<'a>>,
}

impl std::fmt::Debug for CreatePrimaryEccCommand<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CreatePrimaryEccCommand")
            .field("header", &self.header)
            .field("handles", &self.handles)
            .field("authorization", &self.authorization)
            .finish_non_exhaustive()
    }
}

impl<'a> CreatePrimaryEccCommand<'a> {
    /// Request an ECC primary object without an authorization area.
    pub fn new(
        hierarchy: Hierarchy,
        parameters: CreatePrimaryCommandParameters<Tpm2bPublicEcc>,
    ) -> Self {
        Self {
            header: TpmCommandHeader::no_sessions(<Self as super::Command>::CODE),
            handles: CreatePrimaryCommandHandles { hierarchy },
            parameters,
            authorization: None,
        }
    }

    /// Set borrowed authorization without taking ownership of a TPM session.
    pub fn with_authorization(mut self, authorization: frame::Authorization<'a>) -> Self {
        self.authorization = Some(authorization);
        self.header.tag = crate::types::TPM_ST_SESSIONS;
        self
    }

    /// Handles in TPM wire order.
    pub fn handle_values(&self) -> [u32; 1] {
        self.handles.to_array()
    }
}

impl super::Command for CreatePrimaryEccCommand<'_> {
    const CODE: TpmCommandCode = TpmCommandCode::CreatePrimary;
    type Response = CreatePrimaryResponse<Tpm2bPublicEcc>;

    fn to_bytes(&self) -> Vec<u8> {
        frame::Command::new(Self::CODE, &self.handle_values(), self.authorization)
            .to_bytes(|buf| self.parameters.marshal(buf))
    }

    fn decode_response(response: frame::Response<'_>) -> io::Result<Self::Response> {
        CreatePrimaryResponse::decode(response)
    }
}

/// Handle returned by `TPM2_CreatePrimary`.
#[derive(Debug, Clone)]
pub struct CreatePrimaryResponseHandles {
    /// Transient handle of the created object.
    pub object_handle: u32,
}

/// Public area and creation evidence returned by the TPM.
///
/// `P` is [`Tpm2bPublic`] for RSA or [`Tpm2bPublicEcc`] for ECC.
#[derive(Debug, Clone)]
pub struct CreatePrimaryResponseParameters<P = Tpm2bPublic> {
    /// Public area of the new object (RSA by default).
    pub out_public: P,
    /// Encoded `TPMS_CREATION_DATA`.
    pub creation_data: Tpm2bBytes,
    /// Digest of the creation data.
    pub creation_hash: Tpm2bBytes,
    /// Encoded `TPMT_TK_CREATION`, including the tag and hierarchy.
    pub creation_ticket: Vec<u8>,
    /// TPM name of the object.
    pub name: Tpm2bBytes,
}

impl<P: TpmUnmarshal> CreatePrimaryResponseParameters<P> {
    fn unmarshal(d: &[u8], c: &mut usize) -> io::Result<Self> {
        let out_public = P::unmarshal(d, c)?;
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
        Ok(CreatePrimaryResponseParameters {
            out_public,
            creation_data,
            creation_hash,
            creation_ticket,
            name,
        })
    }
}

/// A `TPM2_CreatePrimary` response with an algorithm-specific public area.
///
/// The default public-area type is RSA; [`CreatePrimaryEccCommand`] returns
/// `CreatePrimaryResponse<Tpm2bPublicEcc>`.
#[derive(Debug, Clone)]
pub struct CreatePrimaryResponse<P = Tpm2bPublic> {
    /// TPM response header.
    pub header: TpmResponseHeader,
    /// Created object handle.
    pub handles: CreatePrimaryResponseHandles,
    /// Public area and creation evidence.
    pub parameters: CreatePrimaryResponseParameters<P>,
}

impl CreatePrimaryResponse {
    /// Decode a complete RSA response, rejecting TPM errors and truncated fields.
    pub fn from_bytes(bytes: &[u8]) -> io::Result<Self> {
        let (header, cursor) = TpmResponseHeader::parse(bytes)?;
        if header.return_code != 0 {
            return Err(io::Error::other(format!(
                "CreatePrimary returned error 0x{:08x}",
                header.return_code
            )));
        }
        Self::decode_body(header, &bytes[cursor..])
    }
}

impl<P: TpmUnmarshal> CreatePrimaryResponse<P> {
    /// Decode creation fields from a length-checked, successful frame.
    /// Session authentication is not performed.
    pub fn decode(response: frame::Response<'_>) -> io::Result<Self> {
        let (header, body) = response.into_parts();
        Self::decode_body(header, body)
    }

    fn decode_body(header: TpmResponseHeader, bytes: &[u8]) -> io::Result<Self> {
        let mut cursor = 0;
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

        let size = u32::unmarshal(bytes, &mut cursor)? as usize;
        let parameter_bytes = bytes[cursor..].get(..size).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "CreatePrimary response parameter size exceeds buffer",
            )
        })?;
        let mut parameter_cursor = 0;
        let parameters =
            CreatePrimaryResponseParameters::unmarshal(parameter_bytes, &mut parameter_cursor)?;
        if parameter_cursor != size {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "CreatePrimary response parameter size mismatch",
            ));
        }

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

    fn create_primary_response_fixture() -> Vec<u8> {
        // Synthesize a minimal CreatePrimaryResponse parameter section after header.
        // Layout: handle, paramSize, outPublic, creationData, creationHash, ticket, name.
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
        Tpm2bBytes(vec![0x44, 0x55]).marshal(&mut param_tail);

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
        response
    }

    #[test]
    fn create_primary_response_unmarshal() {
        let response = create_primary_response_fixture();
        let parsed = CreatePrimaryResponse::from_bytes(&response).expect("create primary parse");
        assert_eq!(parsed.header.tag, TPM_ST_SESSIONS);
        assert_eq!(parsed.handles.object_handle, 0x8100_0001);
        assert_eq!(parsed.parameters.out_public.inner.key_bits, 2048);
        assert!(parsed.parameters.creation_data.0.is_empty());
        assert!(parsed.parameters.creation_hash.0.is_empty());
        assert_eq!(
            parsed.parameters.creation_ticket,
            [0x80, 0x21, 0x40, 0, 0, 1, 0, 2, 0xab, 0xcd]
        );
        assert_eq!(parsed.parameters.name.0, [0x44, 0x55]);
    }

    #[test]
    fn create_primary_response_bounds_parameters_before_authorization() {
        let original = create_primary_response_fixture();
        let size = u32::from_be_bytes(original[14..18].try_into().unwrap());
        let mut valid = original.clone();
        valid.extend_from_slice(&hex::decode("0002aabb010002ccdd").unwrap());
        let total = valid.len() as u32;
        valid[2..6].copy_from_slice(&total.to_be_bytes());
        let checked = frame::Response::parse(&valid, TpmCommandCode::CreatePrimary).unwrap();
        let parsed = CreatePrimaryResponse::<Tpm2bPublic>::decode(checked).unwrap();
        assert_eq!(parsed.parameters.name.0, [0x44, 0x55]);

        let mut missing_name = original[..original.len() - 4].to_vec();
        missing_name[14..18].copy_from_slice(&(size - 4).to_be_bytes());
        missing_name.extend_from_slice(&[0; 5]);
        let total = missing_name.len() as u32;
        missing_name[2..6].copy_from_slice(&total.to_be_bytes());
        let mut oversized = original.clone();
        oversized[14..18].copy_from_slice(&u32::MAX.to_be_bytes());
        let mut trailing = original;
        trailing.push(0xff);
        trailing[14..18].copy_from_slice(&(size + 1).to_be_bytes());
        let total = trailing.len() as u32;
        trailing[2..6].copy_from_slice(&total.to_be_bytes());
        for (response, kind) in [
            (missing_name, io::ErrorKind::UnexpectedEof),
            (oversized, io::ErrorKind::UnexpectedEof),
            (trailing, io::ErrorKind::InvalidData),
        ] {
            let checked = frame::Response::parse(&response, TpmCommandCode::CreatePrimary).unwrap();
            for error in [
                CreatePrimaryResponse::from_bytes(&response).unwrap_err(),
                CreatePrimaryResponse::<Tpm2bPublic>::decode(checked).unwrap_err(),
            ] {
                assert_eq!(error.kind(), kind);
            }
        }
    }
}
