// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! `TPM2_Quote` messages and `TPMS_ATTEST` quote decoding.
//!
//! [`QuoteResponse::from_bytes`] takes the complete TPM response.
//! [`parse_quote_attestation`] takes just the attestation body, as returned
//! by [`crate::TpmCommandExt::quote_with_key`]. Neither verifies a signature.

use crate::pcr;
use crate::types::{
    Tpm2bAttest, Tpm2bBytes, TpmCommandCode, TpmCommandHeader, TpmMarshal, TpmResponseHeader,
    TpmUnmarshal, TpmtSigScheme, TpmtSignature,
};
use crate::wire::frame;
use std::io;

/// Handle area of `TPM2_Quote`.
#[derive(Debug, Clone)]
pub struct QuoteCommandHandles {
    /// Key used to sign the attestation.
    pub sign_handle: u32,
}

impl QuoteCommandHandles {
    /// Handles in TPM wire order.
    pub fn to_array(&self) -> [u32; 1] {
        [self.sign_handle]
    }
}

/// Inputs to `TPM2_Quote`.
#[derive(Debug, Clone)]
pub struct QuoteCommandParameters {
    /// Caller data to bind to the quote, typically a nonce.
    pub qualifying_data: Tpm2bBytes,
    /// Requested signature scheme.
    pub scheme: TpmtSigScheme,
    /// Banks and registers to include in the quote.
    pub pcr_selection: pcr::SelectionList,
}

impl TpmMarshal for QuoteCommandParameters {
    fn marshal(&self, buf: &mut Vec<u8>) {
        self.qualifying_data.marshal(buf);
        self.scheme.marshal(buf);
        self.pcr_selection.marshal(buf);
    }
}

/// A `TPM2_Quote` command.
#[derive(Debug, Clone)]
pub struct QuoteCommand<'a> {
    /// Command header before framing.
    pub header: TpmCommandHeader,
    /// Signing key.
    pub handles: QuoteCommandHandles,
    /// Qualifying data, scheme and PCR selections.
    pub parameters: QuoteCommandParameters,
    authorization: Option<frame::Authorization<'a>>,
}

impl<'a> QuoteCommand<'a> {
    /// Request a quote using the given signing key.
    pub fn new(sign_handle: u32, parameters: QuoteCommandParameters) -> Self {
        Self {
            header: TpmCommandHeader::no_sessions(<Self as super::Command>::CODE),
            handles: QuoteCommandHandles { sign_handle },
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

impl super::Command for QuoteCommand<'_> {
    const CODE: TpmCommandCode = TpmCommandCode::Quote;
    type Response = QuoteResponse;

    fn to_bytes(&self) -> Vec<u8> {
        frame::Command::new(Self::CODE, &self.handle_values(), self.authorization)
            .to_bytes(|buf| self.parameters.marshal(buf))
    }

    fn decode_response(response: frame::Response<'_>) -> io::Result<Self::Response> {
        QuoteResponse::decode(response)
    }
}

/// Signed data returned by `TPM2_Quote`.
#[derive(Debug, Clone)]
pub struct QuoteResponseParameters {
    /// Original `TPMS_ATTEST` bytes without the `TPM2B_ATTEST` size prefix.
    pub attest: Vec<u8>,
    /// Signature over [`Self::attest`].
    pub signature: TpmtSignature,
}

impl TpmUnmarshal for QuoteResponseParameters {
    fn unmarshal(d: &[u8], c: &mut usize) -> io::Result<Self> {
        let attest = Tpm2bAttest::unmarshal(d, c)?.0;
        let signature = TpmtSignature::unmarshal(d, c)?;
        Ok(QuoteResponseParameters { attest, signature })
    }
}

/// A `TPM2_Quote` response.
#[derive(Debug, Clone)]
pub struct QuoteResponse {
    /// TPM response header.
    pub header: TpmResponseHeader,
    /// Attestation body and signature.
    pub parameters: QuoteResponseParameters,
}

impl QuoteResponse {
    /// Decode a complete response, checking the TPM return code and session parameter size.
    pub fn from_bytes(bytes: &[u8]) -> io::Result<Self> {
        let (header, cursor) = TpmResponseHeader::parse(bytes)?;
        if header.return_code != 0 {
            return Err(io::Error::other(format!(
                "Quote returned error 0x{:08x}",
                header.return_code
            )));
        }
        Self::decode_body(header, &bytes[cursor..])
    }

    /// Decode quote fields from a length-checked, successful frame.
    /// This does not authenticate sessions or verify the quote signature.
    pub fn decode(response: frame::Response<'_>) -> io::Result<Self> {
        let (header, body) = response.into_parts();
        Self::decode_body(header, body)
    }

    fn decode_body(header: TpmResponseHeader, bytes: &[u8]) -> io::Result<Self> {
        let mut cursor = 0;
        let mut param_start = cursor;
        let mut param_size = None;
        if header.has_sessions() {
            let size = u32::unmarshal(bytes, &mut cursor)? as usize;
            if cursor + size > bytes.len() {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "Quote response parameter size exceeds buffer",
                ));
            }
            param_start = cursor;
            param_size = Some(size);
        }

        let mut param_cursor = cursor;
        let parameters = QuoteResponseParameters::unmarshal(bytes, &mut param_cursor)?;
        if let Some(size) = param_size {
            if param_cursor - param_start != size {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "Quote response parameter size mismatch",
                ));
            }
        }

        Ok(QuoteResponse { header, parameters })
    }
}

/// Fields extracted from a `TPMS_ATTEST` quote without verification.
#[derive(Debug, Clone)]
pub struct ParsedQuoteAttest {
    /// PCR selections in quote order.
    pub pcr_selections: Vec<pcr::Selection>,
    /// Digest of the selected PCR values.
    pub pcr_digest: Vec<u8>,
    /// Qualifying data included in the quote.
    pub extra_data: Vec<u8>,
}

/// Decode the body in [`QuoteResponseParameters::attest`].
///
/// Checks the attestation type, not the magic, signature, nonce or PCR digest.
pub fn parse_quote_attestation(attest_body: &[u8]) -> io::Result<ParsedQuoteAttest> {
    // TPM_ST_ATTEST_QUOTE, TCG TPM 2.0 Library, Part 2: Structures.
    const TPM_ST_ATTEST_QUOTE: u16 = 0x8018;
    let mut c = 0usize;
    if attest_body.len() < 20 {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "attest too small",
        ));
    }
    let _magic = u32::unmarshal(attest_body, &mut c)?;
    let atype = u16::unmarshal(attest_body, &mut c)?;
    if atype != TPM_ST_ATTEST_QUOTE {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unexpected attest type {:04x}", atype),
        ));
    }
    // qualifiedSigner (TPM2B_NAME)
    let qsz = u16::unmarshal(attest_body, &mut c)? as usize;
    if c + qsz > attest_body.len() {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "qualifiedSigner",
        ));
    }
    c += qsz;
    // extraData (TPM2B_DATA)
    let ed_sz = u16::unmarshal(attest_body, &mut c)? as usize;
    if c + ed_sz > attest_body.len() {
        return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "extraData"));
    }
    let extra = attest_body[c..c + ed_sz].to_vec();
    c += ed_sz;
    // clockInfo
    if c + 17 > attest_body.len() {
        return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "clockInfo"));
    }
    c += 17; // skip
    // firmwareVersion
    if c + 8 > attest_body.len() {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "firmwareVersion",
        ));
    }
    c += 8;
    // TPMS_QUOTE_INFO
    let pcr_sel_list = pcr::SelectionList::unmarshal(attest_body, &mut c)?;
    let pcr_digest = Tpm2bBytes::unmarshal(attest_body, &mut c)?;
    Ok(ParsedQuoteAttest {
        pcr_selections: pcr_sel_list.0,
        pcr_digest: pcr_digest.0,
        extra_data: extra,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::TPM_ST_SESSIONS;

    #[test]
    fn parse_quote_attest_minimal() {
        // Build a synthetic minimal TPMS_ATTEST QUOTE body
        // magic(FF544347) type(8018) qualifiedSigner(0) extraData(0) clockInfo(17 bytes) firmware(8 bytes)
        // PCR selection list: count=0 ; PCR digest: size=0
        let mut b = Vec::new();
        0xFF544347u32.marshal(&mut b);
        0x8018u16.marshal(&mut b);
        (0u16).marshal(&mut b); // qualifiedSigner
        (0u16).marshal(&mut b); // extraData
        // clockInfo: clock(u64)=0, resetCount(u32)=0, restartCount(u32)=0, safe(u8)=1
        b.extend_from_slice(&[0; 8]);
        b.extend_from_slice(&[0; 4]);
        b.extend_from_slice(&[0; 4]);
        b.push(1);
        b.extend_from_slice(&[0; 8]); // firmwareVersion
        (0u32).marshal(&mut b); // PCR selection count
        (0u16).marshal(&mut b); // PCR digest size
        let parsed = parse_quote_attestation(&b).expect("parse attest");
        assert_eq!(parsed.pcr_selections.len(), 0);
        assert!(parsed.pcr_digest.is_empty());
        assert!(parsed.extra_data.is_empty());
    }

    #[test]
    fn parse_quote_attest_real_tdx_quote() {
        let attest = hex::decode(concat!(
            "ff54434780180022000b20ee6ae336f07068f062eca21d131a649c9cb7143df1b3f",
            "a361210ff73a754c600200000000000000000000000000000000000000000000000",
            "00000000000000000000000000002afbe6000000010000000001202003120012000",
            "300000001000b03ffffff0020262aaef0977c0eda19f5697a776e18afc42230e777",
            "88bf73fcbaaf2471d5a703"
        ))
        .expect("valid quote hex");

        let parsed = parse_quote_attestation(&attest).expect("parse real TDX quote");

        assert_eq!(parsed.pcr_selections.len(), 1);
        assert_eq!(parsed.pcr_selections[0].hash_alg, 0x000B);
        assert_eq!(parsed.pcr_selections[0].select, [0xFF, 0xFF, 0xFF]);
        assert_eq!(
            parsed.pcr_digest,
            hex::decode("262aaef0977c0eda19f5697a776e18afc42230e77788bf73fcbaaf2471d5a703")
                .expect("valid digest hex")
        );
    }

    #[test]
    fn quote_response_unmarshal() {
        // Build a synthetic QuoteResponse: TPM2B_ATTEST + TPMT_SIGNATURE(RSASSA SHA256)
        let attest_body = {
            // minimal TPMS_ATTEST QUOTE body reused from earlier test
            let mut b = Vec::new();
            0xFF544347u32.marshal(&mut b); // magic
            0x8018u16.marshal(&mut b); // type QUOTE
            (0u16).marshal(&mut b); // qualifiedSigner
            (0u16).marshal(&mut b); // extraData
            b.extend_from_slice(&[0; 8]); // clock
            b.extend_from_slice(&[0; 4]); // resetCount
            b.extend_from_slice(&[0; 4]); // restartCount
            b.push(1); // safe
            b.extend_from_slice(&[0; 8]); // firmware
            (0u32).marshal(&mut b); // PCR selection count
            (0u16).marshal(&mut b); // PCR digest size
            b
        };
        let mut params = Vec::new();
        (attest_body.len() as u16).marshal(&mut params);
        params.extend_from_slice(&attest_body); // TPM2B_ATTEST
        // Signature: RSASSA, hash=SHA256, size=4, data=deadbeef
        0x0014u16.marshal(&mut params); // scheme RSASSA
        0x000Bu16.marshal(&mut params); // hash SHA256
        (4u16).marshal(&mut params); // sig size
        params.extend_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF]);

        let param_size = params.len() as u32;
        let mut response = Vec::new();
        response.extend_from_slice(&TPM_ST_SESSIONS.to_be_bytes());
        let total_size = (10 + 4 + params.len()) as u32;
        response.extend_from_slice(&total_size.to_be_bytes());
        response.extend_from_slice(&0u32.to_be_bytes());
        response.extend_from_slice(&param_size.to_be_bytes());
        response.extend_from_slice(&params);

        let parsed = QuoteResponse::from_bytes(&response).expect("quote parse");
        assert_eq!(parsed.parameters.attest.len(), attest_body.len());
        match parsed.parameters.signature {
            TpmtSignature::Rsassa { hash_alg, ref sig } => {
                assert_eq!(hash_alg, 0x000B);
                assert_eq!(sig, &vec![0xDE, 0xAD, 0xBE, 0xEF]);
            }
            _ => panic!("expected RSASSA signature"),
        }
    }
}
