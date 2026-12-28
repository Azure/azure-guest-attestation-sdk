// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Evidence collected from the guest and the TEE, independent of the verifier.

use crate::report::{CvmReportType, RuntimeClaims};
use base64::Engine;
use serde::{Serialize, Serializer};

/// TEE evidence collected from the CVM hardware.
#[derive(Debug, Clone)]
pub struct CvmEvidence {
    /// Auto-detected CVM report type.
    pub report_type: CvmReportType,
    /// Raw TEE report bytes, trimmed to the correct size for the detected type.
    pub tee_report: Vec<u8>,
    /// Runtime claims (if present in the NV-backed CVM report).
    pub runtime_claims: Option<RuntimeClaims>,
    /// Raw runtime claims bytes (empty if not present).
    pub runtime_data: Vec<u8>,
    /// Platform quote bytes (TD Quote for TDX, empty otherwise).
    /// Only populated when [`CvmEvidenceOptions::fetch_platform_quote`](crate::client::CvmEvidenceOptions::fetch_platform_quote) is `true`.
    pub platform_quote: Vec<u8>,
}

/// TPM device evidence collected for attestation.
///
/// Bundles the serializable [`TpmInfo`] (for the guest attestation JSON request).
#[derive(Debug, Clone)]
pub struct DeviceEvidence {
    /// The TPM attestation artifacts (AK cert/pub, PCR quote, ephemeral key, etc.).
    pub tpm_info: TpmInfo,
    /// PCR indices used in the quote.
    pub pcrs: Vec<u32>,
}

/// TEE proof types (subset for SNP + TDX).
#[derive(Debug, Clone)]
pub enum TeeProof {
    /// AMD SEV-SNP proof.
    Snp {
        /// Raw SNP attestation report bytes.
        snp_report: Vec<u8>,
        /// VCEK certificate chain (PEM).
        vcek_chain: Vec<u8>,
    },
    /// Intel TDX proof.
    Tdx {
        /// Raw TD quote bytes.
        td_quote: Vec<u8>,
    },
}

/// A single PCR index/digest pair.
#[derive(Debug, Clone, Serialize)]
pub struct PcrEntry {
    /// PCR index (0–23).
    #[serde(rename = "Index")]
    pub index: u32,
    /// SHA-256 digest value.
    #[serde(rename = "Digest", serialize_with = "as_b64")]
    pub digest: Vec<u8>,
}

/// TPM-related artifacts included in attestation requests.
#[derive(Debug, Clone, Serialize)]
pub struct TpmInfo {
    /// Attestation Key (AK) certificate (DER).
    #[serde(rename = "AikCert", serialize_with = "as_b64")]
    pub ak_cert: Vec<u8>,
    /// AK public area (TPM2B_PUBLIC).
    #[serde(rename = "AikPub", serialize_with = "as_b64")]
    pub ak_pub: Vec<u8>,
    /// PCR quote blob (TPMS_ATTEST).
    #[serde(rename = "PcrQuote", serialize_with = "as_b64")]
    pub pcr_quote: Vec<u8>,
    /// Quote signature.
    #[serde(rename = "PcrSignature", serialize_with = "as_b64")]
    pub pcr_sig: Vec<u8>,
    /// PCR indices included in the quote.
    #[serde(rename = "PcrSet")]
    pub pcr_set: Vec<u32>,
    /// Individual PCR digest values.
    #[serde(rename = "PCRs")]
    pub pcrs: Vec<PcrEntry>,
    /// Ephemeral encryption key public area.
    #[serde(rename = "EncKeyPub", serialize_with = "as_b64")]
    pub enc_key_pub: Vec<u8>,
    /// Certify info for the ephemeral key (TPMS_ATTEST).
    #[serde(rename = "EncKeyCertifyInfo", serialize_with = "as_b64")]
    pub enc_key_certify_info: Vec<u8>,
    /// Signature over the certify info.
    #[serde(rename = "EncKeyCertifyInfoSignature", serialize_with = "as_b64")]
    pub enc_key_certify_info_sig: Vec<u8>,
}

pub(crate) fn as_b64<S>(data: &[u8], serializer: S) -> Result<S::Ok, S::Error>
where
    S: Serializer,
{
    let s = base64::engine::general_purpose::STANDARD.encode(data);
    serializer.serialize_str(&s)
}

#[cfg(test)]
mod tests {
    use super::*;

    // PcrEntry
    #[test]
    fn pcr_entry_serialization() {
        let entry = PcrEntry {
            index: 7,
            digest: vec![0xAA; 32],
        };
        let json = serde_json::to_string(&entry).unwrap();
        assert!(json.contains("\"Index\":7"));
        assert!(json.contains("\"Digest\":"));
    }

    // TpmInfo
    #[test]
    fn tpm_info_serialization() {
        let info = TpmInfo {
            ak_cert: vec![1],
            ak_pub: vec![2],
            pcr_quote: vec![3],
            pcr_sig: vec![4],
            pcr_set: vec![0, 1, 7],
            pcrs: vec![PcrEntry {
                index: 0,
                digest: vec![0; 32],
            }],
            enc_key_pub: vec![5],
            enc_key_certify_info: vec![6],
            enc_key_certify_info_sig: vec![7],
        };
        let json = serde_json::to_string(&info).unwrap();
        assert!(json.contains("\"AikCert\":"));
        assert!(json.contains("\"AikPub\":"));
        assert!(json.contains("\"PcrQuote\":"));
        assert!(json.contains("\"PcrSignature\":"));
        assert!(json.contains("\"PcrSet\":[0,1,7]"));
        assert!(json.contains("\"EncKeyPub\":"));
    }
}
