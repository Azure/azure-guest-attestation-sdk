// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! CVM attestation report structures.
//!
//! This module defines the C-style structures used to parse the raw blob
//! read from the CVM report NV index.  The blob contains a fixed-size
//! header + TEE report followed by optional variable-length JSON
//! [`RuntimeClaims`].

use crate::tee_report; // Provides vbs/snp/tdx report size constants
use core::mem::size_of;
use serde::Deserialize;
use serde::Serialize;
use std::io;

const ATTESTATION_VERSION: u32 = 2;
const ATTESTATION_SIGNATURE: u32 = 0x414c4348; // 'HCLA'
/// The value is based on the maximum report size of the supported isolated VM
/// Currently it's the size of a SNP report.
const ATTESTATION_REPORT_SIZE_MAX: usize = SNP_VM_REPORT_SIZE;

/// Size of the VBS VM attestation report (bytes).
pub const VBS_VM_REPORT_SIZE: usize = tee_report::vbs::VBS_REPORT_SIZE;
/// Size of the AMD SEV-SNP VM attestation report (bytes).
pub const SNP_VM_REPORT_SIZE: usize = tee_report::snp::SNP_REPORT_SIZE;
/// Size of the Intel TDX VM attestation report (bytes).
pub const TDX_VM_REPORT_SIZE: usize = tee_report::tdx::TDX_REPORT_SIZE;
/// No TEE attestation report for TVM
pub const TVM_REPORT_SIZE: usize = 0;

/// Request structure (C-style)
/// The struct (includes the appended `RuntimeClaims`) also serves as the
/// attestation report in vTPM guest attestation.
#[repr(C)]
#[derive(Debug, Clone)]
pub struct CvmAttestationReport {
    /// Report Header (unmeasured)
    pub report_header: CvmAttestationReportHeader,
    /// TEE attestation report
    pub tee_report: [u8; ATTESTATION_REPORT_SIZE_MAX],
    /// Runtime Claims header (unmeasured)
    pub runtime_claims_header: RuntimeClaimsHeader,
    // Variable-length [`runtime_claims::RuntimeClaims`] (JSON string) in raw bytes will be
    // appended to here.
    // The hash of [`runtime_claims::RuntimeClaims`] in [`CvmHashType`] will be captured
    // in the `report_data` or equivalent field of the TEE attestation report.
}

/// CVM TEE report type detected from the attestation report header.
#[repr(u32)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum CvmReportType {
    /// Invalid or unrecognised report type.
    Invalid = 0,
    /// VBS (Virtualization-Based Security) report.
    VbsVmReport = 1,
    /// AMD SEV-SNP attestation report.
    SnpVmReport = 2,
    /// Trusted Launch VM (no hardware TEE report).
    TvmReport = 3,
    /// Intel TDX attestation report.
    TdxVmReport = 4,
}

impl CvmReportType {
    /// Decode a raw wire value; `None` if it is not a known variant.
    fn from_wire(value: u32) -> Option<Self> {
        Some(match value {
            0 => Self::Invalid,
            1 => Self::VbsVmReport,
            2 => Self::SnpVmReport,
            3 => Self::TvmReport,
            4 => Self::TdxVmReport,
            _ => return None,
        })
    }
}

/// Request type stored in the CVM attestation report header.
#[repr(u32)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum CvmRequestType {
    /// Invalid or unrecognised request type.
    Invalid = 0,
    /// Key release request.
    KeyReleaseRequest = 1,
    /// Attestation key certificate request.
    AkCertRequest = 2,
    /// Wrapped key request.
    WrappedKeyRequest = 3,
}

impl CvmRequestType {
    /// Decode a raw wire value; `None` if it is not a known variant.
    fn from_wire(value: u32) -> Option<Self> {
        Some(match value {
            0 => Self::Invalid,
            1 => Self::KeyReleaseRequest,
            2 => Self::AkCertRequest,
            3 => Self::WrappedKeyRequest,
            _ => return None,
        })
    }
}

/// Hash algorithm used for the `report_data` field.
#[repr(u32)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ReportDataHashType {
    /// Invalid or unrecognised hash type.
    Invalid = 0,
    /// SHA-256.
    Sha256 = 1,
    /// SHA-384.
    Sha384 = 2,
    /// SHA-512.
    Sha512 = 3,
}

impl ReportDataHashType {
    /// Decode a raw wire value; `None` if it is not a known variant.
    fn from_wire(value: u32) -> Option<Self> {
        Some(match value {
            0 => Self::Invalid,
            1 => Self::Sha256,
            2 => Self::Sha384,
            3 => Self::Sha512,
            _ => return None,
        })
    }
}

/// Unmeasured data used to provide transport sanity and versioning
#[repr(C)]
#[derive(Debug, Copy, Clone)]
pub struct CvmAttestationReportHeader {
    /// Signature
    pub signature: u32,
    /// Version
    pub version: u32,
    /// Report size
    pub report_size: u32,
    /// Request type
    pub request_type: CvmRequestType,
    /// Status
    pub status: u32,
    /// Reserved
    pub reserved: [u32; 3],
}

impl CvmAttestationReportHeader {
    /// Create an `CvmAttestationReportHeader` instance.
    pub fn new(report_size: u32, request_type: CvmRequestType, status: u32) -> Self {
        Self {
            signature: ATTESTATION_SIGNATURE,
            version: ATTESTATION_VERSION,
            report_size,
            request_type,
            status,
            reserved: [0u32; 3],
        }
    }
}

const CVM_VERSION_CURRENT: u32 = 2;

/// Unmeasured user data, used for host attestation requests (C-style struct)
#[repr(C)]
#[derive(Debug, Copy, Clone)]
pub struct RuntimeClaimsHeader {
    /// Data size
    pub data_size: u32,
    /// Version
    pub version: u32,
    /// Report type
    pub report_type: CvmReportType,
    /// Report data hash type
    pub report_data_hash_type: ReportDataHashType,
    /// Size of the appended raw runtime claims
    pub variable_data_size: u32,
}

impl RuntimeClaimsHeader {
    /// Create a new `RuntimeClaimsHeader`.
    pub fn new(
        data_size: u32,
        report_type: CvmReportType,
        report_data_hash_type: ReportDataHashType,
        variable_data_size: u32,
    ) -> Self {
        Self {
            data_size,
            version: CVM_VERSION_CURRENT,
            report_type,
            report_data_hash_type,
            variable_data_size,
        }
    }
}

/// Variable-length runtime claims appended to the CVM attestation report.
///
/// Serialized as a JSON string whose hash is captured in the TEE report's
/// `report_data` field.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub struct RuntimeClaims {
    /// RSA public keys (JWK format) associated with the VM.
    pub keys: Vec<RsaJwk>,
    /// VM configuration metadata.
    pub vm_configuration: AttestationVmConfig,
    /// Optional user-supplied data.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub user_data: String,
}

/// RSA public key in JWK (JSON Web Key) format.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct RsaJwk {
    /// Key ID.
    pub kid: String,
    /// Permitted key operations (e.g. `["sign"]`).
    pub key_ops: Vec<String>,
    /// Key type (always `"RSA"`).
    pub kty: String,
    /// Base64url-encoded RSA public exponent.
    pub e: String,
    /// Base64url-encoded RSA modulus.
    pub n: String,
}

/// Provenance of the VMGS (guest state) file, reported by hosts that support it.
///
/// Mirrors `VmgsProvisioner` in openvmm's `openhcl_attestation_protocol`.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub struct VmgsProvisioner {
    /// VMGS identifier (a GUID, carried on the wire as a string).
    pub id: String,
    /// Signer identity: root cert thumbprint plus the leaf subject name,
    /// expressed as a decentralized identifier.
    pub signer: String,
}

/// Hardware sealing policy reported in the runtime claims.
///
/// Mirrors `HardwareSealingPolicy` in openvmm's `openhcl_attestation_protocol`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum HardwareSealingPolicy {
    /// No hardware sealing.
    None,
    /// Sealed to a measurement hash.
    Hash,
    /// Sealed to a signer identity.
    Signer,
    /// A policy value this SDK does not know about, preserved verbatim.
    ///
    /// Without this catch-all, a policy introduced by a newer platform would
    /// fail to deserialize, and because [`CvmAttestationReport::parse_with_runtime_claims`]
    /// treats a claims parse failure as "no claims", the *entire* claims blob
    /// would silently disappear rather than just this one field.
    #[serde(untagged)]
    Unknown(String),
}

/// VM configuration metadata included in runtime claims.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub struct AttestationVmConfig {
    /// Current UNIX timestamp (seconds) at attestation time, if known.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub current_time: Option<i64>,
    /// Thumbprint of the root certificate.
    ///
    /// Absent on some platforms/host versions; defaults to an empty string.
    #[serde(default)]
    pub root_cert_thumbprint: String,
    /// Whether the serial console is enabled.
    pub console_enabled: bool,
    /// Whether the serial console, when enabled, is interactive.
    ///
    /// Absent on some platforms/host versions; `None` when not reported (which
    /// is distinct from an explicit `false`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub interactive_console_enabled: Option<bool>,
    /// Whether Secure Boot is enabled.
    pub secure_boot: bool,
    /// Whether the vTPM is enabled.
    pub tpm_enabled: bool,
    /// Whether the VM is in stateful mode (i.e. attestation is not suppressed).
    ///
    /// NOTE: this is a legacy field. Its wire name (`tpm-persisted`) predates
    /// stateless mode and hardware sealing, and it does *not* describe whether
    /// vTPM state is actually persisted to the VMGS at runtime — that decision
    /// is made by the VMM. The name and semantics are preserved to keep the
    /// runtime-claims contract and the hardware-derived key KDF input stable.
    ///
    /// Absent on some platforms/host versions; `None` when not reported (which
    /// is distinct from an explicit `false`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tpm_persisted: Option<bool>,
    /// Whether filtered vPCI devices are allowed.
    ///
    /// Absent on some platforms/host versions; `None` when not reported (which
    /// is distinct from an explicit `false`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub filtered_vpci_devices_allowed: Option<bool>,
    /// Unique identifier for this VM instance.
    #[serde(rename = "vmUniqueId")]
    pub vm_unique_id: String,
    /// VMGS provenance data, when the host reports it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vmgs_provisioner: Option<VmgsProvisioner>,
    /// Hardware sealing policy.
    ///
    /// `None` means the host did not report the field at all (it predates the
    /// feature), which is distinct from `Some(HardwareSealingPolicy::None)`
    /// meaning the host explicitly reported that no hardware sealing is in use.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hardware_sealing_policy: Option<HardwareSealingPolicy>,
}

impl CvmAttestationReport {
    /// Parse a raw CVM report blob into the fixed-size header/body and optional
    /// variable-length [`RuntimeClaims`] JSON tail.
    ///
    /// # Errors
    ///
    /// Returns [`io::ErrorKind::UnexpectedEof`] if `full` is shorter than the
    /// fixed-size report plus its declared runtime-claims tail, and
    /// [`io::ErrorKind::InvalidData`] if the request type, report type, or
    /// report-data hash type is not a known [`CvmRequestType`],
    /// [`CvmReportType`], or [`ReportDataHashType`] value.
    #[expect(
        unsafe_code,
        reason = "read_unaligned of the report header from a length- and discriminant-checked slice"
    )]
    pub fn parse_with_runtime_claims(full: &[u8]) -> io::Result<(Self, Option<RuntimeClaims>)> {
        if full.len() < size_of::<CvmAttestationReport>() {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "buffer shorter than report",
            ));
        }
        Self::check_discriminants(full)?;
        // SAFETY: CvmAttestationReport is repr(C) and the length check above
        // guarantees enough bytes; read_unaligned handles any alignment. Its
        // integer and byte-array fields are valid for any bit pattern, and
        // check_discriminants has verified that the three fieldless enum
        // fields hold known discriminants, so every field is valid.
        let report: CvmAttestationReport =
            unsafe { core::ptr::read_unaligned(full.as_ptr().cast::<CvmAttestationReport>()) };
        let start = size_of::<CvmAttestationReport>();
        let end = start
            .checked_add(report.runtime_claims_header.variable_data_size as usize)
            .ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidData, "variable_data_size overflow")
            })?;
        if full.len() < end {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "buffer shorter than report",
            ));
        }
        let tail = &full[start..end];
        if tail.is_empty() {
            return Ok((report, None));
        }
        let claims = serde_json::from_slice::<RuntimeClaims>(tail).ok();
        Ok((report, claims))
    }

    /// Verify that the raw request type, report type, and report-data hash
    /// type in `full` are known enum discriminants, so that reading the
    /// report as a [`CvmAttestationReport`] cannot produce an invalid enum.
    ///
    /// `full` must be at least `size_of::<CvmAttestationReport>()` bytes.
    fn check_discriminants(full: &[u8]) -> io::Result<()> {
        use core::mem::offset_of;
        // Native byte order, matching how read_unaligned interprets the fields.
        let raw = |offset: usize| u32::from_ne_bytes(core::array::from_fn(|i| full[offset + i]));
        let unknown = |name: &str, value: u32| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unknown {name} {value}"),
            )
        };

        let request_type = raw(offset_of!(CvmAttestationReport, report_header.request_type));
        CvmRequestType::from_wire(request_type)
            .ok_or_else(|| unknown("CvmRequestType", request_type))?;

        let report_type = raw(offset_of!(
            CvmAttestationReport,
            runtime_claims_header.report_type
        ));
        CvmReportType::from_wire(report_type)
            .ok_or_else(|| unknown("CvmReportType", report_type))?;

        let hash_type = raw(offset_of!(
            CvmAttestationReport,
            runtime_claims_header.report_data_hash_type
        ));
        ReportDataHashType::from_wire(hash_type)
            .ok_or_else(|| unknown("ReportDataHashType", hash_type))?;
        Ok(())
    }

    /// Extract the raw runtime claims bytes from the full report blob.
    ///
    /// Returns an empty `Vec` when `variable_data_size` is zero.
    pub fn get_runtime_claims_raw_bytes(&self, full: &[u8]) -> io::Result<Vec<u8>> {
        if full.len() < size_of::<CvmAttestationReport>() {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "buffer shorter than report",
            ));
        }
        let start = size_of::<CvmAttestationReport>();
        let end = start
            .checked_add(self.runtime_claims_header.variable_data_size as usize)
            .ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidData, "variable_data_size overflow")
            })?;
        if full.len() < end {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "buffer shorter than report",
            ));
        }
        let tail = &full[start..end];

        Ok(tail.to_vec())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_report_with_claims_tail() {
        // Build a zeroed report buffer
        let fixed = vec![0u8; size_of::<CvmAttestationReport>() - size_of::<u32>()];
        // Minimal JSON runtime claims tail with a JWK key (e/n as base64url strings)
        let json = br#"{"keys":[{"kid":"HCLAkPub","key_ops":["sign"],"kty":"RSA","e":"AQAB","n":"0vx7agoebGcQ"}],"vm-configuration":{"root-cert-thumbprint":"","console-enabled":false,"secure-boot":false,"tpm-enabled":false,"tpm-persisted":false,"filtered-vpci-devices-allowed":false,"vmUniqueId":""},"user-data":""}"#;
        let mut buf = fixed.clone();
        buf.extend_from_slice(&(json.len() as u32).to_le_bytes());
        buf.extend_from_slice(json);
        let (rep, claims) = CvmAttestationReport::parse_with_runtime_claims(&buf).expect("parse");
        assert_eq!(rep.tee_report.len(), ATTESTATION_REPORT_SIZE_MAX);
        let claims = claims.expect("claims should be Some");
        assert_eq!(claims.keys.len(), 1);
        assert_eq!(claims.keys[0].kid, "HCLAkPub");
        assert_eq!(claims.keys[0].e, "AQAB");
        assert_eq!(claims.keys[0].n, "0vx7agoebGcQ");
    }

    #[test]
    fn parse_report_vm_configuration_missing_optional_fields() {
        // Real-world SNP reports omit `root-cert-thumbprint`, `tpm-persisted`,
        // and `filtered-vpci-devices-allowed` from `vm-configuration`. These
        // must not cause runtime-claims parsing to fail.
        let fixed = vec![0u8; size_of::<CvmAttestationReport>() - size_of::<u32>()];
        let json = br#"{"keys":[{"kid":"HCLAkPub","key_ops":["sign"],"kty":"RSA","e":"AQAB","n":"0vx7agoebGcQ"}],"vm-configuration":{"console-enabled":true,"secure-boot":true,"tpm-enabled":true,"vmUniqueId":"F26C0C6F-BE6B-4DC4-9D41-990911B067C0"},"user-data":"00"}"#;
        let mut buf = fixed;
        buf.extend_from_slice(&(json.len() as u32).to_le_bytes());
        buf.extend_from_slice(json);
        let (_, claims) = CvmAttestationReport::parse_with_runtime_claims(&buf).expect("parse");
        let claims = claims.expect("claims should parse despite missing optional fields");
        let cfg = &claims.vm_configuration;
        assert!(cfg.console_enabled);
        assert!(cfg.secure_boot);
        assert!(cfg.tpm_enabled);
        assert_eq!(cfg.vm_unique_id, "F26C0C6F-BE6B-4DC4-9D41-990911B067C0");
        // Defaulted fields: absent in the JSON, so distinguishable from false.
        assert_eq!(cfg.root_cert_thumbprint, "");
        assert_eq!(cfg.tpm_persisted, None);
        assert_eq!(cfg.filtered_vpci_devices_allowed, None);
    }

    #[test]
    fn parse_report_vm_configuration_with_vmgs_and_sealing_policy() {
        // Hosts running current OpenHCL emit `interactive-console-enabled`,
        // `vmgs-provisioner`, and `hardware-sealing-policy`. Field names and
        // shapes track `AttestationVmConfig` in openvmm's
        // openhcl_attestation_protocol::igvm_attest::get.
        let fixed = vec![0u8; size_of::<CvmAttestationReport>() - size_of::<u32>()];
        let json = br#"{"keys":[],"vm-configuration":{"root-cert-thumbprint":"abc","console-enabled":true,"interactive-console-enabled":true,"secure-boot":true,"tpm-enabled":true,"tpm-persisted":true,"filtered-vpci-devices-allowed":false,"vmUniqueId":"F26C0C6F-BE6B-4DC4-9D41-990911B067C0","vmgs-provisioner":{"id":"6F2626C0-BE6B-4DC4-9D41-990911B067C0","signer":"did:x509:0:sha256:thumb::subject:CN:Contoso"},"hardware-sealing-policy":"signer"},"user-data":"00"}"#;
        let mut buf = fixed;
        buf.extend_from_slice(&(json.len() as u32).to_le_bytes());
        buf.extend_from_slice(json);
        let (_, claims) = CvmAttestationReport::parse_with_runtime_claims(&buf).expect("parse");
        let cfg = &claims.expect("claims should be Some").vm_configuration;
        assert_eq!(cfg.interactive_console_enabled, Some(true));
        assert_eq!(
            cfg.hardware_sealing_policy,
            Some(HardwareSealingPolicy::Signer)
        );
        let vmgs = cfg
            .vmgs_provisioner
            .as_ref()
            .expect("vmgs-provisioner should be Some");
        assert_eq!(vmgs.id, "6F2626C0-BE6B-4DC4-9D41-990911B067C0");
        assert_eq!(vmgs.signer, "did:x509:0:sha256:thumb::subject:CN:Contoso");
    }

    #[test]
    fn parse_report_unknown_sealing_policy_preserved_not_fatal() {
        // A policy value added by a future platform must not take the whole
        // claims blob down with it: parse_with_runtime_claims maps a
        // deserialization failure to `None`, so a strict enum here would
        // silently discard every claim, not just this field.
        let fixed = vec![0u8; size_of::<CvmAttestationReport>() - size_of::<u32>()];
        let json = br#"{"keys":[],"vm-configuration":{"console-enabled":false,"secure-boot":true,"tpm-enabled":true,"vmUniqueId":"","hardware-sealing-policy":"quantum-vault"},"user-data":""}"#;
        let mut buf = fixed;
        buf.extend_from_slice(&(json.len() as u32).to_le_bytes());
        buf.extend_from_slice(json);
        let (_, claims) = CvmAttestationReport::parse_with_runtime_claims(&buf).expect("parse");
        let claims = claims.expect("unknown sealing policy must not drop the claims");
        assert_eq!(
            claims.vm_configuration.hardware_sealing_policy,
            Some(HardwareSealingPolicy::Unknown("quantum-vault".to_string()))
        );
        // ...and it must round-trip back out as the original wire value.
        let round = serde_json::to_string(&claims.vm_configuration).expect("serialize");
        assert!(
            round.contains(r#""hardware-sealing-policy":"quantum-vault""#),
            "unknown policy should re-serialize verbatim, got: {round}"
        );
    }

    #[test]
    fn parse_report_absent_sealing_policy_distinct_from_none_policy() {
        // Distinguishing "host never reported the field" from "host reported
        // no hardware sealing" matters: the former is an old host, the latter
        // is a deliberate policy statement.
        let fixed = vec![0u8; size_of::<CvmAttestationReport>() - size_of::<u32>()];
        let json = br#"{"keys":[],"vm-configuration":{"console-enabled":false,"secure-boot":true,"tpm-enabled":true,"vmUniqueId":""},"user-data":""}"#;
        let mut buf = fixed;
        buf.extend_from_slice(&(json.len() as u32).to_le_bytes());
        buf.extend_from_slice(json);
        let (_, claims) = CvmAttestationReport::parse_with_runtime_claims(&buf).expect("parse");
        let cfg = &claims.expect("claims should be Some").vm_configuration;
        assert_eq!(cfg.hardware_sealing_policy, None);
        assert!(cfg.vmgs_provisioner.is_none());
        assert_eq!(cfg.interactive_console_enabled, None);
    }

    #[test]
    fn parse_report_too_short() {
        let buf = vec![0u8; 10]; // much shorter than CvmAttestationReport
        let err = CvmAttestationReport::parse_with_runtime_claims(&buf).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);
    }

    #[test]
    fn parse_report_no_runtime_claims() {
        // Exact size of the fixed-size report, variable_data_size = 0
        let buf = vec![0u8; size_of::<CvmAttestationReport>()];
        let (rep, claims) = CvmAttestationReport::parse_with_runtime_claims(&buf).expect("parse");
        // variable_data_size is 0 → tail is empty → no claims
        assert!(claims.is_none());
        assert_eq!(
            rep.runtime_claims_header.variable_data_size, 0,
            "zeroed buffer should have variable_data_size = 0"
        );
    }

    #[test]
    fn parse_report_rejects_unknown_discriminants() {
        use core::mem::offset_of;
        let fields = [
            (
                "CvmRequestType",
                offset_of!(CvmAttestationReport, report_header.request_type),
            ),
            (
                "CvmReportType",
                offset_of!(CvmAttestationReport, runtime_claims_header.report_type),
            ),
            (
                "ReportDataHashType",
                offset_of!(
                    CvmAttestationReport,
                    runtime_claims_header.report_data_hash_type
                ),
            ),
        ];
        for (name, offset) in fields {
            for value in [7u32, u32::MAX] {
                let mut buf = vec![0u8; size_of::<CvmAttestationReport>()];
                buf[offset..offset + 4].copy_from_slice(&value.to_ne_bytes());
                let err = CvmAttestationReport::parse_with_runtime_claims(&buf).unwrap_err();
                assert_eq!(err.kind(), io::ErrorKind::InvalidData, "{name}={value}");
                assert_eq!(err.to_string(), format!("unknown {name} {value}"));
            }
        }
    }

    #[test]
    fn parse_report_accepts_every_known_discriminant() {
        use core::mem::offset_of;
        let request_offset = offset_of!(CvmAttestationReport, report_header.request_type);
        let report_offset = offset_of!(CvmAttestationReport, runtime_claims_header.report_type);
        let hash_offset = offset_of!(
            CvmAttestationReport,
            runtime_claims_header.report_data_hash_type
        );
        let mut buf = vec![0u8; size_of::<CvmAttestationReport>()];
        for request in [
            CvmRequestType::Invalid,
            CvmRequestType::KeyReleaseRequest,
            CvmRequestType::AkCertRequest,
            CvmRequestType::WrappedKeyRequest,
        ] {
            buf[request_offset..request_offset + 4]
                .copy_from_slice(&(request as u32).to_ne_bytes());
            for report in [
                CvmReportType::Invalid,
                CvmReportType::VbsVmReport,
                CvmReportType::SnpVmReport,
                CvmReportType::TvmReport,
                CvmReportType::TdxVmReport,
            ] {
                buf[report_offset..report_offset + 4]
                    .copy_from_slice(&(report as u32).to_ne_bytes());
                for hash in [
                    ReportDataHashType::Invalid,
                    ReportDataHashType::Sha256,
                    ReportDataHashType::Sha384,
                    ReportDataHashType::Sha512,
                ] {
                    buf[hash_offset..hash_offset + 4].copy_from_slice(&(hash as u32).to_ne_bytes());
                    let (rep, _) = CvmAttestationReport::parse_with_runtime_claims(&buf)
                        .unwrap_or_else(|e| panic!("{request:?}, {report:?}, {hash:?}: {e}"));
                    assert_eq!(rep.report_header.request_type, request);
                    assert_eq!(rep.runtime_claims_header.report_type, report);
                    assert_eq!(rep.runtime_claims_header.report_data_hash_type, hash);
                }
            }
        }
    }

    #[test]
    fn parse_report_truncated_variable_data() {
        // Build a report where variable_data_size claims 100 bytes but we provide fewer
        let mut buf = vec![0u8; size_of::<CvmAttestationReport>()];
        // Set variable_data_size to 100
        let vds_offset = size_of::<CvmAttestationReport>() - size_of::<u32>();
        buf[vds_offset..vds_offset + 4].copy_from_slice(&100u32.to_le_bytes());
        // Only provide 10 extra bytes instead of 100
        buf.extend_from_slice(&[0u8; 10]);
        let err = CvmAttestationReport::parse_with_runtime_claims(&buf).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);
    }

    #[test]
    fn get_runtime_claims_raw_bytes_empty() {
        let buf = vec![0u8; size_of::<CvmAttestationReport>()];
        let (rep, _) = CvmAttestationReport::parse_with_runtime_claims(&buf).expect("parse");
        let raw = rep.get_runtime_claims_raw_bytes(&buf).expect("get raw");
        assert!(raw.is_empty());
    }

    #[test]
    fn get_runtime_claims_raw_bytes_roundtrip() {
        let fixed = vec![0u8; size_of::<CvmAttestationReport>() - size_of::<u32>()];
        let json = br#"{"keys":[],"vm-configuration":{"root-cert-thumbprint":"","console-enabled":false,"secure-boot":false,"tpm-enabled":false,"tpm-persisted":false,"filtered-vpci-devices-allowed":false,"vmUniqueId":""},"user-data":""}"#;
        let mut buf = fixed;
        buf.extend_from_slice(&(json.len() as u32).to_le_bytes());
        buf.extend_from_slice(json);
        let (rep, _) = CvmAttestationReport::parse_with_runtime_claims(&buf).expect("parse");
        let raw = rep.get_runtime_claims_raw_bytes(&buf).expect("get raw");
        assert_eq!(raw, json);
    }

    #[test]
    fn report_header_new_sets_signature_and_version() {
        let hdr = CvmAttestationReportHeader::new(1024, CvmRequestType::AkCertRequest, 0);
        assert_eq!(hdr.signature, ATTESTATION_SIGNATURE);
        assert_eq!(hdr.version, ATTESTATION_VERSION);
        assert_eq!(hdr.report_size, 1024);
        assert_eq!(hdr.request_type, CvmRequestType::AkCertRequest);
        assert_eq!(hdr.status, 0);
        assert_eq!(hdr.reserved, [0u32; 3]);
    }

    #[test]
    fn runtime_claims_header_new() {
        let hdr = RuntimeClaimsHeader::new(
            100,
            CvmReportType::SnpVmReport,
            ReportDataHashType::Sha256,
            42,
        );
        assert_eq!(hdr.data_size, 100);
        assert_eq!(hdr.version, CVM_VERSION_CURRENT);
        assert_eq!(hdr.report_type, CvmReportType::SnpVmReport);
        assert_eq!(hdr.report_data_hash_type, ReportDataHashType::Sha256);
        assert_eq!(hdr.variable_data_size, 42);
    }
}
