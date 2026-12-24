// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Azure CVM-specific attestation operations built on top of the generic
//! [`azure_tpm`] TPM 2.0 primitives.
//!
//! This module provides higher-level convenience functions that use
//! Azure-specific NV indices and persistent handles:
//!
//! - **AK management**: `ensure_persistent_ak`, `get_ak_pub`,
//!   `get_ak_cert`, `get_ak_cert_trimmed`
//! - **PCR operations**: `get_pcr_values`, `get_pcr_quote`
//! - **Ephemeral keys**: `get_ephemeral_key`, `decrypt_with_ephemeral_key`
//! - **ECC signing**: `create_and_persist_ecc_signing_key`,
//!   `sign_with_ecc_key`, `verify_with_ecc_key`
//! - **CVM reports**: `get_cvm_report`, `get_cvm_report_raw`,
//!   `get_tee_report_and_type`
//! - **User data**: `get_user_data_nv`

use std::borrow::Cow;
use std::io;

use azure_tpm::commands::TpmCommandExt;
use azure_tpm::device::Tpm;
use azure_tpm::helpers::hex_fmt;
use azure_tpm::types::NvPublic;
use azure_tpm::types::TpmaNvBits;
use azure_tpm::types::TpmtRsaDecryptScheme;
use azure_tpm::types::TpmtSignature;
use azure_tpm::types::{
    ALG_SHA256, Hierarchy, ecc_unrestricted_signing_public, rsa_restricted_signing_public,
    rsa_unrestricted_sign_decrypt_public_with_policy,
};

use crate::report::CvmAttestationReport;
use crate::report::RuntimeClaims;

// ---------------------------------------------------------------------------
// Azure-specific persistent handles
// ---------------------------------------------------------------------------

/// Persistent handle for the Attestation Key (AK) public object.
pub const AK_PERSISTENT_HANDLE: u32 = 0x81000003;

/// Persistent handle for ECC signing key.
pub const ECC_SIGNING_KEY_PERSISTENT_HANDLE: u32 = 0x81000010;

// ---------------------------------------------------------------------------
// Azure-specific NV indices
// ---------------------------------------------------------------------------

const NV_INDEX_AK_CERT: u32 = 0x1c101d0;
const NV_INDEX_CVM_REPORT: u32 = 0x1400001;
const NV_INDEX_USER_DATA: u32 = 0x1400002;

// ---------------------------------------------------------------------------
// Ephemeral key
// ---------------------------------------------------------------------------

/// Artifacts produced by creating an ephemeral RSA primary key.
///
/// The key is created as a TPM2 primary under the owner hierarchy with
/// a PCR-based authorization policy.  It is certified by the persistent
/// AK so the attestation service can trust the binding.
#[derive(Debug, Clone)]
pub struct EphemeralKey {
    /// TPM2B_PUBLIC of the ephemeral key.
    pub public: Vec<u8>,
    /// Transient handle (big-endian u32) for the key. Callers must flush
    /// this handle when done, or recreate it later from the same PCRs.
    pub handle: u32,
    /// TPMS_ATTEST from TPM2_Certify (certifying the ephemeral key with the AK).
    pub certify_info: Vec<u8>,
    /// Signature over `certify_info` from the AK.
    pub certify_sig: Vec<u8>,
}

// ---------------------------------------------------------------------------
// ECC signing key management
// ---------------------------------------------------------------------------

/// Create an ECC P-256 signing key and persist it to TPM NV space.
/// Returns the public key bytes.
pub fn create_and_persist_ecc_signing_key(tpm: &Tpm) -> io::Result<Vec<u8>> {
    // Check if key already exists at the persistent handle
    if let Ok(pub_bytes) = tpm.read_public(ECC_SIGNING_KEY_PERSISTENT_HANDLE) {
        tracing::trace!(target: "guest_attest", "ECC signing key already exists at persistent handle");
        return Ok(pub_bytes);
    }

    // Create ECC signing key
    let public_template = ecc_unrestricted_signing_public();
    let created = tpm.create_primary_ecc(Hierarchy::Owner, public_template)?;

    tracing::trace!(target: "guest_attest", handle = format_args!("0x{:08x}", created.handle), "Created ECC primary key");

    // Persist the key
    tpm.evict_control(ECC_SIGNING_KEY_PERSISTENT_HANDLE, created.handle)?;

    // Flush the transient handle
    if let Err(e) = tpm.flush_context(created.handle) {
        tracing::debug!(target: "guest_attest", error = %e, handle = format_args!("0x{:08x}", created.handle), "flush_context after evict_control failed");
    }

    tracing::trace!(target: "guest_attest", persistent_handle = format_args!("0x{:08x}", ECC_SIGNING_KEY_PERSISTENT_HANDLE), "ECC signing key persisted");

    // Read and return the public key from the persistent handle
    tpm.read_public(ECC_SIGNING_KEY_PERSISTENT_HANDLE)
}

/// Get the public area of a persistent ECC signing key.
pub fn get_ecc_signing_key_pub(tpm: &Tpm) -> io::Result<Vec<u8>> {
    tpm.read_public(ECC_SIGNING_KEY_PERSISTENT_HANDLE)
}

/// Sign a digest using the persistent ECC signing key.
/// Returns the ECDSA signature.
pub fn sign_with_ecc_key(tpm: &Tpm, digest: &[u8]) -> io::Result<TpmtSignature> {
    // Ensure key exists
    if tpm.read_public(ECC_SIGNING_KEY_PERSISTENT_HANDLE).is_err() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "ECC signing key not found at persistent handle. Call create_and_persist_ecc_signing_key first.",
        ));
    }

    tpm.sign(ECC_SIGNING_KEY_PERSISTENT_HANDLE, digest)
}

/// Verify a signature using the persistent ECC signing key.
/// Returns Ok(()) if the signature is valid.
pub fn verify_with_ecc_key(tpm: &Tpm, digest: &[u8], signature: &TpmtSignature) -> io::Result<()> {
    // Ensure key exists
    if tpm.read_public(ECC_SIGNING_KEY_PERSISTENT_HANDLE).is_err() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "ECC signing key not found at persistent handle. Call create_and_persist_ecc_signing_key first.",
        ));
    }

    tpm.verify_signature(ECC_SIGNING_KEY_PERSISTENT_HANDLE, digest, signature)
}

// ---------------------------------------------------------------------------
// Attestation Key (AK) management
// ---------------------------------------------------------------------------

/// Ensure a restricted signing AK exists at the persistent handle. If missing, create and evict.
pub fn ensure_persistent_ak(tpm: &Tpm) -> io::Result<()> {
    // Probe for existing
    if get_ak_pub(tpm).is_ok() {
        return Ok(());
    }
    let public = rsa_restricted_signing_public();
    let created = tpm.create_primary(Hierarchy::Endorsement, public.clone(), &[])?;

    // Attempt EvictControl to make it persistent.
    tpm.evict_control(AK_PERSISTENT_HANDLE, created.handle)?;

    if let Err(e) = tpm.flush_context(created.handle) {
        tracing::debug!(target: "guest_attest", error = %e, handle = format_args!("0x{:08x}", created.handle), "flush_context after evict_control failed");
    }

    Ok(())
}

/// Get the public area of the Attestation Key (AK) object.
pub fn get_ak_pub(tpm: &Tpm) -> io::Result<Vec<u8>> {
    tpm.read_public(AK_PERSISTENT_HANDLE)
}

/// Read the Attestation Key certificate from the TPM NV index.
/// Returns an empty `Vec` if the NV index is not defined.
pub fn get_ak_cert(tpm: &Tpm) -> io::Result<Vec<u8>> {
    match tpm.nv_read_public(NV_INDEX_AK_CERT) {
        Ok(pub_info) => {
            let size = pub_info.data_size as usize;
            if size == 0 {
                return Ok(Vec::new());
            }
            tpm.read_nv_index(NV_INDEX_AK_CERT)
        }
        Err(e) => {
            if e.kind() == io::ErrorKind::NotFound {
                Ok(Vec::new())
            } else {
                Err(e)
            }
        }
    }
}

/// Read the AK certificate and trim trailing zero padding by parsing minimal DER length.
/// If the NV index stores exactly the cert size this will match `get_ak_cert`.
pub fn get_ak_cert_trimmed(tpm: &Tpm) -> io::Result<Vec<u8>> {
    let full = get_ak_cert(tpm)?;
    Ok(trim_der_certificate(full))
}

// ---------------------------------------------------------------------------
// PCR operations
// ---------------------------------------------------------------------------

/// Read PCR values for provided list of indices (assuming SHA256 bank) returning (index,digest) pairs.
pub fn get_pcr_values(tpm: &Tpm, pcrs: &[u32]) -> io::Result<Vec<(u32, Vec<u8>)>> {
    tpm.read_pcrs_sha256(pcrs)
}

/// Produce a PCR quote over the supplied PCR indices (0-23) using a transient
/// attestation key. Returns (attestation, signature) byte blobs.
pub fn get_pcr_quote(tpm: &Tpm, pcrs: &[u32]) -> io::Result<(Vec<u8>, Vec<u8>)> {
    tracing::trace!(target: "guest_attest", ?pcrs, "get_pcr_quote start");
    if let Err(e) = ensure_persistent_ak(tpm) {
        tracing::trace!(target: "guest_attest", error = %e, "ensure_persistent_ak before quote failed");
        return Err(e);
    }
    let (quote, signature) = match tpm.quote_with_key(AK_PERSISTENT_HANDLE, pcrs) {
        Ok(v) => v,
        Err(e) => {
            tracing::trace!(target: "guest_attest", error = %e, "TPM2_Quote failed");
            return Err(e);
        }
    };

    tracing::trace!(target: "guest_attest", quote = %hex_fmt(&quote), signature = %hex_fmt(&signature), "PCR quote result");

    Ok((quote, signature))
}

// ---------------------------------------------------------------------------
// Ephemeral key operations
// ---------------------------------------------------------------------------

/// Create a non-restricted (unrestricted) RSA 2048 key suitable for ephemeral
/// use (signing + decrypt) and return an [`EphemeralKey`] with the public area,
/// handle, and AK certification artifacts.
///
/// The key is certified by the persistent AK using TPM2_Certify so the
/// attestation service can trust the ephemeral key binding.
pub fn get_ephemeral_key(tpm: &Tpm, pcrs: &[u32]) -> io::Result<EphemeralKey> {
    let policy = tpm.compute_pcr_policy_digest(pcrs)?;
    tracing::debug!(target: "guest_attest", ?policy, "PCR policy digest");
    let template = rsa_unrestricted_sign_decrypt_public_with_policy(policy);
    let cp = tpm.create_primary(Hierarchy::Owner, template, pcrs)?;

    tracing::debug!(target: "guest_attest", handle = format_args!("0x{:08x}", cp.handle), ?pcrs, "Created ephemeral primary key");

    let (cert_info, cert_sig) = match tpm.certify_with_key(cp.handle, AK_PERSISTENT_HANDLE) {
        Ok(v) => v,
        Err(e) => {
            tracing::debug!(target: "guest_attest", handle = format_args!("0x{:08x}", cp.handle), error = %e, "TPM2_Certify failed for object");
            return Err(e);
        }
    };

    Ok(EphemeralKey {
        public: cp.public,
        handle: cp.handle,
        certify_info: cert_info,
        certify_sig: cert_sig,
    })
}

/// Decrypt ciphertext with an existing ephemeral RSA key (created via
/// `get_ephemeral_key`) using the caller-supplied TPM RSA decrypt scheme.
pub fn decrypt_with_ephemeral_key(
    tpm: &Tpm,
    key_handle: u32,
    pcrs: &[u32],
    ciphertext: &[u8],
    scheme: TpmtRsaDecryptScheme,
) -> io::Result<Vec<u8>> {
    tpm.rsa_decrypt(key_handle, pcrs, ciphertext, scheme)
}

// ---------------------------------------------------------------------------
// CVM report & user data NV operations
// ---------------------------------------------------------------------------

/// Caller-supplied or read-back user data that fits Azure's 64-byte NV input.
///
/// Conversion from a slice borrows its bytes; conversion from a [`Vec`] takes
/// ownership without copying. Both preserve the original length and trailing
/// zeroes. Conversion from a 64-byte array is infallible and allocates owned
/// storage. [`Self::to_nv_bytes`] pads input only when producing its NV encoding.
///
/// [`Self::read_from_nv`] returns an owned, normalized 64-byte value. The original
/// caller's input length cannot be recovered from the zero-padded NV contents.
pub struct UserData<'a>(Cow<'a, [u8]>);

impl<'a> UserData<'a> {
    fn try_new(data: Cow<'a, [u8]>) -> io::Result<Self> {
        if data.len() > 64 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("user_data length {} exceeds 64 bytes", data.len()),
            ));
        }
        Ok(Self(data))
    }

    /// Borrow the bytes without padding or trimming.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// Take ownership of the bytes, copying only if they were borrowed.
    pub fn into_bytes(self) -> Vec<u8> {
        self.0.into_owned()
    }

    /// Remove any dependency on borrowed input, copying only when necessary.
    pub fn into_owned(self) -> UserData<'static> {
        UserData(Cow::Owned(self.0.into_owned()))
    }

    /// Zero-pad the original bytes for writing to the user-data NV index.
    pub fn to_nv_bytes(&self) -> [u8; 64] {
        let mut out = [0; 64];
        out[..self.0.len()].copy_from_slice(self.as_bytes());
        out
    }
}

impl<'a> TryFrom<&'a [u8]> for UserData<'a> {
    type Error = io::Error;

    fn try_from(data: &'a [u8]) -> Result<Self, Self::Error> {
        Self::try_new(Cow::Borrowed(data))
    }
}

impl TryFrom<Vec<u8>> for UserData<'static> {
    type Error = io::Error;

    fn try_from(data: Vec<u8>) -> Result<Self, Self::Error> {
        Self::try_new(Cow::Owned(data))
    }
}

impl From<[u8; 64]> for UserData<'static> {
    fn from(data: [u8; 64]) -> Self {
        Self(Cow::Owned(Vec::from(data)))
    }
}

impl std::fmt::Debug for UserData<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UserData")
            .field("len", &self.0.len())
            .finish_non_exhaustive()
    }
}

impl UserData<'static> {
    /// Read owned user data from Azure's user-data NV index.
    ///
    /// Returns `Ok(None)` when the index is absent. Successful reads retain all
    /// bytes, including trailing zeroes, and shorter contents are zero-padded to
    /// 64 bytes. All-zero contents produce `Some` with 64 zero bytes, not `None`
    /// or an empty value. TPM query and read failures are propagated.
    ///
    /// The [Azure design reference] specifies a 64-byte report-data NV index.
    /// Short successful reads are normalized like [OpenVMM's report generation].
    /// Contents longer than 64 bytes are rejected with [`io::ErrorKind::InvalidData`]
    /// rather than truncated.
    ///
    /// [Azure design reference]: https://learn.microsoft.com/azure/confidential-computing/guest-attestation-confidential-virtual-machines-design#azure-reserved-tpm-nv-indexes
    /// [OpenVMM's report generation]: https://github.com/microsoft/openvmm/blob/ef9ac0059435779903d4e9024e9ac0e2790d4132/vm/devices/tpm/tpm_device/src/lib.rs#L1352-L1370
    ///
    /// # Example
    ///
    /// ```no_run
    /// use azure_guest_attestation_sdk::tpm::{Tpm, UserData};
    ///
    /// # fn main() -> std::io::Result<()> {
    /// let tpm = Tpm::open()?;
    /// if let Some(user_data) = UserData::read_from_nv(&tpm)? {
    ///     println!("User data: {}", hex::encode(user_data.as_bytes()));
    /// }
    /// # Ok(())
    /// # }
    /// ```
    pub fn read_from_nv(tpm: &Tpm) -> io::Result<Option<Self>> {
        match tpm.find_nv_index(NV_INDEX_USER_DATA) {
            Ok(Some(_pub)) => {
                let raw = match tpm.read_nv_index(NV_INDEX_USER_DATA) {
                    Ok(b) => b,
                    Err(e) => {
                        return Err(io::Error::new(
                            e.kind(),
                            format!("failed to read user data NV index: {e}"),
                        ));
                    }
                };
                let len = raw.len();
                let mut data = Self::try_from(raw).map_err(|_| {
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!(
                            "user data NV index contains {len} bytes; expected at most 64 bytes"
                        ),
                    )
                })?;
                data.0.to_mut().resize(64, 0);
                Ok(Some(data))
            }
            Ok(None) => Ok(None),
            Err(e) => {
                if e.kind() == io::ErrorKind::NotFound {
                    Ok(None)
                } else {
                    Err(io::Error::new(
                        e.kind(),
                        format!("failed to query user data NV index: {e}"),
                    ))
                }
            }
        }
    }
}

/// Read owned user data from Azure's user-data NV index.
///
/// Equivalent to [`UserData::read_from_nv`]: successful reads retain trailing
/// zeroes and are normalized to 64 bytes. An absent index returns `None`;
/// oversized contents and TPM failures return errors.
///
/// # Migration
///
/// This function now returns [`UserData`] instead of `Vec<u8>` and no longer
/// trims trailing zeroes. Use [`UserData::as_bytes`] for a slice or
/// [`UserData::into_bytes`] for an owned vector. All-zero contents now return
/// 64 zero bytes rather than an empty vector.
pub fn get_user_data_nv(tpm: &Tpm) -> io::Result<Option<UserData<'static>>> {
    UserData::read_from_nv(tpm)
}

/// Get a CVM report + optional runtime claims with arbitrary user data (0..=64 bytes).
/// Input will be zero padded out to 64 bytes before staging into the NV index backing user data.
pub fn get_cvm_report(
    tpm: &Tpm,
    user_data: Option<&[u8]>,
) -> io::Result<(CvmAttestationReport, Option<RuntimeClaims>)> {
    let raw = get_cvm_report_raw(tpm, user_data)?;
    CvmAttestationReport::parse_with_runtime_claims(&raw)
}

/// Read the raw CVM report NV index with optional user data staging.
///
/// User data (0..=64 bytes) is zero-padded to 64 bytes before writing to the
/// NV index. Staging failures are returned as errors rather than ignored,
/// because a report read after a failed write would not bind the requested
/// user data. The raw report bytes are returned without parsing.
pub fn get_cvm_report_raw(tpm: &Tpm, user_data: Option<&[u8]>) -> io::Result<Vec<u8>> {
    let user_data = user_data.map(UserData::try_from).transpose()?;
    get_cvm_report_raw_checked(tpm, user_data)
}

/// Stage already-validated user data, if supplied, then read the raw CVM report.
pub(crate) fn get_cvm_report_raw_checked(
    tpm: &Tpm,
    user_data: Option<UserData<'_>>,
) -> io::Result<Vec<u8>> {
    if let Some(data) = user_data {
        let padded = data.to_nv_bytes();
        // Staging failure must be fatal: the caller's user_data reaches a
        // relying party only via the runtime claims that the platform derives
        // from this NV index, and report_data is a hash over those claims.
        // Continuing here would hand back a perfectly valid report whose
        // claims carry stale (or no) user data, so the caller would believe a
        // value was attested that never was.
        ensure_user_data_index_and_write(tpm, &padded).map_err(|e| {
            io::Error::new(
                e.kind(),
                format!("failed to stage user_data into NV index, so it cannot be bound to the report: {e}"),
            )
        })?;
    }

    tpm.read_nv_index(NV_INDEX_CVM_REPORT)
        .map_err(|e| io::Error::new(e.kind(), format!("failed to read CVM report NV index: {e}")))
}

/// Fetch the raw CVM attestation report and return (tee_report_bytes_trimmed, report_type).
/// The tee_report is sliced to the expected size for the detected report type; returns empty
/// Vec if type is Invalid or TVM (no TEE report).
pub fn get_tee_report_and_type(
    tpm: &Tpm,
    user_data: Option<&[u8]>,
) -> io::Result<(Vec<u8>, crate::report::CvmReportType)> {
    let raw = get_cvm_report_raw(tpm, user_data)?;
    let (rep, _claims) = CvmAttestationReport::parse_with_runtime_claims(&raw)?;
    use crate::report::{
        CvmReportType, SNP_VM_REPORT_SIZE, TDX_VM_REPORT_SIZE, VBS_VM_REPORT_SIZE,
    };
    let report_type = rep.runtime_claims_header.report_type;
    let expected = match report_type {
        CvmReportType::VbsVmReport => VBS_VM_REPORT_SIZE,
        CvmReportType::SnpVmReport => SNP_VM_REPORT_SIZE,
        CvmReportType::TdxVmReport => TDX_VM_REPORT_SIZE,
        CvmReportType::TvmReport | CvmReportType::Invalid => 0,
    };
    let mut out = Vec::new();
    if expected > 0 {
        out.extend_from_slice(&rep.tee_report[..expected.min(rep.tee_report.len())]);
    }
    Ok((out, report_type))
}

// ---------------------------------------------------------------------------
// Internal helpers
// ---------------------------------------------------------------------------

/// Trim trailing zero padding from a DER-encoded certificate.
///
/// Parses the outer SEQUENCE (0x30) tag and length to determine the actual
/// certificate size, then truncates any trailing padding. Returns the input
/// unchanged if it does not start with a valid SEQUENCE tag.
fn trim_der_certificate(full: Vec<u8>) -> Vec<u8> {
    if full.len() < 4 {
        return full;
    }
    if full[0] != 0x30 {
        return full;
    }

    let len_byte = full[1] as usize;
    let (content_len, header_len) = if len_byte & 0x80 == 0 {
        (len_byte, 2)
    } else {
        let n = len_byte & 0x7F;
        if n == 0 || n > 4 || 2 + n > full.len() {
            return full;
        }
        let mut l: usize = 0;
        for i in 0..n {
            l = (l << 8) | (full[2 + i] as usize);
        }
        (l, 2 + n)
    };

    let total = header_len + content_len;
    if total <= full.len() {
        full[..total].to_vec()
    } else {
        full
    }
}

fn define_user_data_index(tpm: &Tpm) -> io::Result<()> {
    let attr_bits = TpmaNvBits::new()
        .with_nv_ownerwrite(true)
        .with_nv_authwrite(true)
        .with_nv_ownerread(true)
        .with_nv_authread(true);
    let attrs: u32 = attr_bits.into();
    let public = NvPublic {
        nv_index: NV_INDEX_USER_DATA,
        name_alg: ALG_SHA256,
        attributes: attrs,
        auth_policy: Vec::new(),
        data_size: 64,
    };
    tracing::trace!(target: "guest_attest", nv_index = format_args!("0x{NV_INDEX_USER_DATA:08x}"), attrs = format_args!("0x{attrs:08x}"), "Defining user-data NV index");
    if let Err(e) = tpm.nv_define_space(public, &[]) {
        tracing::trace!(target: "guest_attest", error = %e, "Define attempt error");
        return Err(e);
    }

    Ok(())
}

fn ensure_user_data_index_and_write(tpm: &Tpm, user_data: &[u8; 64]) -> io::Result<()> {
    match tpm.find_nv_index(NV_INDEX_USER_DATA) {
        Ok(Some(_)) => {}
        Ok(None) => define_user_data_index(tpm)?,
        Err(e) => {
            tracing::debug!(target: "guest_attest", error = %e, "Failed to find user-data NV index; will attempt define");
            define_user_data_index(tpm)?;
        }
    }

    tpm.write_nv_index(NV_INDEX_USER_DATA, user_data)?;

    Ok(())
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(all(test, vtpm_tests))]
pub(crate) static USER_DATA_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;
    use std::io;
    use std::sync::{Arc, Mutex};

    use crate::client::{AttestationClient, CvmEvidenceOptions};
    use crate::error::SdkError;
    use crate::tpm::UserData;

    struct ScriptedUserDataTpm {
        commands: Arc<Mutex<Vec<Vec<u8>>>>,
        responses: Mutex<VecDeque<io::Result<Vec<u8>>>>,
    }

    impl azure_tpm::RawTpm for ScriptedUserDataTpm {
        fn transmit_raw(&self, command: &[u8]) -> io::Result<Vec<u8>> {
            self.commands.lock().unwrap().push(command.to_vec());
            self.responses
                .lock()
                .unwrap()
                .pop_front()
                .expect("unexpected TPM command")
        }
    }

    fn user_data_public_response(data_size: u16) -> Vec<u8> {
        use azure_tpm::types::TpmMarshal;

        let public = super::NvPublic {
            nv_index: super::NV_INDEX_USER_DATA,
            name_alg: super::ALG_SHA256,
            attributes: 0,
            auth_policy: Vec::new(),
            data_size,
        };
        let mut response = vec![0x80, 0x01, 0, 0, 0, 28, 0, 0, 0, 0];
        public.marshal(&mut response);
        response.extend_from_slice(&[0, 0]);
        response
    }

    fn user_data_read_responses(data: &[u8]) -> VecDeque<io::Result<Vec<u8>>> {
        let data_size = u16::try_from(data.len()).unwrap();
        let public = user_data_public_response(data_size);
        let mut responses = VecDeque::from([Ok(public.clone()), Ok(public)]);
        if !data.is_empty() {
            let mut response = vec![0x80, 0x02];
            response.extend_from_slice(&u32::try_from(21 + data.len()).unwrap().to_be_bytes());
            response.extend_from_slice(&[0; 4]);
            response.extend_from_slice(&u32::from(2 + data_size).to_be_bytes());
            response.extend_from_slice(&data_size.to_be_bytes());
            response.extend_from_slice(data);
            response.extend_from_slice(&[0; 5]);
            responses.push_back(Ok(response));
        }
        responses
    }

    #[test]
    fn user_data_readback_preserves_and_normalizes_padding() {
        for stored in [vec![], vec![0; 64], vec![0, 0x42, 0, 0], vec![0xAB; 64]] {
            let mut expected = stored.clone();
            expected.resize(64, 0);
            for use_associated_function in [false, true] {
                let tpm = azure_tpm::Tpm::from_raw_reference(Box::new(ScriptedUserDataTpm {
                    commands: Arc::default(),
                    responses: Mutex::new(user_data_read_responses(&stored)),
                }));
                let readback: Option<UserData<'static>> = if use_associated_function {
                    UserData::read_from_nv(&tpm).unwrap()
                } else {
                    super::get_user_data_nv(&tpm).unwrap()
                };
                drop(tpm);
                let readback = readback.unwrap();
                assert_eq!(readback.as_bytes(), expected);
                assert_eq!(readback.into_bytes(), expected);
            }
        }
    }

    #[test]
    fn user_data_readback_rejects_oversized_contents() {
        for use_associated_function in [false, true] {
            let tpm = azure_tpm::Tpm::from_raw_reference(Box::new(ScriptedUserDataTpm {
                commands: Arc::default(),
                responses: Mutex::new(user_data_read_responses(&[0xCD; 65])),
            }));
            let error = if use_associated_function {
                UserData::read_from_nv(&tpm).unwrap_err()
            } else {
                super::get_user_data_nv(&tpm).unwrap_err()
            };
            assert_eq!(error.kind(), io::ErrorKind::InvalidData);
            assert_eq!(
                error.to_string(),
                "user data NV index contains 65 bytes; expected at most 64 bytes"
            );
        }
    }

    #[test]
    fn user_data_readback_distinguishes_absent_index() {
        for use_associated_function in [false, true] {
            let commands = Arc::new(Mutex::new(Vec::new()));
            let tpm = azure_tpm::Tpm::from_raw_reference(Box::new(ScriptedUserDataTpm {
                commands: Arc::clone(&commands),
                responses: Mutex::new(VecDeque::from([Ok(vec![
                    0x80, 0x01, 0, 0, 0, 10, 0, 0, 0x01, 0x8B,
                ])])),
            }));
            if use_associated_function {
                assert!(UserData::read_from_nv(&tpm).unwrap().is_none());
            } else {
                assert!(super::get_user_data_nv(&tpm).unwrap().is_none());
            }
            assert_eq!(commands.lock().unwrap().len(), 1);
        }
    }

    #[test]
    fn user_data_readback_preserves_query_and_read_errors() {
        for (successful_commands, context) in [
            (0, "failed to query user data NV index: access denied"),
            (1, "failed to read user data NV index: access denied"),
            (2, "failed to read user data NV index: access denied"),
        ] {
            for use_associated_function in [false, true] {
                let mut responses = VecDeque::new();
                for _ in 0..successful_commands {
                    responses.push_back(Ok(user_data_public_response(64)));
                }
                responses.push_back(Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "access denied",
                )));
                let commands = Arc::new(Mutex::new(Vec::new()));
                let tpm = azure_tpm::Tpm::from_raw_reference(Box::new(ScriptedUserDataTpm {
                    commands: Arc::clone(&commands),
                    responses: Mutex::new(responses),
                }));
                let error = if use_associated_function {
                    UserData::read_from_nv(&tpm).unwrap_err()
                } else {
                    super::get_user_data_nv(&tpm).unwrap_err()
                };
                assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
                assert_eq!(error.to_string(), context);
                assert_eq!(commands.lock().unwrap().len(), successful_commands + 1);
            }
        }
    }

    #[test]
    fn oversized_user_data_reaches_no_tpm_command() {
        let tpm = azure_tpm::Tpm::from_raw_reference(Box::new(ScriptedUserDataTpm {
            commands: Arc::default(),
            responses: Mutex::default(),
        }));
        let data = [0xAA; 65];
        let error = super::get_cvm_report_raw(&tpm, Some(&data)).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        assert_eq!(error.to_string(), "user_data length 65 exceeds 64 bytes");

        let client = AttestationClient::from_tpm(tpm);
        let error = client
            .get_cvm_evidence(Some(&CvmEvidenceOptions {
                user_data: Some(data.to_vec()),
                ..Default::default()
            }))
            .unwrap_err();
        assert!(matches!(
            error,
            SdkError::Parse(message) if message == "user_data length 65 exceeds 64 bytes"
        ));
    }

    #[test]
    fn optional_user_data_is_staged_before_report_read() {
        for data in [
            None,
            Some(vec![]),
            Some(vec![0, 0x42, 0, 0]),
            Some(vec![0xAB; 64]),
        ] {
            for use_client in [false, true] {
                let commands = Arc::new(Mutex::new(Vec::new()));
                let mut responses = VecDeque::new();
                if data.is_some() {
                    responses.extend([
                        Ok(user_data_public_response(64)),
                        Ok(user_data_public_response(64)),
                        Ok(vec![0x80, 0x02, 0, 0, 0, 14, 0, 0, 0, 0, 0, 0, 0, 0]),
                    ]);
                }
                responses.push_back(Err(io::Error::new(io::ErrorKind::NotFound, "no report")));
                let tpm = azure_tpm::Tpm::from_raw_reference(Box::new(ScriptedUserDataTpm {
                    commands: Arc::clone(&commands),
                    responses: Mutex::new(responses),
                }));
                let error = if use_client {
                    let client = AttestationClient::from_tpm(tpm);
                    let error = client
                        .get_cvm_evidence(Some(&CvmEvidenceOptions {
                            user_data: data.clone(),
                            ..Default::default()
                        }))
                        .unwrap_err();
                    match error {
                        SdkError::Io(error) => error,
                        other => panic!("expected report I/O error, got {other}"),
                    }
                } else {
                    super::get_cvm_report_raw(&tpm, data.as_deref()).unwrap_err()
                };
                assert_eq!(error.kind(), io::ErrorKind::NotFound);
                assert_eq!(
                    error.to_string(),
                    "failed to read CVM report NV index: no report"
                );

                let commands = commands.lock().unwrap();
                let report_command = commands.last().unwrap();
                assert_eq!(&report_command[6..10], &0x169u32.to_be_bytes());
                assert_eq!(
                    &report_command[10..14],
                    &super::NV_INDEX_CVM_REPORT.to_be_bytes()
                );
                if let Some(data) = &data {
                    assert_eq!(commands.len(), 4);
                    let write = &commands[2];
                    assert_eq!(&write[6..10], &0x137u32.to_be_bytes());
                    assert_eq!(&write[14..18], &super::NV_INDEX_USER_DATA.to_be_bytes());
                    let mut expected = vec![0, 64];
                    expected.extend_from_slice(data);
                    expected.resize(66, 0);
                    expected.extend_from_slice(&[0, 0]);
                    assert!(write.ends_with(&expected), "incorrect staged bytes");
                } else {
                    assert_eq!(commands.len(), 1, "absent data must not be staged");
                }
            }
        }
    }

    #[test]
    fn user_data_write_failure_prevents_report_read() {
        let commands = Arc::new(Mutex::new(Vec::new()));
        let tpm = azure_tpm::Tpm::from_raw_reference(Box::new(ScriptedUserDataTpm {
            commands: Arc::clone(&commands),
            responses: Mutex::new(VecDeque::from([
                Ok(user_data_public_response(64)),
                Ok(user_data_public_response(64)),
                Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "write denied",
                )),
            ])),
        }));
        let error = super::get_cvm_report_raw(&tpm, Some(&[])).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
        assert_eq!(
            error.to_string(),
            "failed to stage user_data into NV index, so it cannot be bound to the report: write denied"
        );
        assert_eq!(commands.lock().unwrap().len(), 3);
    }

    struct FailingUserDataTpm;

    impl azure_tpm::RawTpm for FailingUserDataTpm {
        fn transmit_raw(&self, _command: &[u8]) -> io::Result<Vec<u8>> {
            Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "injected TPM failure",
            ))
        }
    }

    #[test]
    fn requested_user_data_staging_failure_is_fatal() {
        use crate::client::{AttestOptions, AttestationClient, PlatformAttestOptions, Provider};
        let tpm = azure_tpm::Tpm::from_raw_reference(Box::new(FailingUserDataTpm));
        let error = super::get_cvm_report_raw(&tpm, Some(b"challenge")).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
        assert!(error.to_string().contains("failed to stage user_data"));
        assert!(error.to_string().contains("injected TPM failure"));
        let client = AttestationClient::from_tpm(tpm);
        for data in [
            vec![],
            b"challenge".to_vec(),
            vec![0xAA; 64],
            vec![0xBB; 65],
        ] {
            let guest_options = AttestOptions {
                user_data: Some(data.clone()),
                ..Default::default()
            };
            let platform_options = PlatformAttestOptions {
                user_data: Some(data.clone()),
            };
            for result in [
                client.attest_guest(Provider::Loopback, Some(&guest_options)),
                client.attest_platform(Provider::Loopback, Some(&platform_options)),
                client.attest_guest_with_user_data(Provider::Loopback, None, &data),
                client.attest_platform_with_user_data(Provider::Loopback, &data),
            ] {
                let error = result.expect_err("requested data must not be ignored");
                let expected = if data.len() > 64 {
                    "exceeds 64 bytes"
                } else {
                    "failed to stage user_data"
                };
                assert!(error.to_string().contains(expected), "{error}");
            }
        }
    }

    #[cfg(vtpm_tests)]
    use super::ensure_user_data_index_and_write;
    #[cfg(vtpm_tests)]
    use crate::tpm::attestation::ensure_persistent_ak;
    #[cfg(vtpm_tests)]
    use crate::tpm::attestation::get_ak_pub;
    #[cfg(vtpm_tests)]
    use crate::tpm::attestation::get_pcr_quote;
    #[cfg(vtpm_tests)]
    use crate::tpm::commands::TpmCommandExt;
    #[cfg(vtpm_tests)]
    use azure_tpm_testkit::reference_tpm;

    #[cfg(vtpm_tests)]
    #[test]
    fn vtpm_user_data_index_write_and_read() {
        let _guard = super::USER_DATA_TEST_LOCK
            .lock()
            .expect("user-data test lock");
        let tpm = reference_tpm().expect("failed to open reference TPM");
        let raw = b"hello";
        let padded = UserData::try_from(raw.as_slice()).unwrap().to_nv_bytes();
        if let Err(e) = ensure_user_data_index_and_write(&tpm, &padded) {
            tracing::debug!(target: "guest_attest", error = %e, "Skipping user data write test (shared TPM contention)");
            return;
        }
        match tpm.read_nv_index(super::NV_INDEX_USER_DATA) {
            Ok(nv) => {
                assert_eq!(nv.len(), 64, "NV user data index size mismatch");
                assert_eq!(&nv[..raw.len()], raw, "NV user data prefix mismatch");
                assert!(
                    nv[raw.len()..].iter().all(|&b| b == 0),
                    "NV user data tail not zero padded",
                );
            }
            Err(e) => {
                tracing::debug!(target: "guest_attest", error = %e, "NV read after write failed; checking public area");
                let pub_info = tpm
                    .nv_read_public(super::NV_INDEX_USER_DATA)
                    .expect("NV index should exist after define+write");
                assert_eq!(
                    pub_info.data_size, 64,
                    "NV user data size mismatch in public area"
                );
            }
        }
    }

    #[cfg(vtpm_tests)]
    #[test]
    fn vtpm_requested_user_data_is_staged_before_report_read() {
        let _guard = super::USER_DATA_TEST_LOCK
            .lock()
            .expect("user-data test lock");
        let tpm = reference_tpm().expect("reference TPM");
        for data in [vec![0xAA; 64], b"challenge".to_vec(), vec![]] {
            super::get_cvm_report_raw(&tpm, Some(&data))
                .expect_err("reference TPM has no CVM report");
            assert_eq!(
                tpm.read_nv_index(super::NV_INDEX_USER_DATA)
                    .expect("read staged data"),
                UserData::try_from(data.as_slice()).unwrap().to_nv_bytes(),
            );
            assert_eq!(
                UserData::read_from_nv(&tpm)
                    .expect("read typed user data")
                    .expect("staged index exists")
                    .as_bytes(),
                UserData::try_from(data.as_slice()).unwrap().to_nv_bytes(),
            );
        }
        super::get_cvm_report_raw(&tpm, Some(&[0xFF; 65])).expect_err("reject oversized data");
        assert_eq!(
            tpm.read_nv_index(super::NV_INDEX_USER_DATA)
                .expect("read unchanged data"),
            vec![0; 64],
        );
    }

    #[test]
    fn user_data_empty() {
        let out = UserData::try_from([].as_slice()).unwrap().to_nv_bytes();
        assert_eq!(out, [0u8; 64]);
    }

    #[test]
    fn user_data_ownership_conversions_preserve_input() {
        let owned = {
            let input = vec![0, 0x42, 0, 0];
            let borrowed = UserData::try_from(input.as_slice()).unwrap();
            assert_eq!(borrowed.as_bytes().as_ptr(), input.as_ptr());
            borrowed.into_owned()
        };
        assert_eq!(owned.as_bytes(), &[0, 0x42, 0, 0]);

        let input = vec![0, 0x42, 0, 0];
        let original_buffer = input.as_ptr();
        let owned = UserData::try_from(input).unwrap();
        assert_eq!(owned.as_bytes().as_ptr(), original_buffer);
        assert_eq!(owned.into_owned().into_bytes(), vec![0, 0x42, 0, 0]);
    }

    #[test]
    fn user_data_preserves_embedded_and_trailing_zeroes() {
        let input = [0, 0x42, 0, 0xFF, 0];
        let out = UserData::try_from(input.as_slice()).unwrap().to_nv_bytes();
        assert_eq!(&out[..input.len()], &input);
        assert!(out[input.len()..].iter().all(|&b| b == 0));
    }

    #[test]
    fn user_data_exact_64() {
        let input = [0xAB; 64];
        let out = UserData::try_from(input.as_slice()).unwrap().to_nv_bytes();
        assert_eq!(out, input);
    }

    #[test]
    fn user_data_from_array_preserves_all_bytes() {
        let mut input = [0xAB; 64];
        input[0] = 0;
        input[63] = 0;
        let data: UserData<'static> = UserData::from(input);
        assert_eq!(data.as_bytes(), input.as_slice());
        assert_eq!(data.to_nv_bytes(), input);
    }

    #[test]
    fn user_data_over_64_is_rejected() {
        for len in [65, 100] {
            let input = vec![0xFF; len];
            for error in [
                UserData::try_from(input.as_slice()).unwrap_err(),
                UserData::try_from(input.clone()).unwrap_err(),
            ] {
                assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
                assert_eq!(
                    error.to_string(),
                    format!("user_data length {len} exceeds 64 bytes")
                );
            }
        }
    }

    #[test]
    fn user_data_single_byte() {
        let out = UserData::try_from([0x42].as_slice()).unwrap().to_nv_bytes();
        assert_eq!(out[0], 0x42);
        assert!(out[1..].iter().all(|&b| b == 0));
    }

    #[test]
    fn vtpm_quote_signature_verifies() {
        #[cfg(vtpm_tests)]
        {
            use crate::tpm::types::{Tpm2bPublic, TpmUnmarshal};
            use azure_tpm_testkit::reference_tpm;
            use num_bigint::BigUint;
            use sha2::{Digest, Sha256};

            let tpm = reference_tpm().expect("open reference TPM");
            if let Err(e) = ensure_persistent_ak(&tpm) {
                tracing::debug!(target: "guest_attest", error = %e, "Skipping vtpm_quote_signature_verifies (shared TPM contention)");
                return;
            }
            let ak_pub_blob = match get_ak_pub(&tpm) {
                Ok(b) => b,
                Err(e) => {
                    tracing::debug!(target: "guest_attest", error = %e, "Skipping vtpm_quote_signature_verifies (shared TPM contention)");
                    return;
                }
            };
            let mut cur = 0usize;
            let ak_pub = Tpm2bPublic::unmarshal(&ak_pub_blob, &mut cur).expect("parse ak public");
            assert!(
                !ak_pub.inner.unique.0.is_empty(),
                "AK public unique modulus unexpectedly empty"
            );

            let (attest, sig_blob) = match get_pcr_quote(&tpm, &[0]) {
                Ok(v) => v,
                Err(e) => {
                    tracing::debug!(target: "guest_attest", error = %e, "Skipping vtpm_quote_signature_verifies (quote failed under contention)");
                    return;
                }
            };
            assert!(!attest.is_empty(), "attestation blob empty");
            assert!(!sig_blob.is_empty(), "signature blob empty");

            let modulus_bytes = &ak_pub.inner.unique.0;
            let modulus = BigUint::from_bytes_be(modulus_bytes);
            let exponent_u32 = if ak_pub.inner.exponent == 0 {
                65537
            } else {
                ak_pub.inner.exponent
            };
            let exponent = BigUint::from(exponent_u32);
            let s = BigUint::from_bytes_be(&sig_blob);
            let m = s.modpow(&exponent, &modulus);
            let mut em = m.to_bytes_be();
            let k = modulus_bytes.len();
            if em.len() < k {
                let mut pad = vec![0u8; k - em.len()];
                pad.extend_from_slice(&em);
                em = pad;
            }
            assert_eq!(em.len(), k, "EM length != modulus length");

            const DER_PREFIX: &[u8] =
                b"\x30\x31\x30\x0d\x06\x09\x60\x86\x48\x01\x65\x03\x04\x02\x01\x05\x00\x04\x20";
            let digest = Sha256::digest(&attest);
            let t_len = 3 + DER_PREFIX.len() + digest.len();
            assert!(
                k > t_len,
                "modulus too small for PKCS#1 padding (k={}, t_len={})",
                k,
                t_len
            );
            let ps_len = k - t_len;
            assert!(
                ps_len >= 8,
                "PKCS#1 v1.5 requires PS length >= 8 (got {})",
                ps_len
            );
            let mut expected = Vec::with_capacity(k);
            expected.push(0x00);
            expected.push(0x01);
            expected.extend(std::iter::repeat_n(0xFF, ps_len));
            expected.push(0x00);
            expected.extend_from_slice(DER_PREFIX);
            expected.extend_from_slice(&digest);

            assert_eq!(
                em, expected,
                "RSASSA PKCS#1 v1.5 block mismatch (signature invalid)"
            );
        }
    }

    #[test]
    fn vtpm_get_quote() {
        #[cfg(vtpm_tests)]
        {
            use crate::tpm::attestation::{ensure_persistent_ak, get_pcr_quote};
            use azure_tpm_testkit::reference_tpm;

            let tpm = match reference_tpm() {
                Ok(t) => t,
                Err(_) => return,
            };

            if let Err(e) = ensure_persistent_ak(&tpm) {
                tracing::debug!(target: "guest_attest", error = %e, "[vtpm-test] skipping: ensure_persistent_ak failed");
                return;
            }

            match get_pcr_quote(&tpm, &[0]) {
                Ok(_) => {}
                Err(e) => {
                    tracing::debug!(target: "guest_attest", error = %e, "[vtpm-test] get_pcr_quote failed (shared TPM contention, skipping)");
                }
            }
        }
    }

    #[test]
    fn vtpm_ephemeral_key_multiple_pcrs_policy_non_empty() {
        #[cfg(vtpm_tests)]
        {
            use crate::tpm::attestation::{ensure_persistent_ak, get_ephemeral_key};
            use crate::tpm::types::{Tpm2bPublic, TpmUnmarshal};
            use azure_tpm_testkit::reference_tpm;
            let tpm = match reference_tpm() {
                Ok(t) => t,
                Err(_) => return,
            };
            if let Err(e) = ensure_persistent_ak(&tpm) {
                tracing::debug!(target: "guest_attest", error = %e, "[vtpm-test] skipping: ensure_persistent_ak failed");
                return;
            }
            let ek = match get_ephemeral_key(&tpm, &[0, 1, 2]) {
                Ok(v) => v,
                Err(_) => return,
            };
            let mut cur = 0usize;
            let parsed = Tpm2bPublic::unmarshal(&ek.public, &mut cur).expect("parse pub");
            if parsed.inner.auth_policy.0.is_empty() {
                panic!("Expected non-empty policy for multi-PCR bound key");
            }
            assert_eq!(
                parsed.inner.auth_policy.0.len(),
                32,
                "Policy digest must be 32 bytes"
            );
        }
    }

    #[test]
    fn vtpm_ephemeral_rsa_decrypt_roundtrip() {
        #[cfg(vtpm_tests)]
        {
            use crate::tpm::attestation::get_ephemeral_key;
            use crate::tpm::commands::TpmCommandExt;
            use crate::tpm::types::{Tpm2bPublic, TpmUnmarshal, TpmtRsaDecryptScheme};
            use azure_tpm_testkit::reference_tpm;
            use num_bigint::BigUint;
            use rand::{RngCore, SeedableRng, rngs::StdRng};

            let tpm = match reference_tpm() {
                Ok(t) => t,
                Err(_) => return,
            };
            let ek = match get_ephemeral_key(&tpm, &[]) {
                Ok(v) => v,
                Err(_) => return,
            };
            let handle = ek.handle;
            let mut cur = 0usize;
            let parsed = Tpm2bPublic::unmarshal(&ek.public, &mut cur).expect("parse pub");
            let modulus_be = &parsed.inner.unique.0;
            if modulus_be.len() != 256 {
                return;
            }
            let n = BigUint::from_bytes_be(modulus_be);
            let e_u32 = if parsed.inner.exponent == 0 {
                65537
            } else {
                parsed.inner.exponent
            };
            let e = BigUint::from(e_u32);
            let k = modulus_be.len();
            let message = b"rsa decrypt sample";
            let ps_len = k - 3 - message.len();
            if ps_len < 8 {
                return;
            }
            let mut rng = StdRng::seed_from_u64(0xA1B2C3D4);
            let mut ps = vec![0u8; ps_len];
            for b in ps.iter_mut() {
                let mut v = 0u8;
                while v == 0 {
                    v = (rng.next_u32() & 0xFF) as u8;
                }
                *b = v;
            }
            let mut em = Vec::with_capacity(k);
            em.push(0x00);
            em.push(0x02);
            em.extend_from_slice(&ps);
            em.push(0x00);
            em.extend_from_slice(message);
            let m = BigUint::from_bytes_be(&em);
            let c = m.modpow(&e, &n);
            let mut ciphertext = c.to_bytes_be();
            if ciphertext.len() < k {
                let mut pad = vec![0u8; k - ciphertext.len()];
                pad.extend_from_slice(&ciphertext);
                ciphertext = pad;
            }
            let decrypted = match tpm.rsa_decrypt(
                handle,
                &[],
                &ciphertext,
                TpmtRsaDecryptScheme::Rsaes,
            ) {
                Ok(d) => d,
                Err(e) => {
                    tracing::debug!(target: "guest_attest", error = %e, "Skipping RSA decrypt test (shared TPM contention)");
                    return;
                }
            };
            if decrypted.ends_with(message) {
                assert!(decrypted.len() <= message.len() + k);
            } else {
                panic!("decrypted output mismatch");
            }
        }
    }

    #[test]
    fn vtpm_ephemeral_rsa_decrypt_roundtrip_policy() {
        #[cfg(vtpm_tests)]
        {
            use crate::tpm::attestation::get_ephemeral_key;
            use crate::tpm::commands::TpmCommandExt;
            use crate::tpm::types::{Tpm2bPublic, TpmUnmarshal, TpmtRsaDecryptScheme};
            use azure_tpm_testkit::reference_tpm;
            use num_bigint::BigUint;
            use rand::{RngCore, SeedableRng, rngs::StdRng};

            let tpm = match reference_tpm() {
                Ok(t) => t,
                Err(_) => return,
            };
            let ek = match get_ephemeral_key(&tpm, &[0]) {
                Ok(v) => v,
                Err(_) => return,
            };
            let handle = ek.handle;
            let mut cur = 0usize;
            let parsed = Tpm2bPublic::unmarshal(&ek.public, &mut cur).expect("parse pub");
            if parsed.inner.unique.0.len() != 256 {
                return;
            }
            if parsed.inner.auth_policy.0.is_empty() {
                return;
            }
            let modulus_be = &parsed.inner.unique.0;
            let n = BigUint::from_bytes_be(modulus_be);
            let e_u32 = if parsed.inner.exponent == 0 {
                65537
            } else {
                parsed.inner.exponent
            };
            let e = BigUint::from(e_u32);
            let k = modulus_be.len();
            let message = b"policy decrypt sample";
            let ps_len = k - 3 - message.len();
            if ps_len < 8 {
                return;
            }
            let mut rng = StdRng::seed_from_u64(0x1234_5678_9abc_def0);
            let mut ps = vec![0u8; ps_len];
            for b in ps.iter_mut() {
                let mut v = 0u8;
                while v == 0 {
                    v = (rng.next_u32() & 0xFF) as u8;
                }
                *b = v;
            }
            let mut em = Vec::with_capacity(k);
            em.push(0x00);
            em.push(0x02);
            em.extend_from_slice(&ps);
            em.push(0x00);
            em.extend_from_slice(message);
            let m = BigUint::from_bytes_be(&em);
            let c = m.modpow(&e, &n);
            let mut ciphertext = c.to_bytes_be();
            if ciphertext.len() < k {
                let mut pad = vec![0u8; k - ciphertext.len()];
                pad.extend_from_slice(&ciphertext);
                ciphertext = pad;
            }
            let decrypted =
                match tpm.rsa_decrypt(handle, &[0], &ciphertext, TpmtRsaDecryptScheme::Rsaes) {
                    Ok(v) => v,
                    Err(_) => return,
                };
            assert!(
                decrypted.ends_with(message),
                "policy decrypt output mismatch"
            );
        }
    }

    // ── trim_der_certificate pure-logic tests ──────────────────────────

    use super::trim_der_certificate;

    #[test]
    fn trim_der_empty_input() {
        assert_eq!(trim_der_certificate(vec![]), Vec::<u8>::new());
    }

    #[test]
    fn trim_der_short_input_under_4_bytes() {
        assert_eq!(trim_der_certificate(vec![0x30]), vec![0x30]);
        assert_eq!(trim_der_certificate(vec![0x30, 0x03]), vec![0x30, 0x03]);
        assert_eq!(
            trim_der_certificate(vec![0x30, 0x03, 0xAA]),
            vec![0x30, 0x03, 0xAA]
        );
    }

    #[test]
    fn trim_der_non_sequence_tag() {
        let input = vec![0x04, 0x02, 0xAA, 0xBB, 0x00, 0x00];
        assert_eq!(trim_der_certificate(input.clone()), input);
    }

    #[test]
    fn trim_der_short_form_no_padding() {
        let input = vec![0x30, 0x04, 0x01, 0x02, 0x03, 0x04];
        assert_eq!(trim_der_certificate(input.clone()), input);
    }

    #[test]
    fn trim_der_short_form_with_trailing_zeros() {
        let mut input = vec![0x30, 0x04, 0x01, 0x02, 0x03, 0x04];
        let expected = input.clone();
        input.extend_from_slice(&[0x00; 10]);
        assert_eq!(trim_der_certificate(input), expected);
    }

    #[test]
    fn trim_der_short_form_content_length_exceeds_buffer() {
        let input = vec![0x30, 120, 0x01, 0x02, 0x03, 0x04];
        assert_eq!(trim_der_certificate(input.clone()), input);
    }

    #[test]
    fn trim_der_long_form_1_length_byte() {
        let mut input = vec![0x30, 0x81, 0x05];
        input.extend_from_slice(&[0xAA; 5]);
        let expected = input.clone();
        input.extend_from_slice(&[0x00; 20]);
        assert_eq!(trim_der_certificate(input), expected);
    }

    #[test]
    fn trim_der_long_form_2_length_bytes() {
        let mut input = vec![0x30, 0x82, 0x01, 0x00];
        input.extend_from_slice(&[0xBB; 256]);
        let expected = input.clone();
        input.extend_from_slice(&[0x00; 50]);
        assert_eq!(trim_der_certificate(input), expected);
    }

    #[test]
    fn trim_der_long_form_3_length_bytes() {
        let mut input = vec![0x30, 0x83, 0x00, 0x00, 0x03];
        input.extend_from_slice(&[0xCC; 3]);
        let expected = input.clone();
        input.extend_from_slice(&[0x00; 5]);
        assert_eq!(trim_der_certificate(input), expected);
    }

    #[test]
    fn trim_der_long_form_4_length_bytes() {
        let mut input = vec![0x30, 0x84, 0x00, 0x00, 0x00, 0x02];
        input.extend_from_slice(&[0xDD; 2]);
        let expected = input.clone();
        input.extend_from_slice(&[0x00; 8]);
        assert_eq!(trim_der_certificate(input), expected);
    }

    #[test]
    fn trim_der_long_form_n_zero_bail() {
        let input = vec![0x30, 0x80, 0x01, 0x02, 0x03, 0x04];
        assert_eq!(trim_der_certificate(input.clone()), input);
    }

    #[test]
    fn trim_der_long_form_n_exceeds_4_bail() {
        let input = vec![0x30, 0x85, 0x00, 0x00, 0x00, 0x00, 0x01, 0x02];
        assert_eq!(trim_der_certificate(input.clone()), input);
    }

    #[test]
    fn trim_der_long_form_n_exceeds_buffer_bail() {
        let input = vec![0x30, 0x82, 0x01];
        assert_eq!(trim_der_certificate(input.clone()), input);
    }

    #[test]
    fn trim_der_long_form_content_exceeds_buffer() {
        let input = vec![0x30, 0x81, 200, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07];
        assert_eq!(trim_der_certificate(input.clone()), input);
    }
}
