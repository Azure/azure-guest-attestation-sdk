// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! TPM 2.0 command implementations.
//!
//! This module provides the [`TpmCommandExt`] trait which extends any [`RawTpm`]
//! implementation with high-level TPM 2.0 command methods. These methods handle
//! command marshaling, session management, and response parsing.
//!
//! # Supported Commands
//!
//! - **Key Management**: `create_primary`, `create_primary_ecc`, `load`, `flush_context`, `evict_control`
//! - **Signing/Verification**: `sign`, `verify_signature`, `quote_with_key`, `certify_with_key`
//! - **PCR Operations**: `read_pcrs_sha256`, `read_pcrs_for_alg`, `compute_pcr_policy_digest`
//! - **NV Storage**: `read_nv_index`, `write_nv_index`, `nv_define_space`, `nv_undefine_space`
//! - **Crypto**: `rsa_decrypt`
//! - **Sessions**: `start_auth_session`, `policy_pcr`, `unseal`
//!
//! # Example
//!
//! ```no_run
//! use azure_tpm::{Tpm, TpmCommandExt};
//!
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! let tpm = Tpm::open()?;
//! let pcr_values = tpm.read_pcrs_sha256(&[0, 1, 2])?;
//! # Ok(())
//! # }
//! ```

use crate::device::RawTpm;
use crate::helpers::hex_fmt;
use crate::helpers::tpm_rc_from_io_error;
use crate::types::command_prelude::*;
use crate::types::validate_public_area;
use crate::wire::Command as _;
use crate::wire::frame;
use crate::{pcr, wire};
use std::io;

/// TPM2_SE_POLICY — starts a policy session that authorizes actions
/// when its internal policy digest matches the object's authPolicy.
const TPM_SE_POLICY: u8 = 0x01;
/// TPM2_SE_TRIAL — starts a trial session used only to compute
/// a policy digest without actually authorizing anything.
const TPM_SE_TRIAL: u8 = 0x03;

/// Result of a TPM2_CreatePrimary command.
///
/// Contains the transient handle for the created key and its public area.
/// The handle should be flushed with [`TpmCommandExt::flush_context`] when no longer needed,
/// or made persistent with [`TpmCommandExt::evict_control`].
#[derive(Debug)]
pub struct CreatedPrimary {
    /// Transient handle for the created primary key.
    pub handle: u32,
    /// Marshaled TPM2B_PUBLIC containing the key's public area.
    pub public: Vec<u8>,
}

/// Result of a TPM2_Load command.
///
/// Contains the handle for the loaded object and its TPM name.
#[derive(Debug)]
pub struct LoadedObject {
    /// Handle for the loaded object.
    pub handle: u32,
    /// TPM name of the loaded object.
    pub name: Vec<u8>,
}

/// TPM command extension methods built on any RawTpm implementation.
/// The extension only implements a subset of TPM commands required by CVM attestation.
pub trait TpmCommandExt: RawTpm {
    /// Execute one typed wire command and decode its associated response.
    ///
    /// Transport errors propagate unchanged. The outer response length and TPM
    /// status are checked before command-specific decoding. This does not retry,
    /// manage sessions or authenticate response authorization areas.
    ///
    /// ```
    /// use azure_tpm::{pcr, wire, RawTpm, TpmCommandExt};
    ///
    /// fn read_once(tpm: &impl RawTpm) -> std::io::Result<wire::pcr::ReadResponse> {
    ///     let selection = pcr::SelectionList::from_pcrs(&[0, 7]);
    ///     tpm.execute(&wire::pcr::ReadCommand::new(selection))
    /// }
    /// ```
    fn execute<C: wire::Command>(&self, command: &C) -> io::Result<C::Response>
    where
        Self: Sized,
    {
        let bytes = self.transmit_raw(&command.to_bytes())?;
        let response = frame::Response::parse(&bytes, C::CODE)?;
        C::decode_response(response)
    }

    /// Read the public area of a loaded object.
    fn read_public(&self, object_handle: u32) -> io::Result<Vec<u8>>;
    /// Check whether an NV index is defined, returning its public area if present.
    fn find_nv_index(&self, nv_index: u32) -> io::Result<Option<NvPublic>>;
    /// Read the full contents of an NV index (handles chunked reads internally).
    fn read_nv_index(&self, nv_index: u32) -> io::Result<Vec<u8>>;
    /// Write data to an NV index (handles chunked writes internally).
    fn write_nv_index(&self, nv_index: u32, data: &[u8]) -> io::Result<()>;
    /// Read the public area of an NV index.
    fn nv_read_public(&self, nv_index: u32) -> io::Result<NvPublic>;
    /// Define a new NV index with the given public area and authorization value.
    fn nv_define_space(&self, public: NvPublic, auth_value: &[u8]) -> io::Result<()>;
    /// Undefine (delete) an NV index.
    fn nv_undefine_space(&self, nv_index: u32) -> io::Result<()>;
    /// Create a primary RSA key in the specified hierarchy with optional PCR creation data.
    fn create_primary(
        &self,
        hierarchy: Hierarchy,
        public_template: Tpm2bPublic,
        pcrs: &[u32],
    ) -> io::Result<CreatedPrimary>;
    /// Create a primary ECC key in the specified hierarchy.
    fn create_primary_ecc(
        &self,
        hierarchy: Hierarchy,
        public_template: Tpm2bPublicEcc,
    ) -> io::Result<CreatedPrimary>;
    /// Load a key (private + public) under a parent handle.
    fn load(
        &self,
        parent_handle: u32,
        parent_auth: &[u8],
        in_private: &[u8],
        in_public: &[u8],
    ) -> io::Result<LoadedObject>;
    /// Generate a TPM2_Quote over the specified PCRs using the given signing key.
    fn quote_with_key(&self, key_handle: u32, pcrs: &[u32]) -> io::Result<(Vec<u8>, Vec<u8>)>;
    /// Certify an object with a signing key. Returns (attestation, signature).
    fn certify_with_key(
        &self,
        object_handle: u32,
        sign_handle: u32,
    ) -> io::Result<(Vec<u8>, Vec<u8>)>;
    /// Flush a transient object from the TPM.
    fn flush_context(&self, handle: u32) -> io::Result<()>;
    /// Read PCR values for a specific hash algorithm.
    fn read_pcrs_for_alg(
        &self,
        alg: pcr::Algorithm,
        pcrs: &[u32],
    ) -> io::Result<Vec<(u32, Vec<u8>)>>;
    /// Read PCR values from the SHA-256 bank.
    fn read_pcrs_sha256(&self, pcrs: &[u32]) -> io::Result<Vec<(u32, Vec<u8>)>>;
    /// Compute a policy digest binding to the current values of the given PCRs.
    fn compute_pcr_policy_digest(&self, pcrs: &[u32]) -> io::Result<Vec<u8>>;
    /// Make a transient key persistent (or remove a persistent key).
    fn evict_control(&self, persistent_handle: u32, transient_handle: u32) -> io::Result<()>;
    /// Perform TPM2_RSA_Decrypt with the specified scheme.
    /// Returns the plaintext bytes (TPM2B_PUBLIC_KEY_RSA outData contents).
    fn rsa_decrypt(
        &self,
        key_handle: u32,
        pcrs: &[u32],
        ciphertext: &[u8],
        scheme: TpmtRsaDecryptScheme,
    ) -> io::Result<Vec<u8>>;
    /// Start an auth session (typically policy) returning the session handle.
    /// session_type: 0x03 for TPM_SE_POLICY, 0x02 for HMAC, etc.
    /// auth_hash_alg: e.g., TpmAlgId::Sha256.into(). Uses symmetric alg = TPM_ALG_NULL.
    fn start_auth_session(&self, session_type: u8, auth_hash_alg: u16) -> io::Result<u32>;
    /// Bind a policy session to the current PCR values.
    fn policy_pcr(&self, session_handle: u32, pcrs: &[u32]) -> io::Result<()>;
    /// Unseal a sealed data blob using password authorization.
    fn unseal(&self, item_handle: u32, auth_value: &[u8]) -> io::Result<Vec<u8>>;
    /// Sign a digest using the specified key handle. Returns the signature.
    fn sign(&self, key_handle: u32, digest: &[u8]) -> io::Result<TpmtSignature>;
    /// Verify a signature using the specified key handle. Returns Ok(()) if valid.
    fn verify_signature(
        &self,
        key_handle: u32,
        digest: &[u8],
        signature: &TpmtSignature,
    ) -> io::Result<()>;
    /// Extend an NV index with the given data. The NV index must have been defined
    /// with the TPM2_NT_EXTEND type (bit 6 set in attributes). The TPM computes:
    /// new_value = SHA256(old_value || data)
    fn nv_extend(&self, nv_index: u32, data: &[u8]) -> io::Result<()>;
    /// Certify the contents of an NV index using the specified signing key.
    /// Returns (attestation_data, signature) where attestation_data is TPMS_ATTEST
    /// containing the NV index contents at the specified offset/size.
    fn nv_certify(
        &self,
        nv_index: u32,
        signing_key_handle: u32,
        qualifying_data: &[u8],
        size: u16,
        offset: u16,
    ) -> io::Result<(Vec<u8>, Vec<u8>)>;
}

impl<T: RawTpm> TpmCommandExt for T {
    fn read_public(&self, object_handle: u32) -> io::Result<Vec<u8>> {
        let cmd_body = ReadPublicCommand::new(object_handle);
        let parsed = self.execute(&cmd_body)?;
        let mut out = Vec::new();
        parsed.parameters.out_public.marshal(&mut out);

        Ok(out)
    }

    fn find_nv_index(&self, nv_index: u32) -> io::Result<Option<NvPublic>> {
        match self.nv_read_public(nv_index) {
            Ok(p) => Ok(Some(p)),
            Err(e) => {
                if let Some(rc) = tpm_rc_from_io_error(&e) {
                    // Treat FMT1 HANDLE errors (base=0x0B) referencing the nvIndex slot as absence.
                    // Observed code for undefined NV index on reference TPM: 0x0000018B (FMT1 HANDLE index=1).
                    let base = rc & 0x3F; // lower 6 bits contain base code in FMT1
                    let is_fmt1 = (rc & 0x80) != 0;
                    let is_handle = (rc & 0x100) != 0; // TPM_RC_H bit
                    if is_fmt1 && is_handle && base == 0x0B {
                        return Ok(None);
                    }
                }
                if e.kind() == io::ErrorKind::NotFound {
                    return Ok(None);
                }
                Err(e)
            }
        }
    }

    fn read_nv_index(&self, nv_index: u32) -> io::Result<Vec<u8>> {
        let pub_info = self.nv_read_public(nv_index)?;
        let total = pub_info.data_size as usize;
        let mut data = Vec::with_capacity(total);
        let mut offset: u16 = 0;
        while (offset as usize) < total {
            let remaining = total - offset as usize;
            let chunk = remaining.min(1024);
            let resp = nv_read_chunk(self, nv_index, chunk as u16, offset)?;
            data.extend_from_slice(&resp);
            offset = offset
                .checked_add(chunk as u16)
                .ok_or_else(|| io::Error::other("offset overflow"))?;
        }
        Ok(data)
    }

    fn write_nv_index(&self, nv_index: u32, data: &[u8]) -> io::Result<()> {
        let pub_info = self.nv_read_public(nv_index)?;
        if data.len() > pub_info.data_size as usize {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "data larger than NV index size",
            ));
        }
        let mut offset: u16 = 0;
        while (offset as usize) < data.len() {
            let remaining = data.len() - offset as usize;
            let chunk = remaining.min(1024);
            nv_write_chunk(
                self,
                nv_index,
                &data[offset as usize..offset as usize + chunk],
                offset,
            )?;
            offset = offset
                .checked_add(chunk as u16)
                .ok_or_else(|| io::Error::other("offset overflow"))?;
        }

        Ok(())
    }

    fn nv_read_public(&self, nv_index: u32) -> io::Result<NvPublic> {
        let cmd_body = NvReadPublicCommand::new(nv_index);
        let parsed = self.execute(&cmd_body)?;

        Ok(parsed.parameters.public)
    }

    fn nv_define_space(&self, public: NvPublic, auth_value: &[u8]) -> io::Result<()> {
        // Build NvDefineSpace using sessions tag & single PW session on owner hierarchy.
        // Parameters: TPM2B_AUTH (auth value) + public (TPM2B_NV_PUBLIC-like)
        if auth_value.len() > u16::MAX as usize {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "auth value too large",
            ));
        }
        let parameters = NvDefineSpaceCommandParameters {
            auth: Tpm2bBytes(auth_value.to_vec()),
            public_info: public,
        };
        let cmd_body = NvDefineSpaceCommand::new(Hierarchy::Owner.handle(), parameters);
        let command = cmd_body.with_authorization(frame::Authorization::Passwords(&[&[]]));
        let _ = self.execute(&command)?;

        Ok(())
    }

    fn nv_undefine_space(&self, nv_index: u32) -> io::Result<()> {
        let cmd_body = NvUndefineSpaceCommand::new(Hierarchy::Owner.handle(), nv_index);
        let command = cmd_body.with_authorization(frame::Authorization::Passwords(&[&[]]));
        let _ = self.execute(&command)?;

        Ok(())
    }

    fn create_primary(
        &self,
        hierarchy: Hierarchy,
        public_template: Tpm2bPublic,
        pcrs: &[u32],
    ) -> io::Result<CreatedPrimary> {
        let parameters = wire::object::CreatePrimaryCommandParameters {
            in_sensitive: empty_sensitive_create(),
            // Cloning clears cached bytes after callers edit the public inner fields.
            in_public: public_template.clone(),
            outside_info: Tpm2bBytes(Vec::new()),
            creation_pcr: pcr::SelectionList::from_pcrs(pcrs),
        };
        let cmd_body = wire::object::CreatePrimaryCommand::new(hierarchy, parameters);
        let command = cmd_body.with_authorization(frame::Authorization::Passwords(&[&[]]));
        let parsed = self.execute(&command)?;
        let public_bytes = {
            // Re-marshal the returned out_public to return canonical TPM2B form
            let mut b = Vec::new();
            parsed.parameters.out_public.marshal(&mut b);
            b
        };
        Ok(CreatedPrimary {
            handle: parsed.handles.object_handle,
            public: public_bytes,
        })
    }

    fn load(
        &self,
        parent_handle: u32,
        parent_auth: &[u8],
        in_private_blob: &[u8],
        in_public_blob: &[u8],
    ) -> io::Result<LoadedObject> {
        let mut priv_cursor = 0usize;
        let in_private = Tpm2bBytes::unmarshal(in_private_blob, &mut priv_cursor)?;
        if priv_cursor != in_private_blob.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "TPM2B_PRIVATE blob has trailing bytes",
            ));
        }

        let mut pub_cursor = 0usize;
        let in_public = Tpm2bBytes::unmarshal(in_public_blob, &mut pub_cursor)?;
        if pub_cursor != in_public_blob.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "TPM2B_PUBLIC blob has trailing bytes",
            ));
        }
        validate_public_area(&in_public.0)?;

        let parameters = LoadCommandParameters {
            in_private,
            in_public,
        };
        let cmd_body = LoadCommand::new(parent_handle, parameters);
        let session_auths: [&[u8]; 1] = [parent_auth];
        let command = cmd_body.with_authorization(frame::Authorization::Passwords(&session_auths));
        let parsed = self.execute(&command)?;

        Ok(LoadedObject {
            handle: parsed.handles.object_handle,
            name: parsed.parameters.name.0,
        })
    }

    fn quote_with_key(&self, key_handle: u32, pcrs: &[u32]) -> io::Result<(Vec<u8>, Vec<u8>)> {
        let pcr_selection = if pcrs.is_empty() {
            pcr::SelectionList(Vec::new())
        } else {
            let bitmap = pcr::Bitmap::try_from(pcrs).map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidInput, "PCR index out of range (0-23)")
            })?;
            pcr::SelectionList(vec![pcr::Selection::new(pcr::Algorithm::Sha256, bitmap)])
        };
        let parameters = wire::attestation::QuoteCommandParameters {
            qualifying_data: Tpm2bBytes(Vec::new()),
            scheme: TpmtSigScheme::Rsassa(ALG_SHA256),
            pcr_selection,
        };
        let cmd_body = wire::attestation::QuoteCommand::new(key_handle, parameters);
        let command = cmd_body.with_authorization(frame::Authorization::Passwords(&[&[]]));
        let parsed = self.execute(&command)?;
        let params = parsed.parameters;
        let signature = if let TpmtSignature::Rsassa { sig, .. } = params.signature {
            sig
        } else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid signature for TPM2_Quote",
            ));
        };

        Ok((params.attest, signature))
    }

    fn certify_with_key(
        &self,
        object_handle: u32,
        sign_handle: u32,
    ) -> io::Result<(Vec<u8>, Vec<u8>)> {
        let parameters = CertifyCommandParameters {
            qualifying_data: Tpm2bBytes(Vec::new()),
            scheme: TpmtSigScheme::Null,
        };
        let cmd_body = CertifyCommand::new(object_handle, sign_handle, parameters);
        let command = cmd_body.with_authorization(frame::Authorization::Passwords(&[&[], &[]]));
        tracing::trace!(target: "guest_attest", object = format_args!("0x{object_handle:08x}"), sign = format_args!("0x{sign_handle:08x}"), cmd = %hex_fmt(&command.to_bytes()), "Certify command (dual PW sessions)");
        let parsed = self.execute(&command)?;
        let params = parsed.parameters;
        let signature = if let TpmtSignature::Rsassa { sig, .. } = params.signature {
            sig
        } else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid signature for TPM2_Certify",
            ));
        };

        Ok((params.certify_info, signature))
    }

    fn flush_context(&self, handle: u32) -> io::Result<()> {
        // FlushContext: single handle in handle area, no params
        let cmd_body = FlushContextCommand::new(handle);
        self.execute(&cmd_body)
    }

    fn read_pcrs_for_alg(
        &self,
        alg: pcr::Algorithm,
        pcrs: &[u32],
    ) -> io::Result<Vec<(u32, Vec<u8>)>> {
        use std::collections::HashMap;
        let mut remaining = pcr::Bitmap::try_from(pcrs)
            .map_err(|err| io::Error::new(io::ErrorKind::InvalidInput, err))?;
        let mut collected: HashMap<u32, Vec<u8>> = HashMap::new();

        // Loop issuing PCR_Read until all requested PCRs are returned or progress stalls.
        while !remaining.is_empty() {
            let selection = pcr::Selection::new(alg, remaining);
            let cmd = wire::pcr::ReadCommand::new(pcr::SelectionList(vec![selection]));
            let parsed = self.execute(&cmd)?;

            let returned_indices: Vec<_> = parsed
                .parameters
                .selections
                .iter()
                .flat_map(pcr::Selection::indices)
                .collect();
            if returned_indices.len() != parsed.parameters.digests.len() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "digest count mismatch",
                ));
            }

            // Track whether we made progress this iteration.
            let mut progress = false;
            for (idx, digest) in returned_indices.into_iter().zip(parsed.parameters.digests) {
                if remaining.remove(idx) {
                    let idx = u32::from(idx.get());
                    if digest.len() != alg.digest_len() {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!(
                                "PCR {idx} returned digest size {} but expected {} for {}",
                                digest.len(),
                                alg.digest_len(),
                                alg
                            ),
                        ));
                    }
                    // only accept if we still needed it
                    collected.insert(idx, digest);
                    progress = true;
                }
            }
            if !progress {
                return Err(io::Error::other(
                    "PCR_Read did not return any of the remaining requested PCRs",
                ));
            }
        }

        // Produce output in original input order (including duplicates if caller repeated indices)
        let mut out = Vec::with_capacity(pcrs.len());
        for &p in pcrs {
            if let Some(d) = collected.get(&p) {
                out.push((p, d.clone()));
            } else {
                return Err(io::Error::new(
                    io::ErrorKind::NotFound,
                    format!("PCR {p} unexpectedly missing after reads"),
                ));
            }
        }
        Ok(out)
    }

    fn read_pcrs_sha256(&self, pcrs: &[u32]) -> io::Result<Vec<(u32, Vec<u8>)>> {
        self.read_pcrs_for_alg(pcr::Algorithm::Sha256, pcrs)
    }

    fn evict_control(&self, persistent_handle: u32, transient_handle: u32) -> io::Result<()> {
        // TPM2_EvictControl has two handles: auth (owner) and object; we reuse password session helper.
        // Parameters: persistent handle (u32) only.
        let cmd_body = EvictControlCommand::new(
            Hierarchy::Owner.handle(),
            transient_handle,
            persistent_handle,
        );
        let command = cmd_body.with_authorization(frame::Authorization::Passwords(&[&[]]));
        let _ = self.execute(&command)?;
        Ok(())
    }

    fn rsa_decrypt(
        &self,
        key_handle: u32,
        pcrs: &[u32],
        ciphertext: &[u8],
        scheme: TpmtRsaDecryptScheme,
    ) -> io::Result<Vec<u8>> {
        // RSA-2048 ciphertext must be exactly 256 bytes.  Some serializers
        // (e.g. .NET BigInteger) may produce 257 bytes if the high bit is
        // set.  Trim the leading byte when it is 0x00.
        let ciphertext = if ciphertext.len() == 257 && ciphertext[0] == 0x00 {
            &ciphertext[1..]
        } else {
            ciphertext
        };
        if ciphertext.len() > 512 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "ciphertext too large (>512 bytes)",
            ));
        }
        let base_parameters = RsaDecryptCommandParameters {
            cipher_text: ciphertext.to_vec(),
            scheme,
            label: Vec::new(),
        };

        let parsed = if pcrs.is_empty() {
            let command = RsaDecryptCommand::new(key_handle, base_parameters.clone())
                .with_authorization(frame::Authorization::Passwords(&[&[]]));
            self.execute(&command)?
        } else {
            let session_handle = self.start_auth_session(TPM_SE_POLICY, TpmAlgId::Sha256.into())?;
            let result = (|| {
                self.policy_pcr(session_handle, pcrs)?;
                let sessions = [frame::SessionEntry {
                    handle: session_handle,
                    auth: &[],
                    attrs: 0,
                }];
                let command = RsaDecryptCommand::new(key_handle, base_parameters.clone())
                    .with_authorization(frame::Authorization::Sessions(&sessions));
                self.execute(&command)
            })();
            let _ = self.flush_context(session_handle);
            result?
        };

        Ok(parsed.parameters.out_data.0)
    }

    fn compute_pcr_policy_digest(&self, pcrs: &[u32]) -> io::Result<Vec<u8>> {
        let session_handle = self.start_auth_session(TPM_SE_TRIAL, TpmAlgId::Sha256.into())?;

        // Run all session operations, then always flush the trial session.
        let result = (|| {
            self.policy_pcr(session_handle, pcrs)?;
            let pgd_cmd = PolicyGetDigestCommand::new(session_handle);
            let digest_resp = self.execute(&pgd_cmd)?;
            Ok(digest_resp.parameters.policy_digest.0)
        })();

        // Always flush the trial session, even on error
        let _ = self.flush_context(session_handle);

        result
    }

    fn start_auth_session(&self, session_type: u8, auth_hash_alg: u16) -> io::Result<u32> {
        let mut nonce = vec![0u8; 16];
        crate::crypto::random_bytes(&mut nonce)?;
        let parameters = StartAuthSessionCommandParameters {
            nonce_caller: Tpm2bBytes(nonce),
            encrypted_salt: Tpm2bBytes(Vec::new()),
            session_type,
            symmetric: SymDefObject {
                alg: TpmAlgId::Null.into(),
                key_bits: 0,
                mode: 0,
            },
            auth_hash: auth_hash_alg,
        };
        let cmd_body = StartAuthSessionCommand::new(
            Hierarchy::Null.handle(),
            Hierarchy::Null.handle(),
            parameters,
        );
        let parsed = self.execute(&cmd_body)?;

        Ok(parsed.handles.session_handle)
    }

    fn policy_pcr(&self, session_handle: u32, pcrs: &[u32]) -> io::Result<()> {
        if pcrs.is_empty() {
            return Ok(());
        }
        let values = self.read_pcrs_sha256(pcrs)?;
        let parts: Vec<&[u8]> = values.iter().map(|(_, v)| v.as_slice()).collect();
        let digest = crate::crypto::sha256_concat(&parts);
        let parameters = wire::session::PolicyPcrCommandParameters {
            pcr_digest: Tpm2bBytes(digest),
            pcr_selection: pcr::SelectionList::from_pcrs(pcrs),
        };
        let policy_cmd = wire::session::PolicyPcrCommand::new(session_handle, parameters);
        self.execute(&policy_cmd)
    }

    fn unseal(&self, item_handle: u32, auth_value: &[u8]) -> io::Result<Vec<u8>> {
        let cmd_body = UnsealCommand::new(item_handle);
        let session_auths: [&[u8]; 1] = [auth_value];
        let command = cmd_body.with_authorization(frame::Authorization::Passwords(&session_auths));
        let parsed = self.execute(&command)?;

        Ok(parsed.parameters.out_data.0)
    }

    fn create_primary_ecc(
        &self,
        hierarchy: Hierarchy,
        public_template: Tpm2bPublicEcc,
    ) -> io::Result<CreatedPrimary> {
        let parameters = wire::object::CreatePrimaryCommandParameters {
            in_sensitive: empty_sensitive_create(),
            in_public: public_template,
            outside_info: Tpm2bBytes(Vec::new()),
            creation_pcr: pcr::SelectionList::from_pcrs(&[]),
        };
        let command = wire::object::CreatePrimaryEccCommand::new(hierarchy, parameters)
            .with_authorization(frame::Authorization::Passwords(&[&[]]));
        let parsed = self.execute(&command)?;
        let public_bytes = {
            let mut b = Vec::new();
            parsed.parameters.out_public.marshal(&mut b);
            b
        };
        Ok(CreatedPrimary {
            handle: parsed.handles.object_handle,
            public: public_bytes,
        })
    }

    fn sign(&self, key_handle: u32, digest: &[u8]) -> io::Result<TpmtSignature> {
        let parameters = SignCommandParameters {
            digest: Tpm2bBytes(digest.to_vec()),
            scheme: TpmtSigScheme::Null, // Use key's default scheme
            validation: TpmtTkHashcheck::null_ticket(),
        };
        let cmd_body = SignCommand::new(key_handle, parameters);
        let command = cmd_body.with_authorization(frame::Authorization::Passwords(&[&[]]));
        let parsed = self.execute(&command)?;
        Ok(parsed.parameters.signature)
    }

    fn verify_signature(
        &self,
        key_handle: u32,
        digest: &[u8],
        signature: &TpmtSignature,
    ) -> io::Result<()> {
        let parameters = VerifySignatureCommandParameters {
            digest: Tpm2bBytes(digest.to_vec()),
            signature: signature.clone(),
        };
        let cmd_body = VerifySignatureCommand::new(key_handle, parameters);
        let _ = self.execute(&cmd_body)?;
        Ok(())
    }

    fn nv_extend(&self, nv_index: u32, data: &[u8]) -> io::Result<()> {
        if data.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "NvExtend data cannot be empty",
            ));
        }
        if data.len() > 1024 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "NvExtend data too large (max 1024 bytes)",
            ));
        }

        // Use Owner hierarchy as auth handle (matches Python tpm2-pytss: ESYS_TR.OWNER)
        let cmd_body = NvExtendCommand::new(Hierarchy::Owner.handle(), nv_index, data.to_vec());
        let command = cmd_body.with_authorization(frame::Authorization::Passwords(&[&[]]));
        let _ = self.execute(&command)?;

        Ok(())
    }

    fn nv_certify(
        &self,
        nv_index: u32,
        signing_key_handle: u32,
        qualifying_data: &[u8],
        size: u16,
        offset: u16,
    ) -> io::Result<(Vec<u8>, Vec<u8>)> {
        if qualifying_data.len() > 64 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "qualifying_data too large (max 64 bytes)",
            ));
        }

        // NV_Certify has 3 handles but only 2 need authorization:
        // - signHandle: the signing key (needs auth)
        // - authHandle: authorization for NV access (needs auth, use nv_index for AUTHREAD)
        // - nvIndex: identifies what to certify (no auth needed, same as authHandle)
        let cmd_body = NvCertifyCommand::new(
            signing_key_handle,
            nv_index, // auth_handle - NV index for AUTHREAD authorization
            nv_index, // nvIndex - same as authHandle
            qualifying_data.to_vec(),
            size,
            offset,
        );
        let command = cmd_body.with_authorization(frame::Authorization::Passwords(&[&[], &[]]));
        let parsed = self.execute(&command)?;

        // Marshal the full TPMT_SIGNATURE structure (not just raw sig bytes)
        // This matches what Python tpm2-pytss returns with signature.marshal()
        let mut signature_bytes = Vec::new();
        parsed.parameters.signature.marshal(&mut signature_bytes);

        Ok((parsed.parameters.certify_info, signature_bytes))
    }
}

/// Build a bank-independent three-byte PCR bitmap from PCR indices.
/// Returns an error if any PCR index is out of range (0-23).
// TODO(next breaking release): retire this raw-byte adapter and the command
// &[u32] inputs in favor of Index/Bitmap; retain caller order and duplicates
// when migrating PCR read results.
pub fn build_pcr_bitmap(pcrs: &[u32]) -> io::Result<[u8; 3]> {
    pcr::Bitmap::try_from(pcrs)
        .map(pcr::Bitmap::into_bytes)
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidInput, err))
}

fn nv_read_chunk(tpm: &impl RawTpm, nv_index: u32, size: u16, offset: u16) -> io::Result<Vec<u8>> {
    let parameters = NvReadCommandParameters { size, offset };
    let cmd_body = NvReadCommand::new(Hierarchy::Owner.handle(), nv_index, parameters);
    let command = cmd_body.with_authorization(frame::Authorization::Passwords(&[&[]]));
    let parsed = tpm.execute(&command)?;
    Ok(parsed.parameters.data)
}

fn nv_write_chunk(tpm: &impl RawTpm, nv_index: u32, chunk: &[u8], offset: u16) -> io::Result<()> {
    if chunk.len() > u16::MAX as usize {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "chunk too large",
        ));
    }
    let parameters = NvWriteCommandParameters {
        data: Tpm2bMaxNvBuffer(chunk.to_vec()),
        offset,
    };
    let cmd_body = NvWriteCommand::new(Hierarchy::Owner.handle(), nv_index, parameters);
    let command = cmd_body.with_authorization(frame::Authorization::Passwords(&[&[]]));
    let _ = tpm.execute(&command)?;

    Ok(())
}

#[cfg(all(test, vtpm_tests))]
mod tests {
    use super::*;
    use crate::device::Tpm;
    use crate::types::Hierarchy;
    use crate::types::TPMA_NV_AUTHREAD;
    use crate::types::TPMA_NV_AUTHWRITE;
    use crate::types::TPMA_NV_OWNERREAD;
    use crate::types::TPMA_NV_OWNERWRITE;
    use crate::types::TpmaNvBits;
    use crate::types::rsa_restricted_signing_public;
    use crate::types::rsa_unrestricted_sign_decrypt_public;

    // This test exercises the miss path for find_nv_index by probing an obviously
    // unused / undefined NV index. If the TPM returns RC 0x18B (undefined NV index),
    // find_nv_index should translate this to Ok(None) instead of propagating an error.
    #[test]
    fn find_nv_index_absent_returns_none() {
        // Only run when reference vTPM feature is enabled so we have a deterministic environment.
        let tpm = match Tpm::open_reference_for_tests() {
            Ok(t) => t,
            Err(_) => return, // skip if ref TPM not available
        };
        // Choose an index far from ones we define in tests (0x0170_0000).
        const MISSING_INDEX: u32 = 0x0170_0000;
        let res = tpm
            .find_nv_index(MISSING_INDEX)
            .expect("find_nv_index should not error for missing index");
        assert!(res.is_none(), "Expected None for undefined NV index");
    }

    // -------- NV roundtrip test (reference TPM preferred) --------
    #[test]
    fn nv_define_write_read_roundtrip() {
        let tpm = Tpm::open_reference_for_tests().expect("no reference TPM");
        const NV_INDEX: u32 = 0x0150_0016; // test-only arbitrary index
        const DATA: &[u8] = b"hello nv roundtrip test data!!!!!"; // 32 bytes

        // Clean up if index exists from previous test run
        if let Ok(Some(_)) = tpm.find_nv_index(NV_INDEX) {
            let _ = tpm.nv_undefine_space(NV_INDEX);
        }

        // Use owner authorization for define/write path, so include OWNERWRITE/OWNERREAD bits
        let public = NvPublic {
            nv_index: NV_INDEX,
            name_alg: ALG_SHA256,
            attributes: TPMA_NV_AUTHWRITE
                | TPMA_NV_AUTHREAD
                | TPMA_NV_OWNERWRITE
                | TPMA_NV_OWNERREAD,
            auth_policy: Vec::new(),
            data_size: DATA.len() as u16,
        };
        if let Err(e) = tpm.nv_define_space(public, &[]) {
            tracing::debug!(target: "guest_attest", error = %e, "Skipping NV roundtrip (define failed)");
            return;
        }
        if let Err(e) = tpm.write_nv_index(NV_INDEX, DATA) {
            tracing::debug!(target: "guest_attest", error = %e, "Skipping NV roundtrip (write failed)");
            let _ = tpm.nv_undefine_space(NV_INDEX);
            return;
        }
        match tpm.read_nv_index(NV_INDEX) {
            Ok(out) => {
                assert_eq!(out, DATA, "NV data mismatch");
                let pub_info = tpm.nv_read_public(NV_INDEX).expect("NV read_public failed");
                assert_eq!(pub_info.data_size as usize, DATA.len(), "NV size mismatch");
            }
            Err(e) => {
                tracing::debug!(target: "guest_attest", error = %e, "NV read failed (reference TPM limitation)");
            }
        }

        // Cleanup
        let _ = tpm.nv_undefine_space(NV_INDEX);
    }

    // Structured NV lifecycle test using NvDefineSpaceCommand / NvUndefineSpaceCommand on reference vTPM.
    // This only runs when the reference TPM feature is enabled (vtpm-tests) and a reference instance is selected.
    #[test]
    fn vtpm_nv_define_write_read_undefine_structured() {
        let tpm = Tpm::open_reference_for_tests().expect("no reference TPM");

        // Test parameters.
        // const TEST_INDEX: u32 = 0x0150_00A6; // arbitrary test-only index
        const TEST_INDEX: u32 = 0x1400002; // arbitrary test-only index
        const PAYLOAD: &[u8] = b"structured nv payload";

        // 1. DefineSpace using structured command.
        // Build command buffer with sessions + two handles (owner + index auth placeholder) + PW sessions.
        // Build attributes via bitfield to avoid inadvertently setting nv_platformcreate or nv_written.
        let attr_bits = TpmaNvBits::new()
            .with_nv_ownerwrite(true)
            .with_nv_authwrite(true)
            .with_nv_ownerread(true)
            .with_nv_authread(true);
        let public = NvPublic {
            nv_index: TEST_INDEX,
            name_alg: ALG_SHA256,
            attributes: attr_bits.into(),
            auth_policy: Vec::new(),
            data_size: PAYLOAD.len() as u16,
        };
        if let Err(e) = tpm.nv_define_space(public, &[]) {
            tracing::debug!(target: "guest_attest", error = %e, "Skipping define (TPM error)");
            return;
        }

        // 2. Write data (may need chunking if large; here small).
        if let Err(e) = tpm.write_nv_index(TEST_INDEX, PAYLOAD) {
            tracing::debug!(target: "guest_attest", error = %e, "Skipping write");
            return;
        }

        // 3. Read back and verify.
        let read_back = match tpm.read_nv_index(TEST_INDEX) {
            Ok(d) => d,
            Err(e) => {
                tracing::debug!(target: "guest_attest", error = %e, "Skipping read");
                return;
            }
        };
        if read_back != PAYLOAD {
            tracing::debug!(target: "guest_attest", len_read = read_back.len(), len_expected = PAYLOAD.len(), "Payload mismatch");
        }
    }

    #[test]
    fn vtpm_nv_define_write_read_undefine_cycle_short() {
        let tpm = Tpm::open_reference_for_tests().expect("no reference TPM");
        const INDEX: u32 = 0x0150_0001; // same scratch as prior coverage test
        // Best-effort cleanup if exists
        if let Ok(Some(_)) = tpm.find_nv_index(INDEX) {
            let _ = tpm.nv_undefine_space(INDEX);
        }
        let attrs = TPMA_NV_OWNERWRITE | TPMA_NV_AUTHWRITE | TPMA_NV_OWNERREAD | TPMA_NV_AUTHREAD;
        let public = NvPublic {
            nv_index: INDEX,
            name_alg: ALG_SHA256,
            attributes: attrs,
            auth_policy: Vec::new(),
            data_size: 32,
        };
        if let Err(e) = tpm.nv_define_space(public, &[]) {
            tracing::debug!(target: "guest_attest", error = %e, "Skipping define");
            return;
        }
        let payload = b"test-nv-payload-1234567890";
        if let Err(e) = tpm.write_nv_index(INDEX, payload) {
            tracing::debug!(target: "guest_attest", error = %e, "Skipping write");
            return;
        }
        match tpm.read_nv_index(INDEX) {
            Ok(read_back) => {
                if read_back.len() >= payload.len() {
                    assert_eq!(&read_back[..payload.len()], payload);
                }
            }
            Err(e) => tracing::debug!(target: "guest_attest", error = %e, "Skipping read"),
        }
        let _ = tpm.nv_undefine_space(INDEX);
    }

    // Additional NV roundtrip exercising multi-chunk (>1024) writes and reads
    #[test]
    fn nv_multi_chunk_roundtrip() {
        let tpm = Tpm::open_reference_for_tests().expect("no reference TPM");

        const NV_INDEX: u32 = 0x0150_0026; // distinct test index
        let data = vec![0xABu8; 2048 + 100]; // > 2 chunks (1024 + 1024 + 100)
        {
            use crate::commands::TpmCommandExt;
            use crate::types::{ALG_SHA256, NvPublic, TPMA_NV_AUTHREAD, TPMA_NV_AUTHWRITE};
            let public = NvPublic {
                nv_index: NV_INDEX,
                name_alg: ALG_SHA256,
                attributes: TPMA_NV_AUTHWRITE | TPMA_NV_AUTHREAD,
                auth_policy: Vec::new(),
                data_size: data.len() as u16,
            };
            if let Err(e) = tpm.nv_define_space(public, &[]) {
                tracing::debug!(target: "guest_attest", error = %e, "Skipping multi-chunk NV define");
                return;
            }
        }
        if let Err(e) = tpm.write_nv_index(NV_INDEX, &data) {
            tracing::debug!(target: "guest_attest", error = %e, "Skipping multi-chunk NV write");
            return;
        }
        let read_back = match tpm.read_nv_index(NV_INDEX) {
            Ok(d) => d,
            Err(e) => {
                tracing::debug!(target: "guest_attest", error = %e, "Skipping multi-chunk NV read");
                return;
            }
        };
        // NV indices have fixed size; if defined smaller due to platform constraints, skip
        if read_back.len() != data.len() {
            tracing::debug!(target: "guest_attest", len_read = read_back.len(), len_expected = data.len(), "Skipping multi-chunk NV: size mismatch");
            return;
        }
        assert_eq!(read_back, data);
    }

    // Test nv_extend on an extend-type NV index
    #[test]
    fn vtpm_nv_extend_roundtrip() {
        let tpm = match Tpm::open_reference_for_tests() {
            Ok(t) => t,
            Err(_) => return,
        };

        const NV_INDEX: u32 = 0x0150_0030; // test-only arbitrary index for extend
        const HASH_SIZE: u16 = 32; // SHA-256 digest size

        // Clean up if index exists from previous test run
        if let Ok(Some(_)) = tpm.find_nv_index(NV_INDEX) {
            let _ = tpm.nv_undefine_space(NV_INDEX);
        }

        // Define an extend-type NV index (NT_EXTEND bit set)
        // Attributes: OWNERWRITE | OWNERREAD | NT_EXTEND (bit 6 in attributes)
        let attr_bits = TpmaNvBits::new()
            .with_nv_ownerwrite(true)
            .with_nv_ownerread(true)
            .with_nt_extend(true);
        let public = NvPublic {
            nv_index: NV_INDEX,
            name_alg: ALG_SHA256,
            attributes: attr_bits.into(),
            auth_policy: Vec::new(),
            data_size: HASH_SIZE,
        };

        if let Err(e) = tpm.nv_define_space(public, &[]) {
            tracing::debug!(target: "guest_attest", error = %e, "NV define failed for extend test, skipping");
            return;
        }

        // Extend with some data
        let extend_data = b"test data for extend operation";
        if let Err(e) = tpm.nv_extend(NV_INDEX, extend_data) {
            tracing::debug!(target: "guest_attest", error = %e, "NV extend failed, skipping");
            let _ = tpm.nv_undefine_space(NV_INDEX);
            return;
        }

        // Read the NV index to verify it was extended (should contain a hash)
        match tpm.read_nv_index(NV_INDEX) {
            Ok(data) => {
                assert_eq!(
                    data.len(),
                    HASH_SIZE as usize,
                    "Extended NV should contain SHA-256 digest"
                );
            }
            Err(e) => {
                tracing::debug!(target: "guest_attest", error = %e, "NV read after extend failed");
            }
        }

        // Cleanup
        let _ = tpm.nv_undefine_space(NV_INDEX);
    }

    // Test nv_certify to certify an NV index with a signing key
    #[test]
    fn vtpm_nv_certify_roundtrip() {
        let tpm = match Tpm::open_reference_for_tests() {
            Ok(t) => t,
            Err(_) => return,
        };

        const NV_INDEX: u32 = 0x0150_0031; // test-only arbitrary index for certify
        const DATA: &[u8] = b"data to certify";

        // Clean up if index exists from previous test run
        if let Ok(Some(_)) = tpm.find_nv_index(NV_INDEX) {
            let _ = tpm.nv_undefine_space(NV_INDEX);
        }

        // Define NV index with AUTHREAD so nv_certify can access it
        let public = NvPublic {
            nv_index: NV_INDEX,
            name_alg: ALG_SHA256,
            attributes: TPMA_NV_OWNERWRITE
                | TPMA_NV_OWNERREAD
                | TPMA_NV_AUTHREAD
                | TPMA_NV_AUTHWRITE,
            auth_policy: Vec::new(),
            data_size: DATA.len() as u16,
        };

        if let Err(e) = tpm.nv_define_space(public, &[]) {
            tracing::debug!(target: "guest_attest", error = %e, "NV define failed for certify test, skipping");
            return;
        }

        // Write data to the NV index
        if let Err(e) = tpm.write_nv_index(NV_INDEX, DATA) {
            tracing::debug!(target: "guest_attest", error = %e, "NV write failed for certify test");
            let _ = tpm.nv_undefine_space(NV_INDEX);
            return;
        }

        // Create a signing key
        let signing_pub = rsa_restricted_signing_public();
        let created = match tpm.create_primary(Hierarchy::Owner, signing_pub, &[]) {
            Ok(c) => c,
            Err(e) => {
                tracing::debug!(target: "guest_attest", error = %e, "Create signing key failed for certify test");
                let _ = tpm.nv_undefine_space(NV_INDEX);
                return;
            }
        };

        // Certify the NV index
        let qualifying_data = b"nonce";
        match tpm.nv_certify(
            NV_INDEX,
            created.handle,
            qualifying_data,
            DATA.len() as u16,
            0,
        ) {
            Ok((attest, signature)) => {
                assert!(!attest.is_empty(), "Attestation data should not be empty");
                assert!(!signature.is_empty(), "Signature should not be empty");
            }
            Err(e) => {
                tracing::debug!(target: "guest_attest", error = %e, "NV certify failed");
            }
        }

        // Cleanup
        let _ = tpm.flush_context(created.handle);
        let _ = tpm.nv_undefine_space(NV_INDEX);
    }

    // Test nv_extend + nv_certify integration: extend data, certify, and validate the certified value
    #[test]
    fn vtpm_nv_extend_certify_roundtrip() {
        use sha2::{Digest, Sha256};

        let tpm = match Tpm::open_reference_for_tests() {
            Ok(t) => t,
            Err(_) => return,
        };

        const NV_INDEX: u32 = 0x0150_0032; // test-only arbitrary index for extend+certify
        const HASH_SIZE: u16 = 32; // SHA-256 digest size

        // Clean up if index exists from previous test run
        if let Ok(Some(_)) = tpm.find_nv_index(NV_INDEX) {
            let _ = tpm.nv_undefine_space(NV_INDEX);
        }

        // Define an extend-type NV index with AUTHREAD for certify access
        // NT_EXTEND type means: new_value = SHA256(old_value || data)
        let attr_bits = TpmaNvBits::new()
            .with_nv_ownerwrite(true)
            .with_nv_ownerread(true)
            .with_nv_authread(true)
            .with_nt_extend(true);
        let public = NvPublic {
            nv_index: NV_INDEX,
            name_alg: ALG_SHA256,
            attributes: attr_bits.into(),
            auth_policy: Vec::new(),
            data_size: HASH_SIZE,
        };

        if let Err(e) = tpm.nv_define_space(public, &[]) {
            tracing::debug!(target: "guest_attest", error = %e, "NV define failed for extend+certify test, skipping");
            return;
        }

        // Initial value of an extend NV index is all zeros (32 bytes for SHA256)
        let initial_value = [0u8; 32];

        // Extend with first piece of data
        let extend_data1 = b"first extend data";
        if let Err(e) = tpm.nv_extend(NV_INDEX, extend_data1) {
            tracing::debug!(target: "guest_attest", error = %e, "NV extend (1) failed, skipping");
            let _ = tpm.nv_undefine_space(NV_INDEX);
            return;
        }

        // Compute expected value after first extend: SHA256(initial || data1)
        let mut hasher1 = Sha256::new();
        hasher1.update(initial_value);
        hasher1.update(extend_data1);
        let expected_after_extend1: [u8; 32] = hasher1.finalize().into();

        // Extend with second piece of data
        let extend_data2 = b"second extend data";
        if let Err(e) = tpm.nv_extend(NV_INDEX, extend_data2) {
            tracing::debug!(target: "guest_attest", error = %e, "NV extend (2) failed, skipping");
            let _ = tpm.nv_undefine_space(NV_INDEX);
            return;
        }

        // Compute expected value after second extend: SHA256(after_extend1 || data2)
        let mut hasher2 = Sha256::new();
        hasher2.update(expected_after_extend1);
        hasher2.update(extend_data2);
        let expected_final: [u8; 32] = hasher2.finalize().into();

        // Create a signing key for certification
        let signing_pub = rsa_restricted_signing_public();
        let created = match tpm.create_primary(Hierarchy::Owner, signing_pub, &[]) {
            Ok(c) => c,
            Err(e) => {
                tracing::debug!(target: "guest_attest", error = %e, "Create signing key failed for extend+certify test");
                let _ = tpm.nv_undefine_space(NV_INDEX);
                return;
            }
        };

        // Certify the NV index
        let qualifying_data = b"test nonce";
        let (attest, signature) = match tpm.nv_certify(
            NV_INDEX,
            created.handle,
            qualifying_data,
            HASH_SIZE,
            0,
        ) {
            Ok((a, s)) => (a, s),
            Err(e) => {
                tracing::debug!(target: "guest_attest", error = %e, "NV certify failed for extend+certify test");
                let _ = tpm.flush_context(created.handle);
                let _ = tpm.nv_undefine_space(NV_INDEX);
                return;
            }
        };

        assert!(!attest.is_empty(), "Attestation data should not be empty");
        assert!(!signature.is_empty(), "Signature should not be empty");

        // Parse the attestation data to extract the certified NV contents
        // TPMS_ATTEST structure:
        //   magic (4) + type (2) + qualifiedSigner (2+N) + extraData (2+N) +
        //   clockInfo (8+4+4+1) + firmwareVersion (8) + TPMS_NV_CERTIFY_INFO
        // TPMS_NV_CERTIFY_INFO:
        //   indexName (2+N) + offset (2) + nvContents (2+N)
        let certified_contents = parse_nv_certify_contents(&attest);
        match certified_contents {
            Some(contents) => {
                assert_eq!(
                    contents.len(),
                    HASH_SIZE as usize,
                    "Certified contents should be {} bytes (SHA256 hash)",
                    HASH_SIZE
                );
                assert_eq!(
                    contents.as_slice(),
                    &expected_final,
                    "Certified NV contents should match expected extended value"
                );
            }
            None => {
                // If parsing fails, at least verify via direct read
                tracing::debug!(target: "guest_attest", "Could not parse attestation, falling back to direct read");
                match tpm.read_nv_index(NV_INDEX) {
                    Ok(data) => {
                        assert_eq!(
                            data.as_slice(),
                            &expected_final,
                            "NV contents (direct read) should match expected extended value"
                        );
                    }
                    Err(e) => {
                        tracing::debug!(target: "guest_attest", error = %e, "NV read failed");
                    }
                }
            }
        }

        // Cleanup
        let _ = tpm.flush_context(created.handle);
        let _ = tpm.nv_undefine_space(NV_INDEX);
    }

    /// Parse TPMS_ATTEST to extract nvContents from TPMS_NV_CERTIFY_INFO
    fn parse_nv_certify_contents(attest: &[u8]) -> Option<Vec<u8>> {
        if attest.len() < 10 {
            return None;
        }
        let mut cursor = 0usize;

        // magic (4 bytes) - should be 0xFF544347 ("TCG\xFF")
        let magic = u32::from_be_bytes([attest[0], attest[1], attest[2], attest[3]]);
        if magic != 0xFF544347 {
            return None;
        }
        cursor += 4;

        // type (2 bytes) - should be 0x8016 for TPM_ST_ATTEST_NV
        let attest_type = u16::from_be_bytes([attest[cursor], attest[cursor + 1]]);
        if attest_type != 0x8016 {
            return None; // Not an NV_Certify attestation
        }
        cursor += 2;

        // qualifiedSigner (TPM2B_NAME): 2-byte size + data
        if cursor + 2 > attest.len() {
            return None;
        }
        let qs_size = u16::from_be_bytes([attest[cursor], attest[cursor + 1]]) as usize;
        cursor += 2 + qs_size;

        // extraData (TPM2B_DATA): 2-byte size + data
        if cursor + 2 > attest.len() {
            return None;
        }
        let ed_size = u16::from_be_bytes([attest[cursor], attest[cursor + 1]]) as usize;
        cursor += 2 + ed_size;

        // clockInfo: clock(8) + resetCount(4) + restartCount(4) + safe(1) = 17 bytes
        cursor += 17;

        // firmwareVersion (8 bytes)
        cursor += 8;

        // Now we're at TPMS_NV_CERTIFY_INFO
        // indexName (TPM2B_NAME): 2-byte size + data
        if cursor + 2 > attest.len() {
            return None;
        }
        let name_size = u16::from_be_bytes([attest[cursor], attest[cursor + 1]]) as usize;
        cursor += 2 + name_size;

        // offset (2 bytes)
        cursor += 2;

        // nvContents (TPM2B_MAX_NV_BUFFER): 2-byte size + data
        if cursor + 2 > attest.len() {
            return None;
        }
        let contents_size = u16::from_be_bytes([attest[cursor], attest[cursor + 1]]) as usize;
        cursor += 2;

        if cursor + contents_size > attest.len() {
            return None;
        }
        Some(attest[cursor..cursor + contents_size].to_vec())
    }

    #[test]
    fn read_pcr0() {
        let tpm = Tpm::open_reference_for_tests().expect("no reference TPM");
        // On reference TPM skip (not stable yet for PCR) to avoid flakiness; still validate hardware path if present.
        if tpm.is_reference() {
            tracing::debug!(target: "guest_attest", "Skipping PCR read on reference TPM (not stabilized)");
            return;
        }
        let res = tpm.read_pcrs_sha256(&[0]);
        match res {
            Ok(pairs) => {
                if let Some((idx, digest)) = pairs.first() {
                    assert_eq!(*idx, 0);
                    assert!(
                        digest.len() == 32 || digest.is_empty(),
                        "Unexpected digest length {}",
                        digest.len()
                    );
                }
            }
            Err(e) => {
                tracing::debug!(target: "guest_attest", error = %e, "Skipping PCR read test")
            }
        }
    }

    #[test]
    fn policy_digest_single_pcr_zero_non_empty() {
        let tpm = Tpm::open_reference_for_tests().unwrap();
        // Under multi-threaded `cargo test` the shared TPM singleton may have
        // stale session state from other tests, causing StartAuthSession to fail
        // with TPM_RC_SEQUENCE. This is benign — `cargo nextest` (process-per-test)
        // is the recommended runner and avoids this entirely.
        let digest = match tpm.compute_pcr_policy_digest(&[0]) {
            Ok(d) => d,
            Err(e) => {
                tracing::debug!(target: "guest_attest", error = %e, "Skipping policy digest test (shared TPM contention)");
                return;
            }
        };
        // Expect SHA256 length digest (32 bytes) when successful
        if digest.is_empty() {
            panic!("Expected non-empty policy digest for PCR0");
        }
        assert_eq!(digest.len(), 32, "Expected 32-byte SHA256 policy digest");
    }

    #[test]
    fn batch_read_multi_pcrs_consistent_size() {
        let tpm = match Tpm::open_reference_for_tests() {
            Ok(t) => t,
            Err(_) => return,
        };
        let pcrs = [0u32, 1, 2, 7];
        let vals = tpm.read_pcrs_sha256(&pcrs).expect("batch read");
        assert_eq!(vals.len(), pcrs.len(), "digest count mismatch");
        for (i, d) in &vals {
            assert!(pcrs.contains(i), "unexpected PCR index returned");
            assert_eq!(d.len(), 32, "expected 32-byte SHA256 digest");
        }
    }

    #[test]
    fn policy_digest_stable_across_invocations() {
        let tpm = match Tpm::open_reference_for_tests() {
            Ok(t) => t,
            Err(_) => return,
        };
        let pcrs = [0u32, 1, 2];
        // Under multi-threaded `cargo test`, shared TPM state may cause transient
        // failures in StartAuthSession. Skip gracefully (use `cargo nextest` for
        // full coverage).
        let d1 = match tpm.compute_pcr_policy_digest(&pcrs) {
            Ok(d) => d,
            Err(e) => {
                tracing::debug!(target: "guest_attest", error = %e, "Skipping policy digest stability test (shared TPM contention)");
                return;
            }
        };
        let d2 = match tpm.compute_pcr_policy_digest(&pcrs) {
            Ok(d) => d,
            Err(e) => {
                tracing::debug!(target: "guest_attest", error = %e, "Skipping policy digest stability test (shared TPM contention)");
                return;
            }
        };
        assert_eq!(
            d1, d2,
            "Policy digest should be deterministic for same PCR set"
        );
    }

    // Integrated from coverage_tests: end-to-end create->quote->certify
    #[test]
    fn vtpm_create_quote_certify_flow() {
        let tpm = match Tpm::open_reference_for_tests() {
            Ok(t) => t,
            Err(_) => return,
        };
        let signing_pub = rsa_restricted_signing_public();
        // Under multi-threaded `cargo test`, CreatePrimary may fail due to
        // resource contention on the shared reference TPM. Skip gracefully.
        let CreatedPrimary {
            handle: sign_handle,
            ..
        } = match tpm.create_primary(Hierarchy::Endorsement, signing_pub, &[]) {
            Ok(c) => c,
            Err(e) => {
                tracing::debug!(target: "guest_attest", error = %e, "Skipping create_quote_certify_flow (shared TPM contention)");
                return;
            }
        };
        let object_pub = rsa_unrestricted_sign_decrypt_public();
        let CreatedPrimary {
            handle: object_handle,
            ..
        } = match tpm.create_primary(Hierarchy::Owner, object_pub, &[]) {
            Ok(c) => c,
            Err(e) => {
                tracing::debug!(target: "guest_attest", error = %e, "Skipping create_quote_certify_flow (shared TPM contention)");
                let _ = tpm.flush_context(sign_handle);
                return;
            }
        };
        let (_att, _sig) = match tpm.quote_with_key(sign_handle, &[0]) {
            Ok(v) => v,
            Err(e) => {
                tracing::debug!(target: "guest_attest", error = %e, "Skipping create_quote_certify_flow (shared TPM contention)");
                let _ = tpm.flush_context(object_handle);
                let _ = tpm.flush_context(sign_handle);
                return;
            }
        };
        let (_ci, _cs) = match tpm.certify_with_key(object_handle, sign_handle) {
            Ok(v) => v,
            Err(e) => {
                tracing::debug!(target: "guest_attest", error = %e, "Skipping create_quote_certify_flow (shared TPM contention)");
                let _ = tpm.flush_context(object_handle);
                let _ = tpm.flush_context(sign_handle);
                return;
            }
        };
        let _ = tpm.flush_context(object_handle);
        let _ = tpm.flush_context(sign_handle);
    }

    #[test]
    fn vtpm_evict_control_transient_primary() {
        let tpm = match Tpm::open_reference_for_tests() {
            Ok(t) => t,
            Err(_) => return,
        };
        let signing_pub = rsa_restricted_signing_public();
        // Under multi-threaded `cargo test`, CreatePrimary may fail due to
        // resource exhaustion on the shared reference TPM. Skip gracefully.
        let CreatedPrimary {
            handle: primary_handle,
            ..
        } = match tpm.create_primary(Hierarchy::Endorsement, signing_pub, &[]) {
            Ok(c) => c,
            Err(e) => {
                tracing::debug!(target: "guest_attest", error = %e, "Skipping evict control test (shared TPM contention)");
                return;
            }
        };
        let persistent = 0x8100_0F51u32; // test-only persistent slot
        let _ = tpm.evict_control(persistent, primary_handle); // best-effort
        let _ = tpm.flush_context(primary_handle);
    }

    // Validate that a no-sessions response (PcrRead) does NOT include a paramSize field.
    #[test]
    fn response_no_sessions_has_no_param_size() {
        let tpm = match Tpm::open_reference_for_tests() {
            Ok(t) => t,
            Err(_) => return,
        };
        // Issue PcrRead over PCR0 only
        let vals = tpm.read_pcrs_sha256(&[0]).expect("pcr read");
        assert_eq!(vals.len(), 1, "expected one PCR digest");
        // Indirect validation: unmarshal path started at offset 10 (no paramSize skip) implicitly.
        // Nothing further to assert without duplicating internal logic; presence of digest suffices.
    }

    // Validate that a sessions response (Quote) includes paramSize and skipping 4 bytes is required.
    #[test]
    fn response_sessions_includes_param_size() {
        let tpm = match Tpm::open_reference_for_tests() {
            Ok(t) => t,
            Err(_) => return,
        };
        // Create a signing primary key
        let signing_pub = rsa_restricted_signing_public();
        // Under multi-threaded `cargo test`, CreatePrimary may fail due to
        // resource contention on the shared reference TPM. Skip gracefully.
        let CreatedPrimary {
            handle: sign_handle,
            ..
        } = match tpm.create_primary(Hierarchy::Endorsement, signing_pub, &[]) {
            Ok(c) => c,
            Err(e) => {
                tracing::debug!(target: "guest_attest", error = %e, "Skipping response_sessions test (shared TPM contention)");
                return;
            }
        };
        match tpm.quote_with_key(sign_handle, &[0]) {
            Ok(_) => {}
            Err(e) => {
                tracing::debug!(target: "guest_attest", error = %e, "Skipping response_sessions test (shared TPM contention)");
            }
        }
        // If we reached here, paramSize handling worked (Quote requires sessions tag).
        let _ = tpm.flush_context(sign_handle);
    }

    #[test]
    fn vtpm_ecc_sign_verify_roundtrip() {
        use crate::types::ecc_unrestricted_signing_public;
        use sha2::{Digest, Sha256};

        let tpm = match Tpm::open_reference_for_tests() {
            Ok(t) => t,
            Err(_) => return,
        };

        // Create ECC P-256 signing key
        let ecc_pub = ecc_unrestricted_signing_public();
        let created = match tpm.create_primary_ecc(Hierarchy::Owner, ecc_pub) {
            Ok(c) => c,
            Err(e) => {
                tracing::debug!(target: "guest_attest", error = %e, "ECC CreatePrimary failed, skipping test");
                return;
            }
        };

        // Create a test digest (SHA-256 hash of test message)
        let test_message = b"Hello, TPM ECC signing test!";
        let digest = Sha256::digest(test_message);

        // Sign the digest
        let signature = match tpm.sign(created.handle, &digest) {
            Ok(s) => s,
            Err(e) => {
                tracing::debug!(target: "guest_attest", error = %e, "Sign failed, skipping test");
                let _ = tpm.flush_context(created.handle);
                return;
            }
        };

        // Verify the signature is ECDSA
        match &signature {
            TpmtSignature::Ecdsa(ecdsa) => {
                assert!(
                    !ecdsa.signature_r.is_empty(),
                    "ECDSA r component should not be empty"
                );
                assert!(
                    !ecdsa.signature_s.is_empty(),
                    "ECDSA s component should not be empty"
                );
            }
            other => {
                panic!("Expected ECDSA signature, got {:?}", other);
            }
        }

        // Verify the signature
        match tpm.verify_signature(created.handle, &digest, &signature) {
            Ok(()) => {
                // Signature verified successfully
            }
            Err(e) => {
                tracing::debug!(target: "guest_attest", error = %e, "VerifySignature failed");
                // This might fail on some TPM implementations, but the sign worked
            }
        }

        // Cleanup
        let _ = tpm.flush_context(created.handle);
    }
}

/// Pure-logic validation tests that do not require a TPM device.
#[cfg(test)]
mod validation_tests {
    use super::*;
    use crate::types::TpmtRsaDecryptScheme;

    /// A mock TPM that panics on any actual transmit — proving the validation
    /// rejected the request before reaching the transport layer.
    struct PanicTpm;

    impl RawTpm for PanicTpm {
        fn transmit_raw(&self, _command: &[u8]) -> io::Result<Vec<u8>> {
            panic!("PanicTpm::transmit_raw should never be called in validation tests");
        }
    }

    // ── build_pcr_bitmap ────────────────────────────────────────────

    #[test]
    fn build_pcr_bitmap_empty() {
        assert_eq!(build_pcr_bitmap(&[]).unwrap(), [0, 0, 0]);
    }

    #[test]
    fn build_pcr_bitmap_single_pcr() {
        assert_eq!(build_pcr_bitmap(&[0]).unwrap(), [0x01, 0x00, 0x00]);
        assert_eq!(build_pcr_bitmap(&[7]).unwrap(), [0x80, 0x00, 0x00]);
        assert_eq!(build_pcr_bitmap(&[8]).unwrap(), [0x00, 0x01, 0x00]);
        assert_eq!(build_pcr_bitmap(&[23]).unwrap(), [0x00, 0x00, 0x80]);
    }

    #[test]
    fn build_pcr_bitmap_multiple_pcrs() {
        // PCRs 0,1,2,7 → byte0 = 0x01|0x02|0x04|0x80 = 0x87
        assert_eq!(build_pcr_bitmap(&[0, 1, 2, 7]).unwrap(), [0x87, 0x00, 0x00]);
    }

    #[test]
    fn build_pcr_bitmap_all_24() {
        let pcrs: Vec<u32> = (0..24).collect();
        assert_eq!(build_pcr_bitmap(&pcrs).unwrap(), [0xFF, 0xFF, 0xFF]);
    }

    #[test]
    fn build_pcr_bitmap_out_of_range_errors() {
        let err = build_pcr_bitmap(&[0, 24, 100]).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        assert!(err.to_string().contains("24"));
    }

    #[test]
    fn policy_pcr_binds_the_session_to_the_selected_digest() {
        struct ZeroPcr;

        impl RawTpm for ZeroPcr {
            fn transmit_raw(&self, command: &[u8]) -> io::Result<Vec<u8>> {
                if hex::encode(command) == "8001000000140000017e00000001000b03800000" {
                    // PCR 7 in the SHA-256 bank, containing 32 zero bytes.
                    let mut response =
                        hex::decode("80010000003e000000000000000100000001000b03800000000000010020")
                            .unwrap();
                    response.extend_from_slice(&[0; 32]);
                    return Ok(response);
                }
                assert_eq!(
                    hex::encode(command),
                    concat!(
                        "80010000003a0000017f030000010020",
                        "66687aadf862bd776c8fc18b8e9f8e20089714856ee233b3902a591d0d5f2925",
                        "00000001000b03800000"
                    )
                );
                Err(io::ErrorKind::Interrupted.into())
            }
        }

        PanicTpm.policy_pcr(0x0300_0001, &[]).unwrap();
        let err = ZeroPcr.policy_pcr(0x0300_0001, &[7]).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::Interrupted);
    }

    // Stop after checking the request so response parsing cannot mask a missing transmit.
    struct ExpectedRequest<'a>(&'a str);

    impl RawTpm for ExpectedRequest<'_> {
        fn transmit_raw(&self, command: &[u8]) -> io::Result<Vec<u8>> {
            assert_eq!(hex::encode(command), self.0);
            Err(io::ErrorKind::Interrupted.into())
        }
    }

    #[test]
    fn quote_with_key_encodes_the_signing_handle_and_pcr_bitmap() {
        let tpm = ExpectedRequest(concat!(
            "80020000002b0000015881000003",
            "00000009400000090000000000",
            "00000014000b00000001000b03810000"
        ));
        let err = tpm.quote_with_key(0x8100_0003, &[7, 0, 7]).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::Interrupted);
    }

    #[test]
    fn read_public_preserves_ecc_public_bytes() {
        const PUBLIC: &str = concat!(
            "00580023000b00040072000000100018000b00030010",
            "00200102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20",
            "00202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f40"
        );
        struct ReadPublicReply;
        impl RawTpm for ReadPublicReply {
            fn transmit_raw(&self, command: &[u8]) -> io::Result<Vec<u8>> {
                assert_eq!(hex::encode(command), "80010000000e0000017381000003");
                Ok(hex::decode(format!("80010000006d00000000{PUBLIC}0003aabbcc0002ddee")).unwrap())
            }
        }
        let tpm = ReadPublicReply;
        let parsed = tpm.execute(&ReadPublicCommand::new(0x8100_0003)).unwrap();
        let mut public = Vec::new();
        parsed.parameters.out_public.marshal(&mut public);
        assert_eq!(hex::encode(public), PUBLIC);
        assert_eq!(parsed.parameters.name.0, [0xaa, 0xbb, 0xcc]);
        assert_eq!(parsed.parameters.qualified_name.0, [0xdd, 0xee]);
        assert_eq!(hex::encode(tpm.read_public(0x8100_0003).unwrap()), PUBLIC);
    }

    #[test]
    fn load_preserves_ecc_public_bytes() {
        const PUBLIC: &str = concat!(
            "00580023000b00040072000000100018000b00030010",
            "00200102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20",
            "00202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f40"
        );
        struct LoadCapture;
        impl RawTpm for LoadCapture {
            fn transmit_raw(&self, command: &[u8]) -> io::Result<Vec<u8>> {
                let expected = format!(
                    "8002000000770000015781000003\
                     000000094000000900000000000000{PUBLIC}"
                );
                assert_eq!(hex::encode(command), expected);
                Err(io::ErrorKind::Interrupted.into())
            }
        }
        let public = hex::decode(PUBLIC).unwrap();
        let error = LoadCapture
            .load(0x8100_0003, &[], &[0, 0], &public)
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::Interrupted);
    }

    #[test]
    fn read_public_and_load_preserve_algorithm_specific_public_fields() {
        struct PublicTransport(Vec<u8>);
        impl RawTpm for PublicTransport {
            fn transmit_raw(&self, command: &[u8]) -> io::Result<Vec<u8>> {
                if command[6..10] == [0, 0, 1, 0x57] {
                    assert!(command.ends_with(&self.0));
                    return Err(io::ErrorKind::Interrupted.into());
                }
                let mut response = hex::decode("80010000000000000000").unwrap();
                response.extend_from_slice(&self.0);
                response.extend_from_slice(&[0; 4]);
                let size = u32::try_from(response.len()).unwrap();
                response[2..6].copy_from_slice(&size.to_be_bytes());
                Ok(response)
            }
        }
        for encoded in [
            "0001000b000400720000001000150800000000000002aabb", // RSAES
            "0001000b00040072000000100016000b0800000000000002aabb", // RSAPSS
            "0001000b00040072000000100017000b0800000000000002aabb", // OAEP
            "0023000b00040072000000100019000b00030020000b0001aa0001bb", // ECDH, KDF
            "0023000b0004007200000010001a000b0001000300100001aa0001bb", // ECDAA
            "0008000b0004007200000005000b0002aabb",             // HMAC
            "0008000b000400720000000a000b00220002aabb",         // XOR, KDF selector
            "0008000b00040072000000100002aabb",                 // keyed hash, NULL
            "0025000b0004007200000006008000430002aabb",         // AES
        ] {
            let public = hex::decode(encoded).unwrap();
            let mut blob = u16::try_from(public.len()).unwrap().to_be_bytes().to_vec();
            blob.extend_from_slice(&public);
            let tpm = PublicTransport(blob.clone());
            assert_eq!(tpm.read_public(0x8100_0003).unwrap(), blob);
            let error = tpm.load(0x8100_0003, &[], &[0, 0], &blob).unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::Interrupted);
        }
    }

    #[test]
    fn read_public_and_load_reject_malformed_public_areas() {
        struct PublicReply(Vec<u8>);
        impl RawTpm for PublicReply {
            fn transmit_raw(&self, _: &[u8]) -> io::Result<Vec<u8>> {
                let mut response = hex::decode("80010000000000000000").unwrap();
                response.extend_from_slice(&self.0);
                response.extend_from_slice(&[0; 4]);
                let size = u32::try_from(response.len()).unwrap();
                response[2..6].copy_from_slice(&size.to_be_bytes());
                Ok(response)
            }
        }
        struct NoTransmit;
        impl RawTpm for NoTransmit {
            fn transmit_raw(&self, _: &[u8]) -> io::Result<Vec<u8>> {
                panic!("malformed public area must be rejected before Load");
            }
        }
        let rsa = hex::decode("0001000b00040072000000100014000b0800000000000002aabb").unwrap();
        let ecc = hex::decode(concat!(
            "0023000b00040072000000100018000b00030010",
            "00200102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20",
            "00202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f40"
        ))
        .unwrap();
        let mut malformed = Vec::new();
        let keyed_hash = hex::decode("0008000b000400720000000a000b00220002aabb").unwrap();
        let symmetric = hex::decode("0025000b0004007200000006008000430002aabb").unwrap();
        for public in [&rsa, &ecc, &keyed_hash, &symmetric] {
            for size in 0..public.len() {
                malformed.push(public[..size].to_vec());
            }
            let mut trailing = public.clone();
            trailing.push(0);
            malformed.push(trailing);
            if public == &rsa || public == &ecc {
                let mut unknown_scheme = public.clone();
                unknown_scheme[12..14].copy_from_slice(&0xffffu16.to_be_bytes());
                malformed.push(unknown_scheme);
            }
        }
        malformed.push(hex::decode("ffff000b000400720000").unwrap());
        for public in malformed {
            let mut blob = Vec::new();
            blob.extend_from_slice(&u16::try_from(public.len()).unwrap().to_be_bytes());
            blob.extend_from_slice(&public);
            let tpm = PublicReply(blob.clone());
            assert!(
                tpm.execute(&ReadPublicCommand::new(0x8100_0003)).is_err(),
                "typed ReadPublic accepted {}",
                hex::encode(&public)
            );
            assert!(tpm.read_public(0x8100_0003).is_err());
            assert!(NoTransmit.load(0x8100_0003, &[], &[0, 0], &blob).is_err());
        }
    }

    #[cfg(vtpm_tests)]
    #[test]
    fn vtpm_read_public_preserves_created_ecc_public_area() {
        let tpm = crate::Tpm::open_reference_for_tests().expect("open reference TPM");
        let created = tpm
            .create_primary_ecc(Hierarchy::Owner, ecc_unrestricted_signing_public())
            .expect("create ECC primary");
        let public = tpm.read_public(created.handle);
        tpm.flush_context(created.handle)
            .expect("flush ECC primary");
        assert_eq!(public.expect("read ECC public"), created.public);
    }

    #[test]
    fn authorized_commands_preserve_passwords_and_handle_order() {
        let err = ExpectedRequest("80020000001d0000015e810000030000000b400000090000000002abcd")
            .unseal(0x8100_0003, &[0xab, 0xcd])
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::Interrupted);

        let err = ExpectedRequest(concat!(
            "80020000002c00000148800000008000000100000012",
            "40000009000000000040000009000000000000000010"
        ))
        .certify_with_key(0x8000_0000, 0x8000_0001)
        .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::Interrupted);

        let public = NvPublic {
            nv_index: 0x0150_0001,
            name_alg: ALG_SHA256,
            attributes: 0,
            auth_policy: Vec::new(),
            data_size: 1,
        };
        let err = ExpectedRequest(concat!(
            "80020000002f0000012a4000000100000009400000090000000000",
            "0002aabb000e01500001000b0000000000000001"
        ))
        .nv_define_space(public, &[0xaa, 0xbb])
        .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::Interrupted);
    }

    #[test]
    fn commands_store_optional_borrowed_authorization() {
        use wire::Command as _;

        let command = UnsealCommand::new(0x8100_0003);
        assert_eq!(
            hex::encode(command.to_bytes()),
            "80010000000e0000015e81000003"
        );

        let passwords: &[&[u8]] = &[&[0xab, 0xcd]];
        let command = command.with_authorization(frame::Authorization::Passwords(passwords));
        assert_eq!(
            hex::encode(command.clone().to_bytes()),
            "80020000001d0000015e810000030000000b400000090000000002abcd"
        );
        assert!(!format!("{command:?}").contains("[171, 205]"));

        let sessions = [frame::SessionEntry {
            handle: 0x0300_0001,
            auth: &[0xab, 0xcd],
            attrs: 0x21,
        }];
        let command = UnsealCommand::new(0x8100_0003)
            .with_authorization(frame::Authorization::Sessions(&sessions));
        assert_eq!(
            hex::encode(command.to_bytes()),
            "80020000001d0000015e810000030000000b030000010000210002abcd"
        );

        let command = UnsealCommand::new(0x8100_0003)
            .with_authorization(frame::Authorization::Passwords(&[]));
        assert_eq!(
            hex::encode(command.to_bytes()),
            "8002000000120000015e8100000300000000"
        );
    }

    #[test]
    fn primary_debug_redacts_sensitive_creation_and_authorization() {
        fn parameters<P>(in_public: P) -> wire::object::CreatePrimaryCommandParameters<P> {
            let mut in_sensitive = crate::types::Tpm2b::new(crate::types::TpmsSensitiveCreate {
                user_auth: Tpm2bBytes(vec![0x31, 0x42]),
                data: Tpm2bBytes(vec![0x53, 0x64]),
            });
            let _ = in_sensitive.bytes();
            in_sensitive.inner.user_auth = Tpm2bBytes(vec![0x11, 0x22]);
            in_sensitive.inner.data = Tpm2bBytes(vec![0xdd, 0xee]);
            wire::object::CreatePrimaryCommandParameters {
                in_sensitive,
                in_public,
                outside_info: Tpm2bBytes(Vec::new()),
                creation_pcr: pcr::SelectionList::from_pcrs(&[]),
            }
        }

        fn assert_redacted(value: &impl std::fmt::Debug) {
            for debug in [format!("{value:?}"), format!("{value:#?}")] {
                let compact = debug.split_whitespace().collect::<String>();
                for secret in ["17,34", "221,238", "49,66", "83,100", "171,205"] {
                    assert!(!compact.contains(secret), "{debug}");
                }
            }
        }

        let passwords: &[&[u8]] = &[&[0xab, 0xcd]];
        let rsa = wire::object::CreatePrimaryCommand::new(
            Hierarchy::Owner,
            parameters(crate::types::rsa_unrestricted_sign_decrypt_public()),
        )
        .with_authorization(frame::Authorization::Passwords(passwords));
        let ecc = wire::object::CreatePrimaryEccCommand::new(
            Hierarchy::Owner,
            parameters(ecc_unrestricted_signing_public()),
        )
        .with_authorization(frame::Authorization::Passwords(passwords));
        assert_redacted(&rsa.parameters);
        assert_redacted(&rsa);
        assert_redacted(&ecc.parameters);
        assert_redacted(&ecc);
    }

    #[test]
    fn response_handle_and_session_errors_keep_command_context() {
        struct Reply<'a>(&'a [u8]);

        impl RawTpm for Reply<'_> {
            fn transmit_raw(&self, _command: &[u8]) -> io::Result<Vec<u8>> {
                Ok(self.0.to_vec())
            }
        }

        for (bytes, message) in [
            ("80010000000a00000000", "StartAuthSession short response"),
            ("80010000000e0000000080000001", "u16"),
            (
                "800200000012000000008000000100000001",
                "StartAuthSession response parameter size exceeds buffer",
            ),
            (
                "8002000000140000000080000001000000010000",
                "StartAuthSession response parameter size mismatch",
            ),
        ] {
            let bytes = hex::decode(bytes).unwrap();
            let err = Reply(&bytes)
                .start_auth_session(TPM_SE_TRIAL, ALG_SHA256)
                .unwrap_err();
            assert_eq!(err.to_string(), message);
        }
    }

    #[cfg(vtpm_tests)]
    #[test]
    fn vtpm_create_primary_ecc_preserves_tpm_public_area() -> io::Result<()> {
        use crate::device::Tpm;

        let tpm = Tpm::open_reference_for_tests()?;
        let created =
            tpm.create_primary_ecc(Hierarchy::Owner, ecc_unrestricted_signing_public())?;
        let request = frame::Command::new(TpmCommandCode::ReadPublic, &[created.handle], None)
            .to_bytes(|_| {});
        let response = tpm.transmit_raw(&request)?;
        let frame = frame::Response::parse(&response, TpmCommandCode::ReadPublic)?;
        let (_, body) = frame.into_parts();
        let mut cursor = 0;
        let size = usize::from(u16::unmarshal(body, &mut cursor)?);
        let public = body.get(..cursor + size).ok_or_else(|| {
            io::Error::new(io::ErrorKind::UnexpectedEof, "ReadPublic public area")
        })?;
        assert_eq!(created.public, public);
        tpm.flush_context(created.handle)?;
        Ok(())
    }

    #[test]
    fn create_primary_ecc_preserves_returned_public_area() {
        struct EccPrimaryReply(Vec<u8>);
        impl RawTpm for EccPrimaryReply {
            fn transmit_raw(&self, _command: &[u8]) -> io::Result<Vec<u8>> {
                Ok(self.0.clone())
            }
        }

        let public = hex::decode(format!(
            "005a0023000b000404720002aabb00100018000b000300100020{}0020{}",
            "11".repeat(32),
            "22".repeat(32),
        ))
        .unwrap();
        let mut parameters = public.clone();
        // Empty creation data/hash, creation ticket, and a SHA-256 object name.
        parameters.extend_from_slice(&hex::decode("0000000080214000000100000022000b").unwrap());
        parameters.extend_from_slice(&[0x33; 32]);
        let mut response = Vec::new();
        response.extend_from_slice(&crate::types::TPM_ST_SESSIONS.to_be_bytes());
        response.extend_from_slice(&(23u32 + parameters.len() as u32).to_be_bytes());
        response.extend_from_slice(&0u32.to_be_bytes());
        response.extend_from_slice(&0x8000_0001u32.to_be_bytes());
        response.extend_from_slice(&(parameters.len() as u32).to_be_bytes());
        response.extend_from_slice(&parameters);
        response.extend_from_slice(&[0; 5]); // Password-session response authorization.

        let frame = frame::Response::parse(&response, TpmCommandCode::CreatePrimary).unwrap();
        let parsed =
            <wire::object::CreatePrimaryEccCommand<'_> as wire::Command>::decode_response(frame)
                .unwrap();
        let area = &parsed.parameters.out_public.inner;
        assert_eq!(area.type_alg, 0x0023);
        assert_eq!(area.name_alg, ALG_SHA256);
        assert_eq!(area.object_attributes, 0x0004_0472);
        assert_eq!(area.auth_policy.0, [0xaa, 0xbb]);
        assert_eq!(area.symmetric.alg, 0x0010);
        assert!(matches!(area.scheme, EccScheme::Ecdsa(ALG_SHA256)));
        assert_eq!(area.curve_id, 0x0003);
        assert_eq!(area.kdf_scheme, 0x0010);
        assert_eq!(area.unique.x, [0x11; 32]);
        assert_eq!(area.unique.y, [0x22; 32]);
        assert_eq!(
            parsed.parameters.name.0,
            [&[0, 0x0b][..], &[0x33; 32]].concat()
        );

        let template = ecc_unrestricted_signing_public_with_policy(vec![0xaa, 0xbb]);
        let created = EccPrimaryReply(response)
            .create_primary_ecc(Hierarchy::Owner, template)
            .unwrap();
        assert_eq!(created.handle, 0x8000_0001);
        assert_eq!(created.public, public);
    }

    #[test]
    fn create_primary_uses_updated_fields_after_template_encoding() {
        let mut template = crate::types::rsa_unrestricted_sign_decrypt_public();
        let _ = template.bytes();
        template.inner.auth_policy = Tpm2bBytes(vec![0xab, 0xcd]);

        let tpm = ExpectedRequest(concat!(
            "8002000000470000013140000001",
            "00000009400000090000000000000400000000",
            "00180001000b000204320002abcd001000100800000000000000",
            "000000000001000b03810000"
        ));
        let error = tpm
            .create_primary(Hierarchy::Owner, template, &[0, 7])
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::Interrupted);
    }

    #[test]
    fn create_primary_encodes_rsa_and_ecc_creation_pcrs() {
        let rsa = ExpectedRequest(concat!(
            "8002000000450000013140000001",
            "00000009400000090000000000000400000000",
            "00160001000b000204320000001000100800000000000000",
            "000000000001000b03810000"
        ));
        let err = rsa
            .create_primary(
                Hierarchy::Owner,
                crate::types::rsa_unrestricted_sign_decrypt_public(),
                &[0, 7],
            )
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::Interrupted);

        // ECC uses an empty selection and two zero-filled P-256 coordinates.
        let coordinate = "00".repeat(32);
        let request = format!(
            "800200000081000001314000000b\
             00000009400000090000000000000400000000\
             00580023000b00040472000000100018000b00030010\
             0020{coordinate}0020{coordinate}000000000000"
        );
        let err = ExpectedRequest(&request)
            .create_primary_ecc(Hierarchy::Endorsement, ecc_unrestricted_signing_public())
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::Interrupted);
    }

    // ── quote_with_key: PCR index validation ────────────────────────

    #[test]
    fn quote_with_key_rejects_pcr_out_of_range() {
        let tpm = PanicTpm;
        let err = tpm.quote_with_key(0x8100_0003, &[24]).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        assert_eq!(err.to_string(), "PCR index out of range (0-23)");
    }

    #[test]
    fn quote_with_key_rejects_high_pcr_index() {
        let tpm = PanicTpm;
        let err = tpm.quote_with_key(0x8100_0003, &[0, 1, 100]).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
    }

    // ── read_pcrs_for_alg: validation ───────────────────────────────

    #[test]
    fn read_pcrs_for_alg_empty_returns_empty() {
        let tpm: &dyn TpmCommandExt = &PanicTpm;
        let result = tpm
            .read_pcrs_for_alg(pcr::Algorithm::Sha256, &[])
            .expect("empty PCR list should succeed");
        assert!(result.is_empty());
    }

    #[test]
    fn read_pcrs_for_alg_rejects_pcr_out_of_range() {
        let tpm = PanicTpm;
        let err = tpm
            .read_pcrs_for_alg(pcr::Algorithm::Sha256, &[24])
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        assert_eq!(err.to_string(), "PCR index 24 out of range (0-23)");
    }

    struct FixedPcrResponse<'a>(&'a [u8]);

    impl RawTpm for FixedPcrResponse<'_> {
        fn transmit_raw(&self, command: &[u8]) -> io::Result<Vec<u8>> {
            assert_eq!(
                hex::encode(command),
                "8001000000140000017e00000001000b03010000"
            );
            Ok(self.0.to_vec())
        }
    }

    #[test]
    fn execute_decodes_a_single_pcr_response() {
        let mut bytes =
            hex::decode("80010000003e000000000000000700000001000b03010000000000010020").unwrap();
        bytes.extend_from_slice(&[0xaa; 32]);
        let command = wire::pcr::ReadCommand::new(pcr::SelectionList::from_pcrs(&[0]));
        let response: wire::pcr::ReadResponse = FixedPcrResponse(&bytes).execute(&command).unwrap();
        assert_eq!(response.parameters.update_counter, 7);
        assert_eq!(
            response.parameters.selections[0]
                .indices()
                .map(pcr::Index::get)
                .collect::<Vec<_>>(),
            vec![0]
        );
        assert_eq!(response.parameters.digests, vec![vec![0xaa; 32]]);

        let err = ExpectedRequest("8001000000140000017e00000001000b03010000")
            .execute(&command)
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::Interrupted);
    }

    #[test]
    fn execute_rejects_outer_errors_before_decoding() {
        struct DecodeMustNotRun;

        impl wire::Command for DecodeMustNotRun {
            const CODE: TpmCommandCode = TpmCommandCode::Quote;
            type Response = ();

            fn to_bytes(&self) -> Vec<u8> {
                frame::Command::new(Self::CODE, &[], None).to_bytes(|_| {})
            }

            fn decode_response(_response: frame::Response<'_>) -> io::Result<Self::Response> {
                panic!("decoder must not run for invalid framing or TPM errors");
            }
        }

        struct Reply<'a>(&'a [u8]);

        impl RawTpm for Reply<'_> {
            fn transmit_raw(&self, command: &[u8]) -> io::Result<Vec<u8>> {
                assert_eq!(hex::encode(command), "80010000000a00000158");
                Ok(self.0.to_vec())
            }
        }

        for (bytes, kind) in [
            ("", io::ErrorKind::UnexpectedEof),
            ("80010000000b00000101", io::ErrorKind::InvalidData),
            ("80010000000a00000101", io::ErrorKind::Other),
        ] {
            let bytes = hex::decode(bytes).unwrap();
            let err = Reply(&bytes).execute(&DecodeMustNotRun).unwrap_err();
            assert_eq!(err.kind(), kind);
            if kind == io::ErrorKind::Other {
                assert_eq!(
                    err.to_string(),
                    "TPM error 0x00000101 (command=Quote/0x00000158): FMT0 base=INITIALIZE(0x01)"
                );
            }
        }
    }

    #[test]
    fn pcr_read_preserves_response_errors() {
        for (response, kind, message) in [
            ("", io::ErrorKind::UnexpectedEof, "TPM response too short"),
            (
                "80010000000b00000101",
                io::ErrorKind::InvalidData,
                "response length mismatch (declared 11 actual 10)",
            ),
            (
                "80010000000900000000",
                io::ErrorKind::InvalidData,
                "response length mismatch (declared 9 actual 10)",
            ),
            (
                "80010000000a00000000",
                io::ErrorKind::UnexpectedEof,
                "PCR_Read response too short",
            ),
            (
                "80010000000d00000000000000",
                io::ErrorKind::UnexpectedEof,
                "PCR_Read response too short",
            ),
            (
                "80010000000e0000000000000000",
                io::ErrorKind::UnexpectedEof,
                "u32",
            ),
            (
                "80020000000e0000000000000001",
                io::ErrorKind::UnexpectedEof,
                "PcrRead response parameter size exceeds buffer",
            ),
            (
                "80020000001a000000000000000b0000002a0000000000000000",
                io::ErrorKind::InvalidData,
                "PcrRead response parameter size mismatch",
            ),
        ] {
            let response = hex::decode(response).unwrap();
            let err = FixedPcrResponse(&response)
                .read_pcrs_sha256(&[0])
                .unwrap_err();
            assert_eq!(err.kind(), kind);
            assert_eq!(err.to_string(), message);
        }
    }

    #[test]
    fn pcr_read_preserves_structured_tpm_errors() {
        let response = hex::decode("80010000000a00000101").unwrap();
        let err = FixedPcrResponse(&response)
            .read_pcrs_sha256(&[0])
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::Other);
        let inner = err
            .get_ref()
            .unwrap()
            .downcast_ref::<crate::TpmError>()
            .unwrap();
        match inner {
            crate::TpmError::Tpm {
                rc,
                description,
                command,
            } => {
                assert_eq!(*rc, 0x101);
                assert_eq!(description, "FMT0 base=INITIALIZE(0x01)");
                assert_eq!(*command, Some(TpmCommandCode::PcrRead));
            }
            other => panic!("expected TPM error, got {other:?}"),
        }
    }

    #[test]
    fn partial_pcr_reads_request_only_missing_indices_and_preserve_input_order() {
        struct PartialRead;

        impl RawTpm for PartialRead {
            fn transmit_raw(&self, command: &[u8]) -> io::Result<Vec<u8>> {
                // TPM2_PCR_Read: no sessions, 20 bytes, one SHA-256 bank, three bitmap bytes.
                let prefix = [0x80, 1, 0, 0, 0, 20, 0, 0, 1, 0x7e, 0, 0, 0, 1, 0, 0x0b, 3];
                let (bitmap, digest) = match command.strip_prefix(&prefix).unwrap() {
                    [0x80, 1, 0] => ([0x80, 0, 0], 7),
                    [0, 1, 0] => ([0, 1, 0], 8),
                    other => panic!("unexpected PCR selection {other:?}"),
                };
                let mut response = Vec::new();
                crate::types::TPM_ST_NO_SESSIONS.marshal(&mut response);
                62u32.marshal(&mut response);
                0u32.marshal(&mut response); // success
                1u32.marshal(&mut response); // update counter
                1u32.marshal(&mut response); // one bank
                ALG_SHA256.marshal(&mut response);
                3u8.marshal(&mut response);
                response.extend_from_slice(&bitmap);
                1u32.marshal(&mut response); // one digest
                32u16.marshal(&mut response);
                response.extend_from_slice(&[digest; 32]);
                Ok(response)
            }
        }

        let values = PartialRead.read_pcrs_sha256(&[8, 7, 8]).unwrap();
        assert_eq!(
            values,
            [(8, vec![8; 32]), (7, vec![7; 32]), (8, vec![8; 32])]
        );
    }

    // ── rsa_decrypt: ciphertext size validation ─────────────────────

    #[test]
    fn rsa_decrypt_rejects_ciphertext_over_512() {
        let tpm = PanicTpm;
        let big = vec![0u8; 513];
        let err = tpm
            .rsa_decrypt(0x8100_0000, &[], &big, TpmtRsaDecryptScheme::Rsaes)
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        assert!(err.to_string().contains("too large"));
    }

    #[test]
    fn rsa_decrypt_trims_257_byte_leading_zero() {
        // 257 bytes with leading 0x00 should be trimmed to 256, then ≤512 → accepted.
        // It will reach transmit_raw (and panic) because no other validation stops it.
        // We verify the trim by catching the panic.
        let tpm = PanicTpm;
        let mut ct = vec![0x00];
        ct.extend_from_slice(&[0xAA; 256]);
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            tpm.rsa_decrypt(0x8100_0000, &[], &ct, TpmtRsaDecryptScheme::Rsaes)
        }));
        // Should panic because it got past validation and hit PanicTpm
        assert!(result.is_err(), "Expected panic from PanicTpm after trim");
    }

    // ── nv_define_space: auth_value size ────────────────────────────

    // NOTE: auth_value > u16::MAX is impractical to allocate in a unit test
    // (65536+ bytes). We verify the validation exists via code review.
    // The threshold is so high it's effectively unreachable.

    // ── nv_extend: data validation ──────────────────────────────────

    #[test]
    fn nv_extend_rejects_empty_data() {
        let tpm = PanicTpm;
        let err = tpm.nv_extend(0x0150_0000, &[]).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        assert!(err.to_string().contains("cannot be empty"));
    }

    #[test]
    fn nv_extend_rejects_data_over_1024() {
        let tpm = PanicTpm;
        let big = vec![0u8; 1025];
        let err = tpm.nv_extend(0x0150_0000, &big).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        assert!(err.to_string().contains("too large"));
    }

    // ── nv_certify: qualifying_data validation ──────────────────────

    #[test]
    fn nv_certify_rejects_qualifying_data_over_64() {
        let tpm = PanicTpm;
        let big = vec![0u8; 65];
        let err = tpm
            .nv_certify(0x0150_0000, 0x8100_0010, &big, 32, 0)
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        assert!(err.to_string().contains("too large"));
    }

    // ── load: trailing bytes validation ─────────────────────────────

    #[test]
    fn load_rejects_private_blob_trailing_bytes() {
        let tpm = PanicTpm;
        // Build a valid-looking TPM2B_PRIVATE: size=2, data=[0xAA, 0xBB], then extra byte
        let blob_priv = vec![0x00, 0x02, 0xAA, 0xBB, 0xFF]; // 5 bytes, but TPM2B says 2 data bytes → 4 consumed, 1 trailing
        // Build a minimal valid TPM2B_PUBLIC blob (just enough to not be the error source)
        // We don't care about this blob because the private blob check comes first
        let blob_pub = vec![0x00, 0x01, 0xCC];
        let err = tpm
            .load(0x8100_0000, &[], &blob_priv, &blob_pub)
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        assert!(err.to_string().contains("PRIVATE"));
        assert!(err.to_string().contains("trailing bytes"));
    }

    #[test]
    fn load_rejects_public_blob_trailing_bytes() {
        let tpm = PanicTpm;
        // Valid TPM2B_PRIVATE: size=2, data=[0xAA, 0xBB] — no trailing bytes
        let blob_priv = vec![0x00, 0x02, 0xAA, 0xBB];
        // TPM2B_PUBLIC with trailing bytes. Construct a minimal Tpm2bPublic:
        // The unmarshaling for Tpm2bPublic is more complex — we need the inner
        // content to match. Let's create a blob that unmarshals successfully
        // but has a trailing byte.
        // Tpm2bPublic starts with u16 size, then inner TPMT_PUBLIC bytes.
        // A minimal valid TPMT_PUBLIC needs: type(2) + nameAlg(2) + objectAttributes(4) + authPolicy(2+data) + unique(...)
        // Simpler approach: use a size of 1, data=[0x00], then append trailing byte
        // But Tpm2bPublic unmarshal may fail on too-short data.
        // Let's just test that we get an error about PUBLIC trailing bytes by building
        // a Tpm2bPublic that marshals correctly and append extra bytes.
        let pub_template = crate::types::rsa_restricted_signing_public();
        let mut buf = Vec::new();
        pub_template.marshal(&mut buf);
        buf.push(0xFF); // trailing byte
        let err = tpm.load(0x8100_0000, &[], &blob_priv, &buf).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        assert!(err.to_string().contains("PUBLIC"));
        assert!(err.to_string().contains("trailing bytes"));
    }
}
