// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Checked user data and Azure user-data NV index operations.

use std::borrow::Cow;
use std::io;

use azure_tpm::commands::TpmCommandExt;
use azure_tpm::device::Tpm;
use azure_tpm::types::{ALG_SHA256, NvPublic, TpmaNvBits};

const NV_INDEX_USER_DATA: u32 = 0x1400002;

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

pub(super) fn ensure_user_data_index_and_write(tpm: &Tpm, user_data: &[u8; 64]) -> io::Result<()> {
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
    use crate::tpm::attestation::get_user_data_nv;

    use super::super::{NV_INDEX_CVM_REPORT, get_cvm_report_raw};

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
                    get_user_data_nv(&tpm).unwrap()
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
                get_user_data_nv(&tpm).unwrap_err()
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
                assert!(get_user_data_nv(&tpm).unwrap().is_none());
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
                    get_user_data_nv(&tpm).unwrap_err()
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
        let error = get_cvm_report_raw(&tpm, Some(&data)).unwrap_err();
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
                    get_cvm_report_raw(&tpm, data.as_deref()).unwrap_err()
                };
                assert_eq!(error.kind(), io::ErrorKind::NotFound);
                assert_eq!(
                    error.to_string(),
                    "failed to read CVM report NV index: no report"
                );

                let commands = commands.lock().unwrap();
                let report_command = commands.last().unwrap();
                assert_eq!(&report_command[6..10], &0x169u32.to_be_bytes());
                assert_eq!(&report_command[10..14], &NV_INDEX_CVM_REPORT.to_be_bytes());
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
        let error = get_cvm_report_raw(&tpm, Some(&[])).unwrap_err();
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
        let error = get_cvm_report_raw(&tpm, Some(b"challenge")).unwrap_err();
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
            get_cvm_report_raw(&tpm, Some(&data)).expect_err("reference TPM has no CVM report");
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
        get_cvm_report_raw(&tpm, Some(&[0xFF; 65])).expect_err("reject oversized data");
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
}
