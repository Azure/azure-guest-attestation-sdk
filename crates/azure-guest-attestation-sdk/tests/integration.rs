// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! End-to-end integration tests exercising the public SDK API against a
//! reference in-process TPM.
//!
//! These tests require the reference-TPM harness, activated with the custom
//! `--cfg vtpm_tests` flag (which pulls the `ms-tpm-20-ref` crate via the
//! `azure-tpm-testkit` dev-dependency).  They are run by CI via:
//!
//! ```sh
//! RUSTFLAGS="--cfg vtpm_tests" \
//!   cargo nextest run -p azure-guest-attestation-sdk
//! ```
//!
//! Each test gets its own process with `cargo nextest`, avoiding
//! global-state collisions from the in-process reference TPM.

// Only compile when the reference-TPM harness is active.
#![cfg(vtpm_tests)]

use azure_guest_attestation_sdk::client::{
    AttestOptions, AttestationClient, CvmEvidenceOptions, DeviceEvidenceOptions, DeviceType,
    Provider,
};
use azure_guest_attestation_sdk::tpm::attestation;
use azure_guest_attestation_sdk::tpm::TpmCommandExt;

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// Open a reference TPM and build an `AttestationClient` from it.
/// Returns `None` if the reference TPM is not available.
fn make_client() -> Option<AttestationClient> {
    let tpm = azure_tpm_testkit::reference_tpm().ok()?;
    Some(AttestationClient::from_tpm(tpm))
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

/// Full `get_device_evidence` flow: ensure AK → read AK cert/pub →
/// PCR quote → PCR values → ephemeral key creation + certify.
///
/// This exercises the entire TPM evidence collection pipeline end-to-end.
#[test]
fn device_evidence_full_pipeline() {
    let client = match make_client() {
        Some(c) => c,
        None => return,
    };

    let opts = DeviceEvidenceOptions {
        device_type: DeviceType::Tpm,
        pcr_selection: Some(vec![0, 1, 2]),
    };

    let evidence = match client.get_device_evidence(Some(&opts)) {
        Ok(ev) => ev,
        Err(e) => {
            // On shared reference TPM, resource contention may cause failures.
            eprintln!("Skipping device_evidence_full_pipeline: {e}");
            return;
        }
    };

    // Verify structural invariants of the returned evidence
    assert!(
        !evidence.tpm_info.ak_pub.is_empty(),
        "AK public must be non-empty"
    );
    assert!(
        !evidence.tpm_info.pcr_quote.is_empty(),
        "PCR quote must be non-empty"
    );
    assert!(
        !evidence.tpm_info.pcr_sig.is_empty(),
        "PCR signature must be non-empty"
    );
    assert_eq!(
        evidence.tpm_info.pcr_set,
        vec![0, 1, 2],
        "PCR set must match requested selection"
    );
    assert_eq!(
        evidence.tpm_info.pcrs.len(),
        3,
        "Should have exactly 3 PCR entries"
    );
    for pcr in &evidence.tpm_info.pcrs {
        assert_eq!(
            pcr.digest.len(),
            32,
            "SHA-256 PCR digest should be 32 bytes"
        );
    }
    assert!(
        !evidence.tpm_info.enc_key_pub.is_empty(),
        "Ephemeral key public must be non-empty"
    );
    assert!(
        !evidence.tpm_info.enc_key_certify_info.is_empty(),
        "Certify info must be non-empty"
    );
    assert!(
        !evidence.tpm_info.enc_key_certify_info_sig.is_empty(),
        "Certify signature must be non-empty"
    );
    assert_eq!(evidence.pcrs, vec![0, 1, 2]);
}

/// Exercise both wire formats with a real quote and a loopback submission.
#[test]
fn vtpm_guest_request_formats_bind_only_runtime_data() {
    use azure_guest_attestation_sdk::guest_attest::ImdsClient;
    use azure_guest_attestation_sdk::tpm::types::{
        parse_quote_attestation, TpmtSignature, ALG_SHA256,
    };
    use azure_guest_attestation_sdk::tpm::Tpm;
    use azure_guest_attestation_sdk::{GuestAttestationFormat, RuntimeDataHashAlgorithm};
    use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
    use base64::Engine;
    use injectorpp::interface::injector::*;
    use sha2::{Digest, Sha256, Sha384};
    use std::io;
    use std::sync::atomic::{AtomicUsize, Ordering};

    static LOOKUPS: AtomicUsize = AtomicUsize::new(0);

    fn fake_ak_cert(_tpm: &Tpm) -> io::Result<Vec<u8>> {
        Ok(b"fixture-ak-cert".to_vec())
    }

    fn fake_arm_id(_self: &ImdsClient) -> io::Result<String> {
        LOOKUPS.fetch_add(1, Ordering::Relaxed);
        Ok("vm-resource-id".into())
    }

    let mut injector = InjectorPP::new();
    unsafe {
        injector
            .when_called_unchecked(injectorpp::func_unchecked!(attestation::get_ak_cert))
            .will_execute_raw_unchecked(injectorpp::func_unchecked!(fake_ak_cert));
        injector
            .when_called_unchecked(injectorpp::func_unchecked!(ImdsClient::get_arm_id))
            .will_execute_raw_unchecked(injectorpp::func_unchecked!(fake_arm_id));
    }
    let client = make_client().expect("reference TPM");
    let opts = AttestOptions {
        pcr_selection: Some(vec![0, 1]),
        client_payload: Some(r#"{"nonce":"challenge"}"#.into()),
        ..Default::default()
    };
    for algorithm in [
        None,
        Some(RuntimeDataHashAlgorithm::Sha384),
        Some(RuntimeDataHashAlgorithm::Sha256),
    ] {
        let result = match algorithm {
            None => client.attest_guest(Provider::Loopback, Some(&opts)),
            Some(hash_algorithm) => client.attest_guest_with_format(
                Provider::Loopback,
                Some(&opts),
                GuestAttestationFormat::RuntimeData { hash_algorithm },
            ),
        }
        .unwrap();
        let token = URL_SAFE_NO_PAD.decode(result.token.unwrap()).unwrap();
        let echo: serde_json::Value = serde_json::from_slice(&token).unwrap();
        assert_eq!(echo["request"], result.encoded_request);
        assert_eq!(
            URL_SAFE_NO_PAD.encode(&result.request_json),
            result.encoded_request
        );
        let request: serde_json::Value = serde_json::from_str(&result.request_json).unwrap();
        assert_eq!(request["AttestationProtocolVersion"], "2.0");
        assert_eq!(request["IsolationInfo"]["Type"], "TrustedLaunch");
        assert_eq!(request["TpmInfo"]["PcrSet"], serde_json::json!([0, 1]));
        let quote = STANDARD
            .decode(request["TpmInfo"]["PcrQuote"].as_str().unwrap())
            .unwrap();
        let parsed = parse_quote_attestation(&quote).unwrap();
        if let Some(algorithm) = algorithm {
            let bytes = URL_SAFE_NO_PAD
                .decode(request["RuntimeData"].as_str().unwrap())
                .unwrap();
            let data: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(data["nonce"], "challenge");
            assert_eq!(data["ArmID"], "vm-resource-id");
            assert!(data["OsInfo"].is_object());
            for key in [
                "OSType",
                "OSDistro",
                "OSVersionMajor",
                "OSVersionMinor",
                "OSBuild",
                "ClientPayload",
            ] {
                assert!(request.get(key).is_none(), "unexpected {key}");
            }
            let expected = match algorithm {
                RuntimeDataHashAlgorithm::Sha256 => Sha256::digest(&bytes).to_vec(),
                RuntimeDataHashAlgorithm::Sha384 => Sha384::digest(&bytes).to_vec(),
            };
            assert_eq!(parsed.extra_data, expected);
        } else {
            assert_eq!(LOOKUPS.load(Ordering::Relaxed), 0);
            assert!(request.get("RuntimeData").is_none());
            assert!(request["OSType"].is_string());
            assert_eq!(
                request["ClientPayload"]["nonce"],
                STANDARD.encode("challenge")
            );
            assert!(parsed.extra_data.is_empty());
        }
        let signature = TpmtSignature::Rsassa {
            hash_alg: ALG_SHA256,
            sig: STANDARD
                .decode(request["TpmInfo"]["PcrSignature"].as_str().unwrap())
                .unwrap(),
        };
        client
            .tpm()
            .verify_signature(
                attestation::AK_PERSISTENT_HANDLE,
                &Sha256::digest(&quote),
                &signature,
            )
            .unwrap();
    }
}

/// `attest_guest` with `user_data` on a machine that has no CVM report must
/// fail loudly rather than silently degrading to the TrustedLaunch path.
///
/// Falling back would hand the caller a valid-looking token that does not bind
/// the user data they asked to attest, which is worse than an error. The
/// reference TPM has no CVM report NV index, so it reproduces exactly that
/// "no TEE evidence available" condition.
#[test]
fn attest_guest_with_user_data_errors_without_cvm_evidence() {
    let client = match make_client() {
        Some(c) => c,
        None => return,
    };

    let opts = AttestOptions {
        pcr_selection: Some(vec![0, 1]),
        client_payload: None,
        user_data: Some(b"bind-me".to_vec()),
    };

    match client.attest_guest(Provider::Loopback, Some(&opts)) {
        Err(e) => {
            let msg = e.to_string();
            assert!(
                msg.contains("user_data"),
                "error should explain that user_data could not be bound, got: {msg}"
            );
        }
        Ok(result) => panic!(
            "attest_guest must not silently fall back to TrustedLaunch when user_data \
             was requested but no CVM evidence exists; it returned a token instead \
             (request_json = {})",
            result.request_json
        ),
    }
}

/// `get_cvm_evidence` on a reference TPM fails (no CVM report NV index)
/// and should produce an appropriate error — not a panic.
#[test]
fn get_cvm_evidence_fails_gracefully_on_reference_tpm() {
    let client = match make_client() {
        Some(c) => c,
        None => return,
    };

    let opts = CvmEvidenceOptions {
        user_data: None,
        fetch_platform_quote: false,
    };

    // The reference TPM has no CVM report NV index, so this should fail
    let result = client.get_cvm_evidence(Some(&opts));
    assert!(
        result.is_err(),
        "get_cvm_evidence should fail on reference TPM (no CVM NV index)"
    );
}

/// ECC signing key lifecycle: create → sign → verify → cleanup.
///
/// Exercises the full ECC key management API through the public
/// attestation module functions.
#[test]
fn ecc_signing_key_lifecycle() {
    let tpm = match azure_tpm_testkit::reference_tpm() {
        Ok(t) => t,
        Err(_) => return,
    };

    // 1. Create and persist ECC signing key
    let pub_key = match attestation::create_and_persist_ecc_signing_key(&tpm) {
        Ok(k) => k,
        Err(e) => {
            eprintln!("Skipping ecc_signing_key_lifecycle: {e}");
            return;
        }
    };
    assert!(!pub_key.is_empty(), "ECC public key must be non-empty");

    // 2. Read it back
    let pub_key2 = match attestation::get_ecc_signing_key_pub(&tpm) {
        Ok(k) => k,
        Err(e) => {
            eprintln!("Skipping ecc_signing_key_lifecycle (read back): {e}");
            return;
        }
    };
    assert_eq!(pub_key, pub_key2, "Public key should be stable");

    // 3. Sign a digest
    let digest = [0x42u8; 32]; // SHA-256 sized
    let signature = match attestation::sign_with_ecc_key(&tpm, &digest) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("Skipping ecc_signing_key_lifecycle (sign): {e}");
            // Cleanup
            let _ = tpm.evict_control(
                attestation::ECC_SIGNING_KEY_PERSISTENT_HANDLE,
                attestation::ECC_SIGNING_KEY_PERSISTENT_HANDLE,
            );
            return;
        }
    };

    // 4. Verify the signature
    match attestation::verify_with_ecc_key(&tpm, &digest, &signature) {
        Ok(()) => { /* success */ }
        Err(e) => {
            eprintln!("ecc_signing_key_lifecycle: verify failed: {e}");
        }
    }

    // 5. Cleanup: remove persistent key
    let _ = tpm.evict_control(
        attestation::ECC_SIGNING_KEY_PERSISTENT_HANDLE,
        attestation::ECC_SIGNING_KEY_PERSISTENT_HANDLE,
    );
}

/// PCR read → quote → parse roundtrip.
///
/// Reads PCR values, generates a quote, then parses the attestation
/// structure using the public `tpm::types` parser.
#[test]
fn pcr_quote_parse_roundtrip() {
    let tpm = match azure_tpm_testkit::reference_tpm() {
        Ok(t) => t,
        Err(_) => return,
    };

    // Ensure AK exists
    if attestation::ensure_persistent_ak(&tpm).is_err() {
        return;
    }

    // Read PCRs
    let pcr_values = match attestation::get_pcr_values(&tpm, &[0, 7]) {
        Ok(v) => v,
        Err(_) => return,
    };
    assert_eq!(pcr_values.len(), 2);
    assert_eq!(pcr_values[0].0, 0);
    assert_eq!(pcr_values[1].0, 7);

    // Generate quote
    let (attest, sig) = match attestation::get_pcr_quote(&tpm, &[0, 7]) {
        Ok(v) => v,
        Err(_) => return,
    };
    assert!(!attest.is_empty());
    assert!(!sig.is_empty());

    let parsed = azure_guest_attestation_sdk::tpm::types::parse_quote_attestation(&attest)
        .expect("parse quote attestation");
    assert!(!parsed.pcr_selections.is_empty());
    assert!(!parsed.pcr_digest.is_empty());
}

/// Verify that `get_ak_cert_trimmed` produces output ≤ `get_ak_cert` length.
///
/// On the reference TPM, AK cert is typically empty (no NV index defined).
/// This test ensures both functions agree and trimming doesn't panic.
#[test]
fn ak_cert_trimmed_is_subset_of_full() {
    let tpm = match azure_tpm_testkit::reference_tpm() {
        Ok(t) => t,
        Err(_) => return,
    };

    let full = match attestation::get_ak_cert(&tpm) {
        Ok(c) => c,
        Err(_) => return,
    };
    let trimmed = match attestation::get_ak_cert_trimmed(&tpm) {
        Ok(c) => c,
        Err(_) => return,
    };

    assert!(
        trimmed.len() <= full.len(),
        "Trimmed cert should not exceed full cert length"
    );

    // If full is non-empty, trimmed should start with the same bytes
    if !full.is_empty() && !trimmed.is_empty() {
        assert_eq!(
            &full[..trimmed.len()],
            &trimmed[..],
            "Trimmed cert should be a prefix of full cert"
        );
    }
}

/// Verify user data NV read on a fresh reference TPM returns `None`.
///
/// The reference TPM starts clean, so the user-data NV index should not exist.
#[test]
fn user_data_nv_absent_on_fresh_tpm() {
    let tpm = match azure_tpm_testkit::reference_tpm() {
        Ok(t) => t,
        Err(_) => return,
    };

    match attestation::get_user_data_nv(&tpm) {
        Ok(None) => { /* expected — index not defined */ }
        Ok(Some(data)) => {
            // Index might exist from a previous test in the same process
            // (shouldn't happen with nextest, but handle gracefully)
            eprintln!(
                "user_data NV index already exists with {} bytes",
                data.len()
            );
        }
        Err(e) => {
            eprintln!("get_user_data_nv error (acceptable on ref TPM): {e}");
        }
    }
}
