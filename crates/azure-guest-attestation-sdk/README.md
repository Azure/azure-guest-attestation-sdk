# Azure Guest Attestation SDK

[![Crates.io](https://img.shields.io/crates/v/azure-guest-attestation-sdk.svg)](https://crates.io/crates/azure-guest-attestation-sdk)
[![Documentation](https://docs.rs/azure-guest-attestation-sdk/badge.svg)](https://docs.rs/azure-guest-attestation-sdk)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)

Rust implementation of the Azure Attestation SDK for Confidential VMs (CVM) and TrustedLaunch VMs, providing TPM 2.0 operations and TEE attestation capabilities.

## Features

- **TPM 2.0 Command Support**: Full implementation of key TPM commands
  - Key management (CreatePrimary, Load, EvictControl)
  - Signing and verification (Sign, VerifySignature, Quote, Certify)
  - PCR operations (PCR_Read, PolicyPCR)
  - NV storage (NV_Read, NV_Write, NV_DefineSpace)
  - Cryptographic operations (RSA_Decrypt)
- **ECC Support**: ECDSA P-256 signing keys
- **TEE Report Parsing**: Intel TDX, AMD SEV-SNP, VBS
- **High-level `AttestationClient` API** with MAA integration
- **TDX endorsement retrieval** from Azure THIM (`endorsement` module / `ThimClient`)
- **COSE_Sign1 payload extraction** (`cose` module — RFC 9052, no external CBOR crate)
- **TrustedLaunch VM support** — auto-detected when CVM report is absent
- **Stateless `parse` module** for offline report inspection
- **Cross-Platform**: Windows and Linux support
- **Optional SymCrypt backend** for primitives, TLS, and offline verification;
  see [setup and offline backend selection](../../doc/symcrypt.md).

## Installation

Add to your `Cargo.toml`:

```toml
[dependencies]
azure-guest-attestation-sdk = "0.2"
```

## Quick Start

### One-shot Attestation

```rust
use azure_guest_attestation_sdk::{AttestationClient, Provider};

let client = AttestationClient::new()?;
let result = client.attest_guest(
    Provider::maa("https://sharedeus.eus.attest.azure.net"),
    None,
)?;
println!("Token: {}", result.token.unwrap_or_default());
```

### Binding guest RuntimeData to the TPM quote

Every guest request includes `RuntimeData`, even when no client data is
provided. Pass a JSON object in `AttestOptions::client_payload` to include
additional fields in the data covered by the TPM quote:

```rust
use azure_guest_attestation_sdk::{AttestOptions, AttestationClient, Provider};

let client = AttestationClient::new()?;
let options = AttestOptions {
    client_payload: Some(r#"{"nonce":"challenge","attempt":1}"#.into()),
    ..Default::default()
};
let result = client.attest_guest(Provider::Loopback, Some(&options))?;
```

`RuntimeData` replaces the top-level OS fields and
`ClientPayload` with one unpadded base64url string. Its JSON object preserves
client field types and includes detected `OsInfo` and the VM's `ArmID` from
IMDS. If IMDS is unavailable, the SDK warns and omits `ArmID`. Neither field
can be supplied by the caller. A malformed or non-object payload is an error.

The default digest is SHA-384. To use SHA-256, configure the client with
`client.with_runtime_data_hash(RuntimeDataHashAlgorithm::Sha256)`. The
provider must verify the TPM quote and compare its signed `extraData` with
the digest of the **exact decoded bytes**, without reserializing the JSON.
There is no fallback to an unbound request. For TEE-bound data, use
`AttestOptions::user_data` instead.

### Decomposed Evidence Collection

To build a request without submitting it, collect CVM evidence first. Pass
`None` instead of CVM evidence for TrustedLaunch.

```rust
use azure_guest_attestation_sdk::{AttestOptions, AttestationClient};

let client = AttestationClient::new()?;
let cvm_evidence = client.get_cvm_evidence(None)?;
let options = AttestOptions {
    client_payload: Some(r#"{"nonce":"challenge"}"#.into()),
    pcr_selection: Some(vec![0, 1, 2, 7]),
    ..Default::default()
};
let report = client.create_attestation_report(Some(&cvm_evidence), None, Some(&options))?;
println!("Request JSON: {}", report.json);
```

**Migration:** Remove the `DeviceEvidence` argument from
`create_attestation_report`. The method now collects a fresh TPM quote after
preparing `RuntimeData`. `get_device_evidence` is for standalone TPM evidence
only. Set TEE `user_data` on `CvmEvidenceOptions` when collecting CVM evidence,
not when assembling the report.

### Low-level TPM Usage

```rust
use azure_guest_attestation_sdk::tpm::{Tpm, TpmCommandExt};
use azure_guest_attestation_sdk::tpm::attestation::get_cvm_report;

// Open the platform TPM
let tpm = Tpm::open()?;

// Read PCR values
let pcrs = tpm.read_pcrs_sha256(&[0, 1, 2, 7])?;
for (index, digest) in &pcrs {
    println!("PCR{}: {}", index, hex::encode(digest));
}

// Get CVM attestation report
let (report, claims) = get_cvm_report(&tpm, Some(b"user-data"))?;
```

## Local SNP semantic verification

With `verify`, call `verify::verify_snp_report()` with the raw SNP report and
VCEK PEM chain. It checks supported report structure, signatures, pinned AMD
roots, and VCEK product/TCB/HWID bindings. Success does not establish workload
policy approval or non-revocation; `parse::snp_report()` alone is not verification.

See the [SNP verification design](../../doc/snp-verification.md) for supported
formats, compatibility rules, trust boundaries, and tests, or the
[design index](../../doc/README.md) for other topics.

## Testing

The SDK ships with comprehensive tests backed by the
[Microsoft TPM 2.0 Reference Implementation](https://github.com/microsoft/ms-tpm-20-ref-rs)
(`ms-tpm-20-ref`), an in-process virtual TPM that enables deterministic,
hardware-independent testing. It is activated with the custom `--cfg vtpm_tests`
flag (set via `RUSTFLAGS`); the published crate never depends on it.

### Recommended: cargo-nextest (parallel)

```bash
# Install once
cargo install cargo-nextest

# Run all tests (from workspace root – uses alias defined in .cargo/config.toml)
RUSTFLAGS="--cfg vtpm_tests" cargo nt

# Or explicitly
RUSTFLAGS="--cfg vtpm_tests" cargo nextest run -p azure-guest-attestation-sdk
```

`cargo-nextest` runs each test as a **separate process**, so each test gets its
own vTPM instance and tests execute fully in parallel.

### Fallback: cargo test

```bash
RUSTFLAGS="--cfg vtpm_tests" cargo test -p azure-guest-attestation-sdk --lib
```

The reference TPM uses a process-global singleton with Mutex serialization,
so multi-threaded execution within `cargo test` is also safe.

### Unit tests only (no vTPM)

```bash
cargo test --lib
```

### Code quality

```bash
# Format check
cargo fmt --check

# Lint (includes vtpm-test targets)
RUSTFLAGS="--cfg vtpm_tests" cargo clippy -p azure-guest-attestation-sdk --all-targets -- -D warnings
```

### vTPM Build Requirements

- **Perl** (for vendored OpenSSL build): [Strawberry Perl](https://strawberryperl.com/) on Windows
- On Windows with conflicting Perl installations, set:
  `$env:PERL5LIB = "C:\Strawberry\perl\lib;C:\Strawberry\perl\vendor\lib;C:\Strawberry\perl\site\lib"`

## Module Structure

| Module | Description |
|--------|-------------|
| `client` | `AttestationClient` — high-level API, `DeviceEvidence`, `CvmEvidence`, `Provider` |
| `cose` | Minimal COSE_Sign1 parser (RFC 9052) — extracts payload from CBOR-encoded envelopes |
| `endorsement` | `ThimClient` for TDX endorsement retrieval from Azure THIM, `EndorsementResponse` |
| `parse` | Stateless parsing (reports, quotes, JWT tokens) |
| `tpm` | Re-exports from `azure-tpm` (device, commands, types, helpers, event_log) |
| `tpm::attestation` | Azure-specific: AK management, CVM reports, PCR quotes, ephemeral keys, ECC signing |
| `tee_report` | TEE-specific report parsing (TDX, SNP, VBS) |
| `guest_attest` | Provider abstractions, submission helpers (`submit_to_provider`, `submit_tee_only`), attestation types |

## Developer Setup

```powershell
# Windows
.\scripts\setup.ps1

# Linux/macOS
./scripts/setup.sh
```

## License

MIT License - see [LICENSE](../../LICENSE)
