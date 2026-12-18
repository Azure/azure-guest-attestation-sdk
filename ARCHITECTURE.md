# Azure Guest Attestation SDK – Architecture

## Overview

The Azure Guest Attestation SDK is a Rust library for guest attestation on Azure. It supports **Confidential VMs** (Intel TDX, AMD SEV-SNP, VBS) and **TrustedLaunch** VMs.

The SDK is organized as a Cargo workspace with five members:

| Crate | Purpose |
|-------|--------|
| `azure-tpm` | Platform-agnostic TPM 2.0 command interface (device access, commands, types, event log) |
| `azure-guest-attestation-sdk` | Core library — Azure-specific attestation (AK management, CVM reports, TEE parsing, MAA workflows). Depends on `azure-tpm`. |
| `azure-guest-attest` | CLI tool — exercises the SDK for testing and diagnostics |
| `azure-guest-attest-web` | Web UI — browser-based interactive attestation tool (axum + HTML/JS) |
| `azure-tpm-tool` | CLI tool — low-level TPM 2.0 operations (PCR, NV, keys, event log, quotes) using `azure-tpm` directly |

## Layered API

```
┌─────────────────────────────────────────────────────────┐
│  Application / CLI / Web UI / TPM Tool                  │
├─────────────────────────────────────────────────────────┤
│  AttestationClient                                      │
│    .attest_guest()  .attest_platform()  .decrypt_token() │
│    .get_cvm_evidence()  .get_device_evidence()          │
│    .get_endorsement()   .create_attestation_report()    │
├─────────────────────────────────────────────────────────┤
│  parse module (stateless)                               │
│    snp_report  tdx_report  td_quote  attestation_token  │
├─────────────────────────────────────────────────────────┤
│  guest_attest  ·  report  ·  tee_report                 │
│  tpm::attestation (AK, CVM reports, PCR quotes)         │
│  endorsement (ThimClient)  ·  cose (COSE_Sign1 parser) │
│  (provider abstractions, submission helpers, types)     │
├─────────────────────────────────────────────────────────┤
│  azure-tpm crate (platform-agnostic TPM 2.0)            │
│    TpmCommandExt · Tpm device · types · event_log       │
├─────────────────────────────────────────────────────────┤
│  TPM 2.0 device (vTPM / hardware TPM)                   │
│  Azure THIM / IMDS (network)                            │
└─────────────────────────────────────────────────────────┘
```

| Level | Entry point | Description |
|-------|------------|-------------|
| **High** | `AttestationClient::attest_guest` | One-shot: collect evidence → build report → submit → token |
| **Mid** | `get_cvm_evidence`, `get_endorsement`, `create_attestation_report` | Collect CVM evidence and build a guest request without submission |
| **Low** | `tpm`, `tee_report`, `report`, `endorsement`, `cose` | Direct TPM commands, TEE report parsing, THIM client, COSE parser |
| **Parse** | `parse` module | Stateless parsing of reports, quotes, and tokens |

### Attestation Flow (decomposed)

`AttestationClient::attest_guest()` follows these steps:

```
1. Validate client fields      → JSON object, no OsInfo or ArmID overrides
2. get_cvm_evidence()          → CvmEvidence (TEE report, runtime claims)
                                  Falls back to TrustedLaunch when CVM
                                  report NV index is absent.
3. Serialize RuntimeData       → client fields, detected OsInfo, optional IMDS ArmID
4. Collect TPM evidence        → quote the digest and build the JSON request body
5. submit_to_provider()        → token (with retry + backoff)
```

Both `attest_guest()` and `create_attestation_report()` use the same report
builder. It hashes the serialized bytes once with SHA-384 (default) or SHA-256
and supplies the digest as `TPM2_Quote.qualifyingData`. The signed `extraData`
therefore covers the same bytes sent as unpadded base64url `RuntimeData`.
The TEE's `IsolationInfo.Evidence.RunTimeData` is a separate set of claims.

`attest_platform()` (TEE-only, no TPM evidence) follows a similar pattern:

```
1. get_cvm_evidence()                      → CvmEvidence
2. build_tee_only_payload_from_evidence()  → JSON payload
3. submit_tee_only()                       → token
```

## Module Map

```
crates/azure-tpm/src/               # Platform-agnostic TPM 2.0 crate
├── lib.rs            # Crate root — module declarations, re-exports
├── device.rs         # Platform TPM access (Linux /dev/tpmrm0, Windows TBS, ref TPM)
├── commands.rs       # TpmCommandExt trait — high-level TPM operations
├── types.rs          # TPM 2.0 structures and marshaling
├── helpers.rs        # Command buffer building utilities
└── event_log.rs      # TCG event log parsing

crates/azure-guest-attestation-sdk/src/
├── lib.rs            # Crate root — module declarations, re-exports, tracing init
├── client.rs         # AttestationClient, Provider, options & result types
├── cose.rs           # Minimal COSE_Sign1 parser (RFC 9052) — no external CBOR crate
├── endorsement.rs    # ThimClient — TDX endorsement retrieval from Azure THIM
├── parse.rs          # Stateless parsing functions (no TPM / network)
├── guest_attest/
│   ├── mod.rs        # Attestation types, payload builders, TCG log collection
│   ├── provider.rs   # AttestationProvider trait, MaaProvider, LoopbackProvider
│   └── imds.rs       # ImdsClient for platform endorsements (VCEK chain, TD Quote)
├── report.rs         # CvmAttestationReport, CvmReportType, RuntimeClaims
├── tee_report/
│   ├── mod.rs        # Pretty-print dispatchers
│   ├── snp.rs        # AMD SEV-SNP report structures
│   ├── tdx.rs        # Intel TDX report structures (TDREPORT_STRUCT)
│   ├── td_quote.rs   # TDX quote v4/v5 parser
│   └── vbs.rs        # VBS report structures
└── tpm/
    ├── mod.rs         # Re-exports from azure-tpm + attestation module
    └── attestation.rs # Azure-specific: AK management, CVM reports, PCR quotes, ephemeral keys
```

## Key Design Decisions

### azure-tpm is a separate crate

Platform-agnostic TPM 2.0 primitives (device access, command execution, type marshaling, event log parsing) live in the `azure-tpm` crate. The SDK depends on `azure-tpm` and re-exports its modules under `azure_guest_attestation_sdk::tpm::*` for backward compatibility. Azure-specific attestation logic (AK management, CVM report retrieval, NV index constants) stays in the SDK's `tpm::attestation` module. This separation allows `azure-tpm` to be used independently by projects that need TPM access without Azure attestation.

### AttestationClient owns the TPM

`AttestationClient` holds an open `Tpm` handle internally. Callers never need to manage TPM lifecycle or pass device handles around. This keeps the public API simple:

```rust
let client = AttestationClient::new()?;
let result = client.attest_guest(Provider::maa("https://..."), None)?;
```

To collect CVM evidence separately and submit the resulting request yourself:

```rust
let client = AttestationClient::new()?;
let cvm_evidence = client.get_cvm_evidence(None)?;
let options = AttestOptions {
    pcr_selection: Some(vec![0, 1, 2, 7]),
    ..Default::default()
};
let report = client.create_attestation_report(Some(&cvm_evidence), None, Some(&options))?;
// Base64url-encode report.json before calling submit_to_provider().
```

### DeviceEvidence bundles TPM artifacts

`get_device_evidence()` returns standalone `DeviceEvidence` with `TpmInfo` and
the PCR indices. Its quote has empty qualifying data, so it cannot be reused
for guest report creation. `decrypt_token()` recreates the ephemeral key from
the PCR selection rather than retaining a TPM handle.

### Provider is an enum, not a trait

`Provider` is an exhaustive enum (`Maa` / `Loopback`) rather than a `dyn` trait object. This avoids the complexity of trait objects in the public API and makes the provider set explicit.

### Stateless parse module

The `parse` module contains pure functions that operate on byte slices — no TPM, no network. This makes it easy to inspect attestation artifacts offline or in tests.

### vTPM singleton for tests

Tests that use the in-process reference TPM (activated with `--cfg vtpm_tests`) share a single `OnceLock<Mutex<...>>` singleton. This allows full parallelism under `cargo nextest` (process-per-test) while remaining safe under `cargo test` (shared process with mutex serialization). The reference implementation is pulled only for tests — via a cfg-gated dev-dependency in `azure-tpm` and the non-published `azure-tpm-testkit` crate for downstream crates — so the published crates never depend on it.

## TPM Access

| Platform | Device | Notes |
|----------|--------|-------|
| Linux | `/dev/tpmrm0` → `/dev/tpm0` | Kernel resource manager preferred |
| Windows | TBS (TPM Base Services) | Via `windows-sys` crate |
| Tests | `ms-tpm-20-ref` (in-process) | Activated with `--cfg vtpm_tests` |

## Future Work

- **C FFI layer** — A `cdylib` crate with `#[no_mangle]` functions wrapping `AttestationClient` can be added later to support language bindings (Python, C#, Go, etc.) via FFI.
- **Additional providers** — The `Provider` enum can be extended with new variants as needed.
- **Async support** — The current API is synchronous (blocking HTTP via `reqwest::blocking`). An async variant could be added behind a feature flag.