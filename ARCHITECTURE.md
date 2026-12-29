# Azure Guest Attestation SDK – Architecture

## Overview

The Azure Guest Attestation SDK is a Rust library for guest attestation on Azure. It supports **Confidential VMs** (Intel TDX, AMD SEV-SNP, VBS) and **TrustedLaunch** VMs.

The SDK is organized as a Cargo workspace with six members:

| Crate | Purpose |
|-------|--------|
| `azure-tpm` | Platform-agnostic TPM 2.0 command interface (device access, commands, types, event log) |
| `azure-guest-attestation-sdk` | Core library — Azure-specific attestation (AK management, CVM reports, TEE parsing, MAA workflows). Depends on `azure-tpm`. |
| `azure-guest-attest` | CLI tool — exercises the SDK for testing and diagnostics |
| `azure-guest-attest-web` | Web UI — browser-based interactive attestation tool (axum + HTML/JS) |
| `azure-guest-local-verify` | CLI tool — verifies SNP and TDX attestation evidence offline |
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
| **Mid** | `get_cvm_evidence`, `get_device_evidence`, `get_endorsement`, `create_attestation_report` | Collect and assemble artifacts separately |
| **Low** | `tpm`, `tee_report`, `report`, `endorsement`, `cose` | Direct TPM commands, TEE report parsing, THIM client, COSE parser |
| **Parse** | `parse` module | Stateless parsing of reports, quotes, and tokens |

### Attestation Flow (decomposed)

`AttestationClient::attest_guest()` is the highest-level API. Internally it follows
these steps, each of which can also be called independently:

```
1. Resolve PCR selection    → explicit (AttestOptions::pcr_selection) or OS default
2. get_cvm_evidence()          → CvmEvidence (TEE report, runtime claims)
                                  Falls back to TrustedLaunch when CVM
                                  report NV index is absent.
3. get_device_evidence(opts)   → DeviceEvidence (TpmInfo + ephemeral key handle)
                                  DeviceEvidenceOptions selects device type + PCRs
4. create_attestation_report() → AttestationReport (JSON request body)
5. submit_to_provider()        → token (with retry + backoff)
```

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
├── pcr.rs            # PCR banks, selections and bitmap encoding
├── wire.rs           # TPM command and response layouts by family
├── wire/
│   ├── attestation.rs # TPM2_Quote messages and TPMS_ATTEST quote decoding
│   ├── frame.rs       # Command framing and response length/status checks
│   ├── object.rs      # TPM2_CreatePrimary messages
│   ├── pcr.rs         # TPM2_PCR_Read messages
│   └── session.rs     # TPM2_PolicyPCR messages
├── types.rs          # TPM 2.0 structures and marshaling
├── error.rs          # TPM errors and response-code classification
├── helpers.rs        # Compatibility error extraction and diagnostic formatting
└── event_log.rs      # TCG event log parsing

crates/azure-guest-attestation-sdk/src/
├── lib.rs            # Crate root — module declarations, re-exports, tracing init
├── client.rs         # AttestationClient, Provider, options & result types
├── cose.rs           # Minimal COSE_Sign1 parser (RFC 9052) — no external CBOR crate
├── crypto.rs         # AES-GCM backend for token decryption
├── endorsement.rs    # ThimClient — TDX endorsement retrieval from Azure THIM
├── endpoint.rs       # MAA regional endpoint selection
├── error.rs          # SDK error types
├── evidence.rs       # CVM and TPM evidence, PCR entries and TEE proofs
├── parse.rs          # Stateless parsing functions (no TPM / network)
├── guest_attest/
│   ├── mod.rs        # Attestation types, payload builders, TCG log collection
│   ├── provider.rs   # AttestationProvider trait, MaaProvider, LoopbackProvider
│   └── imds.rs       # ImdsClient for platform endorsements (VCEK chain, TD Quote)
├── report.rs         # CvmAttestationReport, CvmReportType, RuntimeClaims
├── tee_report/
│   ├── mod.rs        # Pretty-print dispatchers
│   ├── fmspc_resolver.rs # FMSPC resolution for TDX endorsements
│   ├── snp.rs        # AMD SEV-SNP report structures
│   ├── tdx.rs        # Intel TDX report structures (TDREPORT_STRUCT)
│   ├── td_quote.rs   # TDX quote v4/v5 parser
│   └── vbs.rs        # VBS report structures
├── verify/           # Offline SNP/TDX verification (feature-gated)
│   ├── crypto/       # Backend-neutral crypto interface and implementations
│   │   ├── mod.rs
│   │   ├── openssl.rs
│   │   ├── symcrypt.rs
│   │   └── windows.rs
│   ├── snp/
│   │   └── vcek.rs   # VCEK leaf-role and report-binding checks (requires an already chain-verified VCEK)
│   ├── mod.rs
│   ├── roots.rs      # Pinned AMD and Intel roots
│   ├── snp.rs        # SNP verification: VCEK chain to pinned AMD root (establishes trust), report signature, then vcek checks
│   └── tdx.rs        # TDX quote and certificate-chain verification
└── tpm/
    ├── mod.rs         # Re-exports from azure-tpm + attestation module
    ├── attestation.rs # Azure-specific: AK management, CVM reports, PCR quotes, ephemeral keys
    └── attestation/
        └── user_data.rs # Private: checked UserData, NV readback and staging
```

## Key Design Decisions

### azure-tpm is a separate crate

Platform-agnostic TPM 2.0 primitives (device access, command execution, type marshaling, event log parsing) live in the `azure-tpm` crate. The SDK depends on `azure-tpm` and re-exports its modules under `azure_guest_attestation_sdk::tpm::*` for backward compatibility. Azure-specific attestation logic (AK management, CVM report retrieval, NV index constants) stays in the SDK's `tpm::attestation` module. This separation allows `azure-tpm` to be used independently by projects that need TPM access without Azure attestation.

### TPM domain modules

Group related types and their operations by domain in `azure-tpm`. Import the
module and qualify short names, for example `pcr::Algorithm` and `pcr::Selection`.
`wire::pcr::ReadCommand` takes a `pcr::SelectionList`. Its `to_bytes()` method
frames a single `TPM2_PCR_Read` without handles or sessions.
`wire::pcr::ReadResponse` decodes one response.
`ReadCommand` implements `wire::Command`, associating its command code with
its owned `ReadResponse`. `TpmCommandExt::execute` encodes and transmits the
request, parses the common response once, and invokes the command's decoder.
The code is declared on the command, not repeated at the execution call site.
`TpmCommandExt::read_pcrs_for_alg` handles partial reads and restores the
caller's ordering, including duplicates.

Other commands use the same `pcr::SelectionList` but belong to the family
whose operation they perform. `wire::session` updates a policy session,
`wire::attestation` describes a quote, and `wire::object` describes primary
object creation. Recording PCRs at creation does not restrict use of the key.
Shared headers, command codes, marshaling traits and command families not yet
moved into `wire` stay in `types`. They also implement `wire::Command`.
The SDK exposes both `tpm::pcr` and `tpm::wire` without requiring a
direct TPM dependency. Its `tpm::attestation` module is for Azure operations,
not decoding TPM wire messages.

`wire::frame::Command` holds a command code and borrows operand handles and
authorization data. `None` omits authorization; `Passwords` encodes one
password session per value, and `Sessions` encodes existing session entries.
The parameter closure appends to the frame, then `to_bytes()` fills in the
total size. It does not transmit, validate authorization requirements or
manage sessions. Existing-session entries retain empty nonces; this is not
a general HMAC-session implementation. An explicitly empty authorization list
still writes a sessions tag and a zero-length authorization area, unlike `None`.

Request types that use authorization store a private
`Option<frame::Authorization<'a>>`. Constructors leave it absent; the consuming
`with_authorization` builder stores a borrowed password or session description
on the same request type. It does not own the TPM session. Existing header
fields are pre-framing metadata: the encoder derives the wire tag from the
stored authorization and the command code from `wire::Command::CODE`.
Requests encoded without authorization do not carry an unused authorization
field. RSA and ECC primary creation have separate typed requests and share
creation parameter encoding and response decoding.

`wire::frame::Response` retains the parsed header and borrows the body after
checking the exact declared length and TPM success status. Its fields are
private, and its `Debug` output omits body bytes. Command-specific decoders
interpret response handles, parameters and authorization areas; the common
frame does not validate tags or authenticate sessions.
All supported command paths use typed execution; only the generic executor
calls `transmit_raw`. The old `check_response` helper is gone.
`error` owns response-code classification and construction of the `TpmError`
embedded in `io::Error`. Existing high-level errors are preserved.
Standalone `from_bytes` decoders retain their historical errors and accepted
lengths, sharing command-specific body decoding with the typed path.

`pcr::Index` checks the supported range (0–23). `pcr::Bitmap` is a bank-independent
set of checked indices: collect `Index` values into it, or use `TryFrom<&[u32]>`
to reject invalid input. `Selection::new(algorithm, bitmap)` associates that
set with a hash bank without further validation. The existing
`SelectionList::from_pcrs` and `from_pcrs_with_alg` constructors still ignore
invalid indices for compatibility.

This separation follows the
[TPM 2.0 Library, Part 2: Structures, version 185](https://cdn.trustedcomputinggroup.org/production/Trusted_Platform_Module_2_0_Library_Part_2_Structures_Version_185_pub_c0a962a931.pdf):
`TPMS_PCR_SELECT` describes a sized index bitmap, `TPMS_PCR_SELECTION` adds a
hash bank, and `TPML_PCR_SELECTION` groups bank selections. `Bitmap` is a domain
set, not a wire structure; its fixed three bytes reflect this crate's 24-PCR
limit, not a universal TPM limit. `Selection` retains `size_of_select` to
preserve the existing wire representation.

In a future breaking release, replace the raw command inputs, lenient
constructors, raw-byte bitmap helper, and public selection fields with the typed
model. Preserve read-result ordering and duplicates independently of set
membership; do not silently change invalid-input policy during that migration.

#### Follow-up: validate TPM response authorization

- [ ] Add request-aware response authorization validation to typed execution.
  Check response tags, authorization-area boundaries, expected session counts,
  and fields appropriate to the supported password and unkeyed policy sessions.
  Cover missing, truncated, unexpected and malformed entries, multiple sessions,
  and commands without authorization. Keep pure wire decoding separate from
  request-aware validation, and document the intentional tightening of accepted
  responses.

Password sessions do not provide response HMACs. Full cryptographic response
authentication is a separate feature requiring a stateful session abstraction
that retains keys and nonces, generates request HMACs and verifies response
HMACs. Until that exists, retain explicit documentation that decoded responses
are not session-authenticated.

### AttestationClient owns the TPM

`AttestationClient` holds an open `Tpm` handle internally. Callers never need to manage TPM lifecycle or pass device handles around. This keeps the public API simple:

```rust
let client = AttestationClient::new()?;
let result = client.attest_guest(Provider::maa("https://..."), None)?;
```

For more control, each step can be called independently:

```rust
let client = AttestationClient::new()?;
let cvm_evidence = client.get_cvm_evidence(None)?;
let device_evidence = client.get_device_evidence(Some(&DeviceEvidenceOptions {
    device_type: DeviceType::Tpm,
    pcr_selection: Some(vec![0, 1, 2, 7]),
}))?;
let report = client.create_attestation_report(&device_evidence, Some(&cvm_evidence), None, None)?;
// submit report.json to your own provider, or use submit_to_provider()
```

### DeviceEvidence bundles TPM artifacts

`DeviceEvidence` wraps the serializable `TpmInfo` (AK cert, PCR quote, ephemeral key, etc.) together with the ephemeral key handle and PCR indices. This ensures the handle — needed later for `decrypt_token()` — is never lost when collecting evidence separately from attestation.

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