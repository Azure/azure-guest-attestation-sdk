# Azure Guest Attestation SDK

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)

Azure Attestation SDK for Confidential VMs (Intel TDX, AMD SEV-SNP) and TrustedLaunch VMs on Azure, providing TPM 2.0 operations and TEE attestation capabilities.

## Documentation

The [design documentation index](doc/README.md) links architecture and
topic-specific design notes. Crate and tool READMEs focus on setup and usage.

See [SymCrypt backend configuration](doc/symcrypt.md) for the optional
Linux/Windows SymCrypt backend, native library prerequisites, and explicit
backend selection for offline verification.

## Repository Structure

```
├── Cargo.toml                      # Workspace root
├── .cargo/config.toml              # Cargo aliases (cargo nt, cargo vt)
├── .config/nextest.toml            # cargo-nextest configuration
├── doc/                           # Design documentation and topic index
├── crates/
│   ├── azure-tpm/                         # Platform-agnostic TPM 2.0 crate
│   └── azure-guest-attestation-sdk/       # Core attestation library (depends on azure-tpm)
└── tools/
    ├── azure-guest-attest/                 # CLI tool — attestation operations
    ├── azure-guest-attest-web/             # Web UI (axum + HTML/JS)
    └── azure-tpm-tool/                     # CLI tool — low-level TPM 2.0 operations
```

## Quick Start

### Prerequisites

- Rust toolchain (install via [rustup](https://www.rust-lang.org/tools/install))
- On Windows: Visual Studio Build Tools (MSVC) with "Desktop development with C++" workload
- On Linux: `build-essential` (or equivalent: `gcc`, `make`, `perl`)
- [cargo-nextest](https://nexte.st/) **0.9.150 or newer** (recommended test runner):
  `cargo install --locked --force --version 0.9.150 cargo-nextest`

### Setup

```powershell
# Windows
.\scripts\setup.ps1

# Linux/macOS
./scripts/setup.sh
```

### Build All

```bash
# From repository root
cargo build --release
```

### Build Individual Crates

```bash
# Library only
cargo build -p azure-guest-attestation-sdk --release

# Attestation CLI tool
cargo build -p azure-guest-attest --release

# TPM CLI tool
cargo build -p azure-tpm-tool --release
```

## Testing

The SDK uses the [Microsoft TPM 2.0 Reference Implementation](https://github.com/microsoft/ms-tpm-20-ref-rs)
as an in-process virtual TPM for deterministic, hardware-independent testing.
It is activated with the custom `--cfg vtpm_tests` flag (set via `RUSTFLAGS`),
which pulls the reference implementation only for tests — the published crates
never depend on it.

### Recommended: cargo-nextest (parallel, process-per-test)

[cargo-nextest](https://nexte.st/) runs each test as a **separate process**, giving
each test its own vTPM instance. Tests run fully in parallel with no thread-safety
concerns.

The repository requires nextest **0.9.150 or newer**, and CI pins 0.9.150.
Older Windows runners can incorrectly mark passing tests as leaky under
parallel execution. Upgrade the runner rather than disabling leak detection,
increasing its timeout, or serializing the tests.

```bash
# Install or upgrade
cargo install --locked --force --version 0.9.150 cargo-nextest

# Run all SDK tests (uses workspace alias)
RUSTFLAGS="--cfg vtpm_tests" cargo nt

# Or explicitly
RUSTFLAGS="--cfg vtpm_tests" cargo nextest run -p azure-guest-attestation-sdk
```

### Fallback: cargo test

The built-in `cargo test` harness runs all tests in a single process.
The reference TPM uses a process-global singleton with Mutex serialization.
Multi-step TPM operations that span multiple commands may encounter transient
state conflicts under multi-threaded execution; affected tests skip gracefully.

> **Note**: `cargo nextest` is the recommended runner for full, reliable coverage.

```bash
# Using workspace alias
RUSTFLAGS="--cfg vtpm_tests" cargo vt

# Or explicitly
RUSTFLAGS="--cfg vtpm_tests" cargo test -p azure-guest-attestation-sdk --lib
```

### Other Test Commands

```bash
# Check formatting
cargo fmt --check

# Run clippy lints (all targets including tests)
cargo clippy -p azure-guest-attestation-sdk --all-targets -- -D warnings

# Unit tests only (no vTPM, no hardware TPM needed)
cargo test -p azure-guest-attestation-sdk --lib
```

### vTPM Test Requirements

Tests activated with `--cfg vtpm_tests` use the in-process reference TPM (`ms-tpm-20-ref`).
Build requirements:

- **Perl** (for vendored OpenSSL build) – [Strawberry Perl](https://strawberryperl.com/) on Windows
- On Windows with conflicting Perl installations (e.g. OS build tools), set:
  ```powershell
  $env:PERL5LIB = "C:\Strawberry\perl\lib;C:\Strawberry\perl\vendor\lib;C:\Strawberry\perl\site\lib"
  ```

## Crates

### [azure-tpm](crates/azure-tpm/)

Platform-agnostic TPM 2.0 command interface. Provides device access, high-level TPM commands (`TpmCommandExt`), type marshaling, and TCG event log parsing. No Azure-specific logic.

```toml
[dependencies]
azure-tpm = "0.2"
```

### [azure-guest-attestation-sdk](crates/azure-guest-attestation-sdk/)

Core attestation library - publishable to [crates.io](https://crates.io/crates/azure-guest-attestation-sdk). Depends on `azure-tpm` for TPM primitives.

```toml
[dependencies]
azure-guest-attestation-sdk = "0.2"
```

Features:
- TPM 2.0 command support (CreatePrimary, Sign, Quote, PCR operations, NV storage)
- TEE report parsing (Intel TDX, AMD SEV-SNP, VBS)
- High-level `AttestationClient` API with decomposed evidence collection and MAA integration
- `DeviceEvidence` / `CvmEvidence` types for step-by-step attestation workflows
- TDX endorsement retrieval from Azure THIM (`endorsement` module / `ThimClient`)
- COSE_Sign1 payload extraction (`cose` module — RFC 9052)
- Stateless `parse` module for offline report / token inspection
- ECC P-256 signing keys

### [azure-guest-attest](tools/azure-guest-attest/)

Command-line tool for guest attestation operations.

```bash
azure-guest-attest --help
```

### [azure-tpm-tool](tools/azure-tpm-tool/)

Command-line tool for low-level TPM 2.0 operations. Uses `azure-tpm` directly (no SDK / attestation dependency). Supports PCR reads, NV index management, key creation, event log parsing, and PCR quotes.

```bash
# Build
cargo build -p azure-tpm-tool --release

# Example: read SHA-256 PCR bank
sudo target/release/azure-tpm-tool pcr-read --alg sha256

# Example: define an NV index, write data, read it back
sudo target/release/azure-tpm-tool nv-define --index 0x01500100 --size 32
sudo target/release/azure-tpm-tool nv-write --index 0x01500100 --string "hello"
sudo target/release/azure-tpm-tool nv-read --index 0x01500100
sudo target/release/azure-tpm-tool nv-undefine --index 0x01500100
```

See [tools/azure-tpm-tool/README.md](tools/azure-tpm-tool/README.md) for the full command reference.

### [azure-guest-attest-web](tools/azure-guest-attest-web/)

Browser-based interactive attestation tool built with Axum. Serves a web UI
and a REST API that wraps the SDK's attestation, endorsement, and parsing
capabilities.

```bash
cargo run -p azure-guest-attest-web
# Open http://localhost:8080
```

## CLI Usage (`azure-guest-attest`)

The `tools/azure-guest-attest/` directory contains a cross-platform command line utility for fetching CVM/vTPM attestation artifacts.

### Build

```powershell
cargo build -p azure-guest-attest --release
```

#### Static Build on Windows

For creating a fully static binary on Windows (with statically linked CRT), use the `static` feature:

**MSVC toolchain:**
```powershell
$env:RUSTFLAGS="-Ctarget-feature=+crt-static"
cargo build -p azure-guest-attest --features static --release
```

**GNU toolchain (MinGW):**
```powershell
cargo build -p azure-guest-attest --features static --release
```

### Help

```powershell
target/release/azure-guest-attest --help
```

> **Note (Linux):** TPM access requires root privileges. Run commands with `sudo`:
> ```bash
> sudo target/release/azure-guest-attest cvm-report
> ```
> Alternatively, add your user to the `tss` group (`sudo usermod -aG tss $USER`)
> if your distro grants TPM device access to that group.

### Commands

* `azure-guest-attest cvm-report [--user-data <128 hex chars>] [--raw] [--claims] [--pretty]`
   * Fetch the CVM attestation report and optional runtime claims.
   * `--user-data` 64-byte (128 hex chars) value to stage before retrieving the report.
   * `--raw` Emit full NV report bytes as hex only.
   * `--claims` Emit only runtime claims JSON (pretty) if present.
   * `--pretty` (default) Print formatted header and claims. (Use `--no-pretty` to disable.)

* `azure-guest-attest ak-cert [--pem] [--base64] [--summary]`
   * Fetch Attestation Key certificate (if defined in NV index). Prints notice if missing.
   * `--pem` Output PEM instead of raw DER.
   * `--base64` Output base64 DER (no headers).
   * `--summary` Parse basic X.509 metadata (requires build with `--features with-x509`).

* `azure-guest-attest ak-pub [--hex]`
   * Fetch Attestation Key public area; `--hex` for hex encoding, otherwise raw bytes.

* `azure-guest-attest tee-report [PATH --type <snp|tdx>] [--user-data <DATA>] [--raw | --hex | --base64] [--pretty]`
   * Without `PATH`, fetch only the TEE attestation report body from the TPM and
     pretty-print its fields (SNP/TDX/VBS). Report type is inferred from the CVM
     report header. `--user-data` stages optional user data before retrieval.
   * With `PATH`, inspect a saved raw binary SNP report (1184 bytes) or TDX
     `TDREPORT_STRUCT` (1024 bytes) offline. `--type snp|tdx` is required with
     `PATH` and cannot be used without it. `--user-data` cannot be used with a file.
   * File inspection requires no TPM access, network access, or elevated
     privileges. Parsing inspects fields only: no SNP signature or TDX MAC is verified.
   * File inputs must be raw TEE reports, not CVM report wrappers, hex/Base64
     text, or TDX quotes. Parsed output requires the exact report size.
   * `--raw` emits binary bytes with no added newline; `--hex` and `--base64`
     emit encoded text. These mutually exclusive modes bypass parsing and preserve
     all input bytes, including on files that are not valid reports.
   * **Breaking change:** `tee-report --raw` previously emitted hex. Use
     `tee-report --hex` to retain the old text format, or `--raw --out FILE`
     to save a binary report.
   * Use the global `-o/--out <FILE>` option to save any output format.

* `azure-guest-attest td-quote [--base64] [--save <PATH>] [--summary] [--no-signature]`
   * Fetch a TDX quote from IMDS using the platform TEE report and display/save it.

* `azure-guest-attest endorsement [--region <REGION>] <SUBCOMMAND>`
   * Query TDX endorsement data from Azure Trusted Hardware Identity Management (THIM).
   * `--region` selects the THIM endpoint (default: `westus`).
   * Subcommands:
      * `list-mrtds` — List all known endorsed TDX MRTD values.
      * `get <MRTD> [--base64] [--json]` — Fetch endorsement for a specific MRTD hex string.
      * `from-report <FILE> [--base64] [--json]` — Extract MRTD from a raw TDX report file and fetch its endorsement.
      * `from-platform [--base64] [--json]` — Extract MRTD from the platform TDX report (via TPM) and fetch its endorsement.
   * `--json` parses and displays the JSON payload from the COSE_Sign1 envelope.
   * `--base64` outputs the raw endorsement as base64 instead of hex.

Global option: `-o/--out <FILE>` to write output to a file instead of stdout.

### Examples

```powershell
# Pretty report + claims
azure-guest-attest cvm-report

# Raw report hex
azure-guest-attest cvm-report --raw

# Only claims after staging user data
azure-guest-attest cvm-report --user-data 000102030405060708090a0b0c0d0e0f000102030405060708090a0b0c0d0e0f --claims

# AK certificate in PEM
azure-guest-attest ak-cert --pem

# With summary (enable feature)
cargo run -p azure-guest-attest --features with-x509 -- ak-cert --summary --pem

# Raw TEE report only (hex)
azure-guest-attest tee-report --hex

# Save a raw binary TEE report fetched from the TPM
azure-guest-attest tee-report --raw --out tee-report.bin

# Parsed SNP report (with custom user data staged first)
azure-guest-attest tee-report --user-data utf8:hello

# Parse saved raw SNP and TDX reports without accessing a TPM
azure-guest-attest tee-report snp-report.bin --type snp
azure-guest-attest tee-report tdx-report.bin --type tdx

# Encode a saved SNP report or copy its binary bytes to another file
azure-guest-attest tee-report snp-report.bin --type snp --base64
azure-guest-attest tee-report snp-report.bin --type snp --raw --out snp-report-copy.bin
```

If an NV index is absent the tool prints a message and exits zero, allowing scripts to branch without treating it as an error.

### Guest Attestation

Additional commands for isolation evidence retrieval and Microsoft Azure Attestation (MAA) requests.
These require network access (IMDS for evidence, MAA endpoint for attestation).

Commands:

* `azure-guest-attest isolation-evidence [--base64]`
   * For SNP: fetches the VCEK certificate chain via IMDS (concatenated VCEK + chain PEM/DER text as returned).
   * For TDX: fetches a TD quote via IMDS.
   * Output defaults to hex; `--base64` switches to standard base64.

* `azure-guest-attest guest-attest [--provider loopback|maa] [--endpoint <MAA_URL>] [--client-payload <JSON>] [--request-format legacy|runtime-data] [--runtime-data-hash sha256|sha384] [--user-data <DATA>] [--verify-user-data] [--decode] [--show-request]`
   * Collects TPM + TEE evidence, builds a guest request, base64url encodes it and submits it to the selected provider.
   * Providers:
      * `loopback` (default): Returns an echo token embedding the request (testing only).
      * `maa`: Calls Microsoft Azure Attestation endpoint (default endpoint currently set to shared WEU sample: `https://sharedweu.weu.attest.azure.net/attest/AzureGuest?api-version=2020-10-01`).
   * `--user-data <DATA>` (<=64 bytes, same `hex:` / `utf8:` / auto-detect format as
     `cvm-report`) is staged into the user-data NV index, so the platform carries it as
     `user-data` in the runtime claims. Since `report_data` is a hash over those claims,
     the value is covered by the hardware signature.
   * `--client-payload <JSON>` supplies a JSON object (default `{}`). It is **not**
     bound to the TEE report. `--request-format` controls how it is sent:
      * `legacy` (default) keeps the top-level OS fields and base64-encodes each
        `ClientPayload` value. The TPM quote does not cover these fields.
      * `runtime-data` (experimental) preserves JSON types and binds client fields
        and detected `OsInfo` to the TPM quote. The SDK also looks up `ArmID` via
        IMDS, even for loopback, and warns and omits it if unavailable. Neither
        `OsInfo` nor `ArmID` may be supplied by the caller in this mode.
   * `--runtime-data-hash sha256|sha384` selects the digest for `--request-format
     runtime-data` only (default SHA-384). Use a provider that supports this
     format and verifies the signed digest of the decoded `RuntimeData` bytes.
     See the [SDK example](crates/azure-guest-attestation-sdk/README.md#choosing-a-guest-request-format).
   * `--verify-user-data` requires explicit `--user-data` and checks its parsed bytes against the returned JWT's hex-encoded runtime `user-data` claim under `x-ms-isolation-tee.x-ms-runtime` or `x-ms-runtime`.
     Exact bytes or the full 64-byte zero-padded value are accepted; missing, malformed, conflicting, or mismatched claims cause exit code 2.
     The check runs without `--decode`; with `--json`, the result includes `user_data_verified`, sets `passed` to false on failure, and includes an `error`.
     This checks claim contents, not the JWT signature, and fails for loopback echo tokens because they have no JWT runtime claims.
   * `--decode` attempts to parse the returned token as JWT and pretty-print header & payload JSON.
   * `--show-request` prints the original JSON prior to encoding.

Examples:

```powershell
# Isolation evidence (hex)
azure-guest-attest isolation-evidence

# Isolation evidence base64
azure-guest-attest isolation-evidence --base64

# Guest attestation loopback with decoded echo token
azure-guest-attest guest-attest --provider loopback --show-request --decode

# Compare the same client data in both formats using loopback.
# Scope JSON quote escaping to this block for Windows PowerShell 5.1 and PowerShell 7.
& {
    $PSNativeCommandArgumentPassing = 'Legacy'
    $payload = '{"nonce":"challenge"}'.Replace('"', '\"')
    azure-guest-attest guest-attest --client-payload $payload --show-request
    azure-guest-attest guest-attest --client-payload $payload --request-format runtime-data --show-request
}

# Guest attestation against MAA shared WEU endpoint
azure-guest-attest guest-attest --provider maa --decode

# Require the returned runtime claims to contain the supplied user data
azure-guest-attest guest-attest --provider maa --user-data utf8:hello --verify-user-data

# Custom MAA endpoint
azure-guest-attest guest-attest --provider maa --endpoint "https://<your-instance>.attest.azure.net/attest/AzureGuest?api-version=2020-10-01" --decode
```

Returned token structure: For MAA this is typically a JWT; for loopback it is a base64url encoded JSON object with fields `{ "loopback": true, "request": <b64url> }`.

### TEE-only Platform Attestation

The `tee-attest` subcommand performs platform isolation attestation directly against the Microsoft Azure Attestation (MAA) platform endpoints using only the underlying TEE evidence (SNP report + VCEK chain, or TDX quote). It omits all TPM / PCR / guest evidence.

Command:

* `azure-guest-attest tee-attest [--endpoint <MAA_PLATFORM_URL>] [--user-data <DATA>] [--decode] [--show-request] [--force-snp] [--force-tdx]`
   * `--endpoint` MAA platform endpoint. Use the TDX or SNP path depending on the detected or desired report type:
      * TDX: `https://<region>.attest.azure.net/attest/TdxVm?api-version=2023-04-01-preview`
      * SNP: `https://<region>.attest.azure.net/attest/SevSnpVm?api-version=2022-08-01`
      (A default TDX shared WEU endpoint is provided if omitted.)
   * The tool auto-detects report type from the CVM report. It warns if the endpoint and detected type mismatch.
   * `--user-data <DATA>` (<=64 bytes, same format as `cvm-report`) is bound into the TEE
     report via the runtime claims — see `guest-attest` above for the mechanism.
   * `--decode` Pretty-print JWT header & payload (no signature verification) if the response looks like a JWT.
   * `--show-request` Prints the JSON payload sent to MAA (after IMDS quote / VCEK fetch where applicable).
   * `--force-snp` / `--force-tdx` Override the detected type for testing (does not transform evidence; only affects warnings).

Payload Shape (sent to MAA):

```jsonc
// TDX example
{
   "quote": "<base64 TD quote>",
   "runtimeData": { "data": "", "dataType": "JSON" }
}

// SNP example (SnpReport + VCEK chain wrapped then base64 encoded)
{
   "report": "<base64 JSON bytes of { SnpReport: b64(report), VcekCertChain: b64(chain) }>",
   "runtimeData": { "data": "", "dataType": "JSON" }
}
```

Examples:

```powershell
# TDX TEE-only attestation (shared WEU sample endpoint) with JWT decode
azure-guest-attest tee-attest --decode

# Explicit SNP platform endpoint
azure-guest-attest tee-attest --endpoint "https://sharedweu.weu.attest.azure.net/attest/SevSnpVm?api-version=2022-08-01" --decode

# Show raw request JSON for inspection
azure-guest-attest tee-attest --show-request

# Force treat evidence as SNP (testing mismatch warning behavior)
azure-guest-attest tee-attest --force-snp
```

Notes:
* IMDS is contacted to fetch the TD quote (TDX) or VCEK chain (SNP); ensure the tool runs inside the confidential VM environment with IMDS accessible.
* Runtime data is currently empty; future versions may surface selected runtime claims.
* Use `azure-guest-attest guest-attest` if you need TPM / PCR evidence combined with TEE evidence.

## Logging & Diagnostics

The Rust core uses the `tracing` ecosystem for structured logging.

Environment variables:

* `AZURE_GUEST_ATTESTATION_LOG` – Override default (INFO) filter (`e.g. guest_attest=debug`)
* `RUST_LOG` – Fallback if the above unset

Set `AZURE_GUEST_ATTESTATION_LOG=guest_attest=trace` to enable fine-grained
TPM wire-level diagnostics.

All module logs share target `guest_attest`.

Example:

```bash
# Linux/macOS
AZURE_GUEST_ATTESTATION_LOG="guest_attest=debug" cargo run -p azure-guest-attest -- cvm-report
```

```powershell
# Windows (PowerShell)
$env:AZURE_GUEST_ATTESTATION_LOG = "guest_attest=debug"; cargo run -p azure-guest-attest -- cvm-report
```

To reset the variable:

```bash
# Linux/macOS
unset AZURE_GUEST_ATTESTATION_LOG
```

```powershell
# Windows (PowerShell)
Remove-Item Env:AZURE_GUEST_ATTESTATION_LOG
```

## Development Notes

* `AttestationClient::attest_guest()` internally decomposes into `get_cvm_evidence()` → `get_device_evidence()` → `create_attestation_report()` → `submit_to_provider()`, each callable independently.
* Attestation provider abstraction supports loopback & MAA; future providers can implement the `AttestationProvider` trait.
* Submission helpers (`submit_to_provider`, `submit_tee_only`) include retry logic with exponential backoff.
* Tool (`azure-guest-attest`) serves as a reference usage + regression harness.

## Contributing

This project welcomes contributions and suggestions. Most contributions require
you to agree to a Contributor License Agreement (CLA) declaring that you have the
right to, and actually do, grant us the rights to use your contribution. For
details, visit <https://cla.opensource.microsoft.com>.

When you submit a pull request, a CLA bot will automatically determine whether
you need to provide a CLA and decorate the PR appropriately. Simply follow the
instructions provided by the bot.

This project has adopted the
[Microsoft Open Source Code of Conduct](https://opensource.microsoft.com/codeofconduct/).
For more information see the
[Code of Conduct FAQ](https://opensource.microsoft.com/codeofconduct/faq/) or
contact [opencode@microsoft.com](mailto:opencode@microsoft.com) with any
additional questions or comments.

## Trademarks

This project may contain trademarks or logos for projects, products, or services.
Authorized use of Microsoft trademarks or logos is subject to and must follow
[Microsoft's Trademark & Brand Guidelines](https://www.microsoft.com/en-us/legal/intellectualproperty/trademarks/usage/general).
Use of Microsoft trademarks or logos in modified versions of this project must
not cause confusion or imply Microsoft sponsorship. Any use of third-party
trademarks or logos are subject to those third-party's policies.