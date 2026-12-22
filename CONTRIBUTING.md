# Contributing to Azure Guest Attestation SDK

Thank you for your interest in contributing to the Azure Guest Attestation SDK!

## Getting Started

### Prerequisites

- **Rust**: Install via [rustup](https://rustup.rs/) (stable toolchain, MSRV 1.90)
- **cargo-nextest** (recommended): `cargo install cargo-nextest`
- **Perl**: Required for vTPM tests (vendored OpenSSL build) –
  [Strawberry Perl](https://strawberryperl.com/) on Windows
- **Platform Tools**:
  - Windows: Visual Studio Build Tools with C++ workload
  - Linux: `build-essential` (or equivalent: `gcc`, `make`, `perl`)

### Development Setup

1. Clone the repository:
   ```bash
   git clone https://github.com/Azure/azure-guest-attestation-sdk.git
   cd azure-guest-attestation-sdk
   ```

2. Run the setup script:
   ```powershell
   # Windows
   .\scripts\setup.ps1

   # Linux/macOS
   ./scripts/setup.sh
   ```

3. Build and test:
   ```bash
   cargo build
   cargo nt          # runs nextest with vTPM (see below)
   ```

### Running Tests

The project uses the **Microsoft TPM 2.0 Reference Implementation** (`ms-tpm-20-ref`)
as an in-process virtual TPM. It is activated with the custom `--cfg vtpm_tests`
flag (set via `RUSTFLAGS`). The reference implementation is pulled only for tests
(via a cfg-gated dev-dependency and the non-published `azure-tpm-testkit` crate),
so the published crates never depend on it.

#### Recommended: cargo-nextest

[cargo-nextest](https://nexte.st/) runs each test as a **separate process**, so
each test gets its own reference TPM instance and all tests execute fully in parallel.

```bash
# Quick alias (defined in .cargo/config.toml)
RUSTFLAGS="--cfg vtpm_tests" cargo nt

# Explicit form
RUSTFLAGS="--cfg vtpm_tests" cargo nextest run -p azure-guest-attestation-sdk

# CI profile (with retries)
RUSTFLAGS="--cfg vtpm_tests" cargo nextest run -p azure-guest-attestation-sdk --profile ci
```

#### Fallback: cargo test

The built-in `cargo test` runner shares a single process for all tests.
The reference TPM uses a process-global singleton serialized via Mutex,
so multi-threaded execution is safe (no `--test-threads=1` required).

```bash
# Quick alias
RUSTFLAGS="--cfg vtpm_tests" cargo vt

# Explicit form
RUSTFLAGS="--cfg vtpm_tests" cargo test -p azure-guest-attestation-sdk --lib
```

#### Unit tests only (no vTPM)

```bash
cargo test -p azure-guest-attestation-sdk --lib
```

#### Lints & formatting

```bash
cargo clippy -p azure-guest-attestation-sdk -- -D warnings
cargo fmt -- --check
```

#### Miri (undefined-behavior check)

CI runs the library unit tests under [Miri](https://github.com/rust-lang/miri)
on a pinned nightly (a non-blocking Linux job). To run it locally:

```bash
rustup toolchain install nightly-2026-12-18 --component miri,rust-src
RUSTFLAGS="" cargo +nightly-2026-12-18 miri nextest run \
  -p azure-tpm -p azure-guest-attestation-sdk --lib --no-fail-fast
```

#### Maintenance tasks (xtask)

Repository chores live in the unpublished `xtask` crate and run via the
`cargo xtask` alias:

```bash
# Regenerate the commercial-cloud MAA endpoint table
# (crates/azure-guest-attestation-sdk/src/endpoint/commercial.rs) from
# Azure Resource Manager. Needs the Azure CLI and `az login`.
cargo xtask maa-endpoints update

# Check that every built-in MAA endpoint serves its OpenID metadata.
# Needs no credentials.
cargo xtask maa-endpoints check
```

`endpoint/commercial.rs` is generated: do not edit it by hand. The US
Government table, `endpoint/usgov.rs`, is maintained by hand. The **MAA endpoints**
workflow runs `check` weekly and on PRs that touch the endpoint tables, and
opens a tracking issue when a scheduled run fails.

#### vTPM Threading Model

The reference TPM (`ms-tpm-20-ref`) wraps global C state that can only be
initialized once per process. The SDK handles this transparently:

| Runner | Isolation | Parallelism |
|--------|-----------|-------------|
| `cargo nextest` | process-per-test | fully parallel |
| `cargo test` | shared singleton + Mutex | safe, serialized |

Tests use **distinct NV index ranges** to avoid state conflicts when sharing
a single TPM instance within `cargo test`.

## Code Guidelines

### Style

- Follow standard Rust formatting (`cargo fmt`)
- Use `cargo clippy` and address all warnings
- Add rustdoc comments for all public items
- Include license headers in all source files:
  ```rust
  // Copyright (c) Microsoft Corporation.
  // Licensed under the MIT License.
  ```

### Testing

- Add tests for new functionality
- Use descriptive test names with appropriate prefixes:
  - `vtpm_*` for vTPM integration tests (require the `--cfg vtpm_tests` flag)
  - Descriptive names for pure unit tests
- Gate vTPM tests with `#[cfg(all(test, vtpm_tests))]`
- Use **unique NV index values** (e.g. `0x0150_XXXX`) to avoid collisions
  with other tests sharing the same TPM instance
- Mark tests that Miri cannot run with
  `#[cfg_attr(miri, ignore = "<reason>")]`. This covers injectorpp mocks,
  sockets, and tests that touch the host filesystem or TPM device (Miri runs
  with isolation enabled).

### Commit Messages

- Use clear, descriptive commit messages
- Reference issues when applicable: `Fixes #123`

### Pull Requests

1. Fork the repository
2. Create a feature branch: `git checkout -b feature/my-feature`
3. Make your changes with appropriate tests
4. Ensure all tests pass: `cargo nt`
5. Run lints: `cargo clippy -p azure-guest-attestation-sdk -- -D warnings`
6. Submit a pull request with a clear description

## Security

Please report security vulnerabilities according to our [Security Policy](SECURITY.md).

## Code of Conduct

This project follows the [Microsoft Open Source Code of Conduct](https://opensource.microsoft.com/codeofconduct/).

## License

By contributing, you agree that your contributions will be licensed under the MIT License.
