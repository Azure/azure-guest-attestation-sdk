# Contributing to Azure Guest Attestation SDK

Thank you for your interest in contributing to the Azure Guest Attestation SDK!

## Getting Started

### Prerequisites

- **Rust**: Install via [rustup](https://rustup.rs/). The toolchain is pinned in
  `rust-toolchain.toml`, so rustup selects (and installs) the same version CI
  uses. MSRV is 1.90.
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
   cargo build --workspace
   cargo test --workspace
   ```

The default workspace uses RustCrypto and skips the [offline verifier](tools/azure-guest-local-verify/README.md)
and its tests. To include verification on Linux (OpenSSL) or Windows (CNG/crypt32),
select `native` across the workspace:

```bash
cargo clippy --workspace --no-default-features --features native --all-targets -- -D warnings
cargo test --workspace --no-default-features --features native
```

Disabling defaults here keeps Cargo from enabling both RustCrypto and native
dependencies. Library users can still combine those features; `native` takes
precedence. [SymCrypt](doc/symcrypt.md) requires a separate build.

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
cargo clippy --workspace --all-targets -- -D warnings
cargo fmt --all -- --check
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

- Follow standard Rust formatting (`cargo fmt --all`); `rustfmt.toml` only
  sets `newline_style = "Unix"`
- Use LF line endings everywhere (enforced by `.gitattributes`). `.pem` trust
  anchors are marked `-text` so their bytes are never rewritten.
- Use `cargo clippy` and address all warnings (see [Lints](#lints) below)
- Add rustdoc comments for all public items
- Include license headers in all source files (checked by
  `scripts/check-license-headers.sh` in CI and the pre-commit hook):
  ```rust
  // Copyright (c) Microsoft Corporation.
  // Licensed under the MIT License.
  ```

### Lints

Shared rustc and clippy lints live in `[workspace.lints]` in the root
`Cargo.toml`; every member opts in with `[lints] workspace = true`. They are
`warn` locally and fail CI through `-D warnings`. Key rules:

- **Suppress with `#[expect(lint, reason = "...")]`, never `#[allow]`.** An
  `expect` that stops firing is itself reported, so stale suppressions get
  removed. Use the narrowest scope that works, and `cfg_attr(...)` when a lint
  only fires on some platforms or builds.
- **No implicit panics in library or tool code** (`unwrap`, `expect`,
  `panic!`, `todo!`, `unimplemented!`, `dbg!`). Return an error instead. Keep
  a panic only where returning an error would change a public API (for
  example an infallible constructor with a documented `# Panics` section), and
  mark it with `#[expect(clippy::expect_used, reason = "...")]`. `#[test]`
  functions and `#[cfg(test)]` modules are exempt via `clippy.toml`.
- **Every `unsafe` block has a `// SAFETY:` comment** and contains exactly one
  unsafe operation. Calls inside an `unsafe fn` still need their own
  `unsafe { }` block. Prefer RAII wrappers for FFI handles. injectorpp test
  modules suppress both unsafe lints once at module level.
- **Byte-to-struct reads validate every field first.** Before
  `read_unaligned` turns bytes into a struct, check any field that is not
  valid for every bit pattern (enums, `bool`, `char`, references, `NonZero*`).
  For example, `CvmAttestationReport::parse_with_runtime_claims` checks its
  enum discriminants. The `SAFETY:` comment must say how each such field
  was checked; "plain data" is only true when every field is an integer,
  byte array, or bitfield.
- **`unsafe` is opt-in per module.** `unsafe_code` is denied workspace-wide.
  A module that needs unsafe code declares
  `#[expect(unsafe_code, reason = "...")]` on the narrowest scope: a whole
  FFI module, otherwise the function or test module. Keep it next to the
  item's own `#[cfg]` so it is never unfulfilled on another platform.
- **Public types implement `Debug`.** Write it by hand where a field holds
  secret material (for example TPM auth values) and redact that field.
- **Library crates do not print.** `azure-tpm` and the SDK also enable
  `clippy::print_stdout` and `clippy::print_stderr`; use `tracing` instead.
- **HTTP clients come from `crypto::http_client_builder()`.** `clippy.toml`
  bans constructing `reqwest` clients directly, so every client uses the
  selected backend's TLS provider (for example SymCrypt). It also bans
  `canonicalize`; use `std::path::absolute` instead.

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
