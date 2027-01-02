# Copilot Agent Instructions — Azure Guest Attestation SDK

These instructions apply to **every AI agent session** working on this
repository, regardless of platform (Linux, Windows, macOS) or context window
state.  Read this file in its entirety before making any changes.

---

## 0. Engineering Philosophy — Software Fundamentals Still Matter

AI can produce code very fast, but **bad code is more expensive than ever**:
a codebase that is hard to change is a codebase where AI compounds entropy
on every iteration.  Optimize for a codebase that is easy to change, easy to
test, and easy to reason about.  The rules below apply to every task.

### 0.1 Reach a shared design concept before writing code

Do not jump straight to an implementation plan or to editing files.  When
the user gives you a non-trivial task:

1. **Grill the user**: ask targeted questions until you and the user share
   the same mental model of the change.  Walk down each branch of the
   design tree and resolve dependencies between decisions one at a time.
   Do not invent requirements — surface ambiguity instead.
2. Only after the design concept is shared, propose a plan or a PRD.  For
   small changes, go straight to a focused diff; for larger ones, write
   the plan into the relevant module's README or a scratch note first.
3. Prefer this over eagerly creating planning artifacts.  An asset created
   from a misaligned design concept is worse than no asset at all.

### 0.2 Use the project's ubiquitous language

This repo has a precise vocabulary: `Tpm`, `AttestationClient`,
`MaaProvider`, `ImdsClient`, `attest_guest`, `attest_platform`,
`submit_tee_only`, `vtpm_tests`, NV index, TEE report, SNP, TDX, MAA, IMDS,
THIM, CoRIM, endorsement, quote, AK (attestation key), EK (endorsement
key), etc.  Use these exact terms in code, comments, commit messages, and
when talking to the user.  Do not invent synonyms.  When introducing a new
domain concept, name it once and reuse the name everywhere.

### 0.3 Take small, test-driven steps — do not outrun your headlights

The rate of feedback is your speed limit.  Do not produce large diffs and
then check them at the end.  For each logical change:

1. Write or update a test that expresses the behavior (see §6).
2. Make the smallest change that makes the test pass.
3. Run the relevant CI command from §2 (at minimum `cargo fmt`, `cargo
   clippy --workspace --all-targets -- -D warnings`, and the targeted
   `cargo test`).
4. Refactor if needed, then move on.

If a behavior genuinely cannot be unit-tested (see §10), say so explicitly
and prefer an injectorpp mock or a `vtpm_tests`-gated integration test
before falling back to "manual only".

### 0.4 Prefer deep modules with simple interfaces

Avoid sprawling shallow modules (many small files each exposing many
functions).  Prefer a smaller number of **deep modules**: a simple,
well-considered public interface hiding meaningful implementation
complexity.  When touching this codebase:

- Design the **interface** carefully (names, types, error variants,
  invariants, doc comments).  This is the part the rest of the system —
  and the AI on the next iteration — will see.
- The implementation behind that interface can be denser; the interface is
  what protects the rest of the codebase from churn.
- When you find related logic scattered across shallow helpers, consider
  consolidating it behind one interface rather than adding another helper.
- Tests should target the module's public interface, not its internals.

### 0.5 Invest in the design of the system every day

Every change is an opportunity to leave the module slightly better
designed than you found it.  Do not "just make the change" if it visibly
degrades the structure (duplicates a concept, leaks an internal type,
widens an interface unnecessarily, breaks a layering rule).  Call out the
tension to the user and propose a small refactor instead.

### 0.6 You are the strategic layer

Treat AI-generated edits as tactical: locally correct, globally unaware.
Your job is the strategic layer — module boundaries, interfaces, the
ubiquitous language, the test strategy, MSRV and cross-platform
constraints (§4), and the CI contract (§2).  Never delegate those.

---

## 1. Repository Overview

| Item | Value |
|------|-------|
| Language | Rust (edition 2021) |
| MSRV | **1.90** — every change must compile on Rust 1.90 |
| Toolchain | **Rust 1.100.1**, pinned once in `rust-toolchain.toml` and used automatically by local `cargo` and by every workflow (through `.github/actions/rust-toolchain`). Bump only that file. The MSRV jobs read `rust-version` from `Cargo.toml` and select it with `cargo +<version>`. |
| Workspace members | `crates/azure-tpm` (TPM crate), `crates/azure-guest-attestation-sdk` (SDK), `tools/azure-guest-attest` (CLI), `tools/azure-guest-attest-web` (Web tool), `tools/azure-guest-local-verify` (offline verification CLI), `tools/azure-tpm-tool` (TPM operations CLI), `xtask` (repository maintenance tasks via `cargo xtask`, not published). `crates/azure-tpm-testkit` is **excluded** from the workspace (reference-TPM test harness, not published). |
| CI | `.github/workflows/ci.yml` — runs on **both** `ubuntu-latest` and `windows-latest` |
| Pre-commit hook | `.githooks/pre-commit` — must mirror CI flags exactly |

## 2. CI Checks — The Single Source of Truth

Every commit **must** pass all of the following before push.  These are the
**exact** commands CI runs.  Do not invent variations.

> **Path filtering**: CI uses `dorny/paths-filter` to skip expensive jobs
> (clippy, test, vtpm-tests, msrv, docs, coverage) on PRs that only touch
> non-code files (markdown, scripts, etc.).  Push to `main` always runs
> everything.  The `fmt` job always runs.  Code paths that trigger the full
> suite: `crates/**`, `tools/**`, `Cargo.toml`, `Cargo.lock`,
> `rust-toolchain.toml`, `clippy.toml`, `.cargo/config.toml`,
> `.config/nextest.toml`, `.github/actions/**`, `.github/workflows/ci.yml`.
> When adding a file that changes how cargo, clippy, or nextest behaves,
> add it to this filter.

### 2.1 Format and license headers

```bash
cargo fmt --all -- --check
bash scripts/check-license-headers.sh
```

### 2.2 Clippy (runs on Linux AND Windows)

```bash
cargo clippy --workspace --all-targets -- -D warnings
```

> **Critical**: Do NOT use `--all-features`.  CI does not pass
> `--all-features` to clippy.  The reference-TPM harness (activated with
> `--cfg vtpm_tests`) pulls `ms-tpm-20-ref` (vendored OpenSSL) which requires
> Perl and a C toolchain; enabling it here will fail on runners that lack those.

### 2.3 Unit tests — no vTPM (runs on Linux AND Windows)

```bash
cargo test --workspace
```

> **No** `--features`, **no** `--test-threads=1`.  Tests must be
> safe to run in parallel across threads.

### 2.4 vTPM integration tests (runs on Linux AND Windows)

```bash
RUSTFLAGS="--cfg vtpm_tests" cargo nextest run -p azure-guest-attestation-sdk
```

> The reference-TPM harness is activated by the custom `--cfg vtpm_tests`
> flag (NOT a Cargo feature).  It is pulled via cfg-gated dev-dependencies so
> the published crates never depend on `ms-tpm-20-ref`.

### 2.5 MSRV check (Linux only)

```bash
cargo +1.90 check --workspace
```

> Dev-dependencies are excluded from `cargo check`, so newer crates like
> `injectorpp` are fine as long as the main code compiles on 1.90.

### 2.6 Docs

```bash
RUSTDOCFLAGS=-Dwarnings cargo doc --workspace --no-deps
```

### 2.7 Coverage (Linux only)

```bash
RUSTFLAGS="--cfg vtpm_tests" cargo llvm-cov nextest --workspace \
  --ignore-filename-regex '(src/lib\.rs|azure-guest-attest/src/main\.rs)$' \
  --fail-under-lines 60
```

Reference-TPM coverage uses nextest to isolate each test in its own process.
The harness lock serializes individual commands, not complete transient-object
lifetimes, so parallel tests in one process can exhaust the shared TPM's slots.

### 2.8 Miri (Linux only, non-blocking)

```bash
RUSTFLAGS="" cargo +nightly-2026-12-18 miri nextest run \
  -p azure-tpm -p azure-guest-attestation-sdk --lib --no-fail-fast
```

> Detects undefined behavior in the library unit tests (chiefly the
> `unsafe` byte-to-struct parsing).  The nightly is pinned in the `miri` job
> (`MIRI_TOOLCHAIN`); install it with
> `rustup toolchain install nightly-2026-12-18 --component miri,rust-src`.
> Miri runs with isolation enabled.  Tests it cannot run — injectorpp mocks,
> sockets, host filesystem or TPM device access — must carry
> `#[cfg_attr(miri, ignore = "<reason>")]`.

## 3. Pre-Commit Hook

The hook at `.githooks/pre-commit` **must** mirror the CI clippy flags:

```bash
cargo clippy --workspace --all-targets -- -D warnings
```

If you edit the hook, keep it in sync with §2.1 and §2.2 above (it also runs
`scripts/check-license-headers.sh`).  Never add `--all-features` to the hook.

## 4. Cross-Platform Rules

CI tests on **both Linux and Windows**.  Every change must work on both.

| Rule | Details |
|------|---------|
| No Unix-only paths | Use `std::path` / `std::env::consts::OS` — never hardcode `/dev/...` outside `#[cfg(unix)]` |
| No Unix-only APIs | `io::Error::other()` requires Rust ≥ 1.74 — OK for MSRV 1.90 |
| Windows `#[cfg]` | Windows-specific code must be gated with `#[cfg(target_os = "windows")]` |
| Line endings | LF everywhere: `.gitattributes` (`* text=auto eol=lf`) plus `rustfmt.toml` (`newline_style = "Unix"`). Don't introduce CRLF. `*.pem` is `-text` so pinned trust anchors are never rewritten. |
| Dev-dependencies | Must compile on **all** CI platforms (Linux + Windows). If a dev-dep is platform-specific, gate its usage with `#[cfg(...)]` |

## 5. Reference-TPM Harness (`--cfg vtpm_tests`)

The in-process reference TPM is **not** a Cargo feature — it is activated by a
custom `--cfg vtpm_tests` compile flag, set via `RUSTFLAGS`.  This keeps the
heavy git-sourced `ms-tpm-20-ref` (vendored OpenSSL, needs Perl + a C
toolchain) out of the default build graph **and** out of the published crates
(git dependencies cannot be published to crates.io).

| Config | Purpose | How |
|--------|---------|-----|
| `--cfg vtpm_tests` | Reference-TPM tests | `azure-tpm` uses a cfg-gated dev-dependency on `ms-tpm-20-ref` + an in-crate harness (`Tpm::open_reference_for_tests()`). The SDK uses the non-published `azure-tpm-testkit` crate (`azure_tpm_testkit::reference_tpm()`). Gate test code with `#[cfg(vtpm_tests)]`. |
| (none / default) | Normal SDK functionality | CI clippy + unit tests run without the flag. |

> **Why not a Cargo feature?** Features cannot gate dev-dependencies, and a
> git dependency (even optional/feature-gated) blocks `cargo publish`.  A
> `--cfg` toggling a `[target.'cfg(vtpm_tests)'.dev-dependencies]` table is the
> only mechanism that keeps the heavy dep out of the default graph, out of the
> published manifest, AND activates it on demand.
>
> **`azure-tpm-testkit`** is deliberately **excluded** from the workspace
> (see root `Cargo.toml` `exclude`) so `cargo build/clippy/test --workspace`
> never pulls `ms-tpm-20-ref`.  It is compiled only as a cfg-gated
> dev-dependency of the SDK.  The `unexpected_cfgs` lint is satisfied by the
> `[workspace.lints.rust]` `check-cfg` declaration (opt in per-crate with
> `[lints] workspace = true`).

> **Key invariant**: `cargo clippy --workspace --all-targets` and
> `cargo test --workspace` (without the flag) must succeed and must NOT compile
> `ms-tpm-20-ref`.  All test code that needs the reference TPM must be gated
> with `#[cfg(vtpm_tests)]`.

## 6. Testing Conventions

### 6.1 Test naming

- Pure unit tests: descriptive name (`parse_version_pair_major_minor`)
- vTPM integration tests: prefix `vtpm_` and gate with `#[cfg(vtpm_tests)]`
- Injectorpp (mocked) tests: no special prefix; use `unsafe { ... }` blocks for `_unchecked` API

### 6.2 Injectorpp (runtime mocking)

The SDK uses `injectorpp` (dev-dependency) for runtime function mocking.

**Required workspace settings** (already in root `Cargo.toml`):
```toml
[profile.test]
opt-level = 0
debug = true
lto = false
codegen-units = 1
incremental = false
```

**API pattern** (use the unchecked API for methods with complex signatures):
```rust
fn fake_some_method(_self: &SomeStruct, _arg: &str) -> io::Result<Vec<u8>> {
    Ok(b"mocked".to_vec())
}

#[test]
fn test_with_mock() {
    use injectorpp::interface::injector::*;
    let mut injector = InjectorPP::new();
    unsafe {
        injector
            .when_called_unchecked(injectorpp::func_unchecked!(SomeStruct::method))
            .will_execute_raw_unchecked(injectorpp::func_unchecked!(fake_some_method));
    }
    // ... test code that exercises the mocked path ...
}
```

**Rules**:
- Fake functions must be declared as **standalone `fn` items** (not closures)
  with the exact same signature as the target method (including `&self` as
  first param).
- The injector variable must stay alive (not dropped) for the duration of
  the test — dropping it restores the original function.
- injectorpp patches process-global memory, so tests that mock the **same
  function** must not run in parallel.  `cargo test` may interleave them;
  `cargo nextest` gives each test its own process.
- injectorpp supports Linux, macOS, and Windows.
- injectorpp patches machine code, which Miri cannot interpret, so every
  injectorpp test needs
  `#[cfg_attr(miri, ignore = "injectorpp patches machine code, which Miri cannot interpret")]`
  (see §2.8).

### 6.3 Thread safety

CI runs `cargo test --workspace` without `--test-threads=1`.  Tests must be
safe to run in parallel **unless** they use injectorpp to mock the same
function, in which case the mocking scope should be as narrow as possible.

### 6.4 NV index ranges

vTPM tests that write NV indices must use **distinct index values** to avoid
collisions when sharing a reference TPM instance (e.g. `0x0150_XXXX`).

## 7. Code Style

- Run `cargo fmt` before committing.
- License header on every `.rs` file:
  ```rust
  // Copyright (c) Microsoft Corporation.
  // Licensed under the MIT License.
  ```
- Rustdoc comments on all public items.
- Use `tracing::info!` / `tracing::debug!` (not `println!`) for diagnostics.
  The library crates (`azure-tpm`, SDK) enforce this with
  `clippy::print_stdout` / `clippy::print_stderr`.
- **Lints** are defined once in root `Cargo.toml` `[workspace.lints]` (every
  member has `[lints] workspace = true`); options live in `clippy.toml`.
  Do not add per-crate lint tables; add crate-specific lints as `#![warn]` in
  the crate root.
- **Suppressions**: `#[expect(lint, reason = "...")]` only — `#[allow]` is
  itself a lint error.  Scope it as narrowly as possible; use
  `#[cfg_attr(<cfg>, expect(...))]` when a lint fires only on some
  platforms/features (an unfulfilled `expect` is a warning, so CI catches a
  mismatch).
- **No implicit panics** outside tests (`unwrap`/`expect`/`panic!`/`todo!`/
  `unimplemented!`/`dbg!`).  Return an error; keep a panic only where an
  error would break a public API, documented under `# Panics` and marked
  with `#[expect(clippy::expect_used, reason = ...)]`.  clippy only exempts
  `#[test]` fns and `#[cfg(test)]` modules — helpers in `tests/*.rs` and
  `#[cfg(all(test, vtpm_tests))]` modules need an explicit `expect`.
- **Unsafe**: `unsafe_code` is denied workspace-wide; opt in with
  `#[expect(unsafe_code, reason = ...)]` on the narrowest scope (whole FFI
  module such as `verify/crypto/windows.rs` or `device::windows`, else the
  function / test module), placed beside the item's `#[cfg]` so it is never
  unfulfilled on another platform.  Every `unsafe` block carries a
  `// SAFETY:` comment and holds a
  single unsafe operation; `unsafe fn` bodies still need explicit blocks
  (`unsafe_op_in_unsafe_fn`).  Prefer RAII wrappers for FFI handles.
  Before `read_unaligned`/casting bytes into a struct, validate every field
  that is not valid for all bit patterns (enums, `bool`, `char`, references,
  `NonZero*`), as `CvmAttestationReport::parse_with_runtime_claims` does
  for its enum discriminants, and say so in the `SAFETY:` comment.
  injectorpp test modules use one module-level
  `#[expect(unsafe_code, clippy::undocumented_unsafe_blocks, clippy::multiple_unsafe_ops_per_block, reason = ...)]`.
- **Debug**: every public type implements `Debug`; hand-write it to redact
  secrets (e.g. TPM session `auth`).
- **HTTP clients** must come from `crypto::http_client_builder()` (it installs
  the backend's TLS provider, e.g. SymCrypt); `clippy.toml`
  `disallowed-methods` bans direct `reqwest` client construction and
  `canonicalize` (use `std::path::absolute`).

## 8. Git Workflow

- Each task gets its own branch (e.g. `snp_fix`, `injector`, `test_coverage`).
- Commit messages: concise summary line, blank line, bullet-point body.
- The pre-commit hook runs fmt + clippy automatically.  If the hook fails,
  fix the issues before committing — do not bypass it.
- Only stage files relevant to the current change.  Do not stage unrelated
  files, coverage artifacts, embedded git repos, etc.

## 9. Verifying Before Push — Checklist

Run these in order.  All must pass:

```bash
# 1. Format
cargo fmt --all -- --check

# 2. Clippy (matches CI exactly)
cargo clippy --workspace --all-targets -- -D warnings

# 3. Unit tests (no features, parallel)
cargo test --workspace

# 4. MSRV (if Rust 1.90 toolchain is installed)
cargo +1.90 check --workspace
```

If you have reference-TPM prerequisites (Perl, C toolchain):
```bash
# 5. vTPM tests
RUSTFLAGS="--cfg vtpm_tests" cargo nextest run -p azure-guest-attestation-sdk
```

## 10. What Cannot Be Unit-Tested

Some code paths require real hardware or network and cannot be covered by
unit tests or injectorpp mocking:

| Category | Reason |
|----------|--------|
| `Tpm::open()` | Needs `/dev/tpmrm0` or Windows TBS |
| `AttestationClient::attest_guest()` / `attest_platform()` | Needs `Tpm` instance (private inner) |
| `ImdsClient` against real IMDS | Endpoints are fixed to `169.254.169.254`. Response interpretation (`TdQuoteResponse`, `ThimAmdCertification`, `region_from_text`) is unit-tested as pure types/functions, and the TD Quote retry/fallback flow is tested offline via a local proxy (`tdquote_with_responses` in `imds.rs`). |
| `MaaProvider::attest_guest()` / `submit_tee_only()` | Creates `reqwest::Client` internally |
| Windows `#[cfg]` blocks on Linux CI | Structurally unreachable |

These are covered by:
- the `--cfg vtpm_tests` reference-TPM harness
- Manual testing on real CVM hardware
- Integration test environments

## 11. Resuming After Context Compaction

If your context window was compacted and you lost history:

1. **Read this file first** — it contains all the rules.
2. **Read `.github/workflows/ci.yml`** — it is the ground truth for CI.
3. **Read `.githooks/pre-commit`** — must match CI clippy flags.
4. **Check `git log --oneline -20`** — understand recent changes.
5. **Check `git branch`** — know which branch you're on.
6. **Never guess CI flags** — look them up from ci.yml every time.
