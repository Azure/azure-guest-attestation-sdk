// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

// Libraries log through `tracing`; only the tools write to stdout/stderr.
#![warn(clippy::print_stdout, clippy::print_stderr)]

//! Platform-agnostic TPM 2.0 command interface for Azure guest VMs.
//!
//! This crate provides a platform-agnostic TPM 2.0 interface. It includes:
//!
//! - **Device access** ([`device`]): Platform-agnostic TPM device communication
//! - **Commands** ([`commands`]): High-level TPM command implementations via [`TpmCommandExt`]
//! - **Types** ([`types`]): TPM 2.0 data structures and marshaling
//! - **PCRs** ([`pcr`]): PCR bank algorithms and selections
//! - **Wire messages** ([`wire`]): PCR reads, session policies, quotes and primary object creation
//! - **Errors** ([`error`]): TPM errors and response-code classification
//! - **Helpers** ([`helpers`]): Compatibility error extraction and diagnostic formatting
//! - **Event log** ([`event_log`]): TCG event log parsing
//!
//! # Architecture
//!
//! ```text
//! ┌─────────────────────────────────────────┐
//! │         TpmCommandExt Trait             │
//! │  (create_primary, sign, quote, etc.)    │
//! └─────────────────┬───────────────────────┘
//!                   │
//! ┌─────────────────▼───────────────────────┐
//! │           RawTpm Trait                  │
//! │        (transmit_raw bytes)             │
//! └─────────────────┬───────────────────────┘
//!                   │
//! ┌─────────────────▼───────────────────────┐
//! │    Platform TPM Driver / vTPM / Ref     │
//! └─────────────────────────────────────────┘
//! ```
//!
//! # Example
//!
//! ```no_run
//! use azure_tpm::{Tpm, TpmCommandExt};
//!
//! fn main() -> Result<(), Box<dyn std::error::Error>> {
//!     // Open the platform TPM
//!     let tpm = Tpm::open()?;
//!
//!     // Read PCR values
//!     let pcrs = tpm.read_pcrs_sha256(&[0, 1, 2, 7])?;
//!     for (index, digest) in &pcrs {
//!         println!("PCR{}: {}", index, hex::encode(digest));
//!     }
//!     Ok(())
//! }
//! ```

/// High-level TPM command implementations.
pub mod commands;
/// SHA-1 backend for event-log PCR replay (pure-Rust or platform crypto).
mod crypto;
/// Platform-agnostic TPM device communication.
pub mod device;
/// Dedicated error types for TPM 2.0 operations.
pub mod error;
/// TCG event log parsing.
pub mod event_log;
/// Compatibility error extraction and diagnostic formatting.
pub mod helpers;
pub mod pcr;
/// TPM 2.0 data structures and marshaling.
pub mod types;
pub mod wire;

pub use commands::TpmCommandExt;
pub use device::{RawTpm, Tpm};
pub use error::{TpmError, TpmResult};
pub use types::TpmCommandCode;
