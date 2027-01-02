// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! TPM command and response layouts, independent of device I/O.
//!
//! [`crate::pcr::SelectionList`] describes the registers to read, quote,
//! record at creation or use in a policy. Each command family encodes that
//! selection alongside its own inputs. For operations on a device, use
//! [`crate::TpmCommandExt`].
//!
//! All supported requests implement [`Command`], including the families still
//! defined in [`crate::types`]. Requests with authorization borrow it directly:
//!
//! ```
//! use azure_tpm::{types, wire::{Command as _, frame}};
//!
//! let passwords: &[&[u8]] = &[&[0xab, 0xcd]];
//! let command = types::UnsealCommand::new(0x8100_0003)
//!     .with_authorization(frame::Authorization::Passwords(passwords));
//! let bytes = command.to_bytes();
//! assert_eq!(
//!     hex::encode(bytes),
//!     "80020000001d0000015e810000030000000b400000090000000002abcd",
//! );
//! ```
//!
//! Constructors omit authorization; an empty password must be supplied
//! explicitly. Authorization does not transfer ownership of a TPM session or
//! compute HMACs. Commands encoded without authorization, such as PCR_Read,
//! have no authorization field.

use crate::types::TpmCommandCode;
use std::io;

pub mod attestation;
pub mod frame;
pub mod object;
pub mod pcr;
pub mod session;

/// A typed TPM command and its associated, owned response.
///
/// Implementations encode [`Self::CODE`] in their request and decode their
/// command-specific response layout. Device I/O and common response checks
/// belong to [`crate::TpmCommandExt::execute`].
pub trait Command {
    /// Command code used for both encoding and response error context.
    const CODE: TpmCommandCode;

    /// Owned result of decoding a single successful response.
    type Response;

    /// Encode the complete command, including its header.
    fn to_bytes(&self) -> Vec<u8>;

    /// Decode command-specific fields after common length and status checks.
    ///
    /// The frame does not establish session authentication or validate the
    /// command-specific response layout.
    fn decode_response(response: frame::Response<'_>) -> io::Result<Self::Response>;
}
