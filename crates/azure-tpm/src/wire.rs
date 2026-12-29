// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! TPM command and response layouts, independent of device I/O.
//!
//! [`crate::pcr::SelectionList`] describes the registers to read, quote,
//! record at creation or use in a policy. Each command family encodes that
//! selection alongside its own inputs. For operations on a device, use
//! [`crate::TpmCommandExt`].

pub mod attestation;
pub mod frame;
pub mod object;
pub mod pcr;
pub mod session;
