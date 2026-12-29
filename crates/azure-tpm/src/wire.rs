// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! TPM command and response layouts, independent of device I/O.
//!
//! For operations on a device, use [`crate::TpmCommandExt`].

pub mod attestation;
pub mod object;
pub mod pcr;
pub mod session;
