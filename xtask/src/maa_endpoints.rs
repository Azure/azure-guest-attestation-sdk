// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! `cargo xtask maa-endpoints`: maintain the SDK's shared MAA endpoint table.
//!
//! - `update` regenerates `crates/azure-guest-attestation-sdk/src/endpoint/commercial.rs`
//!   from Azure Resource Manager's list of default attestation providers. It
//!   uses the Azure CLI (`az rest`), so run `az login` first. The US
//!   Government table (`endpoint/usgov.rs`) is maintained by hand and left alone.
//! - `check` needs no credentials: it confirms that every endpoint returned by
//!   `endpoint::shared_endpoints()` serves OpenID metadata whose `issuer` is
//!   the endpoint itself.

mod check;
mod update;

use anyhow::Result;
use clap::Subcommand;
use std::path::PathBuf;

/// The generated commercial table, relative to the workspace root.
const GENERATED_PATH: &str = "crates/azure-guest-attestation-sdk/src/endpoint/commercial.rs";

#[derive(Debug, Subcommand)]
pub(crate) enum Command {
    /// Regenerate the commercial table from Azure Resource Manager's default
    /// attestation providers (requires `az login`).
    Update {
        /// Subscription to query; defaults to the Azure CLI's current one.
        #[arg(long)]
        subscription: Option<String>,
    },
    /// Check that every shared endpoint serves its OpenID metadata.
    Check {
        /// Also write a Markdown report of the result to this file.
        #[arg(long)]
        report: Option<PathBuf>,
    },
}

pub(crate) fn run(command: Command) -> Result<()> {
    match command {
        Command::Update { subscription } => update::run(subscription),
        Command::Check { report } => check::run(report.as_deref()),
    }
}
