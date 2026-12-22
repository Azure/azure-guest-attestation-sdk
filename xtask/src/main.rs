// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Repository maintenance tasks, run with `cargo xtask <task>`.
//!
//! The `xtask` alias is defined in `.cargo/config.toml`.

use anyhow::Result;
use clap::{Parser, Subcommand};

mod maa_endpoints;

#[derive(Parser)]
#[command(name = "cargo xtask", about = "Repository maintenance tasks")]
struct Cli {
    #[command(subcommand)]
    task: Task,
}

#[derive(Subcommand)]
enum Task {
    /// Maintain the SDK's shared MAA endpoint table
    /// (`crates/azure-guest-attestation-sdk/src/endpoint/commercial.rs`).
    #[command(subcommand)]
    MaaEndpoints(maa_endpoints::Command),
}

fn main() -> Result<()> {
    match Cli::parse().task {
        Task::MaaEndpoints(command) => maa_endpoints::run(command),
    }
}
