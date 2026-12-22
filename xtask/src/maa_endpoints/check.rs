// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! `cargo xtask maa-endpoints check`: confirm every built-in MAA endpoint
//! serves its OpenID metadata. Needs no credentials.

use anyhow::{Context, Result, bail};
use azure_guest_attestation_sdk::endpoint::shared_endpoints;
use serde::Deserialize;
use std::fmt::Write as _;
use std::path::Path;
use std::time::Duration;

/// Attempts per endpoint, to ride out transient network errors.
const PROBE_ATTEMPTS: u32 = 3;

#[derive(Debug, PartialEq)]
struct Failure {
    region: String,
    url: String,
    error: String,
}

/// Probe every built-in endpoint's OpenID metadata, optionally writing a
/// Markdown report.
pub(super) fn run(report: Option<&Path>) -> Result<()> {
    let client = http_client()?;

    let mut total = 0;
    let mut failures = Vec::new();
    for (region, url) in shared_endpoints() {
        total += 1;
        match probe_with_retries(&client, url) {
            Ok(()) => println!("ok    {region}  {url}"),
            Err(e) => {
                println!("FAIL  {region}  {url}: {e:#}");
                failures.push(Failure {
                    region: region.to_owned(),
                    url: url.to_owned(),
                    error: format!("{e:#}"),
                });
            }
        }
    }

    if let Some(path) = report {
        std::fs::write(path, render_report(&failures, total))
            .with_context(|| format!("writing {}", path.display()))?;
    }
    if !failures.is_empty() {
        bail!(
            "{} of {total} MAA endpoints failed the check",
            failures.len()
        );
    }
    println!("All {total} MAA endpoints are reachable.");
    Ok(())
}

/// HTTP client using the TLS stack of the selected backend feature.
#[expect(
    clippy::disallowed_methods,
    reason = "the SDK's crypto::http_client_builder is crate-private; this mirrors it for xtask"
)]
fn http_client() -> Result<reqwest::blocking::Client> {
    let builder = reqwest::blocking::Client::builder()
        .timeout(Duration::from_secs(20))
        .user_agent("azure-guest-attestation-sdk-xtask");
    // Under `symcrypt`, reqwest has no built-in TLS provider; supply a rustls
    // config backed by SymCrypt, as the SDK does for its own clients.
    #[cfg(feature = "symcrypt")]
    let builder = {
        let roots = rustls::RootCertStore {
            roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
        };
        let config = rustls::ClientConfig::builder_with_provider(
            rustls_symcrypt::default_symcrypt_provider_arc(),
        )
        .with_safe_default_protocol_versions()
        .context("configuring SymCrypt TLS")?
        .with_root_certificates(roots)
        .with_no_client_auth();
        builder.use_preconfigured_tls(config)
    };
    builder.build().context("building HTTP client")
}

fn probe_with_retries(client: &reqwest::blocking::Client, url: &str) -> Result<()> {
    let mut attempt = 1;
    loop {
        match probe(client, url) {
            Ok(()) => return Ok(()),
            Err(e) if attempt >= PROBE_ATTEMPTS => return Err(e),
            Err(_) => {
                std::thread::sleep(Duration::from_secs(2 * u64::from(attempt)));
                attempt += 1;
            }
        }
    }
}

fn probe(client: &reqwest::blocking::Client, url: &str) -> Result<()> {
    let response = client
        .get(format!("{url}/.well-known/openid-configuration"))
        .send()?;
    let status = response.status();
    if !status.is_success() {
        bail!("HTTP {status}");
    }
    check_openid_metadata(&response.text()?, url)
}

/// An MAA instance's OpenID metadata names the instance itself as `issuer`.
fn check_openid_metadata(body: &str, url: &str) -> Result<()> {
    #[derive(Deserialize)]
    struct OpenIdConfiguration {
        issuer: String,
    }
    let metadata: OpenIdConfiguration =
        serde_json::from_str(body).context("response is not OpenID metadata")?;
    if metadata.issuer.trim_end_matches('/') != url {
        bail!("issuer is {}, expected {url}", metadata.issuer);
    }
    Ok(())
}

fn render_report(failures: &[Failure], total: usize) -> String {
    let mut out = String::new();
    if failures.is_empty() {
        let _ = writeln!(out, "All {total} MAA endpoints are reachable.");
        return out;
    }
    let _ = writeln!(
        out,
        "{} of {total} shared MAA endpoints in the SDK failed \
         `cargo xtask maa-endpoints check`.\n",
        failures.len()
    );
    let _ = writeln!(out, "| Region | Endpoint | Error |");
    let _ = writeln!(out, "|---|---|---|");
    for f in failures {
        let error = f.error.replace('|', "\\|").replace('\n', " ");
        let _ = writeln!(out, "| {} | {} | {error} |", f.region, f.url);
    }
    let _ = writeln!(
        out,
        "\nTo fix commercial entries, run `cargo xtask maa-endpoints update` \
         (needs `az login`) and open a PR. US Government entries are maintained \
         by hand in `crates/azure-guest-attestation-sdk/src/endpoint/usgov.rs`."
    );
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn check_openid_metadata_requires_matching_issuer() {
        let url = "https://sharedeus.eus.attest.azure.net";
        assert!(check_openid_metadata(&format!(r#"{{"issuer":"{url}"}}"#), url).is_ok());
        assert!(check_openid_metadata(&format!(r#"{{"issuer":"{url}/"}}"#), url).is_ok());
        assert!(check_openid_metadata(r#"{"issuer":"https://other"}"#, url).is_err());
        assert!(check_openid_metadata("<html>", url).is_err());
    }

    #[test]
    fn render_report_lists_failures() {
        let failures = [Failure {
            region: "westindia".to_owned(),
            url: "https://sharedwin.win.attest.azure.net".to_owned(),
            error: "dns error | lookup".to_owned(),
        }];
        let report = render_report(&failures, 60);
        assert!(report.starts_with("1 of 60 shared MAA endpoints"));
        assert!(report.contains(
            "| westindia | https://sharedwin.win.attest.azure.net | dns error \\| lookup |"
        ));
        assert_eq!(
            render_report(&[], 60),
            "All 60 MAA endpoints are reachable.\n"
        );
    }
}
