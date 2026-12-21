// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Microsoft Azure Attestation (MAA) regional endpoint selection.
//!
//! Azure exposes a shared MAA instance in most regions at a well-known URL.
//! This module maps an Azure region name (as reported by IMDS) to the base
//! URL of the shared MAA endpoint for that region, so callers can attest
//! without hard-coding an endpoint.
//!
//! The returned value is a **base URL** (e.g.
//! `https://sharedeus.eus.attest.azure.net`). The attestation path and
//! api-version (`/attest/AzureGuest`, `/attest/SevSnpVm`, `/attest/TdxVm`)
//! are appended automatically by the provider/submission layer.
//!
//! The commercial-cloud table is generated from Azure Resource Manager's list
//! of default attestation providers by `cargo xtask maa-endpoints update`, and
//! every endpoint is checked for reachability weekly in CI. The US Government
//! table is maintained by hand.
//!
//! # Example
//!
//! Resolve from an explicit region name (offline, no network):
//!
//! ```
//! use azure_guest_attestation_sdk::endpoint;
//!
//! let base = endpoint::maa_base_url_for_region("eastus");
//! assert_eq!(base.as_deref(), Some("https://sharedeus.eus.attest.azure.net"));
//! ```
//!
//! Or auto-detect from the current VM's region via IMDS (requires network):
//!
//! ```no_run
//! use azure_guest_attestation_sdk::endpoint;
//!
//! # fn main() -> std::io::Result<()> {
//! let base = endpoint::detect_maa_base_url()?;
//! println!("MAA base URL: {base}");
//! # Ok(())
//! # }
//! ```

use std::io;

mod commercial;
mod usgov;

use commercial::COMMERCIAL_ENDPOINTS;
use usgov::USGOV_ENDPOINTS;

/// Default commercial-cloud MAA base URL, used when a region cannot be matched.
///
/// MAA shared regional endpoints are interchangeable for guest attestation,
/// so an unmatched region falls back to this stable default rather than
/// failing.
pub const DEFAULT_COMMERCIAL_BASE_URL: &str = "https://sharedeus.eus.attest.azure.net";

/// Default US Government-cloud MAA base URL, used when a `usgov*` region
/// cannot be matched exactly.
pub const DEFAULT_USGOV_BASE_URL: &str = "https://sharedugv.ugv.attest.azure.us";

/// Normalize a region name to the table's key format: lowercase, no spaces.
fn normalize_region(region: &str) -> String {
    region
        .chars()
        .filter(|c| !c.is_whitespace())
        .flat_map(char::to_lowercase)
        .collect()
}

/// Every built-in region → shared MAA base URL mapping: the Azure commercial
/// cloud first, then Azure US Government.
///
/// Region names are normalized (lowercase, no spaces), as accepted by
/// [`maa_base_url_for_region`]. Useful for listing the supported regions or
/// checking that the shared endpoints are reachable.
pub fn shared_endpoints() -> impl Iterator<Item = (&'static str, &'static str)> {
    COMMERCIAL_ENDPOINTS.iter().chain(USGOV_ENDPOINTS).copied()
}

/// Look up an already-normalized region key in the built-in tables.
fn lookup_normalized(key: &str) -> Option<&'static str> {
    shared_endpoints()
        .find(|(region, _)| *region == key)
        .map(|(_, url)| url)
}

/// Resolve an Azure region name to the shared MAA base URL for that region.
///
/// Returns `None` when the region is not present in the built-in tables.
/// Matching is case-insensitive and ignores spaces (so both `"East US"` and
/// `"eastus"`, or `"USGov Virginia"` and `"usgovvirginia"`, resolve).
///
/// Use [`maa_base_url_for_region_or_default`] to fall back to a stable
/// default endpoint instead of `None`.
pub fn maa_base_url_for_region(region: &str) -> Option<&'static str> {
    lookup_normalized(&normalize_region(region))
}

/// Resolve an Azure region name to a shared MAA base URL, falling back to a
/// stable default when the region is unknown.
///
/// Unknown `usgov*` regions fall back to [`DEFAULT_USGOV_BASE_URL`]; all other
/// unknown regions fall back to [`DEFAULT_COMMERCIAL_BASE_URL`]. MAA shared
/// regional endpoints are interchangeable for guest attestation, so this
/// fallback preserves functionality rather than failing on new/unlisted
/// regions.
pub fn maa_base_url_for_region_or_default(region: &str) -> String {
    // Normalize once, then do both the lookup and the fallback decision from
    // the same key.
    let key = normalize_region(region);
    if let Some(url) = lookup_normalized(&key) {
        return url.to_string();
    }
    if key.starts_with("usgov") {
        DEFAULT_USGOV_BASE_URL.to_string()
    } else {
        DEFAULT_COMMERCIAL_BASE_URL.to_string()
    }
}

/// Detect the current VM's region via IMDS and resolve the shared MAA base URL.
///
/// This queries the Azure Instance Metadata Service for the VM's region
/// (`compute/location`) and maps it to a shared MAA base URL using
/// [`maa_base_url_for_region_or_default`]. Requires the IMDS endpoint to be
/// reachable (i.e. running on an Azure VM).
pub fn detect_maa_base_url() -> io::Result<String> {
    let region = crate::guest_attest::ImdsClient::new().get_region()?;
    Ok(maa_base_url_for_region_or_default(&region))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_known_commercial_region() {
        assert_eq!(
            maa_base_url_for_region("eastus"),
            Some("https://sharedeus.eus.attest.azure.net")
        );
        assert_eq!(
            maa_base_url_for_region("westeurope"),
            Some("https://sharedweu.weu.attest.azure.net")
        );
    }

    #[test]
    fn resolves_case_and_space_insensitively() {
        assert_eq!(
            maa_base_url_for_region("East US"),
            Some("https://sharedeus.eus.attest.azure.net")
        );
        assert_eq!(
            maa_base_url_for_region("USGov Virginia"),
            Some("https://sharedugv.ugv.attest.azure.us")
        );
    }

    #[test]
    fn unknown_region_falls_back_to_default() {
        assert_eq!(
            maa_base_url_for_region_or_default("atlantis"),
            DEFAULT_COMMERCIAL_BASE_URL
        );
    }

    #[test]
    fn unknown_usgov_region_falls_back_to_usgov_default() {
        assert_eq!(
            maa_base_url_for_region_or_default("USGov Nowhere"),
            DEFAULT_USGOV_BASE_URL
        );
    }

    #[test]
    fn known_region_or_default_matches_table() {
        assert_eq!(
            maa_base_url_for_region_or_default("westus3"),
            "https://sharedwus3.wus3.attest.azure.net"
        );
    }

    #[test]
    fn shared_endpoints_are_well_formed() {
        let mut seen = std::collections::BTreeSet::new();
        for (region, url) in shared_endpoints() {
            assert!(seen.insert(region), "duplicate region {region}");
            assert!(
                !region.is_empty() && normalize_region(region) == region,
                "region {region:?} is not normalized"
            );
            let domain = if region.starts_with("usgov") {
                ".attest.azure.us"
            } else {
                ".attest.azure.net"
            };
            let host = url.strip_prefix("https://").unwrap_or_default();
            assert!(
                host.ends_with(domain) && !host.contains('/'),
                "{region}: {url} is not a bare https://*{domain} base URL"
            );
        }
        let urls: Vec<_> = shared_endpoints().map(|(_, url)| url).collect();
        assert!(urls.contains(&DEFAULT_COMMERCIAL_BASE_URL));
        assert!(urls.contains(&DEFAULT_USGOV_BASE_URL));
    }
}
