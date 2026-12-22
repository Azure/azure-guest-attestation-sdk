// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Azure Instance Metadata Service (IMDS) client.
//!
//! Provides access to VM metadata and platform endorsements available through
//! IMDS / THIM:
//!
//! - [`ImdsClient::get_region`]     — Azure region of the current VM.
//! - [`ImdsClient::get_vcek_chain`] — AMD SEV-SNP VCEK certificate chain.
//! - [`ImdsClient::get_td_quote`]   — Intel TDX TD Quote.

use reqwest::blocking::Client;
use serde::Deserialize;
use serde::de::DeserializeOwned;
use std::io;
use std::time::Duration;

const THROTTLE_MAX_ATTEMPTS: u32 = 4;
const THROTTLE_BASE_DELAY: Duration = Duration::from_secs(2);

// IMDS documents HTTP 429 for throttling:
// https://learn.microsoft.com/en-us/azure/virtual-machines/instance-metadata-service#rate-limiting
// HTTP 403 with RequestRateLimitExceeded is based on testing the IMDS /acc/tdquote endpoint.
fn is_throttled(status: reqwest::StatusCode, body: &str) -> bool {
    status == reqwest::StatusCode::TOO_MANY_REQUESTS
        || (status == reqwest::StatusCode::FORBIDDEN && body.contains("RequestRateLimitExceeded"))
}

fn throttle_delay(attempt: u32, retry_after: Option<&reqwest::header::HeaderValue>) -> Duration {
    retry_after
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<u64>().ok())
        .map(|s| Duration::from_secs(s.min(60)))
        .unwrap_or(THROTTLE_BASE_DELAY * 2u32.pow(attempt - 1))
}

/// Base64 encoding of the TDX report in an IMDS `/acc/tdquote` request.
///
/// IMDS is first asked with [`Standard`](Self::Standard); on a non-throttled
/// failure the request is retried once with [`UrlSafe`](Self::UrlSafe), which
/// some older IMDS deployments expect.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ReportEncoding {
    /// Standard base64 with padding (first attempt).
    Standard,
    /// URL-safe base64 without padding (fallback attempt).
    UrlSafe,
}

impl ReportEncoding {
    fn encode(self, report: &[u8]) -> String {
        use base64::Engine;
        use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
        match self {
            Self::Standard => STANDARD.encode(report),
            Self::UrlSafe => URL_SAFE_NO_PAD.encode(report),
        }
    }

    /// Label for transport errors, e.g. `tdquote http (std b64) error`.
    fn transport_label(self) -> &'static str {
        match self {
            Self::Standard => "std b64",
            Self::UrlSafe => "url b64",
        }
    }

    /// Prefix for response errors, e.g. `tdquote fallback throttled`.
    fn attempt_prefix(self) -> &'static str {
        match self {
            Self::Standard => "tdquote",
            Self::UrlSafe => "tdquote fallback",
        }
    }
}

/// Why a successful IMDS `/acc/tdquote` response body did not yield a quote.
#[derive(Debug, PartialEq, Eq)]
enum TdQuoteBodyError {
    /// The body is not JSON or has no string `quote` field.
    MissingQuote,
    /// The `quote` field is neither standard nor URL-safe (unpadded) base64.
    Undecodable,
}

/// Successful IMDS `/acc/tdquote` response body.
///
/// Built from a [`serde_json::Value`] lookup rather than a derived
/// `Deserialize`, so that only a JSON object's string `quote` field counts
/// (a positional `["..."]` sequence is rejected) and, as with
/// [`serde_json::Map`], the last of any duplicate `quote` fields wins.
#[derive(Debug)]
struct TdQuoteResponse {
    /// Base64 TD Quote; IMDS may use standard or URL-safe unpadded encoding.
    quote: String,
}

impl TdQuoteResponse {
    fn parse(body: &str) -> Result<Self, TdQuoteBodyError> {
        let v: serde_json::Value =
            serde_json::from_str(body).map_err(|_| TdQuoteBodyError::MissingQuote)?;
        let quote = v
            .get("quote")
            .and_then(serde_json::Value::as_str)
            .ok_or(TdQuoteBodyError::MissingQuote)?;
        Ok(Self {
            quote: quote.to_owned(),
        })
    }

    fn decode(&self) -> Result<Vec<u8>, TdQuoteBodyError> {
        use base64::Engine;
        use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
        STANDARD
            .decode(&self.quote)
            .or_else(|_| URL_SAFE_NO_PAD.decode(&self.quote))
            .map_err(|_| TdQuoteBodyError::Undecodable)
    }
}

/// Map a successful `/acc/tdquote` body to the quote or a descriptive error.
fn tdquote_from_success_body(body: &str, encoding: ReportEncoding) -> io::Result<Vec<u8>> {
    TdQuoteResponse::parse(body)
        .and_then(|r| r.decode())
        .map_err(|e| match (e, encoding) {
            (TdQuoteBodyError::Undecodable, ReportEncoding::Standard) => io::Error::new(
                io::ErrorKind::InvalidData,
                "unable to base64 decode returned quote",
            ),
            (TdQuoteBodyError::Undecodable, ReportEncoding::UrlSafe) => io::Error::new(
                io::ErrorKind::InvalidData,
                "unable to base64 decode returned quote (fallback)",
            ),
            (TdQuoteBodyError::MissingQuote, _) => io::Error::other(format!(
                "{} success status but missing/invalid JSON: {body}",
                encoding.attempt_prefix()
            )),
        })
}

/// THIM AMD certification response (`/metadata/THIM/amd/certification`).
///
/// Deserialization is deliberately lenient to preserve the public behavior of
/// [`ImdsClient::get_vcek_chain`]: a missing or non-string `vcekCert` /
/// `certificateChain` (or a non-object body) yields an empty field rather
/// than an error. Only invalid JSON fails.
#[derive(Debug, Deserialize)]
#[serde(from = "serde_json::Value")]
struct ThimAmdCertification {
    /// PEM VCEK leaf certificate (`vcekCert`).
    vcek_cert: String,
    /// PEM ASK + ARK certificates (`certificateChain`).
    certificate_chain: String,
}

impl From<serde_json::Value> for ThimAmdCertification {
    fn from(v: serde_json::Value) -> Self {
        let field = |name: &str| {
            v.get(name)
                .and_then(|x| x.as_str())
                .unwrap_or_default()
                .to_owned()
        };
        Self {
            vcek_cert: field("vcekCert"),
            certificate_chain: field("certificateChain"),
        }
    }
}

impl ThimAmdCertification {
    /// PEM VCEK chain: the leaf followed by the ASK/ARK chain.
    fn into_pem_chain(self) -> Vec<u8> {
        let mut pem = self.vcek_cert;
        pem.push_str(&self.certificate_chain);
        pem.into_bytes()
    }
}

/// Turn an IMDS `compute/location` text body into a region name.
fn region_from_text(body: &str) -> io::Result<String> {
    let region = body.trim();
    if region.is_empty() {
        return Err(io::Error::other("IMDS returned empty region"));
    }
    Ok(region.to_string())
}

/// Subset IMDS client for VM region lookup and platform endorsements
/// (SNP VCEK chain + TDX quote).
///
/// Network errors are mapped to [`io::Error`].
#[derive(Debug)]
pub struct ImdsClient {
    http: Client,
}

impl ImdsClient {
    /// Create a new IMDS client.
    ///
    /// A short connect timeout and an overall request timeout are configured
    /// so IMDS calls fail fast when running off-Azure (the link-local metadata
    /// address `169.254.169.254` is unreachable there). Without this, callers
    /// such as [`get_region`](Self::get_region) — and the CLI's endpoint
    /// auto-detection — could hang indefinitely instead of falling back.
    ///
    /// # Panics
    ///
    /// Panics if the HTTP client cannot be initialized. There is no untimed
    /// fallback and no fallback to another cryptographic backend.
    #[expect(
        clippy::expect_used,
        reason = "documented # Panics contract of an infallible public constructor"
    )]
    pub fn new() -> Self {
        // Connect timeout fails fast when the metadata IP is unroutable;
        // the longer overall timeout accommodates TD Quote generation on Azure.
        let http = crate::crypto::http_client_builder()
            .connect_timeout(Duration::from_secs(5))
            .timeout(Duration::from_secs(60))
            .build()
            .expect("initialize IMDS HTTP client with timeouts and selected crypto backend");
        Self { http }
    }

    /// GET a URL with the IMDS `Metadata: true` header, retrying throttled
    /// responses, and deserialize the JSON body into `T`.
    fn get_json<T: DeserializeOwned>(&self, url: &str) -> io::Result<T> {
        let mut attempt = 1;
        let resp = loop {
            let resp = self
                .http
                .get(url)
                .header("Metadata", "true")
                .send()
                .map_err(|e| io::Error::other(format!("http error: {e}")))?;
            if resp.status() != reqwest::StatusCode::TOO_MANY_REQUESTS
                || attempt >= THROTTLE_MAX_ATTEMPTS
            {
                break resp;
            }
            std::thread::sleep(throttle_delay(
                attempt,
                resp.headers().get(reqwest::header::RETRY_AFTER),
            ));
            attempt += 1;
        };
        let status = resp.status();
        if !status.is_success() {
            return Err(io::Error::other(format!("status {status}")));
        }
        resp.json::<T>()
            .map_err(|e| io::Error::other(format!("json error: {e}")))
    }

    /// GET a URL with the IMDS `Metadata: true` header and return the response
    /// body as text. Errors on transport failure or a non-2xx status.
    ///
    /// Kept separate from [`get_region`](Self::get_region) so the network path
    /// can be mocked in unit tests (see the injectorpp tests in this module).
    fn get_text(&self, url: &str) -> io::Result<String> {
        let resp = self
            .http
            .get(url)
            .header("Metadata", "true")
            .send()
            .map_err(|e| io::Error::other(format!("http error: {e}")))?;
        let status = resp.status();
        if !status.is_success() {
            return Err(io::Error::other(format!("status {status}")));
        }
        resp.text()
            .map_err(|e| io::Error::other(format!("read body: {e}")))
    }

    /// Fetch the current VM's Azure region (e.g. `"eastus"`) from IMDS.
    ///
    /// Queries `instance/compute/location` in text form. The returned string
    /// is the region name as reported by the platform; callers typically pass
    /// it to [`maa_base_url_for_region`](crate::endpoint::maa_base_url_for_region).
    pub fn get_region(&self) -> io::Result<String> {
        const LOCATION_ENDPOINT: &str = "http://169.254.169.254/metadata/instance/compute/location?api-version=2021-01-01&format=text";
        region_from_text(&self.get_text(LOCATION_ENDPOINT)?)
    }

    /// Fetch the AMD SEV-SNP VCEK certificate chain from Azure THIM / IMDS.
    ///
    /// Returns the PEM VCEK leaf followed by the ASK/ARK chain. A missing or
    /// non-string `vcekCert` / `certificateChain` contributes an empty string,
    /// so the result may be empty or partial.
    pub fn get_vcek_chain(&self) -> io::Result<Vec<u8>> {
        const THIM_ENDPOINT: &str = "http://169.254.169.254/metadata/THIM/amd/certification";
        Ok(self
            .get_json::<ThimAmdCertification>(THIM_ENDPOINT)?
            .into_pem_chain())
    }

    /// Fetch a TDX TD Quote from IMDS for the given TDX report bytes.
    pub fn get_td_quote(&self, report: &[u8]) -> io::Result<Vec<u8>> {
        // Trim to canonical TDX report size expected by IMDS.
        // Validation is in this thin wrapper so its stack frame stays small;
        // the heavy HTTP / base64 work lives in `fetch_td_quote_http` whose
        // frame is only allocated when we actually need the network call.
        let needed = crate::report::TDX_VM_REPORT_SIZE;
        if report.len() < needed {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "tdx report buffer too small: have {} need {}",
                    report.len(),
                    needed
                ),
            ));
        }
        self.fetch_td_quote_http(&report[..needed])
    }

    /// Post the (already-validated) TDX report to IMDS and return the quote.
    ///
    /// Separated from [`get_td_quote`] so that the large stack frame for
    /// reqwest responses, base64 buffers, and JSON values is only allocated
    /// when the caller actually reaches the network path.  With `opt-level = 0`
    /// (required by injectorpp in the test profile) the compiler does not
    /// shrink stack frames, and keeping everything in a single function caused
    /// stack overflows on Windows test threads.
    fn fetch_td_quote_http(&self, rep: &[u8]) -> io::Result<Vec<u8>> {
        let (status_std, text_std, attempts) = self.post_tdquote(rep, ReportEncoding::Standard)?;
        if status_std.is_success() {
            return tdquote_from_success_body(&text_std, ReportEncoding::Standard);
        }

        // Still throttled: a URL-safe re-POST would only consume another rate-limit slot.
        if is_throttled(status_std, &text_std) {
            return Err(io::Error::other(format!(
                "tdquote throttled (status {status_std}) after {attempts} attempts: {text_std}"
            )));
        }

        let (status_url, text_url, attempts) = self.post_tdquote(rep, ReportEncoding::UrlSafe)?;
        if status_url.is_success() {
            return tdquote_from_success_body(&text_url, ReportEncoding::UrlSafe);
        }

        if is_throttled(status_url, &text_url) {
            return Err(io::Error::other(format!(
                "tdquote fallback throttled (status {status_url}) after {attempts} attempts: {text_url}"
            )));
        }

        Err(io::Error::other(format!(
            "tdquote failed (std status {status_std}, fallback status {status_url}) std_body='{text_std}' fallback_body='{text_url}'"
        )))
    }

    /// POST the report to the IMDS `/acc/tdquote` endpoint using `encoding`,
    /// retrying throttled responses up to [`THROTTLE_MAX_ATTEMPTS`] times.
    ///
    /// Returns the final status, response body, and number of attempts made.
    fn post_tdquote(
        &self,
        report: &[u8],
        encoding: ReportEncoding,
    ) -> io::Result<(reqwest::StatusCode, String, u32)> {
        const TDQUOTE_ENDPOINT: &str = "http://169.254.169.254/acc/tdquote";
        let body = serde_json::json!({"report": encoding.encode(report)});
        let mut attempt = 1;
        loop {
            let resp = self
                .http
                .post(TDQUOTE_ENDPOINT)
                .header("Metadata", "true")
                .json(&body)
                .send()
                .map_err(|e| {
                    io::Error::other(format!(
                        "tdquote http ({}) error: {e}",
                        encoding.transport_label()
                    ))
                })?;
            let status = resp.status();
            let retry_after = resp.headers().get(reqwest::header::RETRY_AFTER).cloned();
            let text = resp.text().unwrap_or_default();
            if !is_throttled(status, &text) || attempt >= THROTTLE_MAX_ATTEMPTS {
                return Ok((status, text, attempt));
            }
            std::thread::sleep(throttle_delay(attempt, retry_after.as_ref()));
            attempt += 1;
        }
    }
}

impl Default for ImdsClient {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
#[expect(
    unsafe_code,
    clippy::undocumented_unsafe_blocks,
    clippy::multiple_unsafe_ops_per_block,
    reason = "injectorpp patching uses its unchecked API; see copilot-instructions §6.2"
)]
mod tests {
    use super::*;
    use injectorpp::interface::injector::*;
    use std::sync::Mutex;

    #[test]
    fn is_throttled_matches_imds_and_wireserver() {
        use reqwest::StatusCode;
        assert!(is_throttled(StatusCode::TOO_MANY_REQUESTS, ""));
        assert!(is_throttled(
            StatusCode::FORBIDDEN,
            "<Error><Code>RequestRateLimitExceeded</Code></Error>"
        ));
        assert!(!is_throttled(
            StatusCode::FORBIDDEN,
            "<Error><Code>Forbidden</Code></Error>"
        ));
        assert!(!is_throttled(StatusCode::BAD_REQUEST, ""));
        assert!(!is_throttled(StatusCode::OK, ""));
    }

    #[test]
    fn throttle_delay_backoff_and_retry_after() {
        use reqwest::header::HeaderValue;
        assert_eq!(throttle_delay(1, None), Duration::from_secs(2));
        assert_eq!(throttle_delay(3, None), Duration::from_secs(8));
        assert_eq!(
            throttle_delay(1, Some(&HeaderValue::from_static("5"))),
            Duration::from_secs(5)
        );
        assert_eq!(
            throttle_delay(1, Some(&HeaderValue::from_static("600"))),
            Duration::from_secs(60)
        );
        assert_eq!(
            throttle_delay(2, Some(&HeaderValue::from_static("soon"))),
            Duration::from_secs(4)
        );
    }

    fn tdquote_with_responses(
        responses: Vec<(u16, &'static str)>,
    ) -> (io::Result<Vec<u8>>, Vec<String>) {
        use std::io::{BufRead, BufReader, Read, Write};
        use std::net::TcpListener;
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let client = ImdsClient {
            http: crate::crypto::http_client_builder()
                .no_proxy()
                .proxy(
                    reqwest::Proxy::http(format!("http://{}", listener.local_addr().unwrap()))
                        .unwrap(),
                )
                .timeout(Duration::from_secs(5))
                .build()
                .unwrap(),
        };
        let finished = Arc::new(AtomicBool::new(false));
        let server_finished = Arc::clone(&finished);
        let server = std::thread::spawn(move || {
            let mut requests = Vec::new();
            while !server_finished.load(Ordering::Acquire) {
                let (stream, _) = match listener.accept() {
                    Ok(connection) => connection,
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(5));
                        continue;
                    }
                    Err(error) => panic!("accept test request: {error}"),
                };
                // Windows can inherit the listener's nonblocking mode on accepted sockets.
                stream.set_nonblocking(false).unwrap();
                stream
                    .set_read_timeout(Some(Duration::from_secs(5)))
                    .unwrap();
                stream
                    .set_write_timeout(Some(Duration::from_secs(5)))
                    .unwrap();
                let mut stream = BufReader::new(stream);
                let mut content_length = 0;
                loop {
                    let mut line = String::new();
                    assert_ne!(stream.read_line(&mut line).unwrap(), 0);
                    if line == "\r\n" {
                        break;
                    }
                    if let Some((name, value)) = line.split_once(':') {
                        if name.eq_ignore_ascii_case("content-length") {
                            content_length = value.trim().parse().unwrap();
                        }
                    }
                }
                let mut body = vec![0; content_length];
                stream.read_exact(&mut body).unwrap();
                let body: serde_json::Value = serde_json::from_slice(&body).unwrap();
                requests.push(body["report"].as_str().unwrap().to_owned());
                let (status, body) = responses
                    .get(requests.len() - 1)
                    .expect("unexpected extra tdquote request");
                write!(
                    stream.get_mut(),
                    "HTTP/1.1 {status} Test\r\nContent-Length: {}\r\nRetry-After: 0\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                )
                .unwrap();
            }
            requests
        });
        let report = vec![0xfb; crate::report::TDX_VM_REPORT_SIZE];
        let result = client.fetch_td_quote_http(&report);
        finished.store(true, Ordering::Release);
        let requests = server.join().unwrap();
        use base64::Engine;
        use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
        assert_eq!(requests[0], STANDARD.encode(&report));
        let fallback_report = URL_SAFE_NO_PAD.encode(&report);
        assert!(requests.iter().skip(1).all(|body| body == &fallback_report));
        (result, requests)
    }

    #[test]
    #[cfg_attr(miri, ignore = "uses a local TCP socket, which Miri does not support")]
    fn tdquote_standard_success_skips_fallback() {
        let (result, requests) = tdquote_with_responses(vec![(200, r#"{"quote":"AQID"}"#)]);
        assert_eq!(result.unwrap(), [1, 2, 3]);
        assert_eq!(requests.len(), 1);
    }

    #[test]
    #[cfg_attr(miri, ignore = "uses a local TCP socket, which Miri does not support")]
    fn tdquote_success_without_quote_field_is_rejected() {
        let (result, requests) = tdquote_with_responses(vec![(200, r#"["AQID"]"#)]);
        assert_eq!(requests.len(), 1);
        assert_eq!(
            result.unwrap_err().to_string(),
            r#"tdquote success status but missing/invalid JSON: ["AQID"]"#
        );
    }

    #[test]
    #[cfg_attr(miri, ignore = "uses a local TCP socket, which Miri does not support")]
    fn tdquote_fallback_retries_throttling_then_succeeds() {
        for throttle in [(429, "throttled"), (403, "RequestRateLimitExceeded")] {
            let (result, requests) = tdquote_with_responses(vec![
                (400, "unsupported encoding"),
                throttle,
                (200, r#"{"quote":"AQID"}"#),
            ]);
            assert_eq!(result.unwrap(), [1, 2, 3]);
            assert_eq!(requests.len(), 3);
        }
    }

    #[test]
    #[cfg_attr(miri, ignore = "uses a local TCP socket, which Miri does not support")]
    fn tdquote_fallback_stops_after_four_throttled_attempts() {
        for throttle in [(429, "throttled"), (403, "RequestRateLimitExceeded")] {
            let mut responses = vec![(400, "unsupported encoding")];
            responses.extend([throttle; 4]);
            let (result, requests) = tdquote_with_responses(responses);
            assert_eq!(requests.len(), 5);
            let error = result.unwrap_err().to_string();
            assert!(error.contains("tdquote fallback throttled"), "{error}");
            assert!(error.contains("after 4 attempts"), "{error}");
            assert!(error.contains(throttle.1), "{error}");
        }
    }

    #[test]
    #[cfg_attr(miri, ignore = "uses a local TCP socket, which Miri does not support")]
    fn tdquote_fallback_does_not_retry_plain_forbidden() {
        let (result, requests) =
            tdquote_with_responses(vec![(400, "unsupported encoding"), (403, "Forbidden")]);
        assert_eq!(requests.len(), 2);
        assert_eq!(
            result.unwrap_err().to_string(),
            "tdquote failed (std status 400 Bad Request, fallback status 403 Forbidden) std_body='unsupported encoding' fallback_body='Forbidden'"
        );
    }

    // injectorpp patches process-global memory, so tests that install mocks
    // must not run concurrently under `cargo test`. Serialize them behind a
    // shared mutex. `unwrap_or_else(into_inner)` recovers from poisoning so a
    // single failing/panicking test does not cascade into the others.
    static INJECT_MUTEX: Mutex<()> = Mutex::new(());

    fn inject_guard() -> std::sync::MutexGuard<'static, ()> {
        INJECT_MUTEX.lock().unwrap_or_else(|e| e.into_inner())
    }

    #[test]
    fn imds_client_new_creates_instance() {
        let _client = ImdsClient::new();
    }

    #[test]
    fn imds_client_default_creates_instance() {
        let _client = ImdsClient::default();
    }

    #[test]
    fn get_td_quote_report_too_small() {
        let client = ImdsClient::new();
        let small_report = vec![0u8; 10]; // Much smaller than TDX_VM_REPORT_SIZE (1024)
        let err = client.get_td_quote(&small_report).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        assert!(
            err.to_string().contains("too small"),
            "expected 'too small' error: {err}"
        );
    }

    // Helper: standalone replacement for ImdsClient::get_json::<ThimAmdCertification>.
    fn fake_get_json_vcek_happy(
        _self: &ImdsClient,
        _url: &str,
    ) -> io::Result<ThimAmdCertification> {
        Ok(ThimAmdCertification {
            vcek_cert: "-----BEGIN CERT-----\nfake-vcek\n-----END CERT-----\n".into(),
            certificate_chain: "-----BEGIN CERT-----\nfake-chain\n-----END CERT-----\n".into(),
        })
    }

    #[test]
    #[cfg_attr(
        miri,
        ignore = "injectorpp patches machine code, which Miri cannot interpret"
    )]
    fn get_vcek_chain_happy_path() {
        let _guard = inject_guard();
        let mut injector = InjectorPP::new();
        unsafe {
            injector
                .when_called_unchecked(injectorpp::func_unchecked!(
                    ImdsClient::get_json::<ThimAmdCertification>
                ))
                .will_execute_raw_unchecked(injectorpp::func_unchecked!(fake_get_json_vcek_happy));
        }
        let client = ImdsClient::new();
        let result = client.get_vcek_chain().unwrap();
        let expected = b"-----BEGIN CERT-----\nfake-vcek\n-----END CERT-----\n\
                         -----BEGIN CERT-----\nfake-chain\n-----END CERT-----\n";
        assert_eq!(result, expected);
    }

    #[test]
    fn thim_amd_certification_treats_missing_fields_as_empty() {
        let cases = [
            (
                r#"{"vcekCert":"V","tcbm":"DB18000000000004","certificateChain":"C"}"#,
                "VC",
            ),
            (r#"{"vcekCert":"only-vcek"}"#, "only-vcek"),
            (r#"{"certificateChain":"only-chain"}"#, "only-chain"),
            (r#"{"vcekCert":1,"certificateChain":null}"#, ""),
            (r#"{"status":"ok"}"#, ""),
            (r#"["V","C"]"#, ""),
            ("null", ""),
        ];
        for (body, expected) in cases {
            let parsed: ThimAmdCertification = serde_json::from_str(body).unwrap();
            assert_eq!(parsed.into_pem_chain(), expected.as_bytes(), "{body}");
        }
        assert!(serde_json::from_str::<ThimAmdCertification>("not json").is_err());
    }

    #[test]
    fn region_from_text_trims_and_rejects_empty() {
        assert_eq!(region_from_text("  eastus\n").unwrap(), "eastus");
        assert_eq!(region_from_text("westus2").unwrap(), "westus2");
        for empty in ["", "   \n", "\t"] {
            let err = region_from_text(empty).unwrap_err();
            assert!(err.to_string().contains("empty region"), "{err}");
        }
    }

    #[test]
    fn tdquote_response_parse_and_decode() {
        use TdQuoteBodyError::{MissingQuote, Undecodable};
        let cases: [(&str, Result<Vec<u8>, TdQuoteBodyError>); 10] = [
            (r#"{"quote":"AQID"}"#, Ok(vec![1, 2, 3])),
            // URL-safe, unpadded: '-' and '_' are invalid in standard base64.
            (r#"{"quote":"-_8"}"#, Ok(vec![0xfb, 0xff])),
            (r#"{"quote":"!!!"}"#, Err(Undecodable)),
            (r#"{"quote":123}"#, Err(MissingQuote)),
            (r#"{"other":"AQID"}"#, Err(MissingQuote)),
            ("not json", Err(MissingQuote)),
            ("", Err(MissingQuote)),
            // Only an object `quote` field counts; positional sequences do not.
            (r#"["AQID"]"#, Err(MissingQuote)),
            // Duplicate fields: the last value wins.
            (r#"{"quote":"!!!","quote":"AQID"}"#, Ok(vec![1, 2, 3])),
            (r#"{"quote":"AQID","quote":"!!!"}"#, Err(Undecodable)),
        ];
        for (body, expected) in cases {
            let actual = TdQuoteResponse::parse(body).and_then(|r| r.decode());
            assert_eq!(actual, expected, "{body}");
        }
    }

    #[test]
    fn tdquote_from_success_body_preserves_error_wording() {
        use ReportEncoding::{Standard, UrlSafe};
        let err = tdquote_from_success_body(r#"{"quote":"!!!"}"#, Standard).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert_eq!(err.to_string(), "unable to base64 decode returned quote");

        let err = tdquote_from_success_body(r#"{"quote":"!!!"}"#, UrlSafe).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert_eq!(
            err.to_string(),
            "unable to base64 decode returned quote (fallback)"
        );

        let err = tdquote_from_success_body("oops", Standard).unwrap_err();
        assert_eq!(
            err.to_string(),
            "tdquote success status but missing/invalid JSON: oops"
        );

        let err = tdquote_from_success_body("oops", UrlSafe).unwrap_err();
        assert_eq!(
            err.to_string(),
            "tdquote fallback success status but missing/invalid JSON: oops"
        );
    }

    // ---- get_region: mock the private get_text helper ----------------------

    fn fake_get_text_region(_self: &ImdsClient, _url: &str) -> io::Result<String> {
        // Whitespace around the region should be trimmed.
        Ok("  eastus\n".to_string())
    }

    #[test]
    #[cfg_attr(
        miri,
        ignore = "injectorpp patches machine code, which Miri cannot interpret"
    )]
    fn get_region_success_trims_body() {
        let _guard = inject_guard();
        let mut injector = InjectorPP::new();
        unsafe {
            injector
                .when_called_unchecked(injectorpp::func_unchecked!(ImdsClient::get_text))
                .will_execute_raw_unchecked(injectorpp::func_unchecked!(fake_get_text_region));
        }
        let client = ImdsClient::new();
        assert_eq!(client.get_region().unwrap(), "eastus");
    }
}
