//! The worker's identity on Google Cloud and Azure, and bounded, read-only
//! JSON calls with it (ADR-0057). Small HTTP clients rather than the vendors'
//! SDKs, as for AWS (ADR-0027).
//!
//! **Unverified against the real services**: the requests and answers follow
//! the vendors' documentation and are tested against local stand-ins.

pub mod azure;
pub mod gcp;

use std::time::Duration;

use limen_core::secret::Secret;
use serde_json::Value;

const TIMEOUT: Duration = Duration::from_secs(30);
/// Most bytes of a listing page.
const MAX_RESPONSE: usize = 16 * 1024 * 1024;
/// Most bytes of a token answer.
const MAX_TOKEN_RESPONSE: usize = 256 * 1024;
/// Most pages of one listing: a bound, not an expectation.
pub(crate) const MAX_PAGES: usize = 50;

/// An HTTP client that follows no redirect and uses no proxy: a token must
/// reach only the host it was meant for, and a metadata server is never
/// behind a proxy.
pub(crate) fn direct_client() -> Result<reqwest::Client, String> {
    reqwest::Client::builder()
        .timeout(TIMEOUT)
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .build()
        .map_err(|e| e.to_string())
}

/// A client for the public APIs, which may sit behind the host's proxy.
pub(crate) fn api_client() -> Result<reqwest::Client, String> {
    reqwest::Client::builder()
        .timeout(TIMEOUT)
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|e| e.to_string())
}

/// Send a request and read a JSON answer of at most `max` bytes. An error
/// carries the status and the provider's error code and message, never the
/// body: a token endpoint's answer is a credential.
async fn json(req: reqwest::RequestBuilder, what: &str, max: usize) -> Result<Value, String> {
    let mut resp = req
        .send()
        .await
        .map_err(|e| format!("{what}: {}", e.without_url()))?;
    let status = resp.status();
    let mut body = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| format!("{what}: {}", e.without_url()))?
    {
        if body.len().saturating_add(chunk.len()) > max {
            return Err(format!("{what}: the response is too large"));
        }
        body.extend_from_slice(&chunk);
    }
    let parsed: Option<Value> = serde_json::from_slice(&body).ok();
    if status.is_success() {
        return parsed.ok_or_else(|| format!("{what}: the answer is not JSON"));
    }
    let detail = parsed.as_ref().map(error_detail).unwrap_or_default();
    Err(format!("{what}: {status}{detail}"))
}

/// `{"error": {"code"|"status", "message"}}` (both APIs) or
/// `{"error": "...", "error_description": "..."}` (OAuth).
fn error_detail(v: &Value) -> String {
    let e = &v["error"];
    let code = e
        .as_str()
        .or_else(|| e["status"].as_str())
        .or_else(|| e["code"].as_str());
    let message = e["message"]
        .as_str()
        .or_else(|| v["error_description"].as_str());
    let text = [code, message]
        .into_iter()
        .flatten()
        .collect::<Vec<_>>()
        .join(": ");
    if text.is_empty() {
        return text;
    }
    format!(
        " {}",
        text.chars()
            .map(|c| if c.is_control() { ' ' } else { c })
            .take(200)
            .collect::<String>()
    )
}

pub(crate) async fn token_json(req: reqwest::RequestBuilder, what: &str) -> Result<Value, String> {
    json(req, what, MAX_TOKEN_RESPONSE).await
}

/// A GET with a bearer token.
pub(crate) async fn get(
    http: &reqwest::Client,
    url: reqwest::Url,
    token: &Secret<String>,
    what: &str,
) -> Result<Value, String> {
    json(
        http.get(url).bearer_auth(token.expose()),
        what,
        MAX_RESPONSE,
    )
    .await
}

/// The token in an answer's `field`.
pub(crate) fn token_in(v: &Value, field: &str, what: &str) -> Result<Secret<String>, String> {
    v[field]
        .as_str()
        .filter(|t| !t.is_empty())
        .map(|t| Secret::new(t.to_owned()))
        .ok_or_else(|| format!("{what}: no token in the answer"))
}

/// A JSON object of strings (labels, tags). Other values are left out.
pub(crate) fn string_map(v: &Value) -> std::collections::BTreeMap<String, String> {
    v.as_object()
        .into_iter()
        .flatten()
        .filter_map(|(k, v)| Some((k.clone(), v.as_str()?.to_owned())))
        .collect()
}
