//! Limen's identity on Google Cloud and Azure, and the few bounded calls it
//! makes there (ADR-0057): cluster lists for discovery, and audit storage. Small HTTP clients rather than the vendors'
//! SDKs, as for AWS (ADR-0027).
//!
//! **Unverified against the real services**: the requests and answers follow
//! the vendors' documentation and are tested against local stand-ins.

pub mod azure;
pub mod blob;
pub mod gcp;
pub mod gcs;
mod identity;
pub mod keys;
mod logins;
pub mod xml;

pub use identity::{Identity, Token, Tokens};
pub use logins::{Login, Logins, Who};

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
    let resp = req
        .send()
        .await
        .map_err(|e| format!("{what}: {}", e.without_url()))?;
    let status = resp.status();
    let body = read(resp, what, max).await?;
    let parsed: Option<Value> = serde_json::from_slice(&body).ok();
    if status.is_success() {
        return parsed.ok_or_else(|| format!("{what}: the answer is not JSON"));
    }
    let detail = parsed.as_ref().map(error_detail).unwrap_or_default();
    Err(format!("{what}: {status}{detail}"))
}

/// A body of at most `max` bytes, given up on as soon as it passes that.
pub(crate) async fn read(
    mut resp: reqwest::Response,
    what: &str,
    max: usize,
) -> Result<Vec<u8>, String> {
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
    Ok(body)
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

/// How an object upload ended. Uploads are create-only: on both clouds a
/// retention rule may forbid replacing an object, so nothing here relies on it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Put {
    Created,
    /// The name is taken. The object there was not touched.
    Exists,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GetError {
    /// Larger than asked for; nothing was read into memory.
    TooLarge(u64),
    Failed(String),
}

impl std::fmt::Display for GetError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            GetError::TooLarge(n) => write!(f, "the object is too large ({n} bytes)"),
            GetError::Failed(e) => f.write_str(e),
        }
    }
}

impl std::error::Error for GetError {}

/// What to upload.
#[derive(Debug)]
pub enum Upload<'a> {
    Bytes(Vec<u8>),
    File(&'a std::path::Path),
}

impl Upload<'_> {
    /// The body, its length, and how long to allow for it: 30 seconds, and
    /// more for a large file on a slow link.
    async fn open(self) -> Result<(reqwest::Body, u64, Duration), String> {
        let (body, len) = match self {
            Upload::Bytes(b) => {
                let len = u64::try_from(b.len()).map_err(|e| e.to_string())?;
                (reqwest::Body::from(b), len)
            }
            Upload::File(path) => {
                let err = |e: std::io::Error| format!("reading {}: {e}", path.display());
                let file = tokio::fs::File::open(path).await.map_err(err)?;
                let len = file.metadata().await.map_err(err)?.len();
                (reqwest::Body::from(file), len)
            }
        };
        Ok((body, len, TIMEOUT + Duration::from_secs(len / (256 * 1024))))
    }
}

/// Read an object, refusing one over `max` bytes before its body.
async fn object(req: reqwest::RequestBuilder, what: &str, max: usize) -> Result<Vec<u8>, GetError> {
    let resp = req
        .send()
        .await
        .map_err(|e| GetError::Failed(format!("{what}: {}", e.without_url())))?;
    let status = resp.status();
    if !status.is_success() {
        return Err(GetError::Failed(format!("{what}: {status}")));
    }
    if let Some(len) = resp.content_length()
        && usize::try_from(len).map_or(true, |n| n > max)
    {
        return Err(GetError::TooLarge(len));
    }
    read(resp, what, max).await.map_err(GetError::Failed)
}

/// The best SSH host key in a machine's boot log: cloud-init prints the public
/// keys between two marker lines.
#[must_use]
pub fn host_key_in_log(text: &str) -> Option<String> {
    let block = text
        .split("-----BEGIN SSH HOST KEY KEYS-----")
        .nth(1)?
        .split("-----END SSH HOST KEY KEYS-----")
        .next()?;
    best_host_key(block.lines().map(str::trim))
}

/// Ed25519 first, then ECDSA, then whatever else, as `type base64`.
fn best_host_key<'a>(lines: impl Iterator<Item = &'a str>) -> Option<String> {
    let keys: Vec<&str> = lines
        .filter(|l| l.starts_with("ssh-") || l.starts_with("ecdsa-"))
        .collect();
    let pick = ["ssh-ed25519 ", "ecdsa-sha2-nistp256 "]
        .iter()
        .find_map(|p| keys.iter().find(|k| k.starts_with(p)))
        .or_else(|| keys.first())?;
    // `type base64 comment` → `type base64`.
    Some(
        pick.split_whitespace()
            .take(2)
            .collect::<Vec<_>>()
            .join(" "),
    )
}

/// Object names go into request paths: one with an empty, `.` or `..` segment
/// would name another object than the one asked for.
fn check_key(key: &str) -> Result<(), String> {
    if key.split('/').any(|s| matches!(s, "" | "." | "..")) {
        return Err(format!("not a usable object name: {key:?}"));
    }
    Ok(())
}
