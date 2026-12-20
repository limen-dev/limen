//! A stand-in for the Google Cloud and Azure calls discovery makes
//! (ADR-0057): tokens, GKE and AKS lists, create-only object storage (one
//! bucket or container, named `trail`), and one P-256 signing key. **It proves the worker sends the
//! documented requests and reads the documented answers, not that the real
//! services behave the same.** Each call needs the header or token the real
//! one does, and anything else is refused.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use axum::Router;
use axum::body::Bytes;
use axum::extract::State;
use axum::http::{HeaderMap, Method, StatusCode, Uri};
use axum::response::IntoResponse;
use serde_json::{Value, json};

/// Everything the stand-in knows. The `fake-clouds` binary reads one from JSON:
/// a field left out is empty.
#[derive(Debug, Default, serde::Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct World {
    /// The GKE `clusters.list` answer.
    pub gke: Value,
    /// The AKS pages, linked by `nextLink`.
    pub aks: Vec<Value>,
    /// Any other list, by the path after the project or subscription, such as
    /// `/instances`: its pages.
    pub lists: BTreeMap<String, Vec<Value>>,
    /// The serial log of each Azure machine with boot diagnostics, by name.
    pub serial_logs: BTreeMap<String, String>,
    /// Identities that may be used to log in (a service account's email or a
    /// managed identity's client id), and the token each gets.
    pub logins: BTreeMap<String, String>,
    /// The audience of each login token asked for.
    pub audiences: Vec<String>,
    /// The service account that may be impersonated.
    pub service_account: String,
    /// The federated token the Entra exchange accepts.
    pub assertion: String,
    /// Stored objects by name. An upload never replaces one.
    pub objects: BTreeMap<String, Vec<u8>>,
    /// Store the next upload whose name contains this, but answer 500: the
    /// caller can't know it landed.
    pub lose_answer_for: Option<String>,
    /// The signing key (PKCS#8), as any Cloud KMS or Key Vault key version.
    pub signing_key: Vec<u8>,
    /// Answer 500 to this many signing calls.
    pub sign_failures: usize,
    /// `METHOD /path` of each call that was let through.
    pub seen: Vec<String>,
}

pub type Shared = Arc<Mutex<World>>;

fn refuse(status: StatusCode, message: &str) -> (StatusCode, Bytes) {
    let body = json!({ "error": { "code": "Refused", "message": message } });
    (status, body.to_string().into())
}

async fn handle(
    State((world, base)): State<(Shared, String)>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> impl IntoResponse {
    let mut w = world.lock().expect("world");
    let header = |k: &str| headers.get(k).and_then(|v| v.to_str().ok()).unwrap_or("");
    let bearer = header("authorization")
        .strip_prefix("Bearer ")
        .unwrap_or("");
    let query: BTreeMap<String, String> =
        url::form_urlencoded::parse(uri.query().unwrap_or("").as_bytes())
            .into_owned()
            .collect();
    let path = uri.path();
    let answer = match (method.as_str(), path) {
        ("GET", "/computeMetadata/v1/instance/service-accounts/default/token") => {
            if header("metadata-flavor") != "Google" {
                return refuse(StatusCode::FORBIDDEN, "no Metadata-Flavor");
            }
            json!({ "access_token": "gcp-own", "expires_in": 3599, "token_type": "Bearer" })
        }
        ("POST", p) if p.ends_with(":generateAccessToken") => {
            let sa = p
                .trim_start_matches("/v1/projects/-/serviceAccounts/")
                .trim_end_matches(":generateAccessToken");
            if bearer == "gcp-own"
                && let Some(token) = w.logins.get(sa).cloned()
            {
                let req: Value = serde_json::from_slice(&body).unwrap_or_default();
                w.audiences.push(req["scope"].to_string());
                return (
                    StatusCode::OK,
                    json!({ "accessToken": token }).to_string().into(),
                );
            }
            let expected = format!(
                "/v1/projects/-/serviceAccounts/{}:generateAccessToken",
                w.service_account
            );
            if bearer != "gcp-own" || p != expected {
                return refuse(StatusCode::FORBIDDEN, "may not impersonate");
            }
            json!({ "accessToken": "gcp-reader", "expireTime": "2030-01-01T00:00:00Z" })
        }
        ("GET", p) if p.starts_with("/v1/projects/") && p.ends_with("/locations/-/clusters") => {
            if bearer != "gcp-reader" {
                return refuse(StatusCode::UNAUTHORIZED, "not the reader");
            }
            w.gke.clone()
        }
        ("GET", "/metadata/identity/oauth2/token")
            if header("metadata") == "true"
                && query
                    .get("client_id")
                    .is_some_and(|c| w.logins.contains_key(c)) =>
        {
            let token = w.logins[&query["client_id"]].clone();
            w.audiences
                .push(query.get("resource").cloned().unwrap_or_default());
            json!({ "access_token": token, "expires_in": "3599" })
        }
        ("GET", "/metadata/identity/oauth2/token") => {
            let token = match query.get("resource").map(String::as_str) {
                _ if header("metadata") != "true" => None,
                Some("https://management.azure.com/") => Some("azure"),
                Some("https://storage.azure.com/")
                    if query.get("client_id").map(String::as_str) == Some("verifier") =>
                {
                    Some("azure-reader")
                }
                Some("https://storage.azure.com/") => Some("azure-writer"),
                Some("https://vault.azure.net/") => Some("azure-vault"),
                _ => None,
            };
            let Some(token) = token else {
                return refuse(StatusCode::BAD_REQUEST, "bad metadata request");
            };
            json!({ "access_token": token, "expires_in": "3599" })
        }
        ("POST", "/tenant/oauth2/v2.0/token") => {
            let form: BTreeMap<String, String> =
                url::form_urlencoded::parse(&body).into_owned().collect();
            let is = |k: &str, v: &str| form.get(k).map(String::as_str) == Some(v);
            if !is("client_assertion", &w.assertion)
                || !is("grant_type", "client_credentials")
                || !is("scope", "https://management.azure.com/.default")
            {
                // Echoes the assertion: the worker must not log it.
                let body = json!({ "error": "invalid_client", "assertion": w.assertion });
                return (StatusCode::UNAUTHORIZED, body.to_string().into());
            }
            json!({ "access_token": "azure", "expires_in": 3599 })
        }
        ("GET", p) if p.ends_with("/Microsoft.ContainerService/managedClusters") => {
            if bearer != "azure" || !query.contains_key("api-version") {
                return refuse(StatusCode::UNAUTHORIZED, "no token or version");
            }
            let page: usize = query.get("page").and_then(|p| p.parse().ok()).unwrap_or(0);
            let mut v = json!({ "value": w.aks.get(page).cloned().unwrap_or(json!([])) });
            if page + 1 < w.aks.len() {
                v["nextLink"] = json!(format!("{base}{p}?api-version=x&page={}", page + 1));
            }
            v
        }
        (_, p) if p.ends_with("/retrieveBootDiagnosticsData") || p.starts_with("/serial/") => {
            let seen = format!("{method} {path}");
            let answer = serial_log(&w, &base, &method, p, &query, &headers);
            w.seen.push(seen);
            return answer;
        }
        (_, p) if p.contains("/cryptoKeyVersions/") || p.starts_with("/keys/") => {
            return key_service(&mut w, &method, &uri, &query, bearer, &body);
        }
        (_, p) if p.contains("/b/trail/o") || p.starts_with("/trail") => {
            return storage(&mut w, &method, &uri, &query, &headers, bearer, &body);
        }
        ("GET", p) => {
            let google = p.starts_with("/v1/projects/") || p.starts_with("/compute/v1/projects/");
            let rest = p
                .trim_start_matches("/compute")
                .trim_start_matches("/v1/projects/")
                .trim_start_matches("/subscriptions/")
                .split_once('/')
                .map(|(_, r)| format!("/{r}"));
            let Some(pages) = rest.and_then(|r| w.lists.get(&r)) else {
                return refuse(StatusCode::NOT_FOUND, "not a list this world has");
            };
            let reader = if google { "gcp-reader" } else { "azure" };
            if bearer != reader || (!google && !query.contains_key("api-version")) {
                return refuse(StatusCode::UNAUTHORIZED, "not the reader, or no version");
            }
            let at = if google { "pageToken" } else { "page" };
            let page: usize = query.get(at).and_then(|p| p.parse().ok()).unwrap_or(0);
            let mut v = pages.get(page).cloned().unwrap_or(json!({}));
            if page + 1 < pages.len() {
                if google {
                    v["nextPageToken"] = json!((page + 1).to_string());
                } else {
                    v["nextLink"] = json!(format!("{base}{p}?api-version=x&page={}", page + 1));
                }
            }
            v
        }
        _ => return refuse(StatusCode::NOT_FOUND, "not a call Limen makes"),
    };
    w.seen.push(format!("{method} {path}"));
    (StatusCode::OK, answer.to_string().into())
}

/// An Azure machine's serial log: a link for the caller's token, then the log
/// for the link alone.
fn serial_log(
    w: &World,
    base: &str,
    method: &Method,
    path: &str,
    query: &BTreeMap<String, String>,
    headers: &HeaderMap,
) -> (StatusCode, Bytes) {
    let token = headers.get("authorization").and_then(|v| v.to_str().ok());
    if let Some(vm) = path.strip_prefix("/serial/") {
        // The link carries its own right: a token here is one leaked.
        if method != Method::GET || token.is_some() || !query.contains_key("sig") {
            return refuse(StatusCode::FORBIDDEN, "wants the link alone");
        }
        let log = w.serial_logs.get(vm).cloned().unwrap_or_default();
        return (StatusCode::OK, log.into());
    }
    let vm = path.rsplit('/').nth(1).unwrap_or_default();
    if method != Method::POST || token != Some("Bearer azure") || !query.contains_key("api-version")
    {
        return refuse(StatusCode::UNAUTHORIZED, "no token or version");
    }
    if !w.serial_logs.contains_key(vm) {
        return refuse(StatusCode::CONFLICT, "boot diagnostics are off");
    }
    let link = json!({ "serialConsoleLogBlobUri": format!("{base}/serial/{vm}?sig=s") });
    (StatusCode::OK, link.to_string().into())
}

/// Cloud KMS (`/v1/projects/.../cryptoKeyVersions/N`) and Key Vault
/// (`/keys/<name>/<version>`). Google answers DER, Key Vault `r || s`.
fn key_service(
    w: &mut World,
    method: &Method,
    uri: &Uri,
    query: &BTreeMap<String, String>,
    bearer: &str,
    body: &[u8],
) -> (StatusCode, Bytes) {
    use aws_lc_rs::digest::{Digest, SHA256};
    use aws_lc_rs::signature::{
        ECDSA_P256_SHA256_ASN1_SIGNING, ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair as _,
    };
    use base64::Engine as _;
    use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};

    let google = uri.path().starts_with("/v1/");
    let (want, alg) = if google {
        ("gcp-own", &ECDSA_P256_SHA256_ASN1_SIGNING)
    } else {
        ("azure-vault", &ECDSA_P256_SHA256_FIXED_SIGNING)
    };
    if bearer != want || (!google && !query.contains_key("api-version")) {
        return refuse(StatusCode::FORBIDDEN, "not allowed");
    }
    let Ok(key) = EcdsaKeyPair::from_pkcs8(alg, &w.signing_key) else {
        return refuse(StatusCode::NOT_FOUND, "no such key");
    };
    let point = key.public_key().as_ref();
    let answer = if method == Method::GET {
        if google {
            // The fixed start of a P-256 SubjectPublicKeyInfo.
            let mut spki = b"\x30\x59\x30\x13\x06\x07\x2a\x86\x48\xce\x3d\x02\x01\x06\x08\x2a\x86\x48\xce\x3d\x03\x01\x07\x03\x42\x00".to_vec();
            spki.extend_from_slice(point);
            let pem = format!(
                "-----BEGIN PUBLIC KEY-----\n{}\n-----END PUBLIC KEY-----\n",
                STANDARD.encode(spki)
            );
            json!({ "pem": pem, "algorithm": "EC_SIGN_P256_SHA256" })
        } else {
            let (x, y) = point[1..].split_at(32);
            json!({ "key": {
                "kty": "EC-HSM",
                "crv": "P-256",
                "x": URL_SAFE_NO_PAD.encode(x),
                "y": URL_SAFE_NO_PAD.encode(y),
            }})
        }
    } else {
        if w.sign_failures > 0 {
            w.sign_failures -= 1;
            return refuse(StatusCode::INTERNAL_SERVER_ERROR, "try again");
        }
        let req: Value = serde_json::from_slice(body).unwrap_or_default();
        let digest = if google && uri.path().ends_with(":asymmetricSign") {
            STANDARD.decode(req["digest"]["sha256"].as_str().unwrap_or_default())
        } else if uri.path().ends_with("/sign") && req["alg"] == "ES256" {
            URL_SAFE_NO_PAD.decode(req["value"].as_str().unwrap_or_default())
        } else {
            return refuse(StatusCode::BAD_REQUEST, "not a signing request");
        };
        let signature = digest
            .ok()
            .and_then(|d| Digest::import_less_safe(&d, &SHA256).ok())
            .and_then(|d| key.sign_digest(&d).ok());
        let Some(signature) = signature else {
            return refuse(StatusCode::BAD_REQUEST, "not a SHA-256 digest");
        };
        if google {
            json!({ "signature": STANDARD.encode(signature) })
        } else {
            json!({ "value": URL_SAFE_NO_PAD.encode(signature) })
        }
    };
    (StatusCode::OK, answer.to_string().into())
}

/// Names per listing page: small, so that every listing has several.
const PAGE: usize = 2;

/// Cloud Storage (`/storage/v1/b/trail/o`, `/upload/...`) and Blob Storage
/// (`/trail/...`).
fn storage(
    w: &mut World,
    method: &Method,
    uri: &Uri,
    query: &BTreeMap<String, String>,
    headers: &HeaderMap,
    bearer: &str,
    body: &[u8],
) -> (StatusCode, Bytes) {
    let q = |k: &str| query.get(k).map_or("", String::as_str);
    let google = uri.path().contains("/b/trail/o");
    let (writer, reader) = if google {
        ("gcp-own", "gcp-reader")
    } else {
        ("azure-writer", "azure-reader")
    };
    if bearer != writer && (bearer != reader || method != Method::GET) {
        return refuse(StatusCode::FORBIDDEN, "not allowed");
    }
    if !google && !headers.contains_key("x-ms-version") {
        return refuse(StatusCode::BAD_REQUEST, "no x-ms-version");
    }
    // The object's name, from the path.
    let path = url::form_urlencoded::parse(format!("k={}", uri.path()).as_bytes())
        .next()
        .map(|(_, v)| v.into_owned())
        .unwrap_or_default();
    let name = if google {
        path.split_once("/b/trail/o/").map(|(_, n)| n.to_owned())
    } else {
        path.strip_prefix("/trail/").map(str::to_owned)
    };
    if method == Method::GET {
        if let Some(name) = name {
            if google && q("alt") != "media" {
                return refuse(StatusCode::BAD_REQUEST, "metadata, not the object");
            }
            return match w.objects.get(&name) {
                Some(b) => (StatusCode::OK, b.clone().into()),
                None => refuse(StatusCode::NOT_FOUND, "no such object"),
            };
        }
        let from: usize = q(if google { "pageToken" } else { "marker" })
            .parse()
            .unwrap_or(0);
        let all: Vec<&String> = w
            .objects
            .keys()
            .filter(|k| k.starts_with(q("prefix")))
            .collect();
        let names = all.iter().skip(from).take(PAGE);
        let next = (from + PAGE < all.len()).then(|| (from + PAGE).to_string());
        if google {
            let items: Vec<Value> = names.map(|n| json!({ "name": n })).collect();
            let mut v = json!({ "items": items });
            if let Some(n) = next {
                v["nextPageToken"] = json!(n);
            }
            return (StatusCode::OK, v.to_string().into());
        }
        let blobs: Vec<String> = names
            .map(|n| format!("<Blob><Name>{n}</Name></Blob>"))
            .collect();
        let blobs = blobs.concat();
        let next = next.unwrap_or_default();
        return (
            StatusCode::OK,
            format!("\u{feff}<?xml version=\"1.0\" encoding=\"utf-8\"?><EnumerationResults><Blobs>{blobs}</Blobs><NextMarker>{next}</NextMarker></EnumerationResults>").into(),
        );
    }
    let create_only = if google {
        q("ifGenerationMatch") == "0"
    } else {
        headers.get("if-none-match").is_some_and(|v| v == "*")
            && headers
                .get("x-ms-blob-type")
                .is_some_and(|v| v == "BlockBlob")
    };
    let name = if google {
        Some(q("name").to_owned())
    } else {
        name
    };
    let Some(name) = name.filter(|_| create_only) else {
        return refuse(StatusCode::BAD_REQUEST, "uploads must be create-only");
    };
    if w.objects.contains_key(&name) {
        return refuse(StatusCode::PRECONDITION_FAILED, "it exists");
    }
    w.objects.insert(name.clone(), body.to_vec());
    if w.lose_answer_for.as_ref().is_some_and(|l| name.contains(l)) {
        w.lose_answer_for = None;
        return refuse(StatusCode::INTERNAL_SERVER_ERROR, "the answer was lost");
    }
    (StatusCode::CREATED, Bytes::from_static(b"{}"))
}

/// Serve `world` on a loopback port. Returns its base URL.
///
/// # Panics
/// If the port can't be opened.
pub async fn start(world: World) -> (String, Shared) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr: SocketAddr = listener.local_addr().expect("addr");
    let base = format!("http://{addr}");
    let shared = Arc::new(Mutex::new(world));
    let app = router(Arc::clone(&shared), base.clone());
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (base, shared)
}

/// The stand-in, for a caller that reaches it at `base`: the links it hands
/// out (next pages, serial logs) start with that.
pub fn router(world: Shared, base: String) -> Router {
    Router::new()
        .fallback(handle)
        // Recordings are larger than the default limit.
        .layer(axum::extract::DefaultBodyLimit::disable())
        .with_state((world, base))
}
