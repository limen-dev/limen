//! A stand-in for the Google Cloud and Azure calls discovery makes
//! (ADR-0057): tokens, GKE and AKS lists, and create-only object storage (one
//! bucket or container, named `trail`). **It proves the worker sends the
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

#[derive(Debug, Default)]
pub struct World {
    /// The GKE `clusters.list` answer.
    pub gke: Value,
    /// The AKS pages, linked by `nextLink`.
    pub aks: Vec<Value>,
    /// The service account that may be impersonated.
    pub service_account: String,
    /// The federated token the Entra exchange accepts.
    pub assertion: String,
    /// Stored objects by name. An upload never replaces one.
    pub objects: BTreeMap<String, Vec<u8>>,
    /// Store the next upload whose name contains this, but answer 500: the
    /// caller can't know it landed.
    pub lose_answer_for: Option<String>,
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
        (_, p) if p.contains("/b/trail/o") || p.starts_with("/trail") => {
            return storage(&mut w, &method, &uri, &query, &headers, bearer, &body);
        }
        _ => return refuse(StatusCode::NOT_FOUND, "not a call Limen makes"),
    };
    w.seen.push(format!("{method} {path}"));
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
    let app = Router::new()
        .fallback(handle)
        // Recordings are larger than the default limit.
        .layer(axum::extract::DefaultBodyLimit::disable())
        .with_state((Arc::clone(&shared), base.clone()));
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (base, shared)
}
