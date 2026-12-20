//! A stand-in for the Google Cloud and Azure calls discovery makes
//! (ADR-0057): tokens, GKE and AKS lists. **It proves the worker sends the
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
    /// `METHOD /path` of each call that was let through.
    pub seen: Vec<String>,
}

pub type Shared = Arc<Mutex<World>>;

fn refuse(status: StatusCode, message: &str) -> (StatusCode, String) {
    let body = json!({ "error": { "code": "Refused", "message": message } });
    (status, body.to_string())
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
            if header("metadata") != "true"
                || query.get("resource").map(String::as_str)
                    != Some("https://management.azure.com/")
            {
                return refuse(StatusCode::BAD_REQUEST, "bad metadata request");
            }
            json!({ "access_token": "azure", "expires_in": "3599" })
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
                return (StatusCode::UNAUTHORIZED, body.to_string());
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
        _ => return refuse(StatusCode::NOT_FOUND, "not a call discovery makes"),
    };
    w.seen.push(format!("{method} {path}"));
    (StatusCode::OK, answer.to_string())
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
        .with_state((Arc::clone(&shared), base.clone()));
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (base, shared)
}
