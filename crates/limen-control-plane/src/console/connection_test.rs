//! *Test connection* on a resource's page (ADR-0059): asking for a test, and
//! what each answer means in words.

use axum::Form;
use axum::extract::{Path, State};
use axum::http::HeaderMap;
use axum::response::{IntoResponse, Redirect, Response};
use limen_core::resource::ResourceKind;
use limen_proto::v1::ConnectionTestOutcome as Outcome;
use serde::Deserialize;

use super::Auth;
use super::pages::{action_error, console};
use super::views::{Stamp, path_segment};
use crate::connection_tests::{self, Progress, TestRow};
use crate::state::AppState;

#[derive(Deserialize)]
pub struct TestForm {
    csrf: String,
}

/// `POST /console/resources/{name}/test`
pub async fn run(
    State(state): State<AppState>,
    auth: Auth,
    Path(name): Path<String>,
    headers: HeaderMap,
    Form(form): Form<TestForm>,
) -> Response {
    if let Err(r) = auth.admin() {
        return r;
    }
    let console = match console(&state) {
        Ok(c) => c,
        Err(r) => return r,
    };
    if let Err(r) = auth.check_post(console, &headers, &form.csrf) {
        return r;
    }
    match connection_tests::request(&state, &auth.username, &name).await {
        Ok(_) => Redirect::to(&format!("/console/resources/{}#test", path_segment(&name)))
            .into_response(),
        Err(status) => action_error(&status),
    }
}

/// The latest test, for the page.
pub struct TestView {
    pub running: bool,
    pub pill: &'static str,
    pub label: &'static str,
    pub detail: &'static str,
    pub worker: Option<String>,
    pub by: String,
    pub at: Stamp,
}

impl TestView {
    /// `kind` is the resource's: what a worker can lack depends on it.
    pub fn new(row: TestRow, kind: Option<ResourceKind>) -> Self {
        let (pill, label, mut detail) = words(row.progress);
        if row.progress == Progress::Done(Outcome::WorkerNotSetUp) {
            detail = missing_setting(kind).unwrap_or(detail);
        }
        Self {
            running: row.progress == Progress::Running,
            pill,
            label,
            detail,
            worker: row.worker_id,
            by: row.requested_by,
            at: Stamp::of(row.requested_at),
        }
    }
}

/// What a worker that isn't set up for a type lacks.
const fn missing_setting(kind: Option<ResourceKind>) -> Option<&'static str> {
    use ResourceKind as K;
    let Some(kind) = kind else { return None };
    Some(match kind {
        K::Redis => {
            "The worker has no CA bundle for Redis. Set LIMEN_REDIS_CA_FILE on it to the bundle that signs the server's certificate, and restart it."
        }
        K::Opensearch | K::Elasticsearch => {
            "The worker has no CA bundle for search engines. Set LIMEN_SEARCH_CA_FILE on it to the bundle that signs the server's certificate, and restart it."
        }
        K::Rabbitmq | K::Kafka => {
            "The worker has no CA bundle for brokers. Set LIMEN_BROKER_CA_FILE on it to the bundle that signs the server's certificate, and restart it."
        }
        K::Kubernetes => {
            "The worker isn't set up for this cluster. Its LIMEN_KUBE_CLUSTER must equal the cluster name in the resource, and it needs the API server's address, CA and token."
        }
        K::Postgres | K::Mysql | K::Redshift | K::Mongodb | K::Web => {
            "The worker can't use the CA file this resource names. Put the PEM bundle at that path on the worker, readable by it. Its logs say what is wrong."
        }
        K::Ssh | K::Tcp => return None,
    })
}

/// How it went, and what to do about it.
const fn words(progress: Progress) -> (&'static str, &'static str, &'static str) {
    let outcome = match progress {
        Progress::Running => {
            return (
                "warn",
                "testing",
                "A worker is trying. This takes up to 40 seconds.",
            );
        }
        Progress::NoWorker => {
            return (
                "bad",
                "no worker",
                "No connected worker that may serve this resource took the test. Check that one is connected, matches the worker selector and runs this version of Limen.",
            );
        }
        Progress::NoAnswer => {
            return (
                "bad",
                "no answer",
                "A worker took the test and didn't answer. Check that it is still connected, and its logs.",
            );
        }
        Progress::Done(outcome) => outcome,
    };
    match outcome {
        Outcome::Passed => (
            "ok",
            "passed",
            "The worker reached the target, and the target proved who it is. Nobody logged in, so logins and permissions on the target are not tested.",
        ),
        Outcome::ReachedUnverified => (
            "ok",
            "reached",
            "The port answers. Nothing proves which server it is, because this resource has no TLS to check. Nobody logged in.",
        ),
        Outcome::PolicyNotReady => (
            "bad",
            "policy not ready",
            "The worker doesn't have the current policy yet. Try again in a moment.",
        ),
        Outcome::NotServed => (
            "bad",
            "not served",
            "The worker that took the test may not serve this resource any more. Check the worker selector, and for Kubernetes the worker's --kube-cluster.",
        ),
        Outcome::WorkerNotSetUp => (
            "bad",
            "worker not set up",
            "The worker lacks a file or a setting this type needs, such as the CA file. Its logs name it.",
        ),
        Outcome::NameNotFound => (
            "bad",
            "name not found",
            "The worker can't resolve the host name. Check the address and the worker's DNS.",
        ),
        Outcome::Refused => (
            "bad",
            "refused",
            "The host answered, but nothing listens on that port. Check the port and that the service runs.",
        ),
        Outcome::TimedOut => (
            "bad",
            "timed out",
            "No answer in time. Usually a firewall or security group between the worker and the target.",
        ),
        Outcome::Unreachable => (
            "bad",
            "unreachable",
            "The worker has no route to the target, or the connection broke.",
        ),
        Outcome::AddressNotAllowed => (
            "bad",
            "address not allowed",
            "The address is outside what this resource's profile allows workers to dial.",
        ),
        Outcome::TlsNotOffered => (
            "bad",
            "no TLS",
            "The server doesn't offer TLS, and Limen won't connect without it. Turn TLS on at the server.",
        ),
        Outcome::CertificateNotTrusted => (
            "bad",
            "certificate not trusted",
            "The CA file on the worker didn't sign the server's certificate. Put the right CA bundle on the worker.",
        ),
        Outcome::CertificateWrongName => (
            "bad",
            "wrong certificate name",
            "The certificate is for another name. Use that name in the address, or set the certificate name.",
        ),
        Outcome::CertificateExpired => (
            "bad",
            "certificate expired",
            "The server's certificate has expired or is not valid yet. Renew it, or check the clocks.",
        ),
        Outcome::TlsFailed => (
            "bad",
            "TLS failed",
            "The port answers, but the TLS handshake failed. Check that it is the TLS port, and whether the server insists on a client certificate, which a test doesn't send.",
        ),
        Outcome::HostKeyMissing => (
            "bad",
            "no host key",
            "The resource has no usable host key, so Limen refuses the host. Add it to the resource.",
        ),
        Outcome::HostKeyMismatch => (
            "bad",
            "wrong host key",
            "The server's key is not the one in the resource. Either the host was rebuilt, or this is another server. Check it another way before changing the key.",
        ),
        Outcome::SshFailed => (
            "bad",
            "SSH failed",
            "The port answers, but the SSH handshake failed. Check that it is an SSH server.",
        ),
        Outcome::Unspecified => (
            "bad",
            "unknown",
            "The worker gave an answer this version doesn't know.",
        ),
    }
}
