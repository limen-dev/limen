//! One Kubernetes API request, as the user.
//!
//! The proxy speaks HTTP/1.1 to the worker over a session's byte stream: one
//! request per session. The worker rebuilds the request for the API server
//! with its own credentials and the user's impersonation headers, audits it,
//! and streams the answer back.

use std::convert::Infallible;
use std::sync::Arc;
use std::time::Instant;

use http::header::{CONNECTION, CONTENT_TYPE, HOST, UPGRADE};
use http::{HeaderMap, HeaderName, HeaderValue, Request, Response, StatusCode};
use http_body_util::combinators::UnsyncBoxBody;
use http_body_util::{BodyExt as _, StreamBody};
use hyper::body::{Bytes, Frame, Incoming};
use hyper_util::rt::TokioIo;
use hyper_util::service::TowerToHyperService;
use limen_audit::{Context, EventKind};
use limen_kube::info::StreamSubresource;
use limen_kube::{RequestInfo, StreamKind};
use serde_json::json;

use super::pump::{self, StreamInfo};
use super::{Admitted, Upstream};
use crate::Worker;

type BoxError = Box<dyn std::error::Error + Send + Sync>;
type Body = UnsyncBoxBody<Bytes, BoxError>;

const IMPERSONATE_USER: HeaderName = HeaderName::from_static("impersonate-user");
const IMPERSONATE_GROUP: HeaderName = HeaderName::from_static("impersonate-group");
const IMPERSONATE_SESSION: HeaderName = HeaderName::from_static("impersonate-extra-limen-session");
const SEC_WEBSOCKET_PROTOCOL: HeaderName = HeaderName::from_static("sec-websocket-protocol");

/// Never forwarded from the client: hop-by-hop headers, anything that names an
/// identity, and the WebSocket extensions (compression would hide the frames
/// from the recorder).
const DROP: [&str; 13] = [
    "host",
    "authorization",
    "connection",
    "keep-alive",
    "proxy-connection",
    "transfer-encoding",
    "te",
    "trailer",
    "upgrade",
    "sec-websocket-extensions",
    "forwarded",
    // The client must not choose the source address the API server logs.
    "via",
    "x-real-ip",
];

struct Ctx {
    worker: Worker,
    upstream: Arc<Upstream>,
    admitted: Arc<Admitted>,
}

pub(crate) async fn serve(worker: Worker, admitted: Admitted, io: tokio::io::DuplexStream) {
    let Some(upstream) = worker.kube.clone() else {
        return;
    };
    let ctx = Arc::new(Ctx {
        worker,
        upstream,
        admitted: Arc::new(admitted),
    });
    let service = tower::service_fn(move |req: Request<Incoming>| {
        let ctx = Arc::clone(&ctx);
        async move { Ok::<_, Infallible>(handle(ctx, req).await) }
    });
    let connection = hyper::server::conn::http1::Builder::new()
        // No keep_alive(false): it would add `close` to `Connection: Upgrade`, which
        // Go's SPDY and WebSocket handshakes reject. The proxy ends the stream
        // after the one request instead.
        .serve_connection(TokioIo::new(io), TowerToHyperService::new(service))
        .with_upgrades();
    if let Err(e) = connection.await {
        tracing::debug!(error = %e, "kube: the proxy connection ended with an error");
    }
}

#[allow(clippy::too_many_lines)]
async fn handle(ctx: Arc<Ctx>, mut req: Request<Incoming>) -> Response<Body> {
    let started = Instant::now();
    let method = req.method().clone();
    let path = req.uri().path().to_owned();
    let query = req.uri().query().unwrap_or_default().to_owned();
    // Set by the proxy, which strips any copy the client sent.
    let client_addr = req
        .headers()
        .get(limen_proto::relay::CLIENT_ADDR)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    let info = RequestInfo::parse(method.as_str(), &path, &query);
    let admitted = &ctx.admitted;

    // A lock or kill that arrived since the grant was signed.
    if let Some(snapshot) = ctx.worker.policy.latest()
        && let Some(why) = snapshot.restrictions.blocks(
            &admitted.username,
            &admitted.login_id,
            &admitted.session_id,
        )
    {
        return failure(StatusCode::FORBIDDEN, "Forbidden", why);
    }

    if !is_canonical(&path) {
        return failure(
            StatusCode::BAD_REQUEST,
            "BadRequest",
            "the path is not canonical",
        );
    }

    let upgrade = req
        .headers()
        .get(UPGRADE)
        .and_then(|v| v.to_str().ok())
        .map(str::to_ascii_lowercase);
    let stream = match (&upgrade, info.stream_subresource()) {
        (None, _) => None,
        (Some(u), Some(sub)) if u == "websocket" => Some((sub, false)),
        (Some(u), Some(sub)) if u.starts_with("spdy/3") => Some((sub, true)),
        _ => {
            return failure(
                StatusCode::FORBIDDEN,
                "Forbidden",
                "only exec, attach, and port-forward may upgrade",
            );
        }
    };

    // The worker's own credential. If it is unreadable that is the operator's
    // problem, not the user's: say so, don't call it a denial.
    let bearer = match ctx.upstream.authorization() {
        Ok(bearer) => bearer,
        Err(e) => {
            tracing::error!(error = %e, "kube: the service account token is unavailable");
            return failure(
                StatusCode::SERVICE_UNAVAILABLE,
                "ServiceUnavailable",
                "the worker has no usable cluster credential",
            );
        }
    };
    let headers = match forward_headers(&ctx, bearer, req.headers(), upgrade.as_deref()) {
        Ok(h) => h,
        Err(why) => return failure(StatusCode::FORBIDDEN, "Forbidden", &why),
    };

    let client_upgrade = stream.map(|_| hyper::upgrade::on(&mut req));
    let (parts, body) = req.into_parts();
    let mut upstream_req = Request::new(body.boxed_unsync());
    *upstream_req.method_mut() = parts.method;
    *upstream_req.uri_mut() = match parts.uri.path_and_query() {
        Some(pq) => match pq.as_str().parse() {
            Ok(uri) => uri,
            Err(_) => return failure(StatusCode::BAD_REQUEST, "BadRequest", "bad path"),
        },
        None => http::Uri::from_static("/"),
    };
    *upstream_req.headers_mut() = headers;

    let record = Record {
        info: &info,
        method: &method,
        path: &path,
        client_addr: client_addr.as_deref(),
        started,
    };

    let tls = match ctx.upstream.connect().await {
        Ok(tls) => tls,
        Err(e) => {
            tracing::warn!(error = %e, "kube: cannot reach the API server");
            record_failure(&record, &ctx, "unreachable").await;
            return failure(
                StatusCode::BAD_GATEWAY,
                "ServiceUnavailable",
                "the worker cannot reach the API server",
            );
        }
    };
    let (mut sender, connection) =
        match hyper::client::conn::http1::handshake(TokioIo::new(tls)).await {
            Ok(pair) => pair,
            Err(e) => {
                tracing::warn!(error = %e, "kube: API server handshake failed");
                record_failure(&record, &ctx, "handshake failed").await;
                return failure(
                    StatusCode::BAD_GATEWAY,
                    "ServiceUnavailable",
                    "the API server did not answer",
                );
            }
        };
    tokio::spawn(async move {
        let _ = connection.with_upgrades().await;
    });
    let mut response = match sender.send_request(upstream_req).await {
        Ok(r) => r,
        Err(e) => {
            tracing::warn!(error = %e, "kube: the API server request failed");
            // The API server may have applied it before the connection broke.
            record_failure(&record, &ctx, "request failed").await;
            return failure(
                StatusCode::BAD_GATEWAY,
                "ServiceUnavailable",
                "the API server request failed",
            );
        }
    };
    let status = response.status();

    // Audit before the answer leaves: if the trail is unavailable the user
    // gets an error, not the data.
    let audit_ctx = Context {
        user: Some(admitted.username.clone()),
        session_id: uuid::Uuid::parse_str(&admitted.session_id).ok(),
    };
    if let Err(e) = record.emit(&ctx, status.as_u16(), None).await {
        tracing::error!(error = %e, "audit unavailable; refusing the kube request");
        return failure(
            StatusCode::SERVICE_UNAVAILABLE,
            "ServiceUnavailable",
            "audit unavailable",
        );
    }
    metrics::counter!("limen_kube_requests_total", "verb" => info.verb.clone()).increment(1);

    // The API server refusing the worker's own credential is the operator's
    // problem, not the user's: kubectl would answer a 401 by re-running the
    // login plugin and report "You must be logged in".
    if status == StatusCode::UNAUTHORIZED {
        tracing::error!("kube: the API server rejected the worker's service account token");
        return failure(
            StatusCode::SERVICE_UNAVAILABLE,
            "ServiceUnavailable",
            "the cluster rejected the worker's credential",
        );
    }

    if status == StatusCode::SWITCHING_PROTOCOLS {
        let (Some((sub, spdy)), Some(client_upgrade)) = (stream, client_upgrade) else {
            return failure(
                StatusCode::BAD_GATEWAY,
                "ServiceUnavailable",
                "unexpected protocol switch",
            );
        };
        return start_stream(
            &ctx,
            &info,
            &query,
            client_addr,
            sub,
            spdy,
            client_upgrade,
            &mut response,
            audit_ctx,
            started,
        )
        .await;
    }

    let (mut parts, body) = response.into_parts();
    for name in [
        "connection",
        "keep-alive",
        "proxy-connection",
        "transfer-encoding",
        "upgrade",
    ] {
        parts.headers.remove(name);
    }
    Response::from_parts(parts, watch_body(body, Arc::clone(&ctx)))
}

/// What `kube.request` says about one request.
struct Record<'a> {
    info: &'a RequestInfo,
    method: &'a http::Method,
    path: &'a str,
    client_addr: Option<&'a str>,
    started: Instant,
}

impl Record<'_> {
    async fn emit(
        &self,
        ctx: &Ctx,
        status: u16,
        error: Option<&str>,
    ) -> Result<(), limen_audit::AuditError> {
        let admitted = &ctx.admitted;
        let mut event = json!({
            "kind": "kube",
            "actor_type": admitted.actor_type,
            "resource": admitted.resource,
            "login_id": admitted.login_id,
            "groups": admitted.groups,
            "worker_id": ctx.worker.id(),
            "proxy_id": admitted.proxy_id,
            "client_addr": self.client_addr,
            "method": self.method.as_str(),
            "verb": self.info.verb,
            "k8s_group": self.info.api_group,
            "k8s_resource": self.info.resource,
            "namespace": self.info.namespace,
            "name": self.info.name,
            "subresource": self.info.subresource,
            "path": self.path,
            "status": status,
            "latency_ms": u64::try_from(self.started.elapsed().as_millis()).unwrap_or(u64::MAX),
        });
        if let Some(error) = error {
            event["error"] = json!(error);
        }
        if let Some(ci) = &admitted.ci {
            event["ci"] = json!(ci);
        }
        let audit_ctx = Context {
            user: Some(admitted.username.clone()),
            session_id: uuid::Uuid::parse_str(&admitted.session_id).ok(),
        };
        ctx.worker
            .audit
            .emit(EventKind::KubeRequest, audit_ctx, event)
            .await
            .map(|_| ())
    }
}

/// A request that failed on the way to or from the API server still counts:
/// it may have been applied. The user already gets an error, so a failing
/// trail adds nothing but a log line.
async fn record_failure(record: &Record<'_>, ctx: &Ctx, why: &str) {
    if let Err(e) = record
        .emit(ctx, StatusCode::BAD_GATEWAY.as_u16(), Some(why))
        .await
    {
        tracing::error!(error = %e, "audit unavailable while recording a failed kube request");
    }
}

#[allow(clippy::too_many_arguments)]
async fn start_stream(
    ctx: &Arc<Ctx>,
    info: &RequestInfo,
    query: &str,
    client_addr: Option<String>,
    sub: StreamSubresource,
    spdy: bool,
    client_upgrade: hyper::upgrade::OnUpgrade,
    response: &mut Response<Incoming>,
    audit_ctx: Context,
    started: Instant,
) -> Response<Body> {
    let admitted = &ctx.admitted;
    // What the API server agreed to speak. If it is not a protocol the
    // recorder reads, the stream does not run.
    let negotiated = response
        .headers()
        .get(SEC_WEBSOCKET_PROTOCOL)
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default()
        .to_owned();
    let tunnelled_spdy = negotiated.starts_with("SPDY/3.1+");
    let readable = spdy || recordable_protocol(&negotiated);
    if !readable {
        tracing::warn!(protocol = %negotiated, "refusing a stream in a protocol the recorder cannot read");
        return failure(
            StatusCode::SERVICE_UNAVAILABLE,
            "ServiceUnavailable",
            "this stream protocol cannot be recorded",
        );
    }
    tracing::debug!(protocol = %negotiated, spdy, tunnelled_spdy, "kube stream protocol");
    let (subresource, kind) = match (sub, spdy) {
        (StreamSubresource::Exec, false) => ("exec", StreamKind::ExecWebSocket),
        (StreamSubresource::Exec, true) => ("exec", StreamKind::ExecSpdy),
        (StreamSubresource::Attach, false) => ("attach", StreamKind::ExecWebSocket),
        (StreamSubresource::Attach, true) => ("attach", StreamKind::ExecSpdy),
        (StreamSubresource::PortForward, false) if tunnelled_spdy => {
            ("portforward", StreamKind::PortForwardSpdyOverWebSocket)
        }
        (StreamSubresource::PortForward, false) => {
            ("portforward", StreamKind::PortForwardWebSocket)
        }
        (StreamSubresource::PortForward, true) => ("portforward", StreamKind::PortForwardSpdy),
    };
    let params = |name: &str| query_values(query, name);
    let stream_info = StreamInfo {
        kind,
        subresource,
        namespace: info.namespace.clone(),
        pod: info.name.clone(),
        container: params("container").into_iter().next().unwrap_or_default(),
        command: params("command").join(" "),
        query_ports: params("ports")
            .iter()
            .flat_map(|p| p.split(','))
            .filter_map(|p| p.parse().ok())
            .collect(),
    };
    let recording = match stream_info.open_recording(&ctx.worker, &admitted.session_id) {
        Ok(r) => r,
        Err(e) => {
            tracing::error!(error = %e, "cannot create the recording; refusing the stream");
            return failure(
                StatusCode::SERVICE_UNAVAILABLE,
                "ServiceUnavailable",
                "cannot record this session",
            );
        }
    };
    let mut start = json!({
        "kind": "kube",
        "actor_type": admitted.actor_type,
        "resource": admitted.resource,
        "login": subresource,
        "worker_id": ctx.worker.id(),
        "proxy_id": admitted.proxy_id,
        "client_addr": client_addr,
        "namespace": stream_info.namespace,
        "pod": stream_info.pod,
        "container": stream_info.container,
        "command": stream_info.command,
        "groups": admitted.groups,
    });
    if let Some(ci) = &admitted.ci {
        start["ci"] = json!(ci);
    }
    if let Err(e) = ctx
        .worker
        .audit
        .emit(EventKind::SessionStart, audit_ctx, start)
        .await
    {
        tracing::error!(error = %e, "audit unavailable; refusing the stream");
        return failure(
            StatusCode::SERVICE_UNAVAILABLE,
            "ServiceUnavailable",
            "audit unavailable",
        );
    }
    metrics::gauge!("limen_sessions_active", "kind" => "kube").increment(1.0);
    tracing::info!(session = %admitted.session_id, user = %admitted.username, kind = subresource, "kube stream started");

    let upstream_upgrade = hyper::upgrade::on(&mut *response);
    let worker = ctx.worker.clone();
    let admitted = Arc::clone(admitted);
    tokio::spawn(async move {
        let (Ok(client), Ok(upstream)) = tokio::join!(client_upgrade, upstream_upgrade) else {
            // The stream never ran: close what session.start opened.
            metrics::gauge!("limen_sessions_active", "kind" => "kube").decrement(1.0);
            let ctx = Context {
                user: Some(admitted.username.clone()),
                session_id: uuid::Uuid::parse_str(&admitted.session_id).ok(),
            };
            let end = json!({ "kind": "kube", "resource": admitted.resource, "login": stream_info.subresource, "worker_id": worker.id(), "reason": "the connection was not upgraded" });
            if let Err(e) = worker.audit.emit(EventKind::SessionEnd, ctx, end).await {
                tracing::error!(error = %e, session = %admitted.session_id, "failed to audit the end of a kube stream that was never upgraded");
            }
            return;
        };
        pump::run(
            worker,
            admitted,
            stream_info,
            TokioIo::new(client),
            TokioIo::new(upstream),
            recording,
            started,
        )
        .await;
    });
    let mut reply = Response::new(());
    *reply.status_mut() = response.status();
    *reply.headers_mut() = response.headers().clone();
    let (parts, ()) = reply.into_parts();
    Response::from_parts(
        parts,
        http_body_util::Empty::new()
            .map_err(|never| match never {})
            .boxed_unsync(),
    )
}

/// Why a response that is still streaming (a `watch`, `logs -f`) must stop:
/// the user was locked, the session was killed, or the grant ran out.
fn must_stop(ctx: &Ctx) -> Option<&'static str> {
    let snapshot = ctx.worker.policy.latest();
    ctx.admitted.stop_reason(
        snapshot.as_ref().map(|s| &*s.restrictions),
        time::OffsetDateTime::now_utc(),
    )
}

/// Relay the API server's response body, and cut it off if the user is locked
/// or the grant expires while it streams. Without this a `kubectl get -w`
/// would outlive a lock, which an SSH session never does.
fn watch_body(mut body: Incoming, ctx: Arc<Ctx>) -> Body {
    let (tx, rx) = tokio::sync::mpsc::channel::<Result<Frame<Bytes>, BoxError>>(4);
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(std::time::Duration::from_secs(1));
        loop {
            tokio::select! {
                frame = body.frame() => match frame {
                    Some(Ok(frame)) => {
                        if tx.send(Ok(frame)).await.is_err() {
                            return; // the proxy hung up
                        }
                    }
                    Some(Err(e)) => {
                        let _ = tx.send(Err(Box::new(e) as BoxError)).await;
                        return;
                    }
                    None => return,
                },
                // The proxy hung up (the user pressed ctrl-c). An idle watch
                // sends nothing, so notice it here, not on the next frame.
                () = tx.closed() => return,
                _ = tick.tick() => {
                    if let Some(why) = must_stop(&ctx) {
                        tracing::warn!(session = %ctx.admitted.session_id, user = %ctx.admitted.username, reason = why, "ending a streaming response");
                        let _ = tx.send(Err(why.into())).await;
                        return;
                    }
                }
            }
        }
    });
    StreamBody::new(tokio_stream::wrappers::ReceiverStream::new(rx)).boxed_unsync()
}

/// A path the API server and we would read the same way. Anything with dot
/// segments, empty segments, or an encoded slash or dot could be classified
/// as one thing in the audit trail and routed as another.
fn is_canonical(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    let Some(rest) = path.strip_prefix('/') else {
        return false;
    };
    if path.contains('\\') || ["%2e", "%2f", "%5c"].iter().any(|bad| lower.contains(bad)) {
        return false;
    }
    // No client encodes a letter, digit, or one of `-._~`; one that does is
    // hiding the name (`%73ecrets`) from anything reading the raw path.
    let bytes = path.as_bytes();
    if bytes.iter().enumerate().any(|(i, &b)| {
        b == b'%'
            && path
                .get(i + 1..i + 3)
                .filter(|hex| hex.bytes().all(|b| b.is_ascii_hexdigit()))
                .and_then(|hex| u8::from_str_radix(hex, 16).ok())
                .is_some_and(|d| {
                    d.is_ascii_alphanumeric() || matches!(d, b'-' | b'.' | b'_' | b'~')
                })
    }) {
        return false;
    }
    let rest = rest.strip_suffix('/').unwrap_or(rest);
    rest.is_empty()
        || rest
            .split('/')
            .all(|seg| !seg.is_empty() && seg != "." && seg != "..")
}

/// Is this client header kept off the request to the API server?
fn client_header_dropped(name: &str) -> bool {
    DROP.contains(&name)
        || name.starts_with("impersonate-")
        || name.starts_with("x-limen-")
        || name.starts_with("x-remote-")
        || name.starts_with("x-forwarded-")
}

/// The headers for the API server: the client's, minus anything that names an
/// identity, plus this worker's credential and the impersonation of the user.
fn forward_headers(
    ctx: &Ctx,
    bearer: HeaderValue,
    client: &HeaderMap,
    upgrade: Option<&str>,
) -> Result<HeaderMap, String> {
    let mut out = HeaderMap::new();
    for (name, value) in client {
        let n = name.as_str();
        if client_header_dropped(n) {
            continue;
        }
        out.append(name.clone(), value.clone());
    }
    out.insert(
        HOST,
        HeaderValue::from_str(ctx.upstream.host_header()).map_err(|e| e.to_string())?,
    );
    out.insert(http::header::AUTHORIZATION, bearer);
    let a = &ctx.admitted;
    out.insert(
        IMPERSONATE_USER,
        HeaderValue::from_bytes(a.username.as_bytes())
            .map_err(|_| "the user name is not a valid header")?,
    );
    for group in &a.groups {
        out.append(
            IMPERSONATE_GROUP,
            HeaderValue::from_bytes(group.as_bytes())
                .map_err(|_| "a group name is not a valid header")?,
        );
    }
    out.insert(
        IMPERSONATE_SESSION,
        HeaderValue::from_str(&a.session_id).map_err(|e| e.to_string())?,
    );
    if let Some(upgrade) = upgrade {
        out.insert(CONNECTION, HeaderValue::from_static("Upgrade"));
        out.insert(
            UPGRADE,
            client.get(UPGRADE).cloned().unwrap_or_else(|| {
                HeaderValue::from_str(upgrade).unwrap_or(HeaderValue::from_static("websocket"))
            }),
        );
        if upgrade.eq_ignore_ascii_case("websocket") {
            out.insert(SEC_WEBSOCKET_PROTOCOL, websocket_protocols(client)?);
        }
    }
    Ok(out)
}

/// The WebSocket subprotocols offered to the API server: only those the
/// recorder reads. This is decided before the request goes out, because once
/// the API server has answered `101` the command is already running. With no
/// protocol offered (or one that isn't text) the API server would pick its
/// default, which the recorder doesn't read, so that is refused too. The
/// base64 variants (`base64.channel.k8s.io`, `v4.base64.channel.k8s.io`) are
/// text frames the recorder does not read.
fn websocket_protocols(client: &HeaderMap) -> Result<HeaderValue, String> {
    let mut kept: Vec<&str> = Vec::new();
    for value in client.get_all(SEC_WEBSOCKET_PROTOCOL) {
        let offered = value
            .to_str()
            .map_err(|_| "the offered WebSocket protocols are not readable")?;
        kept.extend(
            offered
                .split(',')
                .map(str::trim)
                .filter(|p| recordable_protocol(p)),
        );
    }
    if kept.is_empty() {
        return Err("no binary channel protocol offered".into());
    }
    HeaderValue::from_str(&kept.join(", ")).map_err(|e| e.to_string())
}

/// A stream protocol the recorder reads: a binary channel protocol, or SPDY
/// tunnelled over a WebSocket.
fn recordable_protocol(protocol: &str) -> bool {
    protocol.starts_with("SPDY/3.1+") || is_channel_protocol(protocol)
}

/// `channel.k8s.io`, `v4.channel.k8s.io`, `v2.portforward.k8s.io`: the binary
/// protocols whose messages start with a channel byte.
fn is_channel_protocol(protocol: &str) -> bool {
    !is_base64_protocol(protocol)
        && (protocol == "channel.k8s.io"
            || (protocol.starts_with('v')
                && (protocol.ends_with(".channel.k8s.io")
                    || protocol.ends_with(".portforward.k8s.io"))))
}

/// A base64 variant of a channel protocol, versioned or not: its frames are
/// text, which the recorder doesn't read.
fn is_base64_protocol(protocol: &str) -> bool {
    protocol.starts_with("base64.") || protocol.contains(".base64.")
}

/// The values of query parameter `name`. Keys are decoded as well as values:
/// the API server reads `?%63ommand=ls` as `command=ls`, so the audit must too.
fn query_values(query: &str, name: &str) -> Vec<String> {
    query
        .split('&')
        .filter_map(|kv| kv.split_once('='))
        .filter(|(k, _)| percent_decode(k) == name)
        .map(|(_, v)| percent_decode(v))
        .collect()
}

fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'%' if bytes.get(i + 1..i + 3).is_some() => {
                let hex = std::str::from_utf8(&bytes[i + 1..i + 3]).unwrap_or("");
                if hex.bytes().all(|b| b.is_ascii_hexdigit())
                    && let Ok(b) = u8::from_str_radix(hex, 16)
                {
                    out.push(b);
                    i += 3;
                    continue;
                }
                out.push(b'%');
            }
            b'+' => out.push(b' '),
            b => out.push(b),
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// A Kubernetes `Status`, which is what kubectl prints.
fn failure(code: StatusCode, reason: &str, message: &str) -> Response<Body> {
    let body = json!({
        "kind": "Status", "apiVersion": "v1", "metadata": {},
        "status": "Failure", "message": message, "reason": reason, "code": code.as_u16(),
    });
    let mut response = Response::new(
        http_body_util::Full::new(Bytes::from(body.to_string()))
            .map_err(|never| match never {})
            .boxed_unsync(),
    );
    *response.status_mut() = code;
    response
        .headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    response
}

#[cfg(test)]
mod tests {
    #[test]
    fn an_encoded_query_key_is_still_the_key() {
        assert_eq!(
            query_values("%63ommand=rm&command=-rf&other=x", "command"),
            ["rm", "-rf"]
        );
    }

    /// `%+f` is not an escape (Go's `url.PathUnescape` refuses it); it must not
    /// decode to a control byte the upstream would never see.
    #[test]
    fn a_signed_escape_is_not_decoded() {
        assert_eq!(percent_decode("a%+fb"), "a% fb");
        assert_eq!(percent_decode("a%2Fb"), "a/b");
    }

    use super::{
        HeaderMap, HeaderValue, SEC_WEBSOCKET_PROTOCOL, is_base64_protocol, is_canonical,
        is_channel_protocol, percent_decode, query_values, websocket_protocols,
    };

    #[test]
    fn the_client_cannot_choose_the_forwarding_headers() {
        for name in [
            "forwarded",
            "x-forwarded-for",
            "x-forwarded-host",
            "x-forwarded-proto",
            "x-real-ip",
            "via",
            "authorization",
            "impersonate-user",
        ] {
            assert!(super::client_header_dropped(name), "{name}");
        }
        for name in ["content-type", "accept", "user-agent"] {
            assert!(!super::client_header_dropped(name), "{name}");
        }
    }

    #[test]
    fn only_canonical_paths_are_forwarded() {
        for ok in [
            "/",
            "/api",
            "/api/v1/namespaces/dev/pods/",
            "/apis/apps/v1/deployments",
            "/openapi/v3",
            // Characters a client really encodes stay allowed.
            "/api/v1/namespaces/dev/configmaps/a%20b",
            "/api/v1/namespaces/dev/pods/web:80%3Aproxy",
        ] {
            assert!(is_canonical(ok), "{ok}");
        }
        for bad in [
            "",
            "api/v1",
            "//api",
            "/api//v1",
            "/api/v1/../../x",
            "/api/./v1",
            "/api/v1/%2e%2e/x",
            "/api/v1/%2E%2E/x",
            "/api%2fv1",
            "/api\\v1",
            "/api/v1/..",
            "/a//",
            // An encoded name hides what is being asked for from the audit.
            "/api/v1/namespaces/dev/%73ecrets/db",
            "/%61pi/v1/pods",
            "/api/v1/namespaces/dev/pods/web/%65xec",
            "/api/v1/namespaces/dev/pods/a%2Db",
        ] {
            assert!(!is_canonical(bad), "{bad}");
        }
    }

    #[test]
    fn only_binary_channel_protocols_are_readable() {
        for ok in [
            "channel.k8s.io",
            "v4.channel.k8s.io",
            "v5.channel.k8s.io",
            "v2.portforward.k8s.io",
        ] {
            assert!(is_channel_protocol(ok), "{ok}");
        }
        for bad in [
            "",
            "base64.channel.k8s.io",
            "v4.base64.channel.k8s.io",
            "SPDY/3.1+portforward.k8s.io",
            "graphql-ws",
        ] {
            assert!(!is_channel_protocol(bad), "{bad}");
        }
    }

    #[test]
    fn base64_channel_protocols_are_not_forwarded() {
        // kubelet answers either with text frames the recorder can't read.
        for b in ["base64.channel.k8s.io", "v4.base64.channel.k8s.io"] {
            assert!(is_base64_protocol(b), "{b}");
        }
        for ok in ["channel.k8s.io", "v4.channel.k8s.io", "v5.channel.k8s.io"] {
            assert!(!is_base64_protocol(ok), "{ok}");
        }
    }

    #[test]
    fn only_recordable_websocket_protocols_are_offered() {
        let offer = |values: &[&[u8]]| {
            let mut h = HeaderMap::new();
            for v in values {
                h.append(
                    SEC_WEBSOCKET_PROTOCOL,
                    HeaderValue::from_bytes(v).expect("value"),
                );
            }
            websocket_protocols(&h)
        };
        assert_eq!(
            offer(&[b"v5.channel.k8s.io, v4.base64.channel.k8s.io, base64.channel.k8s.io"]),
            Ok(HeaderValue::from_static("v5.channel.k8s.io"))
        );
        assert_eq!(
            offer(&[b"SPDY/3.1+portforward.k8s.io", b"v2.portforward.k8s.io"]),
            Ok(HeaderValue::from_static(
                "SPDY/3.1+portforward.k8s.io, v2.portforward.k8s.io"
            ))
        );
        // The API server would pick its default (or a base64 protocol) for
        // each of these, and the stream would run before the worker could
        // refuse the answer.
        assert!(offer(&[]).is_err(), "no protocol offered");
        assert!(offer(&[b""]).is_err());
        assert!(offer(&[b"base64.channel.k8s.io"]).is_err());
        assert!(offer(&[b"something.else"]).is_err());
        assert!(
            offer(&[b"base64.channel.k8s.io, \xff"]).is_err(),
            "an unreadable value is not passed through"
        );
        assert!(offer(&[b"v4.channel.k8s.io", b"\xff"]).is_err());
    }

    #[test]
    fn decodes_query_values() {
        assert_eq!(percent_decode("ls%20-l"), "ls -l");
        assert_eq!(percent_decode("a+b"), "a b");
        assert_eq!(percent_decode("100%"), "100%");
        assert_eq!(percent_decode("%zz"), "%zz");
    }
}
