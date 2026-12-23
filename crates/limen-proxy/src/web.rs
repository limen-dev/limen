//! Host-bound browser sessions and streaming HTTP forwarding (ADR-0022).

use std::error::Error;
use std::future::Future;
use std::io;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::{Context, Poll};
use std::time::Instant;

use base64::Engine as _;
use http::header::{self, HeaderName, HeaderValue};
use http::{HeaderMap, Method, Request, Response, StatusCode, Uri};
use http_body::{Body as HttpBody, Frame, SizeHint};
use http_body_util::BodyExt as _;
use hyper::body::{Bytes, Incoming};
use hyper_util::rt::TokioIo;
use limen_audit::{Context as AuditContext, EventKind};
use limen_ca::verify::{UserIdentity, verify_user};
use limen_core::web_handoff::{valid_browser_nonce, valid_return_path};
use limen_policy::{AccessRequest, Principal, model::WebTarget};
use limen_proto::v1::auth_client::AuthClient;
use limen_proto::v1::{RedeemWebHandoffRequest, WebAppSession};
use limen_session::envelope::{self, Purpose};
use prost::Message as _;
use rustls_pki_types::CertificateDer;
use serde_json::json;
use time::OffsetDateTime;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::oneshot;
use url::Url;
use uuid::Uuid;

use crate::Proxy;

type BoxError = Box<dyn Error + Send + Sync>;
type ProxyResponse = Response<tonic::body::Body>;

const APP_COOKIE: &str = "__Host-limen_app";
const APP_LOGIN_COOKIE: &str = "__Host-limen_app_login";
const HANDOFF_PATH: &str = "/.limen/callback";
const MAX_URI_LEN: usize = 4096;

struct WebRoute {
    resource: String,
    target: WebTarget,
}

struct CountedIo<T> {
    inner: T,
    bytes_written: Arc<AtomicU64>,
}

impl<T> CountedIo<T> {
    fn new(inner: T, bytes_written: Arc<AtomicU64>) -> Self {
        Self {
            inner,
            bytes_written,
        }
    }
}

impl<T: AsyncRead + Unpin> AsyncRead for CountedIo<T> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_read(cx, buf)
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for CountedIo<T> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let result = Pin::new(&mut this.inner).poll_write(cx, buf);
        if let Poll::Ready(Ok(written)) = &result {
            this.bytes_written
                .fetch_add(*written as u64, Ordering::Relaxed);
        }
        result
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

/// Route when either HTTP authority or SNI names a configured app. This also
/// lets the handler reject a mismatched SNI/authority pair with 421.
pub(crate) fn candidate(proxy: &Proxy, req: &Request<Incoming>) -> bool {
    let Some(snapshot) = proxy.policy.latest() else {
        return false;
    };
    let host = request_host(req, web_public_port(proxy)).ok().flatten();
    let sni = req
        .extensions()
        .get::<limen_tunnel::PeerInfo>()
        .and_then(|peer| peer.server_name.as_deref());
    snapshot.policy.resources().any(|resource| {
        let Some(web) = &resource.spec.web else {
            return false;
        };
        host.as_deref()
            .is_some_and(|host| host.eq_ignore_ascii_case(&web.host))
            || sni.is_some_and(|name| name.eq_ignore_ascii_case(&web.host))
    })
}

#[allow(clippy::too_many_lines)] // Keep request authorization and audit ordering visible.
pub(crate) async fn handle(proxy: &Proxy, mut req: Request<Incoming>) -> ProxyResponse {
    let now = OffsetDateTime::now_utc();
    let snapshot = match proxy.policy.fresh(now) {
        Ok(snapshot) => snapshot,
        Err(e) => {
            tracing::warn!(error = %e, "web request refused without a fresh policy snapshot");
            return plain(StatusCode::SERVICE_UNAVAILABLE, "policy is unavailable");
        }
    };
    let peer = req.extensions().get::<limen_tunnel::PeerInfo>().cloned();
    let source = peer
        .as_ref()
        .and_then(|p| p.remote_addr)
        .map_or(IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED), |a| a.ip());
    let route = match resolve_route(
        &snapshot.policy,
        peer.as_ref().and_then(|p| p.server_name.as_deref()),
        &req,
        web_public_port(proxy),
    ) {
        Ok(Some(route)) => route,
        Ok(None) => return plain(StatusCode::MISDIRECTED_REQUEST, "web host mismatch"),
        Err(()) => {
            return audit_denied_preauth(
                proxy,
                source,
                "invalid_authority",
                StatusCode::MISDIRECTED_REQUEST,
                "web host mismatch",
                None,
                Some(req.method().as_str()),
                Some(req.uri().path()),
            )
            .await;
        }
    };
    let uri = req.uri().clone();
    if !safe_uri(&uri) || req.method() == Method::CONNECT {
        return audit_denied_preauth(
            proxy,
            source,
            "invalid_request_target",
            StatusCode::BAD_REQUEST,
            "invalid request target",
            Some(&route.resource),
            Some(req.method().as_str()),
            Some(uri.path()),
        )
        .await;
    }

    if uri.path() == HANDOFF_PATH {
        return redeem_handoff(proxy, source, &route, req).await;
    }

    let websocket = is_websocket_request(&req);
    if req.headers().contains_key(header::UPGRADE) && !websocket {
        return audit_denied_preauth(
            proxy,
            source,
            "unsupported_upgrade",
            StatusCode::NOT_IMPLEMENTED,
            "unsupported protocol upgrade",
            Some(&route.resource),
            Some(req.method().as_str()),
            Some(uri.path()),
        )
        .await;
    }
    if websocket && req.version() != http::Version::HTTP_11 {
        return audit_denied_preauth(
            proxy,
            source,
            "unsupported_upgrade",
            StatusCode::BAD_REQUEST,
            "WebSocket upgrades require HTTP/1.1",
            Some(&route.resource),
            Some(req.method().as_str()),
            Some(uri.path()),
        )
        .await;
    }

    // Cookies are host-only but SameSite=Lax is per site, so a page on a sibling
    // app could otherwise open a WebSocket here with the user's session.
    if websocket
        && !websocket_origin_allowed(req.headers(), &route.target.host, web_public_port(proxy))
    {
        return audit_denied_preauth(
            proxy,
            source,
            "websocket_origin_denied",
            StatusCode::FORBIDDEN,
            "origin not allowed",
            Some(&route.resource),
            Some(req.method().as_str()),
            Some(uri.path()),
        )
        .await;
    }

    let claims = match read_app_session(proxy, &req, &route) {
        Ok(Some((claims, identity))) => (claims, identity),
        Ok(None) => return login_redirect(proxy, source, &route, &uri, req.method()).await,
        Err(()) => {
            let denied = audit_denied_preauth(
                proxy,
                source,
                "invalid_app_session",
                StatusCode::FORBIDDEN,
                "sign-in required",
                Some(&route.resource),
                Some(req.method().as_str()),
                Some(uri.path()),
            )
            .await;
            return with_clear_cookie(denied);
        }
    };
    let (claims, identity) = claims;
    if identity.bot
        || claims.username != identity.username
        || claims.roles != identity.roles
        || claims.login_id != identity.login_id
        || claims.expires_at_unix > identity.not_after.unix_timestamp()
        || claims.resource != route.resource
        || claims.host != route.target.host
        || claims.expires_at_unix <= now.unix_timestamp()
        || (route.target.identity_headers
            && !identity_assertion_matches(&claims, &identity, &route.target.host))
    {
        return with_clear_cookie(
            audit_denied(
                proxy,
                Some(identity.username),
                None,
                "invalid_app_session",
                StatusCode::FORBIDDEN,
                "sign-in required",
                Some(&route.resource),
                Some(req.method().as_str()),
                Some(uri.path()),
            )
            .await,
        );
    }
    if let Some(reason) = snapshot
        .restrictions
        .blocks(&identity.username, &identity.login_id, "")
    {
        return audit_denied(
            proxy,
            Some(identity.username),
            None,
            reason,
            StatusCode::FORBIDDEN,
            "access denied",
            Some(&route.resource),
            Some(req.method().as_str()),
            Some(uri.path()),
        )
        .await;
    }
    // Roles from approved access requests count (ADR-0025).
    let effective = snapshot.roles_for(
        &identity.username,
        &identity.roles,
        &route.resource,
        OffsetDateTime::now_utc(),
    );
    let decision = snapshot.policy.evaluate(&AccessRequest {
        roles: &effective.roles,
        resource: &route.resource,
        principal: Principal::WebAccess,
    });
    if !decision.is_allowed()
        || !snapshot.policy.web_request_allowed(
            &effective.roles,
            &route.resource,
            req.method().as_str(),
            uri.path(),
        )
    {
        return audit_denied(
            proxy,
            Some(identity.username),
            None,
            "policy_denied",
            StatusCode::FORBIDDEN,
            "access denied",
            Some(&route.resource),
            Some(req.method().as_str()),
            Some(uri.path()),
        )
        .await;
    }

    let session_id = Uuid::now_v7();
    // Shadow deny rules with a `web` grant (ADR-0046): reported, and the
    // request goes on. Rules that deny the whole resource are reported when
    // the worker stream is opened.
    let shadow = snapshot.policy.shadow_denies_web(
        &effective.roles,
        &route.resource,
        req.method().as_str(),
        uri.path(),
    );
    if !shadow.is_empty() {
        let asked = json!({ "action": "web", "resource": route.resource, "method": req.method().as_str(), "path": uri.path() });
        crate::shadow::report(
            &proxy.audit,
            &shadow,
            &identity.username,
            Some(session_id),
            snapshot.version,
            &asked,
        )
        .await;
    }
    let started = Instant::now();
    let client_addr = peer
        .as_ref()
        .and_then(|p| p.remote_addr)
        .map(|addr| addr.ip().to_string());
    let request_data = json!({
        "action": "web",
        "resource": route.resource,
        "host": route.target.host,
        "method": req.method().as_str(),
        "path": uri.path(),
        "actor_type": "user",
        "websocket": websocket,
        "client_addr": client_addr,
        "policy_version": snapshot.version,
        "login_id": identity.login_id,
    });
    if let Err(e) = proxy
        .audit
        .emit(
            EventKind::WebRequest,
            AuditContext {
                user: Some(identity.username.clone()),
                session_id: Some(session_id),
            },
            request_data,
        )
        .await
    {
        tracing::error!(error = %e, session = %session_id, "failed to audit web request; refusing to forward it");
        return plain(StatusCode::SERVICE_UNAVAILABLE, "audit is unavailable");
    }

    let user_cert = claims.user_cert_der.clone();
    let client_upgrade = websocket.then(|| hyper::upgrade::on(&mut req));
    let (mut original_parts, incoming_body) = req.into_parts();
    let original_method = original_parts.method.clone();
    let original_uri = original_parts.uri.clone();
    original_parts.extensions = http::Extensions::new();
    let stream = match crate::sessions::open_web_stream(
        proxy,
        &identity,
        user_cert,
        &route.resource,
        &route.target.host,
        client_addr.clone(),
        session_id,
    )
    .await
    {
        Ok(stream) => stream,
        Err(denial) => {
            let status = if denial.audit {
                let _ = proxy
                    .audit
                    .emit(
                        EventKind::AuthDenied,
                        AuditContext {
                            user: Some(identity.username.clone()),
                            session_id: Some(session_id),
                        },
                        json!({
                            "action": "web",
                            "resource": route.resource,
                            "reason": denial.code.unwrap_or("worker_refused"),
                        }),
                    )
                    .await
                    .map_err(|e| tracing::error!(error = %e, "failed to audit worker web denial"));
                StatusCode::FORBIDDEN
            } else {
                tracing::warn!(error = %denial.reason, resource = %route.resource, "worker web session unavailable");
                StatusCode::BAD_GATEWAY
            };
            if emit_response(
                proxy,
                &identity,
                session_id,
                &route,
                &original_method,
                status,
                0,
                0,
                started,
                "worker_refused",
            )
            .await
            .is_err()
            {
                return plain(StatusCode::SERVICE_UNAVAILABLE, "audit is unavailable");
            }
            return plain(status, "web session unavailable");
        }
    };

    let upload = Arc::new(AtomicU64::new(0));
    let body = CountBody {
        inner: incoming_body,
        count: Arc::clone(&upload),
    };
    original_parts.version = http::Version::HTTP_11;
    original_parts.uri = match Uri::builder()
        .path_and_query(
            original_uri
                .path_and_query()
                .cloned()
                .unwrap_or_else(|| http::uri::PathAndQuery::from_static("/")),
        )
        .build()
    {
        Ok(uri) => uri,
        Err(_) => return plain(StatusCode::BAD_REQUEST, "invalid request target"),
    };
    sanitize_request_headers(
        &mut original_parts.headers,
        &route.target,
        peer.as_ref(),
        websocket,
        &claims,
    );
    let upstream_request = Request::from_parts(original_parts, body);

    let (mut sender, connection) = match hyper::client::conn::http1::handshake::<
        _,
        CountBody<Incoming>,
    >(TokioIo::new(stream))
    .await
    {
        Ok(pair) => pair,
        Err(e) => {
            tracing::warn!(error = %e, resource = %route.resource, "web upstream HTTP connection failed");
            if emit_response(
                proxy,
                &identity,
                session_id,
                &route,
                &original_method,
                StatusCode::BAD_GATEWAY,
                upload.load(Ordering::Relaxed),
                0,
                started,
                "upstream_unavailable",
            )
            .await
            .is_err()
            {
                return plain(StatusCode::SERVICE_UNAVAILABLE, "audit is unavailable");
            }
            return plain(StatusCode::BAD_GATEWAY, "web app unavailable");
        }
    };
    tokio::spawn(async move {
        if let Err(e) = connection.with_upgrades().await {
            tracing::debug!(error = %e, "web upstream HTTP connection ended");
        }
    });
    let mut upstream_response = match sender.send_request(upstream_request).await {
        Ok(response) => response,
        Err(e) => {
            tracing::warn!(error = %e, resource = %route.resource, "web upstream request failed");
            if emit_response(
                proxy,
                &identity,
                session_id,
                &route,
                &original_method,
                StatusCode::BAD_GATEWAY,
                upload.load(Ordering::Relaxed),
                0,
                started,
                "upstream_unavailable",
            )
            .await
            .is_err()
            {
                return plain(StatusCode::SERVICE_UNAVAILABLE, "audit is unavailable");
            }
            return plain(StatusCode::BAD_GATEWAY, "web app unavailable");
        }
    };
    sanitize_response_headers(upstream_response.headers_mut(), websocket);

    if websocket && upstream_response.status() == StatusCode::SWITCHING_PROTOCOLS {
        let status = upstream_response.status();
        if emit_response(
            proxy,
            &identity,
            session_id,
            &route,
            &original_method,
            status,
            upload.load(Ordering::Relaxed),
            0,
            started,
            "websocket_upgrade",
        )
        .await
        .is_err()
        {
            return plain(StatusCode::SERVICE_UNAVAILABLE, "audit is unavailable");
        }
        let upstream_upgrade = hyper::upgrade::on(&mut upstream_response);
        let Some(client_upgrade) = client_upgrade else {
            return plain(StatusCode::BAD_GATEWAY, "WebSocket upgrade failed");
        };
        let proxy = proxy.clone();
        let username = identity.username;
        let login_id = identity.login_id;
        let resource = route.resource;
        let host = route.target.host;
        let bytes_in = Arc::new(AtomicU64::new(0));
        let bytes_out = Arc::new(AtomicU64::new(0));
        // An upgraded stream is no longer re-authorized per request, so it must
        // not outlive the app session that opened it.
        let lifetime = std::time::Duration::from_secs(
            u64::try_from(
                claims
                    .expires_at_unix
                    .saturating_sub(OffsetDateTime::now_utc().unix_timestamp()),
            )
            .unwrap_or(0),
        );
        tokio::spawn(async move {
            let result = tokio::time::timeout(lifetime, async {
                let client = client_upgrade.await.map_err(|e| Box::new(e) as BoxError)?;
                let upstream = upstream_upgrade
                    .await
                    .map_err(|e| Box::new(e) as BoxError)?;
                let mut client = CountedIo::new(TokioIo::new(client), Arc::clone(&bytes_out));
                let mut upstream = CountedIo::new(TokioIo::new(upstream), Arc::clone(&bytes_in));
                tokio::io::copy_bidirectional(&mut client, &mut upstream)
                    .await
                    .map_err(|e| Box::new(e) as BoxError)
            })
            .await;
            let bytes_in = bytes_in.load(Ordering::Relaxed);
            let bytes_out = bytes_out.load(Ordering::Relaxed);
            let (bytes_in, bytes_out, reason) = match result {
                Err(_) => (bytes_in, bytes_out, "session_expired"),
                Ok(Ok(_)) => (bytes_in, bytes_out, "closed"),
                Ok(Err(e)) => {
                    tracing::debug!(error = %e, session = %session_id, "websocket stream ended with an error");
                    (bytes_in, bytes_out, "stream_error")
                }
            };
            let _ = proxy
                .audit
                .emit(
                    EventKind::WebSocket,
                    AuditContext {
                        user: Some(username),
                        session_id: Some(session_id),
                    },
                    json!({
                        "resource": resource,
                        "host": host,
                        "method": original_method.as_str(),
                        "path": original_uri.path(),
                        "bytes_in": bytes_in,
                        "bytes_out": bytes_out,
                        "duration_ms": started.elapsed().as_millis(),
                        "reason": reason,
                        "actor_type": "user",
                        "login_id": login_id,
                    }),
                )
                .await
                .map_err(|e| tracing::error!(error = %e, session = %session_id, "failed to audit web socket end"));
        });
        let (parts, _) = upstream_response.into_parts();
        return Response::from_parts(parts, empty_body());
    }

    let status = upstream_response.status();
    let (parts, body) = upstream_response.into_parts();
    let mut response_body = AuditResponseBody {
        inner: body,
        audit: proxy.audit.clone(),
        context: AuditContext {
            user: Some(identity.username),
            session_id: Some(session_id),
        },
        event: json!({
            "resource": route.resource,
            "host": route.target.host,
            "method": original_method.as_str(),
            "path": original_uri.path(),
            "actor_type": "user",
            "status": status.as_u16(),
            "bytes_in": upload.load(Ordering::Relaxed),
            "login_id": identity.login_id,
        }),
        status,
        session_id,
        request_started: started,
        upload,
        download: Arc::new(AtomicU64::new(0)),
        audit_rx: None,
        audit_started: false,
        done: false,
        pending_error: None,
        held: None,
    };
    if response_body.inner.is_end_stream() {
        // An empty body (HEAD, 204, 304, `Content-Length: 0`) may never be
        // polled: hyper's HTTP/1 server writes the head and drops it. Audit the
        // outcome before the head goes out, so a failed emit still refuses.
        response_body.start_audit("complete");
        response_body.done = true;
        let emitted = match response_body.audit_rx.take() {
            Some(rx) => matches!(rx.await, Ok(Ok(()))),
            None => false,
        };
        if !emitted {
            return plain(StatusCode::SERVICE_UNAVAILABLE, "audit is unavailable");
        }
    }
    Response::from_parts(parts, tonic::body::Body::new(response_body))
}

/// The web resource a request is for. The TLS server name and the request's
/// host (the `Host` header and the URI authority, which must agree) both have
/// to name it: a connection opened for one app can't carry another's requests.
/// `Err` is a request whose host can't be read or doesn't match its SNI.
fn resolve_route<B>(
    policy: &limen_policy::Policy,
    sni: Option<&str>,
    req: &Request<B>,
    public_port: u16,
) -> Result<Option<WebRoute>, ()> {
    let host = request_host(req, public_port)?;
    let route = policy.resources().find_map(|resource| {
        let target = resource.spec.web.as_ref()?;
        let named_by_sni = sni.is_some_and(|name| name.eq_ignore_ascii_case(&target.host));
        let named_by_host = host
            .as_deref()
            .is_some_and(|name| name.eq_ignore_ascii_case(&target.host));
        (named_by_sni || named_by_host).then(|| WebRoute {
            resource: resource.metadata.name.clone(),
            target: target.clone(),
        })
    });
    let Some(route) = route else {
        return Ok(None);
    };
    if !sni.is_some_and(|name| name.eq_ignore_ascii_case(&route.target.host))
        || !host
            .as_deref()
            .is_some_and(|name| name.eq_ignore_ascii_case(&route.target.host))
    {
        return Err(());
    }
    Ok(Some(route))
}

fn request_host<B>(req: &Request<B>, public_port: u16) -> Result<Option<String>, ()> {
    let values: Vec<_> = req.headers().get_all(header::HOST).iter().collect();
    if values.len() > 1 {
        return Err(());
    }
    let header_authority = values
        .first()
        .map(|value| value.to_str().map_err(|_| ()))
        .transpose()?
        .map(|authority| parse_authority(authority, public_port))
        .transpose()?;
    let uri_authority = req
        .uri()
        .authority()
        .map(|authority| parse_authority(authority.as_str(), public_port))
        .transpose()?;
    if let (Some(header), Some(uri)) = (&header_authority, &uri_authority)
        && header != uri
    {
        return Err(());
    }
    Ok(header_authority.or(uri_authority))
}

fn web_public_port(proxy: &Proxy) -> u16 {
    proxy
        .config
        .console_public_url
        .as_deref()
        .and_then(|origin| Url::parse(origin).ok())
        .and_then(|origin| origin.port_or_known_default())
        .unwrap_or_else(|| proxy.config.listen.port())
}

fn parse_authority(authority: &str, public_port: u16) -> Result<String, ()> {
    let parsed = http::uri::Authority::try_from(authority).map_err(|_| ())?;
    if parsed.as_str().contains('@')
        || parsed.host().is_empty()
        || parsed
            .port_u16()
            .is_some_and(|port| port != 443 && port != public_port)
        || parsed.host().contains(':')
    {
        return Err(());
    }
    let host = parsed.host().to_ascii_lowercase();
    if host.ends_with('.') || !host.is_ascii() {
        return Err(());
    }
    Ok(host)
}

fn safe_uri(uri: &Uri) -> bool {
    let Some(path_and_query) = uri.path_and_query() else {
        return false;
    };
    let path = path_and_query.path();
    path_and_query.as_str().len() <= MAX_URI_LEN
        && path.starts_with('/')
        && !path.starts_with("//")
        && !path.contains("//")
        && !path.contains(['\\', '%'])
        && path
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"/-._~".contains(&b))
        && path.split('/').all(|part| part != "." && part != "..")
        && path_and_query
            .as_str()
            .bytes()
            .all(|b| b.is_ascii_graphic())
        && !path_and_query.as_str().contains('#')
}

fn is_websocket_request(req: &Request<Incoming>) -> bool {
    req.headers()
        .get(header::UPGRADE)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| value.eq_ignore_ascii_case("websocket"))
        && req
            .headers()
            .get_all(header::CONNECTION)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .flat_map(|value| value.split(','))
            .any(|token| token.trim().eq_ignore_ascii_case("upgrade"))
}

/// Browsers always send `Origin` on a WebSocket handshake; require it to name
/// this app. A missing header means a non-browser client, which cannot ride a
/// browser's cookie jar.
fn websocket_origin_allowed(headers: &HeaderMap, host: &str, public_port: u16) -> bool {
    let mut values = headers.get_all(header::ORIGIN).iter();
    let Some(origin) = values.next() else {
        return true;
    };
    if values.next().is_some() {
        return false;
    }
    let Some(origin) = origin.to_str().ok().and_then(|o| Url::parse(o).ok()) else {
        return false;
    };
    origin.scheme() == "https"
        && origin
            .host_str()
            .is_some_and(|h| h.eq_ignore_ascii_case(host))
        && origin
            .port()
            .is_none_or(|port| port == 443 || port == public_port)
        && origin.path() == "/"
        && origin.username().is_empty()
}

async fn login_redirect(
    proxy: &Proxy,
    source: IpAddr,
    route: &WebRoute,
    uri: &Uri,
    method: &Method,
) -> ProxyResponse {
    // A redirect to sign in grants nothing, so a flood of them is summarized.
    let write = match preauth_allowed(proxy, source).await {
        Ok(write) => write,
        Err(refused) => return *refused,
    };
    if write
        && let Err(error) = proxy
            .audit
            .emit(
                EventKind::AuthDenied,
                AuditContext {
                    user: None,
                    session_id: None,
                },
                json!({
                    "action": "web",
                    "reason": "web_login_required",
                    "actor_type": "unknown",
                    "resource": route.resource,
                    "method": method.as_str(),
                    "path": uri.path(),
                }),
            )
            .await
    {
        tracing::error!(error = %error, "failed to audit web sign-in redirect");
        return plain(StatusCode::SERVICE_UNAVAILABLE, "audit is unavailable");
    }
    let Some(origin) = proxy.config.console_public_url.as_deref() else {
        return plain(
            StatusCode::SERVICE_UNAVAILABLE,
            "browser sign-in is not configured",
        );
    };
    let Ok(mut destination) = Url::parse(origin) else {
        return plain(
            StatusCode::SERVICE_UNAVAILABLE,
            "browser sign-in is not configured",
        );
    };
    if destination.scheme() != "https"
        || destination.host_str().is_none()
        || !destination.username().is_empty()
        || destination.password().is_some()
        || destination.query().is_some()
        || destination.fragment().is_some()
        || destination.path() != "/"
    {
        return plain(
            StatusCode::SERVICE_UNAVAILABLE,
            "browser sign-in is not configured",
        );
    }
    destination.set_path("/console/web/login");
    let browser_nonce =
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(rand::random::<[u8; 32]>());
    destination
        .query_pairs_mut()
        .append_pair("resource", &route.resource)
        .append_pair("host", &route.target.host)
        .append_pair("browser_nonce", &browser_nonce)
        .append_pair("return_path", return_path_for(uri));
    let mut response = redirect_response(destination.as_str());
    response.headers_mut().insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    response.headers_mut().append(
        header::SET_COOKIE,
        HeaderValue::from_str(&format!(
            "{APP_LOGIN_COOKIE}={browser_nonce}; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=600"
        ))
        .expect("base64url browser nonce is a valid cookie value"),
    );
    response
}

/// Where to send the browser back after sign-in: the path it asked for, or
/// `/` when the control plane would refuse that path. Its rules are strict
/// (no `%` escapes in the path, for one), and a deep link such as
/// `/files/my%20doc` must reach the sign-in page, not a 400.
fn return_path_for(uri: &Uri) -> &str {
    uri.path_and_query()
        .map(http::uri::PathAndQuery::as_str)
        .filter(|path| valid_return_path(path))
        .unwrap_or("/")
}

fn read_app_session(
    proxy: &Proxy,
    req: &Request<Incoming>,
    route: &WebRoute,
) -> Result<Option<(WebAppSession, UserIdentity)>, ()> {
    let Some(cookie) = cookie_value(req.headers(), APP_COOKIE)? else {
        return Ok(None);
    };
    if cookie.len() > 8192 {
        return Err(());
    }
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(cookie)
        .map_err(|_| ())?;
    let signed = limen_proto::v1::Signed::decode(bytes.as_slice()).map_err(|_| ())?;
    verify_signed_session(proxy, &signed, route).map(Some)
}

fn verify_signed_session(
    proxy: &Proxy,
    signed: &limen_proto::v1::Signed,
    route: &WebRoute,
) -> Result<(WebAppSession, UserIdentity), ()> {
    let internal_ca = proxy.credentials().internal_ca().map_err(|_| ())?;
    let (_, payload) =
        envelope::verify(signed, Purpose::WebAppSession, &internal_ca).map_err(|_| ())?;
    let claims = WebAppSession::decode(payload).map_err(|_| ())?;
    let now = OffsetDateTime::now_utc();
    if claims.username.is_empty()
        || claims.login_id.is_empty()
        || claims.resource != route.resource
        || claims.host != route.target.host
        || claims.expires_at_unix <= now.unix_timestamp()
    {
        return Err(());
    }
    let user_ca = proxy.credentials().user_ca().map_err(|_| ())?;
    let identity = verify_user(
        &CertificateDer::from(claims.user_cert_der.as_slice()),
        &user_ca,
    )
    .map_err(|_| ())?;
    if identity.bot
        || claims.username != identity.username
        || claims.roles != identity.roles
        || claims.login_id != identity.login_id
        || claims.expires_at_unix > identity.not_after.unix_timestamp()
    {
        return Err(());
    }
    Ok((claims, identity))
}

fn cookie_value(headers: &HeaderMap, name: &str) -> Result<Option<String>, ()> {
    let mut found = None;
    for header in &headers.get_all(header::COOKIE) {
        let value = header.to_str().map_err(|_| ())?;
        for pair in value.split(';') {
            let Some((key, value)) = pair.trim().split_once('=') else {
                continue;
            };
            if key == name {
                if found.is_some() {
                    return Err(());
                }
                found = Some(value.to_owned());
            }
        }
    }
    Ok(found)
}

fn sanitize_request_headers(
    headers: &mut HeaderMap,
    target: &WebTarget,
    peer: Option<&limen_tunnel::PeerInfo>,
    websocket: bool,
    session: &WebAppSession,
) {
    sanitize_hop_headers(headers, websocket);
    let strip: Vec<_> = headers
        .keys()
        .filter(|name| {
            let name = name.as_str();
            name.starts_with("x-limen-")
                || name.starts_with("x-forwarded-")
                || name == "forwarded"
                || name == "x-real-ip"
        })
        .cloned()
        .collect();
    for name in strip {
        headers.remove(name);
    }
    if let Some(cookie) = filtered_cookie(headers) {
        headers.insert(header::COOKIE, cookie);
    } else {
        headers.remove(header::COOKIE);
    }
    headers.insert(
        header::HOST,
        HeaderValue::from_str(&target.host).expect("validated DNS host"),
    );
    headers.insert(
        HeaderName::from_static("x-forwarded-host"),
        HeaderValue::from_str(&target.host).expect("validated DNS host"),
    );
    headers.insert(
        HeaderName::from_static("x-forwarded-proto"),
        HeaderValue::from_static("https"),
    );
    if let Some(addr) = peer.and_then(|p| p.remote_addr).map(|addr| addr.ip())
        && let Ok(value) = HeaderValue::from_str(&addr.to_string())
    {
        headers.insert(HeaderName::from_static("x-forwarded-for"), value);
    }
    if target.identity_headers {
        headers.insert(
            HeaderName::from_static("x-limen-user"),
            header_text(&session.username),
        );
        headers.insert(
            HeaderName::from_static("x-limen-roles"),
            header_text(&session.roles.join(",")),
        );
        headers.insert(
            HeaderName::from_static("x-limen-identity"),
            HeaderValue::from_str(&session.identity_assertion)
                .expect("validated signed identity assertion"),
        );
    }
}

/// A header value for text that comes from the identity provider. A header
/// can't carry control characters (a NUL, a line break, DEL), but a username
/// (an email or `preferred_username`) may hold them, and the claim isn't
/// validated. A value that doesn't fit, or that holds a `%`, is sent
/// percent-encoded (UTF-8) instead of panicking in the request path; one that
/// fits is sent as it is. Encoding every `%` keeps this one-to-one: otherwise
/// a user literally named `a%00b` would get the same `X-Limen-User` as one
/// named `a`, NUL, `b`.
fn header_text(text: &str) -> HeaderValue {
    let fits = (!text.contains('%'))
        // `from_bytes`, not `from_str`: `http` 1.6 made `from_str` reject
        // non-ASCII text, which `from_bytes` still carries as it is.
        .then(|| HeaderValue::from_bytes(text.as_bytes()).ok())
        .flatten();
    fits.unwrap_or_else(|| {
        use std::fmt::Write as _;
        let mut out = String::with_capacity(text.len() * 3);
        for b in text.bytes() {
            if b.is_ascii_graphic() && b != b'%' {
                out.push(char::from(b));
            } else {
                let _ = write!(out, "%{b:02X}");
            }
        }
        HeaderValue::from_str(&out).expect("percent-encoded text is visible ASCII")
    })
}

fn identity_assertion_matches(
    session: &WebAppSession,
    identity: &UserIdentity,
    host: &str,
) -> bool {
    let mut parts = session.identity_assertion.split('.');
    let (Some(header), Some(payload), Some(signature), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return false;
    };
    let decode = |part: &str| {
        base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(part)
            .ok()
    };
    let (Some(header), Some(payload), Some(signature)) =
        (decode(header), decode(payload), decode(signature))
    else {
        return false;
    };
    let (Ok(header), Ok(payload)) = (
        serde_json::from_slice::<serde_json::Value>(&header),
        serde_json::from_slice::<serde_json::Value>(&payload),
    ) else {
        return false;
    };
    let now = OffsetDateTime::now_utc().unix_timestamp();
    header["alg"] == "ES256"
        && header["typ"] == "JWT"
        && header["kid"].as_str().is_some_and(|kid| !kid.is_empty())
        && signature.len() == 64
        && payload["iss"] == "urn:limen:control-plane"
        && payload["sub"] == identity.username
        && payload["aud"] == host
        && payload["login_id"] == identity.login_id
        && payload["roles"].as_array().is_some_and(|roles| {
            roles.len() == identity.roles.len()
                && roles
                    .iter()
                    .zip(&identity.roles)
                    .all(|(role, expected)| role.as_str() == Some(expected))
        })
        && payload["exp"]
            .as_i64()
            .is_some_and(|expires| expires > now && expires <= session.expires_at_unix)
}

fn filtered_cookie(headers: &HeaderMap) -> Option<HeaderValue> {
    let mut pairs = Vec::new();
    let cookie_headers = headers.get_all(header::COOKIE);
    for header in &cookie_headers {
        let value = header.to_str().ok()?;
        for pair in value
            .split(';')
            .map(str::trim)
            .filter(|pair| !pair.is_empty())
        {
            if pair
                .split_once('=')
                .is_some_and(|(name, _)| name == APP_COOKIE || name == APP_LOGIN_COOKIE)
            {
                continue;
            }
            pairs.push(pair);
        }
    }
    if pairs.is_empty() {
        None
    } else {
        HeaderValue::from_str(&pairs.join("; ")).ok()
    }
}

fn sanitize_response_headers(headers: &mut HeaderMap, websocket: bool) {
    sanitize_hop_headers(headers, websocket);
    let cookies: Vec<_> = headers
        .get_all(header::SET_COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .filter(|value| {
            value.split_once('=').is_none_or(|(name, _)| {
                let name = name.trim();
                name != APP_COOKIE && name != APP_LOGIN_COOKIE
            })
        })
        .map(str::to_owned)
        .collect();
    headers.remove(header::SET_COOKIE);
    for cookie in cookies {
        if let Ok(value) = HeaderValue::from_str(&cookie) {
            headers.append(header::SET_COOKIE, value);
        }
    }
}

fn sanitize_hop_headers(headers: &mut HeaderMap, preserve_upgrade: bool) {
    let connection_tokens: Vec<HeaderName> = headers
        .get_all(header::CONNECTION)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .filter_map(|token| HeaderName::from_bytes(token.trim().as_bytes()).ok())
        .filter(|name| {
            !preserve_upgrade || (*name != header::CONNECTION && *name != header::UPGRADE)
        })
        .collect();
    for name in [
        header::PROXY_AUTHENTICATE,
        header::PROXY_AUTHORIZATION,
        header::TE,
        header::TRAILER,
        header::TRANSFER_ENCODING,
    ] {
        headers.remove(name);
    }
    headers.remove(header::CONNECTION);
    headers.remove(HeaderName::from_static("keep-alive"));
    // Not standard, but the same hop-only header the kube and console relays
    // drop: it never reaches the app or the browser.
    headers.remove(HeaderName::from_static("proxy-connection"));
    if !preserve_upgrade {
        headers.remove(header::UPGRADE);
    } else if headers.contains_key(header::UPGRADE) {
        headers.insert(header::CONNECTION, HeaderValue::from_static("Upgrade"));
    }
    for name in connection_tokens {
        headers.remove(name);
    }
}

#[allow(clippy::too_many_lines)] // Keep one-use redemption and fail-closed audit sequencing clear.
/// Nobody is signed in yet here, so every refusal a client can provoke goes
/// through the per-source pre-auth limit, as the other unauthenticated
/// refusals do.
async fn redeem_handoff(
    proxy: &Proxy,
    source: IpAddr,
    route: &WebRoute,
    req: Request<Incoming>,
) -> ProxyResponse {
    let started = Instant::now();
    let method = req.method().clone();
    let uri = req.uri().clone();
    if req.method() != Method::GET {
        return audit_denied_preauth(
            proxy,
            source,
            "invalid_handoff_method",
            StatusCode::METHOD_NOT_ALLOWED,
            "method not allowed",
            Some(&route.resource),
            Some(method.as_str()),
            Some(uri.path()),
        )
        .await;
    }
    let token = req.uri().query().and_then(|query| {
        url::form_urlencoded::parse(query.as_bytes())
            .find(|(key, _)| key == "handoff")
            .map(|(_, value)| value.into_owned())
    });
    let Some(token) = token.filter(|token| !token.is_empty() && token.len() <= 128) else {
        return audit_denied_preauth(
            proxy,
            source,
            "invalid_handoff",
            StatusCode::BAD_REQUEST,
            "invalid sign-in handoff",
            Some(&route.resource),
            Some(method.as_str()),
            Some(uri.path()),
        )
        .await;
    };
    let browser_nonce = match cookie_value(req.headers(), APP_LOGIN_COOKIE) {
        Ok(Some(nonce)) if valid_browser_nonce(&nonce) => nonce,
        _ => {
            return audit_denied_preauth(
                proxy,
                source,
                "invalid_handoff_browser",
                StatusCode::FORBIDDEN,
                "sign-in handoff is not valid for this browser",
                Some(&route.resource),
                Some(method.as_str()),
                Some(uri.path()),
            )
            .await;
        }
    };
    let mut client = AuthClient::new(proxy.cp_channel());
    let redeemed = client
        .redeem_web_handoff(RedeemWebHandoffRequest {
            token,
            resource: route.resource.clone(),
            host: route.target.host.clone(),
            browser_nonce,
        })
        .await;
    let response = match redeemed {
        Ok(response) => response.into_inner(),
        Err(status) => {
            tracing::warn!(code = ?status.code(), "web sign-in handoff could not be redeemed");
            return audit_denied_preauth(
                proxy,
                source,
                "handoff_redemption_failed",
                StatusCode::FORBIDDEN,
                "sign-in handoff expired; start again",
                Some(&route.resource),
                Some(method.as_str()),
                Some(uri.path()),
            )
            .await;
        }
    };
    let Some(signed) = response.session else {
        tracing::error!("control plane returned an empty web session handoff");
        return audit_denied(
            proxy,
            None,
            None,
            "empty_handoff_response",
            StatusCode::SERVICE_UNAVAILABLE,
            "sign-in unavailable",
            Some(&route.resource),
            Some(method.as_str()),
            Some(uri.path()),
        )
        .await;
    };
    let Ok((claims, identity)) = verify_signed_session(proxy, &signed, route) else {
        tracing::error!("control plane returned an invalid signed web session");
        return audit_denied(
            proxy,
            None,
            None,
            "invalid_handoff_response",
            StatusCode::SERVICE_UNAVAILABLE,
            "sign-in unavailable",
            Some(&route.resource),
            Some(method.as_str()),
            Some(uri.path()),
        )
        .await;
    };
    let cookie = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(signed.encode_to_vec());
    if cookie.len() > 8192 || !valid_return_path(&response.return_path) {
        tracing::error!("control plane returned an invalid web session handoff");
        return audit_denied(
            proxy,
            Some(identity.username),
            None,
            "invalid_handoff_response",
            StatusCode::SERVICE_UNAVAILABLE,
            "sign-in unavailable",
            Some(&route.resource),
            Some(method.as_str()),
            Some(uri.path()),
        )
        .await;
    }
    let session_id = Uuid::now_v7();
    if let Err(error) = proxy
        .audit
        .emit(
            EventKind::WebRequest,
            AuditContext {
                user: Some(identity.username.clone()),
                session_id: Some(session_id),
            },
            json!({
                "action": "web",
                "resource": route.resource,
                "host": route.target.host,
                "method": method.as_str(),
                "path": uri.path(),
                "actor_type": "user",
                "handoff": true,
                "login_id": identity.login_id,
            }),
        )
        .await
    {
        tracing::error!(error = %error, session = %session_id, "failed to audit web handoff; refusing it");
        return plain(StatusCode::SERVICE_UNAVAILABLE, "audit is unavailable");
    }
    if emit_response(
        proxy,
        &identity,
        session_id,
        route,
        &method,
        StatusCode::SEE_OTHER,
        0,
        0,
        started,
        "handoff",
    )
    .await
    .is_err()
    {
        return plain(StatusCode::SERVICE_UNAVAILABLE, "audit is unavailable");
    }
    let mut destination = redirect_response(&response.return_path);
    let max_age = claims
        .expires_at_unix
        .saturating_sub(OffsetDateTime::now_utc().unix_timestamp())
        .clamp(1, 600);
    if let Ok(value) = HeaderValue::from_str(&format!(
        "{APP_COOKIE}={cookie}; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age={max_age}"
    )) {
        destination.headers_mut().append(header::SET_COOKIE, value);
        destination.headers_mut().append(
            header::SET_COOKIE,
            HeaderValue::from_static(
                "__Host-limen_app_login=; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=0",
            ),
        );
    } else {
        return plain(StatusCode::SERVICE_UNAVAILABLE, "sign-in unavailable");
    }
    destination.headers_mut().insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    destination
}

/// Per source address, the denials of requests that carry no valid sign-in
/// are audited at a bounded rate: a burst, then one a second. What is skipped
/// is counted and reported as one `suppressed` event at the next one that is
/// written. A skipped denial still gets its refusal; nothing is let through,
/// and the paths of signed-in users are not limited.
#[derive(Debug)]
struct PreAuthDenials {
    limiter: governor::DefaultKeyedRateLimiter<IpAddr>,
    suppressed: std::sync::Mutex<std::collections::HashMap<IpAddr, u64>>,
    checks: AtomicU64,
}

#[derive(Debug, PartialEq, Eq)]
enum PreAuth {
    /// Write the event; `suppressed` earlier ones were skipped.
    Audit {
        suppressed: u64,
    },
    Skip,
}

/// Addresses with a pending count; beyond this, new ones are not tracked.
const MAX_TRACKED_SOURCES: usize = 10_000;

impl PreAuthDenials {
    fn new(quota: governor::Quota) -> Self {
        Self {
            limiter: governor::RateLimiter::keyed(quota),
            suppressed: std::sync::Mutex::default(),
            checks: AtomicU64::new(0),
        }
    }

    fn check(&self, source: IpAddr) -> PreAuth {
        // Keyed as the connection limit is: an IPv6 /64 is one source, so a
        // client can't rotate addresses within its prefix for fresh buckets.
        let source = crate::source::source_key(source);
        if self.checks.fetch_add(1, Ordering::Relaxed) % 4096 == 4095 {
            self.limiter.retain_recent();
        }
        let mut counts = self
            .suppressed
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if self.limiter.check_key(&source).is_ok() {
            return PreAuth::Audit {
                suppressed: counts.remove(&source).unwrap_or(0),
            };
        }
        if counts.len() < MAX_TRACKED_SOURCES || counts.contains_key(&source) {
            let count = counts.entry(source).or_insert(0);
            *count = count.saturating_add(1);
        }
        PreAuth::Skip
    }

    /// Put back a count that [`Self::check`] handed out but that could not be
    /// written, so the next summary for `source` still reports it.
    fn restore(&self, source: IpAddr, suppressed: u64) {
        let source = crate::source::source_key(source);
        let mut counts = self
            .suppressed
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if counts.len() < MAX_TRACKED_SOURCES || counts.contains_key(&source) {
            let count = counts.entry(source).or_insert(0);
            *count = count.saturating_add(suppressed);
        }
    }
}

static PREAUTH_DENIALS: std::sync::LazyLock<PreAuthDenials> = std::sync::LazyLock::new(|| {
    let burst = std::num::NonZeroU32::new(20).unwrap_or(std::num::NonZeroU32::MIN);
    PreAuthDenials::new(governor::Quota::per_second(std::num::NonZeroU32::MIN).allow_burst(burst))
});

/// Whether a pre-auth denial from `source` is written: `Ok(true)` yes (after
/// the summary of skipped ones, if any), `Ok(false)` skip it, `Err` when the
/// summary could not be written (fail closed).
async fn preauth_allowed(proxy: &Proxy, source: IpAddr) -> Result<bool, Box<ProxyResponse>> {
    match PREAUTH_DENIALS.check(source) {
        PreAuth::Skip => Ok(false),
        PreAuth::Audit { suppressed: 0 } => Ok(true),
        PreAuth::Audit { suppressed } => proxy
            .audit
            .emit(
                EventKind::AuthDenied,
                AuditContext {
                    user: None,
                    session_id: None,
                },
                json!({
                    "action": "web",
                    "reason": "web_denials_suppressed",
                    "actor_type": "unknown",
                    "suppressed": suppressed,
                }),
            )
            .await
            .map(|_| true)
            .map_err(|e| {
                tracing::error!(error = %e, "failed to audit suppressed web denials");
                PREAUTH_DENIALS.restore(source, suppressed);
                Box::new(plain(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "audit is unavailable",
                ))
            }),
    }
}

#[allow(clippy::too_many_arguments)] // Carries the bounded fields for one denial event.
async fn audit_denied_preauth(
    proxy: &Proxy,
    source: IpAddr,
    reason: &'static str,
    status: StatusCode,
    body: &'static str,
    resource: Option<&str>,
    method: Option<&str>,
    path: Option<&str>,
) -> ProxyResponse {
    match preauth_allowed(proxy, source).await {
        Ok(true) => {
            audit_denied(
                proxy, None, None, reason, status, body, resource, method, path,
            )
            .await
        }
        Ok(false) => plain(status, body),
        Err(refused) => *refused,
    }
}

#[allow(clippy::too_many_arguments)] // Carries the bounded fields for one denial event.
async fn audit_denied(
    proxy: &Proxy,
    user: Option<String>,
    session_id: Option<Uuid>,
    reason: &'static str,
    status: StatusCode,
    body: &'static str,
    resource: Option<&str>,
    method: Option<&str>,
    path: Option<&str>,
) -> ProxyResponse {
    let actor_type = if user.is_some() { "user" } else { "unknown" };
    let mut data = json!({"action": "web", "reason": reason, "actor_type": actor_type});
    if let Some(resource) = resource {
        data["resource"] = json!(resource);
    }
    if let Some(method) = method {
        data["method"] = json!(method);
    }
    if let Some(path) = path {
        data["path"] = json!(path);
    }
    if let Err(e) = proxy
        .audit
        .emit(
            EventKind::AuthDenied,
            AuditContext { user, session_id },
            data,
        )
        .await
    {
        tracing::error!(error = %e, "failed to audit denied web request");
        return plain(StatusCode::SERVICE_UNAVAILABLE, "audit is unavailable");
    }
    plain(status, body)
}

fn with_clear_cookie(mut response: ProxyResponse) -> ProxyResponse {
    response.headers_mut().append(
        header::SET_COOKIE,
        HeaderValue::from_static(
            "__Host-limen_app=; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=0",
        ),
    );
    response
}

#[allow(clippy::too_many_arguments)] // Carries the outcome fields for one response event.
async fn emit_response(
    proxy: &Proxy,
    identity: &UserIdentity,
    session_id: Uuid,
    route: &WebRoute,
    method: &Method,
    status: StatusCode,
    bytes_in: u64,
    bytes_out: u64,
    started: Instant,
    reason: &str,
) -> Result<(), ()> {
    proxy
        .audit
        .emit(
            EventKind::WebResponse,
            AuditContext {
                user: Some(identity.username.clone()),
                session_id: Some(session_id),
            },
            json!({
                "resource": route.resource,
                "host": route.target.host,
                "method": method.as_str(),
                "actor_type": "user",
                "status": status.as_u16(),
                "bytes_in": bytes_in,
                "bytes_out": bytes_out,
                "duration_ms": started.elapsed().as_millis(),
                "reason": reason,
                "login_id": identity.login_id,
            }),
        )
        .await
        .map(|_| ())
        .map_err(|e| {
            tracing::error!(error = %e, session = %session_id, "failed to audit web response");
        })
}

fn redirect_response(location: &str) -> ProxyResponse {
    let mut response = plain(StatusCode::SEE_OTHER, "");
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    match HeaderValue::from_str(location) {
        Ok(value) => {
            response.headers_mut().insert(header::LOCATION, value);
            response
        }
        Err(_) => plain(StatusCode::SERVICE_UNAVAILABLE, "sign-in unavailable"),
    }
}

fn plain(status: StatusCode, text: &'static str) -> ProxyResponse {
    let (parts, body) = (status, text).into_response().into_parts();
    Response::from_parts(parts, tonic::body::Body::new(body))
}

fn empty_body() -> tonic::body::Body {
    tonic::body::Body::new(http_body_util::Empty::<Bytes>::new().map_err(|never| match never {}))
}

use axum::response::IntoResponse as _;

struct CountBody<B> {
    inner: B,
    count: Arc<AtomicU64>,
}

impl<B> HttpBody for CountBody<B>
where
    B: HttpBody<Data = Bytes> + Unpin,
    B::Error: Into<BoxError>,
{
    type Data = Bytes;
    type Error = B::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        match Pin::new(&mut self.inner).poll_frame(cx) {
            Poll::Ready(Some(Ok(frame))) => {
                if let Some(data) = frame.data_ref() {
                    self.count.fetch_add(data.len() as u64, Ordering::Relaxed);
                }
                Poll::Ready(Some(Ok(frame)))
            }
            other => other,
        }
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

struct AuditResponseBody {
    inner: Incoming,
    audit: limen_audit::Emitter,
    context: AuditContext,
    event: serde_json::Value,
    status: StatusCode,
    session_id: Uuid,
    request_started: Instant,
    upload: Arc<AtomicU64>,
    download: Arc<AtomicU64>,
    audit_rx: Option<oneshot::Receiver<Result<(), String>>>,
    audit_started: bool,
    done: bool,
    pending_error: Option<BoxError>,
    /// The upstream's last frame, held back until the outcome is audited. Once
    /// a body with a known length has been written in full, hyper's HTTP/1
    /// server drops it without polling for the end, so waiting for
    /// `Ready(None)` would leave the audit to `Drop`, which can't fail closed.
    held: Option<Frame<Bytes>>,
}

impl AuditResponseBody {
    fn start_audit(&mut self, reason: &'static str) {
        if self.audit_started {
            return;
        }
        self.audit_started = true;
        let (tx, rx) = oneshot::channel();
        self.audit_rx = Some(rx);
        let audit = self.audit.clone();
        let context = self.context.clone();
        let mut event = self.event.clone();
        let bytes_in = self.upload.load(Ordering::Relaxed);
        let bytes_out = self.download.load(Ordering::Relaxed);
        let status = self.status;
        let duration_ms = self.request_started.elapsed().as_millis();
        let session_id = self.session_id;
        tokio::spawn(async move {
            event["bytes_in"] = json!(bytes_in);
            event["bytes_out"] = json!(bytes_out);
            event["status"] = json!(status.as_u16());
            event["duration_ms"] = json!(duration_ms);
            event["reason"] = json!(reason);
            let result = audit
                .emit(EventKind::WebResponse, context, event)
                .await
                .map(|_| ())
                .map_err(|e| e.to_string());
            if let Err(error) = &result {
                tracing::error!(%error, session = %session_id, "failed to audit web response");
            }
            let _ = tx.send(result);
        });
    }
}

impl HttpBody for AuditResponseBody {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let this = self.get_mut();
        if this.done {
            return Poll::Ready(None);
        }
        if let Some(receiver) = &mut this.audit_rx {
            return match Pin::new(receiver).poll(cx) {
                Poll::Pending => Poll::Pending,
                Poll::Ready(Ok(Ok(()))) => {
                    this.audit_rx = None;
                    this.done = true;
                    if let Some(error) = this.pending_error.take() {
                        Poll::Ready(Some(Err(error)))
                    } else if let Some(frame) = this.held.take() {
                        Poll::Ready(Some(Ok(frame)))
                    } else {
                        Poll::Ready(None)
                    }
                }
                Poll::Ready(Ok(Err(error))) => {
                    this.audit_rx = None;
                    this.done = true;
                    Poll::Ready(Some(Err(error.into())))
                }
                Poll::Ready(Err(_)) => {
                    this.audit_rx = None;
                    this.done = true;
                    Poll::Ready(Some(Err(std::io::Error::other(
                        "web response audit task stopped",
                    )
                    .into())))
                }
            };
        }
        match Pin::new(&mut this.inner).poll_frame(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Some(Ok(frame))) => {
                if let Some(data) = frame.data_ref() {
                    this.download
                        .fetch_add(data.len() as u64, Ordering::Relaxed);
                }
                if this.inner.is_end_stream() {
                    this.held = Some(frame);
                    this.start_audit("complete");
                    return Pin::new(this).poll_frame(cx);
                }
                Poll::Ready(Some(Ok(frame)))
            }
            Poll::Ready(Some(Err(error))) => {
                this.pending_error = Some(Box::new(error));
                this.start_audit("upstream_stream_error");
                Pin::new(this).poll_frame(cx)
            }
            Poll::Ready(None) => {
                this.start_audit("complete");
                Pin::new(this).poll_frame(cx)
            }
        }
    }

    fn is_end_stream(&self) -> bool {
        self.done
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

impl Drop for AuditResponseBody {
    fn drop(&mut self) {
        if self.audit_started {
            return;
        }
        self.audit_started = true;
        let audit = self.audit.clone();
        let context = self.context.clone();
        let mut event = self.event.clone();
        let bytes_in = self.upload.load(Ordering::Relaxed);
        let bytes_out = self.download.load(Ordering::Relaxed);
        let status = self.status;
        let duration_ms = self.request_started.elapsed().as_millis();
        let session_id = self.session_id;
        tokio::spawn(async move {
            event["bytes_in"] = json!(bytes_in);
            event["bytes_out"] = json!(bytes_out);
            event["status"] = json!(status.as_u16());
            event["duration_ms"] = json!(duration_ms);
            event["reason"] = json!("client_disconnected");
            if let Err(e) = audit.emit(EventKind::WebResponse, context, event).await {
                tracing::error!(error = %e, session = %session_id, "failed to audit disconnected web response");
            }
        });
    }
}

/// Entry points for `fuzz/` (fuzz/README.md). Compiled only under cargo-fuzz's `--cfg fuzzing`.
#[cfg(fuzzing)]
pub mod fuzz {
    use super::*;

    /// The pure request-parsing helpers, on any bytes: the `Host` authority, the request
    /// URI, the `Cookie` header, and identity text going into a header value.
    pub fn request_parts(data: &[u8], public_port: u16) {
        if let Ok(text) = std::str::from_utf8(data) {
            let _ = parse_authority(text, public_port);
            let _ = header_text(text);
        }
        if let Ok(uri) = Uri::try_from(data) {
            let _ = safe_uri(&uri);
            let _ = return_path_for(&uri);
        }
        let mut headers = HeaderMap::new();
        for line in data.split(|b| *b == b'\n').take(8) {
            if let Ok(value) = HeaderValue::from_bytes(line) {
                headers.append(header::COOKIE, value);
            }
        }
        let _ = cookie_value(&headers, APP_COOKIE);
        let _ = filtered_cookie(&headers);
    }
}

#[cfg(test)]
mod tests {
    /// Which web resource a request reaches: SNI and host must both name it.
    mod routing {
        use super::super::*;

        const POLICY: &str = "kind: resource\nversion: v1\nmetadata: { name: app-a }\nspec:\n  web: { address: 'a.internal:80', host: a.apps.example.com, insecure_dev: true }\n---\nkind: resource\nversion: v1\nmetadata: { name: app-b }\nspec:\n  web: { address: 'b.internal:80', host: b.apps.example.com, insecure_dev: true }\n";

        fn route(
            sni: Option<&str>,
            uri: &str,
            hosts: &[&str],
            port: u16,
        ) -> Result<Option<String>, ()> {
            let policy = limen_policy::Policy::parse_yaml([("p.yaml", POLICY)]).expect("policy");
            let mut req = Request::builder().uri(uri);
            for h in hosts {
                req = req.header(header::HOST, *h);
            }
            let req = req.body(()).expect("request");
            resolve_route(&policy, sni, &req, port).map(|r| r.map(|r| r.resource))
        }

        #[test]
        fn sni_and_host_name_the_same_app() {
            let a = Some("a.apps.example.com");
            let ok = |r: Result<Option<String>, ()>| r.expect("routed").expect("an app");
            assert_eq!(ok(route(a, "/", &["a.apps.example.com"], 8443)), "app-a");
            assert_eq!(ok(route(a, "/", &["A.Apps.Example.COM"], 8443)), "app-a");
            assert_eq!(
                ok(route(
                    Some("A.APPS.example.com"),
                    "/",
                    &["a.apps.example.com:443"],
                    8443
                )),
                "app-a"
            );
            assert_eq!(
                ok(route(a, "/", &["a.apps.example.com:8443"], 8443)),
                "app-a"
            );
            // HTTP/2: the authority is in the URI, with no Host header.
            assert_eq!(
                ok(route(a, "https://a.apps.example.com/x", &[], 8443)),
                "app-a"
            );
        }

        #[test]
        fn one_apps_connection_cannot_carry_anothers_requests() {
            // In either order of the resources: b is found by its host, a by SNI.
            assert_eq!(
                route(
                    Some("a.apps.example.com"),
                    "/",
                    &["b.apps.example.com"],
                    8443
                ),
                Err(())
            );
            assert_eq!(
                route(
                    Some("b.apps.example.com"),
                    "/",
                    &["a.apps.example.com"],
                    8443
                ),
                Err(())
            );
            // No SNI at all.
            assert_eq!(route(None, "/", &["a.apps.example.com"], 8443), Err(()));
            // SNI names an app, but no host is given.
            assert_eq!(route(Some("a.apps.example.com"), "/", &[], 8443), Err(()));
        }

        #[test]
        fn an_ambiguous_or_odd_host_is_refused() {
            let a = Some("a.apps.example.com");
            // The Host header and the URI authority disagree.
            assert_eq!(
                route(
                    a,
                    "https://b.apps.example.com/",
                    &["a.apps.example.com"],
                    8443
                ),
                Err(())
            );
            // Two Host headers.
            assert_eq!(
                route(a, "/", &["a.apps.example.com", "a.apps.example.com"], 8443),
                Err(())
            );
            // A port other than 443 and the public one, userinfo, a trailing dot.
            assert_eq!(route(a, "/", &["a.apps.example.com:8080"], 8443), Err(()));
            assert_eq!(route(a, "/", &["u@a.apps.example.com"], 8443), Err(()));
            assert_eq!(route(a, "/", &["a.apps.example.com."], 8443), Err(()));
        }

        #[test]
        fn a_host_no_app_has_is_not_routed() {
            assert_eq!(
                route(
                    Some("c.apps.example.com"),
                    "/",
                    &["c.apps.example.com"],
                    8443
                ),
                Ok(None)
            );
        }
    }

    /// The outcome of a proxied response is audited as `complete`, and fails
    /// closed, on HTTP/1 too, where hyper drops a body with a known length as
    /// soon as it is written, without polling for its end.
    mod response_audit {
        use super::super::*;
        use limen_audit::FailureMode;
        use limen_audit::sink::MemorySink;
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        /// A response body as the upstream client hands it over: hyper's
        /// `Incoming`, from an HTTP/1 server that sends `Content-Length`.
        async fn upstream(body: &'static [u8], method: Method) -> Incoming {
            let (server_io, client_io) = tokio::io::duplex(64 * 1024);
            tokio::spawn(async move {
                let service =
                    hyper::service::service_fn(move |_req: Request<Incoming>| async move {
                        Ok::<_, std::convert::Infallible>(Response::new(http_body_util::Full::new(
                            Bytes::from_static(body),
                        )))
                    });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(server_io), service)
                    .await;
            });
            let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(client_io))
                .await
                .expect("handshake");
            tokio::spawn(conn);
            let req = Request::builder()
                .method(method)
                .uri("/")
                .body(http_body_util::Empty::<Bytes>::new())
                .expect("request");
            sender
                .send_request(req)
                .await
                .expect("response")
                .into_body()
        }

        fn body(inner: Incoming, audit: limen_audit::Emitter) -> AuditResponseBody {
            AuditResponseBody {
                inner,
                audit,
                context: AuditContext {
                    user: Some("alice".into()),
                    session_id: None,
                },
                event: json!({}),
                status: StatusCode::OK,
                session_id: Uuid::nil(),
                request_started: Instant::now(),
                upload: Arc::new(AtomicU64::new(0)),
                download: Arc::new(AtomicU64::new(0)),
                audit_rx: None,
                audit_started: false,
                done: false,
                pending_error: None,
                held: None,
            }
        }

        /// Serve `body` to a raw HTTP/1 client and return what the client read
        /// before the connection closed (or 2 s passed).
        async fn serve(body: AuditResponseBody) -> Vec<u8> {
            let (server_io, mut client_io) = tokio::io::duplex(64 * 1024);
            let body = std::sync::Mutex::new(Some(body));
            let service = hyper::service::service_fn(move |_req: Request<Incoming>| {
                let body = body.lock().expect("lock").take().expect("one request");
                async move {
                    Ok::<_, std::convert::Infallible>(Response::new(tonic::body::Body::new(body)))
                }
            });
            tokio::spawn(
                hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(server_io), service),
            );
            client_io
                .write_all(b"GET / HTTP/1.1\r\nhost: app\r\n\r\n")
                .await
                .expect("write");
            let mut read = Vec::new();
            let mut buf = [0u8; 4096];
            loop {
                match tokio::time::timeout(
                    std::time::Duration::from_secs(2),
                    client_io.read(&mut buf),
                )
                .await
                {
                    Ok(Ok(0) | Err(_)) | Err(_) => break,
                    Ok(Ok(n)) => read.extend_from_slice(&buf[..n]),
                }
                if read.ends_with(b"hello world") {
                    break;
                }
            }
            read
        }

        #[tokio::test]
        async fn a_complete_http1_response_is_audited_as_complete() {
            let sink = Arc::new(MemorySink::default());
            let audit =
                limen_audit::Emitter::new("proxy", "p1", sink.clone(), FailureMode::FailClosed);
            let read = serve(body(upstream(b"hello world", Method::GET).await, audit)).await;
            assert!(
                read.ends_with(b"hello world"),
                "{}",
                String::from_utf8_lossy(&read)
            );
            let events = sink.events();
            assert_eq!(events.len(), 1, "{events:?}");
            assert_eq!(events[0].data["reason"], "complete");
            assert_eq!(events[0].data["bytes_out"], 11);
        }

        #[tokio::test]
        async fn a_failed_outcome_audit_withholds_the_end_of_the_response() {
            let sink = Arc::new(MemorySink::default());
            sink.set_failing(true);
            let audit =
                limen_audit::Emitter::new("proxy", "p1", sink.clone(), FailureMode::FailClosed);
            let read = serve(body(upstream(b"hello world", Method::GET).await, audit)).await;
            assert!(
                !read.ends_with(b"hello world"),
                "{}",
                String::from_utf8_lossy(&read)
            );
        }

        #[tokio::test]
        async fn an_empty_upstream_body_reads_as_ended() {
            // `proxy_request` audits these before the head goes out.
            let audit = limen_audit::Emitter::new(
                "proxy",
                "p1",
                Arc::new(MemorySink::default()),
                FailureMode::FailClosed,
            );
            let b = body(upstream(b"hello world", Method::HEAD).await, audit);
            assert!(b.inner.is_end_stream());
        }
    }

    #[test]
    fn preauth_denials_are_limited_per_source_and_counted() {
        use super::{PreAuth, PreAuthDenials};
        use std::net::IpAddr;
        use std::num::NonZeroU32;
        let quota = governor::Quota::with_period(std::time::Duration::from_millis(100))
            .expect("period")
            .allow_burst(NonZeroU32::new(2).expect("burst"));
        let limiter = PreAuthDenials::new(quota);
        let a: IpAddr = "192.0.2.1".parse().expect("ip");
        let b: IpAddr = "192.0.2.2".parse().expect("ip");
        assert_eq!(limiter.check(a), PreAuth::Audit { suppressed: 0 });
        assert_eq!(limiter.check(a), PreAuth::Audit { suppressed: 0 });
        assert_eq!(limiter.check(a), PreAuth::Skip);
        assert_eq!(limiter.check(a), PreAuth::Skip);
        // Another source has its own bucket.
        assert_eq!(limiter.check(b), PreAuth::Audit { suppressed: 0 });
        std::thread::sleep(std::time::Duration::from_millis(150));
        assert_eq!(limiter.check(a), PreAuth::Audit { suppressed: 2 });
    }

    /// A summary that could not be written is put back, so the count of
    /// skipped denials isn't lost when the audit sink is briefly down.
    #[test]
    fn an_unwritten_preauth_summary_is_counted_again() {
        use super::{PreAuth, PreAuthDenials};
        use std::net::IpAddr;
        use std::num::NonZeroU32;
        let quota = governor::Quota::with_period(std::time::Duration::from_millis(100))
            .expect("period")
            .allow_burst(NonZeroU32::new(1).expect("burst"));
        let limiter = PreAuthDenials::new(quota);
        let a: IpAddr = "192.0.2.1".parse().expect("ip");
        assert_eq!(limiter.check(a), PreAuth::Audit { suppressed: 0 });
        assert_eq!(limiter.check(a), PreAuth::Skip);
        assert_eq!(limiter.check(a), PreAuth::Skip);
        std::thread::sleep(std::time::Duration::from_millis(150));
        assert_eq!(limiter.check(a), PreAuth::Audit { suppressed: 2 });
        // Writing that summary failed: the two skipped denials are put back.
        limiter.restore(a, 2);
        assert_eq!(limiter.check(a), PreAuth::Skip);
        std::thread::sleep(std::time::Duration::from_millis(150));
        assert_eq!(limiter.check(a), PreAuth::Audit { suppressed: 3 });
    }

    #[test]
    fn preauth_denials_share_a_bucket_across_an_ipv6_prefix() {
        use super::{PreAuth, PreAuthDenials};
        use std::net::IpAddr;
        use std::num::NonZeroU32;
        let quota = governor::Quota::with_period(std::time::Duration::from_secs(60))
            .expect("period")
            .allow_burst(NonZeroU32::new(1).expect("burst"));
        let limiter = PreAuthDenials::new(quota);
        let a: IpAddr = "2001:db8::1".parse().expect("ip");
        let b: IpAddr = "2001:db8::ffff:2".parse().expect("ip");
        let other: IpAddr = "2001:db8:0:1::1".parse().expect("ip");
        assert_eq!(limiter.check(a), PreAuth::Audit { suppressed: 0 });
        // Another address in the same /64 is the same source.
        assert_eq!(limiter.check(b), PreAuth::Skip);
        // The next /64 is not.
        assert_eq!(limiter.check(other), PreAuth::Audit { suppressed: 0 });
        // An IPv4-mapped address counts as its IPv4 address.
        let v4: IpAddr = "192.0.2.9".parse().expect("ip");
        let mapped: IpAddr = "::ffff:192.0.2.9".parse().expect("ip");
        assert_eq!(limiter.check(v4), PreAuth::Audit { suppressed: 0 });
        assert_eq!(limiter.check(mapped), PreAuth::Skip);
    }

    #[test]
    fn header_text_never_panics_on_identity_provider_text() {
        use super::header_text;
        assert_eq!(header_text("dev@example.com"), "dev@example.com");
        assert_eq!(header_text("a,b"), "a,b");
        assert_eq!(
            header_text("josé@example.com").as_bytes(),
            "josé@example.com".as_bytes()
        );
        assert_eq!(header_text("a\0b"), "a%00b");
        assert_eq!(header_text("100%\u{7f}"), "100%25%7F");
        assert_eq!(header_text("a\r\nx-evil: 1"), "a%0D%0Ax-evil:%201");
        assert_eq!(header_text(""), "");
        // `%` is always encoded, so no two names share a header value.
        assert_eq!(header_text("100%"), "100%25");
        assert_eq!(header_text("a%00b"), "a%2500b");
        assert_ne!(
            header_text("a%00b"),
            header_text("a\0b"),
            "a literal escape is not the name it spells"
        );
    }

    use super::*;

    #[test]
    fn authority_is_normalized_and_rejects_other_ports() {
        assert_eq!(
            parse_authority("APP.APPS.TEST:38443", 38443).as_deref(),
            Ok("app.apps.test")
        );
        assert!(parse_authority("app.apps.test:38444", 38443).is_err());
        assert!(parse_authority("user@app.apps.test", 38443).is_err());
        assert!(parse_authority("app.apps.test.", 38443).is_err());
    }

    #[test]
    fn uri_paths_reject_ambiguous_encodings_and_normalization() {
        assert!(safe_uri(&Uri::from_static("/allowed?view=full")));
        for path in ["/%2e%2e/admin", "/a//b", "/a/../admin", "/a\\b", "//admin"] {
            assert!(
                !safe_uri(&Uri::try_from(path).expect("test URI parses")),
                "{path}"
            );
        }
    }

    #[test]
    fn websocket_origin_must_name_the_app() {
        let check = |origin: Option<&'static str>| {
            let mut headers = HeaderMap::new();
            if let Some(origin) = origin {
                headers.insert(header::ORIGIN, HeaderValue::from_static(origin));
            }
            websocket_origin_allowed(&headers, "app.apps.test", 38443)
        };
        assert!(check(None));
        assert!(check(Some("https://app.apps.test")));
        assert!(check(Some("https://APP.apps.test:38443")));
        assert!(!check(Some("https://other.apps.test")));
        assert!(!check(Some("http://app.apps.test")));
        assert!(!check(Some("https://app.apps.test:9999")));
        assert!(!check(Some("null")));
    }

    #[test]
    fn request_sanitization_preserves_websocket_upgrade_and_trusted_identity() {
        let target = WebTarget {
            address: "web-target:8080".to_owned(),
            host: "app.apps.test".to_owned(),
            tls_ca_file: None,
            tls_server_name: None,
            health_path: None,
            insecure_dev: true,
            identity_headers: true,
        };
        let session = WebAppSession {
            username: "developer@example.com".to_owned(),
            roles: vec!["phase12-web".to_owned()],
            identity_assertion: "signed-assertion".to_owned(),
            ..WebAppSession::default()
        };
        let peer = limen_tunnel::PeerInfo {
            remote_addr: Some("127.0.0.1:1234".parse().expect("valid test address")),
            server_name: Some("app.apps.test".to_owned()),
            client_certs: Vec::new(),
        };
        let mut headers = HeaderMap::new();
        headers.insert(header::HOST, HeaderValue::from_static("app.apps.test"));
        headers.insert(
            header::COOKIE,
            HeaderValue::from_static("__Host-limen_app=secret; app_session=kept"),
        );
        headers.insert(
            HeaderName::from_static("x-limen-user"),
            HeaderValue::from_static("spoofed"),
        );
        headers.insert(
            HeaderName::from_static("x-forwarded-for"),
            HeaderValue::from_static("spoofed"),
        );
        headers.insert(
            header::CONNECTION,
            HeaderValue::from_static("Upgrade, X-Remove-Me"),
        );
        headers.insert(header::UPGRADE, HeaderValue::from_static("websocket"));
        headers.insert(
            HeaderName::from_static("x-remove-me"),
            HeaderValue::from_static("remove"),
        );

        sanitize_request_headers(&mut headers, &target, Some(&peer), true, &session);

        assert_eq!(headers[header::HOST], "app.apps.test");
        assert_eq!(headers[header::UPGRADE], "websocket");
        assert_eq!(headers[header::CONNECTION], "Upgrade");
        assert_eq!(headers["x-limen-user"], "developer@example.com");
        assert_eq!(headers["x-limen-roles"], "phase12-web");
        assert_eq!(headers["x-limen-identity"], "signed-assertion");
        assert_eq!(headers["x-forwarded-for"], "127.0.0.1");
        assert_eq!(headers[header::COOKIE], "app_session=kept");
        assert!(!headers.contains_key("x-remove-me"));
    }

    #[test]
    fn sign_in_returns_to_the_requested_path_or_the_root() {
        let uri = |s: &str| s.parse::<Uri>().expect("test uri");
        assert_eq!(return_path_for(&uri("/app?x=1")), "/app?x=1");
        assert_eq!(return_path_for(&uri("/files/my%20doc")), "/");
        assert_eq!(return_path_for(&uri("/a/../b")), "/");
        assert_eq!(return_path_for(&uri("/")), "/");
    }

    #[test]
    fn response_sanitization_keeps_app_cookies_but_not_limen_cookie() {
        let mut headers = HeaderMap::new();
        headers.append(
            header::SET_COOKIE,
            HeaderValue::from_static("__Host-limen_app=spoofed; Path=/"),
        );
        headers.append(
            header::SET_COOKIE,
            HeaderValue::from_static("app_session=owned; Path=/"),
        );
        headers.insert(header::CONNECTION, HeaderValue::from_static("keep-alive"));
        headers.insert(header::UPGRADE, HeaderValue::from_static("websocket"));

        sanitize_response_headers(&mut headers, true);

        let cookies: Vec<_> = headers
            .get_all(header::SET_COOKIE)
            .iter()
            .map(|value| value.to_str().expect("valid test cookie header"))
            .collect();
        assert_eq!(cookies, ["app_session=owned; Path=/"]);
        assert_eq!(headers[header::CONNECTION], "Upgrade");
        assert_eq!(headers[header::UPGRADE], "websocket");
    }

    #[test]
    fn hop_sanitization_drops_proxy_connection_and_keep_alive() {
        for websocket in [false, true] {
            let mut headers = HeaderMap::new();
            headers.insert(
                HeaderName::from_static("proxy-connection"),
                HeaderValue::from_static("keep-alive"),
            );
            headers.insert(
                HeaderName::from_static("keep-alive"),
                HeaderValue::from_static("timeout=5"),
            );
            headers.insert(
                HeaderName::from_static("x-app"),
                HeaderValue::from_static("kept"),
            );
            sanitize_hop_headers(&mut headers, websocket);
            assert!(!headers.contains_key("proxy-connection"), "{websocket}");
            assert!(!headers.contains_key("keep-alive"), "{websocket}");
            assert_eq!(headers["x-app"], "kept");
        }
    }

    #[test]
    fn response_sanitization_removes_upgrade_from_regular_responses() {
        let mut headers = HeaderMap::new();
        headers.insert(
            header::CONNECTION,
            HeaderValue::from_static("Upgrade, X-Remove-Me"),
        );
        headers.insert(header::UPGRADE, HeaderValue::from_static("websocket"));
        headers.insert(
            HeaderName::from_static("x-remove-me"),
            HeaderValue::from_static("remove"),
        );

        sanitize_response_headers(&mut headers, false);

        assert!(!headers.contains_key(header::CONNECTION));
        assert!(!headers.contains_key(header::UPGRADE));
        assert!(!headers.contains_key("x-remove-me"));
    }

    /// An `X-Limen-Identity` assertion with these header and payload JSON
    /// values and a 64-byte (ES256-sized) signature. The proxy checks the
    /// shape and claims; the app checks the signature against the JWKS.
    fn assertion(header: &serde_json::Value, payload: &serde_json::Value) -> String {
        let b64 = |bytes: &[u8]| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
        format!(
            "{}.{}.{}",
            b64(header.to_string().as_bytes()),
            b64(payload.to_string().as_bytes()),
            b64(&[7u8; 64])
        )
    }

    /// A session and the identity in its user certificate, agreeing, with an
    /// assertion built like the control plane builds it (`web_auth.rs`).
    fn web_session() -> (WebAppSession, UserIdentity, serde_json::Value) {
        let now = OffsetDateTime::now_utc().unix_timestamp();
        let identity = UserIdentity {
            username: "developer@example.com".to_owned(),
            roles: vec!["phase12-web".to_owned(), "viewer".to_owned()],
            login_id: "0196d1c0-0000-7000-8000-000000000001".to_owned(),
            not_after: OffsetDateTime::now_utc() + time::Duration::hours(1),
            bot: false,
            ci: std::collections::BTreeMap::new(),
        };
        let payload = json!({
            "iss": "urn:limen:control-plane",
            "sub": identity.username,
            "aud": "app.apps.test",
            "iat": now,
            "exp": now + 300,
            "roles": identity.roles,
            "login_id": identity.login_id,
        });
        let session = WebAppSession {
            username: identity.username.clone(),
            roles: identity.roles.clone(),
            login_id: identity.login_id.clone(),
            resource: "app".to_owned(),
            host: "app.apps.test".to_owned(),
            expires_at_unix: now + 300,
            identity_assertion: assertion(&jwt_header(), &payload),
            ..WebAppSession::default()
        };
        (session, identity, payload)
    }

    fn jwt_header() -> serde_json::Value {
        json!({"alg": "ES256", "typ": "JWT", "kid": "cp-key-1"})
    }

    /// The assertion an app trusts must name the same person, login, roles
    /// and app host as the session it rides in, and must not outlive it. Each
    /// mismatch alone is refused, so a session can't carry someone else's
    /// identity (or one minted for another app) into the identity headers.
    #[test]
    fn the_identity_assertion_must_describe_this_session_exactly() {
        let (session, identity, payload) = web_session();
        let host = "app.apps.test";
        assert!(
            identity_assertion_matches(&session, &identity, host),
            "the assertion the control plane builds is accepted"
        );

        let now = OffsetDateTime::now_utc().unix_timestamp();
        let with = |key: &str, value: serde_json::Value| {
            let mut p = payload.clone();
            p[key] = value;
            WebAppSession {
                identity_assertion: assertion(&jwt_header(), &p),
                ..session.clone()
            }
        };
        let cases = [
            ("another issuer", with("iss", json!("urn:someone-else"))),
            ("another person", with("sub", json!("admin@example.com"))),
            (
                "the person in another case",
                with("sub", json!("Developer@example.com")),
            ),
            ("another app", with("aud", json!("other.apps.test"))),
            ("an audience list", with("aud", json!([host]))),
            ("another login", with("login_id", json!("some-other-login"))),
            (
                "an extra role",
                with("roles", json!(["phase12-web", "viewer", "admin"])),
            ),
            ("a missing role", with("roles", json!(["phase12-web"]))),
            (
                "reordered roles",
                with("roles", json!(["viewer", "phase12-web"])),
            ),
            (
                "roles as a string",
                with("roles", json!("phase12-web,viewer")),
            ),
            ("no roles claim", with("roles", serde_json::Value::Null)),
            ("already expired", with("exp", json!(now - 1))),
            ("expiring right now", with("exp", json!(now))),
            (
                "outliving the session",
                with("exp", json!(session.expires_at_unix + 1)),
            ),
            (
                "an expiry as text",
                with("exp", json!((now + 60).to_string())),
            ),
            ("no expiry", with("exp", serde_json::Value::Null)),
        ];
        for (what, s) in &cases {
            assert!(
                !identity_assertion_matches(s, &identity, host),
                "{what} must be refused"
            );
        }
        // The same assertion, presented for a different app host.
        assert!(!identity_assertion_matches(
            &session,
            &identity,
            "other.apps.test"
        ));
        // An expiry exactly at the session's end is still inside it.
        let at_end = with("exp", json!(session.expires_at_unix));
        assert!(identity_assertion_matches(&at_end, &identity, host));
    }

    /// Only a compact ES256 JWT with a key id passes: no `none` or HMAC
    /// algorithm, no missing or extra parts, nothing that isn't base64url JSON.
    #[test]
    fn the_identity_assertion_must_be_a_well_formed_es256_jwt() {
        let (session, identity, payload) = web_session();
        let host = "app.apps.test";
        let b64 = |bytes: &[u8]| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
        let with_header = |h: serde_json::Value| assertion(&h, &payload);
        let good = session.identity_assertion.clone();
        let parts: Vec<&str> = good.split('.').collect();
        let bad = [
            (
                "alg none",
                with_header(json!({"alg": "none", "typ": "JWT", "kid": "k"})),
            ),
            (
                "alg HS256",
                with_header(json!({"alg": "HS256", "typ": "JWT", "kid": "k"})),
            ),
            ("no typ", with_header(json!({"alg": "ES256", "kid": "k"}))),
            ("no kid", with_header(json!({"alg": "ES256", "typ": "JWT"}))),
            (
                "empty kid",
                with_header(json!({"alg": "ES256", "typ": "JWT", "kid": ""})),
            ),
            ("two parts", format!("{}.{}", parts[0], parts[1])),
            ("four parts", format!("{good}.{}", parts[2])),
            ("empty signature", format!("{}.{}.", parts[0], parts[1])),
            (
                "short signature",
                format!("{}.{}.{}", parts[0], parts[1], b64(&[7u8; 63])),
            ),
            (
                "long signature",
                format!("{}.{}.{}", parts[0], parts[1], b64(&[7u8; 65])),
            ),
            (
                "padded base64",
                format!("{}.{}=.{}", parts[0], parts[1], parts[2]),
            ),
            (
                "payload not JSON",
                format!("{}.{}.{}", parts[0], b64(b"not json"), parts[2]),
            ),
            ("empty", String::new()),
        ];
        for (what, a) in bad {
            let s = WebAppSession {
                identity_assertion: a,
                ..session.clone()
            };
            assert!(
                !identity_assertion_matches(&s, &identity, host),
                "{what} must be refused"
            );
        }
    }

    fn cookies(values: &[&'static str]) -> HeaderMap {
        let mut headers = HeaderMap::new();
        for v in values {
            headers.append(header::COOKIE, HeaderValue::from_static(v));
        }
        headers
    }

    /// The session cookie is read by its exact name, and two of them (one
    /// planted by a sibling host, say, next to the real one) make the request
    /// unreadable rather than letting either one win.
    #[test]
    fn the_session_cookie_is_read_once_by_its_exact_name() {
        let read = |values: &[&'static str]| cookie_value(&cookies(values), APP_COOKIE);
        assert_eq!(read(&["__Host-limen_app=abc"]), Ok(Some("abc".to_owned())));
        assert_eq!(
            read(&["a=1; __Host-limen_app=abc; b=2"]),
            Ok(Some("abc".to_owned()))
        );
        assert_eq!(read(&[]), Ok(None));
        // The sign-in cookie shares a prefix but is another cookie, and the
        // name doesn't match in another case or without its prefix.
        assert_eq!(read(&["__Host-limen_app_login=n"]), Ok(None));
        assert_eq!(read(&["__host-limen_app=abc"]), Ok(None));
        assert_eq!(read(&["limen_app=abc"]), Ok(None));
        assert_eq!(read(&["x__Host-limen_app=abc"]), Ok(None));
        // A value that holds `=` is kept whole.
        assert_eq!(read(&["__Host-limen_app=a=b"]), Ok(Some("a=b".to_owned())));
        // Two of them, in one header or across two, are refused.
        assert_eq!(read(&["__Host-limen_app=a; __Host-limen_app=b"]), Err(()));
        assert_eq!(read(&["__Host-limen_app=a", "__Host-limen_app=b"]), Err(()));
        assert_eq!(read(&["__Host-limen_app=a; __Host-limen_app=a"]), Err(()));
        // A cookie header that isn't text is refused, not skipped.
        let mut opaque = cookies(&["__Host-limen_app=abc"]);
        opaque.append(
            header::COOKIE,
            HeaderValue::from_bytes(b"x=\xff").expect("opaque header value"),
        );
        assert_eq!(cookie_value(&opaque, APP_COOKIE), Err(()));
    }

    /// Neither Limen cookie (the session, or the sign-in nonce) reaches the
    /// app, from any `Cookie` header; the app's own cookies do.
    #[test]
    fn limen_cookies_never_reach_the_app() {
        let forwarded = |values: &[&'static str]| {
            filtered_cookie(&cookies(values)).map(|v| v.to_str().expect("text").to_owned())
        };
        assert_eq!(
            forwarded(&[
                "__Host-limen_app=secret; a=1",
                "__Host-limen_app_login=nonce; b=2",
            ])
            .as_deref(),
            Some("a=1; b=2")
        );
        assert_eq!(
            forwarded(&["__Host-limen_app=secret", "__Host-limen_app_login=nonce"]),
            None,
            "with only Limen cookies, no Cookie header is sent"
        );
        assert_eq!(forwarded(&["  ;  ; "]), None);
        assert_eq!(
            forwarded(&["app=1;;app2=2"]).as_deref(),
            Some("app=1; app2=2")
        );
    }
}
