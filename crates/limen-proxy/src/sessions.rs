//! Client sessions on `limen-ssh/1` and `limen-db/1` (design §5, §5.1, §5.2).
//!
//! 1. The client presents its user certificate (mTLS) and sends a `SessionRequest`.
//! 2. The proxy decides from its signed policy snapshot. A denial is audited.
//! 3. It picks a worker whose certified labels may serve the resource, signs
//!    a grant, and opens a tunnel stream. The worker checks everything again.
//! 4. Once the worker accepts, the proxy answers `ok` and relays bytes. The
//!    proxy sees only ciphertext: SSH runs end to end between the user's
//!    client and the worker. Database sessions are terminated at the worker
//!    (ADR-0002, ADR-0033); the proxy relays them the same way.

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use tracing::Instrument as _;

use limen_audit::{Context, EventKind};
use limen_ca::verify::{UserIdentity, verify_user};
use limen_core::resource::ResourceKind;
use limen_policy::{AccessRequest, Principal};
use limen_proto::v1::tunnel_frame::Frame;
use limen_proto::v1::worker_tunnel_client::WorkerTunnelClient;
use limen_proto::v1::{SessionGrant, SessionOpen, SessionRequest, SessionResponse, TunnelFrame};
use limen_session::grant::ESTABLISH_WITHIN;
use limen_tunnel::PeerInfo;
use limen_tunnel::framing::{read_message, write_message};
use serde_json::json;
use time::OffsetDateTime;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::server::TlsStream;
use tokio_stream::StreamExt;
use uuid::Uuid;

use crate::Proxy;
use crate::tunnels::{NoWorker, SessionSlot};

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const CHUNK: usize = 32 * 1024;

/// Which client protocol a session carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Protocol {
    Ssh,
    Db,
    Redis,
    Mongo,
    Search,
    Mq,
    Kafka,
    Tcp,
    Web,
}

impl Protocol {
    fn action(self) -> &'static str {
        match self {
            Protocol::Ssh => "ssh",
            Protocol::Db => "db",
            Protocol::Redis => "redis",
            Protocol::Mongo => "mongo",
            Protocol::Search => "search",
            Protocol::Mq => "mq",
            Protocol::Kafka => "kafka",
            Protocol::Tcp => "tcp",
            Protocol::Web => "web",
        }
    }

    /// The audit field that names the identity used upstream.
    fn principal_field(self) -> &'static str {
        match self {
            Protocol::Ssh | Protocol::Db | Protocol::Search => "login",
            Protocol::Redis => "redis_user",
            Protocol::Mongo => "mongo_role",
            Protocol::Mq => "mq_user",
            Protocol::Kafka => "kafka_user",
            Protocol::Tcp => "principal",
            Protocol::Web => "host",
        }
    }

    /// Whether the request names a database to be checked.
    fn has_database(self) -> bool {
        matches!(self, Protocol::Db | Protocol::Mongo)
    }
}

/// What the request resolved to: the resource kind (`ssh`, `postgres`, ...)
/// and, for databases, the database the session is limited to.
struct Resolved {
    kind: String,
    database: String,
    /// Access requests whose grants this session depends on (ADR-0025).
    request_ids: Vec<String>,
}

/// The proxy's span for one session, from the handshake to the end. Exported
/// (ADR-0040): ids and kind only, never the user or the resource.
fn session_span() -> tracing::Span {
    limen_core::trace_span!(
        "session",
        session = tracing::field::Empty,
        kind = tracing::field::Empty,
        "otel.status_code" = tracing::field::Empty
    )
}

pub(crate) async fn handle(
    proxy: &Proxy,
    mut tls: TlsStream<TcpStream>,
    peer: PeerInfo,
    protocol: Protocol,
) {
    let user = match identify(proxy, &peer) {
        Ok(user) => user,
        Err(reason) => {
            let _ = respond(&mut tls, Err((reason, false))).await;
            return;
        }
    };
    let request: SessionRequest =
        match tokio::time::timeout(HANDSHAKE_TIMEOUT, read_message(&mut tls)).await {
            Ok(Ok(r)) => r,
            _ => return,
        };
    let client_addr = peer.remote_addr.map(|a| a.to_string());
    let user_cert_der = peer.leaf().map(|c| c.to_vec()).unwrap_or_default();
    let span = session_span();
    match establish(proxy, &user, user_cert_der, &request, protocol, None)
        .instrument(span.clone())
        .await
    {
        Ok((session_id, worker, inbound, outbound, _slot, resolved)) => {
            // `_slot` counts the session in the worker's load until it ends.
            if respond(&mut tls, Ok(session_id.to_string())).await.is_err() {
                return;
            }
            relay(
                proxy,
                tls,
                &user,
                &request,
                session_id,
                &worker,
                client_addr,
                inbound,
                outbound,
                &resolved,
            )
            .instrument(span)
            .await;
        }
        Err(denial) => {
            // Status only: the reason can name users and resources.
            span.record("otel.status_code", "ERROR");
            if denial.audit {
                let mut data = json!({ "action": protocol.action(), "resource": request.resource, protocol.principal_field(): request.principal, "reason": denial.reason, "client_addr": client_addr });
                if protocol.has_database() {
                    data["database"] = json!(request.database);
                }
                if let Some(code) = denial.code {
                    // A machine-readable reason; the message stays for people.
                    data["reason"] = json!(code);
                    data["message"] = json!(denial.reason);
                }
                if let Err(e) = proxy
                    .audit
                    .emit(
                        EventKind::AuthDenied,
                        Context {
                            user: Some(user.username.clone()),
                            session_id: None,
                        },
                        data,
                    )
                    .await
                {
                    tracing::error!(error = %e, "failed to audit a denied session");
                }
            }
            tracing::info!(user = %user.username, resource = %request.resource, login = %request.principal, reason = %denial.reason, "session refused");
            // A policy refusal, not capacity or an outage: `explain` can say why.
            let denied = denial.audit && denial.code.is_none();
            let _ = respond(&mut tls, Err((denial.reason, denied))).await;
        }
    }
}

fn identify(proxy: &Proxy, peer: &PeerInfo) -> Result<UserIdentity, String> {
    let leaf = peer
        .leaf()
        .ok_or("a user certificate is required; run `limen login`")?;
    let user_ca = proxy.credentials().user_ca().map_err(|e| e.to_string())?;
    verify_user(leaf, &user_ca).map_err(|e| format!("invalid user certificate: {e}"))
}

async fn respond(
    tls: &mut TlsStream<TcpStream>,
    result: Result<String, (String, bool)>,
) -> std::io::Result<()> {
    let response = match result {
        Ok(session_id) => SessionResponse {
            ok: true,
            error: String::new(),
            session_id,
            denied: false,
        },
        Err((error, denied)) => SessionResponse {
            ok: false,
            error,
            session_id: String::new(),
            denied,
        },
    };
    write_message(tls, &response).await
}

enum Route {
    Local {
        worker_id: String,
        worker_name: Option<String>,
        channel: limen_tunnel::tunnel::TunnelChannel,
    },
    Peer(crate::peer::Remote),
}

impl Route {
    fn worker_id(&self) -> &str {
        match self {
            Route::Local { worker_id, .. } => worker_id,
            Route::Peer(remote) => &remote.worker_id,
        }
    }

    fn worker_name(&self) -> Option<&str> {
        match self {
            Route::Local { worker_name, .. } => worker_name.as_deref(),
            Route::Peer(remote) => remote.worker_name.as_deref(),
        }
    }
}

/// Add `worker_name` and `proxy_name` to session event data, only for
/// components that have a name: unnamed ones are audited as before names.
pub(crate) fn add_names(
    data: &mut serde_json::Value,
    worker: &SessionWorker,
    proxy_name: Option<String>,
) {
    if let Some(name) = &worker.name {
        data["worker_name"] = json!(name);
    }
    if let Some(name) = proxy_name {
        data["proxy_name"] = json!(name);
    }
}

/// The worker serving a session. The name, if any, comes from its
/// certificate (directly or through the registry), for display only.
pub(crate) struct SessionWorker {
    pub(crate) id: String,
    pub(crate) name: Option<String>,
    /// The peer proxy the session runs through, when the worker's tunnel is
    /// held by another proxy. Revoking that proxy ends the session too.
    pub(crate) via: Option<String>,
}

/// Why a live session must end now, if it must: an admin lock, kill, or
/// logout; a revoked worker, or a revoked peer proxy the session runs
/// through; or a grant it relied on that was revoked or reached its deadline.
/// Checked every second against the cached snapshot.
pub(crate) fn must_end(
    restrictions: &limen_session::snapshot::Restrictions,
    user: (&str, &str),
    session_id: &str,
    worker: (&str, Option<&str>),
    request_ids: &[String],
    now_unix: i64,
) -> Option<&'static str> {
    let (username, login_id) = user;
    let (worker_id, via) = worker;
    if let Some(why) = restrictions.blocks(username, login_id, session_id) {
        return Some(why);
    }
    if restrictions.is_revoked(worker_id) {
        return Some("worker revoked");
    }
    if via.is_some_and(|p| restrictions.is_revoked(p)) {
        return Some("peer proxy revoked");
    }
    // Expiry is enforced here, not only when credentials are issued.
    if !request_ids.is_empty() && restrictions.grant_ended(request_ids, now_unix) {
        return Some("access grant ended");
    }
    None
}

pub(crate) struct Denial {
    pub(crate) reason: String,
    /// Policy denials are audited; infrastructure failures are logged.
    pub(crate) audit: bool,
    /// For the audit event's `data.reason` instead of the message.
    pub(crate) code: Option<&'static str>,
}

/// When a session opened at `now` and lasting `ttl` ends, in Unix seconds, or
/// `None` if that is past what a timestamp can hold.
fn session_expiry(now: OffsetDateTime, ttl: Duration) -> Option<i64> {
    let ttl = time::Duration::try_from(ttl).ok()?;
    now.checked_add(ttl).map(OffsetDateTime::unix_timestamp)
}

pub(crate) fn denied(reason: impl Into<String>) -> Denial {
    Denial {
        reason: reason.into(),
        audit: true,
        code: None,
    }
}

pub(crate) fn failed(reason: impl Into<String>) -> Denial {
    Denial {
        reason: reason.into(),
        audit: false,
        code: None,
    }
}

/// Every worker that may serve the resource is at its session cap. Audited
/// (`auth.denied`, `data.reason = "capacity"`): a sign the pool is too small.
fn no_capacity(resource: &str) -> Denial {
    Denial {
        reason: format!(
            "no capacity: every worker that can reach {resource} is at its session limit; try again shortly"
        ),
        audit: true,
        code: Some("capacity"),
    }
}

/// Every worker tried for the session refused because it is draining.
/// Not audited: an infrastructure state, like a missing worker.
fn shutting_down(resource: &str) -> Denial {
    failed(format!(
        "no worker that can reach {resource} could take the session: they are shutting down; try again shortly"
    ))
}

/// A refusal from the worker, or from the peer proxy holding its tunnel,
/// other than "full" (which [`open_on`] reports as [`Opening::Full`]).
fn refused(s: &tonic::Status) -> Denial {
    match s.code() {
        tonic::Code::PermissionDenied => {
            denied(format!("worker refused the session: {}", s.message()))
        }
        _ => failed(format!("worker couldn't open the session: {}", s.message())),
    }
}

pub(crate) type Outbound = tokio::sync::mpsc::Sender<TunnelFrame>;
pub(crate) type Inbound = tonic::Streaming<TunnelFrame>;
/// Counts a local session in the worker's load (peered ones are counted by
/// the proxy holding the tunnel).
pub(crate) type Slot = Option<SessionSlot>;

/// The client's group id for the sessions of one run, if it is well formed:
/// it only labels rows in the console, so anything else is dropped, not refused.
fn connection_group(group: &str) -> Option<&str> {
    (!group.is_empty()
        && group.len() <= 64
        && group
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-'))
    .then_some(group)
}

/// The principal, resource kind, and database a request names.
fn resolve_principal(
    policy: &limen_policy::Policy,
    request: &SessionRequest,
    protocol: Protocol,
) -> Result<(Principal, String, String), Denial> {
    Ok(match protocol {
        Protocol::Ssh => (
            Principal::SshLogin(request.principal.clone()),
            "ssh".to_owned(),
            String::new(),
        ),
        Protocol::Redis => (
            Principal::RedisUser(request.principal.clone()),
            "redis".to_owned(),
            String::new(),
        ),
        Protocol::Mq => (
            Principal::MqUser(request.principal.clone()),
            "rabbitmq".to_owned(),
            // Only the run's anchor names anything here.
            if request.database == limen_core::broker::ANCHOR {
                request.database.clone()
            } else {
                String::new()
            },
        ),
        Protocol::Kafka => {
            // The session request carries the CLI's listener table in the
            // database field (ADR-0037); the worker needs it, policy doesn't.
            if request.database != limen_core::broker::ANCHOR {
                limen_core::broker::KafkaSlot::parse(&request.database)
                    .map_err(|e| failed(e.to_string()))?;
            }
            (
                Principal::KafkaUser(request.principal.clone()),
                "kafka".to_owned(),
                request.database.clone(),
            )
        }
        // TCP has one principal, which the CLI always names `access`. The
        // name goes into the grant and the audit trail as the session's login,
        // so another value is refused rather than recorded as the client chose.
        Protocol::Tcp if request.principal == "access" => {
            (Principal::TcpAccess, "tcp".to_owned(), String::new())
        }
        Protocol::Tcp => {
            return Err(denied(format!(
                "access denied to {}@{}",
                request.principal, request.resource
            )));
        }
        Protocol::Web => (Principal::WebAccess, "web".to_owned(), String::new()),
        Protocol::Search => {
            let refused = || {
                denied(format!(
                    "access denied to {}@{}",
                    request.principal, request.resource
                ))
            };
            let resource = policy.resource(&request.resource).ok_or_else(refused)?;
            let kind = resource.spec.kinds()[0];
            if !matches!(kind, ResourceKind::Opensearch | ResourceKind::Elasticsearch) {
                return Err(refused());
            }
            (
                Principal::SearchRole(request.principal.clone()),
                kind.as_str().to_owned(),
                String::new(),
            )
        }
        Protocol::Db | Protocol::Mongo => {
            let refused = || {
                denied(format!(
                    "access denied to {}@{}",
                    request.principal, request.resource
                ))
            };
            let resource = policy.resource(&request.resource).ok_or_else(refused)?;
            let kind = resource.spec.kinds()[0];
            // Each protocol serves its own kinds: a `limen db connect` can't
            // open a MongoDB resource, and the other way round.
            let spec = &resource.spec;
            let default_database = match (protocol, kind) {
                (Protocol::Db, ResourceKind::Postgres) => {
                    spec.postgres.as_ref().map(|t| t.default_database.clone())
                }
                (Protocol::Db, ResourceKind::Mysql) => {
                    spec.mysql.as_ref().map(|t| t.default_database.clone())
                }
                (Protocol::Db, ResourceKind::Redshift) => {
                    spec.redshift.as_ref().map(|t| t.default_database.clone())
                }
                (Protocol::Mongo, ResourceKind::Mongodb) => {
                    spec.mongodb.as_ref().map(|t| t.default_database.clone())
                }
                _ => None,
            }
            .ok_or_else(refused)?;
            let database = if request.database.is_empty() {
                match default_database {
                    Some(d) => d,
                    None => {
                        return Err(failed(
                            "name a database: this resource has no default (--database)",
                        ));
                    }
                }
            } else {
                request.database.clone()
            };
            let principal = if protocol == Protocol::Mongo {
                Principal::MongoRole {
                    role: request.principal.clone(),
                    database: database.clone(),
                }
            } else {
                Principal::DbRole {
                    role: request.principal.clone(),
                    database: database.clone(),
                }
            };
            (principal, kind.as_str().to_owned(), database)
        }
    })
}

async fn establish(
    proxy: &Proxy,
    user: &UserIdentity,
    user_cert_der: Vec<u8>,
    request: &SessionRequest,
    protocol: Protocol,
    session_id: Option<Uuid>,
) -> Result<(Uuid, SessionWorker, Inbound, Outbound, Slot, Resolved), Denial> {
    let now = OffsetDateTime::now_utc();
    let snapshot = proxy
        .policy
        .fresh(now)
        .map_err(|e| failed(format!("access can't be decided right now ({e})")))?;
    let policy = &snapshot.policy;
    if let Some(why) = snapshot
        .restrictions
        .blocks(&user.username, &user.login_id, "")
    {
        return Err(denied(why));
    }
    let (principal, kind, database) = resolve_principal(policy, request, protocol)?;
    // The certificate's roles, plus roles an approved access request gave on
    // this resource, less any an access review took away (ADR-0025, ADR-0029).
    let effective = snapshot.roles_for(&user.username, &user.roles, &request.resource, now);
    let access = AccessRequest {
        roles: &effective.roles,
        resource: &request.resource,
        principal,
    };
    if !policy.evaluate(&access).is_allowed() {
        return Err(denied(format!(
            "access denied to {}@{}",
            request.principal, request.resource
        )));
    }
    // Shadow deny rules (ADR-0046): found now, reported once the session
    // has really opened, and the session goes on either way.
    let shadow = policy.shadow_denies(&access);
    let target = Target {
        resource: &request.resource,
        kind: &kind,
        principal: &request.principal,
        database: &database,
        groups: Vec::new(),
        session_id,
        roles: &effective.roles,
        request_ids: effective.request_ids.clone(),
        deadline_unix: effective.earliest_expiry_unix,
    };
    let (session_id, worker, inbound, outbound, slot) =
        open_session(proxy, policy, user, &user_cert_der, &target, now).await?;
    if !shadow.is_empty() {
        let asked = json!({ "action": protocol.action(), "resource": request.resource, protocol.principal_field(): request.principal });
        crate::shadow::report(
            &proxy.audit,
            &shadow,
            &user.username,
            Some(session_id),
            snapshot.version,
            &asked,
        )
        .await;
    }
    Ok((
        session_id,
        worker,
        inbound,
        outbound,
        slot,
        Resolved {
            kind,
            database,
            request_ids: effective.request_ids,
        },
    ))
}

/// Open a worker-backed HTTP/1 byte stream for one already-authenticated web
/// request. The request and session share an ID in the audit projection.
pub(crate) async fn open_web_stream(
    proxy: &Proxy,
    user: &UserIdentity,
    user_cert_der: Vec<u8>,
    resource: &str,
    host: &str,
    client_addr: Option<String>,
    session_id: Uuid,
) -> Result<tokio::io::DuplexStream, Denial> {
    let request = SessionRequest {
        resource: resource.to_owned(),
        principal: host.to_owned(),
        ..Default::default()
    };
    let span = session_span();
    let (session_id, worker, inbound, outbound, slot, resolved) = establish(
        proxy,
        user,
        user_cert_der,
        &request,
        Protocol::Web,
        Some(session_id),
    )
    .instrument(span.clone())
    .await?;
    let (client, relay_io) = tokio::io::duplex(256 * 1024);
    let proxy = proxy.clone();
    let user = user.clone();
    tokio::spawn(async move {
        // The worker's load slot lasts as long as the stream (a WebSocket can
        // run for hours), not just until the stream is handed back.
        let _slot = slot;
        relay(
            &proxy,
            relay_io,
            &user,
            &request,
            session_id,
            &worker,
            client_addr,
            inbound,
            outbound,
            &resolved,
        )
        .instrument(span)
        .await;
    });
    Ok(client)
}

/// What a session is for. The caller has already decided policy allows it.
pub(crate) struct Target<'a> {
    pub resource: &'a str,
    /// `ssh`, `kube`, a database kind, or `redis`.
    pub kind: &'a str,
    /// The upstream identity for single-principal kinds (an SSH login).
    pub principal: &'a str,
    pub database: &'a str,
    /// The Kubernetes groups to impersonate.
    pub groups: Vec<String>,
    /// Reuse a caller-generated ID so protocol-specific audit events share
    /// the ordinary session timeline.
    pub session_id: Option<Uuid>,
    /// The roles that decided this request: the certificate's plus any from
    /// grants. The session's length comes from these.
    pub roles: &'a [String],
    /// Access requests whose grants supplied one of `roles`. The worker
    /// carries them in its audit events.
    pub request_ids: Vec<String>,
    /// The earliest deadline among those grants: the session may not outlive it.
    pub deadline_unix: Option<i64>,
}

/// Pick a worker that may serve the resource, sign a grant for it, and open
/// the stream, trying other workers if one is full or draining. Returns the
/// session ID, the worker, both ends of the stream, and the load slot to hold
/// until the session ends.
pub(crate) async fn open_session(
    proxy: &Proxy,
    policy: &limen_policy::Policy,
    user: &UserIdentity,
    user_cert_der: &[u8],
    target: &Target<'_>,
    now: OffsetDateTime,
) -> Result<(Uuid, SessionWorker, Inbound, Outbound, Slot), Denial> {
    let session_id = target.session_id.unwrap_or_else(Uuid::now_v7);
    let mut ttl = policy.max_session_ttl(target.roles);
    if let Some(deadline) = target.deadline_unix {
        // A session started under a grant ends when the grant does.
        let left = u64::try_from(deadline - now.unix_timestamp()).unwrap_or(0);
        if left == 0 {
            return Err(denied("the access grant has ended".to_owned()));
        }
        ttl = ttl.min(Duration::from_secs(left));
    }
    // A role's `max_session_ttl` is not capped, and adding one that reaches
    // past year 9999 to `now` would panic on every session open.
    let expires_at = session_expiry(now, ttl).ok_or_else(|| {
        denied("the role's max_session_ttl is too long to compute an expiry".to_owned())
    })?;
    let creds = proxy.credentials();
    // Load figures are a little stale, so the chosen worker (or the peer
    // proxy holding it) may turn out to be full, or to have started
    // draining since its last ping. It says so before reading anything, so
    // another eligible worker is tried, with a grant of its own: at most
    // MAX_ATTEMPTS workers in all. Only the final outcome is audited.
    let mut refused_full: Vec<String> = Vec::new();
    let mut tried: Vec<String> = Vec::new();
    let mut gone: Vec<(String, String)> = Vec::new();
    loop {
        let (route, slot) = choose_route(
            proxy,
            policy,
            target.resource,
            &tried,
            &gone,
            !refused_full.is_empty(),
        )
        .await?;
        let worker_id = route.worker_id().to_owned();
        let worker_name = route.worker_name().map(str::to_owned);
        let via = match &route {
            Route::Local { .. } => None,
            Route::Peer(remote) => Some(remote.proxy_id.clone()),
        };
        let peer = via.clone();
        let grant = SessionGrant {
            session_id: session_id.to_string(),
            username: user.username.clone(),
            roles: user.roles.clone(),
            login_id: user.login_id.clone(),
            resource: target.resource.to_owned(),
            kind: target.kind.to_owned(),
            principal: target.principal.to_owned(),
            issued_at_unix: now.unix_timestamp(),
            establish_by_unix: (now + ESTABLISH_WITHIN).unix_timestamp(),
            session_expires_at_unix: expires_at,
            nonce: rand::random::<[u8; 32]>().to_vec(),
            user_cert_der: user_cert_der.to_vec(),
            proxy_id: creds.id.clone(),
            worker_id: worker_id.clone(),
            database: target.database.to_owned(),
            groups: target.groups.clone(),
            request_ids: target.request_ids.clone(),
        };
        let signed = limen_session::grant::sign(&proxy.signer(), &grant)
            .map_err(|e| failed(format!("signing grant: {e}")))?;
        match open_on(route, signed).await {
            Ok((inbound, outbound)) => {
                let worker = SessionWorker {
                    id: worker_id,
                    name: worker_name,
                    via,
                };
                return Ok((session_id, worker, inbound, outbound, slot));
            }
            Err(Opening::Full(why)) => {
                tracing::info!(worker = %worker_id, reason = %why, "worker is full; trying another");
                // Our figure was stale: count it as full until the next ping
                // (after giving back this attempt's slot, so it isn't counted).
                let local = slot.is_some();
                drop(slot);
                if local {
                    proxy.tunnels.mark_full(&worker_id);
                }
                refused_full.push(worker_id.clone());
                tried.push(worker_id);
                if tried.len() >= MAX_ATTEMPTS {
                    return Err(no_capacity(target.resource));
                }
            }
            Err(Opening::Draining(why)) => {
                tracing::info!(worker = %worker_id, reason = %why, "worker is draining; trying another");
                // Stop choosing it now rather than at its next ping.
                if slot.is_some() {
                    drop(slot);
                    proxy.tunnels.remove_worker(&worker_id);
                }
                tried.push(worker_id);
                if tried.len() >= MAX_ATTEMPTS {
                    return Err(if refused_full.is_empty() {
                        shutting_down(target.resource)
                    } else {
                        no_capacity(target.resource)
                    });
                }
            }
            Err(Opening::Gone(why)) => {
                // The registry was stale (the peer is shutting down, or the
                // worker moved): the same worker may be reachable through
                // another proxy, so only this way to it is ruled out.
                tracing::info!(worker = %worker_id, reason = %why, "the peer proxy has no tunnel to the worker; trying another way");
                proxy.peers.forget_tunnels();
                gone.push((peer.unwrap_or_default(), worker_id));
                if gone.len() >= MAX_ATTEMPTS {
                    return Err(shutting_down(target.resource));
                }
            }
            Err(Opening::Denied(s)) => return Err(refused(&s)),
            Err(Opening::Failed(denial)) => return Err(denial),
        }
    }
}

/// Workers tried for one session before giving up with "no capacity".
const MAX_ATTEMPTS: usize = 3;

/// A worker tunnelled to this proxy if possible, otherwise one held by a
/// peer proxy (ADR-0004). Among eligible workers not in `exclude`, the less
/// loaded of two; full ones never. `exclude` holds workers that just
/// refused (as full or draining); if one was full (`any_full`), running out
/// of candidates is "no capacity", and if all were draining, "shutting down".
async fn choose_route(
    proxy: &Proxy,
    policy: &limen_policy::Policy,
    resource: &str,
    exclude: &[String],
    gone: &[(String, String)],
    any_full: bool,
) -> Result<(Route, Slot), Denial> {
    let accept = |labels: &std::collections::BTreeMap<String, String>| {
        policy.worker_may_serve(resource, labels)
    };
    let local = match proxy.tunnels.pick(accept, exclude) {
        Ok(picked) => {
            return Ok((
                Route::Local {
                    worker_id: picked.worker_id,
                    worker_name: picked.worker_name,
                    channel: picked.channel,
                },
                Some(picked.slot),
            ));
        }
        Err(local) => local,
    };
    let full = local == NoWorker::Full || any_full;
    match crate::peer::find(proxy, accept, exclude, gone).await {
        Ok(Ok(remote)) => Ok((Route::Peer(remote), None)),
        Ok(Err(NoWorker::Full)) => Err(no_capacity(resource)),
        Ok(Err(NoWorker::None)) | Err(_) if full => Err(no_capacity(resource)),
        // Only draining workers refused: there were workers, just not now.
        Ok(Err(NoWorker::None)) if !(exclude.is_empty() && gone.is_empty()) => {
            Err(shutting_down(resource))
        }
        Ok(Err(NoWorker::None)) => Err(failed(format!(
            "no worker is connected that can reach {resource}"
        ))),
        Err(e) => Err(failed(format!(
            "no local worker for {resource}, and peer lookup failed: {}",
            e.message()
        ))),
    }
}

/// Why opening on one worker didn't work.
enum Opening {
    /// The worker, or the peer proxy holding it, is full; nothing was read.
    Full(String),
    /// The worker is draining (shutting down); nothing was read.
    Draining(String),
    /// The peer proxy has no tunnel to the worker; nothing was read.
    Gone(String),
    /// Any other refusal from the worker.
    Denied(tonic::Status),
    Failed(Denial),
}

/// Open the session on `route` with `signed` (a grant for that worker), and
/// wait until the worker accepts it.
async fn open_on(
    route: Route,
    signed: limen_proto::v1::Signed,
) -> Result<(Inbound, Outbound), Opening> {
    let (tx, rx) = tokio::sync::mpsc::channel::<TunnelFrame>(64);
    tx.send(TunnelFrame {
        frame: Some(Frame::Open(SessionOpen {
            grant: Some(signed),
            // `open_on` runs inside the `session` span.
            traceparent: limen_core::telemetry::current_traceparent().unwrap_or_default(),
        })),
    })
    .await
    .map_err(|_| Opening::Failed(failed("tunnel closed")))?;
    let outbound = tokio_stream::wrappers::ReceiverStream::new(rx);
    let opened = match route {
        Route::Local { channel, .. } => {
            WorkerTunnelClient::new(channel)
                .open_session(outbound)
                .await
        }
        Route::Peer(remote) => {
            tracing::info!(worker = %remote.worker_id, via = %remote.proxy_id, "opening the session through a peer proxy");
            let mut request = tonic::Request::new(outbound);
            if let Ok(value) = remote.worker_id.parse() {
                request.metadata_mut().insert(crate::peer::WORKER_ID, value);
            }
            WorkerTunnelClient::new(remote.channel)
                .open_session(request)
                .await
        }
    };
    let classify = |s: tonic::Status| {
        if s.code() == tonic::Code::ResourceExhausted {
            Opening::Full(s.message().to_owned())
        } else if limen_tunnel::refusal::is_draining(&s) {
            Opening::Draining(s.message().to_owned())
        } else if limen_tunnel::refusal::is_no_tunnel(&s) {
            Opening::Gone(s.message().to_owned())
        } else {
            Opening::Denied(s)
        }
    };
    let mut inbound = opened.map_err(classify)?.into_inner();
    match tokio::time::timeout(Duration::from_secs(30), inbound.message()).await {
        Ok(Ok(Some(TunnelFrame {
            frame: Some(Frame::Opened(_)),
        }))) => Ok((inbound, tx)),
        Ok(Ok(Some(TunnelFrame {
            frame: Some(Frame::Close(c)),
        }))) => Err(Opening::Failed(failed(format!(
            "worker closed the session: {}",
            c.reason
        )))),
        Ok(Err(s)) => Err(classify(s)),
        Ok(_) => Err(Opening::Failed(failed(
            "worker ended the session before it started",
        ))),
        Err(_) => Err(Opening::Failed(failed("worker didn't answer in time"))),
    }
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
async fn relay<IO>(
    proxy: &Proxy,
    io: IO,
    user: &UserIdentity,
    request: &SessionRequest,
    session_id: Uuid,
    worker: &SessionWorker,
    client_addr: Option<String>,
    mut inbound: Inbound,
    outbound: Outbound,
    resolved: &Resolved,
) where
    IO: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let kind = resolved.kind.as_str();
    let database = resolved.database.as_str();
    // Runs inside the `session` span (see `session_span`).
    let span = tracing::Span::current();
    span.record("session", tracing::field::display(session_id));
    span.record("kind", kind);
    // Redis, MongoDB, and the brokers name the upstream identity for what it is, not `login`.
    let principal_field = match kind {
        "redis" => "redis_user",
        "mongodb" => "mongo_role",
        "rabbitmq" => "mq_user",
        "kafka" => "kafka_user",
        _ => "login",
    };
    // The brokers' database field is the CLI's listener table or the anchor
    // marker, not a database.
    let database = if matches!(kind, "kafka" | "rabbitmq") {
        ""
    } else {
        database
    };
    let ctx = Context {
        user: Some(user.username.clone()),
        session_id: Some(session_id),
    };
    let worker_id = worker.id.as_str();
    let mut start = json!({ "kind": kind, "actor_type": limen_core::identity::actor_type(&user.username), "resource": request.resource, principal_field: request.principal, "worker_id": worker_id, "proxy_id": proxy.id(), "client_addr": client_addr });
    add_names(&mut start, worker, proxy.name());
    if kind == "web" {
        // Which browser login the request belongs to: the console shows one
        // session per login and app (ADR-0062).
        start["login_id"] = json!(user.login_id);
    }
    if !database.is_empty() {
        start["database"] = json!(database);
    }
    if let Some(group) = connection_group(&request.group) {
        start["group"] = json!(group);
    }
    if !resolved.request_ids.is_empty() {
        // Why this session was allowed (ADR-0025): the recording links back
        // to the request, its reason, and its approvers.
        start["request_ids"] = json!(resolved.request_ids);
    }
    if user.bot {
        // Which CI run this session belongs to (ADR-0019).
        start["ci"] = json!(user.ci);
    }
    if let Err(e) = proxy
        .audit
        .emit(EventKind::SessionStart, ctx.clone(), start)
        .await
    {
        tracing::error!(error = %e, "audit unavailable; closing the session");
        return;
    }
    tracing::info!(session = %session_id, user = %user.username, resource = %request.resource, login = %request.principal, worker = %worker_id, worker_name = worker.name.as_deref(), "session started");

    let started = Instant::now();
    metrics::gauge!("limen_sessions_active", "kind" => kind.to_owned()).increment(1.0);
    let (mut reader, mut writer) = tokio::io::split(io);
    // Counted outside the relay futures, so session.end reports what moved
    // even when a side is cut off (a kill, or a peer that won't close).
    let uploaded = AtomicU64::new(0);
    let downloaded = AtomicU64::new(0);
    let upload = async {
        let mut buf = vec![0u8; CHUNK];
        loop {
            match reader.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    uploaded.fetch_add(n as u64, Ordering::Relaxed);
                    if outbound
                        .send(TunnelFrame {
                            frame: Some(Frame::Data(buf[..n].to_vec())),
                        })
                        .await
                        .is_err()
                    {
                        break;
                    }
                }
            }
        }
        let _ = outbound
            .send(TunnelFrame {
                frame: Some(Frame::Close(limen_proto::v1::SessionClose::default())),
            })
            .await;
    };
    let download = async {
        let mut close = None;
        while let Some(frame) = inbound.next().await {
            match frame.map(|f| f.frame) {
                Ok(Some(Frame::Data(d))) => {
                    downloaded.fetch_add(d.len() as u64, Ordering::Relaxed);
                    if writer.write_all(&d).await.is_err() {
                        break;
                    }
                }
                Ok(Some(Frame::Close(c))) => {
                    close = Some(c);
                    break;
                }
                Ok(_) => {}
                Err(e) => {
                    close = Some(limen_proto::v1::SessionClose {
                        reason: format!("tunnel error: {}", e.message()),
                        ..Default::default()
                    });
                    break;
                }
            }
        }
        let _ = writer.shutdown().await;
        close
    };
    // Whichever side finishes first, give the other a moment: the worker's
    // closing frame carries the recording reference for session.end.
    // Locks and kills arrive with the policy snapshot (every 10 s). Check the
    // cached copy each second, and end the session as soon as one applies.
    let revoked = async {
        let mut tick = tokio::time::interval(Duration::from_secs(1));
        loop {
            tick.tick().await;
            if let Some(snapshot) = proxy.policy.latest()
                && let Some(why) = must_end(
                    &snapshot.restrictions,
                    (&user.username, &user.login_id),
                    &session_id.to_string(),
                    (worker_id, worker.via.as_deref()),
                    &resolved.request_ids,
                    OffsetDateTime::now_utc().unix_timestamp(),
                )
            {
                return why;
            }
        }
    };
    tokio::pin!(upload);
    tokio::pin!(download);
    tokio::pin!(revoked);
    let mut revoked_why = None;
    let close = tokio::select! {
        why = &mut revoked => {
            revoked_why = Some(why);
            tracing::warn!(session = %session_id, user = %user.username, reason = why, "ending the session");
            // Closing the tunnel makes the worker stop the target connection
            // and finish the recording; its closing frame still reaches us.
            // Bounded: a stalled tunnel with a full queue must not keep the
            // session (and its session.end) from ending.
            let close = outbound.send(TunnelFrame {
                frame: Some(Frame::Close(limen_proto::v1::SessionClose {
                    reason: why.into(),
                    ..Default::default()
                })),
            });
            let _ = tokio::time::timeout(Duration::from_secs(5), close).await;
            tokio::time::timeout(Duration::from_secs(15), &mut download).await.ok().flatten()
        }
        close = &mut download => {
            let _ = tokio::time::timeout(Duration::from_secs(5), &mut upload).await;
            close
        }
        () = &mut upload => {
            tokio::time::timeout(Duration::from_secs(15), &mut download).await.ok().flatten()
        }
    };
    let bytes_in = uploaded.load(Ordering::Relaxed);
    let bytes_out = downloaded.load(Ordering::Relaxed);
    let close = close.unwrap_or_default();
    let ctx_user = ctx.user.clone().unwrap_or_default();
    let mut end = json!({
        "kind": kind,
        "actor_type": limen_core::identity::actor_type(&ctx_user),
        "resource": request.resource,
        principal_field: request.principal,
        "worker_id": worker_id,
        "duration_ms": u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
        "bytes_in": bytes_in,
        "bytes_out": bytes_out,
        "reason": match revoked_why {
            Some(why) => why.to_owned(),
            None if close.reason.is_empty() => "client disconnected".to_owned(),
            None => close.reason,
        },
        "recording_uri": close.recording_uri,
        "recording_sha256": close.recording_sha256,
    });
    add_names(&mut end, worker, None);
    if !database.is_empty() {
        end["database"] = json!(database);
    }
    metrics::gauge!("limen_sessions_active", "kind" => kind.to_owned()).decrement(1.0);
    metrics::counter!("limen_sessions_total", "kind" => kind.to_owned()).increment(1);
    if let Err(e) = proxy.audit.emit(EventKind::SessionEnd, ctx, end).await {
        tracing::error!(error = %e, "failed to audit session end");
    }
    tracing::info!(session = %session_id, "session ended");
}

#[cfg(test)]
mod tests {
    use super::{Denial, Protocol, connection_group, must_end, resolve_principal, session_expiry};
    use limen_policy::{Policy, Principal};
    use limen_proto::v1::SessionRequest;

    const RESOURCES: &str = r#"
kind: resource
version: v1
metadata: { name: orders-pg }
spec:
  postgres: { endpoint: "pg:5432", default_database: orders }
---
kind: resource
version: v1
metadata: { name: orders-mysql }
spec:
  mysql: { endpoint: "mysql:3306" }
---
kind: resource
version: v1
metadata: { name: catalog-mongo }
spec:
  mongodb: { endpoint: "mongo:27017", default_database: catalog, credentials_dir: /c }
---
kind: resource
version: v1
metadata: { name: logs-search }
spec:
  elasticsearch: { endpoint: "es:9200", tls: false }
---
kind: resource
version: v1
metadata: { name: web-1 }
spec:
  ssh: { address: "web-1:22" }
"#;

    fn policy() -> Policy {
        Policy::parse_yaml([("resources.yaml", RESOURCES)]).expect("policy")
    }

    fn request(resource: &str, principal: &str, database: &str) -> SessionRequest {
        SessionRequest {
            resource: resource.into(),
            principal: principal.into(),
            database: database.into(),
            group: String::new(),
        }
    }

    fn refusal(result: Result<(Principal, String, String), Denial>) -> Denial {
        match result {
            Ok(resolved) => panic!("resolved to {resolved:?}"),
            Err(denial) => denial,
        }
    }

    /// Each session protocol opens only its own resource kinds: a
    /// `limen db connect` can't reach a MongoDB or SSH resource, a MongoDB
    /// session can't reach PostgreSQL, a search session can't reach a
    /// database. Each refusal is a policy denial (audited), and reads the
    /// same as one for a resource that doesn't exist.
    #[test]
    fn a_protocol_never_opens_a_resource_of_another_kind() {
        let policy = policy();
        for (protocol, resource) in [
            (Protocol::Db, "catalog-mongo"),
            (Protocol::Db, "logs-search"),
            (Protocol::Db, "web-1"),
            (Protocol::Mongo, "orders-pg"),
            (Protocol::Mongo, "orders-mysql"),
            (Protocol::Mongo, "web-1"),
            (Protocol::Search, "orders-pg"),
            (Protocol::Search, "catalog-mongo"),
            (Protocol::Db, "no-such-resource"),
            (Protocol::Mongo, "no-such-resource"),
            (Protocol::Search, "no-such-resource"),
        ] {
            let denial = refusal(resolve_principal(
                &policy,
                &request(resource, "reader", ""),
                protocol,
            ));
            assert!(denial.audit, "{protocol:?} on {resource}: audited");
            assert_eq!(
                denial.reason,
                format!("access denied to reader@{resource}"),
                "{protocol:?} on {resource}"
            );
        }
    }

    #[test]
    fn a_tcp_session_names_only_the_access_principal() {
        let policy = policy();
        let (principal, kind, _) =
            resolve_principal(&policy, &request("db-tcp", "access", ""), Protocol::Tcp)
                .unwrap_or_else(|d| panic!("{}", d.reason));
        assert_eq!(principal, Principal::TcpAccess);
        assert_eq!(kind, "tcp");
        for chosen in ["root", "", "Access"] {
            let denial = refusal(resolve_principal(
                &policy,
                &request("db-tcp", chosen, ""),
                Protocol::Tcp,
            ));
            assert!(denial.audit, "{chosen:?}: audited");
            assert_eq!(denial.reason, format!("access denied to {chosen}@db-tcp"));
        }
    }

    #[test]
    fn each_protocol_resolves_its_own_kind_and_database() {
        let policy = policy();
        let (principal, kind, database) =
            resolve_principal(&policy, &request("orders-pg", "reader", ""), Protocol::Db)
                .unwrap_or_else(|d| panic!("{}", d.reason));
        assert_eq!(
            principal,
            Principal::DbRole {
                role: "reader".into(),
                database: "orders".into()
            },
            "the resource's default database"
        );
        assert_eq!((kind.as_str(), database.as_str()), ("postgres", "orders"));

        // A database the user names is the one policy is asked about.
        let (principal, _, database) = resolve_principal(
            &policy,
            &request("orders-pg", "reader", "billing"),
            Protocol::Db,
        )
        .unwrap_or_else(|d| panic!("{}", d.reason));
        assert_eq!(database, "billing");
        assert!(matches!(principal, Principal::DbRole { database, .. } if database == "billing"));

        let (principal, kind, _) = resolve_principal(
            &policy,
            &request("catalog-mongo", "reader", ""),
            Protocol::Mongo,
        )
        .unwrap_or_else(|d| panic!("{}", d.reason));
        assert_eq!(kind, "mongodb");
        assert_eq!(
            principal,
            Principal::MongoRole {
                role: "reader".into(),
                database: "catalog".into()
            }
        );

        let (principal, kind, _) = resolve_principal(
            &policy,
            &request("logs-search", "viewer", ""),
            Protocol::Search,
        )
        .unwrap_or_else(|d| panic!("{}", d.reason));
        assert_eq!(kind, "elasticsearch");
        assert_eq!(principal, Principal::SearchRole("viewer".into()));
    }

    /// With no default and no database named, the session is refused (not a
    /// policy decision, so not audited) rather than asking policy about an
    /// empty database name.
    #[test]
    fn a_database_must_be_named_when_the_resource_has_no_default() {
        let denial = refusal(resolve_principal(
            &policy(),
            &request("orders-mysql", "reader", ""),
            Protocol::Db,
        ));
        assert!(!denial.audit);
        assert!(denial.reason.contains("--database"), "{}", denial.reason);
    }

    /// A Kafka session carries the CLI's listener table in `database`; one
    /// that doesn't parse is refused before policy is asked.
    #[test]
    fn a_malformed_kafka_listener_table_is_refused() {
        let denial = refusal(resolve_principal(
            &policy(),
            &request("anything", "client", "not a listener table"),
            Protocol::Kafka,
        ));
        assert!(!denial.audit);
    }

    /// A `RabbitMQ` session names a database (vhost) only as the run's anchor;
    /// anything else the client sends there is dropped, not passed on.
    #[test]
    fn an_mq_session_passes_on_only_the_anchor() {
        let policy = policy();
        let resolve = |database: &str| {
            resolve_principal(&policy, &request("mq", "app", database), Protocol::Mq)
                .unwrap_or_else(|d| panic!("{}", d.reason))
        };
        assert_eq!(resolve("/prod-vhost").2, "");
        assert_eq!(
            resolve(limen_core::broker::ANCHOR).2,
            limen_core::broker::ANCHOR
        );
        assert_eq!(resolve("").0, Principal::MqUser("app".into()));
    }

    #[test]
    fn a_session_ttl_past_year_9999_is_refused_not_a_panic() {
        let now = time::OffsetDateTime::from_unix_timestamp(1_800_000_000).expect("time");
        assert_eq!(
            session_expiry(now, std::time::Duration::from_secs(3600)),
            Some(1_800_003_600)
        );
        // `max_session_ttl: 3000000d` passes policy validation.
        let huge = limen_policy::duration::DurationStr::parse("3000000d").expect("parses");
        assert_eq!(session_expiry(now, huge.0), None);
        assert_eq!(session_expiry(now, std::time::Duration::MAX), None);
    }

    #[test]
    fn group_ids_are_labels_only() {
        assert_eq!(connection_group("0a1b-2C"), Some("0a1b-2C"));
        assert_eq!(connection_group(""), None);
        assert_eq!(connection_group("has space"), None);
        assert_eq!(connection_group("<script>"), None);
        assert_eq!(connection_group(&"a".repeat(65)), None);
        assert!(connection_group(&"a".repeat(64)).is_some());
    }

    #[test]
    fn a_session_through_a_revoked_peer_proxy_ends() {
        use limen_session::snapshot::Restrictions;
        let mut r = Restrictions::default();
        r.revoked_components.insert("proxy-b".into());
        let user = ("alice", "login-1");
        assert_eq!(
            must_end(&r, user, "s1", ("worker-1", Some("proxy-b")), &[], 0),
            Some("peer proxy revoked")
        );
        // Through another peer, or a local tunnel: nothing to end.
        assert_eq!(
            must_end(&r, user, "s1", ("worker-1", Some("proxy-c")), &[], 0),
            None
        );
        assert_eq!(must_end(&r, user, "s1", ("worker-1", None), &[], 0), None);
        // The worker's own revocation still wins, and is named as such.
        r.revoked_components.insert("worker-1".into());
        assert_eq!(
            must_end(&r, user, "s1", ("worker-1", Some("proxy-b")), &[], 0),
            Some("worker revoked")
        );
    }

    #[test]
    fn a_live_session_ends_on_a_lock_a_kill_or_a_lapsed_grant() {
        use limen_session::snapshot::Restrictions;
        let user = ("alice", "login-1");
        let mut r = Restrictions::default();
        r.killed_sessions.insert("s1".into());
        assert!(must_end(&r, user, "s1", ("w", None), &[], 0).is_some());
        assert_eq!(must_end(&r, user, "s2", ("w", None), &[], 0), None);
        // A grant the snapshot no longer holds has ended.
        assert_eq!(
            must_end(&r, user, "s2", ("w", None), &["req-1".into()], 0),
            Some("access grant ended")
        );
    }
}
