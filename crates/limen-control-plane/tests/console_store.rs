//! The console's `sessions` table is a projection of the audit stream. The
//! stream is delivered at least once and not necessarily in order, so the
//! projection must give the same answer however it arrives.

use limen_audit::{Event, EventKind, Producer};
use limen_control_plane::console::store::{self, SessionFilter};
use limen_testkit::users::{DEVELOPER, GUEST};
use serde_json::json;
use sqlx::Connection;
use uuid::Uuid;

async fn fresh_db() -> Option<limen_control_plane::db::Db> {
    let base = limen_testkit::database_url()?;
    let mut conn = sqlx::PgConnection::connect(&base).await.expect("connect");
    let name = format!("limen_store_{}", Uuid::now_v7().simple());
    sqlx::query(sqlx::AssertSqlSafe(format!("CREATE DATABASE {name}")))
        .execute(&mut conn)
        .await
        .expect("create db");
    let url = format!("{}/{name}", base.rsplit_once('/').expect("url").0);
    Some(
        limen_control_plane::db::connect(&url)
            .await
            .expect("migrate"),
    )
}

fn event(kind: EventKind, session: Uuid, user: &str, data: serde_json::Value) -> Event {
    let mut e = Event::new(
        kind,
        Producer {
            component: "proxy".into(),
            instance_id: "proxy-1".into(),
            seq: 0,
        },
        data,
    );
    e.user = Some(user.to_owned());
    e.session_id = Some(session);
    e
}

fn start(session: Uuid) -> Event {
    event(
        EventKind::SessionStart,
        session,
        DEVELOPER,
        json!({ "kind": "ssh", "resource": "web-1", "login": "ubuntu", "worker_id": "w1", "proxy_id": "p1", "client_addr": "10.0.0.9:5555" }),
    )
}

fn end(session: Uuid) -> Event {
    event(
        EventKind::SessionEnd,
        session,
        DEVELOPER,
        json!({ "kind": "ssh", "resource": "web-1", "login": "ubuntu", "worker_id": "w1", "reason": "user locked", "duration_ms": 1500, "bytes_in": 10, "bytes_out": 20, "recording_sha256": "abc" }),
    )
}

fn recording(session: Uuid) -> Event {
    event(
        EventKind::SessionRecording,
        session,
        DEVELOPER,
        json!({ "recording_uri": "file:///r/1.cast", "sha256": "abc" }),
    )
}

/// A later event for a session cannot replace the identity, recording link or
/// recording hash it was first given (pentest #66: a worker forging them).
#[tokio::test(flavor = "multi_thread")]
async fn a_session_keeps_the_first_identity_and_recording_it_was_given() {
    let Some(db) = fresh_db().await else { return };
    let id = Uuid::now_v7();
    store::project_events(&db, &[start(id), end(id), recording(id)])
        .await
        .expect("real events");
    let forged_start = event(
        EventKind::SessionStart,
        id,
        "mallory@example.com",
        json!({ "kind": "ssh", "resource": "other", "login": "root", "worker_id": "w9", "proxy_id": "p9" }),
    );
    let forged_end = event(
        EventKind::SessionEnd,
        id,
        "mallory@example.com",
        json!({ "recording_sha256": "forged" }),
    );
    let forged_recording = event(
        EventKind::SessionRecording,
        id,
        "mallory@example.com",
        json!({ "recording_uri": "file:///r/forged.cast", "sha256": "forged" }),
    );
    store::project_events(&db, &[forged_start, forged_end, forged_recording])
        .await
        .expect("forged events");
    let s = store::session(&db, id).await.expect("query").expect("row");
    assert_eq!(s.username.as_deref(), Some(DEVELOPER));
    assert_eq!(s.resource.as_deref(), Some("web-1"));
    assert_eq!(s.worker_id.as_deref(), Some("w1"));
    assert_eq!(s.recording_uri.as_deref(), Some("file:///r/1.cast"));
    assert_eq!(s.recording_sha256.as_deref(), Some("abc"));
}

/// A worker writes only Kubernetes streams. One that writes first for a session
/// a proxy opens does not keep it: the proxy's start replaces the forgery, and
/// the worker's later events are ignored (pentest #66).
#[tokio::test(flavor = "multi_thread")]
async fn a_workers_forged_session_start_does_not_outlive_the_proxys() {
    let Some(db) = fresh_db().await else { return };
    let id = Uuid::now_v7();
    let from_worker = |kind: EventKind, user: &str, data: serde_json::Value| {
        let mut e = event(kind, id, user, data);
        e.producer.component = "worker".into();
        e
    };
    let forged = from_worker(
        EventKind::SessionStart,
        "mallory@example.com",
        json!({ "kind": "kube", "resource": "other", "worker_id": "w9" }),
    );
    store::project_events(&db, &[forged])
        .await
        .expect("forged first");
    store::project_events(&db, &[start(id), end(id), recording(id)])
        .await
        .expect("real events");
    let later_end = from_worker(
        EventKind::SessionEnd,
        "mallory@example.com",
        json!({ "kind": "kube", "worker_id": "w9", "reason": "forged", "duration_ms": 1 }),
    );
    store::project_events(&db, &[later_end])
        .await
        .expect("forged end");
    let s = store::session(&db, id).await.expect("query").expect("row");
    assert_eq!(s.username.as_deref(), Some(DEVELOPER));
    assert_eq!(s.kind.as_deref(), Some("ssh"));
    assert_eq!(s.resource.as_deref(), Some("web-1"));
    assert_eq!(s.worker_id.as_deref(), Some("w1"));
    assert_eq!(s.end_reason.as_deref(), Some("user locked"));
}

#[tokio::test(flavor = "multi_thread")]
async fn projection_is_idempotent_and_order_independent() {
    let Some(db) = fresh_db().await else { return };
    let (a, b) = (Uuid::now_v7(), Uuid::now_v7());

    // Session a: in order. Session b: the recording first, then the end, then
    // the start, with everything delivered twice.
    store::project_events(&db, &[start(a), end(a), recording(a)])
        .await
        .expect("a");
    let b_events = [recording(b), end(b), start(b)];
    store::project_events(&db, &b_events).await.expect("b");
    store::project_events(&db, &b_events)
        .await
        .expect("b again");
    store::project_events(&db, &[start(a), end(a), recording(a)])
        .await
        .expect("a again");

    for id in [a, b] {
        let s = store::session(&db, id).await.expect("query").expect("row");
        assert_eq!(s.username.as_deref(), Some(DEVELOPER));
        assert_eq!(s.resource.as_deref(), Some("web-1"));
        assert_eq!(s.login.as_deref(), Some("ubuntu"));
        assert_eq!(s.worker_id.as_deref(), Some("w1"));
        assert_eq!(s.proxy_id.as_deref(), Some("p1"));
        assert_eq!(s.client_addr.as_deref(), Some("10.0.0.9:5555"));
        assert!(s.started_at.is_some() && s.ended_at.is_some());
        assert_eq!(s.end_reason.as_deref(), Some("user locked"));
        assert_eq!(s.duration_ms, Some(1500));
        assert_eq!(s.recording_uri.as_deref(), Some("file:///r/1.cast"));
        assert_eq!(s.recording_sha256.as_deref(), Some("abc"));
        assert!(!s.active, "ended sessions aren't active");
    }
    let all = store::list_sessions(
        &db,
        &SessionFilter {
            limit: 50,
            ..SessionFilter::default()
        },
    )
    .await
    .expect("list");
    assert_eq!(all.len(), 2, "no duplicates");
}

#[tokio::test(flavor = "multi_thread")]
async fn active_sessions_and_user_filter() {
    let Some(db) = fresh_db().await else { return };
    let (open, done, other) = (Uuid::now_v7(), Uuid::now_v7(), Uuid::now_v7());
    let mut guest_user = start(other);
    guest_user.user = Some(GUEST.into());
    store::project_events(&db, &[start(open), start(done), end(done), guest_user])
        .await
        .expect("project");

    let active = store::list_sessions(
        &db,
        &SessionFilter {
            active_only: true,
            limit: 50,
            ..SessionFilter::default()
        },
    )
    .await
    .expect("active");
    let ids: Vec<_> = active.iter().map(|s| s.session_id).collect();
    assert!(ids.contains(&open) && ids.contains(&other) && !ids.contains(&done));
    assert_eq!(store::active_session_count(&db).await.expect("count"), 2);

    let carols = store::list_sessions(
        &db,
        &SessionFilter {
            username: Some(GUEST.into()),
            limit: 50,
            ..SessionFilter::default()
        },
    )
    .await
    .expect("guest");
    assert_eq!(carols.len(), 1);
    assert_eq!(carols[0].session_id, other);

    // A session that started long ago and never ended isn't "active".
    sqlx::query("UPDATE sessions SET started_at = now() - interval '3 days' WHERE session_id = $1")
        .bind(open)
        .execute(&db)
        .await
        .expect("age it");
    let s = store::session(&db, open).await.expect("q").expect("row");
    assert!(!s.active, "stale open sessions are shown as unknown");
}

#[tokio::test(flavor = "multi_thread")]
async fn login_state_is_single_use_and_expires() {
    let Some(db) = fresh_db().await else { return };
    let soon = time::OffsetDateTime::now_utc() + time::Duration::minutes(5);
    store::insert_login(&db, b"state-1", "nonce", "verifier", soon)
        .await
        .expect("insert");
    assert_eq!(
        store::take_login(&db, b"state-1").await.expect("take"),
        Some(("nonce".into(), "verifier".into()))
    );
    assert_eq!(
        store::take_login(&db, b"state-1").await.expect("again"),
        None
    );

    let past = time::OffsetDateTime::now_utc() - time::Duration::minutes(1);
    store::insert_login(&db, b"state-2", "n", "v", past)
        .await
        .expect("insert");
    assert_eq!(
        store::take_login(&db, b"state-2").await.expect("expired"),
        None
    );
}

/// A database session has no recording; the console lists its statements and
/// how each ended, from the audit events, in any order of arrival.
#[tokio::test(flavor = "multi_thread")]
async fn database_sessions_list_their_statements() {
    let Some(db) = fresh_db().await else { return };
    let s = Uuid::now_v7();
    let query = |text: &str| {
        event(
            EventKind::DbQuery,
            s,
            DEVELOPER,
            json!({ "protocol": "mysql", "phase": "simple", "statement_type": "select", "statement": text, "db_role": "limen_write", "database": "orders" }),
        )
    };
    let end_of = |q: &Event, status: &str, rows: i64| {
        let mut data = json!({ "protocol": "mysql", "status": status, "rows": rows, "duration_ms": 7, "query_id": q.event_id });
        if status == "error" {
            data["error_code"] = json!("42S02");
            data["error"] = json!("Table 'orders.nope' doesn't exist");
        }
        event(EventKind::DbQueryEnd, s, DEVELOPER, data)
    };
    let (q1, q2, q3) = (
        query("select 1"),
        query("select * from nope"),
        query("select 2"),
    );
    // The second statement's end arrives before the statement itself.
    store::project_events(
        &db,
        &[q1.clone(), end_of(&q1, "ok", 1), end_of(&q2, "error", 0)],
    )
    .await
    .expect("first batch");
    store::project_events(&db, &[q2.clone(), q3.clone(), end_of(&q3, "ok", 1)])
        .await
        .expect("second batch");
    // Redelivery changes nothing.
    store::project_events(&db, &[q1, end_of(&q2, "error", 0)])
        .await
        .expect("redelivery");

    let list = store::db_statements(&db, s, 100).await.expect("statements");
    let texts: Vec<_> = list
        .iter()
        .map(|r| r.statement.as_deref().unwrap_or_default())
        .collect();
    assert_eq!(texts, ["select 1", "select * from nope", "select 2"]);
    assert_eq!(list[1].status.as_deref(), Some("error"));
    assert_eq!(list[1].error_code.as_deref(), Some("42S02"));
    assert_eq!(list[0].rows, Some(1));
    assert_eq!(
        store::db_session_counts(&db, s).await.expect("counts"),
        (3, 1)
    );

    // The audit trail table keeps no statement text.
    let leaked: i64 =
        sqlx::query_scalar("SELECT count(*) FROM audit_events WHERE summary LIKE '%select%'")
            .fetch_one(&db)
            .await
            .expect("scan");
    assert_eq!(leaked, 0);
    // Statement text expires with the audit events: after 30 days it is deleted.
    let old = Uuid::now_v7();
    let mut stale = event(
        EventKind::DbQuery,
        old,
        DEVELOPER,
        json!({ "phase": "simple", "statement_type": "select", "statement": "select 'old'" }),
    );
    stale.time = time::OffsetDateTime::now_utc() - time::Duration::days(31);
    store::project_events(&db, &[stale]).await.expect("old");
    assert_eq!(
        store::db_statements(&db, old, 10).await.expect("old").len(),
        1
    );
    let day = std::time::Duration::from_hours(24);
    limen_control_plane::retention::run(
        &db,
        &limen_control_plane::retention::Periods {
            activity: day * 30,
            sessions: day * 400,
            evidence: day * 400,
            policy_changes: day * 90,
        },
    )
    .await
    .expect("retention");
    assert!(
        store::db_statements(&db, old, 10)
            .await
            .expect("gone")
            .is_empty()
    );
    assert_eq!(
        store::db_statements(&db, s, 10)
            .await
            .expect("recent")
            .len(),
        3
    );
    // A session that never ran anything has nothing.
    let none = Uuid::now_v7();
    assert!(
        store::db_statements(&db, none, 10)
            .await
            .expect("none")
            .is_empty()
    );
}

/// A Redis session has no recording; the console lists its commands (keys,
/// never values) and the ones policy refused, whatever order they arrive in.
#[tokio::test(flavor = "multi_thread")]
async fn redis_sessions_list_their_commands() {
    let Some(db) = fresh_db().await else { return };
    let s = Uuid::now_v7();
    let get = event(
        EventKind::RedisCommand,
        s,
        DEVELOPER,
        json!({ "command": "GET", "subcommand": null, "keys": ["app:greeting"], "keys_total": 1, "keys_known": true, "arity": 2, "resource": "cache-staging", "redis_user": "read" }),
    );
    let del = event(
        EventKind::RedisCommand,
        s,
        DEVELOPER,
        json!({ "command": "DEL", "keys": ["a", "b"], "keys_total": 250, "keys_known": true, "arity": 251 }),
    );
    let refused = event(
        EventKind::AuthDenied,
        s,
        DEVELOPER,
        json!({ "action": "redis", "resource": "cache-staging", "redis_user": "read", "command": "FLUSHALL", "subcommand": null, "reason": "FLUSHALL is denied unless the role lists it in redis.allow_commands" }),
    );
    // An auth.denied that is not about Redis is not a command.
    let other = event(
        EventKind::AuthDenied,
        s,
        DEVELOPER,
        json!({ "action": "ssh", "resource": "web", "login": "root", "reason": "no" }),
    );
    store::project_events(&db, &[refused.clone(), get.clone()])
        .await
        .expect("first batch");
    store::project_events(&db, &[del, other, get, refused])
        .await
        .expect("second batch and redelivery");

    let list = store::db_statements(&db, s, 100).await.expect("commands");
    let texts: Vec<_> = list
        .iter()
        .map(|r| r.statement.as_deref().unwrap_or_default())
        .collect();
    assert_eq!(texts.len(), 3, "{texts:?}");
    assert!(texts.contains(&"GET app:greeting"));
    assert!(texts.contains(&"FLUSHALL"));
    assert!(texts.contains(&"DEL a b … (+248 more keys)"), "{texts:?}");
    let flush = list
        .iter()
        .find(|r| r.statement.as_deref() == Some("FLUSHALL"))
        .expect("refused command");
    assert_eq!(flush.status.as_deref(), Some("denied"));
    let allowed = list
        .iter()
        .find(|r| r.statement.as_deref() == Some("GET app:greeting"))
        .expect("allowed command");
    assert_eq!(allowed.status.as_deref(), Some("allowed"));
    assert!(
        flush
            .error
            .as_deref()
            .unwrap_or_default()
            .contains("denied")
    );
    assert_eq!(
        store::db_session_counts(&db, s).await.expect("counts"),
        (3, 1)
    );
}

fn kube_request(
    user: &str,
    cluster: &str,
    verb: &str,
    resource: &str,
    name: &str,
    status: u16,
) -> Event {
    let mut e = event(
        EventKind::KubeRequest,
        Uuid::now_v7(),
        user,
        json!({
            "kind": "kube", "resource": cluster, "verb": verb, "k8s_resource": resource,
            "k8s_group": "", "subresource": "", "namespace": "default", "name": name,
            "method": "GET", "status": status, "latency_ms": 12,
            // Not part of the view, and must not be kept.
            "path": "/api/v1/namespaces/default/pods?labelSelector=secret=1", "groups": ["limen:edit"],
        }),
    );
    e.session_id = Some(Uuid::now_v7());
    e
}

/// `GET /version?x=1`: no resource, so the path (without its query) is kept.
fn version_request() -> Event {
    event(
        EventKind::KubeRequest,
        Uuid::now_v7(),
        DEVELOPER,
        json!({ "kind": "kube", "resource": "eks-dev", "verb": "get", "method": "GET",
                "path": "/version?token=hunter2", "status": 200 }),
    )
}

#[tokio::test(flavor = "multi_thread")]
async fn kubernetes_requests_are_listed_in_kubectls_terms() {
    let Some(db) = fresh_db().await else { return };
    let events = [
        kube_request(DEVELOPER, "eks-dev", "list", "pods", "", 200),
        kube_request(DEVELOPER, "eks-dev", "delete", "pods", "web", 403),
        kube_request(GUEST, "eks-prod", "get", "secrets", "db", 200),
        version_request(),
    ];
    // Delivered twice: the projection is idempotent.
    store::project_events(&db, &events).await.expect("first");
    store::project_events(&db, &events).await.expect("again");

    let all = store::list_kube_requests(
        &db,
        &store::KubeFilter {
            limit: 50,
            ..store::KubeFilter::default()
        },
    )
    .await
    .expect("list");
    assert_eq!(all.len(), 4);
    let version = all.iter().find(|r| r.resource.is_empty()).expect("version");
    assert_eq!(version.path, "/version");

    let problems = store::list_kube_requests(
        &db,
        &store::KubeFilter {
            problems_only: true,
            limit: 50,
            ..store::KubeFilter::default()
        },
    )
    .await
    .expect("problems");
    assert_eq!(problems.len(), 1);
    assert_eq!(
        (problems[0].verb.as_str(), problems[0].name.as_str()),
        ("delete", "web")
    );
    assert_eq!(problems[0].status, 403);

    let prod = store::list_kube_requests(
        &db,
        &store::KubeFilter {
            cluster: Some("eks-prod".into()),
            username: Some(GUEST.into()),
            limit: 50,
            ..store::KubeFilter::default()
        },
    )
    .await
    .expect("prod");
    assert_eq!(prod.len(), 1);
    assert_eq!(prod[0].resource, "secrets");

    let (clusters, verbs) = store::kube_filter_options(&db).await.expect("options");
    assert_eq!(clusters, ["eks-dev", "eks-prod"]);
    assert_eq!(verbs, ["delete", "get", "list"]);

    // Only the request's shape is kept, never the query string.
    let kept: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM kube_requests WHERE row_to_json(kube_requests)::text LIKE '%secret=1%' OR row_to_json(kube_requests)::text LIKE '%hunter2%'",
    )
    .fetch_one(&db)
    .await
    .expect("count");
    assert_eq!(kept, 0);
}

static T0: std::sync::OnceLock<time::OffsetDateTime> = std::sync::OnceLock::new();

fn login_request(login: &str, cluster: &str, verb: &str, status: u16, seconds: i64) -> Event {
    let mut e = kube_request(DEVELOPER, cluster, verb, "pods", "web", status);
    e.data["login_id"] = json!(login);
    e.data["worker_id"] = json!("w1");
    e.data["proxy_id"] = json!("p1");
    // Offsets from one shared instant: events built a few milliseconds apart
    // would otherwise make "a 90 second session" 90.001 seconds on a slow runner.
    e.time = *T0.get_or_init(time::OffsetDateTime::now_utc) + time::Duration::seconds(seconds);
    e
}

#[tokio::test(flavor = "multi_thread")]
async fn one_login_on_one_cluster_is_one_kubectl_session() {
    let Some(db) = fresh_db().await else { return };
    let (a0, a1, a2) = (
        login_request("login-a", "eks-dev", "list", 200, 0),
        login_request("login-a", "eks-dev", "get", 200, 30),
        login_request("login-a", "eks-dev", "delete", 403, 90),
    );
    let other_login = login_request("login-b", "eks-dev", "get", 200, 10);
    let other_cluster = login_request("login-a", "eks-prod", "get", 200, 20);
    let no_login = kube_request(DEVELOPER, "eks-dev", "get", "pods", "web", 200);

    // Out of order, and some delivered twice.
    store::project_events(
        &db,
        &[a2.clone(), a0.clone(), other_login, other_cluster, no_login],
    )
    .await
    .expect("first batch");
    store::project_events(&db, &[a1, a0, a2])
        .await
        .expect("second batch");

    let sessions = store::list_sessions(
        &db,
        &SessionFilter {
            limit: 50,
            ..SessionFilter::default()
        },
    )
    .await
    .expect("sessions");
    // login-a/eks-dev, login-b/eks-dev, login-a/eks-prod. The event without a
    // login (from before workers named it) belongs to no session.
    assert_eq!(sessions.len(), 3, "{sessions:#?}");
    assert!(
        sessions
            .iter()
            .all(|s| s.kind.as_deref() == Some("kubectl"))
    );

    let main = sessions
        .iter()
        .find(|s| s.duration_ms == Some(90_000))
        .expect("the 90 second session");
    assert_eq!(main.resource.as_deref(), Some("eks-dev"));
    assert_eq!(main.username.as_deref(), Some(DEVELOPER));
    // The events are from just now, so the session is live.
    assert!(main.active);

    let (total, problems) = store::kube_session_counts(&db, main.session_id)
        .await
        .expect("counts");
    assert_eq!((total, problems), (3, 1));
    let requests = store::list_kube_requests(
        &db,
        &store::KubeFilter {
            login_session: Some(main.session_id),
            limit: 50,
            ..store::KubeFilter::default()
        },
    )
    .await
    .expect("requests");
    let verbs: Vec<_> = requests.iter().map(|r| r.verb.as_str()).collect();
    assert_eq!(verbs, ["list", "get", "delete"], "oldest first");
}

#[tokio::test(flavor = "multi_thread")]
async fn logging_out_ends_the_kubectl_session_at_once() {
    let Some(db) = fresh_db().await else { return };
    store::project_events(
        &db,
        &[
            login_request("login-a", "eks-dev", "list", 200, 0),
            login_request("login-b", "eks-dev", "list", 200, 0),
        ],
    )
    .await
    .expect("project");
    let list = |db: &limen_control_plane::db::Db| {
        let db = db.clone();
        async move {
            store::list_sessions(
                &db,
                &SessionFilter {
                    limit: 50,
                    ..SessionFilter::default()
                },
            )
            .await
            .expect("sessions")
        }
    };
    let before = list(&db).await;
    assert_eq!(before.len(), 2);
    assert!(before.iter().all(|s| s.active && s.logged_out_at.is_none()));
    assert_eq!(store::active_session_count(&db).await.expect("count"), 2);

    assert!(
        limen_control_plane::db::revoke_login(
            &db,
            "login-a",
            DEVELOPER,
            time::OffsetDateTime::now_utc() + time::Duration::hours(1),
        )
        .await
        .expect("logout")
    );
    let after = list(&db).await;
    let active: Vec<_> = after.iter().filter(|s| s.active).collect();
    assert_eq!(active.len(), 1, "only the other login is live");
    let ended = after.iter().find(|s| !s.active).expect("ended");
    assert!(ended.logged_out_at.is_some());
    assert_eq!(store::active_session_count(&db).await.expect("count"), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_logout_is_remembered_as_long_as_the_certificate_lives() {
    let Some(db) = fresh_db().await else { return };
    let now = time::OffsetDateTime::now_utc();
    // A certificate with weeks left (a long configured lifetime) and one that
    // expired days ago.
    for (login, expires) in [
        ("long-lived", now + time::Duration::days(20)),
        ("long-gone", now - time::Duration::days(3)),
    ] {
        assert!(
            limen_control_plane::db::revoke_login(&db, login, DEVELOPER, expires)
                .await
                .expect("logout")
        );
    }
    // Backdate both logouts: a fixed window would have forgotten them.
    sqlx::query("UPDATE login_revocations SET revoked_at = now() - interval '5 days'")
        .execute(&db)
        .await
        .expect("backdate");
    let remembered = limen_control_plane::db::restrictions(&db)
        .await
        .expect("restrictions")
        .revoked_logins;
    assert_eq!(remembered, ["long-lived".to_owned()].into());
}

/// A MongoDB session has no recording; the console lists its commands (their
/// shape, never values), how each ended, and the ones the worker refused,
/// whatever order the events arrive in.
#[tokio::test(flavor = "multi_thread")]
async fn mongodb_sessions_list_their_commands() {
    let Some(db) = fresh_db().await else { return };
    let s = Uuid::now_v7();
    let find = event(
        EventKind::MongoCommand,
        s,
        DEVELOPER,
        json!({ "protocol": "mongodb", "phase": "forward", "resource": "catalog", "mongo_role": "read", "command": "find", "database": "orders", "collection": "customers", "summary": "{\"filter\":{\"email\":\"?\"}}", "redacted": true }),
    );
    let find_end = event(
        EventKind::MongoCommandEnd,
        s,
        DEVELOPER,
        json!({ "command_id": find.event_id, "status": "ok", "duration_ms": 12, "docs": 3 }),
    );
    let insert = event(
        EventKind::MongoCommand,
        s,
        DEVELOPER,
        json!({ "protocol": "mongodb", "phase": "forward", "command": "insert", "database": "orders", "collection": "customers", "summary": "{\"documents\":{\"count\":1}}" }),
    );
    let insert_end = event(
        EventKind::MongoCommandEnd,
        s,
        DEVELOPER,
        json!({ "command_id": insert.event_id, "status": "error", "duration_ms": 3, "error_code": 13, "error_code_name": "Unauthorized" }),
    );
    let refused = event(
        EventKind::MongoCommand,
        s,
        DEVELOPER,
        json!({ "protocol": "mongodb", "phase": "refused", "command": "find", "database": "billing", "reason": "database_not_granted", "error_code": 13 }),
    );
    // The end events arrive first, the batch is redelivered.
    store::project_events(
        &db,
        &[find_end.clone(), insert_end.clone(), refused.clone()],
    )
    .await
    .expect("first batch");
    store::project_events(&db, &[find, insert, refused, find_end, insert_end])
        .await
        .expect("second batch and redelivery");

    let list = store::db_statements(&db, s, 100).await.expect("commands");
    assert_eq!(list.len(), 3);
    let by = |text: &str| {
        list.iter()
            .find(|r| r.statement.as_deref() == Some(text))
            .unwrap_or_else(|| panic!("no row {text:?} in {list:?}"))
    };
    let found = by(r#"orders.customers {"filter":{"email":"?"}}"#);
    assert_eq!(found.status.as_deref(), Some("ok"));
    assert_eq!((found.rows, found.duration_ms), (Some(3), Some(12)));
    assert_eq!(found.statement_type.as_deref(), Some("find"));
    let failed = by(r#"orders.customers {"documents":{"count":1}}"#);
    assert_eq!(failed.status.as_deref(), Some("error"));
    assert_eq!(failed.error_code.as_deref(), Some("Unauthorized"));
    let denied = by("billing");
    assert_eq!(denied.status.as_deref(), Some("denied"));
    assert_eq!(denied.error.as_deref(), Some("database_not_granted"));

    let (total, errors) = store::db_session_counts(&db, s).await.expect("counts");
    assert_eq!((total, errors), (3, 2), "an error and a refusal");
}

/// A driver opens several connections per run. They share a group, and the
/// console shows one row for the run, with the commands of all of them. The
/// startup check (no traffic) isn't a connection, and a group id that names
/// someone else's sessions merges nothing, since it comes from the client.
#[tokio::test(flavor = "multi_thread")]
async fn connections_of_one_run_are_one_row() {
    let Some(db) = fresh_db().await else { return };
    let group = "0123456789abcdef0123456789abcdef";
    let mongo_start = |s: Uuid, user: &str, group: Option<&str>| {
        let mut data = json!({ "kind": "mongodb", "resource": "catalog", "mongo_role": "read", "worker_id": "w1", "proxy_id": "p1" });
        if let Some(group) = group {
            data["group"] = json!(group);
        }
        event(EventKind::SessionStart, s, user, data)
    };
    let mongo_end = |s: Uuid, user: &str, bytes: u64| {
        event(
            EventKind::SessionEnd,
            s,
            user,
            json!({ "kind": "mongodb", "resource": "catalog", "reason": "ended", "duration_ms": 1000, "bytes_in": bytes, "bytes_out": bytes }),
        )
    };
    let command = |s: Uuid, user: &str, name: &str| {
        event(
            EventKind::MongoCommand,
            s,
            user,
            json!({ "protocol": "mongodb", "phase": "forward", "command": name, "database": "orders", "summary": "{}" }),
        )
    };
    let (probe, main, monitor, rtt) = (
        Uuid::now_v7(),
        Uuid::now_v7(),
        Uuid::now_v7(),
        Uuid::now_v7(),
    );
    let (other_user, ungrouped) = (Uuid::now_v7(), Uuid::now_v7());
    let events = vec![
        mongo_start(probe, DEVELOPER, Some(group)),
        mongo_end(probe, DEVELOPER, 0),
        mongo_start(main, DEVELOPER, Some(group)),
        command(main, DEVELOPER, "find"),
        mongo_end(main, DEVELOPER, 500),
        mongo_start(monitor, DEVELOPER, Some(group)),
        command(monitor, DEVELOPER, "hello"),
        mongo_end(monitor, DEVELOPER, 300),
        mongo_start(rtt, DEVELOPER, Some(group)),
        mongo_end(rtt, DEVELOPER, 200),
        mongo_start(other_user, GUEST, Some(group)),
        command(other_user, GUEST, "insert"),
        mongo_end(other_user, GUEST, 100),
        mongo_start(ungrouped, DEVELOPER, None),
        mongo_end(ungrouped, DEVELOPER, 100),
    ];
    store::project_events(&db, &events).await.expect("project");

    let rows = |user: &str| {
        let filter = SessionFilter {
            username: Some(user.to_owned()),
            limit: 50,
            ..SessionFilter::default()
        };
        let db = db.clone();
        async move { store::list_sessions(&db, &filter).await.expect("list") }
    };
    let mine = rows(DEVELOPER).await;
    assert_eq!(
        mine.len(),
        2,
        "one row for the run, one for the ungrouped: {mine:?}"
    );
    let run = mine.iter().find(|r| r.connections == 3).expect("the run");
    assert_ne!(run.session_id, probe, "the empty startup check never leads");
    let ungrouped_row = mine
        .iter()
        .find(|r| r.session_id == ungrouped)
        .expect("ungrouped");
    assert_eq!(ungrouped_row.connections, 1);

    let theirs = rows(GUEST).await;
    assert_eq!(
        (theirs.len(), theirs[0].connections),
        (1, 1),
        "not merged across users"
    );

    let list = store::db_statements(&db, run.session_id, 100)
        .await
        .expect("commands");
    let mut names: Vec<_> = list
        .iter()
        .filter_map(|r| r.statement_type.clone())
        .collect();
    names.sort();
    assert_eq!(
        names,
        ["find", "hello"],
        "all the run's commands, none of the other user's"
    );
    assert_eq!(
        store::db_session_counts(&db, run.session_id)
            .await
            .expect("counts")
            .0,
        2
    );
}

/// A search session has no recording; the console lists its requests, how
/// each ended, and the ones policy refused, whatever order they arrive in.
#[tokio::test(flavor = "multi_thread")]
async fn search_sessions_list_their_requests() {
    let Some(db) = fresh_db().await else { return };
    let s = Uuid::now_v7();
    let ok = event(
        EventKind::SearchRequest,
        s,
        DEVELOPER,
        json!({ "method": "POST", "path": "/logs-1/_search", "api": "search", "class": "read", "indices": ["logs-1"], "resource": "logs", "engine_role": "read" }),
    );
    let ok_end = event(
        EventKind::SearchResponse,
        s,
        DEVELOPER,
        json!({ "request_id": ok.event_id, "status": 200, "outcome": "ok", "duration_ms": 12 }),
    );
    let missing = event(
        EventKind::SearchRequest,
        s,
        DEVELOPER,
        json!({ "method": "GET", "path": "/gone/_doc/h:0123", "api": "doc.get", "query": "pretty" }),
    );
    let missing_end = event(
        EventKind::SearchResponse,
        s,
        DEVELOPER,
        json!({ "request_id": missing.event_id, "status": 404, "outcome": "error", "duration_ms": 3, "error_type": "index_not_found_exception" }),
    );
    let refused = event(
        EventKind::AuthDenied,
        s,
        DEVELOPER,
        json!({ "action": "search", "method": "DELETE", "path": "/logs-1", "api": "index.manage", "class": "admin", "reason": "admin requests aren't allowed" }),
    );
    // The response may arrive before the request, and batches are redelivered.
    store::project_events(&db, &[ok_end.clone(), missing.clone(), refused.clone()])
        .await
        .expect("first batch");
    store::project_events(&db, &[ok, missing_end, missing, ok_end, refused])
        .await
        .expect("second batch and redelivery");

    let list = store::db_statements(&db, s, 100).await.expect("requests");
    let by_text = |t: &str| {
        list.iter()
            .find(|r| r.statement.as_deref() == Some(t))
            .unwrap_or_else(|| {
                panic!(
                    "{t}: {:?}",
                    list.iter().map(|r| &r.statement).collect::<Vec<_>>()
                )
            })
    };
    assert_eq!(list.len(), 3);
    let ok = by_text("POST /logs-1/_search");
    assert_eq!(
        (ok.status.as_deref(), ok.duration_ms),
        (Some("ok"), Some(12))
    );
    assert_eq!(ok.statement_type.as_deref(), Some("search"));
    let gone = by_text("GET /gone/_doc/h:0123?pretty");
    assert_eq!(gone.status.as_deref(), Some("error"));
    assert_eq!(gone.error_code.as_deref(), Some("404"));
    assert_eq!(gone.error.as_deref(), Some("index_not_found_exception"));
    let denied = by_text("DELETE /logs-1");
    assert_eq!(denied.status.as_deref(), Some("denied"));
    assert!(
        denied
            .error
            .as_deref()
            .unwrap_or_default()
            .contains("aren't allowed")
    );
    // Errors count refused and failed requests.
    assert_eq!(
        store::db_session_counts(&db, s).await.expect("counts"),
        (3, 2)
    );
    // An auth.denied that is not about search is not a request.
    let other = event(
        EventKind::AuthDenied,
        s,
        DEVELOPER,
        json!({ "action": "ssh", "resource": "web", "login": "root", "reason": "no" }),
    );
    store::project_events(&db, &[other]).await.expect("other");
    assert_eq!(
        store::db_statements(&db, s, 100)
            .await
            .expect("again")
            .len(),
        3
    );
}

/// `RabbitMQ` and Kafka sessions are listed like Redis ones (ADR-0037): names and
/// sizes, refused operations marked, and nothing that looks like content.
#[tokio::test(flavor = "multi_thread")]
async fn broker_sessions_list_their_operations() {
    let Some(db) = fresh_db().await else { return };
    let s = Uuid::now_v7();
    let publish = event(
        EventKind::MqOperation,
        s,
        DEVELOPER,
        json!({ "action": "publish", "resource": "events-rabbit-staging", "mq_user": "admin", "vhost": "/", "channel": 1, "exchange": "orders.x", "routing_key": "new", "size": 42 }),
    );
    let produce = event(
        EventKind::KafkaRequest,
        s,
        DEVELOPER,
        json!({ "api": "Produce", "api_key": 0, "version": 8, "kafka_user": "admin", "topics": [{ "name": "orders.new", "partitions": 2, "requests": 3, "bytes": 900 }], "requests": 3 }),
    );
    let refused = event(
        EventKind::AuthDenied,
        s,
        DEVELOPER,
        json!({ "action": "kafka", "operation": "Produce", "kafka_user": "consumer", "topics": ["payments"], "reason": "your role doesn't grant write on topic \"payments\"" }),
    );
    let other = event(
        EventKind::AuthDenied,
        s,
        DEVELOPER,
        json!({ "action": "ssh", "resource": "web", "login": "root", "reason": "no" }),
    );
    store::project_events(&db, &[refused.clone(), publish.clone()])
        .await
        .expect("first batch");
    store::project_events(&db, &[produce, other, publish, refused])
        .await
        .expect("second batch and redelivery");
    let list = store::db_statements(&db, s, 100).await.expect("operations");
    let texts: Vec<_> = list
        .iter()
        .map(|r| r.statement.as_deref().unwrap_or_default())
        .collect();
    assert_eq!(texts.len(), 3, "{texts:?}");
    assert!(
        texts.contains(&"publish vhost=/ exchange=orders.x key=new 42 B"),
        "{texts:?}"
    );
    assert!(texts.contains(&"Produce topics=orders.new"), "{texts:?}");
    assert!(texts.contains(&"Produce topics=payments"), "{texts:?}");
    let denied = list
        .iter()
        .find(|r| r.statement.as_deref() == Some("Produce topics=payments"))
        .expect("refused");
    assert_eq!(denied.status.as_deref(), Some("denied"));
    assert_eq!(
        store::db_session_counts(&db, s).await.expect("counts"),
        (3, 1)
    );
}

/// A client can put a NUL character in anything a protocol carries (`SELECT
/// 'a\0b'` over MySQL, a Redis key, an SSH command). Postgres refuses it in
/// `text` and `jsonb`; before this was handled, one such event failed its batch
/// on every retry and the console consumer held the audit spool until it filled.
#[tokio::test(flavor = "multi_thread")]
async fn an_event_with_a_nul_character_is_stored_with_the_rest_of_its_batch() {
    let Some(db) = fresh_db().await else { return };
    let id = Uuid::now_v7();
    let mut statement = event(
        EventKind::DbQuery,
        id,
        "dev\0eloper",
        json!({ "statement": "SELECT 'a\u{0}b'", "k\u{0}ey": ["x\u{0}"], "resource": "db-1" }),
    );
    statement.session_id = Some(id);
    store::project_events(&db, &[start(id), statement, end(id)])
        .await
        .expect("a NUL character must not fail the batch");
    let session = store::session(&db, id).await.expect("get").expect("row");
    assert_eq!(
        session.duration_ms,
        Some(1500),
        "the events after it were stored"
    );
    let stored: Vec<String> = sqlx::query_scalar("SELECT summary FROM audit_events")
        .fetch_all(&db)
        .await
        .expect("audit_events");
    assert_eq!(stored.len(), 3);
    assert!(stored.iter().all(|s| !s.contains('\0')));
}

const GRANT: &str = "0199d1c0-0000-7000-8000-000000000001";

/// A web event of request `id`, `seconds` after a shared start.
fn web(
    kind: EventKind,
    id: Uuid,
    login: Option<&str>,
    seconds: i64,
    extra: &serde_json::Value,
) -> Event {
    let mut data = json!({ "resource": "wiki", "host": "wiki.example.com", "method": "GET", "path": "/a", "actor_type": "user" });
    if let Some(login) = login {
        data["login_id"] = json!(login);
    }
    for (k, v) in extra.as_object().expect("object") {
        data[k] = v.clone();
    }
    let mut e = event(kind, id, DEVELOPER, data);
    e.time = *T0.get_or_init(time::OffsetDateTime::now_utc) + time::Duration::seconds(seconds);
    e
}

/// Everything the proxy writes for one answered request.
fn web_exchange(id: Uuid, login: Option<&str>, seconds: i64) -> Vec<Event> {
    vec![
        web(EventKind::WebRequest, id, login, seconds, &json!({})),
        web(
            EventKind::SessionStart,
            id,
            login,
            seconds,
            &json!({ "kind": "web", "worker_id": "w1", "proxy_id": "p1", "request_ids": [GRANT] }),
        ),
        web(
            EventKind::WebResponse,
            id,
            login,
            seconds,
            &json!({ "status": 200, "bytes_in": 10, "bytes_out": 100, "duration_ms": 0, "reason": "complete" }),
        ),
        web(
            EventKind::SessionEnd,
            id,
            login,
            seconds,
            &json!({ "kind": "web", "worker_id": "w1", "reason": "ended", "duration_ms": 0, "bytes_in": 900, "bytes_out": 900 }),
        ),
    ]
}

async fn all_sessions(db: &limen_control_plane::db::Db) -> Vec<store::SessionRow> {
    store::list_sessions(
        db,
        &SessionFilter {
            limit: 50,
            ..SessionFilter::default()
        },
    )
    .await
    .expect("sessions")
}

/// ADR-0062: a page load is dozens of requests, and one session.
#[tokio::test(flavor = "multi_thread")]
async fn one_login_on_one_web_app_is_one_session_however_its_events_arrive() {
    let Some(db) = fresh_db().await else { return };
    let ids = [Uuid::now_v7(), Uuid::now_v7(), Uuid::now_v7()];
    let mut events: Vec<Event> = (0i64..)
        .zip(ids)
        .flat_map(|(n, id)| web_exchange(id, Some("login-a"), n * 30))
        .collect();
    events.extend(web_exchange(Uuid::now_v7(), Some("login-b"), 0));

    // Backwards, then all of it again.
    events.reverse();
    store::project_events(&db, &events).await.expect("first");
    events.reverse();
    store::project_events(&db, &events).await.expect("again");

    let sessions = all_sessions(&db).await;
    assert_eq!(sessions.len(), 2, "{sessions:#?}");
    let a = sessions
        .iter()
        .find(|s| s.duration_ms == Some(60_000))
        .expect("the 60 second session");
    assert_eq!(a.kind.as_deref(), Some("web"));
    assert_eq!(a.resource.as_deref(), Some("wiki"));
    assert_eq!(a.username.as_deref(), Some(DEVELOPER));
    assert_eq!(a.worker_id.as_deref(), Some("w1"));
    assert_eq!(
        (a.bytes_in, a.bytes_out),
        (Some(30), Some(300)),
        "each response counts once"
    );
    assert!(a.active);
    let grants: Vec<String> =
        sqlx::query_scalar("SELECT request_ids FROM sessions WHERE session_id = $1")
            .bind(a.session_id)
            .fetch_one(&db)
            .await
            .expect("grants");
    assert_eq!(grants, [GRANT]);

    assert_eq!(
        store::web_session_counts(&db, a.session_id)
            .await
            .expect("counts"),
        (3, 0)
    );
    assert_eq!(
        store::web_requests(&db, a.session_id, 50)
            .await
            .expect("requests")
            .len(),
        3
    );
    // An audit event names the request: its link still finds the session.
    let by_request = store::session(&db, ids[1]).await.expect("lookup");
    assert_eq!(by_request.map(|s| s.session_id), Some(a.session_id));

    sqlx::query("INSERT INTO login_revocations (login_id, username) VALUES ('login-a', $1)")
        .bind(DEVELOPER)
        .execute(&db)
        .await
        .expect("logout");
    let after = store::session(&db, a.session_id).await.expect("lookup");
    assert!(!after.expect("session").active, "a logout ends it at once");
}

/// A proxy still on the last release does not name the login.
#[tokio::test(flavor = "multi_thread")]
async fn web_requests_of_an_older_proxy_are_one_session_a_day() {
    let Some(db) = fresh_db().await else { return };
    let midnight = time::macros::datetime!(2026-12-02 00:00 UTC);
    let (late, early) = (Uuid::now_v7(), Uuid::now_v7());
    let mut events = web_exchange(late, None, 0);
    // Asked before midnight, answered after it: still one session.
    for e in &mut events {
        e.time = midnight - time::Duration::seconds(1);
    }
    events[2].time = midnight + time::Duration::seconds(1);
    let mut next_day = web_exchange(early, None, 0);
    for e in &mut next_day {
        e.time = midnight + time::Duration::hours(9);
    }
    events.extend(next_day);
    store::project_events(&db, &events).await.expect("project");
    assert_eq!(all_sessions(&db).await.len(), 2);
}

#[tokio::test(flavor = "multi_thread")]
async fn an_open_websocket_keeps_its_web_session_live_and_counts_once() {
    let Some(db) = fresh_db().await else { return };
    let id = Uuid::now_v7();
    // Opened an hour ago, and nothing else since.
    let opened = [
        web(
            EventKind::WebRequest,
            id,
            Some("login-a"),
            -3600,
            &json!({ "websocket": true }),
        ),
        web(
            EventKind::WebResponse,
            id,
            Some("login-a"),
            -3600,
            &json!({ "status": 101, "bytes_in": 1, "bytes_out": 0, "duration_ms": 5, "reason": "websocket_upgrade" }),
        ),
    ];
    store::project_events(&db, &opened).await.expect("open");
    assert!(all_sessions(&db).await[0].active);

    let closed = web(
        EventKind::WebSocket,
        id,
        Some("login-a"),
        -1800,
        &json!({ "bytes_in": 50, "bytes_out": 70, "duration_ms": 1_800_000, "reason": "closed" }),
    );
    store::project_events(&db, std::slice::from_ref(&closed))
        .await
        .expect("close");
    store::project_events(&db, &[opened[1].clone(), closed])
        .await
        .expect("again");
    let s = &all_sessions(&db).await[0];
    assert!(!s.active);
    assert_eq!((s.bytes_in, s.bytes_out), (Some(50), Some(70)));
}
