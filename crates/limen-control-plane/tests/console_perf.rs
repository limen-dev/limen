//! What the console's pages cost with a long history behind them: 300,000
//! sessions and a million audit events. Not a test of anything, so it is
//! ignored; run it on two builds to compare them:
//!
//! ```text
//! cargo test --release -p limen-control-plane --test console_perf -- --ignored --nocapture
//! ```

#![allow(clippy::large_futures, clippy::print_stdout)]

mod common;

use std::time::{Duration, Instant};

use axum::body::Body;
use axum::http::{Request, StatusCode};
use common::Harness;
use limen_control_plane::console;
use limen_control_plane::console::store::{ConsoleSession, create_console_session};
use limen_tunnel::tls::Identity;
use tower::ServiceExt as _;

const TOKEN: &str = "test-console-token-perf";
const ROLES: &str = include_str!("../../../examples/policy/shared/roles.yaml");
const ROUNDS: usize = 15;

fn get(uri: &str, proxy: &Identity) -> Request<Body> {
    let mut request = Request::builder()
        .header(limen_proto::relay::FORWARDED, "1")
        .uri(uri)
        .header("cookie", format!("{}={TOKEN}", console::SESSION_COOKIE))
        .header("sec-fetch-site", "same-origin")
        .header("accept-encoding", "gzip")
        .body(Body::empty())
        .expect("request");
    request.extensions_mut().insert(limen_tunnel::PeerInfo {
        remote_addr: None,
        server_name: None,
        client_certs: proxy.certs.clone(),
    });
    request
}

fn resources() -> String {
    use std::fmt::Write as _;
    let mut yaml = String::new();
    for i in 0..200 {
        let _ = write!(
            yaml,
            "---\nkind: resource\nversion: v1\nmetadata: {{ name: web-{i}, labels: {{ env: dev }} }}\n\
             spec:\n  ssh: {{ address: \"web-{i}:22\" }}\n  worker_selector: {{ pool: dev }}\n"
        );
    }
    yaml
}

async fn seed(h: &Harness) {
    for sql in [
        "INSERT INTO users (username, subject, roles, groups)
         SELECT 'user-' || i, 's' || i, '{dev}', '{dev}' FROM generate_series(1, 2000) i
         ON CONFLICT DO NOTHING",
        "INSERT INTO sessions (session_id, username, kind, resource, login, started_at, ended_at, end_reason, actor_type)
         SELECT gen_random_uuid(), 'user-' || (i % 2000 + 1), 'ssh', 'web-' || (i % 200), 'ubuntu',
                now() - make_interval(secs => i * 20), now() - make_interval(secs => i * 20 - 10), 'client', 'user'
           FROM generate_series(1, 300000) i",
        "INSERT INTO audit_events (event_id, at, kind, username, summary)
         SELECT gen_random_uuid(), now() - make_interval(secs => i * 6),
                (ARRAY['session.start','session.end','auth.login','auth.denied','db.query'])[i % 5 + 1],
                'user-' || (i % 2000 + 1), 'resource=web-' || (i % 200)
           FROM generate_series(1, 1000000) i",
        "ANALYZE",
    ] {
        sqlx::query(sql).execute(&h.state.db).await.expect("seed");
    }
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "a measurement, not a test"]
async fn console_pages() {
    let Some(h) = Harness::start().await else {
        panic!("set LIMEN_TEST_DATABASE_URL to measure");
    };
    h.set_policy(&[("roles.yaml", ROLES), ("perf.yaml", &resources())]);
    let (_, proxy) = h.enroll_proxy().await;
    seed(&h).await;
    create_console_session(
        &h.state.db,
        &console::hash(TOKEN),
        &ConsoleSession {
            username: "ada".into(),
            roles: vec!["limen:admin".into()],
            login_id: "l-ada".into(),
            csrf: "c".into(),
            expires_at: time::OffsetDateTime::now_utc() + time::Duration::hours(1),
        },
    )
    .await
    .expect("session");
    let router = console::router(h.state.clone());
    for uri in [
        "/console/",
        "/console/resources",
        "/console/resources/web-1",
        "/console/sessions",
        "/console/audit",
        "/console/users",
        "/console/workers",
        "/console/static/console.css",
        "/console/static/console.js",
        "/console/static/icons.svg",
    ] {
        let mut took: Vec<Duration> = Vec::with_capacity(ROUNDS);
        let mut size = 0;
        for _ in 0..=ROUNDS {
            let started = Instant::now();
            let response = router
                .clone()
                .oneshot(get(uri, &proxy))
                .await
                .expect("response");
            assert_eq!(response.status(), StatusCode::OK, "{uri}");
            size = axum::body::to_bytes(response.into_body(), usize::MAX)
                .await
                .expect("body")
                .len();
            took.push(started.elapsed());
        }
        // The first one fills caches.
        took.remove(0);
        took.sort_unstable();
        println!(
            "{uri}: p50 {:?}, max {:?}, {size} bytes",
            took[ROUNDS / 2],
            took[ROUNDS - 1]
        );
    }
}
