//! The signed policy snapshot as components fetch it: whole when they need the
//! documents, without them when they hold those already, and in both cases with
//! everything admins shut off or granted. Set `LIMEN_TEST_DATABASE_URL` to run
//! them.

#![allow(clippy::large_futures)]

mod common;

use std::time::Duration;

use common::Harness;
use limen_control_plane::db::{self, ReportedTunnel};
use limen_proto::v1::policy_sync_client::PolicySyncClient;
use limen_proto::v1::{GetPolicySnapshotRequest, Signed};
use limen_session::snapshot::{PolicyCache, verify_snapshot};
use limen_tunnel::tls::Identity;

const ROLES: &str = include_str!("../../../examples/policy/shared/roles.yaml");

fn resource(name: &str) -> String {
    format!(
        "kind: resource\nversion: v1\nmetadata: {{ name: {name}, labels: {{ env: staging }} }}\n\
         spec:\n  ssh: {{ address: \"{name}:22\" }}\n  worker_selector: {{ pool: dev }}\n"
    )
}

async fn fetch(h: &Harness, who: &Identity, held: Vec<u8>) -> Signed {
    PolicySyncClient::new(h.channel(Some(who.clone())))
        .get_policy_snapshot(GetPolicySnapshotRequest {
            held_documents_sha256: held,
        })
        .await
        .expect("snapshot")
        .into_inner()
}

#[tokio::test(flavor = "multi_thread")]
async fn documents_are_sent_once_and_restrictions_every_time() {
    let Some(h) = Harness::start().await else {
        return;
    };
    let many: Vec<String> = (0..200).map(|i| resource(&format!("web-{i}"))).collect();
    h.set_policy(&[("roles.yaml", ROLES), ("web.yaml", &many.join("---\n"))]);
    let (_, proxy) = h.enroll_proxy().await;
    let ca = h.internal_ca();
    let cache = PolicyCache::new(Duration::from_secs(300), None);
    assert_eq!(cache.held_documents(), Vec::<u8>::new());

    let whole = fetch(&h, &proxy, cache.held_documents()).await;
    // What a component from before this asks for, and it can read the answer.
    let old = verify_snapshot(&whole, &ca).expect("a complete snapshot stands alone");
    assert!(old.policy.resource("web-7").is_some());
    cache.update(&whole, &ca).expect("update");

    // Nothing changed but a lock: the documents stay home, the lock arrives.
    sqlx::query("INSERT INTO user_locks (id, username, reason, locked_by) VALUES (gen_random_uuid(), 'mallory', 'r', 'ada')")
        .execute(&h.state.db)
        .await
        .expect("lock");
    let slim = fetch(&h, &proxy, cache.held_documents()).await;
    assert!(
        slim.payload.len() * 10 < whole.payload.len(),
        "{} of {} bytes",
        slim.payload.len(),
        whole.payload.len()
    );
    // It says nothing on its own: it can't be taken for an empty policy.
    assert!(verify_snapshot(&slim, &ca).is_err());
    let snapshot = cache.update(&slim, &ca).expect("update");
    assert!(snapshot.policy.resource("web-7").is_some());
    assert_eq!(
        snapshot.restrictions.blocks("Mallory", "l", "s"),
        verify_snapshot(&fetch(&h, &proxy, Vec::new()).await, &ca)
            .expect("complete")
            .restrictions
            .blocks("Mallory", "l", "s"),
    );
    assert!(snapshot.restrictions.blocks("mallory", "l", "s").is_some());

    // Other documents than the ones held: whole again.
    h.set_policy(&[("roles.yaml", ROLES), ("web.yaml", &resource("only"))]);
    let changed = fetch(&h, &proxy, cache.held_documents()).await;
    let standalone = verify_snapshot(&changed, &ca).expect("complete");
    assert!(standalone.policy.resource("web-7").is_none());
    assert!(standalone.policy.resource("only").is_some());

    // A digest nobody has, or something that isn't one, gets everything too.
    for held in [vec![7; 32], vec![1, 2, 3]] {
        let answer = fetch(&h, &proxy, held).await;
        verify_snapshot(&answer, &ca).expect("complete");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn one_query_reads_every_restriction_that_counts() {
    let Some(h) = Harness::start().await else {
        return;
    };
    let db = &h.state.db;
    for sql in [
        "INSERT INTO user_locks (id, username, reason, locked_by, released_at) VALUES
           (gen_random_uuid(), 'locked', '', 'a', NULL), (gen_random_uuid(), 'released', '', 'a', now())",
        "INSERT INTO session_kills (session_id, reason, killed_by, killed_at) VALUES
           ('killed', '', 'a', now()), ('long-ago', '', 'a', now() - interval '2 days')",
        "INSERT INTO login_revocations (login_id, username, revoked_at, expires_at) VALUES
           ('ended', 'u', now(), now() + interval '1 hour'),
           ('ended-old-style', 'u', now(), NULL),
           ('expired', 'u', now() - interval '3 days', now() - interval '2 days')",
        "INSERT INTO components (id, kind, revoked_at) VALUES
           ('worker-gone', 'worker', now()), ('worker-here', 'worker', NULL)",
        // The grant's request is somebody else's test.
        "ALTER TABLE access_grants DROP CONSTRAINT access_grants_request_id_fkey",
        "INSERT INTO access_grants (request_id, username, role, resource, expires_at, revoked_at) VALUES
           ('00000000-0000-0000-0000-000000000001', 'u', 'dba', 'db-1', to_timestamp(4000000000.9), NULL),
           (gen_random_uuid(), 'u', 'dba', 'db-2', now() - interval '1 second', NULL),
           (gen_random_uuid(), 'u', 'dba', 'db-3', now() + interval '1 hour', now())",
        "INSERT INTO access_denies (id, username, role, reason, created_by, expires_at, lifted_at) VALUES
           ('00000000-0000-0000-0000-000000000002', 'u', 'ops', '', 'a', to_timestamp(4000000000), NULL),
           (gen_random_uuid(), 'u', 'dev', '', 'a', now() + interval '1 hour', now()),
           (gen_random_uuid(), 'u', 'old', '', 'a', now() - interval '1 hour', NULL)",
    ] {
        sqlx::query(sql).execute(db).await.expect(sql);
    }
    let r = db::restrictions(db).await.expect("restrictions");
    let set = |names: &[&str]| names.iter().map(|n| (*n).to_owned()).collect();
    assert_eq!(r.locked_users, set(&["locked"]));
    assert_eq!(r.killed_sessions, set(&["killed"]));
    assert_eq!(r.revoked_logins, set(&["ended", "ended-old-style"]));
    assert_eq!(r.revoked_components, set(&["worker-gone"]));
    let [grant] = r.grants.as_slice() else {
        panic!("one grant counts: {:?}", r.grants);
    };
    assert_eq!(
        (
            grant.username.as_str(),
            grant.role.as_str(),
            grant.resource.as_str()
        ),
        ("u", "dba", "db-1")
    );
    assert_eq!(grant.request_id, "00000000-0000-0000-0000-000000000001");
    // Rounded down: a grant never lasts longer than the database says.
    assert_eq!(grant.expires_at_unix, 4_000_000_000);
    let [deny] = r.denies.as_slice() else {
        panic!("one override counts: {:?}", r.denies);
    };
    assert_eq!((deny.username.as_str(), deny.role.as_str()), ("u", "ops"));
    assert_eq!(deny.id, "00000000-0000-0000-0000-000000000002");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_proxy_reports_all_its_tunnels_at_once() {
    let Some(h) = Harness::start().await else {
        return;
    };
    let db = &h.state.db;
    sqlx::query(
        "INSERT INTO components (id, kind, revoked_at, last_seen_at) VALUES
           ('proxy-1', 'proxy', NULL, now() - interval '1 day'),
           ('proxy-2', 'proxy', NULL, now()),
           ('worker-a', 'worker', NULL, now() - interval '1 day'),
           ('worker-b', 'worker', NULL, now() - interval '1 day'),
           ('worker-gone', 'worker', now(), now() - interval '1 day')",
    )
    .execute(db)
    .await
    .expect("components");
    let tunnel = |id: &str, worker: &str| ReportedTunnel {
        tunnel_id: id.into(),
        worker_id: worker.into(),
        active_sessions: 3,
        max_sessions: 100,
    };
    let lease = Duration::from_secs(30);
    let report = [
        tunnel("t1", "worker-a"),
        tunnel("t2", "worker-a"),
        tunnel("t3", "worker-b"),
        tunnel("t4", "worker-gone"),
        tunnel("t5", "nobody"),
        tunnel("t6", "proxy-1"),
    ];
    let mut skipped = db::replace_tunnels(db, "proxy-1", Some("127.0.0.1:1"), &report, lease)
        .await
        .expect("report");
    skipped.sort();
    assert_eq!(skipped, ["nobody", "proxy-1", "worker-gone"]);
    let held = || async {
        let (components, tunnels) = db::list_components(db).await.expect("list");
        let day_old = components
            .iter()
            .filter(|c| c.last_seen_at < time::OffsetDateTime::now_utc() - time::Duration::hours(1))
            .map(|c| c.id.clone())
            .collect::<Vec<_>>();
        let mut ids: Vec<_> = tunnels.into_iter().map(|t| t.tunnel_id).collect();
        ids.sort();
        (ids, day_old)
    };
    let (ids, unseen) = held().await;
    assert_eq!(ids, ["t1", "t2", "t3"]);
    assert_eq!(unseen, ["worker-gone"], "a skipped worker isn't seen");

    // The next report replaces the last, and none means none.
    db::replace_tunnels(db, "proxy-1", Some("127.0.0.1:1"), &report[2..3], lease)
        .await
        .expect("report");
    assert_eq!(held().await.0, ["t3"]);
    db::replace_tunnels(db, "proxy-1", Some("127.0.0.1:1"), &[], lease)
        .await
        .expect("report");
    assert_eq!(held().await.0, Vec::<String>::new());

    // Two proxies with the same workers, reported in opposite orders, never
    // wait for each other in a circle.
    let (forward, backward) = (
        [tunnel("f1", "worker-a"), tunnel("f2", "worker-b")],
        [tunnel("b1", "worker-b"), tunnel("b2", "worker-a")],
    );
    for _ in 0..50 {
        let (one, two) = tokio::join!(
            db::replace_tunnels(db, "proxy-1", Some("127.0.0.1:1"), &forward, lease),
            db::replace_tunnels(db, "proxy-2", Some("127.0.0.1:2"), &backward, lease),
        );
        one.expect("no deadlock");
        two.expect("no deadlock");
    }
    assert_eq!(held().await.0, ["b1", "b2", "f1", "f2"]);
}
