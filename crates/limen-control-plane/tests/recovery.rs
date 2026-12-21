//! `limen-control-plane unlock-user` (ADR-0061) against a real PostgreSQL and a
//! running control plane. Set `LIMEN_TEST_DATABASE_URL` to run them.

mod common;

use std::time::Duration;

use common::Harness;
use limen_audit::EventKind;
use limen_control_plane::db;
use limen_control_plane::recovery::{ACTOR, request};
use limen_testkit::users::ADMIN;

#[tokio::test]
async fn a_locked_admin_is_unlocked_from_the_server_and_it_is_audited() {
    let Some(h) = Harness::start().await else {
        return;
    };
    let pool = &h.state.db;
    db::lock_user(pool, ADMIN, "a mistake", "someone@example.com")
        .await
        .expect("lock");
    h.login(ADMIN, &["admins"])
        .await
        .expect_err("an admin's lock isn't lifted by signing in");

    let wait = Duration::from_secs(20);
    let outcome = request(pool, ADMIN, "the only admin locked themselves", wait)
        .await
        .expect("request");
    assert_eq!(outcome.as_deref(), Some("unlocked"));
    assert!(!db::is_locked(pool, ADMIN).await.expect("lock"));
    h.login(ADMIN, &["admins"]).await.expect("signs in again");
    let events: Vec<_> = h
        .audit_events()
        .await
        .into_iter()
        .filter(|e| e.kind == EventKind::UserUnlock)
        .collect();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].data["by"], ACTOR);
    assert_eq!(events[0].data["via"], "server");
    assert_eq!(events[0].data["target_user"], ADMIN);
    assert_eq!(events[0].data["reason"], "the only admin locked themselves");

    // Someone who isn't locked: said so, and nothing is audited.
    let outcome = request(pool, ADMIN, "again", wait).await.expect("request");
    assert_eq!(outcome.as_deref(), Some("not_locked"));
}

#[tokio::test]
async fn an_old_request_is_never_carried_out() {
    let Some(h) = Harness::start().await else {
        return;
    };
    let pool = &h.state.db;
    db::lock_user(pool, ADMIN, "on purpose", "someone@example.com")
        .await
        .expect("lock");
    sqlx::query(
        "INSERT INTO recovery_requests (id, username, reason, requested_at)
         VALUES (gen_random_uuid(), $1, 'stale', now() - interval '11 minutes')",
    )
    .bind(ADMIN)
    .execute(pool)
    .await
    .expect("insert");
    tokio::time::sleep(Duration::from_secs(5)).await;
    assert!(db::is_locked(pool, ADMIN).await.expect("lock"));
}
