//! How long the database keeps history (ADR-0060), against a real
//! PostgreSQL. Set `LIMEN_TEST_DATABASE_URL` to run them.

use std::time::Duration;

use limen_control_plane::db::{Db, locks};
use limen_control_plane::retention::{Periods, run, run_within};
use sqlx::Connection as _;
use uuid::Uuid;

const DAY: Duration = Duration::from_hours(24);

fn periods() -> Periods {
    Periods {
        activity: DAY * 30,
        sessions: DAY * 100,
        evidence: DAY * 200,
        policy_changes: DAY * 90,
    }
}

/// A migrated database with no control plane on it: its own cleanup job would
/// race the runs here.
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

async fn exec(db: &Db, sql: &str) {
    sqlx::raw_sql(sqlx::AssertSqlSafe(sql.to_owned()))
        .execute(db)
        .await
        .unwrap_or_else(|e| panic!("{sql}: {e}"));
}

/// The `username` (or its like) of what is left, sorted.
async fn left(db: &Db, table: &str, column: &str) -> Vec<String> {
    sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "SELECT {column} FROM {table} ORDER BY 1"
    )))
    .fetch_all(db)
    .await
    .expect("rows")
}

async fn session(db: &Db, name: &str, started: Option<i32>, ended: Option<i32>) {
    sqlx::query(
        "INSERT INTO sessions (session_id, username, started_at, ended_at)
         VALUES ($1, $2, now() - make_interval(days => $3), now() - make_interval(days => $4))",
    )
    .bind(Uuid::now_v7())
    .bind(name)
    .bind(started)
    .bind(ended)
    .execute(db)
    .await
    .expect("session");
}

#[tokio::test]
async fn ended_sessions_go_after_their_period_and_open_ones_never() {
    let Some(db) = &fresh_db().await else { return };
    session(db, "old", Some(101), Some(101)).await;
    session(db, "recent", Some(99), Some(99)).await;
    session(db, "started long ago, ended recently", Some(101), Some(99)).await;
    session(db, "still open", Some(101), None).await;
    session(db, "end lost", Some(131), None).await;
    session(db, "start lost, old", None, Some(101)).await;
    session(db, "start lost, recent", None, Some(1)).await;

    assert_eq!(run(db, &periods()).await.expect("run"), Some(3));
    assert_eq!(
        left(db, "sessions", "username").await,
        [
            "recent",
            "start lost, recent",
            "started long ago, ended recently",
            "still open"
        ]
    );

    // Zero keeps the rest for ever.
    let forever = Periods {
        sessions: Duration::ZERO,
        ..periods()
    };
    session(db, "ancient", Some(4000), Some(4000)).await;
    assert_eq!(run(db, &forever).await.expect("run"), Some(0));
}

#[tokio::test]
async fn evidence_goes_only_once_it_is_finished_and_old() {
    let Some(db) = &fresh_db().await else { return };
    // (who, status, days since it was decided, days since the grant ended)
    for (who, status, decided, grant_ended) in [
        ("old", "approved", 201, Some(201)),
        ("denied long ago", "denied", 201, None),
        ("recent", "approved", 10, Some(9)),
        ("grant ended recently", "approved", 201, Some(199)),
        ("pending", "pending", 201, None),
    ] {
        let id = Uuid::now_v7();
        exec(db, &format!(
            "INSERT INTO access_requests (id, requester, role, resource, duration_secs, status, created_at, expires_at, decided_at)
             VALUES ('{id}', '{who}', 'r', 'db', 60, '{status}', now() - interval '{decided} days', now() - interval '{decided} days',
                     CASE WHEN '{status}' = 'pending' THEN NULL ELSE now() - interval '{decided} days' END)"
        )).await;
        if let Some(ended) = grant_ended {
            exec(db, &format!(
                "INSERT INTO access_approvals (request_id, approver, decision) VALUES ('{id}', 'boss', 'approve');
                 INSERT INTO access_grants (request_id, username, role, resource, granted_at, expires_at, expiry_noted_at)
                 VALUES ('{id}', '{who}', 'r', 'db', now() - interval '{decided} days', now() - interval '{ended} days', now())"
            )).await;
        }
    }
    for (who, released) in [("lifted", "now() - interval '201 days'"), ("held", "NULL")] {
        exec(
            db,
            &format!(
                "INSERT INTO user_locks (id, username, reason, locked_by, locked_at, released_at)
             VALUES ('{}', '{who}', 'x', 'admin', now() - interval '300 days', {released})",
                Uuid::now_v7()
            ),
        )
        .await;
    }
    for (name, status) in [("done", "complete"), ("open", "open")] {
        exec(
            db,
            &format!(
                "INSERT INTO access_reviews (id, name, started_by, due_at, status, policy_digest)
             VALUES ('{}', '{name}', 'admin', now() - interval '201 days', '{status}', 'd')",
                Uuid::now_v7()
            ),
        )
        .await;
    }
    for (who, expires, lifted) in [
        ("lapsed", "now() - interval '201 days'", "NULL"),
        (
            "lifted early",
            "now() + interval '9 days'",
            "now() - interval '201 days'",
        ),
        ("in force", "now() + interval '9 days'", "NULL"),
    ] {
        exec(db, &format!(
            "INSERT INTO access_denies (id, username, role, reason, created_by, expires_at, lifted_at)
             VALUES ('{}', '{who}', 'r', 'x', 'admin', {expires}, {lifted})",
            Uuid::now_v7()
        )).await;
    }

    assert!(run(db, &periods()).await.expect("run").is_some());

    assert_eq!(
        left(db, "access_requests", "requester").await,
        ["grant ended recently", "pending", "recent"]
    );
    assert_eq!(
        left(db, "access_grants", "username").await,
        ["grant ended recently", "recent"]
    );
    assert_eq!(
        left(db, "access_approvals", "approver").await.len(),
        2,
        "approvals go with their request"
    );
    assert_eq!(left(db, "user_locks", "username").await, ["held"]);
    assert_eq!(left(db, "access_reviews", "name").await, ["open"]);
    assert_eq!(left(db, "access_denies", "username").await, ["in force"]);
}

#[tokio::test]
async fn a_backlog_bigger_than_a_batch_goes_in_one_run_and_only_on_one_replica() {
    let Some(db) = &fresh_db().await else { return };
    exec(
        db,
        "INSERT INTO sessions (session_id, username, started_at, ended_at)
         SELECT gen_random_uuid(), 'x', now() - interval '500 days', now() - interval '500 days'
         FROM generate_series(1, 12001)",
    )
    .await;

    let mut other = db.begin().await.expect("tx");
    sqlx::query("SELECT pg_advisory_xact_lock($1)")
        .bind(locks::RETENTION_JOB)
        .execute(&mut *other)
        .await
        .expect("lock");
    assert_eq!(run(db, &periods()).await.expect("run"), None);
    other.rollback().await.expect("rollback");

    assert_eq!(run(db, &periods()).await.expect("run"), Some(12_001));
}

#[tokio::test]
async fn a_slow_table_does_not_use_up_the_time_of_the_others() {
    let Some(db) = &fresh_db().await else { return };
    exec(
        db,
        "CREATE FUNCTION slow() RETURNS trigger LANGUAGE plpgsql AS
           $$ BEGIN PERFORM pg_sleep(2.2); RETURN NULL; END $$;
         CREATE TRIGGER slow BEFORE DELETE ON audit_events FOR EACH STATEMENT EXECUTE FUNCTION slow();
         INSERT INTO sessions (session_id, username, started_at, ended_at)
         SELECT gen_random_uuid(), 'x', now() - interval '500 days', now() - interval '500 days'
         FROM generate_series(1, 12001)",
    )
    .await;
    // Events come first and take longer than the budget on their own.
    let budget = Duration::from_secs(2);
    assert_eq!(
        run_within(db, &periods(), budget).await.expect("run"),
        Some(12_001)
    );
}
