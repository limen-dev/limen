//! Connection tests (ADR-0059): the control plane's half.
//!
//! An admin asks for a test of a resource in the policy in force, by name. A
//! connected worker that may serve it claims the test, tries to reach the
//! target its own policy snapshot names, and reports one of a fixed set of
//! outcomes. It goes through the database, which every replica shares, so the
//! replica the worker talks to needn't be the one serving the browser.

use std::collections::BTreeMap;

use limen_audit::{Context, EventKind};
use limen_proto::v1::ConnectionTestOutcome as Outcome;
use serde_json::json;
use sqlx::Row as _;
use time::OffsetDateTime;
use tonic::Status;
use uuid::Uuid;

use crate::db::Db;
use crate::state::{AppState, internal};

/// A test nobody claimed for this long is over: workers ask every 2 seconds.
const CLAIM_SECS: f64 = 15.0;
/// A test with no answer for this long is over. A worker spends at most 15
/// seconds on one, after up to [`CLAIM_SECS`] of waiting.
const ANSWER_SECS: f64 = 40.0;
/// Most tests one person may ask for in a minute.
const PER_MINUTE: i64 = 20;
/// Most tests one worker takes at a time.
const CLAIM_MAX: i64 = 4;

/// Ask for a test. The audit event comes first: a test that can't be
/// recorded doesn't happen.
pub async fn request(state: &AppState, actor: &str, resource: &str) -> Result<Uuid, Status> {
    let loaded = state.policy.current();
    if loaded.policy.resource(resource).is_none() {
        return Err(Status::not_found("there is no such resource"));
    }
    let db_error = |e| internal("asking for a connection test", e);
    // One at a time per resource: a second click joins the test that runs.
    let running: Option<Uuid> = sqlx::query_scalar(
        "SELECT id FROM connection_tests WHERE resource = $1 AND finished_at IS NULL
           AND requested_at > now() - make_interval(
             secs => CASE WHEN claimed_at IS NULL THEN $2 ELSE $3 END)
         ORDER BY requested_at DESC LIMIT 1",
    )
    .bind(resource)
    .bind(CLAIM_SECS)
    .bind(ANSWER_SECS)
    .fetch_optional(&state.db)
    .await
    .map_err(db_error)?;
    if let Some(id) = running {
        return Ok(id);
    }
    let recent: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM connection_tests WHERE requested_by = $1
           AND requested_at > now() - interval '1 minute'",
    )
    .bind(actor)
    .fetch_one(&state.db)
    .await
    .map_err(db_error)?;
    if recent >= PER_MINUTE {
        return Err(Status::resource_exhausted(
            "too many connection tests; wait a minute and try again",
        ));
    }
    let id = Uuid::now_v7();
    state
        .audit
        .emit(
            EventKind::ResourceTest,
            Context {
                user: Some(actor.to_owned()),
                session_id: None,
            },
            json!({ "test_id": id, "resource": resource, "version": loaded.version, "via": "console" }),
        )
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "audit unavailable; refusing a connection test");
            Status::unavailable("the audit trail can't record the test, so it wasn't run")
        })?;
    sqlx::query(
        "INSERT INTO connection_tests (id, resource, policy_version, requested_by) VALUES ($1, $2, $3, $4)",
    )
    .bind(id)
    .bind(resource)
    .bind(loaded.version)
    .bind(actor)
    .execute(&state.db)
    .await
    .map_err(db_error)?;
    Ok(id)
}

/// A test a worker took.
#[derive(Debug)]
pub struct Claimed {
    pub id: Uuid,
    pub resource: String,
    pub policy_version: i64,
}

/// Hand `worker_id` the waiting tests of resources its labels may serve.
pub async fn claim(
    state: &AppState,
    worker_id: &str,
    labels: &BTreeMap<String, String>,
) -> Result<Vec<Claimed>, sqlx::Error> {
    let waiting: Vec<(Uuid, String)> = sqlx::query_as(
        "SELECT id, resource FROM connection_tests WHERE claimed_at IS NULL
           AND requested_at > now() - make_interval(secs => $1) ORDER BY requested_at LIMIT 200",
    )
    .bind(CLAIM_SECS)
    .fetch_all(&state.db)
    .await?;
    if waiting.is_empty() {
        return Ok(Vec::new());
    }
    let loaded = state.policy.current();
    let ids: Vec<Uuid> = waiting
        .into_iter()
        .filter(|(_, resource)| loaded.policy.worker_may_serve(resource, labels))
        .map(|(id, _)| id)
        .collect();
    // Two workers may ask at once: each test goes to one of them.
    sqlx::query(
        "UPDATE connection_tests SET worker_id = $1, claimed_at = now() WHERE id IN (
           SELECT id FROM connection_tests WHERE id = ANY($2) AND claimed_at IS NULL
           ORDER BY requested_at LIMIT $3 FOR UPDATE SKIP LOCKED)
         RETURNING id, resource, policy_version",
    )
    .bind(worker_id)
    .bind(&ids)
    .bind(CLAIM_MAX)
    .fetch_all(&state.db)
    .await?
    .iter()
    .map(|r| {
        Ok(Claimed {
            id: r.try_get("id")?,
            resource: r.try_get("resource")?,
            policy_version: r.try_get("policy_version")?,
        })
    })
    .collect()
}

/// Record the answer, once, and only from the worker that took the test.
pub async fn report(
    db: &Db,
    worker_id: &str,
    id: Uuid,
    outcome: Outcome,
) -> Result<bool, sqlx::Error> {
    Ok(sqlx::query(
        "UPDATE connection_tests SET outcome = $3, finished_at = now()
         WHERE id = $1 AND worker_id = $2 AND finished_at IS NULL",
    )
    .bind(id)
    .bind(worker_id)
    .bind(outcome.as_str_name())
    .execute(db)
    .await?
    .rows_affected()
        == 1)
}

/// Where a test stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Progress {
    /// Waiting for a worker, or a worker is on it.
    Running,
    Done(Outcome),
    /// No connected worker took it.
    NoWorker,
    /// A worker took it and never answered.
    NoAnswer,
}

#[derive(Debug, Clone)]
pub struct TestRow {
    pub progress: Progress,
    pub worker_id: Option<String>,
    pub requested_by: String,
    pub requested_at: OffsetDateTime,
}

/// The newest test of `resource`.
pub async fn latest(db: &Db, resource: &str) -> Result<Option<TestRow>, sqlx::Error> {
    let row = sqlx::query(
        "SELECT worker_id, requested_by, requested_at, outcome, claimed_at IS NOT NULL AS claimed,
                requested_at > now() - make_interval(secs => $2) AS claimable,
                requested_at > now() - make_interval(secs => $3) AS answerable
         FROM connection_tests WHERE resource = $1 ORDER BY requested_at DESC LIMIT 1",
    )
    .bind(resource)
    .bind(CLAIM_SECS)
    .bind(ANSWER_SECS)
    .fetch_optional(db)
    .await?;
    let Some(r) = row else { return Ok(None) };
    let outcome: Option<String> = r.try_get("outcome")?;
    let progress = match outcome {
        Some(name) => Progress::Done(Outcome::from_str_name(&name).unwrap_or(Outcome::Unspecified)),
        None => match (
            r.try_get("claimed")?,
            r.try_get("claimable")?,
            r.try_get("answerable")?,
        ) {
            (true, _, true) | (false, true, _) => Progress::Running,
            (true, _, false) => Progress::NoAnswer,
            (false, false, _) => Progress::NoWorker,
        },
    };
    Ok(Some(TestRow {
        progress,
        worker_id: r.try_get("worker_id")?,
        requested_by: r.try_get("requested_by")?,
        requested_at: r.try_get("requested_at")?,
    }))
}
