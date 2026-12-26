//! How long the database keeps history (ADR-0060). The audit sinks are the
//! record and have their own retention, set on the bucket; nothing here
//! touches them.

use std::time::{Duration, Instant};

use crate::config::Config;
use crate::db::{Db, locks};

/// Rows deleted per statement, so no delete holds its locks for long.
const BATCH: u64 = 5_000;

/// How long one run keeps deleting by one rule before leaving the rest to the
/// next run. Per rule, so a backlog in one table never starves the others.
const BUDGET: Duration = Duration::from_secs(20);

/// Access reviews call access unused after 90 days without a session, so
/// sessions are kept at least that long.
pub const MIN_SESSIONS: Duration = Duration::from_hours(24 * 90);

/// Below this, today's activity could go before anyone has looked at it.
pub const MIN_ACTIVITY: Duration = Duration::from_hours(24);

/// The periods, from the flags. Zero keeps that history for ever.
#[derive(Debug, Clone, Copy)]
pub struct Periods {
    pub activity: Duration,
    pub sessions: Duration,
    pub evidence: Duration,
    pub policy_changes: Duration,
}

impl Periods {
    #[must_use]
    pub fn of(config: &Config) -> Self {
        Self {
            activity: config.activity_retention,
            sessions: config.session_retention,
            evidence: config.evidence_retention,
            policy_changes: config.policy_change_retention,
        }
    }

    /// Refuses periods that would make other features give wrong answers.
    pub fn check(&self) -> Result<(), String> {
        if !self.sessions.is_zero() && self.sessions < MIN_SESSIONS {
            return Err(
                "--session-retention must be at least 90d (or 0s to keep sessions for ever): access reviews judge what is unused over 90 days"
                    .into(),
            );
        }
        if !self.activity.is_zero() && self.activity < MIN_ACTIVITY {
            return Err("--activity-retention must be at least 1d (or 0s for ever)".into());
        }
        if !self.sessions.is_zero() && (self.activity.is_zero() || self.activity > self.sessions) {
            return Err(
                "--activity-retention is longer than --session-retention: what was done in a session would outlive the session it belongs to"
                    .into(),
            );
        }
        Ok(())
    }
}

/// Refuses an `--evidence-retention` shorter than a schedule that reads the
/// evidence it deletes. The scheduled self-test and access review each start
/// when no run is newer than their interval, so deleting the last run early
/// starts the next one early: hourly self-tests, or a review every 30 days
/// instead of every 90. Zero (kept for ever, or schedule off) passes.
pub fn check_schedules(
    evidence: Duration,
    selftest_interval: Duration,
    review_interval: Duration,
) -> Result<(), String> {
    if evidence.is_zero() {
        return Ok(());
    }
    for (flag, interval) in [
        ("--selftest-interval", selftest_interval),
        ("--review-interval", review_interval),
    ] {
        if evidence < interval {
            return Err(format!(
                "--evidence-retention is shorter than {flag}: the last scheduled run would be deleted before the next one is due, and a new one would start early"
            ));
        }
    }
    Ok(())
}

/// Whether history kept for `kept` covers the last `days` days.
#[must_use]
pub fn covers(kept: Duration, days: u32) -> bool {
    kept.is_zero() || kept >= Duration::from_hours(24 * u64::from(days))
}

/// `(what the metric calls it, the statement)`: `$1` is the period in
/// seconds, `$2` the batch size. Order matters: grants before their requests.
type Rule = (&'static str, &'static str);

const ACTIVITY: &[Rule] = &[
    (
        "audit_events",
        "DELETE FROM audit_events WHERE ctid IN (SELECT ctid FROM audit_events WHERE at < now() - make_interval(secs => $1) LIMIT $2)",
    ),
    (
        "db_statements",
        "DELETE FROM db_statements WHERE ctid IN (SELECT ctid FROM db_statements WHERE at < now() - make_interval(secs => $1) LIMIT $2)",
    ),
    (
        "kube_requests",
        "DELETE FROM kube_requests WHERE ctid IN (SELECT ctid FROM kube_requests WHERE at < now() - make_interval(secs => $1) LIMIT $2)",
    ),
    (
        "web_requests",
        "DELETE FROM web_requests WHERE ctid IN (SELECT ctid FROM web_requests WHERE at < now() - make_interval(secs => $1) LIMIT $2)",
    ),
];

const SESSIONS: &[Rule] = &[
    // An open session is never removed. One with no end 30 days past the
    // period is a row whose end was lost, not a session.
    (
        "sessions",
        "DELETE FROM sessions WHERE ctid IN (SELECT ctid FROM sessions
           WHERE started_at < now() - make_interval(secs => $1)
             AND (ended_at < now() - make_interval(secs => $1)
                  OR (ended_at IS NULL AND started_at < now() - make_interval(secs => $1, days => 30)))
           LIMIT $2)",
    ),
    // An end whose start never arrived.
    (
        "sessions",
        "DELETE FROM sessions WHERE ctid IN (SELECT ctid FROM sessions
           WHERE started_at IS NULL AND ended_at < now() - make_interval(secs => $1) LIMIT $2)",
    ),
];

const EVIDENCE: &[Rule] = &[
    (
        "access_grants",
        "DELETE FROM access_grants WHERE request_id IN (SELECT request_id FROM access_grants
           WHERE COALESCE(revoked_at, expires_at) < now() - make_interval(secs => $1)
             AND (revoked_at IS NOT NULL OR expiry_noted_at IS NOT NULL) LIMIT $2)",
    ),
    // Approvals go with their request.
    (
        "access_requests",
        "DELETE FROM access_requests WHERE id IN (SELECT r.id FROM access_requests r
           WHERE r.status <> 'pending' AND COALESCE(r.decided_at, r.expires_at) < now() - make_interval(secs => $1)
             AND NOT EXISTS (SELECT 1 FROM access_grants g WHERE g.request_id = r.id) LIMIT $2)",
    ),
    // Items go with their review.
    (
        "access_reviews",
        "DELETE FROM access_reviews WHERE id IN (SELECT id FROM access_reviews
           WHERE status <> 'open' AND COALESCE(completed_at, due_at) < now() - make_interval(secs => $1) LIMIT $2)",
    ),
    (
        "access_denies",
        "DELETE FROM access_denies WHERE id IN (SELECT id FROM access_denies
           WHERE LEAST(lifted_at, expires_at) < now() - make_interval(secs => $1) LIMIT $2)",
    ),
    // Only locks that were lifted.
    (
        "user_locks",
        "DELETE FROM user_locks WHERE id IN (SELECT id FROM user_locks
           WHERE released_at < now() - make_interval(secs => $1) LIMIT $2)",
    ),
    (
        "selftest_runs",
        "DELETE FROM selftest_runs WHERE id IN (SELECT id FROM selftest_runs
           WHERE status <> 'running' AND started_at < now() - make_interval(secs => $1) LIMIT $2)",
    ),
];

const POLICY_CHANGES: &[Rule] = &[(
    "policy_changes",
    "DELETE FROM policy_changes WHERE id IN (SELECT id FROM policy_changes
       WHERE decided_at < now() - make_interval(secs => $1) AND state NOT IN ('pending', 'applying') LIMIT $2)",
)];

/// Delete what has outlived its period, in batches, on one replica at a time.
/// Returns how many rows went; `None` if another replica is at it.
pub async fn run(db: &Db, periods: &Periods) -> Result<Option<u64>, sqlx::Error> {
    run_within(db, periods, BUDGET).await
}

/// [`run`] with another time budget per rule, for tests.
pub async fn run_within(
    db: &Db,
    periods: &Periods,
    budget: Duration,
) -> Result<Option<u64>, sqlx::Error> {
    // The lock lives as long as this transaction; the deletes commit one by one.
    let mut guard = db.begin().await?;
    let locked: bool = sqlx::query_scalar("SELECT pg_try_advisory_xact_lock($1)")
        .bind(locks::RETENTION_JOB)
        .fetch_one(&mut *guard)
        .await?;
    if !locked {
        return Ok(None);
    }
    let limit = i64::try_from(BATCH).unwrap_or(i64::MAX);
    let mut deleted = 0;
    for (period, rules) in [
        (periods.activity, ACTIVITY),
        (periods.sessions, SESSIONS),
        (periods.evidence, EVIDENCE),
        (periods.policy_changes, POLICY_CHANGES),
    ] {
        if period.is_zero() {
            continue;
        }
        for (table, sql) in rules {
            let started = Instant::now();
            loop {
                let went = sqlx::query(*sql)
                    .bind(period.as_secs_f64())
                    .bind(limit)
                    .execute(db)
                    .await?
                    .rows_affected();
                if went > 0 {
                    metrics::counter!("limen_retention_deleted_total", "table" => *table)
                        .increment(went);
                }
                deleted += went;
                if went < BATCH || started.elapsed() > budget {
                    break;
                }
            }
        }
    }
    guard.commit().await?;
    Ok(Some(deleted))
}

#[cfg(test)]
mod tests {
    use super::*;

    const DAY: Duration = Duration::from_hours(24);

    fn periods(activity: u32, sessions: u32) -> Periods {
        Periods {
            activity: DAY * activity,
            sessions: DAY * sessions,
            evidence: DAY * 400,
            policy_changes: DAY * 90,
        }
    }

    #[test]
    fn periods_that_would_mislead_other_features_are_refused() {
        for (activity, sessions, ok) in [
            (30, 400, true),
            (90, 90, true),
            (30, 0, true),
            (0, 0, true),
            (30, 89, false),
            (0, 400, false),
            (401, 400, false),
        ] {
            assert_eq!(
                periods(activity, sessions).check().is_ok(),
                ok,
                "activity {activity} d, sessions {sessions} d"
            );
        }
        let mut hour = periods(1, 400);
        hour.activity = Duration::from_hours(1);
        assert!(hour.check().is_err());
    }

    #[test]
    fn evidence_must_outlive_the_schedules_that_read_it() {
        let ok = |evidence: u32, selftest: u32, review: u32| {
            check_schedules(DAY * evidence, DAY * selftest, DAY * review).is_ok()
        };
        assert!(ok(400, 1, 90), "the defaults");
        assert!(ok(90, 1, 90), "equal to the longest interval");
        assert!(ok(0, 1, 90), "kept for ever");
        assert!(ok(30, 1, 0), "reviews off");
        assert!(!ok(30, 1, 90), "a review would start every 30 days");
        assert!(!ok(400, 401, 0), "self-tests too");
        assert!(
            check_schedules(Duration::from_hours(1), DAY, Duration::ZERO).is_err(),
            "a self-test would run every hour"
        );
    }

    #[test]
    fn a_window_is_covered_only_by_history_at_least_as_long() {
        assert!(covers(Duration::ZERO, 365), "kept for ever");
        assert!(covers(DAY * 90, 90));
        assert!(!covers(DAY * 90, 91));
    }
}
