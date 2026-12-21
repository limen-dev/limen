//! `limen-control-plane unlock-user` (ADR-0061): lift a user's lock from the
//! server, for when no admin is left who can sign in. It needs the control
//! plane's database credentials, so whoever runs it could already change the
//! row by hand; this way it is audited.
//!
//! The command only writes a request. A running replica carries it out, because
//! the audit spool belongs to that process and an unlock must not stand
//! without its event.

use std::time::Duration;

use limen_core::secret::Secret;
use sqlx::Row;
use tokio::sync::watch;
use uuid::Uuid;

use crate::db::Db;
use crate::services::ops;
use crate::state::AppState;

/// The actor of an unlock made on the server.
pub const ACTOR: &str = "system:server-recovery";
const EVERY: Duration = Duration::from_secs(3);
/// How long the command waits for a replica to carry out its request.
const WAIT: Duration = Duration::from_secs(30);

/// `limen-control-plane unlock-user`.
#[derive(Debug, clap::Parser)]
#[command(
    name = "limen-control-plane unlock-user",
    about = "Unlock a user from the server, when no admin can sign in to do it. Audited as system:server-recovery"
)]
pub struct UnlockArgs {
    /// The user to unlock, such as `alice@example.com`.
    pub username: String,

    /// Why, for the audit trail.
    #[arg(long)]
    pub reason: String,

    #[arg(long, env = "LIMEN_DATABASE_URL", hide_env_values = true, value_parser = crate::config::parse_secret)]
    pub database_url: Secret<String>,
}

/// Ask a running replica to unlock the user, and wait until it has.
pub async fn unlock(args: UnlockArgs) -> anyhow::Result<String> {
    let reason = ops::clean_reason(&args.reason).map_err(|e| anyhow::anyhow!("{}", e.message()))?;
    let username = args.username.trim();
    anyhow::ensure!(!username.is_empty(), "a user name is required");
    // Not `db::connect`: this command must not migrate the database.
    let db = sqlx::postgres::PgPoolOptions::new()
        .max_connections(1)
        .acquire_timeout(Duration::from_secs(10))
        .connect(args.database_url.expose())
        .await?;
    let outcome = request(&db, username, &reason, WAIT).await?;
    match outcome.as_deref() {
        Some("unlocked") => Ok(format!("{username} is unlocked and can sign in again")),
        Some("not_locked") => anyhow::bail!(
            "{username} is not locked (`limen login` shows the name to use); nothing was changed"
        ),
        Some(other) => anyhow::bail!("not unlocked: {other}"),
        None => anyhow::bail!(
            "no running control plane picked the request up within {} s, so it was withdrawn; nothing was changed",
            WAIT.as_secs()
        ),
    }
}

/// Write a request and wait for its outcome. `None`: nobody took it in time,
/// and it was withdrawn.
pub async fn request(
    db: &Db,
    username: &str,
    reason: &str,
    wait: Duration,
) -> Result<Option<String>, sqlx::Error> {
    let id = Uuid::now_v7();
    sqlx::query("INSERT INTO recovery_requests (id, username, reason) VALUES ($1, $2, $3)")
        .bind(id)
        .bind(username)
        .bind(reason)
        .execute(db)
        .await?;
    let deadline = tokio::time::Instant::now() + wait;
    while tokio::time::Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(500)).await;
        let outcome: Option<String> =
            sqlx::query_scalar("SELECT outcome FROM recovery_requests WHERE id = $1")
                .bind(id)
                .fetch_one(db)
                .await?;
        if outcome.is_some() {
            return Ok(outcome);
        }
    }
    // Waits for a replica that has just taken it.
    sqlx::query_scalar(
        "UPDATE recovery_requests SET done_at = COALESCE(done_at, now()),
                outcome = COALESCE(outcome, 'withdrawn')
         WHERE id = $1 RETURNING NULLIF(outcome, 'withdrawn')",
    )
    .bind(id)
    .fetch_one(db)
    .await
}

/// Carry out the requests made on the server. Returns how many were taken.
pub async fn carry_out(state: &AppState) -> Result<usize, sqlx::Error> {
    let mut tx = state.db.begin().await?;
    let rows = sqlx::query(
        "SELECT id, username, reason FROM recovery_requests
         WHERE done_at IS NULL AND requested_at > now() - interval '10 minutes'
         ORDER BY requested_at LIMIT 10 FOR UPDATE SKIP LOCKED",
    )
    .fetch_all(&mut *tx)
    .await?;
    for r in &rows {
        let (username, reason): (String, String) = (r.try_get("username")?, r.try_get("reason")?);
        let actor = ops::Actor {
            username: ACTOR,
            via: "server",
        };
        let outcome = match ops::unlock_user_because(state, actor, &username, Some(&reason)).await {
            Ok(true) => "unlocked".to_owned(),
            Ok(false) => "not_locked".to_owned(),
            Err(e) => e.message().to_owned(),
        };
        sqlx::query("UPDATE recovery_requests SET done_at = now(), outcome = $2 WHERE id = $1")
            .bind(r.try_get::<Uuid, _>("id")?)
            .bind(outcome)
            .execute(&mut *tx)
            .await?;
    }
    tx.commit().await?;
    Ok(rows.len())
}

/// The background job (every replica runs it; row locks keep them apart).
pub async fn job(state: AppState, mut shutdown: watch::Receiver<bool>) {
    let mut tick = tokio::time::interval(EVERY);
    loop {
        tokio::select! {
            _ = tick.tick() => {}
            _ = shutdown.changed() => return,
        }
        if let Err(e) = carry_out(&state).await {
            tracing::warn!(error = %e, "looking for recovery requests failed");
        }
    }
}
