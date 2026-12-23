//! IdP-driven offboarding (ADR-0047).
//!
//! A login that handed over a refresh token is checked against the IdP every
//! few minutes. The IdP refusing the token ends that login (its person was
//! deactivated, or the IdP session was revoked); a refreshed ID token that no
//! longer grants a role the login relied on ends it too. Not reaching the IdP
//! keeps sessions and alerts, unless the deployment fails closed.
//!
//! The refresh token is sealed with AES-256-GCM under `--idp-token-key`, bound
//! to its login id, and never returned by any API, logged, or audited.

use std::collections::BTreeSet;
use std::time::Duration;

use aws_lc_rs::aead::{AES_256_GCM, Aad, LessSafeKey, NONCE_LEN, Nonce, UnboundKey};
use limen_audit::{Context, EventKind};
use limen_core::secret::Secret;
use serde_json::json;
use sqlx::Row;
use time::OffsetDateTime;
use tokio::sync::watch;

use crate::config::IdpCheckFailure;
use crate::db::Db;
use crate::http_client::HttpClient;
use crate::services::ops;
use crate::state::AppState;

/// Logins claimed per tick, so one slow IdP cannot hold a whole fleet's checks.
const BATCH: i64 = 50;
/// The most one IdP call may take (the HTTP client's timeout).
const CALL_TIMEOUT: Duration = Duration::from_secs(10);
/// The name on the lock a deactivation places. A lock by this name is lifted
/// when the IdP vouches for the person again at their next sign-in; any other
/// lock (an admin's) is never touched.
pub const LOCK_ACTOR: &str = "system:idp-check";

/// Whether a lock was placed by the IdP (its check, or SCIM) rather than an
/// admin. Such a lock lifts itself when the IdP vouches for the person again.
#[must_use]
pub fn placed_by_idp(locked_by: &str) -> bool {
    locked_by == LOCK_ACTOR || locked_by == crate::scim::ACTOR
}
/// How often a replica looks for due logins.
const TICK: Duration = Duration::from_secs(20);

/// Whether refresh tokens are kept and checked: a key is set and the interval
/// is not zero.
#[must_use]
pub fn enabled(config: &crate::config::Config) -> bool {
    config.idp_token_key.is_some() && !config.idp_check_interval.is_zero()
}

// ---- sealing ----------------------------------------------------------------

/// `nonce (12) || ciphertext || tag`, with the login id as associated data so
/// a sealed token cannot be moved to another login's row.
pub fn seal(key: &[u8; 32], login_id: &str, token: &str) -> Result<Vec<u8>, String> {
    let sealing = LessSafeKey::new(UnboundKey::new(&AES_256_GCM, key).map_err(|e| e.to_string())?);
    let mut nonce = [0u8; NONCE_LEN];
    aws_lc_rs::rand::fill(&mut nonce).map_err(|e| e.to_string())?;
    let mut buf = token.as_bytes().to_vec();
    sealing
        .seal_in_place_append_tag(
            Nonce::assume_unique_for_key(nonce),
            Aad::from(login_id.as_bytes()),
            &mut buf,
        )
        .map_err(|e| e.to_string())?;
    let mut out = nonce.to_vec();
    out.extend_from_slice(&buf);
    Ok(out)
}

/// The inverse of [`seal`]. `None` for a wrong key, a different login id, or
/// damaged bytes.
#[must_use]
pub fn open(key: &[u8; 32], login_id: &str, sealed: &[u8]) -> Option<Secret<String>> {
    if sealed.len() < NONCE_LEN + AES_256_GCM.tag_len() {
        return None;
    }
    let (nonce, rest) = sealed.split_at(NONCE_LEN);
    let opening = LessSafeKey::new(UnboundKey::new(&AES_256_GCM, key).ok()?);
    let mut buf = rest.to_vec();
    let plain = opening
        .open_in_place(
            Nonce::try_assume_unique_for_key(nonce).ok()?,
            Aad::from(login_id.as_bytes()),
            &mut buf,
        )
        .ok()?;
    String::from_utf8(plain.to_vec()).ok().map(Secret::new)
}

// ---- storage ----------------------------------------------------------------

/// A login due for a check.
#[derive(Debug, Clone)]
pub struct Tracked {
    pub login_id: String,
    pub username: String,
    pub refresh_token: Vec<u8>,
    pub groups: Vec<String>,
    pub expires_at: OffsetDateTime,
    pub last_ok_at: OffsetDateTime,
}

/// Seconds to the next check: the interval, spread by up to ±10% so a fleet
/// that logged in together does not ask the IdP together.
fn jittered_secs(interval: Duration) -> f64 {
    let spread = (rand::random::<f64>() - 0.5) * 0.2;
    interval.as_secs_f64() * (1.0 + spread)
}

/// Keep a login's sealed refresh token for checking.
pub async fn track(
    db: &Db,
    login_id: &str,
    username: &str,
    sealed: &[u8],
    groups: &[String],
    expires_at: OffsetDateTime,
    interval: Duration,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO idp_logins (login_id, username, refresh_token, groups, expires_at, next_check_at)
         VALUES ($1, $2, $3, $4, $5, now() + make_interval(secs => $6))
         ON CONFLICT (login_id) DO NOTHING",
    )
    .bind(login_id)
    .bind(username)
    .bind(sealed)
    .bind(groups)
    .bind(expires_at)
    .bind(jittered_secs(interval))
    .execute(db)
    .await
    .map(|_| ())
}

/// Record where a person came from and whether this login is checked.
pub async fn note_user(
    db: &Db,
    username: &str,
    issuer: &str,
    checked: bool,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE users SET issuer = $2,
                source = CASE WHEN source = 'scim' THEN 'scim' ELSE 'idp_login' END,
                idp_status = CASE WHEN $3 THEN 'ok' ELSE 'unchecked' END,
                idp_checked_at = CASE WHEN $3 THEN now() ELSE NULL END
         WHERE username = $1 AND actor_type = 'user'",
    )
    .bind(username)
    .bind(issuer)
    .bind(checked)
    .execute(db)
    .await
    .map(|_| ())
}

/// How long a claim holds its rows, in seconds. It must outlast a whole
/// batch of slow calls, so it is spread only upward (by up to 10%): a
/// downward spread could let another replica re-claim the tail of a batch
/// still being checked.
fn claim_secs(interval: Duration) -> f64 {
    let claim_for = interval.max(CALL_TIMEOUT * u32::try_from(BATCH).unwrap_or(50) + CALL_TIMEOUT);
    claim_for.as_secs_f64() * (1.0 + rand::random::<f64>() * 0.1)
}

/// Claim the logins due for a check, pushing their next check out first, so
/// replicas never take the same login and a crash mid-check only delays it.
async fn claim_due(db: &Db, interval: Duration) -> Result<Vec<Tracked>, sqlx::Error> {
    // Long enough that a whole batch of slow calls finishes before another
    // replica can claim the same rows: two redemptions of one rotating token
    // would make the second look like a refusal.
    sqlx::query(
        "UPDATE idp_logins SET next_check_at = now() + make_interval(secs => $2)
         WHERE login_id IN (
             SELECT login_id FROM idp_logins WHERE next_check_at <= now()
             ORDER BY next_check_at LIMIT $1 FOR UPDATE SKIP LOCKED)
         RETURNING login_id, username, refresh_token, groups, expires_at, last_ok_at",
    )
    .bind(BATCH)
    .bind(claim_secs(interval))
    .fetch_all(db)
    .await?
    .iter()
    .map(|r| {
        Ok(Tracked {
            login_id: r.try_get("login_id")?,
            username: r.try_get("username")?,
            refresh_token: r.try_get("refresh_token")?,
            groups: r.try_get("groups")?,
            expires_at: r.try_get("expires_at")?,
            last_ok_at: r.try_get("last_ok_at")?,
        })
    })
    .collect()
}

/// Whether the same person has a later login that is still being checked.
async fn has_newer_login(db: &Db, t: &Tracked) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT EXISTS (
             SELECT 1 FROM idp_logins n JOIN idp_logins t ON t.login_id = $1
             WHERE lower(n.username) = lower(t.username)
               AND n.created_at > t.created_at AND n.expires_at > now())",
    )
    .bind(&t.login_id)
    .fetch_one(db)
    .await
}

async fn forget(db: &Db, login_id: &str) -> Result<(), sqlx::Error> {
    sqlx::query("DELETE FROM idp_logins WHERE login_id = $1")
        .bind(login_id)
        .execute(db)
        .await
        .map(|_| ())
}

/// Drop the token of a login that has ended (logout) or run out.
pub async fn forget_login(db: &Db, login_id: &str) -> Result<(), sqlx::Error> {
    forget(db, login_id).await
}

/// Remember the groups the IdP reports for a person now, for the console to
/// compare with what they had at their last sign-in.
async fn note_groups(db: &Db, username: &str, groups: &[String]) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE users SET idp_groups = $2, idp_groups_at = now()
         WHERE lower(username) = lower($1) AND actor_type = 'user'",
    )
    .bind(username)
    .bind(groups)
    .execute(db)
    .await
    .map(|_| ())
}

/// Access the person's current groups would give or take away at their next
/// sign-in, against the roles they had at their last: `(gained, lost)`.
#[must_use]
pub fn pending_roles(
    state: &AppState,
    roles_now: &[String],
    idp_groups: Option<&[String]>,
) -> (Vec<String>, Vec<String>) {
    let Some(groups) = idp_groups else {
        return (Vec::new(), Vec::new());
    };
    let will_have = roles_of(state, groups);
    let have: BTreeSet<String> = roles_now.iter().cloned().collect();
    (
        will_have.difference(&have).cloned().collect(),
        have.difference(&will_have).cloned().collect(),
    )
}

/// Keep the refresh token the IdP just handed out in place of the one used.
async fn store_rotated(db: &Db, login_id: &str, sealed: &[u8]) -> Result<(), sqlx::Error> {
    sqlx::query("UPDATE idp_logins SET refresh_token = $2 WHERE login_id = $1")
        .bind(login_id)
        .bind(sealed)
        .execute(db)
        .await
        .map(|_| ())
}

async fn mark_ok(db: &Db, t: &Tracked, next: Duration) -> Result<(), sqlx::Error> {
    // The groups stay those the login was issued with: a role gained since
    // and lost again was never this login's.
    sqlx::query(
        "UPDATE idp_logins SET last_ok_at = now(),
                next_check_at = now() + make_interval(secs => $2)
         WHERE login_id = $1",
    )
    .bind(&t.login_id)
    .bind(jittered_secs(next))
    .execute(db)
    .await?;
    set_status(db, &t.username, "ok").await
}

async fn set_status(db: &Db, username: &str, status: &str) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE users SET idp_status = $2, idp_checked_at = now()
         WHERE lower(username) = lower($1) AND actor_type = 'user'",
    )
    .bind(username)
    .bind(status)
    .execute(db)
    .await
    .map(|_| ())
}

/// Whether the user's status was already `check_failed`, so a long outage
/// raises one event per person and not one per check.
async fn already_failing(db: &Db, username: &str) -> bool {
    sqlx::query_scalar::<_, bool>(
        "SELECT idp_status = 'check_failed' FROM users WHERE lower(username) = lower($1)",
    )
    .bind(username)
    .fetch_optional(db)
    .await
    .ok()
    .flatten()
    .unwrap_or(false)
}

// ---- the IdP ------------------------------------------------------------------

/// What a refresh grant told us.
#[derive(Debug, PartialEq, Eq)]
pub enum Answer {
    /// The IdP still vouches. The ID token and rotated refresh token, if sent.
    Valid {
        id_token: Option<Secret<String>>,
        refresh_token: Option<Secret<String>>,
    },
    /// The IdP refused the token (`invalid_grant`): the person is deactivated
    /// or the IdP session was revoked or expired.
    Refused(String),
    /// Could not be asked, or the answer made no sense.
    Unreachable(String),
}

/// Read a token endpoint's reply.
#[must_use]
pub fn interpret(status: u16, body: &[u8]) -> Answer {
    let json: serde_json::Value = serde_json::from_slice(body).unwrap_or_default();
    let text = |k: &str| json.get(k).and_then(|v| v.as_str()).map(str::to_owned);
    let secret = |k: &str| text(k).map(Secret::new);
    if status == 200 {
        return if text("id_token").is_some() || text("access_token").is_some() {
            Answer::Valid {
                id_token: secret("id_token"),
                refresh_token: secret("refresh_token"),
            }
        } else {
            Answer::Unreachable("the token endpoint answered without a token".into())
        };
    }
    match text("error").as_deref() {
        Some("invalid_grant") => Answer::Refused(text("error_description").map_or_else(
            || "invalid_grant".to_owned(),
            |d| {
                format!(
                    "invalid_grant: {}",
                    d.chars()
                        .filter(|c| !c.is_control())
                        .take(200)
                        .collect::<String>()
                )
            },
        )),
        Some(other) => Answer::Unreachable(format!("token endpoint error: {other}")),
        None => Answer::Unreachable(format!("token endpoint answered {status}")),
    }
}

/// Talks to the IdP's token endpoint.
#[derive(Debug)]
pub struct Idp {
    http: HttpClient,
    endpoint: tokio::sync::Mutex<Option<String>>,
}

impl Idp {
    pub fn new() -> Result<Self, reqwest::Error> {
        Ok(Self {
            http: HttpClient::new()?,
            endpoint: tokio::sync::Mutex::new(None),
        })
    }

    /// The `token_endpoint`, from discovery, moved to the internal base URL
    /// when the IdP is reached at another address (as the JWKS is).
    async fn token_endpoint(&self, state: &AppState) -> Result<String, String> {
        let mut cached = self.endpoint.lock().await;
        if let Some(e) = cached.as_ref() {
            return Ok(e.clone());
        }
        let c = &state.config;
        let public = c.oidc_issuer.trim_end_matches('/');
        let internal = c
            .oidc_internal_url
            .as_deref()
            .unwrap_or(public)
            .trim_end_matches('/');
        let url = format!("{internal}/.well-known/openid-configuration");
        let doc: serde_json::Value = self
            .http
            .inner()
            .get(&url)
            .send()
            .await
            .and_then(reqwest::Response::error_for_status)
            .map_err(|e| format!("discovery: {e}"))?
            .json()
            .await
            .map_err(|e| format!("discovery: {e}"))?;
        let endpoint = doc
            .get("token_endpoint")
            .and_then(|v| v.as_str())
            .ok_or("discovery has no token_endpoint")?;
        let endpoint = match endpoint.strip_prefix(public) {
            Some(path) => format!("{internal}{path}"),
            None => endpoint.to_owned(),
        };
        *cached = Some(endpoint.clone());
        Ok(endpoint)
    }

    pub async fn refresh(&self, state: &AppState, refresh_token: &str) -> Answer {
        let endpoint = match self.token_endpoint(state).await {
            Ok(e) => e,
            Err(e) => return Answer::Unreachable(e),
        };
        let reply = self
            .http
            .inner()
            .post(&endpoint)
            .form(&[
                ("grant_type", "refresh_token"),
                ("refresh_token", refresh_token),
                ("client_id", state.config.oidc_client_id.as_str()),
            ])
            .send()
            .await;
        let reply = match reply {
            Ok(r) => r,
            Err(e) => return Answer::Unreachable(format!("token endpoint: {}", e.without_url())),
        };
        let status = reply.status().as_u16();
        match reply.bytes().await {
            Ok(b) if b.len() <= 256 * 1024 => interpret(status, &b),
            Ok(_) => Answer::Unreachable("the token endpoint's reply was too large".into()),
            Err(e) => Answer::Unreachable(format!("token endpoint: {}", e.without_url())),
        }
    }
}

// ---- deciding -----------------------------------------------------------------

/// The roles `groups` map to under the current policy.
pub(crate) fn roles_of(state: &AppState, groups: &[String]) -> BTreeSet<String> {
    state
        .policy
        .current()
        .policy
        .roles_for_groups(
            groups.iter().map(String::as_str),
            &state.config.bootstrap_admin_groups,
        )
        .into_iter()
        .collect()
}

/// Roles a login had that its person's current groups no longer give.
#[must_use]
pub fn lost(before: &BTreeSet<String>, after: &BTreeSet<String>) -> Vec<String> {
    before.difference(after).cloned().collect()
}

/// Browser sessions are not tracked logins and keep the roles of their
/// sign-in: end those of `username` that hold a role `groups` no longer give.
async fn end_console_sessions_beyond(
    state: &AppState,
    username: &str,
    groups: &[String],
    reason: &str,
) {
    let keep: Vec<String> = roles_of(state, groups).into_iter().collect();
    match crate::console::store::delete_console_sessions_beyond(&state.db, username, &keep).await {
        Ok(0) => {}
        Ok(n) => {
            tracing::info!(user = %username, sessions = n, reason, "ended console sessions that held a role the user lost");
        }
        Err(e) => {
            tracing::error!(error = %e, user = %username, reason, "couldn't end the console sessions of a user who lost a role");
        }
    }
}

/// End a login, audited first: if the event cannot be written the login
/// stays and the next check tries again.
async fn end_login(state: &AppState, t: &Tracked, reason: &str, deactivated: bool) {
    let emitted = state
        .audit
        .emit(
            EventKind::IdpOffboard,
            Context {
                user: Some(t.username.clone()),
                session_id: None,
            },
            json!({
                "action": "revoke_login",
                "login_id": t.login_id,
                "reason": reason,
                "deactivated": deactivated,
            }),
        )
        .await;
    if let Err(e) = emitted {
        tracing::error!(error = %e, user = %t.username, "audit unavailable; not ending the login yet");
        return;
    }
    if let Err(e) = crate::db::revoke_login(&state.db, &t.login_id, &t.username, t.expires_at).await
    {
        tracing::error!(error = %e, user = %t.username, "ending a login failed");
        return;
    }
    let _ = forget(&state.db, &t.login_id).await;
    if deactivated {
        // Lock them, so what a login does not cover (console and web sessions,
        // logins that sent no refresh token) ends too. The lock lifts itself
        // when the IdP vouches for them at their next sign-in.
        let lock_reason: String = format!("deactivated in the identity provider: {reason}")
            .chars()
            .filter(|c| !c.is_control())
            .take(400)
            .collect();
        if let Err(e) = crate::services::ops::lock_user(
            state,
            crate::services::ops::Actor {
                username: LOCK_ACTOR,
                via: "idp",
            },
            &t.username,
            &lock_reason,
        )
        .await
        {
            tracing::error!(error = %e, user = %t.username, "locking a deactivated person failed");
        }
        // Their other logins will be refused too: ask now, not in minutes.
        let _ = sqlx::query(
            "UPDATE idp_logins SET next_check_at = now() WHERE lower(username) = lower($1)",
        )
        .bind(&t.username)
        .execute(&state.db)
        .await;
        let _ = set_status(&state.db, &t.username, "offboarded").await;
    }
    metrics::counter!("limen_idp_offboards_total", "deactivated" => deactivated.to_string())
        .increment(1);
    tracing::warn!(user = %t.username, login = %t.login_id, reason, "login ended by the identity provider check");
}

/// End the stored logins of a person at once: all of them (`new_groups` is
/// `None`), or those that rely on a role `new_groups` no longer give. For
/// SCIM, which learns of a deactivation or a group change before any check
/// would. Returns how many were ended. Logins that sent no refresh token are
/// not tracked here; a lock covers those.
pub async fn end_logins_of(
    state: &AppState,
    username: &str,
    new_groups: Option<&[String]>,
    reason: &str,
) -> usize {
    // A deactivation (`new_groups == None`) locks, and a lock ends them all.
    if let Some(now) = new_groups {
        end_console_sessions_beyond(state, username, now, reason).await;
    }
    let rows = sqlx::query(
        "SELECT login_id, username, refresh_token, groups, expires_at, last_ok_at
         FROM idp_logins WHERE lower(username) = lower($1)",
    )
    .bind(username)
    .fetch_all(&state.db)
    .await;
    let rows = match rows {
        Ok(rows) => rows,
        Err(e) => {
            tracing::error!(error = %e, user = %username, reason, "couldn't read the logins to end; they stay signed in until the next IdP check");
            return 0;
        }
    };
    let mut ended = 0;
    for r in &rows {
        let Ok(t) = (|| -> Result<Tracked, sqlx::Error> {
            Ok(Tracked {
                login_id: r.try_get("login_id")?,
                username: r.try_get("username")?,
                refresh_token: r.try_get("refresh_token")?,
                groups: r.try_get("groups")?,
                expires_at: r.try_get("expires_at")?,
                last_ok_at: r.try_get("last_ok_at")?,
            })
        })() else {
            continue;
        };
        let why = match new_groups {
            None => reason.to_owned(),
            Some(now) => {
                let gone = lost(&roles_of(state, &t.groups), &roles_of(state, now));
                if gone.is_empty() {
                    continue;
                }
                format!(
                    "{reason}: no longer in a group granting {}",
                    gone.join(", ")
                )
            }
        };
        end_login(state, &t, &why, false).await;
        ended += 1;
    }
    ended
}

/// The IdP answered and vouches for the person, but its token has no groups
/// claim, so a group removal cannot be seen. Not an outage: the login counts as
/// confirmed (so `--idp-check-failure=closed` does not end it), the console says
/// what is not being checked, and one alert is raised until the claim returns.
async fn groups_missing(state: &AppState, t: &Tracked, why: &str) {
    metrics::counter!("limen_idp_checks_total", "outcome" => "groups_missing").increment(1);
    tracing::warn!(user = %t.username, why, "identity provider sent no groups claim");
    let _ = sqlx::query(
        "UPDATE idp_logins SET last_ok_at = now(),
                next_check_at = now() + make_interval(secs => $2)
         WHERE login_id = $1",
    )
    .bind(&t.login_id)
    .bind(jittered_secs(state.config.idp_check_interval))
    .execute(&state.db)
    .await;
    let seen: bool = sqlx::query_scalar(
        "SELECT idp_status = 'groups_missing' FROM users WHERE lower(username) = lower($1)",
    )
    .bind(&t.username)
    .fetch_optional(&state.db)
    .await
    .ok()
    .flatten()
    .unwrap_or(false);
    if !seen {
        let _ = state
            .audit
            .emit(
                EventKind::IdpCheckFailed,
                Context {
                    user: Some(t.username.clone()),
                    session_id: None,
                },
                json!({ "login_id": t.login_id, "reason": why, "kind": "groups_missing" }),
            )
            .await;
    }
    let _ = set_status(&state.db, &t.username, "groups_missing").await;
}

async fn check_failed(state: &AppState, t: &Tracked, why: &str) {
    metrics::counter!("limen_idp_checks_total", "outcome" => "failed").increment(1);
    tracing::warn!(user = %t.username, why, "identity provider check failed");
    let grace_over = state.config.idp_check_failure == IdpCheckFailure::Closed
        && OffsetDateTime::now_utc() - t.last_ok_at
            > time::Duration::try_from(state.config.idp_check_grace)
                .unwrap_or(time::Duration::HOUR);
    if grace_over {
        end_login(
            state,
            t,
            "the identity provider could not be reached within the grace period",
            false,
        )
        .await;
        return;
    }
    if !already_failing(&state.db, &t.username).await {
        let _ = state
            .audit
            .emit(
                EventKind::IdpCheckFailed,
                Context {
                    user: Some(t.username.clone()),
                    session_id: None,
                },
                json!({ "login_id": t.login_id, "reason": why,
                        "failure_mode": format!("{:?}", state.config.idp_check_failure).to_lowercase() }),
            )
            .await;
    }
    // Ask again at the usual interval, not the longer claim.
    let _ = sqlx::query(
        "UPDATE idp_logins SET next_check_at = now() + make_interval(secs => $2) WHERE login_id = $1",
    )
    .bind(&t.login_id)
    .bind(jittered_secs(state.config.idp_check_interval))
    .execute(&state.db)
    .await;
    let _ = set_status(&state.db, &t.username, "check_failed").await;
}

/// What the last people checked got for an answer.
#[derive(Debug, PartialEq, Eq)]
struct Recent {
    refused: i64,
    checked: i64,
    /// The brake is already on: someone was held for it.
    held: bool,
}

/// The newest answers about people other than `username`, at most
/// `4 * limit - 1` of them (`username` makes the last one). `within` is the
/// longest a login lives: in a small team the first refusals must still count
/// at the last one's every check, or the brake would wear off. In a larger
/// one, newer answers push them out. An IdP that couldn't be asked is no
/// answer.
async fn recent_answers(
    db: &Db,
    username: &str,
    limit: u32,
    within: Duration,
) -> Result<Recent, sqlx::Error> {
    let row = sqlx::query(
        "SELECT count(*) FILTER (WHERE idp_status IN ('refused', 'offboarded')) AS refused,
                count(*) AS checked, COALESCE(bool_or(idp_status = 'refused'), false) AS held
         FROM (SELECT idp_status FROM users
               WHERE actor_type = 'user' AND lower(username) <> lower($1)
                 AND idp_status IN ('ok', 'groups_missing', 'refused', 'offboarded')
                 AND idp_checked_at > now() - make_interval(secs => $2)
               ORDER BY idp_checked_at DESC LIMIT $3) recent",
    )
    .bind(username)
    .bind(within.as_secs_f64())
    .bind(i64::from(limit) * 4 - 1)
    .fetch_one(db)
    .await?;
    Ok(Recent {
        refused: row.try_get("refused")?,
        checked: row.try_get("checked")?,
        held: row.try_get("held")?,
    })
}

/// The brake (ADR-0061): too many people were refused at once to believe they
/// all left. This one stays signed in and is asked about again; one alert is
/// raised when it starts. A person who really left can't sign in again (the
/// IdP decides that), and their login still ends when it expires.
async fn hold(state: &AppState, t: &Tracked, why: &str, recent: &Recent) {
    metrics::counter!("limen_idp_checks_total", "outcome" => "held").increment(1);
    let (refused, checked) = (recent.refused + 1, recent.checked + 1);
    tracing::error!(user = %t.username, why, refused, checked, "the identity provider refused many people at once; not locking them");
    if !recent.held {
        let _ = state
            .audit
            .emit(
                EventKind::IdpCheckFailed,
                Context {
                    user: Some(t.username.clone()),
                    session_id: None,
                },
                json!({ "login_id": t.login_id, "kind": "mass_refusal",
                        "refused": refused, "checked": checked,
                        "limit": state.config.idp_mass_refusal,
                        "reason": format!("the identity provider refused {refused} of the last {checked} people checked, so nobody else is locked until that stops; the last answer was {why}") }),
            )
            .await;
    }
    let _ = sqlx::query(
        "UPDATE idp_logins SET next_check_at = now() + make_interval(secs => $2) WHERE login_id = $1",
    )
    .bind(&t.login_id)
    .bind(jittered_secs(state.config.idp_check_interval))
    .execute(&state.db)
    .await;
    let _ = set_status(&state.db, &t.username, "refused").await;
}

/// Check one login.
async fn check_one(state: &AppState, idp: &Idp, key: &[u8; 32], t: Tracked) {
    let Some(token) = open(key, &t.login_id, &t.refresh_token) else {
        // The key changed or the row is damaged: nothing to check with.
        tracing::warn!(login = %t.login_id, "cannot open a sealed refresh token; dropping it");
        let _ = forget(&state.db, &t.login_id).await;
        return;
    };
    match idp.refresh(state, token.expose()).await {
        Answer::Refused(why) => {
            metrics::counter!("limen_idp_checks_total", "outcome" => "refused").increment(1);
            let newer = match has_newer_login(&state.db, &t).await {
                Ok(newer) => newer,
                Err(e) => {
                    tracing::error!(error = %e, user = %t.username, "looking for a newer login failed; not ending this one yet");
                    return;
                }
            };
            // An IdP may keep one refresh token per person and client (Dex
            // does), so signing in again elsewhere uses up the older login's.
            // Only the newest login's refusal says the person is gone. That
            // login keeps its own schedule (so within one interval): making it
            // due now could redeem a token another replica is redeeming.
            let limit = state.config.idp_mass_refusal;
            if !newer && limit > 0 {
                match recent_answers(&state.db, &t.username, limit, state.config.max_cert_ttl).await
                {
                    Ok(recent) if recent.refused + 1 >= i64::from(limit) => {
                        hold(state, &t, &why, &recent).await;
                        return;
                    }
                    Ok(_) => {}
                    Err(e) => {
                        tracing::error!(error = %e, user = %t.username, "counting recent refusals failed; not ending this login yet");
                        return;
                    }
                }
            }
            let reason = if newer {
                format!(
                    "the identity provider refused the session ({why}); they have signed in again since, so they are not locked"
                )
            } else {
                format!("the identity provider refused the session ({why})")
            };
            end_login(state, &t, &reason, !newer).await;
        }
        Answer::Unreachable(why) => check_failed(state, &t, &why).await,
        Answer::Valid {
            id_token,
            refresh_token,
        } => {
            // The IdP may have rotated the refresh token, which uses the old
            // one up. Keep the new one before anything below can return, or a
            // check that only fails on the ID token would strand the login
            // with a token the IdP now calls claimed.
            if let Some(next) = refresh_token.and_then(|r| seal(key, &t.login_id, r.expose()).ok())
                && let Err(e) = store_rotated(&state.db, &t.login_id, &next).await
            {
                tracing::warn!(error = %e, "storing a rotated refresh token");
            }
            if let Some(raw) = id_token {
                match state.oidc.verify(raw.expose().clone(), None).await {
                    Ok(id) => {
                        if !id.username.eq_ignore_ascii_case(&t.username) {
                            end_login(
                                state,
                                &t,
                                "the refreshed ID token is for another user",
                                false,
                            )
                            .await;
                            return;
                        }
                        // A token with no groups claim at all is not "no groups":
                        // many IdPs leave the claim out when a filter matches none.
                        // For a login that had groups, say so and keep it, rather
                        // than ending it on a guess.
                        if !state.config.idp_ignore_groups
                            && !id.groups_reported
                            && !t.groups.is_empty()
                        {
                            groups_missing(
                                state,
                                &t,
                                "the refreshed ID token has no groups claim, so group removals are not being checked (deactivation still is)",
                            )
                            .await;
                            return;
                        }
                        if !state.config.idp_ignore_groups {
                            if id.groups_reported
                                && let Err(e) =
                                    note_groups(&state.db, &t.username, &id.groups).await
                            {
                                tracing::warn!(error = %e, "recording the IdP's groups");
                            }
                            let gone =
                                lost(&roles_of(state, &t.groups), &roles_of(state, &id.groups));
                            if !gone.is_empty() {
                                metrics::counter!("limen_idp_checks_total", "outcome" => "roles_lost")
                                    .increment(1);
                                end_console_sessions_beyond(
                                    state,
                                    &t.username,
                                    &id.groups,
                                    "the identity provider changed their groups",
                                )
                                .await;
                                end_login(
                                    state,
                                    &t,
                                    &format!("no longer in a group granting: {}", gone.join(", ")),
                                    false,
                                )
                                .await;
                                return;
                            }
                        }
                    }
                    Err(e) => {
                        check_failed(state, &t, &format!("the refreshed ID token: {e}")).await;
                        return;
                    }
                }
            }
            metrics::counter!("limen_idp_checks_total", "outcome" => "ok").increment(1);
            if let Err(e) = mark_ok(&state.db, &t, state.config.idp_check_interval).await {
                tracing::warn!(error = %e, "recording a successful check");
            }
        }
    }
}

/// How often the purge looks for people to delete.
const PURGE_EVERY: Duration = Duration::from_secs(3600);

/// Delete the record of people the IdP check disabled more than
/// `--idp-purge-after` ago and who never came back (a sign-in the IdP vouches
/// for lifts the lock, so a person still locked here has not). An admin's lock
/// never qualifies. Returns how many were deleted.
pub async fn purge_disabled(state: &AppState) -> usize {
    let after = state.config.idp_purge_after;
    if after.is_zero() {
        return 0;
    }
    let due: Vec<String> = match sqlx::query_scalar(
        "SELECT username FROM user_locks
         WHERE released_at IS NULL AND locked_by = ANY($1)
           AND locked_at < now() - make_interval(secs => $2)
         ORDER BY locked_at LIMIT $3",
    )
    .bind([LOCK_ACTOR, crate::scim::ACTOR].map(str::to_owned).to_vec())
    .bind(after.as_secs_f64())
    .bind(BATCH)
    .fetch_all(&state.db)
    .await
    {
        Ok(rows) => rows,
        Err(e) => {
            tracing::warn!(error = %e, "looking for disabled people to purge failed");
            return 0;
        }
    };
    let mut deleted = 0;
    for username in due {
        let reason = format!(
            "disabled by the identity provider (check or SCIM) for more than {}",
            humantime_days(after)
        );
        match ops::delete_disabled_user(
            state,
            ops::Actor {
                username: LOCK_ACTOR,
                via: "idp",
            },
            &username,
            &reason,
        )
        .await
        {
            Ok(Ok(())) => deleted += 1,
            Ok(Err(why)) => tracing::debug!(user = %username, ?why, "not purged"),
            Err(e) => {
                tracing::warn!(user = %username, error = %e, "purging a disabled person failed");
            }
        }
    }
    if deleted > 0 {
        metrics::counter!("limen_idp_purged_total").increment(deleted as u64);
    }
    deleted
}

fn humantime_days(d: Duration) -> String {
    let days = d.as_secs() / 86_400;
    if days > 0 {
        format!("{days} days")
    } else {
        format!("{}s", d.as_secs())
    }
}

/// The background job (every replica runs it; claims keep them apart).
pub async fn job(state: AppState, mut shutdown: watch::Receiver<bool>) {
    let interval = state.config.idp_check_interval;
    let key = match state.config.idp_token_key() {
        Ok(Some(k)) if !interval.is_zero() => k,
        _ => return,
    };
    let Ok(idp) = Idp::new() else {
        tracing::error!("cannot build the HTTP client for identity provider checks");
        return;
    };
    let mut tick = tokio::time::interval(interval.clamp(Duration::from_millis(200), TICK));
    let mut last_purge: Option<std::time::Instant> = None;
    loop {
        tokio::select! {
            _ = tick.tick() => {}
            _ = shutdown.changed() => return,
        }
        if last_purge.is_none_or(|t| t.elapsed() >= PURGE_EVERY) {
            last_purge = Some(std::time::Instant::now());
            purge_disabled(&state).await;
        }
        let _ = sqlx::query("DELETE FROM idp_logins WHERE expires_at < now() - interval '1 hour'")
            .execute(&state.db)
            .await;
        match claim_due(&state.db, interval).await {
            Ok(due) => {
                for t in due {
                    check_one(&state, &idp, &key, t).await;
                }
            }
            Err(e) => tracing::warn!(error = %e, "claiming logins to check failed"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: [u8; 32] = [7; 32];

    #[test]
    fn a_claim_always_outlasts_a_whole_batch_of_slow_calls() {
        let batch =
            (CALL_TIMEOUT * u32::try_from(BATCH).expect("batch") + CALL_TIMEOUT).as_secs_f64();
        for interval in [Duration::from_secs(60), Duration::from_secs(300)] {
            for _ in 0..1000 {
                let c = claim_secs(interval);
                assert!(c >= batch && c <= batch * 1.1, "{c} for {interval:?}");
            }
        }
        // A longer interval is the floor when it exceeds the batch time.
        let long = Duration::from_secs(3600);
        for _ in 0..1000 {
            assert!(claim_secs(long) >= long.as_secs_f64());
        }
    }

    #[test]
    fn a_sealed_token_opens_only_with_its_key_and_login() {
        let sealed = seal(&KEY, "login-1", "refresh-secret").expect("seal");
        assert!(
            !String::from_utf8_lossy(&sealed).contains("refresh-secret"),
            "the token is not stored in the clear"
        );
        assert_eq!(
            open(&KEY, "login-1", &sealed)
                .map(Secret::into_inner)
                .as_deref(),
            Some("refresh-secret")
        );
        assert_eq!(open(&KEY, "login-2", &sealed), None, "bound to its login");
        assert_eq!(open(&[8; 32], "login-1", &sealed), None, "wrong key");
        let mut damaged = sealed.clone();
        *damaged.last_mut().expect("bytes") ^= 1;
        assert_eq!(open(&KEY, "login-1", &damaged), None);
        assert_eq!(open(&KEY, "login-1", &[1, 2, 3]), None);
    }

    #[test]
    fn sealing_twice_gives_different_bytes() {
        let a = seal(&KEY, "l", "t").expect("seal");
        let b = seal(&KEY, "l", "t").expect("seal");
        assert_ne!(a, b);
    }

    #[test]
    fn invalid_grant_is_a_refusal_and_other_errors_are_not() {
        assert!(matches!(
            interpret(400, br#"{"error":"invalid_grant","error_description":"User is deactivated"}"#),
            Answer::Refused(r) if r.contains("deactivated")
        ));
        assert!(matches!(
            interpret(400, br#"{"error":"invalid_client"}"#),
            Answer::Unreachable(_)
        ));
        assert!(matches!(interpret(503, b"<html>"), Answer::Unreachable(_)));
        assert!(matches!(interpret(200, br"{}"), Answer::Unreachable(_)));
        assert!(matches!(
            interpret(200, br#"{"id_token":"a.b.c","refresh_token":"r2"}"#),
            Answer::Valid {
                id_token: Some(_),
                refresh_token: Some(_)
            }
        ));
    }

    #[test]
    fn only_lost_roles_count() {
        let set = |v: &[&str]| v.iter().map(|s| (*s).to_owned()).collect::<BTreeSet<_>>();
        assert_eq!(
            lost(&set(&["a", "b"]), &set(&["a", "c"])),
            vec!["b".to_owned()]
        );
        assert_eq!(lost(&set(&["a"]), &set(&["a", "b"])).len(), 0);
    }
}
