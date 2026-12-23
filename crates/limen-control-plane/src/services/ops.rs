//! Admin actions shared by the gRPC API and the web console, so both do the
//! same checks and write the same audit events (ADR-0017). Callers have
//! already checked that the actor is an admin.

use std::collections::BTreeMap;
use std::time::Duration;

use limen_audit::{Context, EventKind};
use limen_core::labels::Labels;
use limen_core::names::{NAME_LABEL, NamePattern};
use serde_json::json;
use time::OffsetDateTime;
use tonic::Status;
use uuid::Uuid;

use super::{admin, sha256};
use crate::db;
use crate::state::{AppState, internal, unix};

pub const DEFAULT_TOKEN_TTL: Duration = Duration::from_mins(15);
pub const MAX_TOKEN_TTL: Duration = Duration::from_hours(24);

/// Who is acting, and through what.
#[derive(Debug, Clone, Copy)]
pub struct Actor<'a> {
    pub username: &'a str,
    /// `api` (CLI or CI) or `console`.
    pub via: &'static str,
}

/// Audit an action that must not take effect without its event: the error
/// says the change was not made (the caller rolls it back).
pub(crate) async fn audit_first(
    state: &AppState,
    kind: EventKind,
    actor: Actor<'_>,
    session_id: Option<Uuid>,
    data: serde_json::Value,
) -> Result<(), Status> {
    audit(state, kind, actor, session_id, data)
        .await
        .map_err(|_| Status::unavailable("the change was not made: audit is unavailable"))
}

/// Audit an admin action. If the event can't be written the error says so:
/// the change itself has already been applied.
async fn audit(
    state: &AppState,
    kind: EventKind,
    actor: Actor<'_>,
    session_id: Option<Uuid>,
    mut data: serde_json::Value,
) -> Result<(), Status> {
    data["by"] = json!(actor.username);
    data["via"] = json!(actor.via);
    state
        .audit
        .emit(
            kind,
            Context {
                user: Some(actor.username.to_owned()),
                session_id,
            },
            data,
        )
        .await
        .map(|_| ())
        .map_err(|e| {
            tracing::error!(error = %e, "audit unavailable for an admin action");
            Status::unavailable("the change was applied but audit is unavailable")
        })
}

/// Reasons are free text shown to admins and stored in audit.
pub fn clean_reason(reason: &str) -> Result<String, Status> {
    let reason = reason.trim();
    if reason.is_empty() {
        return Err(Status::invalid_argument("a reason is required"));
    }
    if reason.len() > 500 || reason.chars().any(char::is_control) {
        return Err(Status::invalid_argument(
            "reason must be at most 500 characters, without control characters",
        ));
    }
    Ok(reason.to_owned())
}

pub async fn lock_user(
    state: &AppState,
    actor: Actor<'_>,
    username: &str,
    reason: &str,
) -> Result<bool, Status> {
    let username = username.trim();
    if username.is_empty() || username.len() > 256 {
        return Err(Status::invalid_argument("username is required"));
    }
    let reason = clean_reason(reason)?;
    let locked = db::lock_user(&state.db, username, &reason, actor.username)
        .await
        .map_err(|e| internal("locking user", e))?;
    if locked {
        tracing::warn!(user = username, by = actor.username, via = actor.via, %reason, "user locked");
        audit(
            state,
            EventKind::UserLock,
            actor,
            None,
            json!({ "target_user": username, "reason": reason }),
        )
        .await?;
    }
    Ok(locked)
}

/// Why a delete was refused.
#[derive(Debug, PartialEq, Eq)]
pub enum DeleteRefused {
    /// Only a disabled person can be deleted; enabled people are never touched.
    NotDisabled,
    /// Bots have their own lifecycle.
    Bot,
    /// A lock names them but there is no user record to delete.
    NoRecord,
}

/// Delete a disabled person's record (the Users page, `users` row) and their
/// stored IdP tokens. Sessions, recordings and audit events stay: they name the
/// person and are the history. A lock the IdP check or SCIM placed is released, so the
/// IdP decides if they come back; an admin's lock stays.
///
/// The audit event is written before the transaction commits (and the
/// transaction is dropped if it cannot be), so a deletion never stands
/// without it. Returns `Ok(Err(why))` when the person may not be deleted.
pub async fn delete_disabled_user(
    state: &AppState,
    actor: Actor<'_>,
    username: &str,
    reason: &str,
) -> Result<Result<(), DeleteRefused>, Status> {
    let username = username.trim();
    if username.is_empty() || username.len() > 256 {
        return Err(Status::invalid_argument("username is required"));
    }
    if limen_core::identity::is_bot(username) {
        return Ok(Err(DeleteRefused::Bot));
    }
    let reason = clean_reason(reason)?;
    let mut tx = state
        .db
        .begin()
        .await
        .map_err(|e| internal("deleting user", e))?;
    // Held until commit: a second replica skips this person.
    let lock = sqlx::query(
        "SELECT locked_by FROM user_locks WHERE lower(username) = lower($1) AND released_at IS NULL FOR UPDATE SKIP LOCKED",
    )
    .bind(username)
    .fetch_optional(&mut *tx)
    .await
    .map_err(|e| internal("deleting user", e))?;
    let Some(lock) = lock else {
        return Ok(Err(DeleteRefused::NotDisabled));
    };
    let locked_by: String =
        sqlx::Row::try_get(&lock, "locked_by").map_err(|e| internal("deleting user", e))?;
    // Something to delete: a lock alone (a person who never signed in) is not a record.
    let scim_id: Option<uuid::Uuid> = sqlx::query_scalar(
        "SELECT scim_id FROM users WHERE lower(username) = lower($1) FOR UPDATE",
    )
    .bind(username)
    .fetch_optional(&mut *tx)
    .await
    .map_err(|e| internal("deleting user", e))?;
    let Some(scim_id) = scim_id else {
        return Ok(Err(DeleteRefused::NoRecord));
    };
    audit_first(
        state,
        EventKind::UserDelete,
        actor,
        None,
        json!({ "target_user": username, "reason": reason, "disabled_by": locked_by }),
    )
    .await?;
    sqlx::query("DELETE FROM users WHERE lower(username) = lower($1)")
        .bind(username)
        .execute(&mut *tx)
        .await
        .map_err(|e| internal("deleting user", e))?;
    // Their console favourites and saved views go with them.
    sqlx::query("DELETE FROM console_favourites WHERE lower(username) = lower($1)")
        .bind(username)
        .execute(&mut *tx)
        .await
        .map_err(|e| internal("deleting user", e))?;
    // And out of the groups SCIM pushed, which have no foreign key to users.
    sqlx::query("DELETE FROM scim_group_members WHERE user_scim_id = $1")
        .bind(scim_id)
        .execute(&mut *tx)
        .await
        .map_err(|e| internal("deleting user", e))?;
    sqlx::query("DELETE FROM idp_logins WHERE lower(username) = lower($1)")
        .bind(username)
        .execute(&mut *tx)
        .await
        .map_err(|e| internal("deleting user", e))?;
    if crate::idp_check::placed_by_idp(&locked_by) {
        db::unlock_user(&mut *tx, username, actor.username)
            .await
            .map_err(|e| internal("deleting user", e))?;
    }
    tx.commit()
        .await
        .map_err(|e| internal("deleting user", e))?;
    tracing::warn!(user = username, by = actor.username, via = actor.via, %reason, "user deleted");
    Ok(Ok(()))
}

pub async fn unlock_user(
    state: &AppState,
    actor: Actor<'_>,
    username: &str,
) -> Result<bool, Status> {
    unlock_user_because(state, actor, username, None).await
}

/// [`unlock_user`], with a reason in the audit event.
pub async fn unlock_user_because(
    state: &AppState,
    actor: Actor<'_>,
    username: &str,
    reason: Option<&str>,
) -> Result<bool, Status> {
    let username = username.trim();
    // Unlocking restores privilege, so it must not stand unless the audit event
    // is written: the audit write happens inside the transaction, and a failure
    // drops it (rollback) before anything is committed.
    let mut tx = state
        .db
        .begin()
        .await
        .map_err(|e| internal("unlocking user", e))?;
    let unlocked = db::unlock_user(&mut *tx, username, actor.username)
        .await
        .map_err(|e| internal("unlocking user", e))?;
    if unlocked {
        audit_first(
            state,
            EventKind::UserUnlock,
            actor,
            None,
            match reason {
                Some(reason) => json!({ "target_user": username, "reason": reason }),
                None => json!({ "target_user": username }),
            },
        )
        .await?;
    }
    tx.commit()
        .await
        .map_err(|e| internal("unlocking user", e))?;
    if unlocked {
        tracing::info!(
            user = username,
            by = actor.username,
            via = actor.via,
            "user unlocked"
        );
    }
    Ok(unlocked)
}

pub async fn kill_session(
    state: &AppState,
    actor: Actor<'_>,
    session_id: &str,
    reason: &str,
) -> Result<bool, Status> {
    let session_id = Uuid::parse_str(session_id.trim())
        .map_err(|_| Status::invalid_argument("session_id must be a session UUID"))?;
    let reason = clean_reason(reason)?;
    // A kubectl or web console session groups a login's requests and has no
    // connection of its own to end; killing its derived id would do nothing.
    // One web request, by its own id, can be ended.
    if let Ok(Some(row)) = crate::console::store::session(&state.db, session_id).await
        && row.session_id == session_id
        && let Some(kind @ ("kubectl" | "web")) = row.kind.as_deref()
    {
        return Err(Status::failed_precondition(format!(
            "a {kind} session has no connection to end; lock the user, or have them run `limen logout`",
        )));
    }
    let killed = db::kill_session(&state.db, &session_id.to_string(), &reason, actor.username)
        .await
        .map_err(|e| internal("killing session", e))?;
    if killed {
        tracing::warn!(session = %session_id, by = actor.username, via = actor.via, %reason, "session kill requested");
        audit(
            state,
            EventKind::SessionKill,
            actor,
            Some(session_id),
            json!({ "reason": reason }),
        )
        .await?;
    }
    Ok(killed)
}

pub async fn revoke_component(
    state: &AppState,
    actor: Actor<'_>,
    component_id: &str,
    reason: &str,
) -> Result<bool, Status> {
    let component_id = component_id.trim();
    let reason = clean_reason(reason)?;
    let Some(component) = db::component(&state.db, component_id)
        .await
        .map_err(|e| internal("loading component", e))?
    else {
        return Err(Status::not_found("no such component"));
    };
    let revoked = db::revoke_component(&state.db, component_id, actor.username)
        .await
        .map_err(|e| internal("revoking component", e))?;
    if revoked {
        tracing::warn!(component = component_id, name = component.name.as_deref(), by = actor.username, via = actor.via, %reason, "component revoked");
        let mut data = json!({ "component_id": component_id, "reason": reason });
        if let Some(name) = &component.name {
            data["component_name"] = json!(name);
        }
        audit(state, EventKind::ComponentRevoke, actor, None, data).await?;
    }
    Ok(revoked)
}

/// Create a single-use join token. Returns the token and its expiry.
pub async fn create_join_token(
    state: &AppState,
    actor: Actor<'_>,
    kind: &str,
    labels: &BTreeMap<String, String>,
    ttl: Option<Duration>,
    dns_names: &[String],
    name: Option<&str>,
) -> Result<(String, OffsetDateTime), Status> {
    if !matches!(kind, "proxy" | "worker") {
        return Err(Status::invalid_argument("kind must be proxy or worker"));
    }
    if kind == "worker" && !dns_names.is_empty() {
        return Err(Status::invalid_argument(
            "worker certificates carry no DNS names",
        ));
    }
    if labels.contains_key(NAME_LABEL) {
        return Err(Status::invalid_argument(format!(
            "{NAME_LABEL} is reserved: approve a name with the token's name instead"
        )));
    }
    let labels =
        Labels::try_from(labels.clone()).map_err(|e| Status::invalid_argument(e.to_string()))?;
    labels
        .check_certifiable()
        .map_err(|e| Status::invalid_argument(e.to_string()))?;
    let name = name
        .filter(|n| !n.is_empty())
        .map(NamePattern::parse)
        .transpose()
        .map_err(|e| Status::invalid_argument(e.to_string()))?;
    let ttl = ttl.unwrap_or(DEFAULT_TOKEN_TTL);
    if ttl > MAX_TOKEN_TTL {
        return Err(Status::invalid_argument("ttl must be at most 24h"));
    }
    let token = admin::new_token();
    let expires_at = OffsetDateTime::now_utc() + ttl;
    let labels_json = serde_json::to_value(&labels).map_err(|e| internal("labels", e))?;
    db::insert_join_token(
        &state.db,
        &db::NewJoinToken {
            token_hash: &sha256(token.as_bytes()),
            kind,
            labels: &labels_json,
            dns_names,
            name: name.as_ref().map(NamePattern::as_str),
            created_by: actor.username,
            expires_at,
        },
    )
    .await
    .map_err(|e| internal("storing join token", e))?;
    audit(
        state,
        EventKind::JoinTokenCreate,
        actor,
        None,
        {
            let mut data = json!({ "kind": kind, "labels": labels, "dns_names": dns_names, "expires_at": unix(expires_at) });
            if let Some(name) = &name {
                data["name"] = json!(name.as_str());
            }
            data
        },
    )
    .await?;
    Ok((token, expires_at))
}
