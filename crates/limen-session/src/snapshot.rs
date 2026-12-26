//! Signed policy snapshots (ADR-0008) and the cache proxies and workers
//! decide from. A snapshot's age is the time since the control plane last
//! answered; past the grace period, decisions fail closed (ADR-0011).

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use limen_policy::Policy;
use limen_proto::v1::{PolicySnapshot, Signed};
use prost::Message as _;
use rustls_pki_types::CertificateDer;
use time::OffsetDateTime;

use crate::SessionError;
use crate::envelope::{EnvelopeSigner, Purpose, verify};

/// Default grace period (ADR-0011).
pub const DEFAULT_GRACE: Duration = Duration::from_mins(5);

#[derive(Debug, Clone)]
pub struct Snapshot {
    pub version: i64,
    pub issued_at: OffsetDateTime,
    pub policy: Arc<Policy>,
    pub restrictions: Arc<Restrictions>,
    /// Digest of the documents `policy` was built from.
    pub documents_sha256: DocumentsDigest,
}

/// SHA-256 of a policy's documents as they are sent.
pub type DocumentsDigest = [u8; 32];

fn digest(documents_json: &str) -> DocumentsDigest {
    let hash = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, documents_json.as_bytes());
    let mut out = [0; 32];
    out.copy_from_slice(hash.as_ref());
    out
}

/// A policy's documents ready to be sent, so that a control plane serialises
/// them once per policy and not once per refresh of every proxy and worker.
#[derive(Debug, Clone)]
pub struct Documents {
    json: String,
    sha256: DocumentsDigest,
}

impl Documents {
    pub fn new(policy: &Policy) -> Result<Self, SessionError> {
        let json = serde_json::to_string(&policy.snapshot_documents())
            .map_err(|e| SessionError::Malformed(e.to_string()))?;
        let sha256 = digest(&json);
        Ok(Self { json, sha256 })
    }
}

impl Snapshot {
    /// [`Restrictions::effective_roles`] for a user certificate, at `now`.
    #[must_use]
    pub fn roles_for(
        &self,
        username: &str,
        cert_roles: &[String],
        resource: &str,
        now: OffsetDateTime,
    ) -> EffectiveRoles {
        self.restrictions
            .effective_roles(username, cert_roles, resource, now.unix_timestamp())
    }
}

/// What admins have shut off, carried next to the policy (ADR-0017).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Restrictions {
    pub locked_users: BTreeSet<String>,
    pub killed_sessions: BTreeSet<String>,
    pub revoked_components: BTreeSet<String>,
    /// Logins ended by `limen logout`.
    pub revoked_logins: BTreeSet<String>,
    /// Roles held for a while because an access request was approved
    /// (ADR-0025).
    pub grants: Vec<ActiveGrant>,
    /// Roles an access review took away (ADR-0029). They beat grants, and a
    /// role mapping too.
    pub denies: Vec<RoleDeny>,
}

/// A role a user holds on one resource until `expires_at_unix`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActiveGrant {
    /// The access request that produced it. Also the grant's id.
    pub request_id: String,
    pub username: String,
    pub role: String,
    pub resource: String,
    pub expires_at_unix: i64,
}

/// A role withheld from a user until `expires_at_unix`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RoleDeny {
    pub id: String,
    pub username: String,
    pub role: String,
    pub expires_at_unix: i64,
}

/// The roles that decide one request, and the grants that supplied some.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EffectiveRoles {
    pub roles: Vec<String>,
    /// Request ids of the grants whose role was added. A session started
    /// with a non-empty list ends when one of them does.
    pub request_ids: Vec<String>,
    /// The earliest deadline among those grants. A session may not outlive it.
    pub earliest_expiry_unix: Option<i64>,
}

impl Restrictions {
    /// Why this session must not continue, if it must not. `login_id` is the
    /// one in the user's certificate, `session_id` may be empty before one exists.
    #[must_use]
    pub fn blocks(&self, username: &str, login_id: &str, session_id: &str) -> Option<&'static str> {
        // Locks and approvals compare user names without regard to case (the
        // database does), so `Lead@x.com` and `lead@x.com` are one person here too.
        if self
            .locked_users
            .iter()
            .any(|locked| limen_core::identity::same_username(locked, username))
        {
            Some("user locked")
        } else if self.revoked_logins.contains(login_id) {
            Some("logged out")
        } else if self.killed_sessions.contains(session_id) {
            Some("session killed")
        } else {
            None
        }
    }

    /// The roles that decide whether `username` may reach `resource`: the ones
    /// in their certificate, plus any role an unexpired grant gives them on
    /// that resource, less any role an access review took away. Expiry is
    /// checked here against `now_unix`, so a grant ends at its deadline even
    /// if no newer snapshot has arrived (ADR-0025). A lock is checked
    /// separately by [`Restrictions::blocks`] and beats all of this.
    #[must_use]
    pub fn effective_roles(
        &self,
        username: &str,
        cert_roles: &[String],
        resource: &str,
        now_unix: i64,
    ) -> EffectiveRoles {
        let denied: Vec<&str> = self
            .denies
            .iter()
            // Ignoring case, as for locks: a deny only takes access away, and
            // an IdP that changes a name's case must not bring a role back.
            .filter(|d| {
                limen_core::identity::same_username(&d.username, username)
                    && d.expires_at_unix > now_unix
            })
            .map(|d| d.role.as_str())
            .collect();
        // One grant per role the certificate doesn't already give. When
        // several grants give the same role, the one that lasts longest
        // supplies it: a later approval extends access, it doesn't vanish
        // behind an earlier, shorter one. A grant for a denied role supplies
        // nothing and so sets no deadline.
        let mut used: Vec<&ActiveGrant> = Vec::new();
        for grant in &self.grants {
            if grant.username != username
                || grant.resource != resource
                || grant.expires_at_unix <= now_unix
                || cert_roles.contains(&grant.role)
                || denied.contains(&grant.role.as_str())
            {
                continue;
            }
            match used.iter_mut().find(|g| g.role == grant.role) {
                Some(held) if held.expires_at_unix < grant.expires_at_unix => *held = grant,
                Some(_) => {}
                None => used.push(grant),
            }
        }
        let mut roles = cert_roles.to_vec();
        roles.retain(|r| !denied.contains(&r.as_str()));
        roles.extend(used.iter().map(|g| g.role.clone()));
        EffectiveRoles {
            roles,
            request_ids: used.iter().map(|g| g.request_id.clone()).collect(),
            earliest_expiry_unix: used.iter().map(|g| g.expires_at_unix).min(),
        }
    }

    /// Whether any of the grants a session was started under has ended
    /// (revoked, or past its deadline). The snapshot a session started from
    /// held every one of them, so a grant that is missing now has ended.
    #[must_use]
    pub fn grant_ended(&self, request_ids: &[String], now_unix: i64) -> bool {
        request_ids.iter().any(|id| {
            !self
                .grants
                .iter()
                .any(|g| &g.request_id == id && g.expires_at_unix > now_unix)
        })
    }

    /// Whether `component_id` (a proxy or worker) was revoked.
    #[must_use]
    pub fn is_revoked(&self, component_id: &str) -> bool {
        self.revoked_components.contains(component_id)
    }
}

/// Sign a complete snapshot of `policy`.
pub fn sign(
    signer: &EnvelopeSigner,
    version: i64,
    policy: &Policy,
    restrictions: &Restrictions,
    issued_at: OffsetDateTime,
) -> Result<Signed, SessionError> {
    sign_for(
        signer,
        version,
        &Documents::new(policy)?,
        restrictions,
        issued_at,
        &[],
    )
}

/// Sign a snapshot for a caller that holds the documents with digest `held`
/// (empty: none). It gets the documents only if they are different ones; the
/// restrictions are always complete.
pub fn sign_for(
    signer: &EnvelopeSigner,
    version: i64,
    documents: &Documents,
    restrictions: &Restrictions,
    issued_at: OffsetDateTime,
    held: &[u8],
) -> Result<Signed, SessionError> {
    let documents_json = if held == documents.sha256 {
        String::new()
    } else {
        documents.json.clone()
    };
    let snapshot = PolicySnapshot {
        version,
        issued_at_unix: issued_at.unix_timestamp(),
        documents_json,
        locked_users: restrictions.locked_users.iter().cloned().collect(),
        killed_sessions: restrictions.killed_sessions.iter().cloned().collect(),
        revoked_components: restrictions.revoked_components.iter().cloned().collect(),
        revoked_logins: restrictions.revoked_logins.iter().cloned().collect(),
        grants: restrictions
            .grants
            .iter()
            .map(|g| limen_proto::v1::AccessGrant {
                request_id: g.request_id.clone(),
                username: g.username.clone(),
                role: g.role.clone(),
                resource: g.resource.clone(),
                expires_at_unix: g.expires_at_unix,
            })
            .collect(),
        denies: restrictions
            .denies
            .iter()
            .map(|d| limen_proto::v1::AccessDeny {
                id: d.id.clone(),
                username: d.username.clone(),
                role: d.role.clone(),
                expires_at_unix: d.expires_at_unix,
            })
            .collect(),
        documents_sha256: documents.sha256.to_vec(),
    };
    signer.sign(Purpose::PolicySnapshot, snapshot.encode_to_vec())
}

/// Verify a complete snapshot signed by a control plane and compile its policy.
pub fn verify_snapshot(
    signed: &Signed,
    internal_ca: &CertificateDer<'_>,
) -> Result<Snapshot, SessionError> {
    Ok(verify_snapshot_or_held(signed, internal_ca, None)?.0)
}

/// Compile the policy in `documents_json`, as sent by a control plane.
fn compile(documents_json: &str) -> Result<Arc<Policy>, SessionError> {
    let docs: Vec<limen_policy::Document> =
        serde_json::from_str(documents_json).map_err(|e| SessionError::Malformed(e.to_string()))?;
    // Built as the control plane built it: from stored documents. Checks
    // added after a rule was applied (a bot rule now refused) are for the next
    // apply; running them here refused every snapshot of such a policy, and
    // proxies and workers went stale and denied everything.
    Policy::from_stored_documents(docs)
        .map(Arc::new)
        .map_err(|e| SessionError::Malformed(e.to_string()))
}

/// [`verify_snapshot`], for a caller that may hold the documents already:
/// `held` is a policy it compiled and the digest *it computed* of what it
/// compiled it from. That policy is used when the signed digest (of a snapshot
/// without documents) or the documents sent are the same. A snapshot without
/// documents about any other policy is refused. Also returns the documents, if
/// they came with the snapshot.
fn verify_snapshot_or_held(
    signed: &Signed,
    internal_ca: &CertificateDer<'_>,
    held: Option<(&DocumentsDigest, &Arc<Policy>)>,
) -> Result<(Snapshot, Option<String>), SessionError> {
    let (_, payload) = verify(signed, Purpose::PolicySnapshot, internal_ca)?;
    let mut snapshot =
        PolicySnapshot::decode(payload).map_err(|e| SessionError::Malformed(e.to_string()))?;
    let sent = Some(std::mem::take(&mut snapshot.documents_json)).filter(|json| !json.is_empty());
    let documents_sha256 = match &sent {
        Some(json) => digest(json),
        None => snapshot
            .documents_sha256
            .as_slice()
            .try_into()
            .map_err(|_| SessionError::Malformed("no policy documents and no digest".into()))?,
    };
    let policy = match (held, &sent) {
        (Some((sha256, policy)), _) if *sha256 == documents_sha256 => Arc::clone(policy),
        (_, Some(json)) => compile(json)?,
        (_, None) => {
            return Err(SessionError::Malformed(
                "about policy documents this component does not hold".into(),
            ));
        }
    };
    let issued_at = OffsetDateTime::from_unix_timestamp(snapshot.issued_at_unix)
        .map_err(|e| SessionError::Malformed(e.to_string()))?;
    let verified = Snapshot {
        version: snapshot.version,
        issued_at,
        policy,
        documents_sha256,
        restrictions: Arc::new(Restrictions {
            locked_users: snapshot.locked_users.into_iter().collect(),
            killed_sessions: snapshot.killed_sessions.into_iter().collect(),
            revoked_components: snapshot.revoked_components.into_iter().collect(),
            revoked_logins: snapshot.revoked_logins.into_iter().collect(),
            grants: snapshot
                .grants
                .into_iter()
                .map(|g| ActiveGrant {
                    request_id: g.request_id,
                    username: g.username,
                    role: g.role,
                    resource: g.resource,
                    expires_at_unix: g.expires_at_unix,
                })
                .collect(),
            denies: snapshot
                .denies
                .into_iter()
                .map(|d| RoleDeny {
                    id: d.id,
                    username: d.username,
                    role: d.role,
                    expires_at_unix: d.expires_at_unix,
                })
                .collect(),
        }),
    };
    Ok((verified, sent))
}

/// How far ahead of this component's clock a snapshot's `issued_at` may be.
/// The same tolerance as for session grants (`grant.rs`).
const CLOCK_SKEW_SECS: i64 = 120;

/// Refuse a snapshot stamped further in the future than clock skew explains.
/// Held, it would be "newer" than every honest snapshot (each one would be
/// refused as a rollback) and would never age, so new locks, kills and
/// revocations would stop arriving.
fn check_not_future(snapshot: &Snapshot, now: OffsetDateTime) -> Result<(), SessionError> {
    let ahead = (snapshot.issued_at - now).whole_seconds();
    if ahead > CLOCK_SKEW_SECS {
        return Err(SessionError::Malformed(format!(
            "issued {ahead}s in the future (allowed skew {CLOCK_SKEW_SECS}s)"
        )));
    }
    Ok(())
}

/// Whether `snapshot` is from before `held`: replaying it could lift a lock.
fn older(snapshot: &Snapshot, held: &Snapshot) -> bool {
    snapshot.version < held.version || snapshot.issued_at < held.issued_at
}

const LATEST: &str = ".latest";
const DOCUMENTS: &str = ".documents";

/// `path` with `suffix` added to the file name.
fn beside(path: &Path, suffix: &str) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(suffix);
    name.into()
}

fn replace(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let tmp = beside(path, ".tmp");
    std::fs::write(&tmp, bytes)?;
    std::fs::rename(&tmp, path)
}

/// Store what [`PolicyCache::load`] reads back. `documents` came with the
/// snapshot; without them, the ones stored earlier still apply.
fn persist(path: &Path, signed: &Signed, documents: Option<&str>) -> std::io::Result<()> {
    if let Some(documents) = documents {
        replace(path, &signed.encode_to_vec())?;
        let _ = std::fs::remove_file(beside(path, LATEST));
        return replace(&beside(path, DOCUMENTS), documents.as_bytes());
    }
    let stored = replace(&beside(path, LATEST), &signed.encode_to_vec());
    // Even if that failed: what is there is older now.
    match std::fs::remove_file(path) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => stored.and(Err(e)),
        _ => stored,
    }
}

fn read_persisted(
    bytes: &[u8],
    documents: Option<&str>,
    internal_ca: &CertificateDer<'_>,
) -> Result<Snapshot, SessionError> {
    let signed = Signed::decode(bytes).map_err(|e| SessionError::Malformed(e.to_string()))?;
    // The documents file is not signed: read it only once the signed snapshot
    // is known to be about exactly those bytes.
    let (_, payload) = verify(&signed, Purpose::PolicySnapshot, internal_ca)?;
    let named = PolicySnapshot::decode(payload)
        .map_err(|e| SessionError::Malformed(e.to_string()))?
        .documents_sha256;
    let held = documents
        .map(|json| (digest(json), json))
        .filter(|(sha256, _)| *sha256 == named.as_slice())
        .map(|(sha256, json)| compile(json).map(|policy| (sha256, policy)))
        .transpose()?;
    let held = held.as_ref().map(|(sha256, policy)| (sha256, policy));
    verify_snapshot_or_held(&signed, internal_ca, held).map(|(snapshot, _)| snapshot)
}

/// The latest verified snapshot, optionally persisted so a restart can use
/// it (its age still counts from when it was issued).
///
/// On disk it is one file, or two:
///
/// - `<path>`: a complete signed snapshot, as it arrived.
/// - `<path>.latest` and `<path>.documents`: a signed snapshot that came
///   without its documents, and the documents. The second file needs no
///   signature of its own: it is used only if it has the digest that the first
///   one, signed, names.
///
/// `<path>` is removed once a snapshot without documents is stored, so nothing
/// (an older build included) can load it in place of the newer one, whose
/// locks and revocations it may lack.
#[derive(Debug, Clone)]
pub struct PolicyCache {
    latest: Arc<RwLock<Option<Snapshot>>>,
    grace: Duration,
    path: Option<PathBuf>,
}

impl PolicyCache {
    #[must_use]
    pub fn new(grace: Duration, path: Option<PathBuf>) -> Self {
        Self {
            latest: Arc::new(RwLock::new(None)),
            grace,
            path,
        }
    }

    /// Load a persisted snapshot, if any. A bad file is ignored with a warning.
    pub fn load(&self, internal_ca: &CertificateDer<'_>) {
        let Some(path) = &self.path else { return };
        let documents = || std::fs::read_to_string(beside(path, DOCUMENTS)).ok();
        for (file, documents) in [(path.clone(), None), (beside(path, LATEST), documents())] {
            let Ok(bytes) = std::fs::read(&file) else {
                continue;
            };
            match read_persisted(&bytes, documents.as_deref(), internal_ca)
                .and_then(|s| check_not_future(&s, OffsetDateTime::now_utc()).map(|()| s))
            {
                // Both are there if this component stopped between writing one
                // and removing the other.
                Ok(snapshot) if self.latest().is_some_and(|held| older(&snapshot, &held)) => {}
                Ok(snapshot) => {
                    tracing::info!(version = snapshot.version, issued_at = %snapshot.issued_at, "loaded persisted policy snapshot");
                    self.set(snapshot);
                }
                Err(e) => {
                    tracing::warn!(error = %e, path = %file.display(), "ignoring persisted policy snapshot");
                }
            }
        }
    }

    /// The digest of the policy documents held, to ask the control plane for
    /// them only if they changed. Empty when there are none.
    #[must_use]
    pub fn held_documents(&self) -> Vec<u8> {
        self.latest()
            .map(|s| s.documents_sha256.to_vec())
            .unwrap_or_default()
    }

    /// Verify, store, and persist a snapshot from the control plane.
    pub fn update(
        &self,
        signed: &Signed,
        internal_ca: &CertificateDer<'_>,
    ) -> Result<Snapshot, SessionError> {
        self.update_at(signed, internal_ca, OffsetDateTime::now_utc())
    }

    fn update_at(
        &self,
        signed: &Signed,
        internal_ca: &CertificateDer<'_>,
        now: OffsetDateTime,
    ) -> Result<Snapshot, SessionError> {
        let current = self.latest();
        let (snapshot, documents) = verify_snapshot_or_held(
            signed,
            internal_ca,
            current.as_ref().map(|c| (&c.documents_sha256, &c.policy)),
        )?;
        check_not_future(&snapshot, now)?;
        if let Some(current) = current
            && older(&snapshot, &current)
        {
            return Err(SessionError::Malformed(
                "older than the snapshot already held".into(),
            ));
        }
        if let Some(path) = &self.path
            && let Err(e) = persist(path, signed, documents.as_deref())
        {
            tracing::warn!(error = %e, "failed to persist policy snapshot");
        }
        self.set(snapshot.clone());
        Ok(snapshot)
    }

    fn set(&self, snapshot: Snapshot) {
        *self
            .latest
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(snapshot);
    }

    #[must_use]
    pub fn latest(&self) -> Option<Snapshot> {
        self.latest
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// The snapshot, if it's within the grace period at `now`.
    pub fn fresh(&self, now: OffsetDateTime) -> Result<Snapshot, SessionError> {
        let snapshot = self.latest().ok_or(SessionError::NoSnapshot)?;
        let age = (now - snapshot.issued_at).whole_seconds();
        let grace = i64::try_from(self.grace.as_secs()).unwrap_or(i64::MAX);
        // One from the future (held before this check existed, or the clock
        // here moved back) can't be judged fresh: its age is unknown.
        if age > grace || age < -CLOCK_SKEW_SECS {
            return Err(SessionError::Stale {
                age_secs: age,
                grace_secs: grace,
            });
        }
        Ok(snapshot)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use limen_ca::{CaPurpose, CertificateAuthority, ComponentCertRequest, FileSigner};
    use limen_core::identity::ComponentKind;
    use rcgen::{CertificateParams, KeyPair, PKCS_ECDSA_P256_SHA256};

    use super::*;

    async fn setup() -> (CertificateAuthority, EnvelopeSigner, EnvelopeSigner) {
        let ca = CertificateAuthority::create_self_signed(
            CaPurpose::Internal,
            Arc::new(FileSigner::generate().expect("k")),
        )
        .await
        .expect("ca");
        let mut signers = Vec::new();
        for kind in [ComponentKind::ControlPlane, ComponentKind::Proxy] {
            let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).expect("key");
            let csr = CertificateParams::default()
                .serialize_request(&key)
                .expect("csr");
            let cert = ca
                .issue_component(ComponentCertRequest {
                    csr_der: csr.der().to_vec(),
                    kind,
                    id: "c".into(),
                    dns_names: vec![],
                    labels: std::collections::BTreeMap::new(),
                    ttl: Duration::from_secs(600),
                })
                .await
                .expect("issue");
            signers.push(
                EnvelopeSigner::new(&key.serialize_pem(), cert.der.to_vec()).expect("signer"),
            );
        }
        let proxy = signers.pop().expect("proxy");
        let cp = signers.pop().expect("cp");
        (ca, cp, proxy)
    }

    #[tokio::test]
    async fn fresh_within_grace_and_stale_after() {
        let (ca, cp, _) = setup().await;
        let now = OffsetDateTime::now_utc();
        let cache = PolicyCache::new(Duration::from_mins(5), None);
        assert!(matches!(cache.fresh(now), Err(SessionError::NoSnapshot)));
        cache
            .update(
                &sign(&cp, 3, &Policy::default(), &Restrictions::default(), now).expect("sign"),
                ca.cert_der(),
            )
            .expect("update");
        assert_eq!(
            cache
                .fresh(now + time::Duration::minutes(4))
                .expect("fresh")
                .version,
            3
        );
        assert!(matches!(
            cache.fresh(now + time::Duration::minutes(6)),
            Err(SessionError::Stale { .. })
        ));
    }

    #[tokio::test]
    async fn only_control_plane_may_sign_and_rollback_is_refused() {
        let (ca, cp, proxy) = setup().await;
        let now = OffsetDateTime::now_utc();
        let cache = PolicyCache::new(DEFAULT_GRACE, None);
        assert!(
            cache
                .update(
                    &sign(&proxy, 9, &Policy::default(), &Restrictions::default(), now)
                        .expect("sign"),
                    ca.cert_der()
                )
                .is_err(),
            "proxies can't sign snapshots"
        );
        cache
            .update(
                &sign(&cp, 5, &Policy::default(), &Restrictions::default(), now).expect("sign"),
                ca.cert_der(),
            )
            .expect("v5");
        assert!(
            cache
                .update(
                    &sign(&cp, 4, &Policy::default(), &Restrictions::default(), now).expect("sign"),
                    ca.cert_der()
                )
                .is_err(),
            "no version rollback"
        );
    }

    /// A replica whose clock runs fast must not freeze the cache: its
    /// snapshot is refused, and honest ones keep arriving.
    #[tokio::test]
    async fn a_snapshot_from_the_future_is_refused() {
        let (ca, cp, _) = setup().await;
        let now = OffsetDateTime::now_utc();
        let dir = std::env::temp_dir().join(format!("limen-snap-{}", uuid::Uuid::now_v7()));
        std::fs::create_dir_all(&dir).expect("dir");
        let path = dir.join("policy.snapshot");
        let cache = PolicyCache::new(DEFAULT_GRACE, Some(path.clone()));
        let signed_at =
            |at| sign(&cp, 1, &Policy::default(), &Restrictions::default(), at).expect("sign");
        let ahead = signed_at(now + time::Duration::hours(6));
        assert!(cache.update_at(&ahead, ca.cert_der(), now).is_err());
        assert!(cache.latest().is_none());
        // Within the skew is fine, and later honest snapshots still replace it.
        cache
            .update_at(
                &signed_at(now + time::Duration::seconds(60)),
                ca.cert_der(),
                now,
            )
            .expect("within skew");
        cache
            .update_at(
                &signed_at(now + time::Duration::seconds(90)),
                ca.cert_der(),
                now + time::Duration::seconds(30),
            )
            .expect("a later one");

        // One that is already held (persisted by an older build) is never fresh,
        // and isn't loaded back.
        cache.set(verify_snapshot(&ahead, ca.cert_der()).expect("verify"));
        assert!(matches!(cache.fresh(now), Err(SessionError::Stale { .. })));
        std::fs::write(&path, ahead.encode_to_vec()).expect("persist");
        let reloaded = PolicyCache::new(DEFAULT_GRACE, Some(path));
        reloaded.load(ca.cert_der());
        assert!(reloaded.latest().is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Restrictions change without the policy version moving (a lock is not
    /// a policy edit), so an older signed copy of the *same* version must not
    /// replace a newer one: replaying it would lift a lock, a killed session
    /// or a revoked component. A refused update leaves the held snapshot as
    /// it was.
    #[tokio::test]
    async fn an_older_copy_of_the_same_version_cannot_undo_a_lock() {
        let (ca, cp, _) = setup().await;
        let now = OffsetDateTime::now_utc();
        let cache = PolicyCache::new(DEFAULT_GRACE, None);
        let before_lock = sign(
            &cp,
            7,
            &Policy::default(),
            &Restrictions::default(),
            now - time::Duration::seconds(30),
        )
        .expect("sign");
        let locked = Restrictions {
            locked_users: ["mallory@example.com".to_owned()].into(),
            revoked_components: ["proxy-3".to_owned()].into(),
            ..Restrictions::default()
        };
        cache
            .update(
                &sign(&cp, 7, &Policy::default(), &locked, now).expect("sign"),
                ca.cert_der(),
            )
            .expect("the locked snapshot");

        let replay = cache.update(&before_lock, ca.cert_der());
        assert!(
            matches!(&replay, Err(SessionError::Malformed(why)) if why.contains("older")),
            "replaying an earlier copy of version 7 must be refused: {replay:?}"
        );
        let held = cache.fresh(now).expect("still fresh");
        assert_eq!(held.issued_at.unix_timestamp(), now.unix_timestamp());
        assert_eq!(
            held.restrictions.blocks("mallory@example.com", "l", "s"),
            Some("user locked"),
            "the lock still holds"
        );
        assert!(held.restrictions.is_revoked("proxy-3"));

        // A newer version issued earlier than the held one is refused too:
        // either clue to an older snapshot is enough.
        assert!(
            cache
                .update(
                    &sign(
                        &cp,
                        8,
                        &Policy::default(),
                        &Restrictions::default(),
                        now - time::Duration::seconds(1),
                    )
                    .expect("sign"),
                    ca.cert_der(),
                )
                .is_err(),
            "a later version with an earlier issue time"
        );
        assert_eq!(cache.latest().expect("held").version, 7);

        // The same version, signed again later (the control plane's regular
        // refresh), is accepted.
        let later = now + time::Duration::seconds(1);
        let refreshed = cache
            .update(
                &sign(&cp, 7, &Policy::default(), &Restrictions::default(), later).expect("sign"),
                ca.cert_der(),
            )
            .expect("a newer copy of the same version");
        assert!(refreshed.restrictions.locked_users.is_empty());
    }

    /// The age check is inclusive: a snapshot exactly `grace` old is still
    /// used, one second more is stale.
    #[tokio::test]
    async fn freshness_ends_one_second_past_the_grace_period() {
        let (ca, cp, _) = setup().await;
        let issued =
            OffsetDateTime::from_unix_timestamp(OffsetDateTime::now_utc().unix_timestamp())
                .expect("whole seconds");
        let cache = PolicyCache::new(Duration::from_secs(300), None);
        cache
            .update(
                &sign(&cp, 1, &Policy::default(), &Restrictions::default(), issued).expect("sign"),
                ca.cert_der(),
            )
            .expect("update");
        cache
            .fresh(issued + time::Duration::seconds(300))
            .expect("exactly the grace period is still fresh");
        match cache.fresh(issued + time::Duration::seconds(301)) {
            Err(SessionError::Stale {
                age_secs,
                grace_secs,
            }) => assert_eq!((age_secs, grace_secs), (301, 300)),
            other => panic!("expected stale, got {other:?}"),
        }
    }

    /// The future-skew checks hold to the second, like the grant's: a snapshot
    /// issued exactly `CLOCK_SKEW_SECS` ahead is accepted and held as fresh,
    /// one second more is refused on arrival, and once held is never fresh.
    #[tokio::test]
    async fn the_future_skew_limit_holds_to_the_second() {
        let (ca, cp, _) = setup().await;
        let now = OffsetDateTime::from_unix_timestamp(OffsetDateTime::now_utc().unix_timestamp())
            .expect("whole seconds");
        assert_eq!(CLOCK_SKEW_SECS, 120, "the skew this test pins");
        let skew = time::Duration::seconds(CLOCK_SKEW_SECS);
        let one = time::Duration::seconds(1);
        let signed_at = |version, at| {
            sign(
                &cp,
                version,
                &Policy::default(),
                &Restrictions::default(),
                at,
            )
            .expect("sign")
        };

        let cache = PolicyCache::new(DEFAULT_GRACE, None);
        match cache.update_at(&signed_at(1, now + skew + one), ca.cert_der(), now) {
            Err(SessionError::Malformed(why)) => {
                assert!(why.contains("121s in the future"), "{why}");
            }
            other => panic!("one second past the skew must be refused, got {other:?}"),
        }
        assert!(cache.latest().is_none(), "a refused snapshot is not held");

        let edge = cache
            .update_at(&signed_at(1, now + skew), ca.cert_der(), now)
            .expect("exactly the skew is accepted");
        assert_eq!(edge.version, 1);
        assert_eq!(cache.fresh(now).expect("fresh at the skew").version, 1);

        // Held (persisted by an older build, or the local clock moved back):
        // its age is unknown, so one second beyond the skew is stale.
        let ahead = verify_snapshot(&signed_at(2, now + skew + one), ca.cert_der()).expect("ok");
        cache.set(ahead);
        match cache.fresh(now) {
            Err(SessionError::Stale {
                age_secs,
                grace_secs,
            }) => assert_eq!((age_secs, grace_secs), (-121, 300)),
            other => panic!("a held snapshot past the skew must be stale, got {other:?}"),
        }
        assert_eq!(
            cache
                .fresh(now + one)
                .expect("back inside the skew")
                .version,
            2
        );
    }

    /// A persisted snapshot is only a cache: one that was tampered with on
    /// disk, signed by a component that may not sign policy, or signed under
    /// another CA is ignored. With nothing else held, the cache then has no
    /// snapshot, so decisions fail closed instead of following the file.
    #[tokio::test]
    async fn a_persisted_snapshot_that_does_not_verify_is_ignored() {
        let (ca, cp, proxy) = setup().await;
        let (foreign_ca, foreign_signer, _) = setup().await;
        let dir = std::env::temp_dir().join(format!("limen-snap-{}", uuid::Uuid::now_v7()));
        std::fs::create_dir_all(&dir).expect("dir");
        let path = dir.join("policy.snapshot");
        let now = OffsetDateTime::now_utc();
        let unlocked = Restrictions::default();

        let mut tampered = sign(&cp, 2, &Policy::default(), &unlocked, now).expect("sign");
        let last = tampered.payload.len() - 1;
        tampered.payload[last] ^= 1;
        let by_proxy = sign(&proxy, 2, &Policy::default(), &unlocked, now).expect("sign");
        let foreign = sign(&foreign_signer, 2, &Policy::default(), &unlocked, now).expect("sign");
        let cases: [(&str, Vec<u8>); 5] = [
            ("tampered payload", tampered.encode_to_vec()),
            ("signed by a proxy", by_proxy.encode_to_vec()),
            ("signed under another CA", foreign.encode_to_vec()),
            ("not a Signed message", b"\xff\xff\xff\xff".to_vec()),
            ("empty file", Vec::new()),
        ];
        for (what, bytes) in cases {
            std::fs::write(&path, bytes).expect("write");
            let cache = PolicyCache::new(DEFAULT_GRACE, Some(path.clone()));
            cache.load(ca.cert_der());
            assert!(cache.latest().is_none(), "{what}: loaded");
            assert!(
                matches!(cache.fresh(now), Err(SessionError::NoSnapshot)),
                "{what}: must fail closed"
            );
        }
        // The foreign snapshot is fine under its own CA: the refusal above is
        // about trust, not a broken file.
        std::fs::write(&path, foreign.encode_to_vec()).expect("write");
        let cache = PolicyCache::new(DEFAULT_GRACE, Some(path));
        cache.load(foreign_ca.cert_der());
        assert_eq!(cache.latest().expect("loaded").version, 2);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn persisted_snapshot_reloads_with_its_original_age() {
        let (ca, cp, _) = setup().await;
        let dir = std::env::temp_dir().join(format!("limen-snap-{}", uuid::Uuid::now_v7()));
        std::fs::create_dir_all(&dir).expect("dir");
        let path = dir.join("policy.snapshot");
        let issued = OffsetDateTime::now_utc() - time::Duration::minutes(10);
        PolicyCache::new(DEFAULT_GRACE, Some(path.clone()))
            .update(
                &sign(&cp, 1, &Policy::default(), &Restrictions::default(), issued).expect("sign"),
                ca.cert_der(),
            )
            .expect("update");
        let reloaded = PolicyCache::new(DEFAULT_GRACE, Some(path));
        reloaded.load(ca.cert_der());
        assert_eq!(reloaded.latest().expect("loaded").version, 1);
        assert!(
            matches!(
                reloaded.fresh(OffsetDateTime::now_utc()),
                Err(SessionError::Stale { .. })
            ),
            "a restart doesn't reset the age"
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    fn policy(name: &str) -> Policy {
        let yaml = format!(
            "kind: resource\nversion: v1\nmetadata: {{ name: {name} }}\nspec:\n  ssh: {{ address: \"h:22\" }}\n"
        );
        Policy::parse_yaml([("test", yaml.as_str())]).expect("policy")
    }

    fn locked(name: &str) -> Restrictions {
        Restrictions {
            locked_users: [name.to_owned()].into(),
            ..Restrictions::default()
        }
    }

    /// The control plane leaves out documents the caller holds, and only
    /// those; what admins shut off is in every snapshot.
    #[tokio::test]
    async fn documents_are_sent_only_when_they_changed() {
        let (ca, cp, _) = setup().await;
        let now = OffsetDateTime::now_utc();
        let at = |s| now + time::Duration::seconds(s);
        let (one, two) = (
            Documents::new(&policy("one")).expect("docs"),
            Documents::new(&policy("two")).expect("docs"),
        );
        let cache = PolicyCache::new(DEFAULT_GRACE, None);
        assert!(cache.held_documents().is_empty(), "nothing held yet");
        let ask = |docs: &Documents, version, restrictions: &Restrictions, s| {
            sign_for(
                &cp,
                version,
                docs,
                restrictions,
                at(s),
                &cache.held_documents(),
            )
            .expect("sign")
        };
        let full = ask(&one, 1, &Restrictions::default(), 0);
        let first = cache.update(&full, ca.cert_der()).expect("complete");

        let slim = ask(&one, 1, &locked("mallory"), 1);
        assert!(
            slim.payload.len() < full.payload.len(),
            "no documents in it"
        );
        let second = cache.update(&slim, ca.cert_der()).expect("unchanged");
        assert!(
            Arc::ptr_eq(&first.policy, &second.policy),
            "not compiled again"
        );
        assert_eq!(second.issued_at.unix_timestamp(), at(1).unix_timestamp());
        assert!(second.restrictions.locked_users.contains("mallory"));

        let changed = cache
            .update(&ask(&two, 2, &Restrictions::default(), 2), ca.cert_der())
            .expect("changed documents are sent");
        assert!(changed.policy.resource("two").is_some());
        assert!(changed.policy.resource("one").is_none());

        // Rollback is refused with or without documents.
        assert!(cache.update(&slim, ca.cert_der()).is_err());
        assert!(cache.update(&full, ca.cert_der()).is_err());
    }

    /// A snapshot without documents is never applied to other documents than
    /// the ones it is about, and one with neither is refused.
    #[tokio::test]
    async fn a_snapshot_about_documents_not_held_is_refused() {
        let (ca, cp, proxy) = setup().await;
        let now = OffsetDateTime::now_utc();
        let (one, two) = (
            Documents::new(&policy("one")).expect("docs"),
            Documents::new(&policy("two")).expect("docs"),
        );
        let slim = |signer: &EnvelopeSigner, docs: &Documents| {
            sign_for(signer, 2, docs, &Restrictions::default(), now, &docs.sha256).expect("sign")
        };
        let cache = PolicyCache::new(DEFAULT_GRACE, None);
        assert!(cache.update(&slim(&cp, &one), ca.cert_der()).is_err());
        assert!(cache.latest().is_none(), "nothing held: fails closed");

        let full = sign_for(&cp, 1, &one, &Restrictions::default(), now, &[]).expect("sign");
        cache.update(&full, ca.cert_der()).expect("one");
        assert!(cache.update(&slim(&cp, &two), ca.cert_der()).is_err());
        assert!(
            cache.update(&slim(&proxy, &one), ca.cert_der()).is_err(),
            "only a control plane signs these too"
        );
        let neither = PolicySnapshot {
            version: 3,
            issued_at_unix: now.unix_timestamp(),
            ..Default::default()
        };
        let neither = cp
            .sign(Purpose::PolicySnapshot, neither.encode_to_vec())
            .expect("sign");
        assert!(cache.update(&neither, ca.cert_der()).is_err());
        let held = cache.latest().expect("still held");
        assert_eq!(held.version, 1);
        assert!(held.policy.resource("one").is_some());
    }

    /// A control plane from before the digest sends every snapshot complete
    /// and without one.
    #[tokio::test]
    async fn an_older_control_plane_is_understood() {
        let (ca, cp, _) = setup().await;
        let now = OffsetDateTime::now_utc();
        let cache = PolicyCache::new(DEFAULT_GRACE, None);
        let docs = Documents::new(&policy("one")).expect("docs");
        for s in 0..2 {
            let old = PolicySnapshot {
                version: 1,
                issued_at_unix: now.unix_timestamp() + s,
                documents_json: docs.json.clone(),
                ..Default::default()
            };
            let signed = cp
                .sign(Purpose::PolicySnapshot, old.encode_to_vec())
                .expect("sign");
            cache.update(&signed, ca.cert_der()).expect("complete");
        }
        assert_eq!(cache.held_documents(), docs.sha256);
    }

    /// What a restart loads is the newest snapshot, with its restrictions and
    /// its age, also when that one came without documents. Never an older
    /// complete one, and never documents that were changed on disk.
    #[tokio::test]
    async fn a_restart_loads_the_newest_snapshot_or_none() {
        let (ca, cp, _) = setup().await;
        let dir = std::env::temp_dir().join(format!("limen-snap-{}", uuid::Uuid::now_v7()));
        std::fs::create_dir_all(&dir).expect("dir");
        let path = dir.join("policy.snapshot");
        let now = OffsetDateTime::now_utc();
        let docs = Documents::new(&policy("one")).expect("docs");
        let cache = PolicyCache::new(DEFAULT_GRACE, Some(path.clone()));
        let send = |restrictions: &Restrictions, s: i64| {
            let issued = now - time::Duration::seconds(100 - s);
            let signed = sign_for(&cp, 1, &docs, restrictions, issued, &cache.held_documents())
                .expect("sign");
            cache.update(&signed, ca.cert_der()).expect("update");
        };
        let restart = || {
            let cache = PolicyCache::new(DEFAULT_GRACE, Some(path.clone()));
            cache.load(ca.cert_der());
            cache.latest()
        };
        send(&Restrictions::default(), 0);
        let old = std::fs::read(&path).expect("complete");
        assert!(
            restart()
                .expect("complete")
                .restrictions
                .locked_users
                .is_empty()
        );

        send(&locked("mallory"), 10);
        assert!(!path.exists(), "an older build must not load it");
        let loaded = restart().expect("newest");
        assert!(loaded.restrictions.locked_users.contains("mallory"));
        assert!(loaded.policy.resource("one").is_some());
        assert_eq!(
            loaded.issued_at.unix_timestamp(),
            (now - time::Duration::seconds(90)).unix_timestamp()
        );

        // Stopped between storing the newer one and removing the older one.
        std::fs::write(&path, &old).expect("write");
        let loaded = restart().expect("newest");
        assert!(loaded.restrictions.locked_users.contains("mallory"));
        std::fs::remove_file(&path).expect("remove");

        // Documents that are not the signed ones.
        let documents = beside(&path, DOCUMENTS);
        let kept = std::fs::read_to_string(&documents).expect("documents");
        std::fs::write(&documents, kept.replace("one", "two")).expect("write");
        assert!(restart().is_none(), "tampered documents: fails closed");
        std::fs::remove_file(&documents).expect("remove");
        assert!(restart().is_none(), "missing documents: fails closed");

        // And what is loaded is what the next request says is held.
        std::fs::write(&documents, kept).expect("write");
        let again = PolicyCache::new(DEFAULT_GRACE, Some(path.clone()));
        again.load(ca.cert_der());
        assert_eq!(again.held_documents(), docs.sha256);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn a_lock_covers_every_casing_of_the_name() {
        let restrictions = Restrictions {
            locked_users: ["Mallory@Example.com".to_owned()].into(),
            ..Restrictions::default()
        };
        assert_eq!(
            restrictions.blocks("mallory@example.com", "l", "s"),
            Some("user locked")
        );
        assert_eq!(restrictions.blocks("alice@example.com", "l", "s"), None);
    }

    #[tokio::test]
    async fn restrictions_travel_in_the_signed_snapshot() {
        let (ca, cp, _) = setup().await;
        let restrictions = Restrictions {
            locked_users: ["mallory@example.com".to_owned()].into(),
            killed_sessions: ["s-1".to_owned()].into(),
            revoked_components: ["worker-9".to_owned()].into(),
            revoked_logins: ["login-7".to_owned()].into(),
            grants: vec![grant("req-1", "alice", "prod-db", "orders", 2_000)],
            denies: vec![RoleDeny {
                id: "deny-1".into(),
                username: "bob".into(),
                role: "dev".into(),
                expires_at_unix: 3_000,
            }],
        };
        let signed = sign(
            &cp,
            1,
            &Policy::default(),
            &restrictions,
            OffsetDateTime::now_utc(),
        )
        .expect("sign");
        let snapshot = verify_snapshot(&signed, ca.cert_der()).expect("verify");
        assert_eq!(*snapshot.restrictions, restrictions);
        let r = &snapshot.restrictions;
        assert_eq!(
            r.blocks("mallory@example.com", "login-1", "s-9"),
            Some("user locked")
        );
        assert_eq!(
            r.blocks("admin@example.com", "login-1", "s-1"),
            Some("session killed")
        );
        assert_eq!(r.blocks("admin@example.com", "login-1", "s-2"), None);
        // One login ended; the same user's other logins carry on.
        assert_eq!(
            r.blocks("admin@example.com", "login-7", "s-2"),
            Some("logged out")
        );
        assert!(r.is_revoked("worker-9"));
        assert!(!r.is_revoked("worker-1"));
    }

    #[test]
    fn a_lock_covers_non_ascii_case_too() {
        // The database's lower() folds `Ö` to `ö`; a lock must here too.
        let r = Restrictions {
            locked_users: ["JÖRG@x.de".to_owned()].into(),
            ..Restrictions::default()
        };
        assert_eq!(r.blocks("jörg@x.de", "l", "s"), Some("user locked"));
        assert_eq!(r.blocks("jorg@x.de", "l", "s"), None);
    }

    #[test]
    fn a_deny_applies_whatever_the_case_of_the_name() {
        let r = Restrictions {
            denies: vec![RoleDeny {
                id: "deny-1".into(),
                username: "Alice@Example.com".into(),
                role: "dev".into(),
                expires_at_unix: 3_000,
            }],
            ..Restrictions::default()
        };
        let roles = ["dev".to_owned(), "viewer".to_owned()];
        for name in [
            "alice@example.com",
            "ALICE@EXAMPLE.COM",
            "Alice@Example.com",
        ] {
            assert_eq!(
                r.effective_roles(name, &roles, "orders", 1_000).roles,
                vec!["viewer".to_owned()],
                "{name}"
            );
        }
        // Someone else keeps the role.
        assert_eq!(
            r.effective_roles("bob@example.com", &roles, "orders", 1_000)
                .roles,
            roles
        );
    }

    fn grant(id: &str, user: &str, role: &str, resource: &str, expires: i64) -> ActiveGrant {
        ActiveGrant {
            request_id: id.into(),
            username: user.into(),
            role: role.into(),
            resource: resource.into(),
            expires_at_unix: expires,
        }
    }

    fn roles(r: &[&str]) -> Vec<String> {
        r.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn a_grant_adds_its_role_on_its_resource_only_until_it_expires() {
        let r = Restrictions {
            grants: vec![grant("req-1", "alice", "prod-db", "orders", 2_000)],
            ..Restrictions::default()
        };
        let held = roles(&["dev"]);
        let eff = r.effective_roles("alice", &held, "orders", 1_999);
        assert_eq!(eff.roles, ["dev", "prod-db"]);
        assert_eq!(eff.request_ids, ["req-1"]);
        assert_eq!(eff.earliest_expiry_unix, Some(2_000));
        // Not on another resource, not for another user, not after the deadline.
        assert_eq!(
            r.effective_roles("alice", &held, "billing", 1_000).roles,
            ["dev"]
        );
        assert_eq!(
            r.effective_roles("mallory", &held, "orders", 1_000).roles,
            ["dev"]
        );
        assert_eq!(
            r.effective_roles("alice", &held, "orders", 2_000).roles,
            ["dev"]
        );
        assert_eq!(
            r.effective_roles("alice", &held, "orders", 2_000)
                .request_ids,
            Vec::<String>::new()
        );
    }

    #[test]
    fn a_role_the_user_already_holds_is_not_credited_to_a_grant() {
        let r = Restrictions {
            grants: vec![grant("req-1", "alice", "dev", "orders", 2_000)],
            ..Restrictions::default()
        };
        let eff = r.effective_roles("alice", &roles(&["dev"]), "orders", 1_000);
        assert_eq!(eff.roles, ["dev"]);
        assert!(
            eff.request_ids.is_empty(),
            "the session doesn't depend on the grant"
        );
        assert_eq!(eff.earliest_expiry_unix, None);
    }

    #[test]
    fn the_earliest_deadline_among_the_grants_used_wins() {
        let r = Restrictions {
            grants: vec![
                grant("a", "alice", "r1", "orders", 5_000),
                grant("b", "alice", "r2", "orders", 3_000),
            ],
            ..Restrictions::default()
        };
        let eff = r.effective_roles("alice", &[], "orders", 1_000);
        assert_eq!(eff.roles, ["r1", "r2"]);
        assert_eq!(eff.earliest_expiry_unix, Some(3_000));
    }

    #[test]
    fn the_longest_grant_for_a_role_supplies_it() {
        // A short grant, then a longer one for the same role: the session
        // lasts until the later deadline and depends on the later grant.
        let r = Restrictions {
            grants: vec![
                grant("short", "alice", "prod-db", "orders", 2_000),
                grant("long", "alice", "prod-db", "orders", 9_000),
                grant("other", "alice", "prod-db", "billing", 1_500),
            ],
            ..Restrictions::default()
        };
        let eff = r.effective_roles("alice", &[], "orders", 1_000);
        assert_eq!(eff.roles, ["prod-db"]);
        assert_eq!(eff.request_ids, ["long"]);
        assert_eq!(eff.earliest_expiry_unix, Some(9_000));
        // Listed the other way round, the result is the same.
        let mut flipped = r.clone();
        flipped.grants.reverse();
        assert_eq!(flipped.effective_roles("alice", &[], "orders", 1_000), eff);
        // Once the long one is gone, the short one still supplies the role.
        let mut short_only = r.clone();
        short_only.grants.retain(|g| g.request_id != "long");
        let eff = short_only.effective_roles("alice", &[], "orders", 1_000);
        assert_eq!(eff.request_ids, ["short"]);
        assert_eq!(eff.earliest_expiry_unix, Some(2_000));
    }

    #[test]
    fn a_deny_override_beats_the_certificate_and_a_grant() {
        let r = Restrictions {
            grants: vec![grant("req-1", "alice", "prod-db", "orders", 9_000)],
            denies: vec![
                RoleDeny {
                    id: "d1".into(),
                    username: "alice".into(),
                    role: "dev".into(),
                    expires_at_unix: 5_000,
                },
                RoleDeny {
                    id: "d2".into(),
                    username: "alice".into(),
                    role: "prod-db".into(),
                    expires_at_unix: 5_000,
                },
            ],
            ..Restrictions::default()
        };
        let held = roles(&["dev", "sre"]);
        let eff = r.effective_roles("alice", &held, "orders", 1_000);
        assert_eq!(eff.roles, ["sre"]);
        assert!(
            eff.request_ids.is_empty(),
            "a denied grant supplies nothing"
        );
        assert_eq!(
            eff.earliest_expiry_unix, None,
            "nor does it cap the session"
        );
        // The override lapses, and the roles come back.
        assert_eq!(
            r.effective_roles("alice", &held, "orders", 5_000).roles,
            ["dev", "sre", "prod-db"]
        );
        // It is per user.
        assert_eq!(
            r.effective_roles("bob", &held, "orders", 1_000).roles,
            ["dev", "sre"]
        );
    }

    #[test]
    fn a_lock_still_blocks_a_user_who_holds_a_grant() {
        let r = Restrictions {
            locked_users: ["alice".to_owned()].into(),
            grants: vec![grant("req-1", "alice", "prod-db", "orders", 9_000)],
            ..Restrictions::default()
        };
        assert_eq!(r.blocks("alice", "l", "s"), Some("user locked"));
    }

    #[test]
    fn a_session_notices_when_its_grant_ends() {
        let live = Restrictions {
            grants: vec![grant("req-1", "alice", "prod-db", "orders", 2_000)],
            ..Restrictions::default()
        };
        let ids = roles(&["req-1"]);
        assert!(!live.grant_ended(&ids, 1_999));
        assert!(live.grant_ended(&ids, 2_000), "past its deadline");
        // Revoked: gone from the snapshot.
        assert!(Restrictions::default().grant_ended(&ids, 1_000));
        // A session that used no grant never ends this way.
        assert!(!Restrictions::default().grant_ended(&[], 1_000));
    }

    /// A snapshot payload signed by a control plane, as the control plane
    /// would build it, after `edit` has changed it.
    fn signed_payload(cp: &EnvelopeSigner, edit: impl FnOnce(&mut PolicySnapshot)) -> Signed {
        let mut snapshot = PolicySnapshot {
            version: 2,
            issued_at_unix: OffsetDateTime::now_utc().unix_timestamp(),
            documents_json: "[]".into(),
            locked_users: vec!["mallory@example.com".into()],
            ..PolicySnapshot::default()
        };
        edit(&mut snapshot);
        cp.sign(Purpose::PolicySnapshot, snapshot.encode_to_vec())
            .expect("sign")
    }

    /// A correctly signed snapshot that doesn't hold a usable policy is
    /// refused, not read as an empty one (which would allow nothing but also
    /// carry no locks), and the cache keeps deciding from what it held:
    /// a lock already received stays in force, on disk too.
    #[tokio::test]
    async fn a_policy_the_control_plane_loads_from_storage_verifies_too() {
        let (ca, cp, _) = setup().await;
        // A gitlab `environment` rule without `environment_protected`: applied
        // before that was refused, so stored, and still loaded by the control
        // plane (with a warning).
        let docs = Policy::parse_yaml_documents([(
            "b.yaml",
            "kind: role\nversion: v1\nmetadata: { name: r }\nspec:\n  allow:\n    - resources: { kind: [ssh], labels: { \"*\": [\"*\"] } }\n      ssh: { logins: [ubuntu] }\n---\nkind: bot\nversion: v1\nmetadata: { name: b }\nspec:\n  roles: [r]\n  join:\n    method: gitlab\n    match: { project_path: acme/infra, environment: prod }\n",
        )])
        .expect("parses");
        assert!(
            Policy::from_documents(docs.clone()).is_err(),
            "refused on apply"
        );
        let stored = Policy::from_stored_documents(docs).expect("loads from storage");
        let now = OffsetDateTime::now_utc();
        let signed = sign(&cp, 7, &stored, &Restrictions::default(), now).expect("sign");
        let snapshot = verify_snapshot(&signed, ca.cert_der()).expect("proxies take it too");
        assert_eq!(snapshot.version, 7);
        assert!(snapshot.policy.role("r").is_some());
    }

    #[tokio::test]
    async fn a_signed_snapshot_without_a_usable_policy_is_refused_and_changes_nothing() {
        let (ca, cp, _) = setup().await;
        let dir = std::env::temp_dir().join(format!("limen-snap-{}", uuid::Uuid::now_v7()));
        std::fs::create_dir_all(&dir).expect("dir");
        let path = dir.join("policy.snapshot");
        let cache = PolicyCache::new(DEFAULT_GRACE, Some(path.clone()));
        let held = signed_payload(&cp, |_| {});
        cache.update(&held, ca.cert_der()).expect("a good snapshot");
        let on_disk = std::fs::read(&path).expect("persisted");

        // Two copies of one valid role: each parses, together they don't compile.
        let role = Policy::parse_yaml([(
            "r.yaml",
            "kind: role\nversion: v1\nmetadata: {name: dev}\nspec:\n  allow:\n    - resources: { kind: [ssh] }\n      ssh: { logins: [ubuntu] }\n",
        )])
        .expect("a valid role");
        let one = role.snapshot_documents();
        let twice: Vec<_> = one.iter().chain(one.iter()).cloned().collect();
        let duplicated = serde_json::to_string(&twice).expect("json");

        let bad = [
            (
                "not a snapshot",
                cp.sign(Purpose::PolicySnapshot, vec![0xff; 8])
                    .expect("sign"),
            ),
            (
                "documents that aren't JSON",
                signed_payload(&cp, |s| {
                    s.version = 3;
                    s.documents_json = "not json".into();
                }),
            ),
            (
                "documents that aren't a list",
                signed_payload(&cp, |s| {
                    s.version = 3;
                    s.documents_json = "{}".into();
                }),
            ),
            (
                "an unknown kind of document",
                signed_payload(&cp, |s| {
                    s.version = 3;
                    s.documents_json =
                        r#"[{"kind":"user","version":"v1","metadata":{"name":"a"},"spec":{}}]"#
                            .into();
                }),
            ),
            (
                "documents that don't compile",
                signed_payload(&cp, |s| {
                    s.version = 3;
                    s.documents_json = duplicated.clone();
                }),
            ),
            (
                "an issue time no clock can hold",
                signed_payload(&cp, |s| {
                    s.version = 3;
                    s.issued_at_unix = i64::MAX;
                }),
            ),
        ];
        for (what, signed) in &bad {
            assert!(
                matches!(
                    verify_snapshot(signed, ca.cert_der()),
                    Err(SessionError::Malformed(_))
                ),
                "{what}: verify_snapshot must refuse it as malformed"
            );
            assert!(
                matches!(
                    cache.update(signed, ca.cert_der()),
                    Err(SessionError::Malformed(_))
                ),
                "{what}: the cache must refuse it"
            );
            let latest = cache.latest().expect("still held");
            assert_eq!(latest.version, 2, "{what}");
            assert_eq!(
                latest.restrictions.blocks("mallory@example.com", "l", "s"),
                Some("user locked"),
                "{what}: the lock stays"
            );
            assert_eq!(
                std::fs::read(&path).expect("persisted"),
                on_disk,
                "{what}: the persisted snapshot is not replaced"
            );
        }
        // The same documents once compile, so the case above fails for the
        // duplicate and not for the role.
        let single = signed_payload(&cp, |s| {
            s.version = 3;
            s.documents_json = serde_json::to_string(&one).expect("json");
        });
        assert_eq!(cache.update(&single, ca.cert_der()).expect("v3").version, 3);
        let _ = std::fs::remove_dir_all(dir);
    }
}
