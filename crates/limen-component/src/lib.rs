//! Shared runtime for proxies and workers: on-disk identity, enrollment
//! with a join token, and certificate renewal at half-life.

pub mod audit;
pub mod gate;
pub mod policy;

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context as _, bail};
use limen_core::backoff::Backoff;
use limen_core::secret::Secret;
use limen_proto::v1::enrollment_client::EnrollmentClient;
use limen_proto::v1::{EnrollRequest, RenewCertificateRequest};
use limen_tunnel::connect::TracedChannel as Channel;
use limen_tunnel::connect::retry_if_went_away;
use limen_tunnel::tls::{self, Identity};
use rcgen::{CertificateParams, KeyPair, PKCS_ECDSA_P256_SHA256};
use rustls_pki_types::CertificateDer;
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use tokio::sync::watch;

/// A component's credentials, as stored in its data directory.
#[derive(Debug, Clone)]
pub struct ComponentCredentials {
    pub id: String,
    pub kind: String,
    /// Display name given at enrollment, if any. Fixed for the identity's
    /// life (it is also the certificate label `limen.io/name`).
    pub name: Option<String>,
    pub labels: std::collections::BTreeMap<String, String>,
    pub key_pem: Secret<String>,
    pub cert_pem: String,
    pub internal_ca_pem: String,
    pub user_ca_pem: String,
    pub not_before: OffsetDateTime,
    pub not_after: OffsetDateTime,
}

#[derive(Debug, Serialize, Deserialize)]
struct Meta {
    id: String,
    kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    name: Option<String>,
    #[serde(default)]
    labels: std::collections::BTreeMap<String, String>,
}

const KEY_FILE: &str = "key.pem";
const CERT_FILE: &str = "cert.pem";
/// The new certificate, written before the new key replaces the old one, so a
/// crash between the two leaves a key that still has its certificate on disk.
const NEXT_CERT_FILE: &str = "cert.next.pem";
const INTERNAL_CA_FILE: &str = "internal-ca.pem";
const USER_CA_FILE: &str = "user-ca.pem";
const META_FILE: &str = "identity.json";

impl ComponentCredentials {
    /// Load credentials from `dir`. `Ok(None)` if the component hasn't enrolled yet.
    pub fn load(dir: &Path) -> anyhow::Result<Option<Self>> {
        let meta_path = dir.join(META_FILE);
        // `exists` is false on any error, so a directory we may not read
        // would look unenrolled and a static token would enroll again.
        if !meta_path
            .try_exists()
            .with_context(|| format!("checking {}", meta_path.display()))?
        {
            return Ok(None);
        }
        let read = |name: &str| {
            std::fs::read_to_string(dir.join(name))
                .with_context(|| format!("reading {}", dir.join(name).display()))
        };
        let meta: Meta = serde_json::from_str(&read(META_FILE)?)?;
        let key_pem = Secret::new(read(KEY_FILE)?);
        let mut cert_pem = read(CERT_FILE)?;
        if !key_matches_cert(key_pem.expose(), &cert_pem)? {
            // A save stopped after the new key replaced the old one: finish it
            // with the certificate it staged for that key.
            let next = dir.join(NEXT_CERT_FILE);
            let staged = match std::fs::read_to_string(&next) {
                Ok(staged) => Some(staged),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
                Err(e) => return Err(e).with_context(|| format!("reading {}", next.display())),
            };
            match staged {
                Some(staged) if key_matches_cert(key_pem.expose(), &staged)? => {
                    std::fs::rename(&next, dir.join(CERT_FILE))
                        .with_context(|| format!("restoring {}", dir.join(CERT_FILE).display()))?;
                    cert_pem = staged;
                }
                _ => bail!(
                    "{} does not belong to {} in {}; remove the directory and enroll again",
                    KEY_FILE,
                    CERT_FILE,
                    dir.display()
                ),
            }
        }
        let (not_before, not_after) = validity(&cert_pem)?;
        Ok(Some(Self {
            id: meta.id,
            kind: meta.kind,
            name: meta.name,
            labels: meta.labels,
            key_pem,
            cert_pem,
            internal_ca_pem: read(INTERNAL_CA_FILE)?,
            user_ca_pem: read(USER_CA_FILE)?,
            not_before,
            not_after,
        }))
    }

    /// Write credentials to `dir`. Every file is written to a temporary name
    /// first and renamed, so a crash never leaves a half-written identity.
    /// The certificate is staged before the key is replaced, so a crash
    /// between the two is repaired by [`ComponentCredentials::load`].
    pub fn save(&self, dir: &Path) -> anyhow::Result<()> {
        std::fs::create_dir_all(dir)?;
        let meta = serde_json::to_string_pretty(&Meta {
            id: self.id.clone(),
            kind: self.kind.clone(),
            name: self.name.clone(),
            labels: self.labels.clone(),
        })?;
        write_atomic(&dir.join(NEXT_CERT_FILE), &self.cert_pem, false)?;
        for (name, contents, private) in [
            (KEY_FILE, self.key_pem.expose().as_str(), true),
            (CERT_FILE, self.cert_pem.as_str(), false),
            (INTERNAL_CA_FILE, self.internal_ca_pem.as_str(), false),
            (USER_CA_FILE, self.user_ca_pem.as_str(), false),
            // Written last: its presence means the identity is complete.
            (META_FILE, meta.as_str(), false),
        ] {
            write_atomic(&dir.join(name), contents, private)?;
        }
        match std::fs::remove_file(dir.join(NEXT_CERT_FILE)) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e.into()),
        }
        Ok(())
    }

    /// TLS identity: leaf certificate plus key.
    pub fn tls_identity(&self) -> anyhow::Result<Identity> {
        Ok(Identity::from_pem(&self.cert_pem, self.key_pem.expose())?)
    }

    pub fn internal_ca(&self) -> anyhow::Result<CertificateDer<'static>> {
        first_cert(&self.internal_ca_pem)
    }

    pub fn user_ca(&self) -> anyhow::Result<CertificateDer<'static>> {
        first_cert(&self.user_ca_pem)
    }

    /// When renewal is due: half-way through the certificate's lifetime.
    #[must_use]
    pub fn renew_at(&self) -> OffsetDateTime {
        self.not_before + (self.not_after - self.not_before) / 2
    }
}

fn first_cert(pem: &str) -> anyhow::Result<CertificateDer<'static>> {
    tls::certs_from_pem(pem)?
        .into_iter()
        .next()
        .context("no certificate in PEM")
}

fn validity(cert_pem: &str) -> anyhow::Result<(OffsetDateTime, OffsetDateTime)> {
    let der = first_cert(cert_pem)?;
    let (_, cert) = x509_parser::parse_x509_certificate(&der).context("parsing certificate")?;
    Ok((
        cert.validity().not_before.to_datetime(),
        cert.validity().not_after.to_datetime(),
    ))
}

/// Whether the private key in `key_pem` is the one `cert_pem` certifies.
fn key_matches_cert(key_pem: &str, cert_pem: &str) -> anyhow::Result<bool> {
    let key = KeyPair::from_pem(key_pem).context("parsing the private key")?;
    let der = first_cert(cert_pem)?;
    let (_, cert) = x509_parser::parse_x509_certificate(&der).context("parsing certificate")?;
    Ok(cert.public_key().subject_public_key.data.as_ref() == key.public_key_raw())
}

fn write_atomic(path: &Path, contents: &str, private: bool) -> std::io::Result<()> {
    use std::io::Write;
    let tmp: PathBuf = path.with_extension("tmp");
    // A leftover `.tmp` (or a link someone put there) is removed, not opened:
    // `create_new` then makes a fresh file with the mode asked for, and never
    // follows a link to write somewhere else.
    match std::fs::remove_file(&tmp) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(if private { 0o600 } else { 0o644 });
    }
    #[cfg(not(unix))]
    let _ = private;
    let mut file = options.open(&tmp)?;
    file.write_all(contents.as_bytes())?;
    file.sync_all()?;
    std::fs::rename(&tmp, path)
}

/// Whether a failed call is worth retrying.
#[derive(Debug, thiserror::Error)]
pub enum CallError {
    /// The control plane said no (bad token, revoked, invalid request). Retrying won't help.
    #[error("{0}")]
    Rejected(String),
    /// Network or availability problem. Retry with backoff.
    #[error("{0}")]
    Transient(String),
}

fn classify(context: &str, status: &tonic::Status) -> CallError {
    use tonic::Code;
    let msg = format!("{context}: {} ({:?})", status.message(), status.code());
    match status.code() {
        Code::PermissionDenied
        | Code::AlreadyExists
        | Code::InvalidArgument
        | Code::Unauthenticated
        | Code::FailedPrecondition => CallError::Rejected(msg),
        _ => CallError::Transient(msg),
    }
}

fn new_key_and_csr() -> anyhow::Result<(KeyPair, Vec<u8>)> {
    let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)?;
    let csr = CertificateParams::default().serialize_request(&key)?;
    Ok((key, csr.der().to_vec()))
}

/// The `--name` / `LIMEN_NAME` setting: trimmed, empty means none, and
/// otherwise a valid name (checked here so a typo fails before enrolling;
/// the control plane checks again).
pub fn parse_name(flag: Option<&str>) -> anyhow::Result<Option<String>> {
    match flag.map(str::trim).filter(|n| !n.is_empty()) {
        None => Ok(None),
        Some(name) => {
            limen_core::names::validate_name(name).map_err(|e| anyhow::anyhow!("--name: {e}"))?;
            Ok(Some(name.to_owned()))
        }
    }
}

/// What to warn when `--name` asks for something other than the name the
/// identity was enrolled with: the name is fixed at enrollment.
#[must_use]
pub fn fixed_name_warning(enrolled: Option<&str>, flag: Option<&str>) -> Option<String> {
    let flag = flag?;
    if enrolled == Some(flag) {
        return None;
    }
    Some(match enrolled {
        Some(enrolled) => format!(
            "--name {flag:?} is ignored: the name is fixed at enrollment, and this identity is {enrolled:?}; enroll again with a new join token to change it"
        ),
        None => format!(
            "--name {flag:?} is ignored: the name is fixed at enrollment, and this identity was enrolled with no name; enroll again with a new join token to name it"
        ),
    })
}

/// Exchange a join token for credentials. The private key is generated here
/// and never leaves the process (only its CSR is sent). `name` must be
/// approved by the token.
pub async fn enroll(
    channel: Channel,
    join_token: &Secret<String>,
    kind: &str,
    dns_names: &[String],
    name: Option<&str>,
) -> anyhow::Result<ComponentCredentials> {
    let (key, csr_der) = new_key_and_csr()?;
    let request = EnrollRequest {
        join_token: join_token.expose().clone(),
        csr_der,
        kind: kind.to_owned(),
        dns_names: dns_names.to_vec(),
        name: name.unwrap_or_default().to_owned(),
    };
    let resp = retry_if_went_away("enrollment", || {
        let mut client = EnrollmentClient::new(channel.clone());
        let request = request.clone();
        async move { client.enroll(request).await }
    })
    .await
    .map_err(|s| classify("enrollment", &s))?
    .into_inner();
    let (not_before, not_after) = validity(&resp.cert_pem)?;
    Ok(ComponentCredentials {
        id: resp.component_id,
        kind: kind.to_owned(),
        name: (!resp.name.is_empty()).then_some(resp.name),
        labels: resp.labels.into_iter().collect(),
        key_pem: Secret::new(key.serialize_pem()),
        cert_pem: resp.cert_pem,
        internal_ca_pem: resp.internal_ca_pem,
        user_ca_pem: resp.user_ca_pem,
        not_before,
        not_after,
    })
}

/// Get a new certificate (and key) for the same identity. `channel` must
/// present the current certificate.
pub async fn renew(
    channel: Channel,
    current: &ComponentCredentials,
) -> anyhow::Result<ComponentCredentials> {
    let (key, csr_der) = new_key_and_csr()?;
    let resp = retry_if_went_away("renewal", || {
        let mut client = EnrollmentClient::new(channel.clone());
        let csr_der = csr_der.clone();
        async move {
            client
                .renew_certificate(RenewCertificateRequest { csr_der })
                .await
        }
    })
    .await
    .map_err(|s| classify("renewal", &s))?
    .into_inner();
    let (not_before, not_after) = validity(&resp.cert_pem)?;
    Ok(ComponentCredentials {
        key_pem: Secret::new(key.serialize_pem()),
        cert_pem: resp.cert_pem,
        not_before,
        not_after,
        ..current.clone()
    })
}

/// Load credentials from `dir`, or enroll with `join_token` if there are none.
/// Enrollment is retried with backoff (the control plane may still be starting).
/// `name` is asked for only at enrollment; once enrolled, a different one
/// is ignored with a warning.
pub async fn load_or_enroll<F>(
    dir: &Path,
    kind: &str,
    join_token: Option<&Secret<String>>,
    dns_names: &[String],
    name: Option<&str>,
    channel: F,
) -> anyhow::Result<ComponentCredentials>
where
    F: Fn() -> anyhow::Result<Channel>,
{
    if let Some(creds) = ComponentCredentials::load(dir)? {
        if creds.kind != kind {
            bail!(
                "{} holds a {} identity, not a {kind} one",
                dir.display(),
                creds.kind
            );
        }
        if creds.not_after <= OffsetDateTime::now_utc() {
            bail!(
                "certificate in {} expired at {}; delete the directory and enroll again with a new join token",
                dir.display(),
                creds.not_after
            );
        }
        if let Some(warning) = fixed_name_warning(creds.name.as_deref(), name) {
            tracing::warn!("{warning}");
        }
        tracing::info!(id = %creds.id, name = creds.name.as_deref(), expires = %creds.not_after, "loaded identity");
        return Ok(creds);
    }
    let token = join_token.context("not enrolled yet and no join token given (--join-token)")?;
    let mut backoff = Backoff::new(Duration::from_secs(1), Duration::from_secs(30));
    loop {
        match enroll(channel()?, token, kind, dns_names, name).await {
            Ok(creds) => {
                creds.save(dir)?;
                tracing::info!(id = %creds.id, name = creds.name.as_deref(), expires = %creds.not_after, "enrolled");
                return Ok(creds);
            }
            Err(e) if matches!(e.downcast_ref::<CallError>(), Some(CallError::Rejected(_))) => {
                return Err(e);
            }
            Err(e) => {
                let delay = backoff.next_delay(rand::random());
                tracing::warn!(error = %e, retry_in = ?delay, "enrollment failed; retrying");
                tokio::time::sleep(delay).await;
            }
        }
    }
}

/// Renew at half-life, forever. Publishes new credentials on `tx` after
/// saving them. `channel` builds a channel that presents the current cert.
pub async fn renewal_loop<F>(dir: PathBuf, tx: watch::Sender<Arc<ComponentCredentials>>, channel: F)
where
    F: Fn(&ComponentCredentials) -> anyhow::Result<Channel>,
{
    let mut backoff = Backoff::new(Duration::from_secs(5), Duration::from_mins(5));
    loop {
        let current = Arc::clone(&tx.borrow());
        let wait = (current.renew_at() - OffsetDateTime::now_utc()).max(time::Duration::ZERO);
        tokio::time::sleep(wait.unsigned_abs()).await;
        let result = async { renew(channel(&current)?, &current).await }.await;
        match result.and_then(|creds| creds.save(&dir).map(|()| creds)) {
            Ok(creds) => {
                tracing::info!(id = %creds.id, expires = %creds.not_after, "renewed certificate");
                backoff.reset();
                tx.send_replace(Arc::new(creds));
            }
            Err(e) => {
                let delay = backoff.next_delay(rand::random());
                tracing::error!(error = %e, retry_in = ?delay, expires = %current.not_after, "certificate renewal failed");
                tokio::time::sleep(delay).await;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn save_and_load_round_trip_with_private_key_permissions() {
        let dir = limen_testkit::temp_dir().expect("tempdir");
        let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).expect("key");
        let cert = CertificateParams::new(vec!["localhost".into()])
            .expect("params")
            .self_signed(&key)
            .expect("cert");
        let (not_before, not_after) = validity(&cert.pem()).expect("validity");
        let creds = ComponentCredentials {
            id: "worker-1".into(),
            kind: "worker".into(),
            name: None,
            labels: [("pool".to_owned(), "dev".to_owned())].into(),
            key_pem: Secret::new(key.serialize_pem()),
            cert_pem: cert.pem(),
            internal_ca_pem: cert.pem(),
            user_ca_pem: cert.pem(),
            not_before,
            not_after,
        };
        assert!(
            ComponentCredentials::load(dir.path())
                .expect("load")
                .is_none()
        );
        creds.save(dir.path()).expect("save");
        let loaded = ComponentCredentials::load(dir.path())
            .expect("load")
            .expect("present");
        assert_eq!(loaded.id, "worker-1");
        assert_eq!(loaded.labels.get("pool").map(String::as_str), Some("dev"));
        assert_eq!(loaded.key_pem.expose(), creds.key_pem.expose());
        assert!(loaded.renew_at() > loaded.not_before && loaded.renew_at() < loaded.not_after);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(dir.path().join(KEY_FILE))
                .expect("stat")
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        loaded.tls_identity().expect("identity parses");
        assert_eq!(loaded.name, None);
    }

    fn sample(dir: &Path, name: Option<&str>) -> ComponentCredentials {
        let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).expect("key");
        let cert = CertificateParams::new(vec!["localhost".into()])
            .expect("params")
            .self_signed(&key)
            .expect("cert");
        let (not_before, not_after) = validity(&cert.pem()).expect("validity");
        let creds = ComponentCredentials {
            id: "worker-1".into(),
            kind: "worker".into(),
            name: name.map(str::to_owned),
            labels: std::collections::BTreeMap::new(),
            key_pem: Secret::new(key.serialize_pem()),
            cert_pem: cert.pem(),
            internal_ca_pem: cert.pem(),
            user_ca_pem: cert.pem(),
            not_before,
            not_after,
        };
        creds.save(dir).expect("save");
        creds
    }

    /// A renewal that stopped after writing the new key, before the new
    /// certificate replaced the old one.
    fn interrupted_renewal(dir: &Path) -> (ComponentCredentials, String) {
        let old = sample(dir, None);
        let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).expect("key");
        let cert = CertificateParams::new(vec!["localhost".into()])
            .expect("params")
            .self_signed(&key)
            .expect("cert");
        std::fs::write(dir.join(NEXT_CERT_FILE), cert.pem()).expect("stage");
        std::fs::write(dir.join(KEY_FILE), key.serialize_pem()).expect("key");
        (old, cert.pem())
    }

    #[test]
    fn a_save_leaves_no_staged_certificate_behind() {
        let dir = limen_testkit::temp_dir().expect("tempdir");
        sample(dir.path(), None);
        assert!(!dir.path().join(NEXT_CERT_FILE).exists());
    }

    #[test]
    fn load_finishes_a_renewal_cut_between_the_key_and_the_certificate() {
        let dir = limen_testkit::temp_dir().expect("tempdir");
        let (old, new_cert) = interrupted_renewal(dir.path());
        let loaded = ComponentCredentials::load(dir.path())
            .expect("load")
            .expect("present");
        assert_eq!(loaded.cert_pem, new_cert);
        assert_ne!(loaded.cert_pem, old.cert_pem);
        loaded
            .tls_identity()
            .expect("the key and certificate pair up");
        assert_eq!(
            std::fs::read_to_string(dir.path().join(CERT_FILE)).expect("cert"),
            new_cert
        );
        assert!(!dir.path().join(NEXT_CERT_FILE).exists());
    }

    /// An identity directory we may not read is an error, not "not enrolled":
    /// with a static token still configured, the second would enroll again.
    #[cfg(unix)]
    #[test]
    fn load_reports_an_unreadable_directory_instead_of_no_identity() {
        use std::os::unix::fs::PermissionsExt;
        let dir = limen_testkit::temp_dir().expect("tempdir");
        sample(dir.path(), None);
        let set = |mode| {
            std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(mode))
                .expect("chmod");
        };
        set(0o000);
        // Root (and CAP_DAC_OVERRIDE) reads it anyway: nothing to check then.
        let privileged = std::fs::metadata(dir.path().join(META_FILE)).is_ok();
        let loaded = ComponentCredentials::load(dir.path());
        set(0o700);
        if privileged {
            return;
        }
        let err = loaded.expect_err("an unreadable directory is an error");
        assert!(err.to_string().contains("checking"), "{err}");
    }

    /// The private key never shows in `Debug` (credentials are logged with
    /// `?` when something goes wrong), whether built or loaded from disk.
    #[test]
    fn debug_of_component_credentials_never_shows_the_private_key() {
        let dir = limen_testkit::temp_dir().expect("tempdir");
        let built = sample(dir.path(), Some("proxy-a"));
        let loaded = ComponentCredentials::load(dir.path())
            .expect("load")
            .expect("present");
        let pem = built.key_pem.expose().clone();
        let body: Vec<&str> = pem
            .lines()
            .filter(|l| !l.starts_with("-----") && l.len() >= 16)
            .collect();
        assert!(!body.is_empty(), "the sample key has a PEM body");
        for creds in [&built, &loaded] {
            let out = format!("{creds:?}");
            assert!(out.contains("[REDACTED]"), "{out}");
            assert!(out.contains("worker-1"), "the rest still prints: {out}");
            assert!(!out.contains("PRIVATE KEY"), "{out}");
            for line in &body {
                assert!(!out.contains(line), "key material in Debug: {out}");
            }
            let pretty = format!("{creds:#?}");
            assert!(!pretty.contains("PRIVATE KEY"), "{pretty}");
        }
    }

    #[test]
    fn load_refuses_a_key_that_does_not_match_its_certificate() {
        let dir = limen_testkit::temp_dir().expect("tempdir");
        interrupted_renewal(dir.path());
        std::fs::remove_file(dir.path().join(NEXT_CERT_FILE)).expect("unstage");
        let err = ComponentCredentials::load(dir.path()).expect_err("a mismatched pair is refused");
        assert!(err.to_string().contains("enroll again"), "{err}");
    }

    #[test]
    fn name_is_saved_with_the_identity_and_old_identities_have_none() {
        let dir = limen_testkit::temp_dir().expect("tempdir");
        sample(dir.path(), Some("prod-a-worker-1"));
        let loaded = ComponentCredentials::load(dir.path())
            .expect("load")
            .expect("present");
        assert_eq!(loaded.name.as_deref(), Some("prod-a-worker-1"));

        // An identity saved before names existed has no "name" key.
        std::fs::write(
            dir.path().join(META_FILE),
            r#"{"id":"worker-1","kind":"worker","labels":{}}"#,
        )
        .expect("write old meta");
        let old = ComponentCredentials::load(dir.path())
            .expect("load old")
            .expect("present");
        assert_eq!(old.name, None);
        // And a nameless identity is saved without one.
        sample(dir.path(), None);
        let meta = std::fs::read_to_string(dir.path().join(META_FILE)).expect("meta");
        assert!(!meta.contains("name"), "{meta}");
    }

    #[test]
    fn name_flag_is_trimmed_and_validated() {
        assert_eq!(parse_name(None).expect("none"), None);
        assert_eq!(parse_name(Some("")).expect("empty"), None);
        assert_eq!(parse_name(Some("  ")).expect("blank"), None);
        assert_eq!(
            parse_name(Some(" edge-1\n")).expect("trimmed").as_deref(),
            Some("edge-1")
        );
        for bad in ["Edge-1", "-a", "a_b", "w\u{f6}rker"] {
            assert!(parse_name(Some(bad)).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn a_changed_name_after_enrollment_is_ignored_with_a_warning() {
        assert_eq!(fixed_name_warning(Some("a-1"), None), None);
        assert_eq!(fixed_name_warning(Some("a-1"), Some("a-1")), None);
        assert_eq!(fixed_name_warning(None, None), None);
        let w = fixed_name_warning(Some("a-1"), Some("a-2")).expect("warning");
        assert!(
            w.contains("a-1") && w.contains("a-2") && w.contains("fixed at enrollment"),
            "{w}"
        );
        let w = fixed_name_warning(None, Some("a-2")).expect("warning");
        assert!(w.contains("no name"), "{w}");
    }

    #[test]
    fn a_name_conflict_is_not_retried() {
        let e = classify("enrollment", &tonic::Status::already_exists("name taken"));
        assert!(matches!(e, CallError::Rejected(_)));
    }

    #[cfg(unix)]
    #[test]
    fn a_stale_or_linked_tmp_file_is_replaced_not_followed() {
        use std::os::unix::fs::PermissionsExt;
        let dir = limen_testkit::temp_dir().expect("tempdir");
        let victim = dir.path().join("victim");
        std::fs::write(&victim, "keep me").expect("victim");
        let target = dir.path().join("key.pem");
        // A symlink where the temporary file goes.
        std::os::unix::fs::symlink(&victim, target.with_extension("tmp")).expect("link");
        write_atomic(&target, "secret", true).expect("write");
        assert_eq!(std::fs::read_to_string(&victim).expect("read"), "keep me");
        assert_eq!(std::fs::read_to_string(&target).expect("read"), "secret");
        // A stale temporary file with a loose mode does not decide the mode.
        let stale = target.with_extension("tmp");
        std::fs::write(&stale, "old").expect("stale");
        std::fs::set_permissions(&stale, std::fs::Permissions::from_mode(0o644)).expect("chmod");
        write_atomic(&target, "secret2", true).expect("write");
        let mode = std::fs::metadata(&target)
            .expect("meta")
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
    }
}
