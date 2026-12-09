//! Connecting to a database target (ADR-0033 section 2): TCP, then TLS with
//! `verify-full` against the CA bundle the resource names.

use std::sync::Arc;
use std::time::Duration;

use limen_policy::model::{DbTarget, MongoTarget};
use rustls::{ClientConfig, RootCertStore};
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// The host part of `host:port` (brackets of an IPv6 address removed).
fn host_of(endpoint: &str) -> Result<String, String> {
    endpoint
        .rsplit_once(':')
        .map(|(h, _)| h.trim_matches(['[', ']']).to_owned())
        .filter(|h| !h.is_empty())
        .ok_or_else(|| "endpoint must be host:port".to_owned())
}

pub trait Io: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Io for T {}

/// A boxed byte stream to the target.
pub type BoxedIo = Box<dyn Io>;

/// A client certificate and key, for servers that log the worker in by its
/// certificate (MongoDB `MONGODB-X509`).
pub struct ClientIdentity {
    pub chain: Vec<CertificateDer<'static>>,
    pub key: PrivateKeyDer<'static>,
}

impl std::fmt::Debug for ClientIdentity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ClientIdentity([REDACTED])")
    }
}

/// What every protocol's resource says about reaching its server.
struct Params<'a> {
    endpoint: &'a str,
    tls_server_name: Option<&'a str>,
    tls_ca_file: Option<&'a str>,
    insecure_dev: bool,
}

/// Where and how to reach one database.
#[derive(Debug, Clone)]
pub struct Target {
    /// `host:port`.
    pub endpoint: String,
    host: String,
    /// The resource names the certificate's name, so it stays when the
    /// endpoint changes (following a replica set primary).
    fixed_name: bool,
    /// `None` only for `insecure_dev` targets.
    tls: Option<Arc<ClientConfig>>,
    /// Set for a resource built from a profile (ADR-0042): what the worker
    /// may dial. Kept when the endpoint follows a replica set primary.
    guard: Option<limen_policy::model::Delegated>,
    /// The configured `host:port`, kept when the endpoint follows a primary.
    bootstrap: String,
    /// The resource's `hosts`: where a server may send the worker next.
    follow_hosts: Vec<String>,
}

impl Target {
    /// Build the connection settings from the resource. `allow_insecure` is
    /// the worker's `--allow-insecure-db-targets`.
    pub async fn from_spec(spec: &DbTarget, allow_insecure: bool) -> Result<Self, String> {
        Self::build(
            &Params {
                endpoint: &spec.endpoint,
                tls_server_name: spec.tls_server_name.as_deref(),
                tls_ca_file: spec.tls_ca_file.as_deref(),
                insecure_dev: spec.insecure_dev,
            },
            allow_insecure,
            None,
        )
        .await
    }

    /// The same for a MongoDB-compatible server, optionally presenting a
    /// client certificate.
    pub async fn from_mongo(
        spec: &MongoTarget,
        allow_insecure: bool,
        identity: Option<ClientIdentity>,
    ) -> Result<Self, String> {
        Self::build(
            &Params {
                endpoint: &spec.endpoint,
                tls_server_name: spec.tls_server_name.as_deref(),
                tls_ca_file: spec.tls_ca_file.as_deref(),
                insecure_dev: spec.insecure_dev,
            },
            allow_insecure,
            identity,
        )
        .await
        .map(|target| target.following(&spec.hosts))
    }

    async fn build(
        spec: &Params<'_>,
        allow_insecure: bool,
        identity: Option<ClientIdentity>,
    ) -> Result<Self, String> {
        let host = match spec.tls_server_name {
            Some(name) => name.to_owned(),
            None => host_of(spec.endpoint)?,
        };
        let fixed_name = spec.tls_server_name.is_some();
        if spec.insecure_dev {
            if !allow_insecure {
                return Err("this resource disables TLS (insecure_dev) but the worker was not started with --allow-insecure-db-targets".into());
            }
            return Ok(Self {
                endpoint: spec.endpoint.to_owned(),
                host,
                fixed_name,
                tls: None,
                guard: None,
                bootstrap: spec.endpoint.to_owned(),
                follow_hosts: Vec::new(),
            });
        }
        let path = spec
            .tls_ca_file
            .ok_or("tls_ca_file is required: Limen verifies the database's certificate (set insecure_dev only in the local profile)")?;
        let pem = tokio::fs::read(path)
            .await
            .map_err(|e| format!("reading tls_ca_file {path}: {e}"))?;
        let mut roots = RootCertStore::empty();
        let mut count = 0;
        for cert in CertificateDer::pem_slice_iter(&pem) {
            let cert = cert.map_err(|e| format!("tls_ca_file {path}: {e}"))?;
            roots
                .add(cert)
                .map_err(|e| format!("tls_ca_file {path}: {e}"))?;
            count += 1;
        }
        if count == 0 {
            return Err(format!("tls_ca_file {path} holds no certificates"));
        }
        let builder = ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())?
        .with_root_certificates(roots);
        let config = match identity {
            Some(id) => builder
                .with_client_auth_cert(id.chain, id.key)
                .map_err(|e| format!("client certificate: {e}"))?,
            None => builder.with_no_client_auth(),
        };
        Ok(Self {
            endpoint: spec.endpoint.to_owned(),
            host,
            fixed_name,
            tls: Some(Arc::new(config)),
            guard: None,
            bootstrap: spec.endpoint.to_owned(),
            follow_hosts: Vec::new(),
        })
    }

    /// The hosts the resource lets a server send the worker to.
    #[must_use]
    pub fn following(mut self, hosts: &[String]) -> Self {
        self.follow_hosts = hosts.to_vec();
        self
    }

    /// Whether the worker may go on to `reported` (a primary a replica set
    /// member named): see [`limen_policy::delegation::may_follow`].
    #[must_use]
    pub fn may_follow(&self, reported: &str) -> bool {
        limen_policy::delegation::may_follow(&self.bootstrap, reported, &self.follow_hosts)
    }

    /// The same target, dialed only where `guard` allows (ADR-0042).
    #[must_use]
    pub fn guarded(mut self, guard: Option<limen_policy::model::Delegated>) -> Self {
        self.guard = guard;
        self
    }

    /// The same settings for another `host:port` (a replica set's primary).
    /// The certificate name follows the new host unless the resource fixed it.
    pub fn with_endpoint(&self, endpoint: &str) -> Result<Self, String> {
        let mut next = self.clone();
        if !self.fixed_name {
            next.host = host_of(endpoint)?;
        }
        endpoint.clone_into(&mut next.endpoint);
        Ok(next)
    }

    /// Whether the connection will be encrypted.
    #[must_use]
    pub fn uses_tls(&self) -> bool {
        self.tls.is_some()
    }

    pub async fn dial(&self) -> std::io::Result<TcpStream> {
        let tcp = tokio::time::timeout(
            CONNECT_TIMEOUT,
            crate::dial::connect(&self.endpoint, self.guard.as_ref()),
        )
        .await
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "connect timed out"))??;
        tcp.set_nodelay(true)?;
        Ok(tcp)
    }

    /// Run the TLS handshake on `tcp`. Only valid when `uses_tls()`.
    pub async fn start_tls(&self, tcp: TcpStream) -> std::io::Result<BoxedIo> {
        let config = self.tls.clone().ok_or_else(|| {
            std::io::Error::new(std::io::ErrorKind::InvalidInput, "TLS is not configured")
        })?;
        let name = ServerName::try_from(self.host.clone())
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e.to_string()))?;
        let tls = tokio::time::timeout(
            CONNECT_TIMEOUT,
            TlsConnector::from(config).connect(name, tcp),
        )
        .await
        .map_err(|_| {
            std::io::Error::new(std::io::ErrorKind::TimedOut, "TLS handshake timed out")
        })??;
        Ok(Box::new(tls))
    }
}

#[cfg(test)]
mod tests {
    use rcgen::{
        BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair, PKCS_ECDSA_P256_SHA256,
    };
    use tokio::net::TcpListener;
    use tokio_rustls::TlsAcceptor;

    use super::*;

    struct TestCa {
        issuer: Issuer<'static, KeyPair>,
        pem: String,
    }

    fn test_ca() -> TestCa {
        let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).expect("key");
        let mut params = CertificateParams::new(Vec::new()).expect("params");
        params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        let pem = params.self_signed(&key).expect("ca").pem();
        TestCa {
            issuer: Issuer::new(params, key),
            pem,
        }
    }

    /// A database that completes TLS handshakes as `name`, signed by `ca`.
    /// Its `host:port` on loopback.
    async fn tls_server(ca: &TestCa, name: &str) -> String {
        let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).expect("key");
        let cert = CertificateParams::new(vec![name.to_owned()])
            .expect("params")
            .signed_by(&key, &ca.issuer)
            .expect("leaf");
        let config = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .expect("versions")
        .with_no_client_auth()
        .with_single_cert(
            vec![cert.der().clone()],
            PrivateKeyDer::try_from(key.serialize_der()).expect("key der"),
        )
        .expect("server config");
        let acceptor = TlsAcceptor::from(Arc::new(config));
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let port = listener.local_addr().expect("addr").port();
        tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                let acceptor = acceptor.clone();
                tokio::spawn(async move {
                    if let Ok(mut tls) = acceptor.accept(tcp).await {
                        let _ = tokio::io::AsyncWriteExt::shutdown(&mut tls).await;
                    }
                });
            }
        });
        format!("localhost:{port}")
    }

    fn write_ca(dir: &tempfile::TempDir, file: &str, pem: &str) -> String {
        let path = dir.path().join(file);
        std::fs::write(&path, pem).expect("write CA");
        path.to_str().expect("utf8").to_owned()
    }

    fn spec(endpoint: &str, ca_file: Option<&str>, name: Option<&str>) -> DbTarget {
        serde_json::from_value(serde_json::json!({
            "endpoint": endpoint,
            "iam_auth": false,
            "tls_ca_file": ca_file,
            "tls_server_name": name,
        }))
        .expect("spec")
    }

    /// Whether a TLS session to the target comes up.
    async fn handshake(target: &Target) -> Result<(), String> {
        let tcp = target.dial().await.map_err(|e| format!("dial: {e}"))?;
        target
            .start_tls(tcp)
            .await
            .map(|_| ())
            .map_err(|e| e.to_string())
    }

    /// Without a CA bundle there is no verified TLS, so the resource can't be
    /// used; plain text needs the worker's own flag. All of it is decided
    /// before anything is dialed.
    #[tokio::test]
    async fn a_target_without_a_ca_bundle_or_with_tls_off_is_refused() {
        let dir = tempfile::tempdir().expect("dir");
        let err = Target::from_spec(&spec("db.internal:5432", None, None), false)
            .await
            .expect_err("no CA");
        assert!(err.contains("tls_ca_file is required"), "{err}");

        let empty = write_ca(&dir, "empty.pem", "");
        let err = Target::from_spec(&spec("db.internal:5432", Some(&empty), None), false)
            .await
            .expect_err("no certificates");
        assert!(err.contains("holds no certificates"), "{err}");

        let missing = dir.path().join("missing.pem");
        let err = Target::from_spec(&spec("db.internal:5432", missing.to_str(), None), false)
            .await
            .expect_err("unreadable");
        assert!(err.contains("reading tls_ca_file"), "{err}");

        let junk = write_ca(
            &dir,
            "junk.pem",
            "-----BEGIN CERTIFICATE-----\n!!!!\n-----END CERTIFICATE-----\n",
        );
        Target::from_spec(&spec("db.internal:5432", Some(&junk), None), false)
            .await
            .expect_err("a CA bundle that doesn't parse");

        // The host for the certificate name comes from `host:port`.
        let ca = write_ca(&dir, "ca.pem", &test_ca().pem);
        for endpoint in ["db.internal", ":5432"] {
            let err = Target::from_spec(&spec(endpoint, Some(&ca), None), false)
                .await
                .expect_err(endpoint);
            assert!(err.contains("host:port"), "{endpoint}: {err}");
        }

        let plain: DbTarget = serde_json::from_value(serde_json::json!({
            "endpoint": "db.internal:5432", "iam_auth": false, "insecure_dev": true,
        }))
        .expect("spec");
        let err = Target::from_spec(&plain, false)
            .await
            .expect_err("plain text without the flag");
        assert!(err.contains("--allow-insecure-db-targets"), "{err}");
        let allowed = Target::from_spec(&plain, true)
            .await
            .expect("with the flag");
        assert!(!allowed.uses_tls());
        // A plain target never pretends to have done a TLS handshake.
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let tcp = TcpStream::connect(listener.local_addr().expect("addr"))
            .await
            .expect("connect");
        let err = allowed.start_tls(tcp).await.err().expect("no TLS config");
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
    }

    /// `verify-full`: the database's certificate must chain to the resource's
    /// CA and carry the expected name, and the name pinned by
    /// `tls_server_name` survives following a replica set primary.
    #[tokio::test]
    async fn the_database_certificate_is_checked_for_issuer_and_name() {
        let dir = tempfile::tempdir().expect("dir");
        let ca = test_ca();
        let ca_file = write_ca(&dir, "ca.pem", &ca.pem);
        let other_file = write_ca(&dir, "other.pem", &test_ca().pem);
        let named = tls_server(&ca, "db.internal").await;
        let local = tls_server(&ca, "localhost").await;

        // The right CA and the name the certificate carries.
        let pinned = Target::from_spec(&spec(&named, Some(&ca_file), Some("db.internal")), false)
            .await
            .expect("target");
        assert!(pinned.uses_tls());
        handshake(&pinned).await.expect("verified TLS");

        // The same server, but another name, or another CA: refused.
        let wrong_name =
            Target::from_spec(&spec(&named, Some(&ca_file), Some("other.internal")), false)
                .await
                .expect("target");
        handshake(&wrong_name).await.expect_err("wrong name");
        let wrong_ca =
            Target::from_spec(&spec(&named, Some(&other_file), Some("db.internal")), false)
                .await
                .expect("target");
        handshake(&wrong_ca).await.expect_err("untrusted issuer");
        // Without `tls_server_name`, the name is the endpoint's host, which
        // this certificate doesn't carry.
        let by_host = Target::from_spec(&spec(&named, Some(&ca_file), None), false)
            .await
            .expect("target");
        handshake(&by_host).await.expect_err("name is localhost");

        // Following a primary: a pinned name stays, so a server that is
        // only `localhost` is refused, and one that is `db.internal` works.
        let followed = pinned.with_endpoint(&local).expect("endpoint");
        handshake(&followed).await.expect_err("pinned name kept");
        let back = followed.with_endpoint(&named).expect("endpoint");
        handshake(&back).await.expect("pinned name");

        // Unpinned, the name follows the new host.
        let unpinned = Target::from_spec(&spec("db.internal:1", Some(&ca_file), None), false)
            .await
            .expect("target");
        handshake(&unpinned.with_endpoint(&local).expect("endpoint"))
            .await
            .expect("name follows the host");
        unpinned
            .with_endpoint("no-port")
            .expect_err("not host:port");
    }

    /// The MongoDB client key travels in `Target` (its TLS config) and in
    /// `ClientIdentity`. Neither may print it.
    #[tokio::test]
    async fn debug_of_a_target_with_a_client_key_never_shows_the_key() {
        let dir = tempfile::tempdir().expect("dir");
        let ca = test_ca();
        let ca_file = write_ca(&dir, "ca.pem", &ca.pem);
        let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).expect("key");
        let cert = CertificateParams::new(vec!["worker".to_owned()])
            .expect("params")
            .signed_by(&key, &ca.issuer)
            .expect("client cert");
        let der = key.serialize_der();
        let identity = || ClientIdentity {
            chain: vec![cert.der().clone()],
            key: PrivateKeyDer::try_from(der.clone()).expect("key der"),
        };
        // The private scalar: the OCTET STRING after `ECPrivateKey`'s version.
        let at = der
            .windows(5)
            .position(|w| w == [0x02, 0x01, 0x01, 0x04, 0x20])
            .expect("an ECPrivateKey")
            + 5;
        let scalar = &der[at..at + 32];
        let leaks = |out: &str| -> Vec<String> {
            let mut found = Vec::new();
            for window in scalar.windows(6) {
                let list = format!("{window:?}");
                let list = list[1..list.len() - 1].to_owned();
                let hex = window.iter().fold(String::new(), |mut s, b| {
                    use std::fmt::Write as _;
                    let _ = write!(s, "{b:02x}");
                    s
                });
                for needle in [list, hex.to_uppercase(), hex] {
                    if out.contains(&needle) {
                        found.push(needle);
                    }
                }
            }
            found
        };
        // The check finds a scalar that is printed.
        let printed = leaks(&format!("{scalar:?}"));
        assert!(printed.len() > 1, "{printed:?}");

        let shown = format!("{:?} {:#?}", identity(), identity());
        assert!(leaks(&shown).is_empty(), "{shown}");
        assert!(!shown.contains(&key.serialize_pem()));

        let mongo: MongoTarget = serde_json::from_value(serde_json::json!({
            "endpoint": "db.internal:27017", "auth": "x509", "tls_ca_file": ca_file,
        }))
        .expect("spec");
        let target = Target::from_mongo(&mongo, false, Some(identity()))
            .await
            .expect("target");
        let shown = format!("{target:?} {target:#?}");
        assert!(shown.contains("db.internal:27017"), "{shown}");
        let found = leaks(&shown);
        assert!(found.is_empty(), "client key in Debug output: {found:?}");
    }
}
