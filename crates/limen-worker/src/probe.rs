//! Connection tests (ADR-0059): can this worker reach a resource, and is it
//! the server policy says it is?
//!
//! The control plane names a resource, never an address: the worker takes the
//! target from its own signed policy snapshot, so a test can't make it dial
//! anything policy doesn't already name. It uses the trust settings a session
//! would, stops before any login, and answers with one of a fixed set of
//! outcomes: nothing the target says is ever passed on.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use limen_policy::model::{Delegated, ResourceSpec};
use limen_proto::v1::connection_tests_client::ConnectionTestsClient;
use limen_proto::v1::{
    ClaimConnectionTestsRequest, ConnectionTestOutcome as Outcome, ReportConnectionTestRequest,
};
use russh::client;
use russh::keys::{PublicKey, PublicKeyOrCertificate};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;
use tokio::sync::watch;

use crate::Worker;
use crate::db::{Engine, StartTls, Target};

const POLL_EVERY: Duration = Duration::from_secs(2);
/// For one step: finding the name, connecting, or the handshake.
const STEP: Duration = Duration::from_secs(5);
/// For a whole test, whatever the steps add up to. The control plane gives
/// up on an answer a little later than this.
const WHOLE: Duration = Duration::from_secs(15);

/// Ask for tests and run them until shutdown. The control plane hands out a
/// few at a time.
pub(crate) async fn run(worker: Worker, mut shutdown: watch::Receiver<bool>) {
    let mut tick = tokio::time::interval(POLL_EVERY);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut client = None;
    loop {
        tokio::select! {
            _ = tick.tick() => {}
            _ = shutdown.changed() => return,
        }
        if client.is_none() {
            client = worker.control_plane().ok().map(ConnectionTestsClient::new);
        }
        let Some(c) = client.as_mut() else { continue };
        let claimed = match c.claim(ClaimConnectionTestsRequest {}).await {
            Ok(r) => r.into_inner().tests,
            Err(e) => {
                // A control plane from before this call says UNIMPLEMENTED.
                tracing::debug!(error = %e, "asking for connection tests failed");
                client = None;
                continue;
            }
        };
        // Side by side: one slow target must not use up the time the control
        // plane waits for the others.
        let finished = futures::future::join_all(claimed.into_iter().map(async |test| {
            let outcome =
                tokio::time::timeout(WHOLE, check(&worker, &test.resource, test.policy_version))
                    .await
                    .unwrap_or(Outcome::TimedOut);
            tracing::info!(resource = %test.resource, outcome = outcome.as_str_name(), "connection test");
            let report = ReportConnectionTestRequest {
                id: test.id,
                outcome: outcome.into(),
            };
            c.clone().report(report).await
        }))
        .await;
        for e in finished.into_iter().filter_map(Result::err) {
            tracing::warn!(error = %e, "reporting a connection test failed");
            client = None;
        }
    }
}

/// Test `resource` as policy version `version` (or a later one) has it.
async fn check(worker: &Worker, resource: &str, version: i64) -> Outcome {
    // The test is asked for right after a save: don't judge the old policy.
    if worker.policy_version().is_none_or(|v| v < version)
        && let Err(e) = worker.fetch_policy_once().await
    {
        tracing::warn!(error = %e, "couldn't fetch the policy for a connection test");
        return Outcome::PolicyNotReady;
    }
    let Ok(snapshot) = worker.policy.fresh(time::OffsetDateTime::now_utc()) else {
        return Outcome::PolicyNotReady;
    };
    if snapshot.version < version {
        return Outcome::PolicyNotReady;
    }
    let Some(doc) = snapshot.policy.resource(resource) else {
        return Outcome::NotServed;
    };
    if !snapshot
        .policy
        .worker_may_serve(resource, &worker.credentials().labels)
    {
        return Outcome::NotServed;
    }
    probe(worker, &doc.spec).await.unwrap_or_else(|o| o)
}

/// What to do once connected, decided before dialing so that a worker that
/// isn't set up for the target says so instead of connecting first.
enum Identity {
    /// Nothing proves who answered: raw TCP, or a target without TLS.
    Unproven,
    Ssh(PublicKey),
    /// TLS from the first byte, to this name.
    Tls(Arc<rustls::ClientConfig>, String),
    /// TLS after the database protocol's own negotiation.
    Database(Engine, Target),
    Mongo(Target),
    Kube(Arc<crate::kube::Upstream>),
}

async fn probe(worker: &Worker, spec: &ResourceSpec) -> Result<Outcome, Outcome> {
    let (address, identity) = plan(worker, spec).await?;
    let tcp = connect(&address, spec.delegated.as_ref()).await?;
    let _ = tcp.set_nodelay(true);
    match identity {
        Identity::Unproven => Ok(Outcome::ReachedUnverified),
        Identity::Ssh(pinned) => host_key(tcp, pinned).await,
        Identity::Tls(config, name) => {
            let name = rustls_pki_types::ServerName::try_from(name)
                .map_err(|_| Outcome::WorkerNotSetUp)?;
            let connector = tokio_rustls::TlsConnector::from(config);
            handshake(async { connector.connect(name, tcp).await.map(drop) }).await
        }
        Identity::Database(engine, target) => {
            match tokio::time::timeout(STEP, crate::db::start_tls(engine, &target, tcp)).await {
                Err(_) => Err(Outcome::TimedOut),
                Ok(Ok(())) => Ok(Outcome::Passed),
                Ok(Err(StartTls::NotOffered)) => Err(Outcome::TlsNotOffered),
                Ok(Err(StartTls::Io(e))) => Err(tls_outcome(&e)),
            }
        }
        Identity::Mongo(target) => handshake(async { target.start_tls(tcp).await.map(drop) }).await,
        Identity::Kube(up) => handshake(async { up.start_tls(tcp).await.map(drop) }).await,
    }
}

/// Where to connect and what to check there, with the same trust settings a
/// session uses.
async fn plan(worker: &Worker, spec: &ResourceSpec) -> Result<(String, Identity), Outcome> {
    let not_set_up = |e: String| {
        // Names paths and settings on this worker: for its log, not the console.
        tracing::warn!(error = %e, "connection test: this worker isn't set up for the target");
        Outcome::WorkerNotSetUp
    };
    if let Some(t) = &spec.ssh {
        let key = t.host_key.as_deref().ok_or(Outcome::HostKeyMissing)?;
        let key = PublicKey::from_openssh(key).map_err(|_| Outcome::HostKeyMissing)?;
        return Ok((t.address.clone(), Identity::Ssh(key)));
    }
    let sql = [
        (Engine::Postgres, &spec.postgres),
        (Engine::Redshift, &spec.redshift),
        (Engine::Mysql, &spec.mysql),
    ];
    if let Some((engine, t)) = sql
        .into_iter()
        .find_map(|(e, t)| t.as_ref().map(|t| (e, t)))
    {
        let target = Target::from_spec(t, worker.allow_insecure_db_targets())
            .await
            .map_err(not_set_up)?;
        let identity = if target.uses_tls() {
            Identity::Database(engine, target)
        } else {
            Identity::Unproven
        };
        return Ok((t.endpoint.clone(), identity));
    }
    if let Some(t) = &spec.mongodb {
        let target = Target::from_mongo(t, worker.allow_insecure_db_targets(), None)
            .await
            .map_err(not_set_up)?;
        let identity = if target.uses_tls() {
            Identity::Mongo(target)
        } else {
            Identity::Unproven
        };
        return Ok((t.endpoint.clone(), identity));
    }
    if let Some(t) = &spec.kubernetes {
        let up = worker.kube.clone().ok_or_else(|| {
            not_set_up("this worker serves no Kubernetes cluster: set LIMEN_KUBE_CLUSTER".into())
        })?;
        // A kube worker serves one cluster and refuses grants for another.
        if up.cluster() != t.cluster_name {
            return Err(not_set_up(format!(
                "this worker serves the cluster {}, not {}: check LIMEN_KUBE_CLUSTER",
                up.cluster(),
                t.cluster_name
            )));
        }
        return Ok((up.address().to_owned(), Identity::Kube(up)));
    }
    if let Some(t) = &spec.web {
        if t.insecure_dev {
            return if worker.allow_insecure_web_targets() {
                Ok((t.address.clone(), Identity::Unproven))
            } else {
                Err(not_set_up(
                    "the resource turns TLS off and this worker doesn't allow that".into(),
                ))
            };
        }
        let config = crate::session::web_tls(t)
            .await
            .map_err(|e| not_set_up(e.message().to_owned()))?;
        let name = t
            .tls_server_name
            .clone()
            .unwrap_or_else(|| host(&t.address));
        return Ok((t.address.clone(), Identity::Tls(Arc::new(config), name)));
    }
    if let Some(t) = &spec.tcp {
        return Ok((t.address.clone(), Identity::Unproven));
    }
    // The rest take their CA bundle from the worker's own settings.
    let (endpoint, tls, config, setting) = if let Some(t) = &spec.redis {
        (
            &t.endpoint,
            t.tls,
            worker.redis.tls.clone(),
            "LIMEN_REDIS_CA_FILE",
        )
    } else if let Some(t) = spec.opensearch.as_ref().or(spec.elasticsearch.as_ref()) {
        (
            &t.endpoint,
            t.tls,
            worker.search.probe_tls(),
            "LIMEN_SEARCH_CA_FILE",
        )
    } else if let Some(t) = spec.rabbitmq.as_ref().or(spec.kafka.as_ref()) {
        (
            &t.endpoint,
            t.tls,
            worker.broker.probe_tls(),
            "LIMEN_BROKER_CA_FILE",
        )
    } else {
        return Err(Outcome::NotServed);
    };
    let identity = match (tls, config) {
        (false, _) => Identity::Unproven,
        (true, Some(config)) => Identity::Tls(config, host(endpoint)),
        (true, None) => {
            return Err(not_set_up(format!("no CA bundle: set {setting}")));
        }
    };
    Ok((endpoint.clone(), identity))
}

/// `host` of `host:port`, without the brackets of an IPv6 address.
fn host(address: &str) -> String {
    crate::broker::host_of(address).to_owned()
}

/// Find the name, then connect to the first address that answers. Both steps
/// keep a delegated resource's bounds (ADR-0042).
async fn connect(address: &str, guard: Option<&Delegated>) -> Result<TcpStream, Outcome> {
    let found: Vec<SocketAddr> =
        match tokio::time::timeout(STEP, crate::dial::addresses(address, guard)).await {
            Err(_) => return Err(Outcome::TimedOut),
            Ok(Err(e)) if e.kind() == std::io::ErrorKind::PermissionDenied => {
                return Err(Outcome::AddressNotAllowed);
            }
            Ok(Err(_)) => return Err(Outcome::NameNotFound),
            Ok(Ok(found)) => found,
        };
    let attempts = async {
        let mut last = Outcome::NameNotFound;
        for addr in found {
            match TcpStream::connect(addr).await {
                Ok(tcp) => return Ok(tcp),
                Err(e) if e.kind() == std::io::ErrorKind::ConnectionRefused => {
                    last = Outcome::Refused;
                }
                Err(e) if e.kind() == std::io::ErrorKind::TimedOut => last = Outcome::TimedOut,
                Err(_) => last = Outcome::Unreachable,
            }
        }
        Err(last)
    };
    tokio::time::timeout(STEP, attempts)
        .await
        .unwrap_or(Err(Outcome::TimedOut))
}

async fn handshake(work: impl Future<Output = std::io::Result<()>>) -> Result<Outcome, Outcome> {
    match tokio::time::timeout(STEP, work).await {
        Err(_) => Err(Outcome::TimedOut),
        Ok(Ok(())) => Ok(Outcome::Passed),
        Ok(Err(e)) => Err(tls_outcome(&e)),
    }
}

/// Why a TLS handshake failed, as far as the person can act on it.
fn tls_outcome(e: &std::io::Error) -> Outcome {
    use rustls::CertificateError as C;
    let why = match e
        .get_ref()
        .and_then(|inner| inner.downcast_ref::<rustls::Error>())
    {
        Some(rustls::Error::InvalidCertificate(why)) => why,
        // The answer isn't TLS at all: a plain HTTP server, for one.
        Some(rustls::Error::InvalidMessage(_)) => return Outcome::TlsNotOffered,
        _ if e.kind() == std::io::ErrorKind::TimedOut => return Outcome::TimedOut,
        _ => return Outcome::TlsFailed,
    };
    match why {
        C::NotValidForName | C::NotValidForNameContext { .. } => Outcome::CertificateWrongName,
        C::Expired | C::ExpiredContext { .. } | C::NotValidYet | C::NotValidYetContext { .. } => {
            Outcome::CertificateExpired
        }
        _ => Outcome::CertificateNotTrusted,
    }
}

/// Compares the key the server proves it holds with the pinned one.
struct Pinned {
    key: PublicKey,
    mismatch: Arc<std::sync::atomic::AtomicBool>,
}

impl client::Handler for Pinned {
    type Error = russh::Error;

    #[allow(clippy::unused_async_trait_impl)] // the trait method is async
    async fn check_server_key(
        &mut self,
        server: &PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        let ok = crate::ssh::is_pinned(server, &self.key);
        if !ok {
            self.mismatch
                .store(true, std::sync::atomic::Ordering::SeqCst);
        }
        Ok(ok)
    }
}

/// The SSH key exchange, up to the host key. No login is tried.
async fn host_key<S>(stream: S, pinned: PublicKey) -> Result<Outcome, Outcome>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let mismatch = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let handler = Pinned {
        key: pinned,
        mismatch: Arc::clone(&mismatch),
    };
    let config = Arc::new(client::Config::default());
    match tokio::time::timeout(STEP, client::connect_stream(config, stream, handler)).await {
        Err(_) => Err(Outcome::TimedOut),
        Ok(Ok(handle)) => {
            let _ = handle
                .disconnect(russh::Disconnect::ByApplication, "", "")
                .await;
            Ok(Outcome::Passed)
        }
        Ok(Err(_)) if mismatch.load(std::sync::atomic::Ordering::SeqCst) => {
            Err(Outcome::HostKeyMismatch)
        }
        Ok(Err(_)) => Err(Outcome::SshFailed),
    }
}

#[cfg(test)]
mod tests {
    use limen_policy::model::DbTarget;
    use rcgen::{
        BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair, PKCS_ECDSA_P256_SHA256,
    };
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    use tokio::net::TcpListener;

    use super::*;

    struct Ca {
        issuer: Issuer<'static, KeyPair>,
        cert: rustls_pki_types::CertificateDer<'static>,
        pem: String,
    }

    fn ca() -> Ca {
        let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).expect("key");
        let mut params = CertificateParams::new(Vec::new()).expect("params");
        params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        let cert = params.self_signed(&key).expect("ca");
        Ca {
            cert: cert.der().clone(),
            pem: cert.pem(),
            issuer: Issuer::new(params, key),
        }
    }

    fn server_config(ca: &Ca, name: &str, expired: bool) -> Arc<rustls::ServerConfig> {
        let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).expect("key");
        let mut params = CertificateParams::new(vec![name.to_owned()]).expect("params");
        if expired {
            params.not_before = rcgen::date_time_ymd(2001, 1, 1);
            params.not_after = rcgen::date_time_ymd(2002, 1, 1);
        }
        let cert = params.signed_by(&key, &ca.issuer).expect("leaf");
        let key = rustls_pki_types::PrivateKeyDer::try_from(key.serialize_der()).expect("der");
        Arc::new(
            rustls::ServerConfig::builder_with_provider(limen_tunnel::tls::provider())
                .with_safe_default_protocol_versions()
                .expect("versions")
                .with_no_client_auth()
                .with_single_cert(vec![cert.der().clone()], key)
                .expect("config"),
        )
    }

    fn trusting(ca: &Ca) -> Arc<rustls::ClientConfig> {
        let mut roots = rustls::RootCertStore::empty();
        roots.add(ca.cert.clone()).expect("root");
        Arc::new(
            rustls::ClientConfig::builder_with_provider(limen_tunnel::tls::provider())
                .with_safe_default_protocol_versions()
                .expect("versions")
                .with_root_certificates(roots)
                .with_no_client_auth(),
        )
    }

    /// The outcome of a TLS handshake as `localhost` with this server.
    async fn shake(server: Arc<rustls::ServerConfig>, trust: &Ca) -> Outcome {
        let (near, far) = tokio::io::duplex(64 * 1024);
        tokio::spawn(async move {
            let _ = tokio_rustls::TlsAcceptor::from(server).accept(far).await;
        });
        let name = rustls_pki_types::ServerName::try_from("localhost").expect("name");
        let connector = tokio_rustls::TlsConnector::from(trusting(trust));
        handshake(async { connector.connect(name, near).await.map(drop) })
            .await
            .unwrap_or_else(|o| o)
    }

    #[tokio::test]
    async fn each_certificate_problem_has_its_own_answer() {
        let (good, other) = (ca(), ca());
        let localhost = server_config(&good, "localhost", false);
        assert_eq!(shake(localhost.clone(), &good).await, Outcome::Passed);
        assert_eq!(
            shake(localhost, &other).await,
            Outcome::CertificateNotTrusted
        );
        assert_eq!(
            shake(server_config(&good, "elsewhere", false), &good).await,
            Outcome::CertificateWrongName
        );
        assert_eq!(
            shake(server_config(&good, "localhost", true), &good).await,
            Outcome::CertificateExpired
        );
    }

    #[tokio::test]
    async fn a_server_that_answers_in_plain_text_offers_no_tls() {
        let (near, mut far) = tokio::io::duplex(64 * 1024);
        tokio::spawn(async move {
            let mut hello = [0u8; 64];
            far.read_exact(&mut hello).await.expect("a ClientHello");
            far.write_all(b"HTTP/1.1 400 Bad Request\r\nconnection: close\r\n\r\n")
                .await
                .expect("reply");
        });
        let name = rustls_pki_types::ServerName::try_from("localhost").expect("name");
        let connector = tokio_rustls::TlsConnector::from(trusting(&ca()));
        assert_eq!(
            handshake(async { connector.connect(name, near).await.map(drop) }).await,
            Err(Outcome::TlsNotOffered)
        );
    }

    #[tokio::test]
    async fn connecting_says_what_went_wrong() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let open = listener.local_addr().expect("addr").to_string();
        assert!(connect(&open, None).await.is_ok());
        // A delegated resource may never reach loopback.
        let guard = Delegated {
            profile: "p".into(),
            hosts: Vec::new(),
            cidrs: Vec::new(),
            ports: Vec::new(),
        };
        assert_eq!(
            connect(&open, Some(&guard)).await.expect_err("refused"),
            Outcome::AddressNotAllowed
        );
        drop(listener);
        assert_eq!(
            connect(&open, None).await.expect_err("closed"),
            Outcome::Refused
        );
        assert_eq!(
            connect("no-such-host.invalid:22", None)
                .await
                .expect_err("no name"),
            Outcome::NameNotFound
        );
    }

    /// A server that reads a PostgreSQL `SSLRequest` and answers `reply`,
    /// then speaks TLS if it said yes.
    async fn postgres(reply: u8, tls: Arc<rustls::ServerConfig>) -> TcpStream {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        tokio::spawn(async move {
            let (mut tcp, _) = listener.accept().await.expect("accept");
            let mut asked = [0u8; 8];
            tcp.read_exact(&mut asked).await.expect("SSLRequest");
            assert_eq!(asked, [0, 0, 0, 8, 0x04, 0xd2, 0x16, 0x2f]);
            tcp.write_all(&[reply]).await.expect("reply");
            if reply == b'S' {
                let _ = tokio_rustls::TlsAcceptor::from(tls).accept(tcp).await;
            }
        });
        TcpStream::connect(addr).await.expect("connect")
    }

    #[tokio::test]
    async fn a_database_is_asked_for_tls_and_never_logged_in_to() {
        let good = ca();
        let dir = tempfile::tempdir().expect("dir");
        let file = dir.path().join("ca.pem");
        std::fs::write(&file, &good.pem).expect("write");
        let spec: DbTarget = serde_json::from_value(serde_json::json!({
            "endpoint": "localhost:5432", "iam_auth": false, "tls_ca_file": file,
        }))
        .expect("spec");
        let target = Target::from_spec(&spec, false).await.expect("target");
        let config = server_config(&good, "localhost", false);
        let yes = postgres(b'S', Arc::clone(&config)).await;
        assert!(
            crate::db::start_tls(Engine::Postgres, &target, yes)
                .await
                .is_ok()
        );
        let no = postgres(b'N', config).await;
        assert!(matches!(
            crate::db::start_tls(Engine::Postgres, &target, no).await,
            Err(StartTls::NotOffered)
        ));
    }
}
