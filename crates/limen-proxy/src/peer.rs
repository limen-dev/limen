//! Proxy peering (ADR-0004). Workers reach the proxies through a load
//! balancer, so a session can land on a proxy that doesn't hold a tunnel to
//! the right worker. That proxy then opens the session through the proxy
//! that does: it calls the same `WorkerTunnel` service on the peer, with the
//! worker ID in metadata, and the peer forwards the stream into its tunnel.
//!
//! Peers authenticate both ways with internal-CA certificates. The client
//! side pins the peer's identity (`proxy` + ID from the registry) rather than
//! a host name, since peer addresses are private and often IPs.

use std::collections::HashMap;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use futures::Stream;
use limen_core::identity::ComponentKind;
use limen_proto::v1::registry_client::RegistryClient;
use limen_proto::v1::worker_tunnel_client::WorkerTunnelClient;
use limen_proto::v1::worker_tunnel_server::{WorkerTunnel, WorkerTunnelServer};
use limen_proto::v1::{ListTunnelsRequest, PeerTunnel, PingRequest, PingResponse, TunnelFrame};
use limen_tunnel::connect::TracedChannel as Channel;
use limen_tunnel::serve::{H2Settings, serve_h2};
use limen_tunnel::{PeerInfo, alpn};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, verify_tls12_signature, verify_tls13_signature};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};
use tokio::net::TcpStream;
use tokio_rustls::server::TlsStream;
use tokio_stream::StreamExt;
use tonic::{Request, Response, Status, Streaming};

use crate::Proxy;
use crate::tunnels::{Load, NoWorker, p2c};

/// Metadata naming the worker a peered session is for.
pub const WORKER_ID: &str = "x-limen-worker-id";

const REGISTRY_CACHE: Duration = Duration::from_secs(5);

// ---- Server side: forward a peer's session into a local tunnel --------------

pub(crate) async fn serve(proxy: &Proxy, tls: TlsStream<TcpStream>, peer: PeerInfo) {
    let Ok(internal_ca) = proxy.credentials().internal_ca() else {
        return;
    };
    let caller = peer
        .leaf()
        .map(|leaf| limen_ca::verify::verify_component(leaf, &internal_ca, false));
    match caller {
        Some(Ok(id)) if id.kind == ComponentKind::Proxy => {
            if is_revoked(proxy, &id.id) {
                tracing::warn!(peer = %id.id, "rejected peer: the proxy was revoked");
                return;
            }
            let routes = tonic::service::Routes::new(WorkerTunnelServer::new(Forwarder {
                proxy: proxy.clone(),
            }))
            .prepare();
            // A revoked proxy's certificate stays valid until it expires, so
            // the connection is dropped when the revocation arrives (with the
            // policy snapshot), as a revoked worker's tunnel is.
            let revoked = async {
                let mut tick = tokio::time::interval(Duration::from_secs(1));
                loop {
                    tick.tick().await;
                    if is_revoked(proxy, &id.id) {
                        break;
                    }
                }
            };
            tokio::select! {
                result = serve_h2(tls, peer, routes, H2Settings::default()) => {
                    if let Err(e) = result {
                        tracing::debug!(error = %e, peer = %id.id, "peer connection ended with error");
                    }
                }
                () = revoked => {
                    tracing::warn!(peer = %id.id, "peer connection closed: the proxy was revoked");
                }
            }
        }
        other => {
            tracing::warn!(remote = ?peer.remote_addr, result = ?other.map(|r| r.map(|i| i.kind)), "rejected peer: not a proxy certificate");
        }
    }
}

/// Whether the cached policy snapshot lists `component_id` as revoked.
fn is_revoked(proxy: &Proxy, component_id: &str) -> bool {
    proxy
        .policy
        .latest()
        .is_some_and(|s| s.restrictions.is_revoked(component_id))
}

struct Forwarder {
    proxy: Proxy,
}

type FrameStream = Pin<Box<dyn Stream<Item = Result<TunnelFrame, Status>> + Send>>;

#[tonic::async_trait]
impl WorkerTunnel for Forwarder {
    type OpenSessionStream = FrameStream;

    async fn open_session(
        &self,
        request: Request<Streaming<TunnelFrame>>,
    ) -> Result<Response<FrameStream>, Status> {
        let worker_id = request
            .metadata()
            .get(WORKER_ID)
            .and_then(|v| v.to_str().ok())
            .ok_or_else(|| Status::invalid_argument("missing worker id"))?
            .to_owned();
        // This proxy's view of the worker's load is the freshest: it counts
        // every session through its tunnels, peered ones included.
        let (channel, slot) = self
            .proxy
            .tunnels
            .reserve(&worker_id)
            .map_err(|why| match why {
                NoWorker::Full => {
                    Status::resource_exhausted(format!("no capacity: {worker_id} is full"))
                }
                NoWorker::None => limen_tunnel::refusal::no_tunnel(&worker_id),
            })?;
        // The worker verifies the grant inside the stream; this proxy only relays.
        let inbound = request.into_inner().map_while(Result::ok);
        let response = match WorkerTunnelClient::new(channel).open_session(inbound).await {
            Ok(response) => response,
            Err(s) => {
                if s.code() == tonic::Code::ResourceExhausted {
                    // Our figure was stale; the peer tries another worker.
                    // Give back this slot first so it isn't counted.
                    drop(slot);
                    self.proxy.tunnels.mark_full(&worker_id);
                } else if limen_tunnel::refusal::is_draining(&s) {
                    // The peer tries another worker (the status, with its
                    // marker, goes back as is); stop choosing this one here.
                    drop(slot);
                    self.proxy.tunnels.remove_worker(&worker_id);
                }
                return Err(s);
            }
        };
        tracing::info!(worker = %worker_id, "relaying a peered session");
        // The slot lives as long as the stream back to the peer.
        let outbound = response.into_inner().map(move |frame| {
            let _ = &slot;
            frame
        });
        Ok(Response::new(Box::pin(outbound)))
    }

    async fn ping(&self, _request: Request<PingRequest>) -> Result<Response<PingResponse>, Status> {
        Err(Status::unimplemented("ping workers directly"))
    }
}

// ---- Client side: find a peer holding a suitable tunnel ---------------------

#[derive(Debug, Default)]
pub(crate) struct PeerState {
    tunnels: Mutex<Option<(Instant, Vec<PeerTunnel>)>>,
    /// Per peer proxy ID: the address dialled and the channel to it. Each
    /// channel carries the client certificate it was built with, so renewals
    /// drop them all ([`PeerState::forget_channels`]).
    channels: Mutex<HashMap<String, (String, Channel)>>,
}

impl PeerState {
    /// The cached channel to `proxy_id`, if it was built for `address`.
    fn cached_channel(
        channels: &HashMap<String, (String, Channel)>,
        proxy_id: &str,
        address: &str,
    ) -> Option<Channel> {
        channels
            .get(proxy_id)
            .filter(|(dialled, _)| dialled == address)
            .map(|(_, channel)| channel.clone())
    }

    /// Read the registry again for the next session: a peer didn't hold a
    /// tunnel it lists.
    pub(crate) fn forget_tunnels(&self) {
        *self
            .tunnels
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = None;
    }

    /// Drop every cached channel, so the next session to a peer dials with the
    /// current certificate. Sessions already open keep their own clone.
    pub(crate) fn forget_channels(&self) {
        self.channels
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clear();
    }
}

/// A worker reachable through another proxy. Its load is counted by the
/// proxy holding the tunnel, while the session lasts.
pub(crate) struct Remote {
    pub worker_id: String,
    /// From the registry (the worker's certified name), if it has one.
    pub worker_name: Option<String>,
    pub proxy_id: String,
    pub channel: Channel,
}

/// Find a worker whose labels satisfy `accept` and that is not in
/// `exclude`, held by another proxy, chosen by [`p2c`] on the load the
/// holding proxies last reported. `gone` holds the (proxy, worker) pairs
/// that turned out not to have a tunnel.
pub(crate) async fn find(
    proxy: &Proxy,
    accept: impl Fn(&std::collections::BTreeMap<String, String>) -> bool,
    exclude: &[String],
    gone: &[(String, String)],
) -> Result<Result<Remote, NoWorker>, Status> {
    let tunnels = registry(proxy).await?;
    let candidates: Vec<&PeerTunnel> = tunnels
        .iter()
        .filter(|t| {
            !gone
                .iter()
                .any(|(proxy, worker)| *proxy == t.proxy_id && *worker == t.worker_id)
        })
        .filter(|t| eligible(t, &accept, exclude, |id| is_revoked(proxy, id)))
        .collect();
    if candidates.is_empty() {
        return Ok(Err(NoWorker::None));
    }
    let Some(pick) = p2c(&candidates, |t| peer_load(t).ratio(), &mut rand::rng()) else {
        return Ok(Err(NoWorker::Full));
    };
    let channel = peer_channel(proxy, &pick.proxy_id, &pick.peer_address)
        .map_err(|e| Status::internal(e.to_string()))?;
    // Control planes before names send none; the certified label has it too.
    let worker_name = Some(pick.worker_name.as_str())
        .filter(|n| !n.is_empty())
        .or_else(|| {
            pick.worker_labels
                .get(limen_core::names::NAME_LABEL)
                .map(String::as_str)
        })
        .map(str::to_owned);
    Ok(Ok(Remote {
        worker_id: pick.worker_id.clone(),
        worker_name,
        proxy_id: pick.proxy_id.clone(),
        channel,
    }))
}

/// Whether a worker held by a peer may take this session. The registry list
/// is cached for [`REGISTRY_CACHE`], so a worker revoked since then is still
/// in it: the snapshot's revocations are checked here, before a grant is
/// signed for it, not only by `must_end` once the session is open.
fn eligible(
    t: &PeerTunnel,
    accept: impl Fn(&std::collections::BTreeMap<String, String>) -> bool,
    exclude: &[String],
    revoked: impl Fn(&str) -> bool,
) -> bool {
    !t.peer_address.is_empty()
        && !exclude.contains(&t.worker_id)
        && !revoked(&t.worker_id)
        && accept(
            &t.worker_labels
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect(),
        )
}

fn peer_load(t: &PeerTunnel) -> Load {
    Load {
        active: t.active_sessions,
        max: t.max_sessions,
    }
}

async fn registry(proxy: &Proxy) -> Result<Vec<PeerTunnel>, Status> {
    if let Some((at, tunnels)) = proxy
        .peers
        .tunnels
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .as_ref()
        && at.elapsed() < REGISTRY_CACHE
    {
        return Ok(tunnels.clone());
    }
    let tunnels = RegistryClient::new(proxy.cp_channel())
        .list_tunnels(ListTunnelsRequest {})
        .await?
        .into_inner()
        .tunnels;
    *proxy
        .peers
        .tunnels
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner) =
        Some((Instant::now(), tunnels.clone()));
    Ok(tunnels)
}

fn peer_channel(proxy: &Proxy, proxy_id: &str, address: &str) -> anyhow::Result<Channel> {
    let mut channels = proxy
        .peers
        .channels
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if is_revoked(proxy, proxy_id) {
        channels.remove(proxy_id);
        anyhow::bail!("proxy {proxy_id} was revoked");
    }
    if let Some(ch) = PeerState::cached_channel(&channels, proxy_id, address) {
        return Ok(ch);
    }
    let creds = proxy.credentials();
    let provider = limen_tunnel::tls::provider();
    let verifier = PeerVerifier {
        internal_ca: creds.internal_ca()?,
        expected_id: proxy_id.to_owned(),
        provider: Arc::clone(&provider),
    };
    let identity = creds.tls_identity()?;
    let mut config = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(verifier))
        .with_client_auth_cert(identity.certs, identity.key)?;
    config.alpn_protocols = vec![alpn::PEER.to_vec()];
    // The server name is not checked (see PeerVerifier); any valid name will do.
    let channel = limen_tunnel::connect::channel(
        address,
        "peer.limen.invalid",
        limen_tunnel::connect::SharedClientConfig::new(config),
    );
    channels.insert(proxy_id.to_owned(), (address.to_owned(), channel.clone()));
    Ok(channel)
}

/// Accepts exactly one peer: a proxy certificate from the internal CA with
/// the expected ID. Host names are not used.
#[derive(Debug)]
struct PeerVerifier {
    internal_ca: CertificateDer<'static>,
    expected_id: String,
    provider: Arc<CryptoProvider>,
}

impl ServerCertVerifier for PeerVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let id = limen_ca::verify::verify_component(end_entity, &self.internal_ca, true)
            .map_err(|e| rustls::Error::General(e.to_string()))?;
        if id.kind == ComponentKind::Proxy && id.id == self.expected_id {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(rustls::Error::General(format!(
                "expected proxy {}, got {} {}",
                self.expected_id, id.kind, id.id
            )))
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lazy_channel() -> Channel {
        Channel::new(tonic::transport::Endpoint::from_static("http://limen.invalid").connect_lazy())
    }

    #[tokio::test]
    async fn a_cached_channel_is_reused_only_for_the_same_address() {
        let state = PeerState::default();
        state
            .channels
            .lock()
            .expect("lock")
            .insert("p1".into(), ("10.0.0.1:3443".into(), lazy_channel()));
        let channels = state.channels.lock().expect("lock");
        assert!(PeerState::cached_channel(&channels, "p1", "10.0.0.1:3443").is_some());
        // The peer moved: dial the new address instead of the stale one.
        assert!(PeerState::cached_channel(&channels, "p1", "10.0.0.2:3443").is_none());
        assert!(PeerState::cached_channel(&channels, "p2", "10.0.0.1:3443").is_none());
    }

    async fn ca(purpose: limen_ca::CaPurpose) -> limen_ca::CertificateAuthority {
        limen_ca::CertificateAuthority::create_self_signed(
            purpose,
            Arc::new(limen_ca::FileSigner::generate().expect("key")),
        )
        .await
        .expect("ca")
    }

    fn csr() -> Vec<u8> {
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("key");
        rcgen::CertificateParams::default()
            .serialize_request(&key)
            .expect("csr")
            .der()
            .to_vec()
    }

    async fn component(
        ca: &limen_ca::CertificateAuthority,
        kind: ComponentKind,
        id: &str,
    ) -> CertificateDer<'static> {
        ca.issue_component(limen_ca::ComponentCertRequest {
            csr_der: csr(),
            kind,
            id: id.into(),
            dns_names: vec!["localhost".into()],
            labels: std::collections::BTreeMap::new(),
            ttl: Duration::from_secs(600),
        })
        .await
        .expect("issue")
        .der
    }

    /// The client side of peering trusts exactly one peer: a proxy
    /// certificate from the internal CA carrying the ID the registry named.
    /// Anything else (another proxy, a worker, a user, a foreign CA) must
    /// fail the handshake, whatever host name was dialled.
    #[tokio::test]
    async fn the_peer_verifier_accepts_only_the_expected_proxy() {
        use limen_ca::CaPurpose;
        let internal = ca(CaPurpose::Internal).await;
        let rogue = ca(CaPurpose::Internal).await;
        let users = ca(CaPurpose::UserX509).await;
        let verifier = PeerVerifier {
            internal_ca: internal.cert_der().clone(),
            expected_id: "proxy-2".into(),
            provider: limen_tunnel::tls::provider(),
        };
        let check = |cert: &CertificateDer<'_>| {
            verifier.verify_server_cert(
                cert,
                &[],
                &ServerName::try_from("peer.limen.invalid").expect("name"),
                &[],
                UnixTime::now(),
            )
        };

        let expected = component(&internal, ComponentKind::Proxy, "proxy-2").await;
        check(&expected).expect("the expected peer is accepted");

        let refused = [
            (
                "another proxy",
                component(&internal, ComponentKind::Proxy, "proxy-3").await,
            ),
            (
                "a worker with the expected id",
                component(&internal, ComponentKind::Worker, "proxy-2").await,
            ),
            (
                "the control plane",
                component(&internal, ComponentKind::ControlPlane, "proxy-2").await,
            ),
            (
                "the expected id from a foreign CA",
                component(&rogue, ComponentKind::Proxy, "proxy-2").await,
            ),
        ];
        for (what, cert) in &refused {
            assert!(check(cert).is_err(), "{what} must be refused");
        }

        let user = users
            .issue_user(limen_ca::UserCertRequest {
                csr_der: csr(),
                username: "proxy-2".into(),
                roles: vec![],
                login_id: uuid::Uuid::now_v7(),
                ttl: Duration::from_secs(60),
                ci: None,
            })
            .await
            .expect("issue user");
        assert!(check(&user.der).is_err(), "a user certificate is refused");
        assert!(
            check(&CertificateDer::from(vec![0x30, 0x03, 0x02, 0x01, 0x01])).is_err(),
            "garbage is refused"
        );
    }

    #[test]
    fn a_revoked_worker_held_by_a_peer_is_never_chosen() {
        let tunnel = |id: &str| PeerTunnel {
            worker_id: id.into(),
            proxy_id: "p1".into(),
            peer_address: "10.0.0.1:3443".into(),
            ..PeerTunnel::default()
        };
        let any = |_: &std::collections::BTreeMap<String, String>| true;
        let none_revoked = |_: &str| false;
        let w2_revoked = |id: &str| id == "w2";
        assert!(eligible(&tunnel("w1"), any, &[], none_revoked));
        assert!(eligible(&tunnel("w2"), any, &[], none_revoked));
        assert!(eligible(&tunnel("w1"), any, &[], w2_revoked));
        assert!(!eligible(&tunnel("w2"), any, &[], w2_revoked));
        assert!(!eligible(&tunnel("w1"), any, &["w1".into()], none_revoked));
        assert!(!eligible(
            &tunnel("w1"),
            |_: &std::collections::BTreeMap<String, String>| false,
            &[],
            none_revoked
        ));
        let unreachable = PeerTunnel {
            peer_address: String::new(),
            ..tunnel("w1")
        };
        assert!(!eligible(&unreachable, any, &[], none_revoked));
    }

    #[tokio::test]
    async fn renewal_forgets_every_peer_channel() {
        let state = PeerState::default();
        {
            let mut channels = state.channels.lock().expect("lock");
            channels.insert("p1".into(), ("a:1".into(), lazy_channel()));
            channels.insert("p2".into(), ("b:1".into(), lazy_channel()));
        }
        state.forget_channels();
        assert!(state.channels.lock().expect("lock").is_empty());
    }
}
