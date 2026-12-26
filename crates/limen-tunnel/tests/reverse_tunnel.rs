//! ADR-0003: the worker dials the proxy, then serves gRPC on that connection.

use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use futures::{Stream, StreamExt};
use limen_ca::{CaPurpose, CertificateAuthority, ComponentCertRequest, FileSigner};
use limen_core::identity::ComponentKind;
use limen_proto::v1::worker_tunnel_client::WorkerTunnelClient;
use limen_proto::v1::worker_tunnel_server::{WorkerTunnel, WorkerTunnelServer};
use limen_proto::v1::{PingRequest, PingResponse, TunnelFrame, tunnel_frame::Frame};
use limen_tunnel::serve::{H2Settings, serve_h2};
use limen_tunnel::tls::{
    ClientAuth, Identity, client_config, server_config, server_config_with_resolver,
};
use limen_tunnel::tunnel::TunnelChannel;
use limen_tunnel::{PeerInfo, alpn};
use rcgen::{CertificateParams, KeyPair, PKCS_ECDSA_P256_SHA256};
use tokio::net::TcpListener;
use tokio_rustls::{TlsAcceptor, TlsConnector};
use tonic::{Request, Response, Status, Streaming};

struct Worker {
    id: String,
}

#[tonic::async_trait]
impl WorkerTunnel for Worker {
    type OpenSessionStream = Pin<Box<dyn Stream<Item = Result<TunnelFrame, Status>> + Send>>;

    async fn open_session(
        &self,
        request: Request<Streaming<TunnelFrame>>,
    ) -> Result<Response<Self::OpenSessionStream>, Status> {
        // Echo data frames back, uppercased, to prove both directions stream.
        let inbound = request.into_inner();
        let out = inbound.map(|frame| {
            let frame = frame?;
            Ok(match frame.frame {
                Some(Frame::Data(d)) => TunnelFrame {
                    frame: Some(Frame::Data(d.to_ascii_uppercase().into())),
                },
                other => TunnelFrame { frame: other },
            })
        });
        Ok(Response::new(Box::pin(out)))
    }

    async fn ping(&self, request: Request<PingRequest>) -> Result<Response<PingResponse>, Status> {
        let peer = request.extensions().get::<PeerInfo>().cloned();
        assert!(peer.is_some(), "PeerInfo must be attached to every request");
        Ok(Response::new(PingResponse {
            worker_id: self.id.clone(),
            draining: false,
            ..Default::default()
        }))
    }
}

async fn identity(
    ca: &CertificateAuthority,
    kind: ComponentKind,
    id: &str,
    dns: &[&str],
) -> Identity {
    let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).expect("key");
    let csr = CertificateParams::default()
        .serialize_request(&key)
        .expect("csr");
    let issued = ca
        .issue_component(ComponentCertRequest {
            csr_der: csr.der().to_vec(),
            kind,
            id: id.into(),
            dns_names: dns.iter().map(|s| (*s).to_owned()).collect(),
            labels: std::collections::BTreeMap::new(),
            ttl: Duration::from_secs(600),
        })
        .await
        .expect("issue");
    Identity::from_pem(&issued.pem, &key.serialize_pem()).expect("identity")
}

#[tokio::test]
async fn worker_serves_grpc_over_outbound_connection() {
    let ca = CertificateAuthority::create_self_signed(
        CaPurpose::Internal,
        Arc::new(FileSigner::generate().expect("key")),
    )
    .await
    .expect("ca");
    let roots = vec![ca.cert_der().clone()];
    let proxy_id = identity(&ca, ComponentKind::Proxy, "proxy-1", &["localhost"]).await;
    let worker_id = identity(&ca, ComponentKind::Worker, "worker-1", &[]).await;

    // Proxy side: accept one TLS connection and act as the gRPC client.
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let acceptor = TlsAcceptor::from(Arc::new(
        server_config(proxy_id, &roots, ClientAuth::Required, &[alpn::TUNNEL])
            .expect("server config"),
    ));
    let ca_der = ca.cert_der().clone();
    let proxy = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.expect("accept");
        let tls = acceptor.accept(tcp).await.expect("handshake");
        assert_eq!(tls.get_ref().1.alpn_protocol(), Some(alpn::TUNNEL));
        let peer = PeerInfo::from_tls(&tls, None);
        let worker =
            limen_ca::verify::verify_component(peer.leaf().expect("client cert"), &ca_der, false)
                .expect("worker identity");
        assert_eq!(worker.kind, ComponentKind::Worker);

        let (channel, conn) = TunnelChannel::handshake(tls, H2Settings::default())
            .await
            .expect("h2 handshake");
        let conn = tokio::spawn(conn);
        let mut client = WorkerTunnelClient::new(channel.clone());

        let pong = client
            .ping(PingRequest {})
            .await
            .expect("ping")
            .into_inner();
        assert_eq!(pong.worker_id, "worker-1");

        let frames = tokio_stream::iter(["hello", "tunnel"].map(|s| TunnelFrame {
            frame: Some(Frame::Data(s.as_bytes().to_vec().into())),
        }));
        let mut replies = client
            .open_session(frames)
            .await
            .expect("open")
            .into_inner();
        let mut got = Vec::new();
        while let Some(frame) = replies.next().await {
            if let Some(Frame::Data(d)) = frame.expect("frame").frame {
                got.push(String::from_utf8(d.into()).expect("utf8"));
            }
        }
        assert_eq!(got, ["HELLO", "TUNNEL"]);
        drop(client);
        drop(channel);
        conn.abort();
    });

    // Worker side: dial out, then serve.
    let connector = TlsConnector::from(Arc::new(
        client_config(&roots, Some(worker_id), &[alpn::TUNNEL]).expect("client config"),
    ));
    let tcp = tokio::net::TcpStream::connect(addr).await.expect("connect");
    let tls = connector
        .connect("localhost".try_into().expect("name"), tcp)
        .await
        .expect("worker handshake");
    let routes = tonic::service::Routes::new(WorkerTunnelServer::new(Worker {
        id: "worker-1".into(),
    }))
    .prepare();
    let peer = PeerInfo {
        remote_addr: Some(addr),
        server_name: None,
        client_certs: vec![],
    };
    let served = tokio::time::timeout(
        Duration::from_secs(10),
        serve_h2(tls, peer, routes, H2Settings::default()),
    )
    .await;
    proxy.await.expect("proxy task");
    // The worker's serve loop returns once the proxy closes the connection,
    // which is the worker's signal to reconnect.
    assert!(
        served.is_ok(),
        "serve_h2 must return when the proxy goes away"
    );
}

#[tokio::test]
async fn proxy_rejects_worker_from_another_ca() {
    let ca = CertificateAuthority::create_self_signed(
        CaPurpose::Internal,
        Arc::new(FileSigner::generate().expect("key")),
    )
    .await
    .expect("ca");
    let rogue = CertificateAuthority::create_self_signed(
        CaPurpose::Internal,
        Arc::new(FileSigner::generate().expect("key")),
    )
    .await
    .expect("rogue ca");
    let proxy_id = identity(&ca, ComponentKind::Proxy, "proxy-1", &["localhost"]).await;
    let rogue_worker = identity(&rogue, ComponentKind::Worker, "evil", &[]).await;

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let acceptor = TlsAcceptor::from(Arc::new(
        server_config(
            proxy_id,
            &[ca.cert_der().clone()],
            ClientAuth::Required,
            &[alpn::TUNNEL],
        )
        .expect("cfg"),
    ));
    let server = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.expect("accept");
        acceptor.accept(tcp).await.map(|_| ())
    });
    // The rogue worker trusts the real CA (so it accepts the proxy) but presents a rogue cert.
    let connector = TlsConnector::from(Arc::new(
        client_config(
            &[ca.cert_der().clone()],
            Some(rogue_worker),
            &[alpn::TUNNEL],
        )
        .expect("cfg"),
    ));
    let tcp = tokio::net::TcpStream::connect(addr).await.expect("connect");
    let client_side = connector
        .connect("localhost".try_into().expect("name"), tcp)
        .await;
    let server_side = server.await.expect("join");
    // In TLS 1.3 the client may finish before the server rejects its cert, so
    // the server's result is what counts.
    assert!(
        server_side.is_err(),
        "server must reject a client cert from an unknown CA (client: {:?})",
        client_side.is_ok()
    );
}

/// Run one TLS handshake between `server` and `client` and return the
/// server's result: on success, how many client certificates it saw.
async fn handshake(
    server: rustls::ServerConfig,
    client: rustls::ClientConfig,
) -> std::io::Result<usize> {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let acceptor = TlsAcceptor::from(Arc::new(server));
    let server = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.expect("accept");
        let tls = acceptor.accept(tcp).await?;
        Ok::<_, std::io::Error>(tls.get_ref().1.peer_certificates().map_or(0, <[_]>::len))
    });
    let connector = TlsConnector::from(Arc::new(client));
    let tcp = tokio::net::TcpStream::connect(addr).await.expect("connect");
    let _client_side = connector
        .connect("localhost".try_into().expect("name"), tcp)
        .await;
    tokio::time::timeout(Duration::from_secs(10), server)
        .await
        .expect("server handshake finished")
        .expect("join")
}

/// mTLS is required: a client that trusts the proxy but presents no
/// certificate at all is refused at the handshake, while `Optional`, the
/// mode handlers must authorize explicitly, lets the same client in.
#[tokio::test]
async fn required_client_auth_refuses_a_client_without_a_certificate() {
    let ca = CertificateAuthority::create_self_signed(
        CaPurpose::Internal,
        Arc::new(FileSigner::generate().expect("key")),
    )
    .await
    .expect("ca");
    let roots = vec![ca.cert_der().clone()];
    let proxy_id = identity(&ca, ComponentKind::Proxy, "proxy-1", &["localhost"]).await;
    let worker_id = identity(&ca, ComponentKind::Worker, "worker-1", &[]).await;
    let anonymous = || client_config(&roots, None, &[alpn::TUNNEL]).expect("client config");
    let server = |auth| {
        server_config(proxy_id.clone(), &roots, auth, &[alpn::TUNNEL]).expect("server config")
    };

    let refused = handshake(server(ClientAuth::Required), anonymous()).await;
    assert!(
        refused.is_err(),
        "a required-auth server must refuse a client without a certificate, saw {refused:?}"
    );

    // The same server takes a client that does present one, so the refusal
    // above is about the missing certificate and nothing else.
    let with_cert = client_config(&roots, Some(worker_id), &[alpn::TUNNEL]).expect("cfg");
    assert_eq!(
        handshake(server(ClientAuth::Required), with_cert)
            .await
            .expect("handshake with a client certificate"),
        1
    );

    // Optional lets the anonymous client in, with no peer certificate.
    assert_eq!(
        handshake(server(ClientAuth::Optional), anonymous())
            .await
            .expect("optional auth accepts an anonymous client"),
        0
    );
}

/// Every config is TLS 1.3 only (ADR-0012): a client that offers only
/// TLS 1.2 gets no connection, even with a valid certificate.
#[tokio::test]
async fn servers_refuse_tls_1_2() {
    let ca = CertificateAuthority::create_self_signed(
        CaPurpose::Internal,
        Arc::new(FileSigner::generate().expect("key")),
    )
    .await
    .expect("ca");
    let roots = vec![ca.cert_der().clone()];
    let proxy_id = identity(&ca, ComponentKind::Proxy, "proxy-1", &["localhost"]).await;
    let worker_id = identity(&ca, ComponentKind::Worker, "worker-1", &[]).await;
    let server =
        server_config(proxy_id, &roots, ClientAuth::Required, &[alpn::TUNNEL]).expect("cfg");

    let mut store = rustls::RootCertStore::empty();
    store.add(ca.cert_der().clone()).expect("root");
    let mut old = rustls::ClientConfig::builder_with_provider(limen_tunnel::tls::provider())
        .with_protocol_versions(&[&rustls::version::TLS12])
        .expect("tls 1.2 client")
        .with_root_certificates(store)
        .with_client_auth_cert(worker_id.certs, worker_id.key)
        .expect("client cert");
    old.alpn_protocols = vec![alpn::TUNNEL.to_vec()];

    assert!(
        handshake(server, old).await.is_err(),
        "a TLS 1.2 handshake must fail"
    );
}

/// Always serves `0`: stands in for the proxy's per-connection certificate
/// selector, so [`server_config_with_resolver`] can be tested on its own.
#[derive(Debug)]
struct Fixed(Arc<rustls::sign::CertifiedKey>);

impl rustls::server::ResolvesServerCert for Fixed {
    fn resolve(
        &self,
        _hello: rustls::server::ClientHello<'_>,
    ) -> Option<Arc<rustls::sign::CertifiedKey>> {
        Some(Arc::clone(&self.0))
    }
}

fn resolver(id: &Identity) -> Arc<Fixed> {
    let key = rustls::sign::CertifiedKey::from_der(
        id.certs.clone(),
        id.key.clone_key(),
        &limen_tunnel::tls::provider(),
    )
    .expect("certified key");
    Arc::new(Fixed(Arc::new(key)))
}

async fn internal_ca() -> CertificateAuthority {
    CertificateAuthority::create_self_signed(
        CaPurpose::Internal,
        Arc::new(FileSigner::generate().expect("key")),
    )
    .await
    .expect("ca")
}

/// The proxy and the control plane listen with `ClientAuth::Optional`, so
/// login and enrollment can arrive without a certificate. A certificate that
/// *is* presented must still chain to the client roots: one from another CA,
/// even with the same component name, is refused at the handshake by both
/// config builders.
#[tokio::test]
async fn optional_client_auth_still_refuses_an_untrusted_certificate() {
    let ca = internal_ca().await;
    let rogue = internal_ca().await;
    let roots = vec![ca.cert_der().clone()];
    let proxy_id = identity(&ca, ComponentKind::Proxy, "proxy-1", &["localhost"]).await;
    let worker_id = identity(&ca, ComponentKind::Worker, "worker-1", &[]).await;
    let rogue_worker = identity(&rogue, ComponentKind::Worker, "worker-1", &[]).await;
    let servers = || {
        [
            (
                "server_config",
                server_config(
                    proxy_id.clone(),
                    &roots,
                    ClientAuth::Optional,
                    &[alpn::TUNNEL],
                )
                .expect("server config"),
            ),
            (
                "server_config_with_resolver",
                server_config_with_resolver(
                    resolver(&proxy_id),
                    &roots,
                    ClientAuth::Optional,
                    &[alpn::TUNNEL],
                )
                .expect("server config"),
            ),
        ]
    };

    for (name, server) in servers() {
        // The rogue client trusts the real CA, so it accepts the server.
        let client = client_config(&roots, Some(rogue_worker.clone()), &[alpn::TUNNEL])
            .expect("client config");
        let refused = handshake(server, client).await;
        assert!(
            refused.is_err(),
            "{name}: a certificate from an unknown CA must be refused even when \
             client auth is optional, saw {refused:?}"
        );
    }

    // The same servers take the same name from the trusted CA, so the
    // refusals above are about the issuer and nothing else.
    for (name, server) in servers() {
        let client =
            client_config(&roots, Some(worker_id.clone()), &[alpn::TUNNEL]).expect("client config");
        assert_eq!(
            handshake(server, client)
                .await
                .unwrap_or_else(|e| panic!("{name}: trusted certificate refused: {e}")),
            1,
            "{name}"
        );
    }
}

/// [`server_config_with_resolver`] applies `ClientAuth` like
/// [`server_config`]: `Required` refuses a client with no certificate.
#[tokio::test]
async fn a_resolver_config_with_required_auth_refuses_anonymous_clients() {
    let ca = internal_ca().await;
    let roots = vec![ca.cert_der().clone()];
    let proxy_id = identity(&ca, ComponentKind::Proxy, "proxy-1", &["localhost"]).await;
    let worker_id = identity(&ca, ComponentKind::Worker, "worker-1", &[]).await;
    let server = |auth| {
        server_config_with_resolver(resolver(&proxy_id), &roots, auth, &[alpn::TUNNEL])
            .expect("server config")
    };
    let anonymous = || client_config(&roots, None, &[alpn::TUNNEL]).expect("client config");

    let refused = handshake(server(ClientAuth::Required), anonymous()).await;
    assert!(
        refused.is_err(),
        "required auth must refuse a client without a certificate, saw {refused:?}"
    );
    let with_cert = client_config(&roots, Some(worker_id), &[alpn::TUNNEL]).expect("cfg");
    assert_eq!(
        handshake(server(ClientAuth::Required), with_cert)
            .await
            .expect("handshake with a client certificate"),
        1
    );
    assert_eq!(
        handshake(server(ClientAuth::Optional), anonymous())
            .await
            .expect("optional auth accepts an anonymous client"),
        0
    );
}

/// Run one TLS handshake and return the server's [`PeerInfo`].
async fn accept_peer(
    server: rustls::ServerConfig,
    client: rustls::ClientConfig,
) -> std::io::Result<PeerInfo> {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let acceptor = TlsAcceptor::from(Arc::new(server));
    let server = tokio::spawn(async move {
        let (tcp, remote) = listener.accept().await.expect("accept");
        let tls = acceptor.accept(tcp).await?;
        Ok::<_, std::io::Error>(PeerInfo::from_tls(&tls, Some(remote)))
    });
    let connector = TlsConnector::from(Arc::new(client));
    let tcp = tokio::net::TcpStream::connect(addr).await.expect("connect");
    let _client_side = connector
        .connect("localhost".try_into().expect("name"), tcp)
        .await;
    tokio::time::timeout(Duration::from_secs(10), server)
        .await
        .expect("server handshake finished")
        .expect("join")
}

/// Handlers identify the caller from `PeerInfo::leaf()`. A client that sends
/// its chain (leaf, then CA, as components do) must be identified by the
/// leaf, never by the CA certificate behind it; a client that sends nothing
/// has no leaf, which is what makes a route refuse it.
#[tokio::test]
async fn peer_info_names_the_leaf_and_nothing_for_an_anonymous_client() {
    let ca = internal_ca().await;
    let roots = vec![ca.cert_der().clone()];
    let proxy_id = identity(&ca, ComponentKind::Proxy, "proxy-1", &["localhost"]).await;
    let worker_id = identity(&ca, ComponentKind::Worker, "worker-1", &[]).await;
    let leaf = worker_id.certs[0].clone();
    let mut chained = worker_id;
    chained.certs.push(ca.cert_der().clone());
    let server = |auth| {
        server_config(proxy_id.clone(), &roots, auth, &[alpn::TUNNEL]).expect("server config")
    };

    let client = client_config(&roots, Some(chained), &[alpn::TUNNEL]).expect("cfg");
    let peer = accept_peer(server(ClientAuth::Required), client)
        .await
        .expect("handshake");
    assert_eq!(peer.client_certs.len(), 2, "the whole chain is kept");
    assert_eq!(peer.leaf(), Some(&leaf), "the leaf comes first");
    assert_ne!(peer.leaf(), Some(ca.cert_der()));
    assert_eq!(peer.server_name.as_deref(), Some("localhost"));
    assert!(peer.remote_addr.is_some());
    let who = limen_ca::verify::verify_component(peer.leaf().expect("leaf"), ca.cert_der(), false)
        .expect("the leaf verifies as the worker");
    assert_eq!(
        (who.kind, who.id.as_str()),
        (ComponentKind::Worker, "worker-1")
    );

    let anonymous = client_config(&roots, None, &[alpn::TUNNEL]).expect("cfg");
    let peer = accept_peer(server(ClientAuth::Optional), anonymous)
        .await
        .expect("optional auth accepts an anonymous client");
    assert_eq!(peer.client_certs, vec![]);
    assert_eq!(peer.leaf(), None);
}

#[test]
fn pem_without_a_certificate_is_an_error() {
    use limen_tunnel::tls::certs_from_pem;
    assert!(certs_from_pem("").is_err(), "empty input");
    let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).expect("key");
    assert!(
        certs_from_pem(&key.serialize_pem()).is_err(),
        "a key is not a certificate"
    );
    assert!(
        Identity::from_pem("", &key.serialize_pem()).is_err(),
        "an identity needs a certificate"
    );
}
