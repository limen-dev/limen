//! The connection a worker keeps to the control plane through its proxy: one
//! for all its calls, and a new one as soon as the old one is no use. Set
//! `LIMEN_TEST_DATABASE_URL` to run them.

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use limen_e2e::{Deployment, RunningWorker, eventually};
use limen_proto::v1::admin_client::AdminClient;
use limen_proto::v1::{ApplyPolicyRequest, CreateJoinTokenRequest, PolicySource};
use limen_testkit::users::ADMIN;
use limen_tunnel::connect::TracedChannel;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;

/// What a relay does with the connections it has. New ones always work.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Fate {
    Carry,
    /// Close them, as a proxy that restarts does.
    Close,
    /// Keep them open and carry nothing more, as a host that vanished does.
    Swallow,
}

struct Relay {
    addr: SocketAddr,
    accepted: Arc<AtomicU64>,
    fate: watch::Sender<Fate>,
}

impl Relay {
    async fn to(target: SocketAddr) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let accepted = Arc::new(AtomicU64::new(0));
        let (fate, rx) = watch::channel(Fate::Carry);
        let count = Arc::clone(&accepted);
        tokio::spawn(async move {
            while let Ok((inbound, _)) = listener.accept().await {
                count.fetch_add(1, Ordering::SeqCst);
                let mut fate = rx.clone();
                fate.mark_unchanged();
                tokio::spawn(async move {
                    let Ok(outbound) = TcpStream::connect(target).await else {
                        return;
                    };
                    let (mut inbound, mut outbound) = (inbound, outbound);
                    let carried = tokio::io::copy_bidirectional(&mut inbound, &mut outbound);
                    tokio::pin!(carried);
                    let what = tokio::select! {
                        _ = &mut carried => return,
                        _ = fate.changed() => *fate.borrow(),
                    };
                    if what == Fate::Swallow {
                        std::future::pending::<()>().await;
                    }
                });
            }
        });
        Self {
            addr,
            accepted,
            fate,
        }
    }

    fn accepted(&self) -> u64 {
        self.accepted.load(Ordering::SeqCst)
    }
}

async fn apply(admin: &mut AdminClient<TracedChannel>, resource: &str) -> i64 {
    admin
        .apply_policy(ApplyPolicyRequest {
            sources: vec![PolicySource {
                name: "p.yaml".into(),
                content: format!(
                    "kind: resource\nversion: v1\nmetadata: {{ name: {resource} }}\n\
                     spec:\n  tcp: {{ address: \"127.0.0.1:1\" }}\n  worker_selector: {{ pool: dev }}\n"
                ),
            }],
            ..ApplyPolicyRequest::default()
        })
        .await
        .expect("apply")
        .into_inner()
        .version
}

async fn start() -> Option<(Deployment, Relay, RunningWorker, AdminClient<TracedChannel>)> {
    let mut d = Deployment::start().await?;
    let identity = d.login(ADMIN, &["admins"]).await.expect("admin");
    let mut admin = AdminClient::new(d.proxy_channel(Some(identity)));
    let version = apply(&mut admin, "first").await;
    let token = admin
        .create_join_token(CreateJoinTokenRequest {
            kind: "worker".into(),
            ttl_seconds: 600,
            labels: [("pool".to_owned(), "dev".to_owned())].into(),
            ..CreateJoinTokenRequest::default()
        })
        .await
        .expect("token")
        .into_inner()
        .token;
    let real = d.proxy_addr;
    let relay = Relay::to(real).await;
    d.proxy_addr = relay.addr; // only for the worker
    let worker = d.start_worker(&token, "worker").await;
    d.proxy_addr = real;
    has(&worker, version, Duration::from_secs(20)).await;
    Some((d, relay, worker, admin))
}

async fn has(worker: &RunningWorker, version: i64, within: Duration) {
    eventually(within, "the worker has the policy", || async {
        worker.worker.policy_version() == Some(version)
    })
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_worker_uses_one_connection_until_the_proxy_closes_it() {
    let Some((_d, relay, worker, mut admin)) = start().await else {
        return;
    };
    tokio::time::sleep(Duration::from_secs(1)).await;
    let before = relay.accepted();
    // It refreshes its policy every second here, and gets what changed.
    let version = apply(&mut admin, "second").await;
    has(&worker, version, Duration::from_secs(10)).await;
    tokio::time::sleep(Duration::from_secs(4)).await;
    assert_eq!(relay.accepted(), before, "a call opened a connection");

    // The proxy restarts: the next call dials again.
    relay.fate.send_replace(Fate::Close);
    let version = apply(&mut admin, "third").await;
    has(&worker, version, Duration::from_secs(20)).await;
    assert!(relay.accepted() > before);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_worker_leaves_a_connection_that_went_silent() {
    let Some((_d, relay, worker, mut admin)) = start().await else {
        return;
    };
    relay.fate.send_replace(Fate::Swallow);
    let version = apply(&mut admin, "second").await;
    // Keepalives give up on it after 20 s.
    has(&worker, version, Duration::from_secs(45)).await;
}

/// The relay itself, so that a pass above means something.
#[tokio::test]
async fn the_relay_swallows() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let target = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        while let Ok((mut s, _)) = listener.accept().await {
            tokio::spawn(async move {
                while let Ok(b) = s.read_u8().await {
                    let _ = s.write_u8(b).await;
                }
            });
        }
    });
    let relay = Relay::to(target).await;
    let mut s = TcpStream::connect(relay.addr).await.expect("connect");
    s.write_u8(1).await.expect("write");
    assert_eq!(s.read_u8().await.expect("read"), 1);
    relay.fate.send_replace(Fate::Swallow);
    tokio::time::sleep(Duration::from_millis(100)).await;
    s.write_u8(2).await.expect("write");
    assert!(
        tokio::time::timeout(Duration::from_millis(300), s.read_u8())
            .await
            .is_err()
    );
    let mut again = TcpStream::connect(relay.addr).await.expect("connect");
    again.write_u8(3).await.expect("write");
    assert_eq!(again.read_u8().await.expect("read"), 3);
}
