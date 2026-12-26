//! Measurements of the paths between client, proxy, worker, and control plane.
//!
//! Ignored by default: it measures, it does not judge. Run it in release mode,
//! on an otherwise idle machine, before and after a change:
//!
//! ```sh
//! cargo test --release -p limen-e2e --test perf -- --ignored --nocapture
//! ```
//!
//! Everything runs in one process against loopback targets, so the numbers
//! compare two builds on one machine. They are not capacity figures.

#![allow(clippy::print_stdout, clippy::cast_precision_loss)]

use std::collections::HashMap;
use std::fmt::Write as _;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use limen_e2e::{Deployment, eventually, ssh_client};
use limen_proto::v1::admin_client::AdminClient;
use limen_proto::v1::{
    ApplyPolicyRequest, CreateJoinTokenRequest, PolicySource, SessionRequest, SessionResponse,
};
use limen_testkit::ssh_target::SshTarget;
use limen_testkit::users::{ADMIN, DEVELOPER};
use limen_tunnel::framing::{read_message, write_message};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

/// Resources in the policy (the design target is 5,000).
const RESOURCES: usize = 5_000;
const IDLE: Duration = Duration::from_secs(10);
const TRANSFER: usize = 512 * 1024 * 1024;

type Tls = tokio_rustls::client::TlsStream<TcpStream>;

/// `E` echoes, `S` sends for as long as it is read, `D` discards what it gets
/// and answers one byte at the end.
async fn target() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        while let Ok((mut s, _)) = listener.accept().await {
            let _ = s.set_nodelay(true);
            tokio::spawn(async move {
                let mut buf = vec![0u8; 256 * 1024];
                match s.read_u8().await {
                    Ok(b'E') => {
                        while let Ok(n @ 1..) = s.read(&mut buf).await {
                            if s.write_all(&buf[..n]).await.is_err() {
                                return;
                            }
                        }
                    }
                    Ok(b'S') => while s.write_all(&buf).await.is_ok() {},
                    Ok(b'D') => {
                        while matches!(s.read(&mut buf).await, Ok(1..)) {}
                        let _ = s.write_all(b"!").await;
                    }
                    _ => {}
                }
            });
        }
    });
    addr
}

/// Pipes connections to `to`, counting them and the bytes each way.
#[derive(Debug, Default)]
struct Wire {
    connections: AtomicU64,
    up: AtomicU64,
    down: AtomicU64,
}

async fn copy_counted<R, W>(mut from: R, mut to: W, wire: Arc<Wire>, up: bool)
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut buf = vec![0u8; 256 * 1024];
    while let Ok(n @ 1..) = from.read(&mut buf).await {
        let count = if up { &wire.up } else { &wire.down };
        count.fetch_add(n as u64, Ordering::Relaxed);
        if to.write_all(&buf[..n]).await.is_err() {
            break;
        }
    }
    let _ = to.shutdown().await;
}

async fn counted(to: SocketAddr) -> (SocketAddr, Arc<Wire>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let wire = Arc::new(Wire::default());
    let shared = Arc::clone(&wire);
    tokio::spawn(async move {
        while let Ok((inbound, _)) = listener.accept().await {
            shared.connections.fetch_add(1, Ordering::Relaxed);
            let Ok(outbound) = TcpStream::connect(to).await else {
                continue;
            };
            let _ = (inbound.set_nodelay(true), outbound.set_nodelay(true));
            let ((ir, iw), (or, ow)) = (inbound.into_split(), outbound.into_split());
            tokio::spawn(copy_counted(ir, ow, Arc::clone(&shared), true));
            tokio::spawn(copy_counted(or, iw, Arc::clone(&shared), false));
        }
    });
    (addr, wire)
}

fn policy(tcp: SocketAddr, ssh: &SshTarget) -> Vec<PolicySource> {
    let mut yaml = format!(
        r#"
kind: role
version: v1
metadata: {{ name: ops }}
spec:
  allow:
    - resources: {{ kind: [tcp], labels: {{ env: [test] }} }}
      tcp: {{}}
    - resources: {{ kind: [ssh], labels: {{ env: [test] }} }}
      ssh: {{ logins: [ubuntu] }}
---
kind: role_mapping
version: v1
metadata: {{ name: idp }}
spec:
  - {{ idp_group: ops, roles: [ops] }}
---
kind: resource
version: v1
metadata: {{ name: tcp-1, labels: {{ env: test }} }}
spec:
  tcp: {{ address: "{tcp}" }}
  worker_selector: {{ pool: dev }}
---
kind: resource
version: v1
metadata: {{ name: web-1, labels: {{ env: test }} }}
spec:
  ssh: {{ address: "{}", host_key: "{}" }}
  worker_selector: {{ pool: dev }}
"#,
        ssh.addr, ssh.host_key
    );
    let mut sources = Vec::new();
    for i in 0..RESOURCES {
        // A source holds at most 1,024 documents.
        if i % 1_000 == 0 {
            sources.push(std::mem::take(&mut yaml));
        }
        let _ = write!(
            yaml,
            r#"
---
kind: resource
version: v1
metadata: {{ name: filler-{i}, labels: {{ env: other, team: t{} }} }}
spec:
  ssh: {{ address: "10.{}.{}.{}:22" }}
  worker_selector: {{ pool: other }}
"#,
            i % 40,
            i / 65_536,
            i / 256 % 256,
            i % 256
        );
    }
    sources.push(yaml);
    sources
        .into_iter()
        .enumerate()
        .map(|(i, content)| PolicySource {
            name: format!("perf-{i}.yaml"),
            content,
        })
        .collect()
}

/// CPU time this process has used, all threads.
fn cpu() -> Duration {
    let stat = std::fs::read_to_string("/proc/self/stat").unwrap_or_default();
    let ticks: u64 = stat
        .rsplit_once(')')
        .map(|(_, rest)| rest.split_whitespace().skip(11).take(2))
        .into_iter()
        .flatten()
        .filter_map(|t| t.parse::<u64>().ok())
        .sum();
    Duration::from_millis(ticks * 10) // 100 ticks a second on Linux
}

fn quantiles(mut samples: Vec<Duration>) -> String {
    samples.sort_unstable();
    let at = |q: usize| samples[(samples.len() - 1) * q / 100];
    format!("p50 {:?}, p95 {:?}, max {:?}", at(50), at(95), at(100))
}

struct Client {
    proxy: String,
    tls: Arc<tokio_rustls::rustls::ClientConfig>,
}

impl Client {
    async fn open(&self, mode: u8) -> Tls {
        let mut tls = limen_tunnel::connect::dial(&self.proxy, "localhost", Arc::clone(&self.tls))
            .await
            .expect("dial");
        write_message(
            &mut tls,
            &SessionRequest {
                resource: "tcp-1".into(),
                principal: "access".into(),
                database: String::new(),
                group: String::new(),
            },
        )
        .await
        .expect("request");
        let answer: SessionResponse = read_message(&mut tls).await.expect("answer");
        assert!(answer.ok, "refused: {answer:?}");
        tls.write_u8(mode).await.expect("mode");
        tls.flush().await.expect("flush");
        tls
    }

    async fn download(&self, bytes: usize) {
        let mut s = self.open(b'S').await;
        let (mut left, mut buf) = (bytes, vec![0u8; 256 * 1024]);
        while left > 0 {
            left = left.saturating_sub(s.read(&mut buf).await.expect("read").max(1));
        }
    }

    async fn upload(&self, bytes: usize) {
        let mut s = self.open(b'D').await;
        let (mut left, buf) = (bytes, vec![0u8; 256 * 1024]);
        while left > 0 {
            let n = left.min(buf.len());
            s.write_all(&buf[..n]).await.expect("write");
            left -= n;
        }
        s.shutdown().await.expect("half close");
        let mut end = Vec::new();
        let _ = s.read_to_end(&mut end).await;
        assert_eq!(end, b"!", "the target got everything");
    }
}

#[allow(clippy::too_many_lines)] // one measurement after another
#[ignore = "a measurement, run by hand in release mode"]
#[tokio::test(flavor = "multi_thread")]
async fn component_paths() {
    // One client address opens every session here: out of the way, limits.
    let mut d = Deployment::start_with_proxy_args(&[
        "--accept-rate-per-second=100000",
        "--accept-burst=100000",
    ])
    .await
    .expect("set LIMEN_TEST_DATABASE_URL to measure");
    let ssh = SshTarget::start(&d.public_ca("ssh-user-ca.pub")).await;
    let tcp = target().await;
    let ca = std::fs::read_to_string(d.ca_file()).expect("ca");
    let admin_user = d.login(ADMIN, &["admins"]).await.expect("admin");
    let mut admin = AdminClient::new(d.proxy_channel(Some(admin_user)));
    let applied = admin
        .apply_policy(ApplyPolicyRequest {
            source: String::new(),
            require_tests: false,
            sources: policy(tcp, &ssh),
            dry_run: false,
            source_ref: String::new(),
            replay_days: 0,
        })
        .await
        .expect("apply")
        .into_inner();
    let token = admin
        .create_join_token(CreateJoinTokenRequest {
            kind: "worker".into(),
            ttl_seconds: 600,
            labels: HashMap::from([("pool".to_owned(), "dev".to_owned())]),
            dns_names: vec![],
            name: String::new(),
        })
        .await
        .expect("token")
        .into_inner()
        .token;
    let proxy_addr = d.proxy_addr;
    let (via, wire) = counted(proxy_addr).await;
    d.proxy_addr = via; // only for the worker
    let worker = d.start_worker(&token, "worker").await;
    d.proxy_addr = proxy_addr;
    eventually(Duration::from_secs(30), "worker and policy", || async {
        d.proxy().tunnels.summaries().len() == 2
            && d.proxy().policy_version() == Some(applied.version)
            && worker.worker.policy_version() == Some(applied.version)
    })
    .await;
    tokio::time::sleep(Duration::from_secs(2)).await;

    // ---- Idle: policy refresh (each second here, not 10 s) and polling.
    let counts = || {
        (
            wire.connections.load(Ordering::Relaxed),
            wire.up.load(Ordering::Relaxed),
            wire.down.load(Ordering::Relaxed),
        )
    };
    let (before, cpu_before) = (counts(), cpu());
    tokio::time::sleep(IDLE).await;
    let (after, spent) = (counts(), cpu().saturating_sub(cpu_before));
    println!(
        "idle {IDLE:?}, {RESOURCES} resources, 1 s refresh: worker opened {} connections, sent {} KiB, got {} KiB; CPU {spent:?} (all components)",
        after.0 - before.0,
        (after.1 - before.1) / 1024,
        (after.2 - before.2) / 1024,
    );

    // ---- Opening sessions.
    let user = d.login(DEVELOPER, &["ops"]).await.expect("developer");
    let roots = limen_tunnel::tls::certs_from_pem(&ca).expect("roots");
    let client = Arc::new(Client {
        proxy: proxy_addr.to_string(),
        tls: Arc::new(
            limen_tunnel::tls::client_config(&roots, Some(user), &[limen_tunnel::alpn::TCP])
                .expect("tls"),
        ),
    });
    let mut opened = Vec::new();
    for _ in 0..200 {
        let at = Instant::now();
        let mut s = client.open(b'E').await;
        s.write_u8(1).await.expect("ping");
        s.flush().await.expect("flush");
        s.read_u8().await.expect("pong");
        opened.push(at.elapsed());
    }
    println!("tcp session open to first byte: {}", quantiles(opened));

    let at = Instant::now();
    let tasks: Vec<_> = (0..32)
        .map(|_| {
            let client = Arc::clone(&client);
            tokio::spawn(async move {
                for _ in 0..25 {
                    client.open(b'E').await;
                }
            })
        })
        .collect();
    for t in tasks {
        t.await.expect("opens");
    }
    println!(
        "tcp session opens, 32 at once: {:.0}/s",
        800.0 / at.elapsed().as_secs_f64()
    );

    let host_ca = d.public_ca("ssh-host-ca.pub");
    let mut opened = Vec::new();
    let (cert, key) = d.login_pem(DEVELOPER, &["ops"]).await.expect("developer");
    for _ in 0..40 {
        let user = limen_tunnel::tls::Identity::from_pem(&cert, &key).expect("identity");
        let at = Instant::now();
        let conn = ssh_client::connect(
            &proxy_addr.to_string(),
            &ca,
            user,
            &host_ca,
            "web-1",
            "ubuntu",
        )
        .await
        .expect("ssh");
        opened.push(at.elapsed());
        drop(conn);
    }
    println!("ssh session open: {}", quantiles(opened));

    // ---- Data path.
    let mut s = client.open(b'E').await;
    let mut trips = Vec::new();
    for _ in 0..5_000 {
        let at = Instant::now();
        s.write_u8(1).await.expect("ping");
        s.flush().await.expect("flush");
        s.read_u8().await.expect("pong");
        trips.push(at.elapsed());
    }
    println!("1-byte round trip: {}", quantiles(trips));
    drop(s);
    for streams in [1usize, 8] {
        for download in [true, false] {
            let (at, cpu_before) = (Instant::now(), cpu());
            let tasks: Vec<_> = (0..streams)
                .map(|_| {
                    let client = Arc::clone(&client);
                    tokio::spawn(async move {
                        if download {
                            client.download(TRANSFER).await;
                        } else {
                            client.upload(TRANSFER).await;
                        }
                    })
                })
                .collect();
            for t in tasks {
                t.await.expect("transfer");
            }
            let mib = (streams * TRANSFER / (1024 * 1024)) as f64;
            println!(
                "{} x{streams}: {:.0} MiB/s, {:.2} CPU ms per MiB",
                if download { "download" } else { "upload" },
                mib / at.elapsed().as_secs_f64(),
                cpu().saturating_sub(cpu_before).as_secs_f64() * 1000.0 / mib,
            );
        }
    }
    worker.stop().await;
}
