//! Sessions share one HTTP/2 connection per tunnel (ADR-0003). A session whose
//! reader stops, a client that stopped reading its download or a target that
//! stopped accepting its upload, must not freeze the other sessions on the
//! tunnel or its health ping. With hyper's default windows three stalled
//! downloads, or one stalled upload, did.

use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use futures::{Stream, StreamExt};
use limen_proto::v1::worker_tunnel_client::WorkerTunnelClient;
use limen_proto::v1::worker_tunnel_server::{WorkerTunnel, WorkerTunnelServer};
use limen_proto::v1::{PingRequest, PingResponse, TunnelFrame, tunnel_frame::Frame};
use limen_tunnel::PeerInfo;
use limen_tunnel::serve::{H2Settings, serve_h2};
use limen_tunnel::tunnel::TunnelChannel;
use tonic::{Request, Response, Status, Streaming};

const CHUNK: usize = 32 * 1024;

/// A worker that floods sessions asking for it and holds, unread, the
/// uploads of sessions that send one.
#[derive(Default)]
struct Worker {
    unread: Arc<Mutex<Vec<Streaming<TunnelFrame>>>>,
}

fn data(d: &[u8]) -> TunnelFrame {
    TunnelFrame {
        frame: Some(Frame::Data(d.to_vec().into())),
    }
}

type Frames = Pin<Box<dyn Stream<Item = Result<TunnelFrame, Status>> + Send>>;

#[tonic::async_trait]
impl WorkerTunnel for Worker {
    type OpenSessionStream = Frames;

    async fn open_session(
        &self,
        request: Request<Streaming<TunnelFrame>>,
    ) -> Result<Response<Frames>, Status> {
        let mut inbound = request.into_inner();
        let first = inbound
            .message()
            .await?
            .ok_or_else(|| Status::invalid_argument("empty"))?;
        if first == data(b"download") {
            return Ok(Response::new(Box::pin(futures::stream::repeat_with(
                || Ok(data(&vec![0; CHUNK])),
            ))));
        }
        if first == data(b"upload") {
            self.unread.lock().expect("lock").push(inbound);
            return Ok(Response::new(Box::pin(futures::stream::pending())));
        }
        Ok(Response::new(Box::pin(
            futures::stream::iter([Ok(first)]).chain(inbound),
        )))
    }

    async fn ping(&self, _: Request<PingRequest>) -> Result<Response<PingResponse>, Status> {
        Ok(Response::new(PingResponse {
            worker_id: "w".into(),
            ..Default::default()
        }))
    }
}

async fn tunnel() -> TunnelChannel {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        let io = tokio::net::TcpStream::connect(addr).await.expect("dial");
        let routes =
            tonic::service::Routes::new(WorkerTunnelServer::new(Worker::default())).prepare();
        let peer = PeerInfo {
            remote_addr: None,
            server_name: None,
            client_certs: vec![],
        };
        let _ = serve_h2(io, peer, routes, H2Settings::default()).await;
    });
    let (io, _) = listener.accept().await.expect("accept");
    let (channel, conn) = TunnelChannel::handshake(io, H2Settings::default())
        .await
        .expect("handshake");
    tokio::spawn(conn);
    channel
}

/// Another session still echoes and the health ping still answers.
async fn assert_tunnel_works(channel: &TunnelChannel) {
    let echo = tokio::time::timeout(Duration::from_secs(5), async {
        WorkerTunnelClient::new(channel.clone())
            .open_session(futures::stream::iter([data(b"hi")]))
            .await
            .expect("open")
            .into_inner()
            .message()
            .await
            .expect("read")
    })
    .await;
    assert_eq!(
        echo.expect("another session froze"),
        Some(data(b"hi")),
        "echo"
    );
    tokio::time::timeout(
        Duration::from_secs(5),
        WorkerTunnelClient::new(channel.clone()).ping(PingRequest {}),
    )
    .await
    .expect("the health ping froze")
    .expect("ping");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn stalled_downloads_do_not_freeze_the_tunnel() {
    let channel = tunnel().await;
    let mut held = Vec::new();
    for n in 0..16 {
        let mut s = WorkerTunnelClient::new(channel.clone())
            .open_session(futures::stream::iter([data(b"download")]))
            .await
            .expect("open")
            .into_inner();
        // Read one frame, then stop reading, like a client that stalled.
        tokio::time::timeout(Duration::from_secs(5), s.message())
            .await
            .unwrap_or_else(|_| panic!("stalled download {n} never got its first frame"))
            .expect("read");
        held.push(s);
    }
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_tunnel_works(&channel).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn stalled_uploads_do_not_freeze_the_tunnel() {
    let channel = tunnel().await;
    let mut held = Vec::new();
    for _ in 0..16 {
        let upload = futures::stream::iter([data(b"upload")])
            .chain(futures::stream::repeat_with(|| data(&vec![0; CHUNK])));
        let mut client = WorkerTunnelClient::new(channel.clone());
        held.push(
            tokio::time::timeout(Duration::from_secs(5), client.open_session(upload))
                .await
                .expect("a stalled upload froze the tunnel")
                .expect("open"),
        );
    }
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_tunnel_works(&channel).await;
}
