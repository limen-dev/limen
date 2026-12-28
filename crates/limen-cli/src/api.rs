//! Connections to the proxy.

use std::sync::{Arc, Mutex, PoisonError};

use anyhow::{Context as _, bail};
use limen_core::secret::Secret;
use limen_tunnel::connect::{SharedClientConfig, TracedChannel, channel};
use limen_tunnel::tls::{Identity, client_config};
use rustls::ClientConfig;
use rustls_platform_verifier::BuilderVerifierExt as _;

use crate::profile::{self, Profile};
use crate::ui;

/// The channel every command talks to the proxy over: the traced channel, plus a spinner while a
/// call is slow (see [`ui::busy`]). It adds nothing to the request or the response.
#[derive(Debug, Clone)]
pub struct Channel(TracedChannel);

type GrpcRequest = http::Request<tonic::body::Body>;

impl tower::Service<GrpcRequest> for Channel {
    type Response = <TracedChannel as tower::Service<GrpcRequest>>::Response;
    type Error = <TracedChannel as tower::Service<GrpcRequest>>::Error;
    type Future = std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<Self::Response, Self::Error>> + Send>,
    >;

    fn poll_ready(
        &mut self,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Result<(), Self::Error>> {
        self.0.poll_ready(cx)
    }

    fn call(&mut self, request: GrpcRequest) -> Self::Future {
        // Held until the response arrives, so the spinner covers the wait and is gone before the
        // command prints anything.
        // A stream stays open for a whole session (a database client, a recording upload), so a
        // spinner for it would sit on top of the user's terminal. Only calls with one answer.
        let path = request.uri().path();
        let busy = if is_stream(path) {
            None
        } else {
            ui::busy(&ui::method_label(path))
        };
        let call = self.0.call(request);
        Box::pin(async move {
            let response = call.await;
            drop(busy);
            response
        })
    }
}

/// The calls that stay open for a whole session (see the `.proto` files).
fn is_stream(path: &str) -> bool {
    matches!(
        path.rsplit('/').next(),
        Some("OpenSession" | "UploadRecording" | "Handoff")
    )
}

/// Port used when the server is given as a bare host name.
pub const DEFAULT_PORT: u16 = 443;

/// `limen.example.com`, `limen.example.com:443`, `[::1]:3443` or `https://limen.example.com/`
/// as the `host:port` that profiles are keyed on. A bare host gets port 443.
pub fn normalize_server(input: &str) -> anyhow::Result<String> {
    let s = input.trim();
    let s = s.strip_prefix("https://").unwrap_or(s);
    let s = s.trim_end_matches('/');
    if s.is_empty() || s.contains(['/', ' ', '@']) {
        bail!("{input:?} is not a server name; use a host name such as limen.example.com");
    }
    let with_port = if s.starts_with('[') {
        // [v6] or [v6]:port
        if s.contains("]:") {
            s.to_owned()
        } else {
            format!("{s}:{DEFAULT_PORT}")
        }
    } else {
        match s.matches(':').count() {
            0 => format!("{s}:{DEFAULT_PORT}"),
            1 => s.to_owned(),
            // An IPv6 address without brackets can't carry a port. Anything else with two
            // colons ("host:443:x") is a typo, not an address.
            _ if s.parse::<std::net::Ipv6Addr>().is_ok() => format!("[{s}]:{DEFAULT_PORT}"),
            _ => bail!("{input:?} is not a server name; use limen.example.com or host:port"),
        }
    };
    server_name(&with_port)?;
    Ok(with_port)
}

/// The host part of `host:port`, used as the TLS server name.
pub fn server_name(server: &str) -> anyhow::Result<&str> {
    let (host, port) = server
        .rsplit_once(':')
        .context("server address must be host:port")?;
    port.parse::<u16>().context("invalid server port")?;
    let host = host.trim_start_matches('[').trim_end_matches(']');
    if host.is_empty() {
        bail!("server address has no host name");
    }
    Ok(host)
}

/// TLS settings for talking to `server`: the CA pinned by `limen login --ca-file` if there is
/// one, else the operating system's trust store, which is what a server with a certificate
/// from a public CA needs (ADR-0043). TLS 1.3 only.
pub fn tls_config(
    server: &str,
    identity: Option<Identity>,
    alpn: &[&[u8]],
) -> anyhow::Result<ClientConfig> {
    trusting(profile::trusted_ca(server)?.as_deref(), identity, alpn)
}

fn trusting(
    pinned_ca: Option<&str>,
    identity: Option<Identity>,
    alpn: &[&[u8]],
) -> anyhow::Result<ClientConfig> {
    match pinned_ca {
        Some(ca) => Ok(client_config(
            &limen_tunnel::tls::certs_from_pem(ca)?,
            identity,
            alpn,
        )?),
        None => platform_tls_config(identity, alpn),
    }
}

/// What a cached session configuration was built from.
struct Built {
    server: String,
    alpn: Vec<u8>,
    ca: Option<String>,
    cert_pem: String,
    key_pem: Secret<String>,
    config: Arc<ClientConfig>,
}

/// Configurations kept: a listener uses one, the search one two.
const KEPT: usize = 4;

/// [`tls_config`] for a session stream as `profile`, built once per login. A
/// local listener opens a session for each connection a client makes, and
/// loading the system trust store each time costs more than the handshake.
/// The files are still read every time, so an expired login is refused and a
/// new one, or a new pinned CA, is used by the next connection.
pub fn session_tls(
    server: &str,
    profile: &Profile,
    alpn: &[u8],
) -> anyhow::Result<Arc<ClientConfig>> {
    session_tls_trusting(server, profile::trusted_ca(server)?, profile, alpn)
}

fn session_tls_trusting(
    server: &str,
    ca: Option<String>,
    profile: &Profile,
    alpn: &[u8],
) -> anyhow::Result<Arc<ClientConfig>> {
    static BUILT: Mutex<Vec<Built>> = Mutex::new(Vec::new());
    let identity = profile.identity()?;
    let mut built = BUILT.lock().unwrap_or_else(PoisonError::into_inner);
    if let Some(b) = built.iter().find(|b| {
        b.server == server
            && b.alpn == alpn
            && b.ca == ca
            && b.cert_pem == profile.cert_pem
            && b.key_pem.expose() == profile.key_pem.expose()
    }) {
        return Ok(Arc::clone(&b.config));
    }
    let config = Arc::new(trusting(ca.as_deref(), Some(identity), &[alpn])?);
    built.retain(|b| !(b.server == server && b.alpn == alpn));
    if built.len() == KEPT {
        built.remove(0);
    }
    built.push(Built {
        server: server.to_owned(),
        alpn: alpn.to_vec(),
        ca,
        cert_pem: profile.cert_pem.clone(),
        key_pem: profile.key_pem.clone(),
        config: Arc::clone(&config),
    });
    Ok(config)
}

/// Bytes per direction a session copies at once: a few TLS records, so a bulk
/// transfer costs fewer reads and writes than tokio's 8 KiB default.
const COPY_BUFFER: usize = 64 * 1024;

/// Pipe a local connection and a session stream into each other until both end.
pub async fn pipe<A, B>(local: &mut A, upstream: &mut B) -> std::io::Result<(u64, u64)>
where
    A: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + ?Sized,
    B: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + ?Sized,
{
    tokio::io::copy_bidirectional_with_sizes(local, upstream, COPY_BUFFER, COPY_BUFFER).await
}

/// One direction of [`pipe`]. Every read is flushed on, so nothing typed or
/// answered waits for more.
pub async fn copy<R, W>(from: &mut R, to: &mut W) -> std::io::Result<()>
where
    R: tokio::io::AsyncRead + Unpin + ?Sized,
    W: tokio::io::AsyncWrite + Unpin + ?Sized,
{
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    let mut buffer = vec![0; COPY_BUFFER];
    loop {
        let n = from.read(&mut buffer).await?;
        if n == 0 {
            return to.flush().await;
        }
        to.write_all(&buffer[..n]).await?;
        to.flush().await?;
    }
}

/// Trust whatever the operating system trusts, checking the host name as usual.
fn platform_tls_config(identity: Option<Identity>, alpn: &[&[u8]]) -> anyhow::Result<ClientConfig> {
    let builder = ClientConfig::builder_with_provider(limen_tunnel::tls::provider())
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_platform_verifier()
        .context("loading the system trust store")?;
    let mut config = match identity {
        Some(id) => builder.with_client_auth_cert(id.certs, id.key)?,
        None => builder.with_no_client_auth(),
    };
    config.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
    Ok(config)
}

/// A channel to `server`, presenting `identity` if given.
pub fn connect(server: &str, identity: Option<Identity>) -> anyhow::Result<Channel> {
    let tls = tls_config(server, identity, &[limen_tunnel::alpn::H2])?;
    Ok(Channel(channel(
        server,
        server_name(server)?,
        SharedClientConfig::new(tls),
    )))
}

/// The server to use: `--server`, else the current profile.
pub fn resolve_server(flag: Option<&str>) -> anyhow::Result<String> {
    match flag {
        Some(s) => normalize_server(s),
        None => profile::current_proxy()?
            .context("no server selected; run `limen login --server limen.example.com`"),
    }
}

/// An authenticated channel for the current user.
pub fn authenticated(flag: Option<&str>) -> anyhow::Result<(Profile, Channel)> {
    let proxy = resolve_server(flag)?;
    let profile = Profile::load(&proxy)?
        .with_context(|| format!("not logged in to {proxy}; run `limen login`"))?;
    let channel = connect(&proxy, Some(profile.identity()?))?;
    Ok((profile, channel))
}

/// If `message` is a TLS trust failure, explain the usual cause and the fix.
pub fn tls_hint(message: &str) -> Option<&'static str> {
    // Only an unknown or wrong issuer: a name mismatch or an expired
    // certificate has another cause, and re-pinning the CA wouldn't fix it.
    // rustls says `UnknownIssuer`; the operating system's verifier (used when no CA is
    // pinned) words it its own way: macOS "certificate is not trusted: -67843", Windows
    // "untrusted root".
    let lower = message.to_ascii_lowercase();
    (message.contains("UnknownIssuer")
        || message.contains("BadSignature")
        || lower.contains("is not trusted")
        || lower.contains("untrusted root")
        || lower.contains("untrustedroot"))
    .then_some(
        "the server's certificate isn't trusted. If the server has its own CA (the dev stack, a \
         private deployment), run `limen login --ca-file <ca.pem>`, again if its CA changed. If \
         it now has a certificate from a public CA and you pinned the old CA, run \
         `limen login --system-roots` to stop pinning it",
    )
}

/// Turn a gRPC status into a readable error.
pub fn status_error(status: &tonic::Status) -> anyhow::Error {
    if let Some(hint) = tls_hint(status.message()) {
        return anyhow::anyhow!("{}: {hint}", status.message());
    }
    match status.code() {
        tonic::Code::Unauthenticated => anyhow::anyhow!(
            "not authenticated: {}. Run `limen login`.",
            status.message()
        ),
        tonic::Code::PermissionDenied => anyhow::anyhow!("permission denied: {}", status.message()),
        tonic::Code::Unavailable => anyhow::anyhow!("unavailable: {}", status.message()),
        _ => anyhow::anyhow!("{}", status.message()),
    }
}

#[cfg(test)]
mod tests {
    use super::is_stream;

    #[test]
    fn only_session_long_calls_are_streams() {
        assert!(is_stream("/limen.v1.Tunnel/OpenSession"));
        assert!(!is_stream("/limen.v1.Resources/ListResources"));
    }

    #[test]
    fn a_session_configuration_is_built_once_per_login() {
        use std::sync::Arc;
        let login = |lasts: i64| {
            let key = rcgen::KeyPair::generate().expect("key");
            let cert = rcgen::CertificateParams::default()
                .self_signed(&key)
                .expect("cert");
            super::Profile {
                meta: crate::profile::ProfileMeta {
                    proxy: "limen.test:443".into(),
                    username: "u".into(),
                    roles: Vec::new(),
                    login_id: "l".into(),
                    expires_at_unix: time::OffsetDateTime::now_utc().unix_timestamp() + lasts,
                },
                key_pem: limen_core::secret::Secret::new(key.serialize_pem()),
                cert_pem: cert.pem(),
            }
        };
        let mut first = login(3600);
        let ca = Some(first.cert_pem.clone());
        let get = |p: &super::Profile, ca: &Option<String>, alpn: &[u8]| {
            super::session_tls_trusting("limen.test:443", ca.clone(), p, alpn)
        };
        let built = get(&first, &ca, b"a/1").expect("config");
        assert_eq!(built.alpn_protocols, [b"a/1".to_vec()]);
        assert!(Arc::ptr_eq(
            &built,
            &get(&first, &ca, b"a/1").expect("same")
        ));
        let other = get(&first, &ca, b"b/1").expect("another protocol");
        assert_eq!(other.alpn_protocols, [b"b/1".to_vec()]);

        // A new login, or another pinned CA, is used by the next connection.
        let second = login(3600);
        let renewed = get(&second, &ca, b"a/1").expect("new login");
        assert!(!Arc::ptr_eq(&built, &renewed));
        let repinned = get(&second, &Some(second.cert_pem.clone()), b"a/1").expect("new CA");
        assert!(!Arc::ptr_eq(&renewed, &repinned));

        // A cached configuration doesn't outlive the login.
        get(&first, &ca, b"b/1").expect("still logged in");
        first.meta.expires_at_unix -= 7200;
        let refused = get(&first, &ca, b"b/1").expect_err("expired").to_string();
        assert!(refused.contains("limen login"), "{refused}");
    }

    #[tokio::test]
    async fn a_pipe_carries_both_directions_and_passes_the_end_on() {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        let (mut client, mut local) = tokio::io::duplex(1024);
        let (mut upstream, mut server) = tokio::io::duplex(1024);
        let piped =
            tokio::spawn(
                async move { super::pipe(&mut local, &mut upstream).await.expect("pipe") },
            );
        let echo = tokio::spawn(async move {
            let mut all = Vec::new();
            server.read_to_end(&mut all).await.expect("read");
            server.write_all(&all).await.expect("write");
        });
        let sent = vec![7u8; 300_000];
        client.write_all(&sent).await.expect("write");
        client.shutdown().await.expect("shutdown");
        let mut back = Vec::new();
        client.read_to_end(&mut back).await.expect("read");
        echo.await.expect("echo");
        assert_eq!(back, sent);
        assert_eq!(piped.await.expect("pipe"), (300_000, 300_000));
    }

    #[tokio::test]
    async fn a_copy_passes_a_short_read_on_at_once() {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        let (mut typed, mut from) = tokio::io::duplex(1024);
        let (to, mut shown) = tokio::io::duplex(1024);
        // A writer that holds everything until it is flushed.
        let mut to = tokio::io::BufWriter::new(to);
        let task = tokio::spawn(async move { super::copy(&mut from, &mut to).await });
        typed.write_all(b"x").await.expect("write");
        assert_eq!(shown.read_u8().await.expect("read"), b'x');
        drop(typed);
        task.await.expect("task").expect("copy");
    }

    #[test]
    fn explains_untrusted_server_certificates() {
        let status = tonic::Status::unavailable("invalid peer certificate: UnknownIssuer");
        assert!(
            super::status_error(&status)
                .to_string()
                .contains("--ca-file")
        );
        // A stale pin is the other way to get here: the way out is named too.
        assert!(
            super::status_error(&status)
                .to_string()
                .contains("--system-roots")
        );
        // The same problem as the operating system words it, when no CA is pinned.
        assert!(
            super::tls_hint(
                "invalid peer certificate: Other(OtherError(\"\u{201c}Limen Internal CA\u{201d} certificate is not trusted: -67843\"))"
            )
            .is_some()
        );
        assert!(super::tls_hint("invalid peer certificate: CertUntrustedRoot").is_some());
        assert!(super::tls_hint("connection refused").is_none());
        assert!(super::tls_hint("invalid peer certificate: NotValidForName").is_none());
        assert!(super::tls_hint("invalid peer certificate: Expired").is_none());
    }

    #[test]
    fn a_server_is_a_host_with_an_optional_port() {
        let n = |s: &str| super::normalize_server(s).expect(s);
        assert_eq!(n("limen.example.com"), "limen.example.com:443");
        assert_eq!(n("limen.example.com:8443"), "limen.example.com:8443");
        assert_eq!(n("https://limen.example.com/"), "limen.example.com:443");
        assert_eq!(n(" localhost:3443 "), "localhost:3443");
        assert_eq!(n("[::1]"), "[::1]:443");
        assert_eq!(n("[::1]:3443"), "[::1]:3443");
        assert_eq!(n("::1"), "[::1]:443");
        for bad in [
            "",
            "host:port",
            "host:99999",
            "a b",
            "user@host",
            "https://h/path",
            ":443",
            "host:443:x",
        ] {
            assert!(super::normalize_server(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn server_name_strips_port_and_brackets() {
        assert_eq!(
            super::server_name("limen.example.com:443").expect("ok"),
            "limen.example.com"
        );
        assert_eq!(super::server_name("[::1]:3443").expect("ok"), "::1");
        assert!(super::server_name("nohost").is_err());
        assert!(super::server_name("host:port").is_err());
    }
}
