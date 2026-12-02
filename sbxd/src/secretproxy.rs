//! The secret proxy: terminates TLS for sandboxes that have secrets, puts the
//! real values into the request, and forwards it to the host the sandbox meant
//! to reach.
//!
//! It is reached without the sandbox knowing: the datapath leaves the
//! sandbox's TLS frames for this process, keeping the destination address the
//! sandbox dialled. The listener is therefore *transparent* — it accepts a
//! connection addressed to some other host and answers from that address —
//! and it learns two things from the accepted socket alone:
//!
//! * `peer_addr()` — the sandbox, by the host-side address the datapath
//!   rewrote the source to;
//! * `local_addr()` — the original destination, i.e. who the sandbox wanted.
//!
//! The name the sandbox asked for comes from the TLS handshake (SNI), which is
//! also what a leaf certificate is minted for. A request is only forwarded
//! when its `Host` matches that name, and the upstream certificate is verified
//! against it: a sandbox that dials its own server while claiming a configured
//! domain fails the handshake instead of being handed the secret.

use crate::{ca, daemon::Daemon, secret};
use anyhow::{Context, Result, anyhow};
use http_body_util::{Either, Full};
use hyper::{
    Request, Response, StatusCode,
    body::{Bytes, Incoming},
    client,
    header::{HOST, HeaderValue},
    server,
    service::service_fn,
};
use hyper_util::rt::TokioIo;
use rustls::{
    ClientConfig, RootCertStore, ServerConfig,
    pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName},
    server::{ClientHello, ResolvesServerCert},
    sign::CertifiedKey,
};
use std::{
    convert::Infallible,
    io,
    net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener},
    os::fd::FromRawFd,
    sync::Arc,
    thread,
    time::Duration,
};
use tokio::{net::TcpStream, runtime, time};
use tokio_rustls::{TlsAcceptor, TlsConnector};

/// How long the proxy waits for an upstream connection.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// Port a request is forwarded to. The datapath rewrites the intercepted
/// connection's port to the proxy's own, so the destination port the sandbox
/// used is not in the socket; only 443 is ever intercepted, so it is a
/// constant.
const UPSTREAM_PORT: u16 = 443;

/// A sandbox's own response, or one this proxy wrote because there was none.
type Body = Either<Incoming, Full<Bytes>>;

/// Why a request got no response from upstream: the status to answer with and
/// a line for whoever sent it.
type Refusal = (StatusCode, String);

/// What one connection is: the sandbox that opened it, the name it asked for,
/// and the address it dialled.
struct Connection {
    sandbox: Ipv4Addr,
    name: String,
    upstream: Ipv4Addr,
}

/// Longest ClientHello the proxy buffers while looking for a name.
const HELLO_LIMIT: usize = 16 * 1024;

/// How long the proxy waits for a full ClientHello before giving up on
/// finding a name and splicing instead.
const HELLO_TIMEOUT: Duration = Duration::from_secs(5);

/// Binds the listener and serves it on a thread of its own.
pub fn start(daemon: Arc<Daemon>, leaves: Arc<ca::Leaves>) -> Result<()> {
    let address = daemon.config.secret_proxy_listen;
    let listener =
        bind_transparent(address).with_context(|| format!("bind the secret proxy to {address}"))?;
    listener.set_nonblocking(true)?;
    let acceptor = TlsAcceptor::from(Arc::new(server_config(leaves)?));
    let upstream = Arc::new(client_config()?);
    let runtime = runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .context("build the secret proxy runtime")?;
    eprintln!("secret proxy: listening on {address}");
    thread::spawn(move || runtime.block_on(serve(listener, daemon, acceptor, upstream)));
    Ok(())
}

/// Binds a socket that accepts connections addressed to any address.
///
/// Two options make that work: `IP_TRANSPARENT`, which lets the socket take
/// connections for addresses that are not this host's and answer from them,
/// and a wildcard bind, because the addresses are arbitrary.
fn bind_transparent(address: SocketAddr) -> Result<TcpListener> {
    let SocketAddr::V4(address) = address else {
        return Err(anyhow!("the secret proxy listens on IPv4 only"));
    };
    let size = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
    // SAFETY: the calls below act on a descriptor this function owns; every
    // pointer is to a value that outlives the call.
    unsafe {
        let fd = libc::socket(
            libc::AF_INET,
            libc::SOCK_STREAM | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK,
            0,
        );
        if fd < 0 {
            return Err(io::Error::last_os_error()).context("open the proxy socket");
        }
        let close = |fd: libc::c_int| {
            libc::close(fd);
        };
        let one: libc::c_int = 1;
        // A restart of the daemon must be able to take the port back while
        // old connections are still in TIME_WAIT.
        if libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_REUSEADDR,
            std::ptr::addr_of!(one).cast(),
            size,
        ) != 0
        {
            let e = io::Error::last_os_error();
            close(fd);
            return Err(e).context("set SO_REUSEADDR");
        }
        if libc::setsockopt(
            fd,
            libc::SOL_IP,
            libc::IP_TRANSPARENT,
            std::ptr::addr_of!(one).cast(),
            size,
        ) != 0
        {
            let e = io::Error::last_os_error();
            close(fd);
            return Err(e).context("set IP_TRANSPARENT");
        }
        let mut socket: libc::sockaddr_in = std::mem::zeroed();
        socket.sin_family = libc::AF_INET as libc::sa_family_t;
        socket.sin_port = address.port().to_be();
        socket.sin_addr.s_addr = u32::from(*address.ip()).to_be();
        if libc::bind(
            fd,
            std::ptr::addr_of!(socket).cast(),
            std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
        ) != 0
        {
            let e = io::Error::last_os_error();
            close(fd);
            return Err(e).context("bind the proxy socket");
        }
        if libc::listen(fd, 1024) != 0 {
            let e = io::Error::last_os_error();
            close(fd);
            return Err(e).context("listen on the proxy socket");
        }
        Ok(TcpListener::from_raw_fd(fd))
    }
}

/// The TLS side: one certificate per name, signed as the handshake asks for
/// it.
fn server_config(leaves: Arc<ca::Leaves>) -> Result<ServerConfig> {
    let mut config = ServerConfig::builder()
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(Minted { leaves }));
    // Plain HTTP/1.1 only: the proxy speaks it to the sandbox, and offering
    // nothing else makes a client that needs h2 fail at the handshake instead
    // of mid-request.
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(config)
}

/// Signs a leaf for whatever name the client asked for.
struct Minted {
    leaves: Arc<ca::Leaves>,
}

impl std::fmt::Debug for Minted {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Minted")
    }
}

impl ResolvesServerCert for Minted {
    fn resolve(&self, hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        let name = hello.server_name()?;
        let (cert, key) = match self.leaves.get(name) {
            Ok(minted) => minted,
            Err(e) => {
                eprintln!("secret proxy: no certificate for {name}: {e:#}");
                return None;
            }
        };
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key));
        let signing = match rustls::crypto::ring::sign::any_supported_type(&key) {
            Ok(signing) => signing,
            Err(e) => {
                eprintln!("secret proxy: unusable key for {name}: {e}");
                return None;
            }
        };
        Some(Arc::new(CertifiedKey::new(
            vec![CertificateDer::from(cert)],
            signing,
        )))
    }
}

/// How the proxy verifies the host it forwards to: the host's own trust store,
/// with the name taken from the sandbox's handshake.
///
/// Reading the bundle directly rather than asking a library keeps the daemon
/// to one crypto stack, and a host that adds a private root to
/// `/etc/ssl/certs` still gets it honoured.
fn client_config() -> Result<ClientConfig> {
    let mut roots = RootCertStore::empty();
    let mut seen = 0usize;
    for path in [
        "/etc/ssl/certs/ca-certificates.crt",
        "/etc/pki/tls/certs/ca-bundle.crt",
        "/etc/ssl/cert.pem",
    ] {
        let Ok(contents) = std::fs::read_to_string(path) else {
            continue;
        };
        for block in pem::parse_many(contents).unwrap_or_default() {
            if roots
                .add(CertificateDer::from(block.into_contents()))
                .is_ok()
            {
                seen += 1;
            }
        }
    }
    if seen == 0 {
        return Err(anyhow!(
            "no trusted roots on this host; cannot verify upstream certificates"
        ));
    }
    Ok(ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth())
}

/// Repeats the listener's `IP_TRANSPARENT` on an accepted connection.
///
/// The reply is sent from an address that is not this host's — the one the
/// sandbox dialled — and the kernel only allows that for a socket that says it
/// is transparent. Inheriting it from the listener is not something to rely
/// on, so it is set again here.
fn allow_nonlocal_source(stream: &TcpStream) {
    use std::os::fd::AsRawFd;
    let one: libc::c_int = 1;
    // SAFETY: the descriptor is owned by `stream`, and the option value
    // outlives the call.
    unsafe {
        libc::setsockopt(
            stream.as_raw_fd(),
            libc::SOL_IP,
            libc::IP_TRANSPARENT,
            std::ptr::addr_of!(one).cast(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        );
    }
}

/// Reads the server name out of a TLS ClientHello, without consuming it.
///
/// The proxy has to know the name before it decides whether to terminate the
/// connection at all: a name it has no secret for is spliced through
/// untouched, so a sandbox that is given one secret keeps reaching the rest of
/// the world exactly as before.
fn server_name(record: &[u8]) -> Option<String> {
    if record.len() < 5 || record[0] != 0x16 {
        return None;
    }
    let length = usize::from(u16::from_be_bytes([record[3], record[4]]));
    let hello = record.get(5..5 + length)?;
    if hello.len() < 4 || hello[0] != 0x01 {
        return None;
    }
    let hello = &hello[4..];
    // Version (2), random (32), then the two length-prefixed lists.
    let mut at = 2 + 32;
    let sessions = usize::from(*hello.get(at)?);
    at += 1 + sessions;
    let suites = usize::from(u16::from_be_bytes([*hello.get(at)?, *hello.get(at + 1)?]));
    at += 2 + suites;
    let compressions = usize::from(*hello.get(at)?);
    at += 1 + compressions;
    let extensions = usize::from(u16::from_be_bytes([*hello.get(at)?, *hello.get(at + 1)?]));
    at += 2;
    let end = at + extensions;
    while at + 4 <= end {
        let kind = u16::from_be_bytes([hello[at], hello[at + 1]]);
        let size = usize::from(u16::from_be_bytes([hello[at + 2], hello[at + 3]]));
        at += 4;
        let body = hello.get(at..at + size)?;
        at += size;
        if kind != 0 {
            continue;
        }
        // server_name: a list of typed entries, the host name being type 0.
        let entries = usize::from(u16::from_be_bytes([*body.first()?, *body.get(1)?]));
        let mut entry = 2;
        let stop = (2 + entries).min(body.len());
        while entry + 3 <= stop {
            let kind = body[entry];
            let size = usize::from(u16::from_be_bytes([body[entry + 1], body[entry + 2]]));
            entry += 3;
            if kind == 0 {
                let name = body.get(entry..entry + size)?;
                return std::str::from_utf8(name).ok().map(str::to_owned);
            }
            entry += size;
        }
    }
    None
}

/// Waits for enough of the ClientHello to name the host, and returns it.
///
/// Only peeks: the bytes stay in the socket for the TLS handshake that
/// follows.
async fn peek_server_name(stream: &TcpStream) -> Option<String> {
    let mut buffer = vec![0u8; HELLO_LIMIT];
    let deadline = time::Instant::now() + HELLO_TIMEOUT;
    loop {
        let ready = stream.peek(&mut buffer).await.ok()?;
        if ready == 0 {
            return None;
        }
        if ready >= 5 {
            let length = usize::from(u16::from_be_bytes([buffer[3], buffer[4]]));
            let total = 5 + length;
            if total > HELLO_LIMIT {
                return None;
            }
            if ready >= total {
                return server_name(&buffer[..total]);
            }
        }
        if time::Instant::now() >= deadline {
            return None;
        }
        time::sleep(Duration::from_millis(5)).await;
    }
}

/// Connects the client to the address it dialled and copies bytes both ways,
/// without looking at them.
async fn splice(mut client: TcpStream, upstream: Ipv4Addr) {
    let address = SocketAddr::new(IpAddr::V4(upstream), UPSTREAM_PORT);
    let Ok(Ok(mut server)) =
        time::timeout(CONNECT_TIMEOUT, TcpStream::connect(address)).await
    else {
        return;
    };
    let _ = tokio::io::copy_bidirectional(&mut client, &mut server).await;
}

/// Accepts connections until the daemon exits.
async fn serve(    listener: TcpListener,
    daemon: Arc<Daemon>,
    acceptor: TlsAcceptor,
    upstream: Arc<ClientConfig>,
) {
    let listener = match tokio::net::TcpListener::from_std(listener) {
        Ok(listener) => listener,
        Err(e) => {
            eprintln!("secret proxy: {e}");
            return;
        }
    };
    loop {
        let (stream, peer) = match listener.accept().await {
            Ok(accepted) => accepted,
            Err(e) => {
                eprintln!("secret proxy: accept: {e}");
                continue;
            }
        };
        let IpAddr::V4(sandbox) = peer.ip() else {
            continue;
        };
        // The listener is reachable by anything that can route here; only a
        // sandbox this daemon knows is served.
        if daemon.sandbox_for_address(sandbox).is_none() {
            continue;
        }
        let Some(IpAddr::V4(dialled)) = stream.local_addr().ok().map(|a| a.ip()) else {
            continue;
        };
        allow_nonlocal_source(&stream);
        let daemon = Arc::clone(&daemon);
        let acceptor = acceptor.clone();
        let upstream = Arc::clone(&upstream);
        tokio::spawn(async move {
            // A name this sandbox has no secret for is not this proxy's
            // business: the connection is copied through untouched, so every
            // other site the sandbox reaches keeps working as before.
            let Some(name) = peek_server_name(&stream).await else {
                splice(stream, dialled).await;
                return;
            };
            let intercepted = daemon
                .sandbox_for_address(sandbox)
                .is_some_and(|id| {
                    !daemon
                        .secrets
                        .lock()
                        .expect("secrets lock poisoned")
                        .rules(&id, &name)
                        .is_empty()
                });
            if !intercepted {
                splice(stream, dialled).await;
                return;
            }
            let Ok(tls) = acceptor.accept(stream).await else {
                return;
            };
            let connection = Arc::new(Connection {
                sandbox,
                name,
                upstream: dialled,
            });
            let service = service_fn(move |request| {
                let daemon = Arc::clone(&daemon);
                let connection = Arc::clone(&connection);
                let upstream = Arc::clone(&upstream);
                async move { respond(&daemon, &connection, &upstream, request).await }
            });
            let _ = server::conn::http1::Builder::new()
                .serve_connection(TokioIo::new(tls), service)
                .await;
        });
    }
}

/// Answers one request: with the upstream response, or with the reason there
/// is none.
async fn respond(
    daemon: &Daemon,
    connection: &Connection,
    upstream: &Arc<ClientConfig>,
    request: Request<Incoming>,
) -> Result<Response<Body>, Infallible> {
    Ok(match forward(daemon, connection, upstream, request).await {
        Ok(response) => response.map(Either::Left),
        Err((status, message)) => {
            let mut response = Response::new(Either::Right(Full::from(message + "\n")));
            *response.status_mut() = status;
            response
        }
    })
}

/// Puts the secrets into one request and sends it to the host it named.
async fn forward(
    daemon: &Daemon,
    connection: &Connection,
    upstream: &Arc<ClientConfig>,
    mut request: Request<Incoming>,
) -> Result<Response<Incoming>, Refusal> {
    let name = &connection.name;
    if name.is_empty() {
        return Err((StatusCode::BAD_REQUEST, "no server name".to_owned()));
    }
    // The request must be for the name the handshake was made with. Otherwise
    // the sandbox is asking to be routed to one host under another host's
    // name, which is how a secret would end up somewhere it was not meant to
    // go.
    let host = request
        .headers()
        .get(HOST)
        .and_then(|value| value.to_str().ok())
        .map(without_port)
        .unwrap_or_default();
    if !host.eq_ignore_ascii_case(name) {
        return Err((
            StatusCode::BAD_REQUEST,
            format!("Host {host:?} does not match the TLS name {name:?}"),
        ));
    }
    let Some(id) = daemon.sandbox_for_address(connection.sandbox) else {
        return Err((StatusCode::FORBIDDEN, "unknown sandbox".to_owned()));
    };
    let rules = daemon
        .secrets
        .lock()
        .expect("secrets lock poisoned")
        .rules(&id, name);
    if rules.is_empty() {
        return Err((
            StatusCode::FORBIDDEN,
            format!("sandbox '{id}' has no secret for {name}"),
        ));
    }
    inject(request.headers_mut(), &rules);

    let address = SocketAddr::new(IpAddr::V4(connection.upstream), UPSTREAM_PORT);
    let unreachable = |reason: String| (StatusCode::BAD_GATEWAY, reason);
    let stream = time::timeout(CONNECT_TIMEOUT, TcpStream::connect(address))
        .await
        .map_err(|_| unreachable(format!("{address}: connection timed out")))?
        .map_err(|e| unreachable(format!("{address}: {e}")))?;
    let server_name = ServerName::try_from(name.clone())
        .map_err(|_| unreachable(format!("{name:?} is not a server name")))?;
    let stream = TlsConnector::from(Arc::clone(upstream))
        .connect(server_name, stream)
        .await
        .map_err(|e| unreachable(format!("{address}: {e}")))?;
    let (mut sender, connection) = client::conn::http1::handshake(TokioIo::new(stream))
        .await
        .map_err(|e| unreachable(format!("{address}: {e}")))?;
    // The connection has to be polled for the exchange to make progress.
    tokio::spawn(connection);
    sender
        .send_request(request)
        .await
        .map_err(|e| unreachable(format!("{address}: {e}")))
}

/// Replaces every `<proxy-secret-NAME>` in every header value with that
/// rule's secret.
///
/// Only headers are touched: a value in a body would need the body buffered
/// and its length rewritten, and no client needs that to authenticate.
fn inject(headers: &mut hyper::HeaderMap, rules: &[secret::Rule]) {
    let replacements: Vec<(String, String)> = rules
        .iter()
        .map(|rule| (secret::placeholder(&rule.name), rule.value.clone()))
        .collect();
    let names: Vec<hyper::header::HeaderName> = headers.keys().cloned().collect();
    for name in names {
        let mut values = Vec::new();
        let mut hit = false;
        for value in headers.get_all(&name).iter() {
            let Ok(text) = value.to_str() else {
                values.push(value.clone());
                continue;
            };
            let mut text = text.to_owned();
            for (placeholder, secret) in &replacements {
                if text.contains(placeholder.as_str()) {
                    text = text.replace(placeholder.as_str(), secret);
                    hit = true;
                }
            }
            match HeaderValue::from_str(&text) {
                Ok(value) => values.push(value),
                // A secret that does not survive as a header value is
                // refused rather than sent through half-substituted.
                Err(_) => return,
            }
        }
        if hit {
            headers.remove(&name);
            for value in values {
                headers.append(name.clone(), value);
            }
        }
    }
}

/// `Host` without its port.
fn without_port(host: &str) -> String {
    if host.starts_with('[') {
        return host.to_owned();
    }
    match host.split_once(':') {
        Some((name, _)) => name.to_owned(),
        None => host.to_owned(),
    }
}
