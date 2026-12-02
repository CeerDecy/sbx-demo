//! Starts the proxy and serves its connections.

use super::Target;
use crate::daemon::Daemon;
use anyhow::{Context, Result};
use http_body_util::{Either, Full};
use hyper::{
    Request, Response, StatusCode,
    body::{Bytes, Incoming},
    client, server,
    service::service_fn,
};
use hyper_util::rt::TokioIo;
use std::{
    convert::Infallible,
    net::{SocketAddrV4, TcpListener},
    sync::Arc,
    thread,
    time::Duration,
};
use tokio::{net::TcpStream, runtime, time};

/// How long a sandbox gets to accept a connection. A sandbox that is gone
/// answers nothing at all, and the kernel alone would keep trying for minutes.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

/// A sandbox's own response, or one this proxy wrote because there was none.
type Body = Either<Incoming, Full<Bytes>>;

/// Why a request got no response from a sandbox: the status to answer with
/// and a line for whoever sent it.
type Refusal = (StatusCode, String);

/// Binds the proxy's address and serves it on a thread of its own.
///
/// The address is bound before this returns, so a port that is already taken
/// stops the daemon at startup instead of leaving it running without a proxy.
///
/// # Errors
///
/// Fails if the address cannot be bound or the runtime cannot be built.
pub fn start(daemon: Arc<Daemon>) -> Result<()> {
    let address = daemon.config.proxy_listen;
    let listener =
        TcpListener::bind(address).with_context(|| format!("bind reverse proxy to {address}"))?;
    listener.set_nonblocking(true)?;
    // One thread is plenty: the work is copying bytes between sockets.
    let runtime = runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .context("build reverse proxy runtime")?;
    eprintln!("reverseproxy: listening on {address}");
    thread::spawn(move || runtime.block_on(serve(listener, daemon)));
    Ok(())
}

/// Accepts connections until the daemon exits.
async fn serve(listener: TcpListener, daemon: Arc<Daemon>) {
    let listener = match tokio::net::TcpListener::from_std(listener) {
        Ok(listener) => listener,
        Err(e) => {
            eprintln!("reverseproxy: {e}");
            return;
        }
    };
    loop {
        let stream = match listener.accept().await {
            Ok((stream, _peer)) => stream,
            Err(e) => {
                eprintln!("reverseproxy: accept: {e}");
                continue;
            }
        };
        let daemon = Arc::clone(&daemon);
        tokio::spawn(async move {
            let service = service_fn(|request| respond(&daemon, request));
            // A client that hangs up mid-request is routine and not reported.
            let _ = server::conn::http1::Builder::new()
                .serve_connection(TokioIo::new(stream), service)
                .await;
        });
    }
}

/// Answers one request: with the sandbox's response, or with the reason there
/// is none.
async fn respond(
    daemon: &Daemon,
    request: Request<Incoming>,
) -> Result<Response<Body>, Infallible> {
    Ok(match forward(daemon, request).await {
        Ok(response) => response.map(Either::Left),
        Err((status, message)) => {
            let mut response = Response::new(Either::Right(Full::from(message + "\n")));
            *response.status_mut() = status;
            response
        }
    })
}

/// Sends one request to the sandbox its headers name.
///
/// Every request is routed on its own and gets its own connection to the
/// sandbox: a client, or another proxy in front of this one, may send requests
/// for different sandboxes down one connection.
async fn forward(
    daemon: &Daemon,
    request: Request<Incoming>,
) -> Result<Response<Incoming>, Refusal> {
    let target = Target::from_headers(request.headers()).ok_or_else(|| {
        (
            StatusCode::BAD_REQUEST,
            "X-Forwarded-Host or Host must be <port>-<sandbox>.<domain>".to_owned(),
        )
    })?;
    let address = daemon
        .state
        .lock()
        .expect("state lock poisoned")
        .entries
        .iter()
        .find(|record| record.id == target.sandbox)
        .map(|record| record.address)
        .ok_or_else(|| {
            (
                StatusCode::NOT_FOUND,
                format!("no such sandbox '{}'", target.sandbox),
            )
        })?;
    let upstream = SocketAddrV4::new(address, target.port);
    let unreachable = |reason: String| {
        (
            StatusCode::BAD_GATEWAY,
            format!("sandbox '{}' at {upstream}: {reason}", target.sandbox),
        )
    };
    let stream = time::timeout(CONNECT_TIMEOUT, TcpStream::connect(upstream))
        .await
        .map_err(|_| unreachable("connection timed out".to_owned()))?
        .map_err(|e| unreachable(e.to_string()))?;
    let (mut sender, connection) = client::conn::http1::handshake(TokioIo::new(stream))
        .await
        .map_err(|e| unreachable(e.to_string()))?;
    // The connection has to be polled for the exchange to make progress. What
    // goes wrong on it surfaces through the request or the response body.
    tokio::spawn(connection);
    sender
        .send_request(request)
        .await
        .map_err(|e| unreachable(e.to_string()))
}
