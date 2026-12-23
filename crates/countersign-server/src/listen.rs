//! The two loopback listeners, the accept loop and graceful shutdown.
//!
//! A browser may resolve `localhost` to ::1 before 127.0.0.1. If the server
//! bound only one of them, another program could listen on the other and
//! show its own page under the same name, so [`Listeners::bind`] binds both
//! and refuses when either is taken.

use std::convert::Infallible;
use std::future::Future;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::pin;
use std::time::Duration;

use bytes::Bytes;
use http_body_util::{BodyExt as _, Full, Limited};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use hyper_util::server::graceful::GracefulShutdown;
use tokio::net::TcpListener;

use crate::app::{App, Stores};
use crate::problem;
use crate::tasks::Tasks;

/// The largest request body any route reads.
pub(crate) const BODY_LIMIT: usize = 64 * 1024;

/// How long shutdown waits for requests in progress.
const DRAIN: Duration = Duration::from_secs(5);

/// A loopback address could not be bound.
#[derive(Debug, thiserror::Error)]
#[error("countersign could not listen on {address}: {source}")]
pub struct BindError {
    /// The address, such as `[::1]:8471`.
    pub address: SocketAddr,
    /// Why the operating system refused it.
    #[source]
    pub source: io::Error,
}

/// The listeners on 127.0.0.1 and ::1, on one port.
#[derive(Debug)]
pub struct Listeners {
    v4: std::net::TcpListener,
    v6: std::net::TcpListener,
}

fn bind_one(address: SocketAddr) -> Result<std::net::TcpListener, BindError> {
    #[expect(
        clippy::disallowed_methods,
        reason = "BASE-5: listen.rs is the module that binds the server's sockets"
    )]
    let listener = std::net::TcpListener::bind(address)
        .and_then(|listener| listener.set_nonblocking(true).map(|()| listener));
    listener.map_err(|source| BindError { address, source })
}

impl Listeners {
    /// Binds `127.0.0.1:port` and `[::1]:port`. Port 0 picks a port that
    /// is free on both.
    ///
    /// # Errors
    ///
    /// [`BindError`], naming the address, when either address is taken or
    /// refused.
    pub fn bind(port: u16) -> Result<Self, BindError> {
        let v4_address = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port);
        let mut tries = 0;
        loop {
            let v4 = bind_one(v4_address)?;
            let chosen = v4.local_addr().map_or(port, |address| address.port());
            let v6_address = SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), chosen);
            match bind_one(v6_address) {
                Ok(v6) => return Ok(Self { v4, v6 }),
                Err(error) if port == 0 && tries < 20 => {
                    drop(error);
                    tries += 1;
                }
                Err(error) => return Err(error),
            }
        }
    }

    /// The port both listeners share.
    #[must_use]
    pub fn port(&self) -> u16 {
        self.v4.local_addr().map_or(0, |address| address.port())
    }

    /// The two addresses the server listens on.
    #[must_use]
    pub fn addresses(&self) -> Vec<SocketAddr> {
        [&self.v4, &self.v6]
            .iter()
            .filter_map(|listener| listener.local_addr().ok())
            .collect()
    }

    /// Serves `app` on both listeners until `shutdown` resolves, then stops
    /// accepting, lets requests in progress finish for five seconds, aborts
    /// the rest and returns.
    ///
    /// # Errors
    ///
    /// An [`io::Error`] when a listener cannot join the runtime.
    pub async fn serve<S: Stores>(
        self,
        app: App<S>,
        shutdown: impl Future<Output = ()>,
    ) -> io::Result<()> {
        let v4 = TcpListener::from_std(self.v4)?;
        let v6 = TcpListener::from_std(self.v6)?;
        let graceful = GracefulShutdown::new();
        let mut tasks = Tasks::default();
        let mut shutdown = pin!(shutdown);
        loop {
            let accepted = tokio::select! {
                () = &mut shutdown => break,
                accepted = v4.accept() => accepted,
                accepted = v6.accept() => accepted,
            };
            tasks.reap();
            let Ok((stream, _)) = accepted else { continue };
            let app = app.clone();
            let service = service_fn(move |request: http::Request<hyper::body::Incoming>| {
                let app = app.clone();
                async move { Ok::<_, Infallible>(answer(&app, request).await) }
            });
            let connection = http1::Builder::new().serve_connection(TokioIo::new(stream), service);
            let connection = graceful.watch(connection);
            tasks.spawn(async move {
                if let Err(error) = connection.await {
                    tracing::debug!(error = %error, "a connection ended with an error");
                }
            });
        }
        drop(v4);
        drop(v6);
        let _ = tokio::time::timeout(DRAIN, graceful.shutdown()).await;
        tasks.finish(Duration::from_millis(100)).await;
        Ok(())
    }
}

/// Reads the body under [`BODY_LIMIT`] and answers the request.
async fn answer<S: Stores>(
    app: &App<S>,
    request: http::Request<hyper::body::Incoming>,
) -> http::Response<Full<Bytes>> {
    let (parts, body) = request.into_parts();
    let Ok(body) = Limited::new(body, BODY_LIMIT).collect().await else {
        return app.finish(problem::TOO_LARGE.json());
    };
    let request = http::Request::from_parts(parts, body.to_bytes());
    app.handle(request, countersign_core::clock::now()).await
}
