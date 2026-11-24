//! Stateful mock provider APIs for the `zonewright` test suite.
//!
//! This crate is test tooling. It is published so that the tests of `zonewright` can be built from
//! its package, and so that an application can test its own use of `zonewright` without live
//! accounts. Its API follows the needs of those tests (see "Stability" below); it is released
//! with the same version number as `zonewright`.
//!
//! It holds one stateful mock per provider API (one module per provider ID), the echo server used
//! by the secret tests ([`echo`]), and the harness they share:
//!
//! - [`MockServer`]: serves an [`axum::Router`] over plain HTTP/1.1 on `127.0.0.1` with an
//!   ephemeral port, and shuts it down when dropped. Nothing is global; any number of servers run
//!   side by side in one test binary.
//! - [`RequestLog`]: every request the server received — method, path, query, all headers, body —
//!   and the status it was answered with.
//! - [`Faults`]: a queue of injected behaviors ([`Fault`]) consulted before the router sees a
//!   request: answer with a status, `429` with `Retry-After`, a redirect, an oversized body, a
//!   delay, a dropped connection, a truncated body, slow headers, or a hook that changes the
//!   mock's state between two requests. A panic of a mock's handler or of a fault's hook is
//!   answered `500` and logged; it is not a dropped connection (see [`MockServer`]).
//! - [`proxy::ProxyServer`]: a forward proxy (`CONNECT` tunnels and plain forwarding) with optional
//!   Basic proxy authentication, for the tests of the transport's proxy setting.
//! - [`socks::SocksServer`]: a SOCKS5 proxy (RFC 1928 `CONNECT`) with optional username/password
//!   authentication (RFC 1929), for the same tests.
//! - [`dns::DnsMock`]: an authoritative or recursive DNS server over UDP and TCP.
//! - [`changes`]: the record changes of a provider mock in one form for every provider
//!   ([`changes::Change`]), and the subscription to them ([`changes::Changes::subscribe`]).
//! - [`link::link`]: makes a [`dns::DnsMock`] serve what a provider mock holds, so that an ACME
//!   server pointed at the `DnsMock` sees the challenge records an application wrote through the
//!   provider API.
//!
//! Every server listens on `127.0.0.1` with an ephemeral port when started with `start`, and on
//! an address the test gives with `start_on` ([`MockServer::start_on`],
//! [`dns::DnsMock::start_on`], and the `start_on` of each provider mock), for example `0.0.0.0`
//! with a fixed port, so that an application or an ACME server in another container can reach
//! it. A bind to an address other than loopback is meant for an isolated test network.
//!
//! Every server stops when its handle is dropped. [`dns::DnsMock`], [`rfc2136::Rfc2136Mock`],
//! [`proxy::ProxyServer`] and [`socks::SocksServer`] then close their open connections at once,
//! whatever state they are in, and answer nothing more; a [`MockServer`], and with it every HTTP
//! provider mock, stops accepting and closes each connection once its current request is done.
//!
//! # Testing an ACME application
//!
//! Start a provider mock and a [`dns::DnsMock`], link them, point the application's provider
//! client at the mock and the ACME server's DNS resolver at the `DnsMock`:
//!
//! ```text
//! let provider = SelectelV2Mock::start(Seed::standard()).await;
//! let dns = DnsMock::start(Role::Authoritative).await;
//! let link = link(&provider, &dns, LinkOptions::new());
//! // Pebble: `pebble -dnsserver 127.0.0.1:<dns.addr().port()>`.
//! // ... the application writes the challenge TXT through provider.base_url() ...
//! link.settled().await; // what was written is answered now
//! ```
//!
//! [`link::Link::hold`] and [`link::Link::release`] keep changes from DNS for as long as a test
//! needs, and [`link::LinkOptions::delay`] makes each change visible only after a delay. Faults of
//! the DNS side (SERVFAIL for a name, answers without AA, delays, silence) are set on the
//! `DnsMock` itself.
//!
//! # Reporting changes
//!
//! A provider mock reports every change of the records it publishes to a [`changes::Changes`]
//! hub and implements [`changes::ChangeSource`]. The pattern, as in [`selectel_v2`] and
//! [`cloudflare`]:
//!
//! 1. The state (`Inner`, behind the mock's mutex) holds a clone of the hub; the control handle
//!    holds another, which `ChangeSource::changes` returns.
//! 2. One method computes the published state from the mock's state:
//!    `fn published(&self) -> Published`. It adds every zone ([`changes::Published::zone`]) and
//!    every record a DNS server would answer — [`changes::Published::rrset`] for an API of rrsets,
//!    [`changes::Published::record`] for an API of single records — in zone-file text form with
//!    names fully qualified. Disabled or uncommitted records are left out.
//!    `ChangeSource::published` locks the state and calls it.
//! 3. Every path that can change published records takes `before = inner.published()` under the
//!    lock, changes the state, and then calls
//!    `inner.changes.emit_diff(&before, &inner.published(), origin)` before the lock is released:
//!    [`changes::Origin::Api`] in a request handler, [`changes::Origin::Control`] in the control
//!    handle (which wraps this in one helper, `Control::change`). The hub compares the two states
//!    and emits one [`changes::Change`] per rrset that differs, so a path that changed nothing
//!    published emits nothing.
//! 4. `start_on(addr, seed)` next to `start(seed)`, and `Control::reset()`, which rebuilds the
//!    state from the seed the mock was started with inside the same helper, so that the reset
//!    reports what it removed, and clears the request log and the fault queue.
//!
//! A test reads the changes with [`changes::Changes::subscribe`], or serves them over DNS with
//! [`link::link`].
//!
//! # Stability
//!
//! Stable within a minor version: starting a mock (`start`, `start_on`), the seeds, the control
//! handles' methods, faults ([`Fault`], [`dns::Fault`]), the request log ([`RequestLog`]),
//! [`changes::Change`] and the subscription to it, and the link ([`link`]). Everything else — the
//! routes a mock serves beyond those the client uses, error texts, and the exact answers of a
//! mock where the provider's documentation leaves room — may change in a patch release. Every
//! incompatible change of the mock is listed in the changelog.
//!
//! # Writing a provider mock
//!
//! A provider mock lives in its own module, `src/<id>.rs`, and needs nothing from any shared file.
//! It keeps its state behind an `Arc<Mutex<_>>`, builds an `axum` router over that state, and
//! starts it with [`MockServer::start`]. Request logging and fault injection come with the server.
//! Error texts in a mock are invented; request and response shapes follow the provider's public
//! documentation, with a reference in the module.
//!
//! ```
//! use std::sync::{Arc, Mutex};
//!
//! use axum::extract::{Path, State};
//! use axum::routing::get;
//! use axum::{Json, Router};
//! use zonewright_mock::{Fault, MockServer};
//!
//! /// The mock's state; tests read and change it through the handle.
//! #[derive(Default)]
//! struct Zones {
//!     names: Vec<String>,
//! }
//!
//! /// The handle a test holds.
//! struct ExampleMock {
//!     server: MockServer,
//!     state: Arc<Mutex<Zones>>,
//! }
//!
//! impl ExampleMock {
//!     async fn start(seed: Zones) -> Self {
//!         let state = Arc::new(Mutex::new(seed));
//!         let router = Router::new()
//!             .route("/v1/zones/{name}", get(get_zone))
//!             .with_state(state.clone());
//!         Self { server: MockServer::start(router).await, state }
//!     }
//! }
//!
//! async fn get_zone(
//!     State(state): State<Arc<Mutex<Zones>>>,
//!     Path(name): Path<String>,
//! ) -> Result<Json<serde_json::Value>, axum::http::StatusCode> {
//!     let zones = state.lock().unwrap();
//!     if zones.names.contains(&name) {
//!         Ok(Json(serde_json::json!({ "name": name })))
//!     } else {
//!         Err(axum::http::StatusCode::NOT_FOUND)
//!     }
//! }
//!
//! # #[tokio::main(flavor = "current_thread")]
//! # async fn main() {
//! let mock = ExampleMock::start(Zones { names: vec!["example.test".into()] }).await;
//! // The client under test is pointed at `mock.server.base_url()`.
//! assert!(mock.server.base_url().starts_with("http://127.0.0.1:"));
//!
//! // Answer the next two zone reads with 503, then let requests through again.
//! mock.server
//!     .faults()
//!     .push(Fault::on("GET", "/v1/zones/*").times(2).status(503));
//!
//! // ... drive the client, then assert on what the mock received and holds:
//! assert_eq!(mock.server.log().count(Some("GET"), "/v1/zones/*"), 0);
//! assert_eq!(mock.state.lock().unwrap().names.len(), 1);
//! # }
//! ```

pub mod changes;
mod conn;
pub mod echo;
mod fault;
pub mod link;
mod log;

pub mod dns;
pub mod proxy;
pub mod socks;

pub mod acme_dns;
pub mod azure_dns;
pub mod beget;
pub mod cloud_ru;
pub mod cloudflare;
pub mod desec;
pub mod digitalocean;
pub mod dnsimple;
pub mod edgecenter;
pub mod gandi;
pub mod gcore;
mod gcore_shared;
pub mod google_cloud;
pub mod hetzner;
pub mod nicru;
pub mod ovh;
pub mod porkbun;
pub mod regru;
pub mod rfc2136;
pub mod route53;
pub mod selectel_v2;
pub mod timeweb_cloud;
pub mod vk_cloud;
pub mod yandex_360;
pub mod yandex_cloud;

pub use axum;
pub use fault::{Fault, Faults};
pub use log::{LoggedRequest, RequestLog};

use std::fmt;
use std::future::Future;
use std::net::SocketAddr;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll};

use axum::Router;
use axum::body::{Body, Bytes};
use axum::extract::{ConnectInfo, Request, State};
use axum::http::StatusCode;
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use tokio::io::AsyncWriteExt;
use tokio::sync::oneshot;

use conn::{Conn, MockListener};
use fault::{Action, Plan};

/// Largest request body the harness reads. Anything a client sends is far below it.
const MAX_REQUEST_BODY: usize = 64 * 1024 * 1024;

/// A running mock HTTP server, by default on `127.0.0.1` with an ephemeral port.
///
/// The server stops accepting connections when this value is dropped; open connections are closed
/// once their current request finishes.
///
/// # A panic in the mock
///
/// A panic of the code the server runs for a request — a route handler, the hook of a fault
/// ([`Fault::run`]) or its predicate ([`Fault::when`]) — does not end the connection. The request
/// is answered `500` with a plain-text body that begins `zonewright-mock: a mock handler
/// panicked`, the [`RequestLog`] entry gets the status `500`, and the server goes on; the panic
/// message is printed by the panic hook as usual. A client under test therefore fails with an
/// error that names the cause, where a closed connection would look like the fault
/// [`Fault::drop_connection`] injects. A mutex the panicking code held is poisoned as usual, so
/// later requests that lock it panic too and are answered the same way. In a build with
/// `panic = "abort"` nothing is caught.
pub struct MockServer {
    addr: SocketAddr,
    log: RequestLog,
    faults: Faults,
    connections: Arc<AtomicUsize>,
    shutdown: Option<oneshot::Sender<()>>,
}

impl fmt::Debug for MockServer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MockServer")
            .field("addr", &self.addr)
            .field("requests", &self.log.len())
            .field("pending_faults", &self.faults.pending())
            .finish_non_exhaustive()
    }
}

#[derive(Clone)]
struct Shared {
    log: RequestLog,
    faults: Faults,
}

impl MockServer {
    /// Binds `127.0.0.1:0` and serves `router` on it, with request logging and fault injection
    /// in front of every route and of the fallback.
    ///
    /// Must be called inside a Tokio runtime; the server runs as a task on it.
    ///
    /// # Panics
    ///
    /// If the loopback socket cannot be bound.
    pub async fn start(router: Router) -> Self {
        Self::start_on(SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, 0)), router).await
    }

    /// Like [`start`](Self::start), on `addr`: for example `0.0.0.0:8080`, so that an
    /// application in another container can reach the mock. Port 0 takes an ephemeral port;
    /// [`addr`](Self::addr) reports the one bound.
    ///
    /// [`base_url`](Self::base_url) and [`url`](Self::url) are built from the bound address. After
    /// a bind to a wildcard address (`0.0.0.0`, `::`) that address is no destination: the caller
    /// forms the URL from the host name or address its clients use, with the bound port.
    ///
    /// A bind to an address other than loopback exposes the mock to every host that can reach
    /// this one. It is meant for an isolated test network.
    ///
    /// # Panics
    ///
    /// If the address cannot be bound.
    pub async fn start_on(addr: SocketAddr, router: Router) -> Self {
        let listener = tokio::net::TcpListener::bind(addr)
            .await
            .unwrap_or_else(|err| panic!("bind {addr}: {err}"));
        let addr = listener
            .local_addr()
            .expect("local address of the listener");
        let log = RequestLog::default();
        let faults = Faults::default();
        let connections = Arc::new(AtomicUsize::new(0));
        let shared = Shared {
            log: log.clone(),
            faults: faults.clone(),
        };
        let app = router
            .layer(middleware::from_fn_with_state(shared, harness))
            .into_make_service_with_connect_info::<Conn>();
        let (tx, rx) = oneshot::channel::<()>();
        let listener = MockListener::new(listener, connections.clone());
        tokio::spawn(async move {
            let _ = axum::serve(listener, app)
                .with_graceful_shutdown(async {
                    let _ = rx.await;
                })
                .await;
        });
        Self {
            addr,
            log,
            faults,
            connections,
            shutdown: Some(tx),
        }
    }

    /// The socket address the server listens on.
    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    /// `http://<address>:<port>` of the bound address (`http://127.0.0.1:<port>` after
    /// [`start`](Self::start)), without a trailing slash.
    pub fn base_url(&self) -> String {
        format!("http://{}", self.addr)
    }

    /// [`base_url`](Self::base_url) followed by `path`, which should start with `/`.
    pub fn url(&self, path: &str) -> String {
        format!("http://{}{path}", self.addr)
    }

    /// The log of requests received.
    pub fn log(&self) -> &RequestLog {
        &self.log
    }

    /// The fault queue.
    pub fn faults(&self) -> &Faults {
        &self.faults
    }

    /// Number of TCP connections accepted so far, whether or not a request arrived on them. A
    /// test that must prove an address was never contacted asserts that this is zero.
    pub fn connections(&self) -> usize {
        self.connections.load(Ordering::SeqCst)
    }
}

impl Drop for MockServer {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown.take() {
            let _ = tx.send(());
        }
    }
}

/// The body of the `500` answer to a request during which the mock's own code panicked.
const PANIC_BODY: &str = "zonewright-mock: a mock handler panicked while it served this request; \
     the panic message is in the output of the test";

/// The middleware in front of every mock: logs the request, then applies the fault that takes it,
/// if any.
///
/// A panic of the mock's own code — the predicate or the hook of a fault, a route handler — is
/// caught here and answered `500` with [`PANIC_BODY`], and the log entry gets that status. Left
/// alone, the panic would end the connection's task: the client would see a connection closed
/// without an answer, which is what [`Fault::drop_connection`] produces on purpose, and a broken
/// mock could pass for an injected fault.
async fn harness(State(shared): State<Shared>, request: Request, next: Next) -> Response {
    let conn = request
        .extensions()
        .get::<ConnectInfo<Conn>>()
        .map(|c| c.0.clone());
    let (parts, body) = request.into_parts();
    let body = match axum::body::to_bytes(body, MAX_REQUEST_BODY).await {
        Ok(body) => body,
        Err(_) => return StatusCode::BAD_REQUEST.into_response(),
    };
    let mut entry = LoggedRequest::new(
        parts.method.clone(),
        parts.uri.path().to_owned(),
        parts.uri.query().map(str::to_owned),
        parts.headers.clone(),
        body.clone(),
    );
    // A predicate given to `Fault::when` runs in here.
    let plan = catch_unwind(AssertUnwindSafe(|| shared.faults.take(&entry)));
    entry.faulted = matches!(plan, Ok(Some(_)));
    let uid = shared.log.push(entry);
    let Ok(plan) = plan else {
        return panicked(&shared, uid);
    };

    let request = Request::from_parts(parts, Body::from(body));
    let response = match CatchPanic::new(answer(plan, conn, request, next)).await {
        // Written raw by the fault: the connection is gone, and no status was sent through the
        // HTTP server.
        Ok(Answered::Raw(unsent)) => return unsent,
        Ok(Answered::Response(response)) => response,
        Err(Panicked) => return panicked(&shared, uid),
    };
    shared.log.set_status(uid, response.status().as_u16());
    response
}

/// What became of a request.
enum Answered {
    /// The answer to send.
    Response(Response),
    /// A fault wrote to the connection itself and closed it. The response is never sent: the
    /// server finds the connection gone when it tries.
    Raw(Response),
}

/// Runs the fault's delay and hook, then the mock's handler or the fault's own answer.
async fn answer(plan: Option<Plan>, conn: Option<Conn>, request: Request, next: Next) -> Answered {
    let Some(Plan {
        delay,
        hook,
        headers,
        action,
    }) = plan
    else {
        return Answered::Response(next.run(request).await);
    };
    if let Some(delay) = delay {
        tokio::time::sleep(delay).await;
    }
    if let Some(hook) = hook {
        hook();
    }
    let mut response = match action {
        Action::PassThrough => next.run(request).await,
        Action::Respond { status, body } => (status, body).into_response(),
        Action::Raw(chunks) => return Answered::Raw(write_raw(conn, chunks).await),
    };
    for (name, value) in headers {
        response.headers_mut().append(name, value);
    }
    Answered::Response(response)
}

/// The answer to a request during which the mock's code panicked, recorded in the log.
fn panicked(shared: &Shared, uid: u64) -> Response {
    let status = StatusCode::INTERNAL_SERVER_ERROR;
    shared.log.set_status(uid, status.as_u16());
    (status, PANIC_BODY).into_response()
}

/// The future given to [`CatchPanic`] panicked.
struct Panicked;

/// Runs a future to its end, or to its first panic: a panic while the future is polled ends this
/// one with `Err` instead of unwinding into the task that polls it.
///
/// What the panicking code held is released by the unwinding as usual, and a mutex it had locked
/// is poisoned as usual; the future is not polled again.
struct CatchPanic<T>(Pin<Box<dyn Future<Output = T> + Send>>);

impl<T> CatchPanic<T> {
    fn new(future: impl Future<Output = T> + Send + 'static) -> Self {
        Self(Box::pin(future))
    }
}

impl<T> Future for CatchPanic<T> {
    type Output = Result<T, Panicked>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        match catch_unwind(AssertUnwindSafe(|| self.0.as_mut().poll(cx))) {
            Ok(Poll::Pending) => Poll::Pending,
            Ok(Poll::Ready(output)) => Poll::Ready(Ok(output)),
            Err(_) => Poll::Ready(Err(Panicked)),
        }
    }
}

/// Takes the connection from the HTTP server, writes `chunks` and closes it. The returned response
/// is never sent: the server finds the connection gone when it tries.
async fn write_raw(conn: Option<Conn>, chunks: Vec<(std::time::Duration, Bytes)>) -> Response {
    let Some(mut stream) = conn.and_then(|c| c.take()) else {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    };
    // A separate task, so the script runs to the end even if the server drops this future.
    let script = tokio::spawn(async move {
        for (pause, bytes) in chunks {
            if !pause.is_zero() {
                tokio::time::sleep(pause).await;
            }
            if stream.write_all(&bytes).await.is_err() {
                return;
            }
            let _ = stream.flush().await;
        }
        let _ = stream.shutdown().await;
    });
    let _ = script.await;
    StatusCode::INTERNAL_SERVER_ERROR.into_response()
}
