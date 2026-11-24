//! The HTTP server under every provider mock: [`MockServer`] and the middleware in front of its
//! routes, which keeps the request log, applies the injected faults and catches a panic of the
//! mock's own code.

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

use crate::conn::{Conn, MockListener};
use crate::fault::{Action, Faults, Plan};
use crate::log::{LoggedRequest, RequestLog};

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
///
/// [`Fault::run`]: crate::Fault::run
/// [`Fault::when`]: crate::Fault::when
/// [`Fault::drop_connection`]: crate::Fault::drop_connection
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
///
/// [`Fault::drop_connection`]: crate::Fault::drop_connection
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
