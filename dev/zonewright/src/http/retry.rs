//! Sending a request: attempts, retries, rate limits, the status mapping, the size cap and the
//! `tracing` event of every attempt (design sections 5.3, 5.4 and 5.6).
//!
//! - At most [`MAX_ATTEMPTS`] attempts per request, counting the first.
//! - An idempotent request is retried after a connection or timeout error and after a 5xx
//!   answer. Back-off before attempt `n + 1` is `500 ms × n` plus a random 0–25 %. A 503 answer
//!   can state in `Retry-After` how long the service is unavailable (RFC 9110 section 10.2.3):
//!   the transport then waits for that time when it is longer than the back-off and at most
//!   [`MAX_INLINE_WAIT`], and does not repeat the request at all when it is longer than that.
//! - A request that is not idempotent is sent once; whatever goes wrong becomes the error.
//! - 429, and any answer the client's rate-limit classifier marks (`HttpBuilder::rate_limit`):
//!   the wait comes from `Retry-After` (seconds or an HTTP date), a header the client declares
//!   as a Unix time (`HttpBuilder::rate_reset_unix`), or `RateLimit-Reset`. An
//!   idempotent request with attempts left sleeps for a wait of at most [`MAX_INLINE_WAIT`] and
//!   retries, or uses the back-off when no wait is given; otherwise `Error::RateLimited`. An
//!   answer the client's classifier `HttpBuilder::not_rate_limit` marks is none of this: it is a
//!   permanent refusal and goes back to the client.
//! - 401 to a request made with a token from a [`TokenSource`]: the token's generation is
//!   invalidated. An idempotent request with attempts left gets a new token and is repeated once;
//!   the repeat counts toward the attempts, and a 401 for a token fetched during the call is
//!   `Error::Auth`. Otherwise `Error::Transient`: the caller's repeat of the operation obtains a
//!   new token.
//! - 401 otherwise `Auth`, 403 `Forbidden`, 3xx `Rejected` (redirects are not followed), 5xx
//!   `Transient`; every other status goes back to the client.
//! - An answer whose body is over [`BODY_LIMIT`] has no body to read, and its status still says
//!   what it is: a 5xx answer and a 429 are handled as above, repeats and waits included, with
//!   the limit as the detail of a final `Transient`. Any other such answer is `Error::Protocol`,
//!   and so is one with a status the request keeps, since the client asked for the answer.
//! - Refusals by the URL policy at send time (`loopback_only`, no CA certificates, a plain-HTTP
//!   URL with a proxy that is not on loopback) are never retried and contact nothing.
//! - With the context's proxy, for a request that goes through it (its host is not excluded):
//!   a refusal of the proxy credentials is `Error::ProxyAuth` and never retried. That is a `407`
//!   from an HTTP proxy to `CONNECT` or as the answer to a forwarded plain-HTTP request, and a
//!   SOCKS5 proxy's refusal of the username and password or of every offered authentication
//!   method. A `407` that arrives through a tunnel comes from the provider and is handled like
//!   any other status. Any other failure to reach the provider through the proxy is a
//!   connection failure like any other (`Transient`, retried for an idempotent request).
//! - A request with a finisher (`Request::finish_with`) is completed for every attempt, right
//!   before it is sent, from exactly what that attempt sends.
//! - [`Http::try_send`] reports with the error whether the request certainly never reached the
//!   provider ([`SendError::certainly_unsent`]).
//! - Under a [`StopSignal`](crate::StopSignal) (design section 3.9): the check before every
//!   attempt, the wait for a token, the pacing wait and every wait before a repeat are safe
//!   points, and an attempt of a request that only reads is abandoned in flight when the stop
//!   fires. An attempt of a request that changes the provider's state is never abandoned. A
//!   stop is `Error::Stopped`, with `maybe_applied` as for any error of the request.
//! - A request that changes the provider's state ([`Request::changes_state`]) is reported to the
//!   call it belongs to (`crate::applied::note`) as soon as an attempt may have been applied: it
//!   may have been written, and the provider did not answer it with a 4xx status, which is a
//!   refusal. Every error the transport returns for such a request then has `maybe_applied`
//!   set, whatever its kind: the refusal of a repeat does not undo what the attempt before it
//!   may have done, and a redirect in answer to a write can be the redirect to its result. For
//!   a request that only reads, or one that was certainly not sent or only refused, it is not
//!   set.
//!
//! One `DEBUG` event per attempt, target `zonewright::http`, with the fields `provider`,
//! `method`, `path` (no query string), `status` (absent when there was no answer), `attempt`
//! and `elapsed_ms`. Nothing else: no header, no body, no query, no detail text.

use std::future::Future;
use std::time::Duration;

use bytes::Bytes;
use reqwest::header::{ACCEPT, CONTENT_TYPE, HeaderMap, HeaderName, HeaderValue, RETRY_AFTER};
use secrecy::ExposeSecret;
use tokio::time::Instant;
use zeroize::Zeroizing;

use crate::error::Error;
use crate::redact::Detail;
use crate::stop;

use super::Http;
use super::proxy::ProxyKind;
use super::request::{
    AuthMode, BODY_LIMIT, BODY_TOO_LARGE, Outgoing, Request, Response, TokenAuth,
};
use super::tls::NO_CA_CERTIFICATES;
use super::token::{Lease, Token, TokenSource};
use super::url::is_loopback_literal;

/// Most attempts per request, counting the first.
pub(crate) const MAX_ATTEMPTS: u32 = 3;

/// Longest rate-limit wait the transport sleeps through itself; a longer one is returned as
/// `Error::RateLimited`.
pub(crate) const MAX_INLINE_WAIT: Duration = Duration::from_secs(30);

/// Longest wait reported in `Error::RateLimited`: a provider's header could state any number,
/// and a caller adding it to an `Instant` must not overflow.
pub(crate) const MAX_REPORTED_WAIT: Duration = Duration::from_secs(24 * 60 * 60);

/// `Target` of the transport's `tracing` events.
const TARGET: &str = "zonewright::http";

/// A cached-token credential for one call.
struct TokenUse<'a, F> {
    source: &'a TokenSource,
    auth: &'a TokenAuth,
    fetch: &'a F,
}

/// The fetch type of a call without a token; never called.
type NoFetch = fn() -> std::future::Ready<Result<Token, Error>>;

/// The error of [`Http::try_send`]: the operation's error, and whether the request certainly
/// never reached the provider.
#[derive(Debug)]
pub(crate) struct SendError {
    error: Error,
    unsent: bool,
}

impl SendError {
    /// An error a client met before it handed the request to the transport (building the URL
    /// or the body): nothing was sent.
    pub(crate) fn before_send(error: Error) -> SendError {
        SendError {
            error,
            unsent: true,
        }
    }

    /// An error a client made of an answer the transport passed on: the request was sent.
    pub(crate) fn answered(error: Error) -> SendError {
        SendError {
            error,
            unsent: false,
        }
    }

    /// The operation's error, the same [`Http::send`] returns.
    pub(crate) fn error(&self) -> &Error {
        &self.error
    }

    /// The operation's error.
    pub(crate) fn into_error(self) -> Error {
        self.error
    }

    /// True only when it is certain that no byte of the request reached the provider in any
    /// attempt: the request was refused by a check before any connection (the URL policy, a
    /// header value it cannot carry, a token that could not be obtained, a finisher that
    /// failed), or every attempt failed while its connection was being established (TCP
    /// connect or TLS handshake, before the request is written). False whenever that is not
    /// certain: a timeout or a broken connection after the connection was established, any
    /// answer, a refused certificate (in TLS 1.3 the server can refuse the client certificate
    /// after the client has started to send).
    pub(crate) fn certainly_unsent(&self) -> bool {
        self.unsent
    }
}

impl From<SendError> for Error {
    fn from(e: SendError) -> Error {
        e.error
    }
}

/// Why an attempt produced no usable answer.
enum Failure {
    /// No answer, or an answer cut off: connection refused or broken, timeout. Retryable for
    /// an idempotent request. The text is a constant; the status is that of an answer whose
    /// body was cut off. `unsent` is true only for a failure to establish the connection.
    Network {
        text: &'static str,
        status: Option<u16>,
        unsent: bool,
    },
    /// The answer's body is over [`BODY_LIMIT`]. The headers are kept for the wait a
    /// rate-limit or 503 answer states.
    TooLarge {
        status: u16,
        headers: Box<HeaderMap>,
    },
    /// The request could not be built (a header value the client set is unusable).
    Build,
    /// The request's finisher failed; nothing was sent.
    Finish(Error),
    /// TLS certificate verification failed, on either side. Repeating it gives the same answer.
    Certificate,
    /// The proxy refused the proxy credentials while the connection was being established
    /// (`407` to `CONNECT`, or a SOCKS5 authentication refusal). Nothing was sent to the
    /// provider, and repeating it gives the same answer.
    ProxyCredentials,
}

impl Failure {
    fn from_reqwest(e: &reqwest::Error, status: Option<u16>, route: Option<ProxyKind>) -> Failure {
        // Only the classification of a `reqwest` error is used, never its text: it can contain
        // the URL with its query string.
        //
        // `is_connect` is true only for an error of the connector (TCP connect, TLS handshake,
        // a connect timeout), which runs before the request is written; a request on a reused
        // connection does not go through the connector. A certificate failure is classified
        // first and never counts as unsent. With a proxy, the connector also runs the `CONNECT`
        // exchange (and, for an `https://` proxy, the TLS handshake with it) or the SOCKS5
        // handshake before the TLS handshake with the provider, all before the request is
        // written; a refused `CONNECT` or SOCKS5 handshake is a connector error and so certainly
        // unsent. A forwarded plain-HTTP request is written to the proxy once the connection to
        // it stands; whatever fails after that is not a connector error.
        let unsent = status.is_none() && e.is_connect();
        let proxied = route.is_some();
        let network = |text: &'static str| Failure::Network {
            text,
            status,
            unsent,
        };
        if e.is_builder() {
            Failure::Build
        } else if certificate_failure(e) {
            Failure::Certificate
        } else if let Some(kind) = route
            && unsent
            && super::proxy::refused_credentials(e, kind)
        {
            Failure::ProxyCredentials
        } else if e.is_timeout() {
            network("the request to the provider timed out")
        } else if e.is_connect() && proxied {
            network("could not connect to the provider through the proxy")
        } else if e.is_connect() {
            network("could not connect to the provider")
        } else if e.is_body() || e.is_decode() {
            network("the connection broke while the provider's answer was read")
        } else {
            network("the request to the provider failed")
        }
    }

    /// True when the attempt certainly wrote nothing of the request.
    fn unsent(&self) -> bool {
        match self {
            Failure::Network { unsent, .. } => *unsent,
            Failure::Build | Failure::Finish(_) | Failure::ProxyCredentials => true,
            Failure::TooLarge { .. } | Failure::Certificate => false,
        }
    }
}

/// True when the provider may have carried out the request of this attempt: the request may
/// have been written, and no answer says it was refused.
///
/// - An answer of the 4xx class is the provider's refusal of the request (RFC 9110 section
///   15.5), also when its body is over the limit or was cut off. Any other answer leaves it
///   open: a 2xx was carried out as far as the transport can tell, a 5xx may be the failure of
///   a request that was partly or wholly carried out, and a 3xx to a write can be the redirect
///   to its result.
/// - No answer: unless the connection was never established.
/// - A refused certificate, the server's or the client's, ends the TLS handshake, so the
///   server never acted on the request even where the client had started to send it. A request
///   that could not be built or finished, or that the proxy refused, was not sent.
fn may_have_been_applied(result: &Result<Response, Failure>) -> bool {
    let refused = |status: u16| (400..500).contains(&status);
    match result {
        Ok(response) => !refused(response.status),
        Err(Failure::TooLarge { status, .. }) => !refused(*status),
        Err(Failure::Network {
            status: Some(status),
            ..
        }) => !refused(*status),
        Err(Failure::Network {
            status: None,
            unsent,
            ..
        }) => !unsent,
        Err(
            Failure::Certificate | Failure::Build | Failure::Finish(_) | Failure::ProxyCredentials,
        ) => false,
    }
}

/// True when the source chain of `e` holds a `rustls` certificate failure: the server's
/// certificate was refused, or the server refused the client certificate. Only the types are
/// inspected, never a message.
fn certificate_failure(e: &reqwest::Error) -> bool {
    use rustls::AlertDescription as Alert;
    let is_certificate = |tls: &rustls::Error| match tls {
        rustls::Error::InvalidCertificate(_) | rustls::Error::NoCertificatesPresented => true,
        rustls::Error::General(text) => text == super::tls::NO_CA_CERTIFICATES,
        rustls::Error::AlertReceived(alert) => matches!(
            alert,
            Alert::BadCertificate
                | Alert::UnsupportedCertificate
                | Alert::CertificateRevoked
                | Alert::CertificateExpired
                | Alert::CertificateUnknown
                | Alert::UnknownCA
                | Alert::CertificateRequired
                | Alert::AccessDenied
        ),
        _ => false,
    };
    let mut next: Option<&(dyn std::error::Error + 'static)> = Some(e);
    let mut depth = 0;
    while let Some(current) = next {
        depth += 1;
        if depth > 32 {
            return false;
        }
        if let Some(tls) = current.downcast_ref::<rustls::Error>() {
            return is_certificate(tls);
        }
        // An I/O error hides the error it wraps from `source()`; follow it with `get_ref`.
        // `tokio-rustls` wraps the `rustls` error in an I/O error, and the connector wraps
        // that in another.
        next = match current.downcast_ref::<std::io::Error>() {
            Some(io) => io
                .get_ref()
                .map(|inner| inner as &(dyn std::error::Error + 'static)),
            None => current.source(),
        };
    }
    false
}

impl Http {
    /// Sends `request` with the client's static credential (if any) under the rules of the
    /// module documentation.
    pub(crate) async fn send(&self, request: &Request) -> Result<Response, Error> {
        self.try_send(request).await.map_err(SendError::into_error)
    }

    /// [`Http::send`], with the error saying whether the request certainly never reached the
    /// provider. For a client that must tell a write that was refused from one whose outcome is
    /// unknown.
    pub(crate) async fn try_send(&self, request: &Request) -> Result<Response, SendError> {
        let mut sent = false;
        self.run::<NoFetch, _>(request, None, &mut sent)
            .await
            .map_err(|error| SendError {
                error,
                unsent: !sent,
            })
    }

    /// Sends `request` with a token from `tokens`, sent as `auth` says. `fetch` obtains a new
    /// token when there is none or it is due; it runs inside this call's future (see
    /// [`TokenSource`]). Every token used is registered with the scrubber.
    pub(crate) async fn send_with_token<F, Fut>(
        &self,
        request: &Request,
        tokens: &TokenSource,
        auth: &TokenAuth,
        fetch: F,
    ) -> Result<Response, Error>
    where
        F: Fn() -> Fut,
        Fut: Future<Output = Result<Token, Error>>,
    {
        let token = TokenUse {
            source: tokens,
            auth,
            fetch: &fetch,
        };
        let mut sent = false;
        self.run(request, Some(token), &mut sent).await
    }

    /// The attempts of one request. `sent` becomes true as soon as an attempt may have written
    /// any of the request.
    async fn run<F, Fut>(
        &self,
        request: &Request,
        token: Option<TokenUse<'_, F>>,
        sent: &mut bool,
    ) -> Result<Response, Error>
    where
        F: Fn() -> Fut,
        Fut: Future<Output = Result<Token, Error>>,
    {
        self.preflight(request, token.is_some())?;
        let mut lease: Option<Lease> = None;
        let mut refreshed = false;
        let mut attempt: u32 = 0;
        // True once an attempt of a request that changes the provider's state may have been
        // applied.
        let mut applied = false;
        loop {
            attempt += 1;
            // A safe point before every attempt (design section 3.9, rules 3 and 6): outside a
            // settling section a fired stop ends the request here, certainly unsent when no
            // attempt went before; inside one, a grace period that has passed does.
            stop::before_request().map_err(|e| e.with_maybe_applied(applied))?;
            let token_header = match &token {
                Some(token) => {
                    // An error here ends a request whose earlier attempt may have been applied
                    // (a token rejected after a 5xx or a timeout): it says so, as every other
                    // error of the request does.
                    let with_applied = |error: Error| {
                        let known = error.maybe_applied();
                        error.with_maybe_applied(known || applied)
                    };
                    let current = match lease.take() {
                        Some(current) => current,
                        // The wait a token endpoint states is not the status request's.
                        // Pinned here, so that the wait holds the exchange once
                        // (`tests/future_size.rs`).
                        None => {
                            let lease = std::pin::pin!(super::poll::beside_the_look(|| {
                                token.source.get(|| (token.fetch)())
                            }));
                            stop::interruptible(stop::at::TOKEN, lease)
                                .await
                                .map_err(with_applied)?
                                .map_err(with_applied)?
                        }
                    };
                    // A comparison when the token is already the slot's current one.
                    self.scrubber
                        .remember(token.source.secret_slot(), current.token.expose_secret());
                    let header = token
                        .auth
                        .header(current.token.expose_secret())
                        .map_err(with_applied)?;
                    lease = Some(current);
                    Some(header)
                }
                None => None,
            };

            if let Some(gate) = &self.gate {
                gate.wait()
                    .await
                    .map_err(|e| e.with_maybe_applied(applied))?;
            }
            let started = Instant::now();
            // A request that changes the provider's state is never abandoned in flight (design
            // section 3.9, rule 1); one that only reads is, outside a settling section, when the
            // stop fires. The abandoned attempt has its event, without a status.
            let mut result = if !request.changes_state() && stop::cuts_reads() {
                let read = std::pin::pin!(self.attempt(request, token_header));
                match stop::interruptible(stop::at::READ, read).await {
                    Ok(result) => result,
                    Err(stopped) => {
                        *sent = true;
                        self.trace(request, None, attempt, started.elapsed());
                        return Err(stopped.with_maybe_applied(applied));
                    }
                }
            } else {
                self.attempt(request, token_header).await
            };
            if !matches!(&result, Err(failure) if failure.unsent()) {
                *sent = true;
            }
            if !applied && request.changes_state() && may_have_been_applied(&result) {
                applied = true;
                crate::applied::note();
            }
            if let Ok(response) = &mut result {
                response.token_generation = lease.as_ref().map(|used| used.generation);
            }
            let status = match &result {
                Ok(response) => Some(response.status),
                Err(Failure::TooLarge { status, .. }) => Some(*status),
                Err(Failure::Network { status, .. }) => *status,
                Err(
                    Failure::Certificate
                    | Failure::Build
                    | Failure::Finish(_)
                    | Failure::ProxyCredentials,
                ) => None,
            };
            self.trace(request, status, attempt, started.elapsed());
            let retry_left = request.idempotent && attempt < MAX_ATTEMPTS;

            let response = match result {
                Ok(response) => response,
                Err(Failure::TooLarge { status, headers }) => {
                    // A rejected token is discarded even when the answer cannot be read.
                    if status == 401
                        && let (Some(token), Some(used)) = (&token, lease.take())
                    {
                        token
                            .source
                            .invalidate(used.generation)
                            .await
                            .map_err(|e| e.with_maybe_applied(applied))?;
                    }
                    // The status says what the answer is although its body cannot be read. A
                    // status the request keeps is the client's to read, which it cannot; the
                    // client's own rate-limit classifiers need the body and are not asked.
                    let kept = request.keep.contains(&status);
                    match status {
                        429 if !kept => {
                            let wait =
                                self.rate_limit_wait(&headers, retry_left, attempt, applied)?;
                            stop::pause(stop::at::REPEAT, wait)
                                .await
                                .map_err(|e| e.with_maybe_applied(applied))?;
                            continue;
                        }
                        500..=599 if !kept => {
                            if let Some(wait) =
                                server_error_wait(status, &headers, retry_left, attempt)
                            {
                                stop::pause(stop::at::REPEAT, wait)
                                    .await
                                    .map_err(|e| e.with_maybe_applied(applied))?;
                                continue;
                            }
                            return Err(Error::Transient {
                                detail: self
                                    .scrubber
                                    .detail(&format!("status {status}: {BODY_TOO_LARGE}")),
                                maybe_applied: applied,
                            });
                        }
                        _ => {
                            return Err(Error::Protocol {
                                detail: Detail::constant(BODY_TOO_LARGE),
                                maybe_applied: applied,
                            });
                        }
                    }
                }
                Err(Failure::Certificate)
                    if self
                        .route(&request.url)
                        .is_some_and(|kind| kind == ProxyKind::Http)
                        && self
                            .transport
                            .shared
                            .proxy
                            .as_ref()
                            .is_some_and(|p| p.is_tls()) =>
                {
                    return Err(config(
                        "the TLS certificate of the provider or of the proxy, or the client certificate, was not accepted",
                    )
                    .with_maybe_applied(applied));
                }
                Err(Failure::Certificate) => {
                    return Err(Error::Config {
                        detail: Detail::constant(
                            "the provider's TLS certificate, or the client certificate, was not accepted",
                        ),
                        maybe_applied: applied,
                    });
                }
                Err(Failure::ProxyCredentials) => {
                    return Err(Error::ProxyAuth {
                        maybe_applied: applied,
                    });
                }
                Err(Failure::Build) => {
                    return Err(Error::InvalidInput {
                        detail: Detail::constant("the HTTP request could not be built"),
                        code: None,
                        maybe_applied: applied,
                    });
                }
                Err(Failure::Finish(error)) => {
                    let known = error.maybe_applied();
                    return Err(error.with_maybe_applied(known || applied));
                }
                Err(Failure::Network { text, .. }) => {
                    if retry_left {
                        stop::pause(stop::at::REPEAT, backoff(attempt))
                            .await
                            .map_err(|e| e.with_maybe_applied(applied))?;
                        continue;
                    }
                    return Err(Error::Transient {
                        detail: Detail::constant(text),
                        maybe_applied: applied,
                    });
                }
            };

            let status = response.status;
            // A forwarding proxy answers a forwarded request itself when it refuses the proxy
            // credentials. Checked before the kept statuses: for a forwarded request, a 407 is
            // never the provider's answer to give to the client. Only a plain-HTTP request
            // through an HTTP proxy is forwarded; an `https://` request runs in a tunnel and a
            // SOCKS5 proxy relays bytes, so their 407 comes from the provider.
            if status == 407
                && request.url.scheme() == "http"
                && self.route(&request.url) == Some(ProxyKind::Http)
            {
                return Err(Error::ProxyAuth {
                    maybe_applied: applied,
                });
            }
            if request.keep.contains(&status) {
                return Ok(response);
            }
            let rate_limited = (status == 429
                || self.rate_limit.is_some_and(|classify| classify(&response)))
                && !self
                    .not_rate_limit
                    .is_some_and(|classify| classify(&response));
            if rate_limited {
                let wait = self.rate_limit_wait(&response.headers, retry_left, attempt, applied)?;
                stop::pause(stop::at::REPEAT, wait)
                    .await
                    .map_err(|e| e.with_maybe_applied(applied))?;
                continue;
            }
            match status {
                300..=399 => {
                    return Err(Error::Rejected {
                        reason: None,
                        status: Some(status),
                        detail: Detail::constant(
                            "the provider answered with a redirect, which is not followed",
                        ),
                        code: None,
                        maybe_applied: applied,
                    });
                }
                401 => {
                    let (Some(token), Some(used)) = (&token, lease.take()) else {
                        return Err(Error::Auth {
                            detail: self.body_detail(&response),
                            maybe_applied: applied,
                        });
                    };
                    token
                        .source
                        .invalidate(used.generation)
                        .await
                        .map_err(|e| e.with_maybe_applied(applied))?;
                    if used.fresh || refreshed {
                        return Err(Error::Auth {
                            detail: self.body_detail(&response),
                            maybe_applied: applied,
                        });
                    }
                    if !retry_left {
                        // This answer is a refusal; an earlier attempt of the same request
                        // may still have been applied.
                        return Err(Error::Transient {
                            detail: Detail::constant(
                                "the provider rejected the cached token; repeating the operation obtains a new one",
                            ),
                            maybe_applied: applied,
                        });
                    }
                    refreshed = true;
                }
                403 => {
                    return Err(Error::Forbidden {
                        detail: self.body_detail(&response),
                        maybe_applied: applied,
                    });
                }
                500..=599 => {
                    if let Some(wait) =
                        server_error_wait(status, &response.headers, retry_left, attempt)
                    {
                        stop::pause(stop::at::REPEAT, wait)
                            .await
                            .map_err(|e| e.with_maybe_applied(applied))?;
                        continue;
                    }
                    let message = self.body_detail(&response);
                    return Err(Error::Transient {
                        detail: self.scrubber.detail(&format!("status {status}: {message}")),
                        maybe_applied: applied,
                    });
                }
                _ => return Ok(response),
            }
        }
    }

    /// How long to sleep before the next attempt after a rate-limit answer with `headers`, or
    /// `Error::RateLimited` when the request is not repeated: it is not idempotent, no attempt
    /// is left, or the answer asks for a longer wait than [`MAX_INLINE_WAIT`]. `applied` says
    /// whether an earlier attempt of the request may have been applied, which the error
    /// carries: the answer itself is a refusal.
    fn rate_limit_wait(
        &self,
        headers: &HeaderMap,
        retry_left: bool,
        attempt: u32,
        applied: bool,
    ) -> Result<Duration, Error> {
        let wait = rate_wait(headers, self.rate_reset_unix, jiff::Timestamp::now())
            .map(|wait| wait.min(MAX_REPORTED_WAIT));
        match wait {
            // A zero or past wait still backs off, so that a provider answering
            // `Retry-After: 0` does not get three requests in a few milliseconds.
            Some(wait) if retry_left && wait <= MAX_INLINE_WAIT => Ok(wait.max(backoff(attempt))),
            None if retry_left => Ok(backoff(attempt)),
            _ => Err(Error::RateLimited {
                retry_after: wait,
                code: None,
                maybe_applied: applied,
            }),
        }
    }

    /// Checks made before any connection: the URL policy (https, or http on a loopback literal),
    /// `loopback_only`, a plain-HTTP URL with a proxy that is not on loopback, and the absence of
    /// CA certificates for an https URL or proxy. None is retried.
    fn preflight(&self, request: &Request, with_token: bool) -> Result<(), Error> {
        let url = &request.url;
        let loopback = is_loopback_literal(url);
        let allowed = match url.scheme() {
            "https" => true,
            "http" => loopback,
            _ => false,
        };
        if !allowed {
            return Err(config(
                "the request URL must use https; http is accepted only for a loopback IP literal",
            ));
        }
        if !url.username().is_empty() || url.password().is_some() || url.fragment().is_some() {
            return Err(config(
                "the request URL must not contain user info or a fragment",
            ));
        }
        if self.transport.shared.loopback_only && !loopback {
            return Err(config(
                "the request URL is not a loopback IP literal, and the context allows loopback addresses only",
            ));
        }
        // Plain HTTP is accepted only because it never leaves the host. Forwarded through a
        // proxy elsewhere, it would cross the network in clear text (and reach the proxy's own
        // loopback, not this host's).
        let proxy = self
            .transport
            .shared
            .proxy
            .as_ref()
            .filter(|p| p.route_for(url).is_some());
        if url.scheme() == "http" && proxy.is_some_and(|p| !p.is_loopback()) {
            return Err(config(
                "a plain-HTTP loopback URL cannot be reached through a proxy that is not on a loopback IP literal",
            ));
        }
        // Credentials go only to the client's own endpoints: its static header, a cached token,
        // its client certificate, and anything else once the client has declared endpoints.
        let credentialed = with_token
            || self.identity
            || (request.auth == AuthMode::Client && self.auth.is_some());
        if (credentialed || !self.origins.is_empty())
            && !self.origins.iter().any(|origin| origin.matches(url))
        {
            return Err(config(
                "the request URL is not on one of the endpoints the client was configured with",
            ));
        }
        let tls = url.scheme() == "https" || proxy.is_some_and(|p| p.is_tls());
        if tls && self.transport.shared.trust.no_ca_certificates() {
            return Err(config(NO_CA_CERTIFICATES));
        }
        Ok(())
    }

    /// One HTTP exchange: build the request, send it, read the answer under the size cap.
    async fn attempt(
        &self,
        request: &Request,
        token: Option<(HeaderName, HeaderValue)>,
    ) -> Result<Response, Failure> {
        let mut outgoing = reqwest::Request::new(request.method.clone(), request.url.clone());
        let headers = outgoing.headers_mut();
        let accept = HeaderValue::from_str(request.accept).map_err(|_| Failure::Build)?;
        headers.insert(ACCEPT, accept);
        if request.auth == AuthMode::Client
            && let Some((name, value)) = &self.auth
        {
            headers.insert(name.clone(), value.clone());
        }
        if let Some((name, value)) = token {
            headers.insert(name, value);
        }
        for (name, value) in &request.headers {
            headers.append(name.clone(), value.clone());
        }
        if let Some((content_type, body)) = &request.body {
            let content_type = HeaderValue::from_str(content_type).map_err(|_| Failure::Build)?;
            headers.insert(CONTENT_TYPE, content_type);
            *outgoing.body_mut() = Some(reqwest::Body::from(body.clone()));
        }
        // Last, so that what it computes covers exactly the method, URL and body of this
        // attempt. The headers it returns replace any of the same name.
        if let Some(finisher) = &request.finisher {
            let attempt = Outgoing {
                method: &request.method,
                url: &request.url,
                body: request.body.as_ref().map_or(&[], |(_, body)| body.as_ref()),
            };
            let added = finisher.finish(&attempt).map_err(Failure::Finish)?;
            let headers = outgoing.headers_mut();
            for (name, value) in added {
                headers.insert(name, value);
            }
        }
        let route = self.route(&request.url);
        let answer = self
            .transport
            .client
            .execute(outgoing)
            .await
            .map_err(|e| Failure::from_reqwest(&e, None, route))?;
        let status = answer.status().as_u16();
        let headers = answer.headers().clone();
        let body = read_body(answer, status, &headers).await?;
        // The input of a listing is bounded over all its pages (design section 5.4).
        super::pager::count(body.len());
        Ok(Response {
            status,
            headers,
            body,
            token_generation: None,
        })
    }

    /// The kind of proxy a request to `url` goes through, or `None` when it goes directly.
    fn route(&self, url: &reqwest::Url) -> Option<ProxyKind> {
        self.transport
            .shared
            .proxy
            .as_ref()
            .and_then(|proxy| proxy.route_for(url))
    }

    /// The `tracing` event of one attempt.
    fn trace(&self, request: &Request, status: Option<u16>, attempt: u32, elapsed: Duration) {
        let provider = self.provider.as_str();
        let method = request.method.as_str();
        let path = request.path();
        let elapsed_ms = u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX);
        match status {
            Some(status) => tracing::debug!(
                target: TARGET,
                provider,
                method,
                path,
                status,
                attempt,
                elapsed_ms,
                "provider request"
            ),
            None => tracing::debug!(
                target: TARGET,
                provider,
                method,
                path,
                attempt,
                elapsed_ms,
                "provider request"
            ),
        }
    }
}

/// Reads the body of `answer`, at most [`BODY_LIMIT`] bytes. A `Content-Length` over the limit
/// fails before anything is read; a body without one is read chunk by chunk and fails as soon
/// as the limit is passed.
async fn read_body(
    mut answer: reqwest::Response,
    status: u16,
    headers: &HeaderMap,
) -> Result<Bytes, Failure> {
    let too_large = || Failure::TooLarge {
        status,
        headers: Box::new(headers.clone()),
    };
    let limit = u64::try_from(BODY_LIMIT).unwrap_or(u64::MAX);
    let declared = answer.content_length();
    if declared.is_some_and(|len| len > limit) {
        return Err(too_large());
    }
    let capacity = declared.map_or(0, |len| usize::try_from(len).unwrap_or(0));
    // Answers can carry issued tokens. The buffer is wiped when the last reference drops; it is
    // allocated once when the length is declared, while a body without a declared length may
    // leave unwiped copies behind when the buffer grows.
    let mut body = Zeroizing::new(Vec::with_capacity(capacity));
    while let Some(chunk) = answer
        .chunk()
        .await
        .map_err(|e| Failure::from_reqwest(&e, Some(status), None))?
    {
        if body.len().saturating_add(chunk.len()) > BODY_LIMIT {
            return Err(too_large());
        }
        body.extend_from_slice(&chunk);
    }
    Ok(super::encode::wiped(body))
}

/// The step of the back-off: the wait before attempt `n + 1` is `n` times this, plus jitter.
const BACKOFF_STEP_MS: u64 = 500;

/// The back-off before attempt `attempt + 1`: `500 ms × attempt` plus a random 0–25 %.
pub(crate) fn backoff(attempt: u32) -> Duration {
    let base = BACKOFF_STEP_MS.saturating_mul(u64::from(attempt));
    Duration::from_millis(base.saturating_add(fastrand::u64(0..=base / 4)))
}

/// The longest back-off before attempt `attempt + 1`, jitter included: what the time bounds of
/// design section 3.7 count (`crate::bounds`).
#[cfg(test)]
pub(crate) fn backoff_bound(attempt: u32) -> Duration {
    let base = BACKOFF_STEP_MS.saturating_mul(u64::from(attempt));
    Duration::from_millis(base.saturating_add(base / 4))
}

/// How long to sleep before the next attempt after a 5xx answer with `status` and `headers`,
/// or `None` when the request is not repeated: it is not idempotent, no attempt is left, or a
/// 503 answer states in `Retry-After` a longer wait than [`MAX_INLINE_WAIT`], in which case
/// repeating it sooner would be what the provider asked not to do.
///
/// Only `Retry-After` is read, and only on a 503, the status RFC 9110 section 10.2.3 gives it
/// this meaning for; the rate-limit headers say nothing about an unavailable service. A wait
/// shorter than the back-off, zero and a date in the past included, still backs off.
///
/// When the request is not repeated, the wait a 503 answer stated is reported to the look at a
/// provider-side operation that is being made, if one is (`poll::unavailable_for`): the error
/// is `Error::Transient`, which carries no wait, and the poller must not look again sooner than
/// the provider asked.
fn server_error_wait(
    status: u16,
    headers: &HeaderMap,
    retry_left: bool,
    attempt: u32,
) -> Option<Duration> {
    let stated = if status == 503 {
        retry_after(headers, jiff::Timestamp::now())
    } else {
        None
    };
    let repeat_after = match stated {
        _ if !retry_left => None,
        Some(wait) if wait > MAX_INLINE_WAIT => None,
        Some(wait) => Some(wait.max(backoff(attempt))),
        None => Some(backoff(attempt)),
    };
    if repeat_after.is_none()
        && let Some(wait) = stated
    {
        super::poll::unavailable_for(wait);
    }
    repeat_after
}

/// Values of `RateLimit-Reset` above this are Unix times (Hetzner), below it delta-seconds
/// (the IETF RateLimit header draft).
const UNIX_TIME_THRESHOLD: u64 = 1_000_000_000;

/// The wait a rate-limit answer asks for, counted from `now`: `Retry-After` as delta-seconds or
/// an HTTP date, else the client's own header `reset_unix` as a Unix time
/// (`HttpBuilder::rate_reset_unix`), else `RateLimit-Reset` as delta-seconds or a Unix time. A
/// time in the past is a wait of zero. `None` when no usable header is present.
pub(crate) fn rate_wait(
    headers: &HeaderMap,
    reset_unix: Option<&str>,
    now: jiff::Timestamp,
) -> Option<Duration> {
    if let Some(wait) = retry_after(headers, now) {
        return Some(wait);
    }
    let header = |name: &str| header_text(headers, name);
    let at_unix = |value: u64| {
        jiff::Timestamp::from_second(i64::try_from(value).ok()?)
            .ok()
            .map(|at| until(at, now))
    };
    if let Some(value) = reset_unix
        .and_then(header)
        .and_then(|v| v.parse::<u64>().ok())
        .and_then(at_unix)
    {
        return Some(value);
    }
    let reset = header("ratelimit-reset")?.parse::<u64>().ok()?;
    if reset > UNIX_TIME_THRESHOLD {
        at_unix(reset)
    } else {
        Some(Duration::from_secs(reset))
    }
}

/// The wait `Retry-After` states, counted from `now`: delay-seconds, or an HTTP date, where a
/// date in the past is a wait of zero. `None` when the header is absent or unusable.
fn retry_after(headers: &HeaderMap, now: jiff::Timestamp) -> Option<Duration> {
    let value = header_text(headers, RETRY_AFTER.as_str())?;
    if value.bytes().all(|b| b.is_ascii_digit())
        && let Ok(seconds) = value.parse::<u64>()
    {
        return Some(Duration::from_secs(seconds));
    }
    // RFC 9110 section 10.2.3: delay-seconds or an HTTP-date; the IMF-fixdate form of an
    // HTTP-date is an RFC 2822 date with "GMT".
    jiff::fmt::rfc2822::DateTimeParser::new()
        .parse_timestamp(value)
        .ok()
        .map(|at| until(at, now))
}

/// The value of header `name` as trimmed text, if present and visible ASCII.
fn header_text<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers
        .get(name)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
}

/// The time from `now` until `at`, zero when it has passed.
fn until(at: jiff::Timestamp, now: jiff::Timestamp) -> Duration {
    Duration::try_from(at.duration_since(now)).unwrap_or_default()
}

fn config(text: &'static str) -> Error {
    Error::Config {
        detail: Detail::constant(text),
        maybe_applied: false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn headers(pairs: &[(&str, &str)]) -> HeaderMap {
        let mut map = HeaderMap::new();
        for (name, value) in pairs {
            map.insert(
                HeaderName::from_bytes(name.as_bytes()).unwrap(),
                HeaderValue::from_str(value).unwrap(),
            );
        }
        map
    }

    /// [`rate_wait`] for a client that declares no header of its own.
    fn rate_wait_of(headers: &HeaderMap, now: jiff::Timestamp) -> Option<Duration> {
        rate_wait(headers, None, now)
    }

    #[test]
    fn a_declared_reset_header_is_read_as_a_unix_time() {
        let now: jiff::Timestamp = "2026-11-06T08:49:00Z".parse().unwrap();
        let in_100 = (now.as_second() + 100).to_string();
        let past = (now.as_second() - 100).to_string();
        let declared = Some("x-ratelimit-reset");
        // Undeclared: the header means nothing, whatever it holds.
        assert_eq!(
            rate_wait(&headers(&[("x-ratelimit-reset", &in_100)]), None, now),
            None
        );
        assert_eq!(
            rate_wait(&headers(&[("x-ratelimit-reset", &in_100)]), declared, now),
            Some(Duration::from_secs(100))
        );
        assert_eq!(
            rate_wait(&headers(&[("x-ratelimit-reset", &past)]), declared, now),
            Some(Duration::ZERO)
        );
        // `Retry-After` comes first; `RateLimit-Reset` is the fallback for an unusable value.
        assert_eq!(
            rate_wait(
                &headers(&[("retry-after", "7"), ("x-ratelimit-reset", &in_100)]),
                declared,
                now
            ),
            Some(Duration::from_secs(7))
        );
        assert_eq!(
            rate_wait(
                &headers(&[("x-ratelimit-reset", "soon"), ("ratelimit-reset", "12")]),
                declared,
                now
            ),
            Some(Duration::from_secs(12))
        );
        assert_eq!(
            rate_wait(
                &headers(&[("x-ratelimit-reset", "99999999999999999999")]),
                declared,
                now
            ),
            None
        );
    }

    #[test]
    fn rate_wait_reads_seconds_dates_and_resets() {
        let now: jiff::Timestamp = "2026-11-06T08:49:00Z".parse().unwrap();
        assert_eq!(rate_wait_of(&headers(&[]), now), None);
        assert_eq!(
            rate_wait_of(&headers(&[("retry-after", " 7 ")]), now),
            Some(Duration::from_secs(7))
        );
        assert_eq!(
            rate_wait_of(
                &headers(&[("retry-after", "Fri, 06 Nov 2026 08:49:37 GMT")]),
                now
            ),
            Some(Duration::from_secs(37))
        );
        // A date in the past is no wait.
        assert_eq!(
            rate_wait_of(
                &headers(&[("retry-after", "Fri, 06 Nov 2026 08:48:00 GMT")]),
                now
            ),
            Some(Duration::ZERO)
        );
        // Unusable Retry-After: fall back to RateLimit-Reset.
        assert_eq!(
            rate_wait_of(
                &headers(&[("retry-after", "soon"), ("ratelimit-reset", "12")]),
                now
            ),
            Some(Duration::from_secs(12))
        );
        let reset = (now.as_second() + 100).to_string();
        assert_eq!(
            rate_wait_of(&headers(&[("ratelimit-reset", &reset)]), now),
            Some(Duration::from_secs(100))
        );
        assert_eq!(rate_wait_of(&headers(&[("retry-after", "-1")]), now), None);
        // The obsolete RFC 850 date form is not read; without a reset header there is no wait.
        assert_eq!(
            rate_wait_of(
                &headers(&[("retry-after", "Friday, 06-Nov-26 08:49:37 GMT")]),
                now
            ),
            None
        );
    }

    #[test]
    fn a_503_states_its_wait_in_retry_after() {
        let backs_off = |wait: Option<Duration>, attempt: u32| {
            let base = Duration::from_millis(500 * u64::from(attempt));
            wait.is_some_and(|wait| wait >= base && wait <= base + base / 4)
        };
        let after = |pairs: &[(&str, &str)]| headers(pairs);
        // A stated wait within the limit is the wait, when it is longer than the back-off.
        assert_eq!(
            server_error_wait(503, &after(&[("retry-after", "7")]), true, 1),
            Some(Duration::from_secs(7))
        );
        assert_eq!(
            server_error_wait(503, &after(&[("retry-after", "30")]), true, 2),
            Some(MAX_INLINE_WAIT)
        );
        // Zero and a date in the past still back off.
        for value in ["0", "Fri, 06 Nov 1998 08:49:37 GMT"] {
            let wait = server_error_wait(503, &after(&[("retry-after", value)]), true, 2);
            assert!(backs_off(wait, 2), "{value}: {wait:?}");
        }
        // Over the limit: no repeat.
        assert_eq!(
            server_error_wait(503, &after(&[("retry-after", "31")]), true, 1),
            None
        );
        // No header, an unusable one, or only a rate-limit header: the back-off.
        for pairs in [
            &[][..],
            &[("retry-after", "soon")],
            &[("ratelimit-reset", "20")],
            &[("x-ratelimit-reset", "20")],
        ] {
            let wait = server_error_wait(503, &after(pairs), true, 1);
            assert!(backs_off(wait, 1), "{pairs:?}: {wait:?}");
        }
        // Another 5xx status does not read the header at all.
        for status in [500, 502, 504] {
            let wait = server_error_wait(status, &after(&[("retry-after", "120")]), true, 1);
            assert!(backs_off(wait, 1), "{status}: {wait:?}");
        }
        // No attempt left, or a request that is not idempotent: no wait, whatever is stated.
        assert_eq!(
            server_error_wait(503, &after(&[("retry-after", "1")]), false, 1),
            None
        );
        assert_eq!(server_error_wait(500, &after(&[]), false, 1), None);
    }

    #[test]
    fn backoff_grows_with_jitter_of_a_quarter() {
        for attempt in 1..=2u32 {
            let base = Duration::from_millis(500 * u64::from(attempt));
            assert_eq!(backoff_bound(attempt), base + base / 4);
            for _ in 0..200 {
                let wait = backoff(attempt);
                assert!(wait >= base && wait <= backoff_bound(attempt), "{wait:?}");
            }
        }
    }
}
