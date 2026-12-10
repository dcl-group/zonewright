//! The state shared by all clients of one process (design section 2.8).

use std::fmt;
use std::num::NonZeroUsize;
use std::sync::Arc;
use std::time::Duration;

use secrecy::SecretString;

use crate::error::Error;
use crate::locks::NameLocks;
use crate::redact::Detail;

/// Most characters of [`ContextOptions::user_agent_suffix`].
const USER_AGENT_SUFFIX_MAX: usize = 128;

/// State shared by all clients of one process: the HTTP client, the per-name locks and the
/// process-local memory of the providers that need one. Cheap to clone; clones share the state.
///
/// The application creates one `Context` per process and builds every client from it.
/// Per-name serialization of mutating operations holds between clients that share a `Context`,
/// and not between clients built from different ones.
#[derive(Clone)]
pub struct Context {
    inner: Arc<Inner>,
}

/// The shared state behind a [`Context`].
struct Inner {
    options: ContextOptions,
    /// Per-name locks of all mutating operations (design section 3.3).
    locks: NameLocks,
    /// The HTTP client of every HTTP provider client (design section 5.1).
    #[cfg(feature = "__http")]
    http: crate::http::Transport,
    /// Process-local memory of the acme-dns client (design section 11.3).
    #[cfg(feature = "acme_dns")]
    acme_dns: crate::providers::acme_dns::State,
    /// Zone locks and staged-change marks of the nic.ru client (design section 11.3).
    #[cfg(feature = "nicru")]
    nicru: crate::providers::nicru::State,
}

impl fmt::Debug for Context {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Context")
            .field("options", &self.inner.options)
            .field("locks", &self.inner.locks)
            .finish_non_exhaustive()
    }
}

impl Context {
    /// Builds the shared state. Fails with [`Error::Config`] when an option is invalid. In builds
    /// with an HTTP provider, the only ones that use them, that includes the trust settings: an
    /// entry of [`ContextOptions::extra_root_certificates`] that is not a DER-encoded
    /// certificate, [`TrustRoots::Platform`] without the `platform-verifier` feature, and
    /// [`TrustRoots::None`] with no root certificate added by the options.
    ///
    /// Builds no connection and needs no `tokio` runtime. No process-wide TLS crypto provider is
    /// installed or consulted.
    pub fn new(options: ContextOptions) -> Result<Context, Error> {
        options.validate()?;
        #[cfg(feature = "__http")]
        let http = crate::http::Transport::new(&options)?;
        Ok(Context {
            inner: Arc::new(Inner {
                options,
                locks: NameLocks::new(),
                #[cfg(feature = "__http")]
                http,
                #[cfg(feature = "acme_dns")]
                acme_dns: crate::providers::acme_dns::State::default(),
                #[cfg(feature = "nicru")]
                nicru: crate::providers::nicru::State::default(),
            }),
        })
    }

    /// The options the context was built with. Read by the HTTP transport's URL policy, the
    /// RFC 2136 client and every client's admission (`crate::admission`).
    #[cfg(any(feature = "__http", feature = "__provider"))]
    pub(crate) fn options(&self) -> &ContextOptions {
        &self.inner.options
    }

    /// The HTTP client, shared by every HTTP provider client of this context.
    #[cfg(feature = "__http")]
    pub(crate) fn http(&self) -> &crate::http::Transport {
        &self.inner.http
    }

    /// The per-name locks. A client passes them to the TXT value layer, or takes a lock itself
    /// for a record-level write.
    // Called by the clients only: unused when `__provider` is enabled without a provider.
    #[cfg(feature = "__provider")]
    #[cfg_attr(not(feature = "all-providers"), allow(dead_code))]
    pub(crate) fn locks(&self) -> &NameLocks {
        &self.inner.locks
    }

    /// The acme-dns client's memory.
    #[cfg(feature = "acme_dns")]
    pub(crate) fn acme_dns(&self) -> &crate::providers::acme_dns::State {
        &self.inner.acme_dns
    }

    /// The nic.ru client's zone locks and staged-change marks.
    #[cfg(feature = "nicru")]
    pub(crate) fn nicru(&self) -> &crate::providers::nicru::State {
        &self.inner.nicru
    }
}

/// Options of a [`Context`].
///
/// What an application adjusts is here: the two timeouts, the cap on the calls of one client that
/// run at a time, the trusted certificate authorities, the proxy and the user agent. Two things are
/// not adjustable, by decision (design section 13.3, `docs/design/13-decisions.md` in the
/// repository). The number of attempts of a request is a constant of the crate (three, counting the
/// first, and only for idempotent requests); an application with a deadline of its own bounds a
/// call by the timeouts here and by a [`StopSignal`](crate::StopSignal) with that deadline, given
/// to the call through [`Stoppable`](crate::Stoppable): a call under it returns within the bound
/// [`Provider::time_bound`](crate::Provider::time_bound) gives after the deadline, which follows
/// from these options, the client's pacing and the grace period. Dropping the call is the other way
/// (see [`Capabilities::cancel_safe`] before dropping one). And the TLS configuration is the
/// crate's own: no `rustls` configuration is accepted, the trust roots are chosen with
/// [`trust_roots`](ContextOptions::trust_roots) and the fields next to it, and protocol versions,
/// key-exchange groups and session resumption are not settings.
///
/// [`Capabilities::cancel_safe`]: crate::Capabilities::cancel_safe
///
/// The struct is `#[non_exhaustive]`, so code outside the crate cannot build it with a struct
/// expression, not even with `..ContextOptions::default()`. Start from the default value and
/// assign the fields that differ:
///
/// ```
/// use std::time::Duration;
///
/// use zonewright::{Context, ContextOptions};
///
/// # fn main() -> Result<(), zonewright::Error> {
/// let mut options = ContextOptions::default();
/// options.user_agent_suffix = Some("example-app/1.0".to_owned());
/// options.request_timeout = Duration::from_secs(20);
/// let ctx = Context::new(options)?;
/// # let _ = ctx;
/// # Ok(())
/// # }
/// ```
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct ContextOptions {
    /// Appended to the user agent: `zonewright/<version> <suffix>`. At most 128 characters,
    /// printable ASCII.
    pub user_agent_suffix: Option<String>,
    /// TCP and TLS connect timeout. Default 10 s.
    ///
    /// Any value above zero is accepted; zero is [`Error::Config`]. The crate sets no upper
    /// bound, so how long a connection attempt may take is the application's choice.
    pub connect_timeout: Duration,
    /// Limit for one HTTP request from start to the end of the body. Default 30 s.
    ///
    /// Any value above zero is accepted; zero is [`Error::Config`]. The crate sets no upper
    /// bound: how long one stalled request may take, and with it how long a write keeps the
    /// lock of its name, is the application's choice.
    pub request_timeout: Duration,
    /// The certificate authorities trusted for HTTPS, to provider endpoints and to an `https://`
    /// proxy. Default [`TrustRoots::Mozilla`].
    pub trust_roots: TrustRoots,
    /// Trust the Russian Trusted Root CA compiled into the crate, in addition to the set
    /// [`trust_roots`](ContextOptions::trust_roots) selects. Default false.
    ///
    /// The root certificate of the Ministry of Digital Development and Communications of the
    /// Russian Federation (subject `C=RU, O=The Ministry of Digital Development and
    /// Communications, CN=Russian Trusted Root CA`, SHA-256 fingerprint
    /// `D2:6D:2D:02:31:B7:C3:9F:92:CC:73:85:12:BA:54:10:35:19:E4:40:5D:68:B5:BD:70:3E:97:88:CA:8E:CF:31`,
    /// valid until 2032-02-27). Neither Mozilla's list nor a typical operating system's store has
    /// it.
    ///
    /// The crate does not enforce that date. With [`TrustRoots::Mozilla`] and [`TrustRoots::None`]
    /// the verifier keeps a trust anchor without its validity dates, so a build of this version
    /// keeps trusting the root after 2032-02-27; with [`TrustRoots::Platform`] the operating
    /// system decides. The certificates a server sends are checked for validity in every case. The
    /// root is replaced or removed only by a later release of the crate.
    ///
    /// Every additional authority can issue a certificate the context accepts for any host, the
    /// hosts of other providers included. An application that needs this root for some
    /// providers only builds two contexts.
    pub russian_trusted_root: bool,
    /// DER-encoded certificates trusted in addition to the set
    /// [`trust_roots`](ContextOptions::trust_roots) selects (and to the Russian root when
    /// [`russian_trusted_root`](ContextOptions::russian_trusted_root) is set). Default empty.
    ///
    /// Each certificate is used as a trust anchor as given: with [`TrustRoots::Mozilla`] and
    /// [`TrustRoots::None`] its own validity dates are not checked, so an expired certificate here
    /// stays trusted until the application removes it; with [`TrustRoots::Platform`] the
    /// operating system decides.
    pub extra_root_certificates: Vec<Vec<u8>>,
    /// Refuse to connect to anything but loopback addresses. For tests. Default false.
    ///
    /// With a [`proxy`](ContextOptions::proxy), the proxy must be a loopback IP literal as well;
    /// the policy for request URLs is unchanged.
    pub loopback_only: bool,
    /// The proxy, HTTP or SOCKS5 (with the `socks` feature), every HTTP provider request of the
    /// context goes through, except requests to its [exclusions](HttpProxy::exclusions). Default
    /// `None`: requests go directly to the provider.
    ///
    /// Only this setting configures a proxy. The environment (`HTTP_PROXY`, `HTTPS_PROXY`,
    /// `ALL_PROXY`, `NO_PROXY` and their lowercase forms) and the system proxy configuration are
    /// ignored, with and without it. See [`HttpProxy`] for what is supported and what the proxy
    /// can see.
    ///
    /// The RFC 2136 client (DNS over TCP) and the inspector (DNS over UDP and TCP) do not use it;
    /// they connect to their name servers directly.
    ///
    /// Checked by [`Context::new`] in builds with an HTTP provider, the only ones that use it.
    pub proxy: Option<HttpProxy>,
    /// The most calls of one client that run at a time. Default `None`: no cap, every call
    /// starts at once, as in 0.4.
    ///
    /// With `Some(n)`, every client built from the context admits at most `n` of its calls at a
    /// time; a call beyond them waits in a queue of its own client, in the order the calls were
    /// made, until a running call of that client returns or its future is dropped. The cap is
    /// per client: two clients of one context have independent admission queues, but can still
    /// wait on the same name or zone lock. A call holds its place from the start of its work to its
    /// return, everything inside included: its lock waits, its requests, the polling of a
    /// provider-side operation and, at nic.ru, the commit. A future that is never polled again
    /// while it runs (parked in a `select!`, left in an unpolled set) holds its place as it holds
    /// a lock. [`AnyProvider`](crate::AnyProvider) and [`Stoppable`](crate::Stoppable) take no
    /// place of their own; an implementation of [`Provider`](crate::Provider) outside the crate is
    /// not capped.
    ///
    /// The wait in the queue is a safe point of a stop: a call stopped there returns
    /// [`Error::Stopped`] at once, having sent nothing. It counts toward a deadline of the call
    /// ([`StopSignal::within`](crate::StopSignal::within)) and toward the `elapsed_ms` of the
    /// operation event.
    ///
    /// What the cap is for: the requests a stop does not cut (a settling section without a grace
    /// period, the create of a single-record replacement past it) wait at the client's request
    /// pacing and for a token behind the client's other calls, and only a cap bounds how many
    /// those are. [`Provider::time_bound`](crate::Provider::time_bound) gives the bound it yields
    /// for each operation; at a client that paces or exchanges tokens and settles, the bound
    /// after a stop is unbounded without a cap.
    ///
    /// At most `Semaphore::MAX_PERMITS` of `tokio` (`usize::MAX >> 3`); more is
    /// [`Error::Config`].
    pub max_concurrent_calls: Option<NonZeroUsize>,
}

impl Default for ContextOptions {
    fn default() -> ContextOptions {
        ContextOptions {
            user_agent_suffix: None,
            connect_timeout: Duration::from_secs(10),
            request_timeout: Duration::from_secs(30),
            trust_roots: TrustRoots::Mozilla,
            russian_trusted_root: false,
            extra_root_certificates: Vec::new(),
            loopback_only: false,
            proxy: None,
            max_concurrent_calls: None,
        }
    }
}

/// The certificate authorities a [`Context`] trusts for HTTPS, before
/// [`ContextOptions::russian_trusted_root`] and [`ContextOptions::extra_root_certificates`]
/// are added.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub enum TrustRoots {
    /// The root certificates of Mozilla's CA program, compiled into the crate. The operating
    /// system's trust store is not read.
    ///
    /// The set is the one of the `webpki-roots` release the crate is built with: it changes with
    /// a dependency update, not with the operating system. Certificate revocation is not
    /// checked.
    #[default]
    Mozilla,
    /// The operating system's trust store, through its certificate verifier. Needs the cargo
    /// feature `platform-verifier`; without it, building the `Context` fails with `Error::Config`
    /// (in a build with an HTTP provider, the only kind that uses the trust settings).
    ///
    /// The Russian root and the extra roots of the options are passed to the platform verifier
    /// as additional roots. Revocation is checked as far as the platform checks it. On a
    /// Unix-like system without CA certificates the context still builds, with a warning, and
    /// every HTTPS request fails with `Error::Config`.
    ///
    /// Not available on Android: `rustls-platform-verifier` has no constructor there that takes
    /// additional roots, and the crate does not compile for Android with the `platform-verifier`
    /// feature.
    Platform,
    /// No built-in set: only the roots the options add. Building the `Context` fails with
    /// `Error::Config` when they add none (in a build with an HTTP provider).
    None,
}

/// A proxy for the provider requests of a [`Context`] ([`ContextOptions::proxy`]): an HTTP proxy
/// or a SOCKS5 proxy.
///
/// Supported schemes of [`url`](HttpProxy::url): `http`, `https`, `socks5` and `socks5h`.
/// `socks5` and `socks5h` need the cargo feature `socks`. Without it such a URL is checked like
/// any other and then refused by [`Context::new`] with [`Error::Config`](crate::Error::Config),
/// whose text names the feature; this type and its constructors are the same in every build.
///
/// Through an HTTP proxy (`http://` or `https://`), a request to an `https://` provider endpoint
/// goes through a `CONNECT` tunnel (RFC 9110 section 9.3.6): the proxy sees the host and port of
/// the endpoint and nothing else; the TLS session with the provider runs inside the tunnel, and
/// the provider's certificate is verified exactly as without a proxy. A request to a plain-HTTP
/// loopback endpoint (tests) is forwarded in absolute form. With `https://`, the connection to
/// the proxy is verified with the context's trust anchors (the set of
/// [`ContextOptions::trust_roots`] and the roots the options add). With `http://`, the proxy
/// credentials travel to the proxy unencrypted; the provider traffic is still protected by TLS.
///
/// Through a SOCKS5 proxy (RFC 1928), every request, `https://` or plain HTTP, goes through a
/// SOCKS5 `CONNECT`; the TLS session with an `https://` provider runs inside it, verified as
/// without a proxy. With `socks5://` the client resolves the endpoint's host name itself and
/// sends the proxy only the IP address; with `socks5h://` it sends the host name and the proxy
/// resolves it. The connection to a SOCKS5 proxy is not encrypted: the proxy credentials travel
/// in clear text, as RFC 1929 defines them. Without a port, a SOCKS5 proxy is on 1080.
///
/// A request to a plain-HTTP loopback endpoint through a proxy that is not itself on a loopback
/// IP literal is refused, so that plain HTTP never leaves the host.
///
/// Through any proxy, an `https://` endpoint written as an IPv6 literal (`https://[2001:db8::1]`)
/// cannot be reached, and through a `socks5://` proxy neither can a plain-HTTP one: the HTTP
/// stack passes the bracketed address on as a name. Such a request fails with
/// [`Error::Transient`](crate::Error::Transient). Endpoints named by host names and IPv4
/// literals are not affected.
///
/// Every HTTP request of the context goes through the proxy, except requests to the hosts in
/// [`exclusions`](HttpProxy::exclusions), which go directly.
///
/// Refused with [`Error::Config`] by [`Context::new`]: a URL with user info (the credentials go in
/// [`username`](HttpProxy::username) and [`password`](HttpProxy::password)), another scheme
/// (`socks4` and `socks4a` included), a host that is neither an IP literal nor a name of
/// letters, digits, `.`, `-` and `_`, a path, query or fragment, an invalid exclusion, and, with
/// [`ContextOptions::loopback_only`], a host that is not a loopback IP literal. No error text
/// repeats the URL, a credential or an exclusion.
///
/// Credentials, when [`username`](HttpProxy::username) is set, are sent to an HTTP proxy as
/// `Proxy-Authorization: Basic` (RFC 7617), and to a SOCKS5 proxy with the username/password
/// method (RFC 1929), which needs both a username and a password, each not empty, together at
/// most 128 bytes. The SOCKS5 handshake shares one buffer between the credentials and the host
/// name a `socks5h://` proxy is asked for, so through such a proxy an endpoint's host name can be
/// at most 249 bytes less the length of username and password together (121 with 128 bytes of
/// credentials), or 252 bytes without credentials. A client whose endpoint is longer and is not
/// excluded fails to build with [`Error::Config`](crate::Error::Config) naming the setting. A
/// proxy that refuses them, or demands credentials that are not configured
/// (`407` from an HTTP proxy; a refused username and password or authentication method from a
/// SOCKS5 proxy), makes the request fail with [`Error::ProxyAuth`](crate::Error::ProxyAuth),
/// which is not retryable. A proxy that refuses to open a tunnel, or cannot be reached, gives
/// [`Error::Transient`](crate::Error::Transient). The password is removed from every error text
/// like a provider credential, and `Debug` shows neither credential.
#[derive(Clone)]
#[non_exhaustive]
pub struct HttpProxy {
    /// `http://host:port`, `https://host:port`, `socks5://host:port` or `socks5h://host:port`;
    /// without a port, 80, 443 or 1080.
    pub url: String,
    /// User name for proxy authentication: not empty, without `:` and control characters.
    pub username: Option<String>,
    /// Password for proxy authentication, without control characters. Requires
    /// [`username`](HttpProxy::username); required with it for a SOCKS5 proxy.
    pub password: Option<SecretString>,
    /// Hosts reached directly, bypassing the proxy. Default empty: every request goes through
    /// the proxy.
    ///
    /// Each entry is one of:
    ///
    /// - a host name, `api.example.com`: exactly that host, not the names below it. Labels of
    ///   ASCII letters, digits and `-`, the last one starting with a letter; no trailing dot;
    ///   letter case does not matter. An internationalized name is written in its A-label form
    ///   (`xn--…`).
    /// - `*.` and a host name, `*.example.com`: every name below `example.com`, not
    ///   `example.com` itself (list it as well if it should go directly too).
    /// - an IP address, `192.0.2.10` or `2001:db8::10` (IPv6 without brackets): exactly that
    ///   address.
    /// - a CIDR block, `10.0.0.0/8` or `fd00::/8`: every address in it. The host bits must be
    ///   zero and the prefix at least 1.
    ///
    /// Nothing else is accepted: no `*` alone, no leading dot, no port, no scheme, no spaces, no
    /// list in one string. An entry is compared with the host of the request URL as it is
    /// written there, for every port; a host name is never resolved to compare it with an
    /// address entry, so `127.0.0.0/8` does not cover `localhost`.
    pub exclusions: Vec<String>,
}

impl HttpProxy {
    /// A proxy without credentials and without exclusions.
    pub fn new(url: String) -> HttpProxy {
        HttpProxy {
            url,
            username: None,
            password: None,
            exclusions: Vec::new(),
        }
    }

    /// The same proxy with credentials.
    #[must_use]
    pub fn with_credentials(mut self, username: String, password: SecretString) -> HttpProxy {
        self.username = Some(username);
        self.password = Some(password);
        self
    }

    /// The same proxy with [`exclusions`](HttpProxy::exclusions), replacing any set before.
    #[must_use]
    pub fn with_exclusions(mut self, exclusions: Vec<String>) -> HttpProxy {
        self.exclusions = exclusions;
        self
    }
}

impl fmt::Debug for HttpProxy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // A URL with user info is refused by `Context::new`, but `Debug` may run before that:
        // a URL that could carry user info is not shown.
        let url = if self.url.contains('@') {
            "[withheld: the URL contains user info]"
        } else {
            self.url.as_str()
        };
        f.debug_struct("HttpProxy")
            .field("url", &url)
            .field("username", &self.username.as_ref().map(|_| "[set]"))
            .field("password", &self.password.as_ref().map(|_| "[set]"))
            .field("exclusions", &self.exclusions)
            .finish()
    }
}

impl ContextOptions {
    /// Checks what can be checked without the HTTP stack. The texts name the option, never its
    /// value.
    fn validate(&self) -> Result<(), Error> {
        if let Some(suffix) = &self.user_agent_suffix {
            let printable = suffix.bytes().all(|b| (0x20..=0x7e).contains(&b));
            if suffix.is_empty() || suffix.len() > USER_AGENT_SUFFIX_MAX || !printable {
                return Err(config(
                    "user_agent_suffix must be 1 to 128 printable ASCII characters",
                ));
            }
        }
        if self.connect_timeout.is_zero() {
            return Err(config("connect_timeout must be greater than zero"));
        }
        if self.request_timeout.is_zero() {
            return Err(config("request_timeout must be greater than zero"));
        }
        if self
            .max_concurrent_calls
            .is_some_and(|cap| cap.get() > tokio::sync::Semaphore::MAX_PERMITS)
        {
            return Err(config(
                "max_concurrent_calls must be at most usize::MAX >> 3",
            ));
        }
        Ok(())
    }
}

fn config(text: &'static str) -> Error {
    Error::Config {
        detail: Detail::constant(text),
        maybe_applied: false,
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::{Context, ContextOptions};
    use crate::error::ErrorKind;

    #[test]
    fn defaults() {
        let options = ContextOptions::default();
        assert_eq!(options.connect_timeout, Duration::from_secs(10));
        assert_eq!(options.request_timeout, Duration::from_secs(30));
        assert!(!options.loopback_only);
        assert_eq!(options.trust_roots, super::TrustRoots::Mozilla);
        assert!(!options.russian_trusted_root);
        assert_eq!(options.max_concurrent_calls, None);
        let ctx = Context::new(options).unwrap();
        assert_eq!(ctx.inner.locks.len(), 0);
        let _clone = ctx.clone();
    }

    #[test]
    fn invalid_options_are_config_errors_without_the_value() {
        for suffix in ["", "tab\there", "ü", &"a".repeat(129)] {
            let options = ContextOptions {
                user_agent_suffix: Some(suffix.to_owned()),
                ..ContextOptions::default()
            };
            let err = Context::new(options).unwrap_err();
            assert_eq!(err.kind(), ErrorKind::Config);
            if !suffix.is_empty() {
                assert!(!err.to_string().contains(suffix));
            }
        }
        let ok = ContextOptions {
            user_agent_suffix: Some("app/1.0 (+https://example.org)".to_owned()),
            ..ContextOptions::default()
        };
        assert!(Context::new(ok).is_ok());
        let zero = ContextOptions {
            request_timeout: Duration::ZERO,
            ..ContextOptions::default()
        };
        assert_eq!(Context::new(zero).unwrap_err().kind(), ErrorKind::Config);
        let huge = ContextOptions {
            max_concurrent_calls: std::num::NonZeroUsize::new(usize::MAX),
            ..ContextOptions::default()
        };
        assert_eq!(Context::new(huge).unwrap_err().kind(), ErrorKind::Config);
        let most = ContextOptions {
            max_concurrent_calls: std::num::NonZeroUsize::new(tokio::sync::Semaphore::MAX_PERMITS),
            ..ContextOptions::default()
        };
        assert!(Context::new(most).is_ok());
    }

    #[test]
    fn context_is_send_sync() {
        fn assert_traits<T: Send + Sync + Clone + 'static>() {}
        assert_traits::<Context>();
    }
}
