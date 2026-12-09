# zonewright design: HTTP transport

Part of the [zonewright design](./README.md). Section numbers are those of the whole design.

## 5. HTTP transport

One private module serves every HTTP client. A client describes a request and how to read the
answer; connection handling, timeouts, retries, rate-limit handling, the size cap, redaction and
logging are not reimplemented per provider. (The earlier TXT-only implementation had one shared
helper used by three clients and nine hand-written variants of it.)

### 5.1 Client construction

`Context::new` builds one `reqwest::Client`:

- TLS: the crate builds its own `rustls::ClientConfig` with
  `ClientConfig::builder_with_provider(Arc::new(rustls::crypto::aws_lc_rs::default_provider()))`,
  safe default protocol versions, the certificate verifier of the context's trust anchors (below)
  and `alpn_protocols = ["http/1.1"]`, and passes it to `ClientBuilder::tls_backend_preconfigured`.
  Nothing is installed process-wide and no process-wide default is consulted (decision 3). With
  `reqwest`'s `rustls-no-provider` feature the ordinary builder path panics when no process-wide
  provider is installed; the preconfigured path does not reach that code.
- Two consequences of the preconfigured path, both read in the `reqwest` 0.13.5 source: `reqwest`
  sets ALPN only on configurations it builds itself, so the crate sets it; and
  `ClientBuilder::identity` is not applied to a preconfigured configuration, so a client that needs
  a TLS client certificate (reg.ru) gets a second `ClientConfig` built with `with_client_auth_cert`
  and its own `reqwest::Client` with otherwise identical options, through one private constructor in
  the transport.
- Trust anchors (decided by the maintainer on 2026-11-16, section 13.3): the set that
  `ContextOptions::trust_roots` selects, plus the Russian Trusted Root CA when
  `ContextOptions::russian_trusted_root` is set, plus `ContextOptions::extra_root_certificates`. The
  same anchors verify provider endpoints and an `https://` proxy.
  - `TrustRoots::Mozilla`, the default: the roots of Mozilla's CA program, compiled in from the
    crate `webpki-roots` (`TLS_SERVER_ROOTS`, trust anchors that need no parsing). The verifier is
    `rustls`'s WebPKI verifier, built with
    `WebPkiServerVerifier::builder_with_provider(Arc::new(root_store), provider)`: the crate's
    explicit provider, nothing process-wide. No file of the operating system is read and no platform
    API is called. Revocation is not checked (the builder's default: no CRLs given).
  - `TrustRoots::None`: the same verifier over the roots the options add only. With none, there is
    nothing to verify against, and `Context::new` fails with `Error::Config` ("trust_roots is None
    and no root certificate was given") rather than build a context whose every HTTPS request fails.
  - `TrustRoots::Platform`, with the cargo feature `platform-verifier`: the operating system's trust
    store through `rustls_platform_verifier::Verifier::new_with_extra_roots(extra_roots, provider)`,
    the Russian root and the extra roots passed as its extra roots; revocation as the platform
    checks it. On Unix-like systems without system CA certificates that verifier cannot be built.
    `Context::new` then logs one warning and installs a verifier that rejects every certificate with
    a clear message, instead of failing: plain-HTTP loopback endpoints (tests) keep working, and an
    HTTPS request fails with `Error::Config` whose detail says that no CA certificates are
    available. The condition is permanent for the process, so it is not reported as retryable.
    Without the feature, `TrustRoots::Platform` is `Error::Config` from `Context::new`, naming the
    feature. `TrustRoots` has its three variants in every build. Not available on Android:
    `rustls-platform-verifier` has no constructor there that takes additional roots, and the crate
    does not compile for Android with the `platform-verifier` feature.
  - The Russian Trusted Root CA is compiled in (`dev/zonewright/roots/`, read by the private module
    `http/roots.rs`); only the root, no intermediate certificate, because `rustls` makes every
    certificate in a root store a trust anchor of its own, and a server sends its intermediates
    itself. `roots/README.md` records the file's origin, fingerprints and how to replace it, and
    states that the file is the issuer's public trust anchor, included unmodified and not relicensed
    by the crate's license.
  - An invalid extra certificate is `Error::Config`, named by its position, whatever the set.
  - In a build without an HTTP provider the trust settings are not used and not checked, like the
    proxy setting.

  Reasons. Trust that does not depend on the machine: the same build trusts the same authorities
  everywhere, in a container without CA files as on a desktop. The system store becomes an explicit
  choice, behind a feature that pulls in its verifier. The Russian root is opt-in because every
  additional authority widens who can issue a certificate the context accepts for any provider's
  host, not only for the hosts that need it; an application that wants it for some providers only
  builds two contexts, one with it and one without. A caller-supplied `rustls::ClientConfig` is not
  accepted (section 13.3).

  Costs. A corporate intercepting proxy, or an internal authority known only to the system store,
  needs the feature and `TrustRoots::Platform`, or its root in `extra_root_certificates`. Mozilla's
  set changes with a dependency update (`webpki-roots`), not with the operating system's updates: a
  root that Mozilla removes stays trusted until the application updates its dependencies. The same
  holds for the compiled-in Russian root and for `extra_root_certificates`: `rustls` keeps a trust
  anchor without its validity dates, so an expired root stays trusted until a release of the crate
  (or the application, for its own roots) removes it.

  What the dependency tree shows. Without `platform-verifier` the crate's own code never builds a
  platform verifier. The tree still contains `rustls-platform-verifier` (and, on Unix-like targets
  other than Apple's and Android, `rustls-native-certs`): `reqwest` 0.13.5 links it with each of its
  `rustls` features, `rustls-no-provider` included (`Cargo.toml`, `[features]`), and builds it only
  for a TLS configuration of its own (`async_impl/client.rs`, `ClientBuilder::build`), which the
  crate never lets it build. An application therefore cannot yet prove "no system store" by banning
  the two crates; it can once `reqwest` offers a `rustls` feature without the platform verifier.

- HTTP/1.1 only. No provider needs HTTP/2, request rates are a few per second at most, and leaving
  it out removes a dependency subtree.
- Redirects are never followed (`redirect::Policy::none()`). Credentials travel in headers and
  bodies, and a 307 or 308 would replay them to another host. A 3xx answer is returned to the client
  code like any other status and becomes `Error::Rejected { status: Some(3xx) }`.
- Timeouts: `connect_timeout` (default 10 s) and `request_timeout` (default 30 s, whole request
  including the body).
- User agent: `zonewright/<crate version>`, plus a space and the application's suffix if given.
- No proxy from the environment: the client is built with `no_proxy()`. `reqwest` reads
  `HTTP_PROXY`, `HTTPS_PROXY` and `ALL_PROXY` from the environment even without its `system-proxy`
  feature; left alone, a variable set for some other purpose would route provider credentials
  through a proxy, plain-HTTP loopback requests included, and `loopback_only` would not mean what it
  says.
- An explicit proxy, `ContextOptions::proxy` (decided by the maintainer on 2026-11-14, item 15 of
  section 13.4), is the only way to configure one. It is added with `ClientBuilder::proxy` after
  `no_proxy()` as one `Proxy::custom`, which in `reqwest` 0.13.5 also turns off reading the
  environment (`auto_sys_proxy = false`): the environment, `NO_PROXY` included, stays ignored with
  the setting as without it, and every HTTP request of the context goes through the proxy except
  requests to the hosts in `HttpProxy::exclusions`. Without the setting the client is exactly the
  one described above.
  - Schemes: `http://` and `https://` proxies, and SOCKS5 as `socks5://` (the client resolves the
    provider's host name and gives the proxy an address) or `socks5h://` (the proxy resolves it),
    through `reqwest`'s `socks` feature (section 9.3), which the crate enables only through its own
    feature `socks` (decided by the maintainer on 2026-11-16, section 13.3): Cargo unifies features,
    so enabling it unconditionally would give SOCKS5 support to every `reqwest` client of an
    application that never asked for it. Without the feature a `socks5://` or `socks5h://` URL is
    still parsed and checked like any other, credentials included, and then refused by
    `Context::new` with `Error::Config` whose text names the feature; `HttpProxy` is the same type
    in every build. `socks4`, `socks4a` and every other scheme are refused with `Error::Config`,
    also because `hyper-util`'s matcher silently ignores a scheme it does not know and the request
    would go out directly. Through SOCKS5 every request is a SOCKS5 `CONNECT` (RFC 1928) with the
    TLS session to the provider inside it; the connection to the SOCKS5 proxy itself is not
    encrypted.
  - An `http://` proxy on another host is allowed (decided by the maintainer on 2026-11-15): the
    proxy credentials then travel to the proxy unencrypted, as they do to any SOCKS5 proxy, while
    the provider traffic stays inside TLS. The rustdoc of `HttpProxy` says so; whether that is
    acceptable on a given network is the application's decision.
  - Exclusions (decided by the maintainer on 2026-11-15). Each entry is a host name
    (`api.example.com`: exactly that host), `*.` and a host name (`*.example.com`: every name below
    it, not the name itself), an IP address (IPv6 without brackets) or a CIDR block with zero host
    bits and a prefix of at least 1. Nothing else is accepted: no `*` alone, no leading dot, no
    port, no scheme. An entry is compared with the host of the request URL as written, for every
    port; nothing is resolved, so `127.0.0.0/8` does not cover `localhost`. A bad entry is
    `Error::Config` naming its position only. `reqwest::NoProxy` is not used: each of its host-name
    entries also matches every name below it, so it cannot express an exact host, and its `*`
    matches everything. The crate's own matcher, called from `Proxy::custom`, is the only routing
    decision, and the transport uses the same matcher to know whether a request went through the
    proxy.
  - An `https://` target behind an HTTP proxy goes through a `CONNECT` tunnel. The proxy sees the
    target's host and port and nothing else; the TLS session with the provider runs inside the
    tunnel with the crate's `ClientConfig`, so the provider's certificate is verified exactly as
    without a proxy, and ALPN is the crate's `http/1.1`. For an `https://` proxy, `reqwest` uses a
    clone of the same `ClientConfig` with ALPN cleared for the TLS connection to the proxy
    (`connect.rs`, `new_rustls_tls`): the proxy's certificate is verified with the context's trust
    anchors and the explicit `aws-lc-rs` provider. A client with a TLS client certificate (reg.ru)
    presents it to an `https://` proxy that asks for one, since the clone carries it.
  - A plain-HTTP loopback target (tests) is forwarded in absolute form by an HTTP proxy and relayed
    by a SOCKS5 one. It is refused before any connection when the proxy is not itself a loopback IP
    literal: plain HTTP is accepted only because it never leaves the host, and a proxy elsewhere
    would carry it over the network (and reach its own loopback, not this host's).
  - Checks at `Context::new`, each `Error::Config` with a fixed text that names the setting and
    quotes nothing: the URL parses and has a host that is an IP literal or a name of letters,
    digits, `.`, `-` and `_`; no user info; one of the four schemes; no path, query or fragment;
    with `loopback_only`, a loopback IP literal; a password requires a user name; the user name is
    not empty and has no `:` or control character, the password no control character (RFC 7617);
    every exclusion is valid.
  - Credentials: `Proxy-Authorization: Basic` (RFC 7617), built in a zeroizing buffer and marked
    sensitive, set with `Proxy::custom_http_auth`. `Proxy::basic_auth` is not used: it writes the
    password into the proxy URL, which `reqwest` keeps as an ordinary string and prints in its
    `Debug`. The header goes to the proxy only: in the `CONNECT` request, or as a hop-by-hop header
    of a forwarded request. With an `http://` proxy it travels unencrypted to the proxy; provider
    traffic is still TLS inside the tunnel. Limit: `hyper-util` writes the `CONNECT` request into an
    ordinary buffer that is not wiped.
  - SOCKS5 credentials: the username/password method (RFC 1929), which needs both, each not empty,
    together at most 128 bytes (`hyper-util` writes the whole handshake into one 262-byte buffer).
    The same buffer holds the host name a `socks5h` proxy is asked for: at most 249 bytes less the
    credentials (121 with 128 bytes of them), 252 without credentials. A longer name failed every
    connection with an error that did not say why; `Endpoint::parse` therefore refuses an endpoint
    that is reached through such a proxy and does not fit, with `Error::Config` naming its setting,
    when the client is built. With `socks5` the client resolves the name and sends an address. The
    only route `reqwest` offers for them is the user info of the proxy URL, so the crate builds that
    URL percent-encoded in a wiped buffer and hands `reqwest` a fresh copy per connection. Limit:
    `reqwest` and `hyper-util` keep plain, unwiped copies of the password for the lifetime of a
    connection attempt; `hyper-util`'s SOCKS5 connector derives a `Debug` that would show them, and
    `reqwest` 0.13.5 never formats it. A test checks that the password is in no error, `Debug`
    output or `tracing` event of the crate; check again when `reqwest` changes.
  - Limits of `reqwest` 0.13.5: through any proxy an `https://` endpoint written as an IPv6 literal
    cannot be reached, and through `socks5://` neither can a plain-HTTP one. Providers' endpoints
    are host names, so this affects tests only.
  - The URL policy, `loopback_only`, the endpoint binding of section 5.2 and the certificate checks
    apply to the request URL as before; the proxy changes none of them. `connect_timeout` covers the
    whole connector: TCP to the proxy, the `CONNECT` exchange and both TLS handshakes.
  - RFC 2136 (DNS over TCP) and the inspector (DNS over UDP and TCP) do not use the proxy.
- No cookie store, no automatic decompression, no HTTP caching.

URL policy for every configurable endpoint (`*_url` settings), enforced in the client constructor:
`https` is always accepted; `http` only when the host is a loopback IP literal (`127.0.0.0/8`,
`[::1]`); host names, including `localhost`, and private addresses require `https`. A URL with user
info, a query or a fragment is refused. With `ContextOptions::loopback_only`, any URL whose host is
not a loopback literal is `Error::Config`; the test suites set it so that a test which forgets to
point a client at a mock fails at construction instead of contacting a provider.

An endpoint setting (a `*_url`, `base_url` or `endpoint` setting) decides where the client sends
what it holds: the credential or token of every API request and, at a token or identity endpoint,
the long-lived secret or the signed assertion itself (Azure DNS's `login_url` receives the client
secret and its `management_url` the issued token; Google Cloud DNS's `token_url` receives the signed
JWT and its `dns_url` the access token). Such a setting must therefore be as trusted as the
credentials and must not come from untrusted input. The URL policy keeps it on `https` and the
endpoint binding of section 5.2 keeps requests on the configured origins, but neither can tell a
right host from a wrong one. This holds for every client that has an endpoint setting.

Provider-supplied identifiers placed in a URL path must match `[A-Za-z0-9_-]{1,128}` (or the
provider's documented narrower form); otherwise `Error::Protocol`. Pagination follows cursors, page
numbers and tokens only; a URL returned by the provider is never requested.

### 5.2 Requests and secrets

- A secret is never part of a URL, neither path nor query.
- Header values that carry a secret are built in a zeroizing buffer and marked sensitive
  (`HeaderValue::set_sensitive`). `RequestBuilder::bearer_auth` and `basic_auth` are not used: they
  do mark the header sensitive, but they build its value with an ordinary `format!`, which leaves a
  copy of the secret in memory that is never wiped. A test greps the sources for them.
- A body that carries a secret (password grant, form-encoded password, key exchange) is built in a
  zeroizing buffer and handed to the HTTP client as `bytes::Bytes` that owns that buffer, so a retry
  re-sends the same memory and it is wiped when the last reference drops.
- Form encoding (WHATWG `application/x-www-form-urlencoded`) and percent-encoding of path segments
  and query values are small private functions with tests, not dependency features.
- Credentials go only to the client's own endpoints. A client declares every endpoint it uses (API,
  identity or token service) when it builds its transport handle; a request to any other origin
  (scheme, host, port) is refused with `Error::Config` before a connection is made. A client with a
  static credential or a client certificate cannot be built without a declared endpoint, and a
  request with a cached token is refused when none is declared.
- A TLS client key is held in a buffer that is wiped when the transport handle is built; `rustls`
  receives a copy, parses it with `aws-lc-rs` and drops that copy without wiping it.
- Limit, stated plainly: the response side is not covered by these buffers. An issued token arrives
  in an answer's headers (`X-Subject-Token`) or body; the transport reads bodies into a buffer that
  is wiped when dropped. The buffer is allocated once when the answer declares its length; a body
  without a declared length makes it grow, and each growth leaves the previous allocation behind
  unwiped. The HTTP stack's own read buffers and the `HeaderMap` of the answer are ordinary memory
  that is not wiped either.

### 5.3 Retries

Each request is marked idempotent or not by the client code. A request is idempotent when executing
it twice leaves the same state as executing it once: reads, deletes of one record by identifier at a
per-record API, token requests, and whole-set replacements that carry a condition the provider
checks. Creating a record and appending a value are not. An unconditional whole-set replacement is
idempotent in the strict sense but is marked "send once" all the same: every automatic repeat would
lengthen the time between the operation's read and its last write, and with it the window in which
another writer's change is overwritten (section 3.4). The same holds for an unconditional delete of
a whole rrset, which can hold values another writer added after the read: it is sent once.

Under a `StopSignal` (section 3.9) the transport checks the stop before every attempt (outside a
settling section; inside one, whether the grace period has passed), races the wait for a token, the
pacing wait and every wait before a repeat against it, and abandons an attempt in flight of a
request that only reads; an attempt of a request that changes state is never abandoned. A stop is
`Error::Stopped`, with `maybe_applied` as for any error of the request, and a write stopped before
its first attempt is certainly unsent.

- At most 3 attempts per request, counting the first.
- An idempotent request is retried after a connection or timeout error and after a 5xx answer.
  Back-off before attempt `n + 1` is `500 ms × n` plus a random 0–25 %.
- A 503 answer can state in `Retry-After` how long the service is unavailable (RFC 9110 section
  10.2.3). For an idempotent request with attempts left the transport waits for that time or the
  back-off, whichever is longer, when it is at most 30 s; when it is longer the request is not
  repeated at all and the result is `Error::Transient` at once, since a repeat after a second would
  be what the provider asked not to do (decided by the maintainer on 2026-11-24; before, the header
  was ignored on a 5xx answer). `Transient` carries no wait, so the stated one is not reported to
  the caller; a poll of a provider-side operation is told of it and does not ask again sooner
  (section 3.7). Only `Retry-After` is read, and only on a 503: the rate-limit headers below say
  nothing about an unavailable service, and no source gives the header a meaning on another 5xx
  status.
- A non-idempotent request is sent once. Whatever goes wrong becomes the operation's error;
  repeating the operation is safe because it starts with a read (section 3.2).
- 429 and other rate-limit answers: a client declares the answers it treats as rate limits besides
  429 with a classifier (`HttpBuilder::rate_limit`; Route 53 answers HTTP 400 with the codes
  `Throttling`, `ThrottlingException` and `PriorRequestNotComplete`), and such an answer is handled
  exactly like a 429. A client can also declare answers that carry a rate-limit status but are a
  permanent refusal (`HttpBuilder::not_rate_limit`): Google Cloud DNS answers an exhausted resource
  quota (`quotaExceeded`, "an impending change would exceed your current quota") with the same 413
  or 429 as an exceeded request rate; such an answer is not waited out or repeated and goes back to
  the client as a refusal. The wait is taken from `Retry-After` (delay-seconds or an HTTP date in
  the IMF-fixdate form; the obsolete RFC 850 and asctime forms are not read), a header of the
  client's own provider that states the end of a rate-limit window as a Unix time, or
  `RateLimit-Reset` (a value above 10⁹ is a Unix time, as Hetzner sends it, a smaller one
  delay-seconds), in that order. A client declares the own header with
  `HttpBuilder::rate_reset_unix`, and it is read for that client only: DNSimple declares
  `X-RateLimit-Reset`. For an idempotent request with attempts left and a wait of at most 30 s, the
  transport sleeps for the wait or the back-off, whichever is longer, and retries, so a wait of zero
  or a time in the past does not produce three requests in a few milliseconds; without a header it
  uses the back-off. Otherwise the result is `Error::RateLimited { retry_after }`, with the wait
  clamped to 24 hours so that a caller can add it to an `Instant`.
- A request that fails because a redirect was refused, because `loopback_only` or the endpoint
  binding of section 5.2 blocked it, or because a TLS certificate was refused (the server's, or the
  client certificate by the server) is never retried. A refused certificate is `Error::Config`: the
  next attempt would be refused the same way. It is recognized by the type of the `rustls` error in
  the error's source chain, never by its text.
- A 401 answer to a request made with a cached token (section 5.7) follows the same rule. For an
  idempotent request with attempts left, the transport discards the token, obtains a new one and
  repeats the request; the repeat counts toward the three attempts, and a 401 for the new token is
  `Error::Auth`; so is a 401 for a token fetched during the same call. For a non-idempotent request,
  or when no attempt is left, it discards the token and returns `Error::Transient` ("token
  rejected"); the caller's repeat of the operation starts with a read, which obtains the new token.
  The token is discarded also when the 401 answer is over the size limit. Tokens are renewed well
  before they expire, so this path is for revoked tokens, not for normal expiry.
- A delete of one record by identifier that is answered "not found" counts as done only after a
  fresh read no longer finds the value; while the value is still published the result is
  `Error::Conflict`, because the zone identifier the delete used may be stale (sections 3.5 and
  3.8).
- A request can carry a finisher (`Request::finish_with`), which the transport calls for every
  attempt right before it is sent, with exactly the method, URL and body of that attempt; the
  headers it returns are inserted last. Route 53 signs with it, so every attempt carries its own
  `x-amz-date` and a signature over what is sent. A finisher that fails is the request's error and
  nothing is sent.
- With the context's proxy, for a request that goes through it (its host is not excluded): a refusal
  of the proxy credentials is `Error::ProxyAuth` and is never retried, idempotent or not (its own
  kind by the maintainer's decision of 2026-11-15; before that it was `Config`). The kind is not
  `Auth`, which means the provider's credentials; the next attempt would be refused the same way.
  Three cases map to it. A `407` to `CONNECT`: `hyper-util` reports it as
  `TunnelError::ProxyAuthRequired`, a type in a private module that cannot be named, so the
  transport compares the error's text with that library's constant; the proxy cannot choose the
  text, and the `407` body is never read. A `407` answer to a plain-HTTP request forwarded by an
  HTTP proxy, recognized by its status before the client's kept statuses. A SOCKS5 proxy's refusal
  of the username and password or of every offered authentication method, recognized the same way by
  `hyper-util`'s constant texts; the proxy sends only a status byte. A `407` that arrives through a
  tunnel or a SOCKS5 relay, or from an excluded host, comes from the provider and is handled like
  any other status. Any other failure to get through the proxy (refused or closed `CONNECT`,
  unreachable or stalled proxy) is a connection failure: `Error::Transient` ("could not connect to
  the provider through the proxy"), retried only for an idempotent request. A refused certificate,
  the provider's or an `https://` proxy's, is `Error::Config` as above.
- `Http::try_send` returns, with the error, whether the request certainly never reached the
  provider: refused before any connection (the URL policy, a header value, a failed token fetch or
  finisher), or every attempt failed while its connection was being established (TCP connect or TLS
  handshake, a connect timeout included). A timeout or broken connection after the connection was
  established, any answer, and a refused certificate are never "certainly unsent". With a proxy,
  establishing the connection includes the connection to the proxy and the `CONNECT` exchange: a
  proxy that cannot be reached, stalls, closes, refuses the tunnel or answers `407` to `CONNECT`
  leaves the request certainly unsent. A forwarded plain-HTTP request is written to the proxy once
  the TCP connection stands, so anything after that, a `407` answer included, is not. acme-dns uses
  it to tell a refused write from one whose outcome is unknown (section 11.3).
- The public `Error` says whether the call may have changed the provider's state:
  `Error::maybe_applied()` (decided by the maintainer on 2026-11-24, decision 73 of section 13.3;
  before that the error carried no such flag, and an application had to treat every `Transient`
  after a write as a write that may have happened). `false` means that the call certainly changed
  nothing, `true` that it is unknown. The flag is a field of every variant a call can return
  (decision 98 of section 13.3; all but `NotCompiled`, the error of building a client). It was first
  a field of `Transient` and `Protocol` alone, the two kinds that leave the outcome of a request
  open, and every other kind answered `false` as an error decided before a write or the provider's
  refusal of the request that failed. That was wrong wherever the call's own record, below, knew
  better: a refusal answers for the request it refuses, not for the requests before it.
  - The fact belongs to the call, not to the request that failed: a write of several requests can
    fail on a request that was never sent, or that only reads, after another one was applied. So the
    places that send requests report to the call, and the call decides when it returns. The private
    module `applied` keeps one record per call of a `Provider` method (`applied::track`, run by
    `operation::Call::observe`), in a thread-local slot while the call's future is polled and in the
    future between polls; a transport calls `applied::note()` when a request that changes state may
    have been applied; `Call::observe` sets the flag of the error the call returns, of whatever
    kind, when the call has such a note. Nothing is passed through the clients, and a client cannot
    forget to pass it on.
  - The cases in which a kind other than `Transient` and `Protocol` has the flag: a call that takes
    several requests that change state (a record-level write where `atomic_rrset_write` is false,
    the removal of a value that several records hold, OVHcloud's refresh after a write) and is
    refused part-way, or stopped on this side by a refused certificate or the proxy's refusal of its
    credentials; an idempotent request that changes state (a delete by identifier) whose first
    attempt got no answer and whose repeat is answered 401, 403, 429 or with a status the client
    maps to a refusal; a 3xx answer to a request that changes state, which the transport returns as
    `Rejected`; a provider-side operation the provider reports as failed after it accepted the write
    (section 3.7), since no source says that such a failure leaves nothing behind.
  - What the HTTP transport reports: a request that changes state, when an attempt may have been
    written and the provider did not refuse it. A request changes state unless its method is `GET`
    or `HEAD` or the client declared it a read (`Request::reads`: the token exchanges, and the reads
    of Beget and reg.ru, whose every call is a `POST`); the default errs toward a change, so a
    request nobody marked can only turn a `false` into a `true`. An attempt was not applied when it
    was certainly unsent (above), when a certificate was refused (the handshake fails, so the server
    never acts on the request) and when the answer is of the 4xx class, the provider's refusal (RFC
    9110 section 15.5), also where a client later maps that answer to another kind. A 2xx or 3xx
    answer, a 5xx answer, a body over the size limit of such an answer, a timeout and a broken
    connection all leave it open; a 2xx is reported too, because a later failure of the same call
    then follows a write that was applied. An error the transport itself returns for such a request
    carries the flag in whatever kind it has, so the answer is the same where a call is not tracked.
    An answer that reports an error in a `200` body (reg.ru, Beget, nic.ru) counts as a 2xx: where
    the client maps it to `Transient` (an internal error of the API) the outcome is in fact unknown,
    and where it maps it to a refusal the error says `true` all the same, because the transport
    reads no body. For these three providers a refused write is therefore reported as unknown, which
    errs to the safe side. Telling a refusal the provider documents from any other error in the body
    is knowledge of the client; a client can report it later (by keeping the request's record to
    itself and passing it on unless the body is such a refusal), which narrows `true` to `false` and
    breaks nothing.
  - What the RFC 2136 transport reports: an update that changes the zone, when the connection was
    established and the server did not refuse it. NOERROR, SERVFAIL, no answer, and an answer that
    cannot be read or verified leave it open; a verified answer with any other RCODE, and a TSIG
    error in an answer whose MAC verifies, are refusals. A NOTAUTH answer with BADKEY or BADSIG and
    an empty MAC is `Error::Auth` although it cannot be verified (section 11.3), so it leaves the
    outcome open too: whoever can write into the connection can send it in front of the answer of a
    server that applied the update, and the flag must not rest on a message nothing authenticates.
    The cost is that a server which answers an update, and not the query before it, with one of the
    two is reported as unknown where it refused. The update of `check`, which holds a prerequisite
    and no change, is not reported.
  - An error keeps a flag its origin set by itself: the poller, whose every failure follows an
    accepted write (section 3.7), the clients' "accepted but unreadable" errors, nic.ru's failed
    commit or rollback in a write, OVHcloud's failed refresh at the end of a write, which sets it on
    an error of any kind because the record changes are stored by then.
  - The rule does not ask which method was called. An operation that only reads sends no request
    that changes state, so its errors have no flag. There are two exceptions. nic.ru's reads first
    commit or roll back what an unfinished write of the same process left staged (section 11.3), and
    OVHcloud's `get_rrset` and `list_rrsets` first send the zone refresh an earlier write of the
    same client still owes. Such a request is reported like any other. For these reads that means
    the request's own answers decide: a refusal says `false`, a request that may have been carried
    out says `true`. nic.ru sends the commit or rollback up to three times, and every attempt
    counts, not only the last: one that got no answer may have been applied although the next was
    refused. Since nic.ru answers most of its own refusals with status `200`, which counts as a 2xx,
    `false` remains for a refusal by HTTP status and a request that was never sent. One nic.ru error
    clears what its call reported: a commit the provider refuses for what is staged, followed by a
    rollback answered with success, returns `Rejected` with `false` although the edits before it
    were answered with success, because the rollback discarded them before anything was published;
    not when a commit of the same call was or may have been applied, or an edit ended without a
    known outcome (section 11.3). The read does not force the flag as the write does: what the
    request would publish or discard was staged or stored and reported by the earlier call, and the
    request is the only one of the read that changes anything. The error text still says what is
    left undone.
  - Which variants have the field: all that a call can return. The checks made before any request
    (`Unsupported`, `UnsupportedRecordType`, `NameOutsideZone`, a local `InvalidInput`, `Config`)
    normally come first and answer `false`, but nothing in the type keeps a client from deciding one
    of them after a request, a refused certificate is `Config`, and a server answers an update with
    `NameOutsideZone`; a variant without the field could only answer `false` there. So the rule has
    no exception to state, at the price of a field that is `false` at every place an error is built
    and that only the call, the transports and the origins above ever set.
  - An implementation of `Provider` outside the crate is not tracked. `Error::transient` and
    `Error::protocol` build the error with the flag set, which claims nothing, the other
    constructors with the flag unset, and `Error::with_maybe_applied` sets it for an implementation
    that knows what its call sent.

### 5.4 Responses

- A response body is read up to 4 MiB; a larger one is `Error::Protocol` whose detail names the
  limit. The cap applies to error bodies too, with two exceptions where the status alone says what
  the answer is (decided by the maintainer on 2026-11-24): an oversized 5xx answer is handled as a
  5xx (repeated for an idempotent request, then `Error::Transient` whose detail names the status and
  the limit), and an oversized 429 as a rate-limit answer (waited out, or `Error::RateLimited` with
  the wait its headers state). Before, both were `Protocol`, which tells an application not to
  repeat a call that a failing or throttling server gives every reason to repeat. An oversized
  answer with a status the request keeps for the client stays `Protocol`, because the client asked
  to read it; and the classifiers a client declares for further rate-limit answers
  (`HttpBuilder::rate_limit`, `not_rate_limit`) read the body and are not asked about an answer that
  has none.
- Listings read at most 1000 pages; reaching the page limit is `Error::Protocol` whose detail names
  it. A next cursor (page number, offset, token, or Route 53's next name with its type or zone
  identifier) equal to the current one is `Error::Protocol` at once, and so is one equal to any
  earlier cursor of the same listing: the provider would lead the client in a circle, which the page
  limit alone ends only after a thousand requests and as many pages of repeated entries held in
  memory. Every listing of every client is read by the one shared page loop, so there is one place
  for these checks.
- A listing reads at most 64 MiB of response bodies over all its pages (`MAX_LISTING_BYTES`, next to
  the page limit; decided by the maintainer on 2026-11-24); more is `Error::Protocol` whose detail
  names the limit. The page limit alone allowed a thousand answers of 4 MiB, about 4 GiB of input
  held as items, to a provider that keeps naming a next page. 64 MiB is far above any real zone
  (more than 300 000 records at 200 bytes each) and is checked after each page, so a listing passes
  it by at most what one page fetch reads before it fails: the bodies of its attempts (at most
  three) and of the token exchanges among them (at most two, a first one and one after a `401`, of
  up to three attempts each), each body at most 4 MiB. A failed attempt's body is dropped before the
  next attempt, so the memory held at once is not that sum. The page loop sees items, not answers,
  so the transport reports every body it reads to the listing whose page is being fetched, through a
  value that fetch's future carries (the private module `scoped`, also behind `applied` of section
  5.3); every request a fetch makes counts, and a listing read inside the fetch of another counts
  toward both.
- Page sizes are the documented maxima where a source states one, otherwise the documented default
  (Cloudflare's record listing states a far larger maximum and uses the default): 1000 rrsets
  (Selectel v2), 1000 record sets (Yandex Cloud), 1000 records (Yandex 360), 100 records (Cloudflare
  records, Cloud.ru, Timeweb Cloud), 200 (DigitalOcean), 300 rrsets and 100 zones (Route 53), 50
  (Hetzner zones and rrsets, Cloudflare zones), 10 (Yandex 360 domains). With 1000 pages the
  smallest of these still covers 10 000 entries. A client whose provider returns a whole zone in one
  response (VK Cloud's zone and record listings, reg.ru, nic.ru, Porkbun) is bounded by the 4 MiB
  cap alone, and its rustdoc says so. Raising any of the three limits is not a breaking change. A
  zone beyond them fails to list with an error that says why; it is never returned in part.
- Status mapping shared by all clients unless a client documents an exception: 401 → `Auth`, 403 →
  `Forbidden`, 429 → section 5.3, 5xx → `Transient`, other non-success → the client's classifier,
  which returns `Rejected`, `Conflict`, `ZoneNotFound` or `Protocol`. Providers that answer 200 with
  an error envelope (reg.ru, Beget, nic.ru, Cloudflare's `success: false`) supply a classifier for
  the body.
- Text for a `Detail` is taken from the provider's error message field where the body has a known
  shape, otherwise from the start of the body, and always passes through the scrubber.

### 5.5 Redaction

Each client owns a `Scrubber` (private), created in its constructor from every secret the client
holds. It is the only way to make a `Detail` from dynamic text.

- Registered at construction: every field of the credentials, and the context's proxy password and,
  for an HTTP proxy, its base64 Basic credentials (a forwarding proxy's error answer can echo them).
  Each is registered once, as one secret. The percent-encoded SOCKS5 password the proxy URL carries
  is not a secret of its own: it is one of the password's spellings below (until 0.3.0 it was
  registered by itself, which defeated the check for a secret inside another for that password).
  Private key material (a TLS client key, a signing key) is not registered: it is never sent, so no
  API can echo it, and a multi-line PEM document makes needles that match nothing. Registered at run
  time: every token the client obtains (Keystone, IAM, OAuth) and every signed assertion it sends
  (JWT), each under the slot of its source (a token cache, a signer). A slot keeps its current and
  its previous secret, so a client with several token sources never loses the coverage of a live
  token. The transport registers each token it sends; registering the slot's current token again
  costs a comparison.
- Encoded needles, replaced in place: for each secret, the spellings in which an API most often
  echoes it — verbatim; form-urlencoded with `+` and with `%20` for a space; RFC 3986
  percent-encoding (the crate's own URL encoding); as the inside of a JSON string; JSON with `\/`
  and lowercase `\uXXXX` escapes for non-ASCII characters; XML-escaped; and each of these once more
  for the secret form-urlencoded (with `+` and with `%20`) and percent-encoded, so that a value the
  client sent encoded and the API echoes encoded once more is replaced in place. Every secret has
  the same set of spellings, whether it was registered at construction or at run time. (Until 0.3.0
  the client's constructor registered the three encoded forms of a credential field as secrets of
  their own, and a token had none of them. The check for a secret inside another, below, needs the
  set to be the same for every secret: the spellings of an encoded form registered by itself reach
  one encoding further than those of a plain secret around it.) Each occurrence is replaced by
  `[redacted]`. Occurrences are found in the original text, overlapping ones included, and
  overlapping or adjacent occurrences become one marker, so the order in which the spellings are
  searched does not matter. Empty secrets are ignored, and a secret given twice is one secret.
- A decoded haystack, for every other dialect: lowercase percent-hex, other percent-encoding safe
  sets (Python, JavaScript, Go), numeric XML character references, escaping of `&` and `<` only,
  uppercase or additional JSON `\u` escapes (Go, .NET), JSON inside JSON, form-encoded JSON. After
  the replacement above, the text is decoded — percent-decoding of either hex case with and without
  `+` for a space, XML entity decoding (named, decimal, hexadecimal), JSON string unescaping — in
  every combination, up to three rounds deep (at most 84 layers). If any needle appears in a decoded
  layer, the whole `Detail` is replaced by a constant text that starts with `[redacted]`. What is
  decoded is a prefix of the text: the part the `Detail` is made from, and a look-ahead behind it
  for a secret whose encoding begins in that part and ends after the cut. The part is counted in
  bytes of the text, not of the `Detail`: a control or formatting character of two or three bytes
  becomes a one-byte space, so the 512 bytes of a `Detail` can come from up to 1536 bytes of text,
  and the count is taken from the step that builds the `Detail`. The look-ahead is 1728 bytes per
  byte of the longest needle: the widest escape a decoder reads is 12 bytes for one byte (a
  character reference such as `&#x00000061;`), and three rounds undo three such escapes nested. The
  prefix is at most 64 KiB, which bounds the work: a decoder reads no more than the 12 bytes that
  can decide a step, also where the escape it began is never closed, so a layer costs time in
  proportion to its length (a search for the `;` of a character reference as far as the text goes
  made a text of `&` cost the square of it). A secret found anywhere in it withholds the `Detail`,
  also when the `Detail` would not have shown it: telling the two cases apart would take the
  position of every decoded byte in the text, and the cost of not doing so is only a message
  withheld.
- An encoding that outruns the decoded prefix is found by its head (decided by the maintainer on
  2026-11-24; before, it was a stated limit). The 64 KiB end the look-ahead before its full length
  for any secret longer than about 37 bytes, so in a text longer than 64 KiB the encoding of a
  secret can begin in the part the `Detail` shows and end behind the prefix; no layer of the prefix
  then holds the secret whole, and the beginning of the encoding stood at the end of the `Detail`.
  In that case, and only when the text goes on behind the prefix, the prefix and each of its decoded
  layers are also searched at their end: the `Detail` is withheld when one of them ends with the
  first bytes of a needle, at least `(prefix − part shown) / 1728 − 1` of them (35 or more),
  followed by at most 33 other bytes. The search is one pass over the end of each layer for each
  needle, so the bound on the work stands. A message is withheld by this rule without quoting a
  secret only when the first 64 KiB of a text, decoded, end in 35 or more bytes with which a
  registered secret begins. Rejected: withholding whenever the cut of the `Detail` falls inside an
  escape, which misses an encoding whose shown part ends in characters quoted as they are; decoding
  the whole look-ahead, which for a token of 2 KiB is 3.4 MiB in each of 84 layers; withholding
  every text longer than the prefix whose secret has a cut look-ahead, which is every long error
  body of a client with a token. The argument that the search finds every such encoding:
  - Each decoder reads its input from left to right in steps. A step begins at a character, is
    decided by at most 12 bytes from there, consumes no more than those, and writes one character
    that is not longer than what it consumed.
  - A decoder therefore treats a prefix of a text as it treats the whole text, except in the steps
    that begin in the last 11 bytes of the prefix. What it makes of the prefix is a beginning of
    what it makes of the whole text, followed by at most 11 bytes of its own. After three rounds a
    layer of the prefix is a beginning of the same layer of the whole text followed by at most 33
    bytes, and that beginning is made from all of the prefix except at most 11 + 11 × 12 + 11 × 144
    = 1727 bytes at its end.
  - A step writes at least one byte for at most 12 it consumes, so three rounds make at least one
    byte of every 1728 bytes of text that follow one another.
  - Take a secret that stands in a layer of the whole text, made from text that begins in the part
    shown and ends behind the prefix. If the same layer of the prefix holds it whole, the search of
    the layers finds it. Otherwise the beginning the two layers share ends inside the secret and
    holds what the text between the beginning of the encoding and the last 1727 bytes of the prefix
    makes: more than `(prefix − part shown) / 1728 − 1` bytes, all of them the first bytes of the
    secret. The layer of the prefix ends with them and at most 33 bytes more.
- Cleaning can spell a secret that was not in the text: a secret with a space in it, quoted with a
  line break or another unsafe character in the place of that space, matches no needle until the
  character becomes a space. After cleaning, the text between the markers is searched for the
  needles once more, and a needle found there withholds the `Detail`. The same is done for each
  decoded layer, since the two can come together: the secret `pass word/x9` quoted as `pass`, a line
  break, `word%2fx9` is in no decoded layer and not in the cleaned text, and it was shown with its
  slash escaped. A layer that holds an unsafe character is searched once more with those characters
  replaced by spaces, when a secret has a space in it; the cleaned layer is not decoded further,
  because the decoders read no unsafe character as part of an escape. The cost is one more pass over
  such a layer.
- A secret inside another. The decoded check and the search after cleaning read the text after the
  replacement in place, and a marker can stand in the middle of what spells another secret. Where
  one registered secret is part of another (a login inside a password, which Beget, reg.ru and
  nic.ru register side by side; an account identifier at the beginning of a key) and an answer
  quotes the longer one in a dialect that only decoding finds, the shorter one matches inside the
  encoding and its marker breaks it. No decoded layer then holds the longer secret, and what is left
  of it stood in the `Detail` on both sides of the marker: with the secrets `acct-42` and
  `acct-42/Zk9+secretpart==`, the text `bad key acct-42%2fZk9%2bsecretpart%3d%3d` gave
  `bad key [redacted]%2fZk9%2bsecretpart%3d%3d`. The scrubber therefore keeps its needles by secret,
  and makes one more check for every secret that has a spelling of another secret inside one of its
  own, when that spelling occurs in the text up to the end of the look-ahead behind the part shown.
  The text is redacted for this one secret alone, so that everything else stands as the provider
  wrote it; the decoded layers of that text are searched for the secret, and so is that text after
  cleaning, for the secret that only cleaning spells. A find withholds the `Detail`.
  - The prefix that is decoded is measured in that text from the place where the part shown ends,
    with the look-ahead of this secret and the same limit of 64 KiB, and a look-ahead that the limit
    cuts is searched for the head of the secret as above. With other secrets left standing, the part
    shown can be longer there than the 2048 bytes it has in the redacted text; where it leaves less
    look-ahead inside the limit, the head that is searched for is shorter, and with none left the
    `Detail` is withheld.
  - Why it finds the case: an encoding that begins in the part shown is whole in the text in which
    the secrets inside it stand, and it begins in the part shown of that text, so the argument above
    holds for it as it holds for the redacted text of a client without such secrets. Every secret
    has the same set of spellings, and every encoding the scrubber writes maps a character to its
    escape without regard to its neighbors, also where two are applied one after the other. So a
    secret that is part of another has, for each of its spellings, the same spelling of the other
    around it, and the check is made for the outer secret in whatever spelling the inner one is
    found: also the twice-encoded one (the login `bob@x.io` as `bob%2540x.io` inside a password
    quoted percent-encoded twice with lowercase hex), and also when the outer secret is a token
    registered at run time.
  - Cost: a client none of whose secrets is part of another never makes the check, and another
    client makes it only for an answer that quotes the inner secret there, as it is or inside the
    outer one: one more decoded prefix for each secret that holds a secret found. Whether to make it
    is decided from the text; for a text in which something was replaced, each needle is searched
    for once more in the beginning of the text, which is small next to the decoded check.
  - A longer secret quoted as it is, or in a spelling that is replaced in place, is replaced in
    place as before: its marker is in the text that is checked for it.
  - Rejected: replacing the secrets that hold another one, leaving the inner ones, and checking the
    result for all the outer ones in one pass, which fails for three secrets each inside the next
    (the middle one is replaced inside an encoding of the longest); decoding the text before any
    replacement, which withholds every answer that quotes a secret in place next to any escape;
    making the check for every secret whenever a text quotes any other, which would also cover the
    two cases below but costs every client a decoded prefix for each of its secrets on every answer
    that quotes its login.
  - Not covered, stated plainly: an encoding that a marker breaks for another reason. Two secrets
    that overlap in the text without one being part of the other (the end of one is the beginning of
    the next), and a secret that matches inside the escapes of an encoding of another, as a secret
    `2f` does in `%2f`. Both take secrets that share material by coincidence. And a text taken from
    a body that was scrubbed before parsing (Route 53, below) holds the marker already, so the check
    cannot be made for it; the credentials of that client are generated independently of one
    another.
- Text from a JSON body: the client's message field where the body has a known shape; otherwise the
  decoded string values of the JSON document, never its raw text.
- Order: replace encoded needles; replace control characters by spaces and truncate to 512 bytes on
  a character boundary; check the decoded layers of the part of the text this used and of the
  look-ahead, and withhold the whole text when a needle is found, or when the look-ahead was cut and
  a layer ends in the head of a needle; search the cleaned text between the markers; make the check
  for a secret inside another. Because truncation could otherwise expose the head of a secret cut by
  the limit, a trailing fragment that is a prefix of any registered spelling is removed as well.
- Only the beginning of a text is read for a `Detail` (decided by the maintainer on 2026-11-24). An
  error body can be 4 MiB; before, all of it was copied and searched for every needle to make 512
  bytes. What can reach a `Detail` is stated in one place (`detail_reach`): the part it is made
  from, behind it the look-ahead of the decoded check, the two together at most 64 KiB, and one byte
  more, which tells a text that ends there from one that goes on. The replacement of the encoded
  needles stops when it has that much of the redacted text (`redact_start`). It searches a part of
  the text: that length, the longest needle behind it for an occurrence that straddles the end, and
  the longest needle once more for the bytes a replacement removes. Every occurrence that begins at
  least the longest needle before the end of the part lies inside the part, so the redacted part up
  to that place, ending with the marker of a range of occurrences that reaches the place, is a
  beginning of the redacted whole text. When replacements leave less of it than is needed, a part
  twice as long is searched, up to the whole text; that is a text made mostly of needles, and the
  work stays within about twice that of the whole text. The steps behind the replacement read
  nothing but that beginning and whether the text goes on, so the `Detail` is the one the whole text
  gives, and every rule above holds as stated. The text of a body that is not JSON reaches the
  scrubber without a copy. The message field and the string values of a JSON body are taken from the
  whole parsed body as before, and `Scrubber::scrub`, for a body that is parsed after scrubbing,
  reads all of it.
- Texts with special handling: Route 53 authentication errors can quote the canonical request, so
  only the first sentence of the message is used, and the scrubber runs over the whole body before
  parsing.
- The scrubber holds its needles in zeroizing memory and has a `Debug` that prints nothing.
- A scrub holds no lock (decided by the maintainer on 2026-11-24; before, one lock was held from the
  first search to the last, so two failing calls of a client scrubbed one after the other and every
  request that registers its token waited for them). The secrets registered at run time are in a
  list that is never changed: a registration makes a new list and puts it in the place of the old
  one, and a scrub takes the list that is in place when it begins. The lock guards that place alone,
  for the time of taking a list or putting one; comparing a token with the current one, making the
  spellings and the scrub itself run outside it. A scrub therefore removes every secret registered
  before it began; a secret registered while it runs is not among its needles, as before, when the
  registration waited for the scrub to end. A list refers to each secret by a counted pointer, so a
  secret and its spellings exist once, however many lists and scrubs there are, and nothing copies
  them: a new list copies pointers. A secret is wiped when the scrubber has forgotten it (a slot
  keeps two) and the last scrub that began before that has ended. Rejected: a copy of the needles
  for each scrub, wiped at its end, which multiplies the secrets in memory by the scrubs under way
  and adds an allocation for every spelling to every error.
- Limit, stated plainly: redaction is by substring, on the text and its decoded layers. A secret
  echoed in a transformation not listed above (base64, a hash, a partial value, more than three
  layers of encoding) is not recognized, and neither is an encoding that the marker of another
  secret breaks in one of the ways named under "A secret inside another". The defense for those
  cases is that request bodies and headers never enter error text at all; the scrubber covers what
  the provider sends back.
- No minimum length: a registered value is searched for whatever its length. Besides the
  credentials, six clients register the login they send next to the secret, which comes from the
  settings: Beget (`login`), reg.ru, nic.ru, VK Cloud and Selectel v2 (`username`), Cloud.ru
  (`key_id`). A very short value therefore also matches fragments of unrelated text: they are
  replaced by `[redacted]`, the decoded check can withhold the whole `Detail`, and a provider code
  that contains the value is dropped. This over-redacts and never leaks; a minimum length would
  exempt a short secret.

The same rules apply to `ZoneCheck::detail`.

### 5.6 Tracing

Every call of a `Provider` method on a client of the crate emits one event when it ends, at `DEBUG`,
target `zonewright::operation`, message `provider operation`. Fields: `provider`, `operation`
(`Operation::as_str`), `zones` (for `check`, the number of zones given), `zone`, `name` and `rtype`
(for the operations on one rrset; `TXT` for the value operations), `outcome` (`ok`,
`ErrorKind::as_str`, or `canceled`) and `elapsed_ms`. A failed operation is `DEBUG` as well; the
caller decides how loud the error is. A call whose future is dropped before it completes emits the
event at the drop, with the outcome `canceled` and the time up to it (decided by the maintainer on
2026-11-24; before, such a call left only the per-attempt events of the transport, although a write
may have been sent). `canceled` is the one outcome that is not `ok` or the identifier of an error
kind: nothing was returned, so there is no error to name. The event comes from a guard that
`operation::Call::observe` arms before it runs the work and disarms when the work returns; the guard
emits nothing while a panic unwinds. A future that is never polled has not run `observe` and emits
nothing. Each client runs every trait method, including those it does not support, through the
private `operation::Call` (`observe` / `unsupported`), because the trait's default bodies emit
nothing. `AnyProvider` forwards and emits nothing, and an implementation outside the crate emits
nothing. The event borrows its fields and allocates nothing. It never carries record data, a TTL,
`Detail` text, the provider's error code (it is read from a response body and stays on the error),
configuration, or anything else from a request or a response. A source scan in
`tests/conformance.rs` holds every client to this.

The transport emits one event per HTTP attempt at `DEBUG`, target `zonewright::http`, with the
fields `provider` (the ID), `method`, `path` (URL path, no query string), `status` (absent when
there was no answer), `attempt` and `elapsed_ms`. Nothing else in an HTTP provider client logs a
request. The RFC 2136 client emits its own event per DNS exchange at `DEBUG`, target
`zonewright::rfc2136`, with the fields `op` (the operation), `attempt`, `rcode` (absent when there
was no answer) and `elapsed_ms`.

Never written to `tracing`, at any level: request or response bodies, any header, query strings,
`Detail` text (it is derived from a body), TXT values. The proxy setting adds nothing to the event:
neither the proxy's address nor its credentials are written. (`reqwest` itself writes the proxy's
host and port, never its credentials, to the `log` crate at `DEBUG`; the crate does not forward
`log` records.)

`WARN` events exist for conditions an operator should see and carry no request data: no system CA
certificates (target `zonewright::http`); acme-dns about to evict an older value (target
`zonewright::acme_dns`, field `provider`); an inspector name server skipped by the address policy
(target `zonewright::inspector`); a zone listing that holds rrsets the record model cannot represent
(target `zonewright::rrsets`, fields `provider` and `skipped`); a token whose stated lifetime is
implausibly short (target `zonewright::http`, field `lifetime_s`, section 5.7). Every event of the
crate names its target explicitly, so no target is the path of a private module.

A test installs a subscriber at `TRACE`, drives a client through success, 401 and 500 paths with
canary credentials, and asserts that the log is not empty and contains none of the canaries (section
12.2).

### 5.7 Shared helpers for provider families

- `TokenSource`: caches a token obtained by an exchange (Keystone password, IAM JWT, OAuth password
  grant, access-key exchange). The fetch returns the token and its lifetime. The token is renewed
  ahead of time: at the expiry minus `max(10 min, 5 % of the lifetime)`, but at most half the
  lifetime, optionally capped by a maximum age (50 min for Yandex Cloud); a token without a stated
  expiry is assumed to live 1 h, and a stated lifetime longer than 30 days is taken as 30 days. A
  short-lived token is therefore still cached for half its life; a lifetime under two minutes (a
  system clock that runs ahead makes a stated expiry look close) is logged as one `WARN` event per
  token, with the lifetime and nothing else. Every token is kept for at least 30 s
  (`MIN_CACHE_TIME`), whatever lifetime is stated for it (decided by the maintainer on 2026-11-24).
  Without that floor a stated lifetime of zero, which is what an expiry already past on the local
  clock becomes, meant an exchange before every request, one caller at a time under the source's
  lock, for as long as the host clock ran ahead of the provider's by more than the token lives; the
  token itself is good at the provider all that time. The floor trades that for the use of a token
  that really is about to expire for up to 30 s past its stated expiry: the provider then refuses
  it, the refusal invalidates it at once by the rule below, and the cost is at most one refused
  request per token. Expiry timestamps are parsed with the private `jiff` dependency and turned into
  a lifetime at once; the `tokio::time::Instant` deadline is computed when the token is stored.
  Single flight: the fetch runs inside the first caller's future while it holds the source's async
  lock, and the others wait for the lock. If that future is dropped mid-fetch, the lock is released
  with nothing stored and the next waiter fetches; there is no detached task and no state that a
  canceled fetch can leave half-written. Every token has a generation number, and a 401 invalidates
  only the generation the failed request used, so a late 401 for an old token does not discard a
  fresh one. What happens to the request after a 401 is the retry rule of section 5.3. A provider
  that rejects a token in an answer the transport passes on (nic.ru's error 4097 in a `200` body)
  discards exactly the token that answer was sent with (`TokenSource::discard_rejected`: every
  response to a request with a cached token records the token's generation). A connection check
  forces a new exchange with `TokenSource::renew`, which fetches under the source's lock and returns
  the result of that fetch alone, so a cached token never stands in for credentials that are no
  longer accepted. The token cached before is replaced when the exchange succeeds and discarded when
  the exchange refuses the credentials (`Error::Auth` or `Error::Forbidden`). It stays when the
  exchange fails in any other way or the check is canceled: such a failure says nothing about the
  credentials, and discarding a valid token for it would make a check during an outage of the
  identity service fail the operations of the same client, which need no exchange while their token
  is valid.
- `Keystone`: the OpenStack Identity v3 password exchange with project scope, shared by Selectel v2
  and VK Cloud. The request body, which carries the password, is built once into a zeroizing buffer;
  `401` is `Error::Auth`; so is `400`, and a `200` is accepted like the documented `201`: both are
  assumptions, marked in the code, and neither can cause a write.
- `RateGate`: at most one request per configured interval per client, for providers with
  undocumented limits (Beget 1000 ms, nic.ru 500 ms), for EdgeCenter's documented 4 requests per
  second (250 ms) and for reg.ru (3000 ms: the average its documented 1200 requests an hour allow;
  on 2026-12-06 a dozen requests within half a minute were answered with a rate refusal that then
  lasted for many minutes) and Porkbun (1000 ms: on 2026-12-07 about one request a second held for a
  minute three times, while about two a second were refused within minutes) and Timeweb Cloud (60
  ms: on 2026-12-07 reads eight at a time were refused after 175 within 4 s, while one request at a
  time up to 35 in a second and 1073 in a minute were accepted, and one read lists the zone and each
  subdomain); the interval is `min_request_interval_ms`. deSEC does not use it: it paces only its
  writes, with a gate of its own per domain, as its documented limit of 15 rrset writes a minute is
  per domain, and a write that waited there reads the rrset again before it is sent (5000 ms,
  `min_write_interval_ms`; section 11).
- `Poller`: the bounded polling of section 3.7. A look that fails with `RateLimited` or `Transient`
  is followed by another while looks remain; a client's look therefore reports a status it cannot
  read as the end of the polling (`PollStep::Failed`), not as a failed look.
- `pager::collect`: the one page loop, over a cursor the client defines (page number, offset, token,
  Route 53's next name with its type or zone identifier), with the hard limits `MAX_PAGES` = 1000
  and `MAX_LISTING_BYTES` = 64 MiB and `Error::Protocol` for a cursor that does not advance or that
  repeats an earlier one; the helpers `next_page_of_total` and `next_token` compute the common
  cursors. A fetch that has to end a listing for a reason that is neither a last page nor an error
  returns a last page and keeps the reason beside the loop: Route 53's rrset listing does so for a
  zone the API no longer knows, and its lookup of the zones of one name ends at the first zone with
  another name.
- `ZoneCache`: section 3.8. Only the read phase is repeated after a stale identifier: the cache runs
  the client's read and returns the identifier it ended with, and the client performs its write
  afterwards, outside the cache, so a write never runs twice. A write answered "not found" forgets
  the entry and fails; the repeat of the operation starts with a read. `evict`, which `read_zone`
  uses, removes an entry only while it still holds the identifier the request used; `forget` removes
  it whatever it holds, for `check` and for an answer that puts the zone itself in doubt.
- XML reading (Route 53, nic.ru) uses `roxmltree`; XML writing is string building with one escaping
  function.

Time in these helpers is `tokio::time`, so tests run them under a paused clock.
