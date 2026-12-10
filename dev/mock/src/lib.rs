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
//! - [`soa::ZoneSoa`]: the SOA of a zone kept as zone settings, for the provider mocks whose API
//!   keeps it so, with the provider's serial policy, published as a record for the link.
//!
//! Every server listens on `127.0.0.1` with an ephemeral port when started with `start`, and on
//! an address the test gives with `start_on` ([`MockServer::start_on`],
//! [`dns::DnsMock::start_on`], and the `start_on` of each provider mock), for example `0.0.0.0`
//! with a fixed port, so that an application or an ACME server in another container can reach
//! it. A bind to an address other than loopback is meant for an isolated test network.
//!
//! # A panic in a mock
//!
//! A panic of a mock's own code while it serves a request must not look like a fault a test
//! injected. What each server does with one:
//!
//! - [`MockServer`], and with it every HTTP provider mock and the echo server: the request is
//!   answered `500` with a body that says so, and the [`RequestLog`] entry gets the status.
//! - [`rfc2136::Rfc2136Mock`]: the query or update is answered SERVFAIL, signed when the request
//!   names a key the mock knows, and the list of requests shows that RCODE.
//! - [`dns::DnsMock`]: the query is answered SERVFAIL. Its log holds queries, not answers, so
//!   the panic shows in the answer and in the output of the test.
//! - [`proxy::ProxyServer`] and [`socks::SocksServer`]: not caught. The task of the connection
//!   ends and the client sees the connection closed, as with [`proxy::Behavior::Close`]. A proxy
//!   has no answer of its own to give once it relays, and neither runs code a test supplies.
//!
//! The details and the limits are in the documentation of each server. The panic message is
//! printed by the panic hook in every case.
//!
//! # Stopping
//!
//! Every server stops when its handle is dropped. [`dns::DnsMock`], [`rfc2136::Rfc2136Mock`],
//! [`proxy::ProxyServer`] and [`socks::SocksServer`] then close their open connections at once,
//! whatever state they are in, and answer nothing more; a [`MockServer`], and with it every HTTP
//! provider mock, stops accepting and closes each connection once its current request is done.
//!
//! # Cargo features
//!
//! Every mock and every server is behind a cargo feature, and all of them are on by default:
//! `zonewright-mock = "0.5"` in `[dev-dependencies]` gets the whole crate. A test build that
//! needs a few of them turns the default off and names them, and the other mocks and the
//! dependencies only they need are not compiled:
//!
//! ```toml
//! [dev-dependencies]
//! zonewright-mock = { version = "0.5", default-features = false, features = ["cloudflare", "dns"] }
//! ```
//!
//! - One feature per provider mock, with the name of the provider's feature in `zonewright`,
//!   which is also the name of the mock's module: `acme_dns`, `azure_dns`, `beget`, `cloud_ru`,
//!   `cloudflare`, `desec`, `digitalocean`, `dnsimple`, `edgecenter`, `gandi`, `gcore`, `godaddy`,
//!   `google_cloud`, `hetzner`, `nicru`, `ovh`, `porkbun`, `regru`, `rfc2136`, `route53`,
//!   `selectel_v2`, `timeweb_cloud`, `vk_cloud`, `yandex_360`, `yandex_cloud`. Every one of them
//!   except `rfc2136`, which is a DNS server of its own, enables `http`.
//! - `http`: the HTTP server the provider mocks are built on — [`MockServer`], [`RequestLog`],
//!   [`LoggedRequest`], [`Fault`], [`Faults`] and the re-exports of [`axum`] and [`serde_json`]
//!   — and the echo server ([`echo`]). It brings `axum` and `serde_json`, whose types appear in
//!   the public signatures of the HTTP mocks; a test uses the re-exports to get the versions the
//!   mock is built with.
//! - `dns`: [`dns::DnsMock`] and [`link`]. It brings `hickory-proto`.
//! - `proxy`: the two proxies, [`proxy::ProxyServer`] and [`socks::SocksServer`].
//! - `all`: every feature above. It is the only default feature.
//!
//! [`changes`] needs no feature. `aws-lc-rs`, which needs a C compiler, is built only for the
//! mocks that check a signature themselves (`google_cloud`, `ovh`, `rfc2136`, `route53`,
//! `yandex_cloud`), `roxmltree` only for `nicru` and `route53`. Without any feature the crate
//! holds [`changes`] alone.
//!
//! The pages on docs.rs are built with every feature. An item is not labeled with the feature it
//! needs: it is the feature of its module, as listed above, and for the items at the crate root
//! `http`.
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
//! documentation, with a reference in the module. In `Cargo.toml` the mock gets a feature of its
//! own that enables `http` and whatever else it needs, and a place in `all`.
//!
//! The example needs the feature `http`.
//!
#![cfg_attr(feature = "http", doc = "```")]
#![cfg_attr(not(feature = "http"), doc = "```ignore")]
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
//!
// Where a link above leads when the feature of its item is off: the item is not in the build,
// so the link goes to "Cargo features", which names the feature. With the feature on, the link
// resolves to the item. So the docs build with warnings denied for every feature alone.
#![cfg_attr(
    not(feature = "http"),
    doc = "[`echo`]: #cargo-features\n\
           [`MockServer`]: #cargo-features\n\
           [`MockServer::start`]: #cargo-features\n\
           [`MockServer::start_on`]: #cargo-features\n\
           [`RequestLog`]: #cargo-features\n\
           [`LoggedRequest`]: #cargo-features\n\
           [`Fault`]: #cargo-features\n\
           [`Faults`]: #cargo-features\n\
           [`axum`]: #cargo-features\n\
           [`axum::Router`]: #cargo-features\n\
           [`serde_json`]: #cargo-features"
)]
#![cfg_attr(
    not(feature = "dns"),
    doc = "[`dns::DnsMock`]: #cargo-features\n\
           [`dns::DnsMock::start_on`]: #cargo-features\n\
           [`dns::Fault`]: #cargo-features\n\
           [`link`]: #cargo-features\n\
           [`link::link`]: #cargo-features\n\
           [`link::Link::hold`]: #cargo-features\n\
           [`link::Link::release`]: #cargo-features\n\
           [`link::LinkOptions::delay`]: #cargo-features"
)]
#![cfg_attr(
    not(feature = "proxy"),
    doc = "[`proxy::ProxyServer`]: #cargo-features\n\
           [`proxy::Behavior::Close`]: #cargo-features\n\
           [`socks::SocksServer`]: #cargo-features"
)]
#![cfg_attr(
    not(feature = "rfc2136"),
    doc = "[`rfc2136::Rfc2136Mock`]: #cargo-features"
)]
#![cfg_attr(not(feature = "selectel_v2"), doc = "[`selectel_v2`]: #cargo-features")]
#![cfg_attr(not(feature = "cloudflare"), doc = "[`cloudflare`]: #cargo-features")]

pub mod changes;
#[cfg(feature = "http")]
mod conn;
#[cfg(feature = "http")]
pub mod echo;
#[cfg(feature = "http")]
mod fault;
#[cfg(feature = "dns")]
pub mod link;
#[cfg(feature = "http")]
mod log;
#[cfg(feature = "http")]
mod server;
pub mod soa;

#[cfg(feature = "dns")]
pub mod dns;
#[cfg(feature = "proxy")]
pub mod proxy;
#[cfg(feature = "proxy")]
pub mod socks;

#[cfg(feature = "acme_dns")]
pub mod acme_dns;
#[cfg(feature = "azure_dns")]
pub mod azure_dns;
#[cfg(feature = "beget")]
pub mod beget;
#[cfg(feature = "cloud_ru")]
pub mod cloud_ru;
#[cfg(feature = "cloudflare")]
pub mod cloudflare;
#[cfg(feature = "desec")]
pub mod desec;
#[cfg(feature = "digitalocean")]
pub mod digitalocean;
#[cfg(feature = "dnsimple")]
pub mod dnsimple;
#[cfg(feature = "edgecenter")]
pub mod edgecenter;
#[cfg(feature = "gandi")]
pub mod gandi;
#[cfg(feature = "gcore")]
pub mod gcore;
#[cfg(any(feature = "gcore", feature = "edgecenter"))]
mod gcore_shared;
#[cfg(feature = "godaddy")]
pub mod godaddy;
#[cfg(feature = "google_cloud")]
pub mod google_cloud;
#[cfg(feature = "hetzner")]
pub mod hetzner;
#[cfg(feature = "nicru")]
pub mod nicru;
#[cfg(feature = "ovh")]
pub mod ovh;
#[cfg(feature = "porkbun")]
pub mod porkbun;
#[cfg(feature = "regru")]
pub mod regru;
#[cfg(feature = "rfc2136")]
pub mod rfc2136;
#[cfg(feature = "route53")]
pub mod route53;
#[cfg(feature = "selectel_v2")]
pub mod selectel_v2;
#[cfg(feature = "timeweb_cloud")]
pub mod timeweb_cloud;
#[cfg(feature = "vk_cloud")]
pub mod vk_cloud;
#[cfg(feature = "yandex_360")]
pub mod yandex_360;
#[cfg(feature = "yandex_cloud")]
pub mod yandex_cloud;

#[cfg(feature = "http")]
pub use axum;
#[cfg(feature = "http")]
pub use fault::{Fault, Faults};
#[cfg(feature = "http")]
pub use log::{LoggedRequest, RequestLog};
#[cfg(feature = "http")]
pub use serde_json;
#[cfg(feature = "http")]
pub use server::MockServer;
