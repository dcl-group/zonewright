//! `zonewright`: manage DNS zones at DNS hosting providers.
//!
//! The crate knows how to talk to providers and how to observe DNS. What records should exist,
//! and when, is the business of the application that uses it; the crate persists nothing.
//!
//! # Overview
//!
//! - Names and records: [`DomainName`] for zone and owner names, [`TargetName`] for names inside
//!   record data, [`RecordType`], [`Ttl`] and [`RrsetTtl`] (a number or the provider's default),
//!   [`RecordData`] in normalized zone-file text, and [`RrSet`], the unit of every record
//!   operation. Typed views exist for [`Txt`], [`Mx`], [`Srv`], [`Caa`], [`Tlsa`], [`Svcb`],
//!   [`Soa`], [`Sshfp`] and [`Ds`]. A TXT record is its joined value by default;
//!   [`CharacterStrings`] and [`TxtBoundaries::Kept`] read and write it as its character-strings
//!   where a provider offers that.
//! - Zone-level records: [`Provider::get_soa`] and [`Provider::update_soa`] read and change the
//!   fields of a zone's SOA ([`SoaFields`]); the NS rrset at the zone apex is written with
//!   [`Provider::set_rrset`] where [`Capabilities::apex_ns`] allows it. A DS rrset belongs in
//!   the parent zone and is never written at a zone apex ([`Ds`]).
//! - Providers: [`ProviderId`] names a provider and is what an application stores;
//!   [`ProviderMeta`] describes its configuration fields and [`Capabilities`] in every build. The
//!   [`Provider`] trait is implemented by each client in [`providers`], and [`AnyProvider`]
//!   dispatches to the clients compiled into this build.
//! - [`Context`] is the state shared by all clients of a process: the HTTP client, the per-name
//!   locks and the process-local memory of the providers that need one.
//! - [`Error`] is the error of every provider operation; [`ErrorKind`] has stable identifiers.
//! - [`dns01`] holds the DNS-01 helpers: the challenge name, CNAME chains and zone selection.
//! - [`StopSignal`] and [`Stoppable`] end calls early at safe points: a shutdown, or a budget for
//!   a job, with a typed result ([`Error::Stopped`]) instead of a dropped future.
//!
//! # Features
//!
//! No feature is enabled by default. Each provider is its own feature, named like its ID
//! (`cloudflare`, `selectel_v2`, ...); `all-providers` enables them all. `inspector` enables the
//! propagation inspector. `socks` enables SOCKS5 proxies ([`HttpProxy`]), and
//! `platform-verifier` the operating system's trust store ([`TrustRoots::Platform`]); neither is
//! enabled by another feature. Features whose names start with two underscores are internal and
//! not part of the public API.
//!
//! Every provider client needs a `tokio` runtime.
//!
//! # Observability
//!
//! The crate emits `tracing` events only; it installs no subscriber.
//!
//! Every call of a [`Provider`] method on a client of this crate emits exactly one event when it
//! ends, whether the call goes to the typed client or through [`AnyProvider`]: level `DEBUG`,
//! target `zonewright::operation`, message `provider operation`, with these fields:
//!
//! - `provider`: the provider ID ([`ProviderId::as_str`]).
//! - `operation`: the method ([`Operation::as_str`]: `check`, `list_zones`, `add_txt_value`, ...).
//! - `zones`: for `check`, the number of zones given.
//! - `zone`: the zone, for every operation that takes one.
//! - `name` and `rtype`: the owner name and the record type, for the operations on one rrset
//!   (`rtype` is `TXT` for the TXT value operations).
//! - `outcome`: `ok`, the error's kind ([`ErrorKind::as_str`]; `stopped` for a call a
//!   [`StopSignal`] ended), or `canceled`.
//! - `elapsed_ms`: the wall time of the call in milliseconds.
//!
//! A failed operation is reported at `DEBUG` as well: the error goes to the caller, who decides
//! how loud it is. An unsupported operation is reported too, with `outcome` `unsupported`. A call
//! whose future is dropped before it completes (the application's own timeout, for example) is
//! reported when it is dropped, with `outcome` `canceled` and the time up to the drop: its
//! requests may have been sent, a write among them, and no error exists to say so. `canceled` is
//! not the identifier of an error kind. A future that is dropped without ever being polled has
//! not started and reports nothing. The
//! event never carries a record value or any other record data, a TTL, the text of an error, the
//! provider's error code (it comes from a response body; the caller has it on the error, through
//! [`Error::provider_code`]), the client's configuration, or anything else from a request or a
//! response; zone and owner names, which the caller passed in, are included. An implementation
//! of [`Provider`] outside the crate emits nothing.
//!
//! Below the operation, the HTTP transport emits one `DEBUG` event per attempt (target
//! `zonewright::http`: provider, method, path without the query string, status when there was an
//! answer, attempt, elapsed_ms) and the RFC 2136 client one per DNS exchange (target
//! `zonewright::rfc2136`). Request and response bodies and headers are never written to `tracing`,
//! at any level.
//!
//! `WARN` events report conditions an operator should see and carry no request data. Each has a
//! fixed target: `zonewright::http` (no system CA certificates are available; a provider issued a
//! token with an implausibly short lifetime), `zonewright::rrsets` (a zone listing holds rrsets
//! the record model cannot represent), `zonewright::acme_dns` (a send displaces the oldest value
//! this process sent to an acme-dns server for the name) and `zonewright::inspector` (described
//! in the `inspector` module).

pub mod dns01;
#[cfg(feature = "inspector")]
pub mod inspector;
pub mod name;
pub mod providers;
pub mod record;

mod context;
mod error;
mod id;
mod meta;
mod provider;
mod staged;
mod stop;

mod locks;
mod redact;
// Shared code of the provider clients is compiled with the internal feature that names its layer
// (`Cargo.toml`, design section 9.1); each provider feature enables the layers its client uses.
//
// The TXT value layer is the shared implementation of the clients' TXT value operations;
// compiled with every provider client.
#[cfg(feature = "__provider")]
mod values;

// The operation event of every client's trait methods; compiled with every provider client.
#[cfg(feature = "__provider")]
mod operation;

// What a call did before it failed (`Error::maybe_applied`): the transports report to it and the
// operation reads it, so it is compiled with either.
#[cfg(any(feature = "__provider", feature = "__http"))]
mod applied;

// A value carried by one future and reachable from the code it calls: what `applied` and the
// page loop of the transport are built on.
#[cfg(any(feature = "__provider", feature = "__http"))]
mod scoped;

// The record-level layer is the shared implementation of the clients' record-level operations;
// compiled with the providers whose clients implement them.
#[cfg(feature = "__rrsets")]
mod rrsets;

// The SOA layer (design section 3.10): `get_soa` and `update_soa` over a private trait.
#[cfg(feature = "__rrsets")]
mod soa;

#[cfg(feature = "__http")]
mod http;

// The time bounds of design section 3.7: the public `TimeBound`, and the primitives every
// client's figures are built from; nic.ru's chains live next to it.
mod bounds;

// The cap on the calls of one client that run at a time; compiled with every provider client.
#[cfg(feature = "__provider")]
mod admission;

#[cfg(feature = "__crypto")]
mod crypto;

// `platform-verifier` without an HTTP provider builds the dependency but has no transport to use
// it in; this keeps Cargo's `unused_dependencies` lint quiet in that build.
#[cfg(all(feature = "platform-verifier", not(feature = "__http")))]
use rustls_platform_verifier as _;

// `__xml` without a provider that parses XML builds the dependency but has no code that uses it;
// this keeps the same lint quiet in that build.
#[cfg(all(feature = "__xml", not(any(feature = "nicru", feature = "route53"))))]
use roxmltree as _;

pub use bounds::{Bound, TimeBound, Unbounded};
pub use context::{Context, ContextOptions, HttpProxy, TrustRoots};
pub use error::{Error, ErrorKind, Operation, OperationPart, ProviderCode, StopCause};
pub use id::{ProviderId, UnknownProviderId};
pub use meta::{
    AddedWhen, ApexNs, Capabilities, ConfigField, FieldConstraint, FieldKind, JsonShape,
    Preconditions, ProviderAddedRecord, ProviderDefaultTtl, ProviderMeta, ReadinessPolicy,
    SoaSerial, TtlSupport, TxtBoundarySupport, TypeSet, ValueGuarantee,
};
pub use name::{DomainName, NameError, TargetName};
pub use provider::{
    AddOutcome, CheckReport, DeleteOutcome, Expect, Provider, RemoveOutcome, SetOutcome,
    SkipReason, SkippedRrset, ZoneCheck, ZoneInfo, ZoneListing,
};
pub use providers::AnyProvider;
pub use record::{
    Caa, CharacterStrings, Ds, Mx, RecordData, RecordError, RecordType, RrSet, RrsetTtl, Soa,
    SoaField, SoaFields, Srv, Sshfp, SvcParam, Svcb, Tlsa, Ttl, Txt, TxtBoundaries,
};
pub use redact::Detail;
pub use staged::{
    PendingResolution, Rejection, Resolution, Settled, StagedChange, StagedMark, StagedState,
};
pub use stop::{StopSignal, Stoppable};

/// Compiles the examples of the README as documentation tests when the features they use are on.
#[cfg(all(doctest, feature = "cloudflare", feature = "inspector"))]
#[doc = include_str!("../README.md")]
struct ReadmeExamples;
