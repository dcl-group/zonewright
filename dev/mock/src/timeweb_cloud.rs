//! Mock of the Timeweb Cloud API: domains, their subdomains and DNS records, with the `v2`
//! record create, update and delete, the `v1` listings, the `v1` domain answer and the `v1`
//! calls that add and delete a subdomain.
//!
//! By default the mock answers the way the live API was observed to answer on 2026-12-06 (plain
//! requests of a probe against one zone, the source the client cites in its `api.rs`), and the
//! provider's public API description, <https://timeweb.cloud/api-docs> (the OpenAPI document it
//! is rendered from), where nothing was observed. What is neither is invented, listed below and
//! marked so; a test that depends on an invented answer proves only how the client handles that
//! answer, not that the provider gives it.
//!
//! # Observed against the live API on 2026-12-06 (the default)
//!
//! - `GET /api/v1/domains/{fqdn}/dns-records` for a domain holds every TXT record of the domain,
//!   whatever its name, as `{"data": {"subdomain": …, "value": …}, "id", "ttl", "type": "TXT",
//!   "fqdn": "<domain>"}` with `data.subdomain` relative to the domain and `null` at the domain
//!   itself. Of the other records of names below the domain it holds the SRV records only, each
//!   without `data.subdomain` and with the domain in `fqdn`, so without its name. For a name below a
//!   domain it holds the records of the other types at exactly that name (not the TXT records
//!   there, not the records of names below it), each without `data.subdomain` and with `fqdn`,
//!   the name that was asked. It is `200` for a subdomain without such records and for a name
//!   that is no subdomain but holds a record of any type (with an empty list when all it holds
//!   is TXT), and `404` `not_found` "Domain not found" for a name with nothing
//!   ([`SubdomainForm::Observed`]).
//! - An SRV record is created through the path of the name its service belongs to, with
//!   `service`, `protocol`, `priority`, `port` and `host`; a body with `weight` is `400`
//!   `bad_request` with the message `["property weight should not exist"]`. It is listed in the
//!   listing of that name as `{"data": {"host", "port", "priority", "protocol", "service"},
//!   "id", "ttl", "type": "SRV", "fqdn"}`, the protocol in upper case and without `value`, and
//!   with the same identifier in the listing of `<service>.<protocol>.<name>`, with that longer
//!   name as `fqdn`. It is published at the longer name with the weight 0.
//! - A create at a name below the domain whose leftmost label does not begin with an underscore
//!   needs the name to be a subdomain: otherwise `404` `domain_not_found` "Domain not found",
//!   for every type. A name whose leftmost label begins with an underscore needs none and does
//!   not become one ([`SubdomainRule::Observed`]).
//! - `POST /api/v1/domains/{fqdn}/subdomains/{subdomain}` is `201` with `subdomain` (`fqdn`,
//!   `id`, `linked_ip`), and `409` `entity_already_exists` "Entity already exists" for a
//!   subdomain that exists. A new subdomain gets a TXT record `v=spf1 include:_spf.timeweb.ru
//!   ~all` with an identifier of its own ([`Control::set_subdomain_spf`] turns that off).
//!   `DELETE` of the same path is `204` and deletes the records of the subdomain with it. A name
//!   that begins with an underscore cannot be made a subdomain: `400` `bad_subdomain_name`. For
//!   a domain the account does not hold both calls are `404` `entity_not_found`.
//! - A record of a type other than TXT at the domain itself (an MX record) and an SRV record
//!   created through the domain's path are in the domain's `v1` and `v2` listings without
//!   `data.subdomain` and with the domain in `fqdn`; the SRV record also in the listing of its
//!   owner name (observed on 2026-12-08).
//! - A delete or an update through the path of a name that does not exist (no subdomain, no
//!   record of its own) is `404` `domain_not_found`. An SRV record created through an underscore
//!   name that is no subdomain does not make that name exist: its listing is `404`, and the
//!   record is deleted through the path of its owner name.
//! - A record created without `ttl` has TTL 600, in the create's answer and in the listings; an
//!   update without `ttl` sets the TTL to 600 ([`Control::set_default_ttl`]).
//! - `limit` up to 500 is accepted; above it the answer is `400` `bad_request` with the message
//!   `["limit must not be greater than 500"]`. `offset` skips that many records, and
//!   `meta.total` counts all the records of the listing on every page.
//! - `ttl` 0 is `400` `bad_request` `["ttl must be a positive number"]`; 1 to 2147483647 is
//!   stored as sent, a larger number as 2147483647 (observed on 2026-12-07).
//! - A host name (CNAME, MX, SRV) with a trailing dot or of one label is `400`
//!   `validation_error`; one in upper case is stored in lower case (observed on 2026-12-07).
//! - A TXT value with a control character, or of 2100 to 4096 octets, is `400`
//!   `validation_error`; 2048 octets are taken (observed on 2026-12-07). The mock refuses
//!   anything above 2048 octets. Runs of spaces inside a value are stored and
//!   listed as sent; the name servers were seen to serve them as one space, which the mock
//!   does not model (the client never writes such a value).
//! - A create of a TXT record whose value is already at the name is `409` `dns_record_exists`
//!   "Record already exists" (observed on 2026-12-07, when two clients added one value at once;
//!   for other types not observed, and not refused by the mock).
//! - A TXT value with `"`, with `\` or outside ASCII is `400` `validation_error` "Validation
//!   error"; values with spaces, with `;` and of 300 characters are accepted. Spaces at the ends
//!   of a TXT value are trimmed: the answer, the listing and what is published state the value
//!   without them. A value of more than 255 octets is published as strings of 255.
//! - An A or AAAA record at a name that begins with an underscore and is no subdomain is
//!   accepted and listed, and not published: the name servers never served it. CNAME, MX and TXT
//!   records at such names are published.
//! - A wildcard name (`*.w`) is a name like any other: it needs its own subdomain, which the
//!   call that adds a subdomain takes, and is listed by its own name.
//! - A subdomain stays when its last record is deleted (the live tests of 2026-12-06 and
//!   2026-12-07 left their subdomains, empty, after deleting every record in them).
//! - For a domain the account does not have, the domain's answer is `404` `not_found` "Not
//!   found" and its listing `404` `not_found` "Domain not found"; the delete of a subdomain that
//!   does not exist is `404` `not_found` "Domain or subdomain not found" (observed on
//!   2026-12-07).
//! - A delete and an update of a record identifier that does not exist are `404`
//!   `dns_record_not_found` "DNS record not found".
//! - The answer to a create and to an update: `dns_record` with `id`, `type`, `fqdn` of the
//!   domain, `ttl` and `data` with the type's fields and the `subdomain` relative to the domain,
//!   absent at the domain itself.
//! - The error body: `{status_code, error_code, message, response_id}`; `message` is an array
//!   of strings in a `bad_request` and a string in the other errors seen.
//! - MX and CNAME values are stored and listed as sent, without a trailing dot, and published
//!   as absolute names.
//!
//! # From the API description
//!
//! - `GET /api/v1/domains` (`getDomains`): `limit` (integer, default 100), `offset` (integer,
//!   default 0); the answer holds `meta.total` and `domains`, each with `fqdn` and `subdomains`
//!   (each with `fqdn`, `id`, `linked_ip`).
//! - `GET /api/v1/domains/{fqdn}` (`getDomain`): `domain` with `fqdn`, `id` and `subdomains`
//!   (each with `fqdn`, the full name, `id` and `linked_ip`), plus `response_id`.
//! - The per-type objects of the create and the update: `type` and `value` required for `A`,
//!   `AAAA`, `TXT`, `CNAME`; `type`, `value` and `priority` for `MX`; `type`, `service`,
//!   `protocol`, `priority`, `port` and `host` for `SRV`; `ttl` optional everywhere, `app_id`
//!   optional for `A`. A an IPv4 address, AAAA an IPv6 address.
//! - `Authorization: Bearer <token>` is required.
//!
//! The deprecated `v1` create and delete are not served: a client that sends them gets `405` (the
//! listing's path exists for `GET` only) or `404`.
//!
//! # Invented
//!
//! Answers the mock gives where nothing was observed and the description is silent:
//!
//! - what an SRV record whose service belongs to an underscore name does to the zone: the live
//!   name servers were observed to take no change of the zone while such a record exists; the
//!   mock goes on publishing everything, that record included. A known gap, kept on purpose: the
//!   client refuses to write such a record, and a mock-backed test cannot wait for a stalled
//!   publication. The same holds for an SRV record created with a service without an
//!   underscore (`sip`): the live API accepted it (`201`, 2026-12-07), and the name servers of
//!   the zone then took no change at all, for about 16 hours, until that record was deleted
//!   (2026-12-08; the serial moved within 25 minutes of the delete). The mock accepts it and
//!   goes on publishing; the client never writes it;
//! - that the protocols `_udp` and `_tls` are taken like `_tcp` (only `_tcp` was observed
//!   accepted and `_xyz` refused);
//! - an SRV record is updated and deleted through the path of its owner name as well as through
//!   the path of the name it was created through: observed for both paths for a record created
//!   through a subdomain (2026-12-06 and 2026-12-07); a record made with a service without an
//!   underscore only through its owner name (2026-12-08);
//! - a body key outside the type's object: `400` `bad_request` "property … should not exist"
//!   (observed on 2026-12-07 for `foo` in a TXT body, and earlier for `weight` of SRV);
//! - an SRV record follows the rule of every type about subdomains, by the name of its path; a
//!   service is stored as sent, a protocol in upper case;
//! - an update checks its body like a create (the TXT validation included) and changes the
//!   fields of the record's type; an update whose `type` differs from the record's changes the
//!   type (observed on 2026-12-07: TXT into A, `200`);
//! - observed on 2026-12-07 with these messages, all `400` `bad_request`: `limit=0`, `offset=-1`,
//!   `limit=abc`, `ttl` `"abc"`, a `priority` or `port` of 70000. Invented: the message for an
//!   `offset` that is not an integer, and for a `priority` or `port` that is not a number;
//! - how a delete or an update addressed through the path of another name of the same domain is
//!   answered, beyond what was observed on 2026-12-07 (through another underscore name: `404`;
//!   through the subdomain above the record's name: `200`). By default the record is found by
//!   its identifier within the domain whatever name other than an underscore name the path
//!   states, so a client that addresses the wrong name deletes or changes the record
//!   anyway (the destructive reading, [`Addressing::RecordId`]); [`Control::set_addressing`]
//!   switches to `404` for a record that is not at the name of the path
//!   ([`Addressing::OwnName`]);
//! - the texts of the errors that were not observed;
//! - what the name servers serve for a name without TXT records: nothing. The live name servers
//!   were observed to serve the SPF text at the zone's own name although the API lists no such
//!   record, and to answer NXDOMAIN below the zone (live run of 2026-12-06); the mock serves
//!   nothing it does not hold.
//!
//! # Not observed: kept to test that the client does not guess
//!
//! Answer switches for forms the description allows and the live API was not seen to give. They
//! are off by default; a test sets the one it is about:
//!
//! - [`SubdomainForm::Relative`], [`SubdomainForm::Full`] and [`SubdomainForm::OwnFqdn`]: every
//!   listing states every record it holds in one form, whatever the record's type: a
//!   `data.subdomain` relative to the domain (`null` at the domain itself), a `data.subdomain`
//!   that is the full name, or no `data.subdomain` and the record's full name in `fqdn`. With
//!   these forms the listing of a domain holds every record of the domain, subdomains included
//!   (or, with [`ListingScope::OwnName`], only the records at the domain itself); the listing of
//!   a subdomain holds the records at that name and at every name below it; the listing of a
//!   name that is no subdomain is `404`; and an SRV record is listed with its `host` in `value`
//!   and its priority, nothing else;
//! - [`SubdomainRule::Created`]: a create at a name that is not a subdomain makes it one (no TXT
//!   record is added); [`SubdomainRule::Required`]: every name below the domain needs a
//!   subdomain, also one that begins with an underscore;
//! - [`Control::set_default_ttl`] with `None`: a record written without `ttl` has none and is
//!   listed with `"ttl": null`;
//! - [`Control::remove_subdomain`] removes a subdomain and leaves its records;
//! - a record listed with `id` as a whole float (`1001.0`, [`Control::set_float_ids`]) or with a
//!   `null` id ([`Control::set_null_id`]), both allowed by the schema's `number`, `nullable`.
//!
//! ```text
//! let mock = TimewebCloudMock::start(Seed::standard()).await;
//! mock.faults().push(Fault::on("POST", "/api/v2/domains/*/dns-records").status(500));
//! // ... drive the client against mock.base_url() ...
//! assert_eq!(mock.control().txt_values("_acme-challenge.example.org"), ["v1"]);
//! ```
//!
//! The mock is a [`ChangeSource`]: it reports every change of its published records through
//! [`TimewebCloudMock::changes`], the records of one name and type grouped into one rrset (the
//! TTL of the set the smallest of its records, none when no record has one), and a
//! `link::link` serves them over DNS. Published are the records of the account's
//! domains, each at its full name (the domain, or the name relative to it joined with the
//! domain), whether or not its subdomain is listed: the listings are the API's view, a DNS server
//! answers every record of the zone. The form of a value: A and AAAA `value`; TXT `value`, the
//! text itself, as one quoted character-string (split every 255 bytes); CNAME `value` with the
//! trailing dot added (a host name in `value` is absolute); MX as `<priority> <host>.`; SRV, at
//! `<service>.<protocol>.<name>`, as `<priority> 0 <port> <host>.`; any other type as held. Left
//! out: an SRV record without a port (one a test inserted with [`Control::insert_record`]) and
//! records of a domain that is not on the account. The answer switches (the listing form, the
//! listing scope, the identifier forms) change only the API's answers, not what is published.
//! [`Control::reset`] returns the mock to its seed.

// Reason: handlers return an axum `Response` as the error of a `Result` to answer early;
// boxing them would only add noise.
#![allow(clippy::result_large_err)]

use std::collections::{BTreeSet, HashSet};
use std::net::{Ipv4Addr, SocketAddr};
use std::ops::Deref;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use axum::Router;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use serde_json::{Map, Value, json};

use crate::changes::{ChangeSource, Changes, Origin, Published};
use crate::{Faults, MockServer, RequestLog};

/// Path of the API below the server's base URL.
pub const API_PATH: &str = "/api";

/// Largest `limit` the mock accepts (observed: `limit=1000` was refused with "limit must not be
/// greater than 500").
const MAX_LIMIT: u64 = 500;

/// The `limit` of a listing that states none (the description's default).
const DEFAULT_LIMIT: u64 = 100;

/// The TTL of a record written without one (observed).
const DEFAULT_TTL: u64 = 600;

/// The value of the TXT record a new subdomain gets from the provider (observed).
pub const SUBDOMAIN_SPF: &str = "v=spf1 include:_spf.timeweb.ru ~all";

/// The documented create objects: type, required keys, optional keys.
const SHAPES: [(&str, &[&str], &[&str]); 6] = [
    ("A", &["type", "value"], &["ttl", "app_id"]),
    ("AAAA", &["type", "value"], &["ttl"]),
    ("TXT", &["type", "value"], &["ttl"]),
    ("CNAME", &["type", "value"], &["ttl"]),
    ("MX", &["type", "value", "priority"], &["ttl"]),
    (
        "SRV",
        &["type", "service", "protocol", "priority", "port", "host"],
        &["ttl"],
    ),
];

/// The state the mock starts from.
#[derive(Clone, Debug)]
pub struct Seed {
    /// The API token the mock accepts.
    pub token: String,
    /// The domains of the account, without a trailing dot.
    pub domains: Vec<String>,
}

impl Seed {
    /// Token `test-only-token` and the domain `example.org`.
    pub fn standard() -> Self {
        Self {
            token: "test-only-token".into(),
            domains: vec!["example.org".into()],
        }
    }
}

/// Which records a listing holds and how it states their names.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum SubdomainForm {
    /// What the live API was observed to give on 2026-12-06 (the default; module
    /// documentation): the listing of a domain holds its TXT records of every name, with
    /// `data.subdomain` relative to the domain and `fqdn` the domain; the listing of a name
    /// holds the records of the other types at exactly that name, without `data.subdomain` and
    /// with `fqdn` the name that was asked. [`ListingScope`] does not apply.
    Observed,
    /// Not observed; kept to test that the client does not guess. Every record of a listing
    /// with `data.subdomain` relative to the main domain; `null` for the apex.
    Relative,
    /// Not observed; kept to test that the client does not guess. Every record of a listing
    /// with `data.subdomain` as the full name without a trailing dot, the domain's own name for
    /// the apex.
    Full,
    /// Not observed for a whole listing; kept to test that the client does not guess. Every
    /// record of a listing without `data.subdomain` and with its full owner name without a
    /// trailing dot in a top-level `fqdn`, also a TXT record and a record at the domain itself.
    OwnFqdn,
}

/// Which records the listing of a domain holds, for the forms of [`SubdomainForm`] other than
/// [`SubdomainForm::Observed`]. Not observed in either reading.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ListingScope {
    /// Every record of the domain, those of its subdomains included (the default).
    Everything,
    /// Only the records at the domain itself.
    OwnName,
}

/// What a create at a name below the domain needs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum SubdomainRule {
    /// What the live API was observed to do on 2026-12-06 (the default): a name whose leftmost
    /// label does not begin with an underscore must be a subdomain, or the create is `404`
    /// `domain_not_found`; a name whose leftmost label begins with an underscore needs no
    /// subdomain and does not become one.
    Observed,
    /// Not observed; kept to test that the client does not guess. A create at a name that is
    /// not a subdomain makes it one.
    Created,
    /// Not observed; kept to test that the client does not guess. Every name below the domain
    /// must be a subdomain, also one that begins with an underscore.
    Required,
}

/// How a delete or an update finds the record its path names.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Addressing {
    /// By identifier within the domain, whatever subdomain the path names (the default).
    RecordId,
    /// By identifier at the name the path names; a record at another name is `404`.
    OwnName,
}

/// One record as the mock holds it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Record {
    /// The record's identifier.
    pub id: u64,
    /// The main domain, without a trailing dot.
    pub domain: String,
    /// The owner name relative to the domain; empty for the apex.
    pub subdomain: String,
    /// The record type.
    pub rtype: String,
    /// The value (for `SRV`, the `host`).
    pub value: String,
    /// TTL in seconds; `None` for a record without one, which exists only after
    /// [`Control::set_default_ttl`] with `None`.
    pub ttl: Option<u64>,
    /// The MX or SRV priority; `None` for the other types.
    pub priority: Option<u64>,
    /// The SRV port; `None` for the other types.
    pub port: Option<u64>,
    /// The SRV service as sent, such as `_sip`; `None` for the other types.
    pub service: Option<String>,
    /// The SRV protocol in upper case, such as `_TCP`; `None` for the other types.
    pub protocol: Option<String>,
}

impl Record {
    /// The owner name relative to the domain: [`Record::subdomain`], or for an SRV record with
    /// a service and a protocol `<service>.<protocol>` in lower case before it.
    pub fn owner(&self) -> String {
        match (&self.service, &self.protocol) {
            (Some(service), Some(protocol)) => {
                let prefix = format!("{service}.{protocol}").to_lowercase();
                if self.subdomain.is_empty() {
                    prefix
                } else {
                    format!("{prefix}.{}", self.subdomain)
                }
            }
            _ => self.subdomain.clone(),
        }
    }
}

#[derive(Debug)]
struct Inner {
    /// The seed the mock was started with, for [`Control::reset`].
    seed: Seed,
    changes: Changes,
    token: String,
    domains: Vec<String>,
    /// Subdomains: (domain, name relative to it).
    subdomains: BTreeSet<(String, String)>,
    records: Vec<Record>,
    next_id: u64,
    /// Caps `limit`, to force small pages.
    page_cap: Option<u64>,
    form: SubdomainForm,
    float_ids: bool,
    /// Records the listing shows with a `null` id.
    null_ids: HashSet<u64>,
    rule: SubdomainRule,
    scope: ListingScope,
    addressing: Addressing,
    /// The TTL of a record written without one; `None`: such a record has none.
    default_ttl: Option<u64>,
    /// A subdomain added through the API gets the provider's TXT record.
    subdomain_spf: bool,
}

impl Inner {
    /// The state of a mock started with `seed`.
    fn new(seed: Seed, changes: Changes) -> Inner {
        Inner {
            seed: seed.clone(),
            changes,
            token: seed.token,
            domains: seed.domains,
            subdomains: BTreeSet::new(),
            records: Vec::new(),
            next_id: 1000,
            page_cap: None,
            form: SubdomainForm::Observed,
            float_ids: false,
            null_ids: HashSet::new(),
            rule: SubdomainRule::Observed,
            scope: ListingScope::Everything,
            addressing: Addressing::RecordId,
            default_ttl: Some(DEFAULT_TTL),
            subdomain_spf: true,
        }
    }

    /// What a DNS server for the mock's domains would answer (module documentation).
    fn published(&self) -> Published {
        let mut out = Published::new();
        for domain in &self.domains {
            out.zone(domain);
        }
        for record in &self.records {
            if !self
                .domains
                .iter()
                .any(|d| d.eq_ignore_ascii_case(&record.domain))
            {
                continue;
            }
            let host = |value: &str| format!("{}.", value.trim().trim_end_matches('.'));
            let value = match record.rtype.as_str() {
                "TXT" => quoted(&record.value),
                "CNAME" => host(&record.value),
                "MX" => format!("{} {}", record.priority.unwrap_or(0), host(&record.value)),
                "SRV" => match (record.port, &record.service) {
                    (Some(port), Some(_)) => format!(
                        "{} 0 {port} {}",
                        record.priority.unwrap_or(0),
                        host(&record.value)
                    ),
                    // Only the host and the priority are held: not a whole SRV value.
                    _ => continue,
                },
                _ => record.value.clone(),
            };
            // Observed: an A or AAAA record at an underscore name that is no subdomain is never
            // served.
            if matches!(record.rtype.as_str(), "A" | "AAAA")
                && record.subdomain.starts_with('_')
                && !self
                    .subdomains
                    .contains(&(record.domain.clone(), record.subdomain.clone()))
            {
                continue;
            }
            let owner = record.owner();
            let name = if owner.is_empty() {
                record.domain.clone()
            } else {
                format!("{owner}.{}", record.domain)
            };
            let ttl = record.ttl.and_then(|t| u32::try_from(t).ok());
            out.record(&record.domain, &name, &record.rtype, ttl, value);
        }
        out
    }

    /// Reports every published rrset that differs from `before`. Called with the state locked,
    /// after a change.
    fn report(&self, before: &Published, origin: Origin) {
        self.changes.emit_diff(before, &self.published(), origin);
    }

    /// Whether the record `r` is the one the path of `domain` and `rel` (relative to it) names.
    fn addressed(&self, r: &Record, domain: &str, rel: &str, id: u64) -> bool {
        r.id == id
            && r.domain == domain
            && if r
                .service
                .as_deref()
                .is_some_and(|service| !service.starts_with('_'))
            {
                // Observed on 2026-12-07 and 2026-12-08: an SRV record created with the service
                // `sip` (no underscore) was answered `404` `dns_record_not_found` to a delete
                // through the path of the name it was created through, and `204` through the
                // path of its owner name `sip._tcp.<name>`.
                r.owner() == rel
            } else if rel.starts_with('_') {
                // Observed on 2026-12-07 (probe of plain requests): a `PATCH` and a `DELETE` of
                // a TXT record through the path of another underscore name that held a record of
                // its own were `404` `dns_record_not_found`; the `PATCH` through the path of the
                // subdomain above it was `200`.
                r.subdomain == rel || r.owner() == rel
            } else {
                self.addressing == Addressing::RecordId || r.subdomain == rel || r.owner() == rel
            }
    }

    /// The domain of the account that `fqdn` is, or is below, and the name relative to it
    /// (empty for the domain itself). The longest matching domain wins.
    fn locate(&self, fqdn: &str) -> Option<(String, String)> {
        let fqdn = fqdn.to_lowercase();
        self.domains
            .iter()
            .filter_map(|domain| {
                let domain = domain.to_lowercase();
                if fqdn == domain {
                    Some((domain, String::new()))
                } else {
                    fqdn.strip_suffix(&format!(".{domain}"))
                        .map(|rel| (domain.clone(), rel.to_owned()))
                }
            })
            .max_by_key(|(domain, _)| domain.len())
    }

    /// Whether a create at `rel` (relative to `domain`, not empty) may go ahead, by the rule in
    /// force; makes the name a subdomain where the rule says so.
    fn admit(&mut self, domain: &str, rel: &str) -> bool {
        let key = (domain.to_owned(), rel.to_owned());
        if self.subdomains.contains(&key) {
            return true;
        }
        match self.rule {
            SubdomainRule::Observed => rel.starts_with('_'),
            SubdomainRule::Created => {
                self.subdomains.insert(key);
                true
            }
            SubdomainRule::Required => false,
        }
    }

    /// Whether the name `rel` of `domain` exists for a path that names it: the domain itself, a
    /// subdomain, or a name that holds a record. An SRV record is held by its owner name, not
    /// by the name it was created through (observed: the listing of, and a delete through, an
    /// underscore name that only an SRV record was created through are "not found").
    fn exists(&self, domain: &str, rel: &str) -> bool {
        rel.is_empty()
            || self
                .subdomains
                .contains(&(domain.to_owned(), rel.to_owned()))
            || self.records.iter().any(|r| {
                r.domain == domain
                    && (r.owner() == rel || (r.service.is_none() && r.subdomain == rel))
            })
    }

    /// The next record identifier.
    fn new_id(&mut self) -> u64 {
        self.next_id += 1;
        self.next_id
    }
}

/// `text` as quoted character-strings of at most 255 bytes, `"` and `\` escaped.
fn quoted(text: &str) -> String {
    let bytes = text.as_bytes();
    if bytes.is_empty() {
        return "\"\"".to_owned();
    }
    bytes
        .chunks(255)
        .map(|chunk| {
            let mut out = String::from("\"");
            for &byte in chunk {
                match byte {
                    b'"' | b'\\' => {
                        out.push('\\');
                        out.push(char::from(byte));
                    }
                    0x20..=0x7e => out.push(char::from(byte)),
                    _ => out.push_str(&format!("\\{byte:03}")),
                }
            }
            out.push('"');
            out
        })
        .collect::<Vec<_>>()
        .join(" ")
}

type Shared = Arc<Mutex<Inner>>;

fn lock(state: &Shared) -> MutexGuard<'_, Inner> {
    // Every state of the mock is usable; a test that panicked elsewhere must not poison it.
    state.lock().unwrap_or_else(PoisonError::into_inner)
}

/// A running Timeweb Cloud mock. Dereferences to its [`MockServer`] for the request log and the
/// fault queue; [`TimewebCloudMock::control`] reads and changes the state.
#[derive(Debug)]
pub struct TimewebCloudMock {
    server: MockServer,
    control: Control,
}

/// Reads and changes the state of a [`TimewebCloudMock`]. Cheap to clone, so that a fault hook
/// ([`Fault::run`](crate::Fault::run)) can change the state between two requests of a client.
#[derive(Clone, Debug)]
pub struct Control {
    state: Shared,
    changes: Changes,
    log: RequestLog,
    faults: Faults,
}

impl Deref for TimewebCloudMock {
    type Target = MockServer;

    fn deref(&self) -> &MockServer {
        &self.server
    }
}

impl TimewebCloudMock {
    /// Starts the mock with `seed` on `127.0.0.1` with an ephemeral port.
    pub async fn start(seed: Seed) -> Self {
        Self::start_on(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)), seed).await
    }

    /// Starts the mock with `seed` on `addr` ([`MockServer::start_on`]). On an address other than
    /// loopback, for an isolated test network only.
    pub async fn start_on(addr: SocketAddr, seed: Seed) -> Self {
        let changes = Changes::new();
        let state = Arc::new(Mutex::new(Inner::new(seed, changes.clone())));
        let router = Router::new()
            .route("/api/v1/domains", get(domains_list))
            .route("/api/v1/domains/{fqdn}", get(domain_get))
            .route("/api/v1/domains/{fqdn}/dns-records", get(records_list))
            .route(
                "/api/v1/domains/{fqdn}/subdomains/{subdomain}",
                post(subdomain_add).delete(subdomain_delete),
            )
            .route("/api/v2/domains/{fqdn}/dns-records", post(record_create))
            .route(
                "/api/v2/domains/{fqdn}/dns-records/{id}",
                delete(record_delete).patch(record_update),
            )
            .with_state(state.clone());
        let server = MockServer::start_on(addr, router).await;
        let control = Control {
            state,
            changes,
            log: server.log().clone(),
            faults: server.faults().clone(),
        };
        Self { server, control }
    }

    /// The API endpoint, for the client's `base_url`.
    pub fn base_url(&self) -> String {
        self.server.url(API_PATH)
    }

    /// The state control.
    pub fn control(&self) -> &Control {
        &self.control
    }
}

impl ChangeSource for TimewebCloudMock {
    fn changes(&self) -> &Changes {
        &self.control.changes
    }

    fn published(&self) -> Published {
        lock(&self.control.state).published()
    }
}

impl Control {
    /// Runs `f` on the locked state and reports what it changed, with [`Origin::Control`].
    fn change<R>(&self, f: impl FnOnce(&mut Inner) -> R) -> R {
        let mut inner = lock(&self.state);
        let before = inner.published();
        let out = f(&mut inner);
        inner.report(&before, Origin::Control);
        out
    }

    /// Returns the mock to the seed it was started with: its token and domains, no subdomains,
    /// no records, identifiers counted from the start again, the default (observed) listings,
    /// subdomain rule, TTL and addressing, no page cap, an empty request log and no pending
    /// faults. Reports
    /// the removal of every rrset that was published.
    pub fn reset(&self) {
        self.faults.clear();
        self.change(|inner| {
            let seed = inner.seed.clone();
            *inner = Inner::new(seed, inner.changes.clone());
        });
        self.log.clear();
    }

    /// Every record, in creation order.
    pub fn records(&self) -> Vec<Record> {
        lock(&self.state).records.clone()
    }

    /// The values of the TXT records at `name` (absolute, or relative to the first domain), in
    /// creation order.
    pub fn txt_values(&self, name: &str) -> Vec<String> {
        self.txt_records(name)
            .into_iter()
            .map(|r| r.value)
            .collect()
    }

    /// The TXT records at `name`.
    pub fn txt_records(&self, name: &str) -> Vec<Record> {
        let inner = lock(&self.state);
        let domain = inner.domains.first().map_or("", String::as_str);
        let wanted = relative(name, domain);
        inner
            .records
            .iter()
            .filter(|r| r.rtype == "TXT" && r.subdomain == wanted)
            .cloned()
            .collect()
    }

    /// The records of `rtype` at `name` (absolute, or relative to the first domain), in creation
    /// order.
    pub fn records_at(&self, name: &str, rtype: &str) -> Vec<Record> {
        let inner = lock(&self.state);
        let domain = inner.domains.first().map_or("", String::as_str);
        let wanted = relative(name, domain);
        inner
            .records
            .iter()
            .filter(|r| r.rtype == rtype && r.subdomain == wanted)
            .cloned()
            .collect()
    }

    /// The full names of the subdomains, sorted.
    pub fn subdomains(&self) -> Vec<String> {
        lock(&self.state)
            .subdomains
            .iter()
            .map(|(domain, rel)| format!("{rel}.{domain}"))
            .collect()
    }

    /// Adds a record directly, as another writer would. `name` is absolute or relative to the
    /// domain. A name below the domain becomes a subdomain where a create would need one: under
    /// [`SubdomainRule::Observed`] a name whose leftmost label does not begin with an
    /// underscore, under the other rules every name. No TXT record is added for the subdomain.
    /// Without `ttl` the record gets the default TTL ([`Control::set_default_ttl`]). Returns
    /// the record's identifier.
    pub fn insert_record(
        &self,
        domain: &str,
        name: &str,
        rtype: &str,
        value: &str,
        ttl: Option<u64>,
    ) -> u64 {
        self.insert_record_with(domain, name, rtype, value, ttl, None)
    }

    /// [`Control::insert_record`] with a priority.
    pub fn insert_record_with(
        &self,
        domain: &str,
        name: &str,
        rtype: &str,
        value: &str,
        ttl: Option<u64>,
        priority: Option<u64>,
    ) -> u64 {
        self.change(|inner| {
            let id = inner.new_id();
            let subdomain = relative(name, domain);
            let needs = match inner.rule {
                SubdomainRule::Observed => !subdomain.starts_with('_'),
                SubdomainRule::Created | SubdomainRule::Required => true,
            };
            if !subdomain.is_empty() && needs {
                inner
                    .subdomains
                    .insert((domain.to_owned(), subdomain.clone()));
            }
            inner.records.push(Record {
                id,
                domain: domain.to_owned(),
                subdomain,
                rtype: rtype.to_owned(),
                value: value.to_owned(),
                ttl: ttl.or(inner.default_ttl),
                priority,
                port: None,
                service: None,
                protocol: None,
            });
            id
        })
    }

    /// Adds an SRV record directly, as another writer would with a create through the path of
    /// `at` (absolute or relative to the domain): the record of the owner name
    /// `<service>.<protocol>.<at>`. `at` becomes a subdomain as for [`Control::insert_record`].
    /// Returns the record's identifier.
    #[allow(clippy::too_many_arguments)] // Reason: the fields of one SRV record.
    pub fn insert_srv(
        &self,
        domain: &str,
        at: &str,
        service: &str,
        protocol: &str,
        priority: u64,
        port: u64,
        host: &str,
        ttl: Option<u64>,
    ) -> u64 {
        let id = self.insert_record_with(domain, at, "SRV", host, ttl, Some(priority));
        self.change(|inner| {
            if let Some(record) = inner.records.iter_mut().find(|r| r.id == id) {
                record.port = Some(port);
                record.service = Some(service.to_owned());
                record.protocol = Some(protocol.to_uppercase());
            }
        });
        id
    }

    /// Adds a subdomain of `domain` (`name` absolute or relative) to the state: a subdomain as
    /// it is some time after `POST /api/v1/domains/{fqdn}/subdomains/{subdomain}`, without the
    /// TXT record the provider puts at a new one.
    pub fn insert_subdomain(&self, domain: &str, name: &str) {
        let subdomain = relative(name, domain);
        lock(&self.state)
            .subdomains
            .insert((domain.to_owned(), subdomain));
    }

    /// Removes the subdomain `name` of `domain` (absolute or relative) and leaves its records
    /// (what the provider does with them was not observed).
    pub fn remove_subdomain(&self, domain: &str, name: &str) {
        let subdomain = relative(name, domain);
        lock(&self.state)
            .subdomains
            .remove(&(domain.to_owned(), subdomain));
    }

    /// How a delete or an update finds the record its path names.
    pub fn set_addressing(&self, addressing: Addressing) {
        lock(&self.state).addressing = addressing;
    }

    /// Which records the listing of a domain holds, for the forms other than
    /// [`SubdomainForm::Observed`].
    pub fn set_domain_listing_scope(&self, scope: ListingScope) {
        lock(&self.state).scope = scope;
    }

    /// Deletes the record `id` directly, as another writer would.
    pub fn delete_record(&self, id: u64) {
        self.change(|inner| inner.records.retain(|r| r.id != id));
    }

    /// Changes the record `id` in place, keeping its identifier, as another writer would with
    /// the documented `PATCH /api/v2/domains/{fqdn}/dns-records/{record_id}`.
    pub fn update_record(&self, id: u64, value: &str) {
        self.change(|inner| {
            if let Some(record) = inner.records.iter_mut().find(|r| r.id == id) {
                record.value = value.to_owned();
            }
        });
    }

    /// Adds a domain.
    pub fn insert_domain(&self, domain: &str) {
        self.change(|inner| inner.domains.push(domain.to_owned()));
    }

    /// Deletes `domain` with its records and creates it again with the same records under new
    /// identifiers.
    pub fn recreate_domain(&self, domain: &str) {
        let mut inner = lock(&self.state);
        let mut next = inner.next_id;
        for record in inner.records.iter_mut().filter(|r| r.domain == domain) {
            next += 1;
            record.id = next;
        }
        inner.next_id = next;
    }

    /// Caps `limit` at `cap`, so that listings come in small pages.
    pub fn set_page_cap(&self, cap: u64) {
        lock(&self.state).page_cap = Some(cap.max(1));
    }

    /// Which records a listing holds and how it states their names.
    pub fn set_subdomain_form(&self, form: SubdomainForm) {
        lock(&self.state).form = form;
    }

    /// Lists identifiers as whole floats (`1001.0`).
    pub fn set_float_ids(&self, floats: bool) {
        lock(&self.state).float_ids = floats;
    }

    /// The listing shows the record `id` with a `null` identifier.
    pub fn set_null_id(&self, id: u64) {
        lock(&self.state).null_ids.insert(id);
    }

    /// What a create at a name below the domain needs.
    pub fn set_subdomain_rule(&self, rule: SubdomainRule) {
        lock(&self.state).rule = rule;
    }

    /// The TTL of a record written without `ttl`, by a create, by an update or by
    /// [`Control::insert_record`]: 600 by default, as observed. `None` is not observed and kept
    /// to test the client's reading of a record without a TTL: such a record then has none and
    /// is listed with `"ttl": null`.
    pub fn set_default_ttl(&self, ttl: Option<u64>) {
        lock(&self.state).default_ttl = ttl;
    }

    /// Whether a subdomain added through the API gets the provider's TXT record
    /// ([`SUBDOMAIN_SPF`]); true by default, as observed.
    pub fn set_subdomain_spf(&self, spf: bool) {
        lock(&self.state).subdomain_spf = spf;
    }
}

/// `name` relative to `domain`, lowercase, without dots at the ends; empty for the domain
/// itself. A name that does not end with the domain is taken as relative already.
fn relative(name: &str, domain: &str) -> String {
    let name = name.trim().to_lowercase();
    let name = name.strip_suffix('.').unwrap_or(&name);
    let domain = domain.to_lowercase();
    if name == domain || name == "@" {
        String::new()
    } else {
        name.strip_suffix(&format!(".{domain}"))
            .unwrap_or(name)
            .to_owned()
    }
}

/// An error answer in the documented shape; `message` a string or an array of strings.
fn error(status: StatusCode, code: &str, message: Value) -> Response {
    (
        status,
        axum::Json(json!({
            "status_code": status.as_u16(),
            "error_code": code,
            "message": message,
            "response_id": "00000000-0000-0000-0000-00000000mock",
        })),
    )
        .into_response()
}

/// `400` `bad_request`, whose message is an array of strings (observed).
fn bad_request(message: &str) -> Response {
    error(StatusCode::BAD_REQUEST, "bad_request", json!([message]))
}

/// `400` `bad_request` with several messages, as the API states every check a value fails.
fn bad_request_all(messages: &[&str]) -> Response {
    error(StatusCode::BAD_REQUEST, "bad_request", json!(messages))
}

/// `400` `validation_error` "Validation error" (observed for a TXT value the API refuses).
fn validation_error() -> Response {
    error(
        StatusCode::BAD_REQUEST,
        "validation_error",
        json!("Validation error"),
    )
}

/// `404` with `code` and a string message.
fn not_found(code: &str, message: &str) -> Response {
    error(StatusCode::NOT_FOUND, code, json!(message))
}

/// `404` `not_found` "Domain not found" (observed for the listing of a name with nothing).
fn no_domain() -> Response {
    not_found("not_found", "Domain not found")
}

/// `404` `domain_not_found` "Domain not found" (observed for a create at a name that needs a
/// subdomain and is not one).
fn no_subdomain() -> Response {
    not_found("domain_not_found", "Domain not found")
}

/// `404` `dns_record_not_found` "DNS record not found" (observed for a delete and an update).
fn no_record() -> Response {
    not_found("dns_record_not_found", "DNS record not found")
}

/// `Ok` when the request carries the token of the seed.
fn authorize(state: &Shared, headers: &HeaderMap) -> Result<(), Response> {
    let want = format!("Bearer {}", lock(state).token);
    if headers.get("authorization").and_then(|v| v.to_str().ok()) == Some(want.as_str()) {
        Ok(())
    } else {
        Err(error(
            StatusCode::UNAUTHORIZED,
            "unauthorized",
            json!("Unauthorized"),
        ))
    }
}

/// `limit` and `offset` of a listing.
fn paging(state: &Shared, pairs: &[(String, String)]) -> Result<(u64, u64), Response> {
    // Observed on 2026-12-07 (probe of plain requests): `offset=-1` is `["offset must not be
    // less than 0"]`; `limit=abc` is every check of `limit` at once, as below.
    let get = |key: &str, default: u64| -> Result<u64, Response> {
        match pairs.iter().find(|(k, _)| k == key) {
            None => Ok(default),
            Some((_, v)) => v.parse::<u64>().map_err(|_| {
                if v.parse::<i64>().is_ok() {
                    bad_request(&format!("{key} must not be less than 0"))
                } else if key == "limit" {
                    bad_request_all(&[
                        "limit must not be greater than 500",
                        "limit must not be less than 1",
                        "limit must be an integer number",
                    ])
                } else {
                    bad_request_all(&[
                        &format!("{key} must not be less than 0"),
                        &format!("{key} must be an integer number"),
                    ])
                }
            }),
        }
    };
    let limit = get("limit", DEFAULT_LIMIT)?;
    if limit > MAX_LIMIT {
        return Err(bad_request("limit must not be greater than 500"));
    }
    if limit < 1 {
        return Err(bad_request("limit must not be less than 1"));
    }
    let offset = get("offset", 0)?;
    let limit = lock(state).page_cap.map_or(limit, |cap| limit.min(cap));
    Ok((limit, offset))
}

fn take_page(items: Vec<Value>, limit: u64, offset: u64) -> Vec<Value> {
    items
        .into_iter()
        .skip(usize::try_from(offset).unwrap_or(usize::MAX))
        .take(usize::try_from(limit).unwrap_or(usize::MAX))
        .collect()
}

async fn domains_list(
    State(state): State<Shared>,
    headers: HeaderMap,
    Query(pairs): Query<Vec<(String, String)>>,
) -> Response {
    if let Err(response) = authorize(&state, &headers) {
        return response;
    }
    let (limit, offset) = match paging(&state, &pairs) {
        Ok(paging) => paging,
        Err(response) => return response,
    };
    let inner = lock(&state);
    let items: Vec<Value> = inner
        .domains
        .iter()
        .enumerate()
        .map(|(i, d)| {
            let subdomains: Vec<Value> = inner
                .subdomains
                .iter()
                .filter(|(domain, _)| domain == d)
                .enumerate()
                .map(|(j, (_, rel))| {
                    json!({"id": 5000 + j, "fqdn": format!("{rel}.{d}"), "linked_ip": null})
                })
                .collect();
            json!({"id": i + 1, "fqdn": d, "subdomains": subdomains, "linked_ip": null})
        })
        .collect();
    drop(inner);
    let total = items.len();
    axum::Json(json!({
        "meta": {"total": total},
        "domains": take_page(items, limit, offset),
        "response_id": "00000000-0000-0000-0000-00000000mock",
    }))
    .into_response()
}

fn id_json(inner: &Inner, id: u64) -> Value {
    if inner.null_ids.contains(&id) {
        Value::Null
    } else if inner.float_ids {
        // `serde_json` renders a whole float with its fraction: `1001.0`.
        json!(id as f64)
    } else {
        json!(id)
    }
}

/// The `data` fields of a record's type: `value` (and `priority`), or for an SRV record that
/// has them `host`, `port`, `priority`, `protocol` and `service`.
fn type_fields(record: &Record) -> Map<String, Value> {
    let mut data = Map::new();
    if let (Some(port), Some(service), Some(protocol)) =
        (record.port, &record.service, &record.protocol)
    {
        data.insert("host".into(), json!(record.value));
        data.insert("port".into(), json!(port));
        data.insert("priority".into(), json!(record.priority.unwrap_or(0)));
        data.insert("protocol".into(), json!(protocol));
        data.insert("service".into(), json!(service));
        return data;
    }
    data.insert("value".into(), json!(record.value));
    if let Some(priority) = record.priority {
        data.insert("priority".into(), json!(priority));
    }
    data
}

/// A record as an observed listing states it: with `fqdn`, and with `data.subdomain` when
/// `subdomain` gives one (the domain's listing of its TXT records).
fn observed_json(inner: &Inner, record: &Record, fqdn: &str, subdomain: Option<Value>) -> Value {
    let mut data = Map::new();
    if let Some(subdomain) = subdomain {
        data.insert("subdomain".into(), subdomain);
    }
    data.extend(type_fields(record));
    json!({
        "data": data,
        "id": id_json(inner, record.id),
        "ttl": record.ttl,
        "type": record.rtype,
        "fqdn": fqdn,
    })
}

/// The observed listing of the domain itself (`rel` empty) or of the name `rel` below it;
/// `None` for a name that holds nothing and is no subdomain (module documentation).
fn observed_listing(inner: &Inner, domain: &str, rel: &str) -> Option<Vec<Value>> {
    let of_domain = inner.records.iter().filter(|r| r.domain == domain);
    if rel.is_empty() {
        return Some(
            of_domain
                // Observed: the domain's listing also states every SRV record, of whatever
                // name, in the form of a name's listing with the domain in `fqdn`.
                .filter(|r| r.rtype == "TXT" || r.subdomain.is_empty() || r.service.is_some())
                .map(|r| {
                    let subdomain = (r.rtype == "TXT").then(|| {
                        if r.subdomain.is_empty() {
                            Value::Null
                        } else {
                            json!(r.subdomain)
                        }
                    });
                    observed_json(inner, r, domain, subdomain)
                })
                .collect(),
        );
    }
    let fqdn = format!("{rel}.{domain}");
    let items: Vec<Value> = of_domain
        .filter(|r| r.rtype != "TXT" && (r.subdomain == rel || r.owner() == rel))
        .map(|r| observed_json(inner, r, &fqdn, None))
        .collect();
    // Observed: a name that holds TXT records only is answered with an empty list, not `404`;
    // a name that only an SRV record was created through is `404`.
    inner.exists(domain, rel).then_some(items)
}

/// A record as a listing of one of the forms that were not observed states it
/// ([`SubdomainForm::Relative`], [`SubdomainForm::Full`], [`SubdomainForm::OwnFqdn`]).
fn record_json(inner: &Inner, record: &Record) -> Value {
    let full = if record.subdomain.is_empty() {
        json!(record.domain)
    } else {
        json!(format!("{}.{}", record.subdomain, record.domain))
    };
    let subdomain = match (inner.form, record.subdomain.is_empty()) {
        (SubdomainForm::Relative | SubdomainForm::Observed, true) => Value::Null,
        (SubdomainForm::Relative | SubdomainForm::Observed, false) => json!(record.subdomain),
        (SubdomainForm::Full | SubdomainForm::OwnFqdn, _) => full,
    };
    let mut data = Map::new();
    if inner.form != SubdomainForm::OwnFqdn {
        data.insert("subdomain".into(), subdomain.clone());
    }
    // An SRV record with its host in `value` and its priority, nothing else.
    data.insert("value".into(), json!(record.value));
    if let Some(priority) = record.priority {
        data.insert("priority".into(), json!(priority));
    }
    let mut listed = Map::new();
    listed.insert("id".into(), id_json(inner, record.id));
    listed.insert("type".into(), json!(record.rtype));
    listed.insert("ttl".into(), json!(record.ttl));
    listed.insert("data".into(), Value::Object(data));
    if inner.form == SubdomainForm::OwnFqdn {
        listed.insert("fqdn".into(), subdomain);
    }
    Value::Object(listed)
}

/// A record as the `v2` create and update state it: the main domain in `fqdn`, the type's
/// fields and the name relative to the domain in `data.subdomain`, absent at the apex.
fn created_json(record: &Record) -> Value {
    let mut data = type_fields(record);
    if !record.subdomain.is_empty() {
        data.insert("subdomain".into(), json!(record.subdomain));
    }
    json!({
        "id": record.id,
        "type": record.rtype,
        "fqdn": record.domain,
        "data": data,
        "ttl": record.ttl,
    })
}

async fn records_list(
    State(state): State<Shared>,
    headers: HeaderMap,
    Path(fqdn): Path<String>,
    Query(pairs): Query<Vec<(String, String)>>,
) -> Response {
    if let Err(response) = authorize(&state, &headers) {
        return response;
    }
    let (limit, offset) = match paging(&state, &pairs) {
        Ok(paging) => paging,
        Err(response) => return response,
    };
    let inner = lock(&state);
    let Some((domain, rel)) = inner.locate(&fqdn) else {
        return no_domain();
    };
    let items: Vec<Value> = if inner.form == SubdomainForm::Observed {
        match observed_listing(&inner, &domain, &rel) {
            Some(items) => items,
            None => return no_domain(),
        }
    } else {
        if !rel.is_empty() && !inner.subdomains.contains(&(domain.clone(), rel.clone())) {
            return not_found("not_found", "Subdomain not found");
        }
        let below = format!(".{rel}");
        let own_only = inner.scope == ListingScope::OwnName;
        inner
            .records
            .iter()
            .filter(|r| {
                r.domain == domain
                    && if rel.is_empty() {
                        !own_only || r.subdomain.is_empty()
                    } else {
                        r.subdomain == rel || r.subdomain.ends_with(&below)
                    }
            })
            .map(|r| record_json(&inner, r))
            .collect()
    };
    let total = items.len();
    axum::Json(json!({
        "meta": {"total": total},
        "dns_records": take_page(items, limit, offset),
        "response_id": "00000000-0000-0000-0000-00000000mock",
    }))
    .into_response()
}

/// The fields of a create or update body, checked against the documented object of its type.
struct Fields {
    rtype: String,
    /// `value`, or the `host` of an SRV record.
    value: String,
    ttl: Option<u64>,
    priority: Option<u64>,
    port: Option<u64>,
    service: Option<String>,
    protocol: Option<String>,
}

/// The fields of a create or update body, checked against the documented object of its type.
fn create_fields(body: &[u8]) -> Result<Fields, Response> {
    let Ok(Value::Object(body)) = serde_json::from_slice::<Value>(body) else {
        return Err(bad_request("the body is not a JSON object"));
    };
    let rtype = body.get("type").and_then(Value::as_str).unwrap_or("");
    // Observed on 2026-12-07: `NS` was `400` `validation_error`. `CAA` was taken (`201`); the
    // mock does not hold it, the client never writing a type outside the six it documents.
    let Some((_, required, optional)) = SHAPES.iter().find(|(t, _, _)| *t == rtype) else {
        return Err(validation_error());
    };
    for key in *required {
        if body.get(*key).is_none_or(Value::is_null) {
            return Err(bad_request(&format!("{key} is required")));
        }
    }
    if let Some(key) = body
        .keys()
        .find(|k| !required.contains(&k.as_str()) && !optional.contains(&k.as_str()))
    {
        // Observed for `weight` in an SRV body.
        return Err(bad_request(&format!("property {key} should not exist")));
    }
    let text = |key: &str| body.get(key).and_then(Value::as_str).map(str::to_owned);
    let value = if rtype == "SRV" {
        text("host")
    } else {
        text("value")
    };
    let Some(value) = value else {
        return Err(bad_request("value must be a string"));
    };
    let valid = match rtype {
        "A" => value.parse::<std::net::Ipv4Addr>().is_ok(),
        "AAAA" => value.parse::<std::net::Ipv6Addr>().is_ok(),
        _ => !value.is_empty(),
    };
    if !valid {
        return Err(bad_request("value is not valid for the record type"));
    }
    // Observed: a TXT value with `"`, with `\`, outside ASCII or with a control character (a
    // tab, 0x01, 0x7f) is refused, and so are values of 2100, 3000, 4000, 4095 and 4096 octets
    // (2048 were taken). The limit lies between 2049 and 2099 octets; the mock takes 2048 and
    // refuses more (invented for 2049 to 2099).
    if rtype == "TXT"
        && (value.contains(['"', '\\'])
            || !value.is_ascii()
            || value.bytes().any(|b| b < 0x20 || b == 0x7f)
            || value.len() > 2048)
    {
        return Err(validation_error());
    }
    // Observed on 2026-12-07: a host name of a CNAME, MX or SRV record with a trailing dot, or
    // of one label, is refused; one in upper case is stored and listed in lower case.
    let value = if matches!(rtype, "CNAME" | "MX" | "SRV") {
        if value.ends_with('.') || !value.contains('.') {
            return Err(validation_error());
        }
        value.to_lowercase()
    } else {
        value
    };
    // Observed: spaces at the ends of a TXT value are trimmed.
    let value = if rtype == "TXT" {
        value.trim_matches(' ').to_owned()
    } else {
        value
    };
    // Observed on 2026-12-07: a `priority` or `port` of 70000 is `["<key> must not be greater
    // than 65535"]`. Other refusals of these keys are invented.
    let small = |key: &str| -> Result<Option<u64>, Response> {
        match body.get(key) {
            None | Some(Value::Null) => Ok(None),
            Some(v) => match v.as_u64() {
                Some(number) if number <= 65_535 => Ok(Some(number)),
                Some(_) => Err(bad_request(&format!(
                    "{key} must not be greater than 65535"
                ))),
                None => Err(bad_request(&format!(
                    "{key} must be an integer from 0 to 65535"
                ))),
            },
        }
    };
    let priority = small("priority")?;
    let port = small("port")?;
    // Observed on 2026-12-07: `ttl` 0 is refused with this message, `"abc"` with both
    // messages; above 2147483647 it is stored as 2147483647.
    let ttl = match body.get("ttl") {
        None | Some(Value::Null) => None,
        Some(v) => match v.as_u64() {
            Some(0) => return Err(bad_request("ttl must be a positive number")),
            None => {
                return Err(bad_request_all(&[
                    "ttl must be a positive number",
                    "ttl must be an integer number",
                ]));
            }
            Some(ttl) => Some(ttl.min(2_147_483_647)),
        },
    };
    let (service, protocol) = if rtype == "SRV" {
        let (Some(service), Some(protocol)) = (text("service"), text("protocol")) else {
            return Err(bad_request("service and protocol must be strings"));
        };
        // Observed on 2026-12-07 (probe of plain requests): a service of more than 24 characters
        // is `400` `bad_request` with this message; `_SIP` (upper case) and the protocol `_xyz`
        // are `400` `validation_error`; the service `sip`, without an underscore, is `201`.
        if service.chars().count() > 24 {
            return Err(bad_request(
                "service must be shorter than or equal to 24 characters",
            ));
        }
        if service.chars().any(|c| c.is_ascii_uppercase())
            || !matches!(protocol.to_lowercase().as_str(), "_tcp" | "_udp" | "_tls")
        {
            return Err(validation_error());
        }
        // Observed: `_tcp` is stored and listed as `_TCP`, `_sip` as sent.
        (Some(service), Some(protocol.to_uppercase()))
    } else {
        (None, None)
    };
    Ok(Fields {
        rtype: rtype.to_owned(),
        value,
        ttl,
        priority,
        port,
        service,
        protocol,
    })
}

async fn record_create(
    State(state): State<Shared>,
    headers: HeaderMap,
    Path(fqdn): Path<String>,
    body: axum::body::Bytes,
) -> Response {
    if let Err(response) = authorize(&state, &headers) {
        return response;
    }
    let mut inner = lock(&state);
    let Some((domain, rel)) = inner.locate(&fqdn) else {
        return no_subdomain();
    };
    let fields = match create_fields(&body) {
        Ok(fields) => fields,
        Err(response) => return response,
    };
    if !rel.is_empty() && !inner.admit(&domain, &rel) {
        return no_subdomain();
    }
    // Observed on 2026-12-07: a TXT record whose value is already at the name is refused. Not
    // observed for the other types, so the mock refuses only TXT.
    let exists = fields.rtype == "TXT"
        && inner.records.iter().any(|r| {
            r.domain == domain && r.subdomain == rel && r.rtype == "TXT" && r.value == fields.value
        });
    if exists {
        return error(
            StatusCode::CONFLICT,
            "dns_record_exists",
            json!("Record already exists"),
        );
    }
    let record = Record {
        id: inner.new_id(),
        domain,
        subdomain: rel,
        rtype: fields.rtype,
        value: fields.value,
        ttl: fields.ttl.or(inner.default_ttl),
        priority: fields.priority,
        port: fields.port,
        service: fields.service,
        protocol: fields.protocol,
    };
    let created = created_json(&record);
    let before = inner.published();
    inner.records.push(record);
    inner.report(&before, Origin::Api);
    (
        StatusCode::CREATED,
        axum::Json(json!({
            "dns_record": created,
            "response_id": "00000000-0000-0000-0000-00000000mock",
        })),
    )
        .into_response()
}

/// The domain of the account spelled `fqdn`, as the mock holds it.
fn own_domain(inner: &Inner, fqdn: &str) -> Option<String> {
    let fqdn = fqdn.to_lowercase();
    inner
        .domains
        .iter()
        .find(|d| d.to_lowercase() == fqdn)
        .cloned()
}

async fn subdomain_add(
    State(state): State<Shared>,
    headers: HeaderMap,
    Path((fqdn, subdomain)): Path<(String, String)>,
) -> Response {
    if let Err(response) = authorize(&state, &headers) {
        return response;
    }
    let mut inner = lock(&state);
    let Some(domain) = own_domain(&inner, &fqdn) else {
        return not_found("entity_not_found", "Entity not found");
    };
    let rel = subdomain.trim_matches('.').to_lowercase();
    if rel.is_empty() {
        return bad_request("subdomain must not be empty");
    }
    // Observed: a name that begins with an underscore cannot be made a subdomain.
    if rel.starts_with('_') {
        return error(
            StatusCode::BAD_REQUEST,
            "bad_subdomain_name",
            json!("Bad subdomain name"),
        );
    }
    if !inner.subdomains.insert((domain.clone(), rel.clone())) {
        return error(
            StatusCode::CONFLICT,
            "entity_already_exists",
            json!("Entity already exists"),
        );
    }
    if inner.subdomain_spf {
        // Observed: the provider puts this TXT record at a new subdomain.
        let before = inner.published();
        let record = Record {
            id: inner.new_id(),
            domain: domain.clone(),
            subdomain: rel.clone(),
            rtype: "TXT".to_owned(),
            value: SUBDOMAIN_SPF.to_owned(),
            ttl: inner.default_ttl,
            priority: None,
            port: None,
            service: None,
            protocol: None,
        };
        inner.records.push(record);
        inner.report(&before, Origin::Api);
    }
    (
        StatusCode::CREATED,
        axum::Json(json!({
            "subdomain": {"id": 5000, "fqdn": format!("{rel}.{domain}"), "linked_ip": null},
            "response_id": "00000000-0000-0000-0000-00000000mock",
        })),
    )
        .into_response()
}

async fn subdomain_delete(
    State(state): State<Shared>,
    headers: HeaderMap,
    Path((fqdn, subdomain)): Path<(String, String)>,
) -> Response {
    if let Err(response) = authorize(&state, &headers) {
        return response;
    }
    let mut inner = lock(&state);
    let Some(domain) = own_domain(&inner, &fqdn) else {
        return not_found("entity_not_found", "Entity not found");
    };
    let rel = subdomain.trim_matches('.').to_lowercase();
    if !inner.subdomains.remove(&(domain.clone(), rel.clone())) {
        // Observed on 2026-12-07 for a subdomain that does not exist.
        return not_found("not_found", "Domain or subdomain not found");
    }
    // Observed: the records of the subdomain are deleted with it.
    let before = inner.published();
    inner
        .records
        .retain(|r| !(r.domain == domain && r.subdomain == rel));
    inner.report(&before, Origin::Api);
    StatusCode::NO_CONTENT.into_response()
}

async fn record_delete(
    State(state): State<Shared>,
    headers: HeaderMap,
    Path((fqdn, id)): Path<(String, String)>,
) -> Response {
    if let Err(response) = authorize(&state, &headers) {
        return response;
    }
    let mut inner = lock(&state);
    let Some((domain, rel)) = inner.locate(&fqdn) else {
        return no_domain();
    };
    let Ok(id) = id.parse::<u64>() else {
        return bad_request("record_id must be an integer");
    };
    if !inner.exists(&domain, &rel) {
        return no_subdomain();
    }
    let published = inner.published();
    let before = inner.records.len();
    let doomed: Vec<u64> = inner
        .records
        .iter()
        .filter(|r| inner.addressed(r, &domain, &rel, id))
        .map(|r| r.id)
        .collect();
    inner.records.retain(|r| !doomed.contains(&r.id));
    if inner.records.len() == before {
        return no_record();
    }
    inner.report(&published, Origin::Api);
    StatusCode::NO_CONTENT.into_response()
}

async fn record_update(
    State(state): State<Shared>,
    headers: HeaderMap,
    Path((fqdn, id)): Path<(String, String)>,
    body: axum::body::Bytes,
) -> Response {
    if let Err(response) = authorize(&state, &headers) {
        return response;
    }
    let mut inner = lock(&state);
    let Some((domain, rel)) = inner.locate(&fqdn) else {
        return no_domain();
    };
    let Ok(id) = id.parse::<u64>() else {
        return bad_request("record_id must be an integer");
    };
    let fields = match create_fields(&body) {
        Ok(fields) => fields,
        Err(response) => return response,
    };
    if !inner.exists(&domain, &rel) {
        return no_subdomain();
    }
    let Some(index) = inner
        .records
        .iter()
        .position(|r| inner.addressed(r, &domain, &rel, id))
    else {
        return no_record();
    };
    let before = inner.published();
    // Observed: an update without `ttl` sets the TTL to 600.
    let default_ttl = inner.default_ttl;
    let Some(record) = inner.records.get_mut(index) else {
        return no_record();
    };
    // Observed on 2026-12-07: a `PATCH` of a TXT record with `{"type": "A", ...}` was `200` and
    // the record became an A record.
    record.rtype = fields.rtype;
    record.value = fields.value;
    record.ttl = fields.ttl.or(default_ttl);
    record.priority = fields.priority;
    record.port = fields.port;
    record.service = fields.service;
    record.protocol = fields.protocol;
    let updated = created_json(record);
    inner.report(&before, Origin::Api);
    axum::Json(json!({
        "dns_record": updated,
        "response_id": "00000000-0000-0000-0000-00000000mock",
    }))
    .into_response()
}

async fn domain_get(
    State(state): State<Shared>,
    headers: HeaderMap,
    Path(fqdn): Path<String>,
) -> Response {
    if let Err(response) = authorize(&state, &headers) {
        return response;
    }
    let inner = lock(&state);
    let fqdn = fqdn.to_lowercase();
    let Some((index, domain)) = inner
        .domains
        .iter()
        .enumerate()
        .find(|(_, d)| d.to_lowercase() == fqdn)
    else {
        // Observed on 2026-12-07 for a domain the account does not have.
        return not_found("not_found", "Not found");
    };
    let subdomains: Vec<Value> = inner
        .subdomains
        .iter()
        .filter(|(d, _)| d == domain)
        .enumerate()
        .map(|(j, (_, rel))| {
            json!({"id": 5000 + j, "fqdn": format!("{rel}.{domain}"), "linked_ip": null})
        })
        .collect();
    axum::Json(json!({
        "domain": {"id": index + 1, "fqdn": domain, "subdomains": subdomains, "linked_ip": null},
        "response_id": "00000000-0000-0000-0000-00000000mock",
    }))
    .into_response()
}
