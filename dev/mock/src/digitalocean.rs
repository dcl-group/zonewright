//! Mock of the DigitalOcean API v2 (domains and domain records).
//!
//! Shapes follow the provider's documentation, the same sources the client cites:
//!
//! - Domains: <https://docs.digitalocean.com/reference/api/reference/domains/>: `GET /v2/domains`
//!   (`per_page` 1 to 200, default 20; `page` from 1; the answer holds `domains`, `links` and a
//!   required `meta` with `total`) and `GET /v2/domains/{domain_name}` (`404` `not_found`).
//! - Domain Records: <https://docs.digitalocean.com/reference/api/reference/domain-records/>: list
//!   (`name` is a fully qualified record name, `type`, `per_page`, `page`; `404` documented),
//!   create (`type` required, and for TXT also `name` and `data`, per the OpenAPI description's
//!   `domain_record_txt`; `ttl` optional; answers `201` with a `domain_record` that has the
//!   generated `id`; `404` documented), update by PATCH (`200` with the `domain_record`, `404`
//!   documented; the body's schema requires only `type`), delete (`204` with an empty body,
//!   `404` when missing),
//!   error bodies `{id, message, request_id}` with the ids `unauthorized`, `not_found`,
//!   `too_many_requests`, `server_error`; answers state record names relative to the domain,
//!   `@` for the apex (the reference's examples).
//! - Record fields per type (OpenAPI `models/domain_record.yml` and
//!   `models/domain_record_types.yml`, commit `9981928`): `data` and `name` required for A, AAAA,
//!   CNAME, TXT, NS, SRV and CAA; `priority` required for MX and SRV, `port` for SRV, `flags`
//!   and `tag` for CAA; `flags` "between 0-255"; `tag` "issue", "issuewild" or "iodef"; fields
//!   that do not apply are `null` in answers. SOA "Can only have ttl changed, cannot be deleted"
//!   (the API's record type table).
//! - CAA (DNS limits page): neither `;` as the value nor name-value parameters after the CA name
//!   are supported.
//! - DNS limits: <https://docs.digitalocean.com/products/networking/dns/details/limits/>: "All
//!   DNS records require a minimum TTL value of 30 seconds".
//! - Account: <https://docs.digitalocean.com/reference/api/reference/account/>: `GET /v2/account`
//!   answers `{"account": {...}}`, `401` for a token that is not accepted.
//!
//! Observed against the live API of DigitalOcean (plain requests of 2026-12-06 to 2026-12-08 and
//! the client's live tests; the client's `api.rs`, `config.rs` and `records.rs` have them in
//! full), and mocked as observed:
//!
//! - a token that is not accepted: `401`, `{"id":"Unauthorized","message":"Unable to
//!   authenticate you"}`;
//! - the `name` filter of the record listing is the record's absolute name without the final
//!   dot, in any letter case; with the final dot, as a relative name or as a part of a name it
//!   matches nothing; `type` narrows it further; `meta.total` counts the records under the
//!   filters; `links.pages.next` is present on every page but the last and absent when one page
//!   holds everything (the mock's `next` points at a foreign host, which a client must not
//!   request; the API also gives `first`, `prev` and `last`, which the mock leaves out);
//! - `per_page` 0 and 201 and `page` 0 are answered `200` (the mock reads 0 as the default
//!   page size, a larger size as 200, page 0 as page 1); a page past the end is empty, with the
//!   total;
//! - names: a name with a final dot inside the domain is absolute; outside it `422`, "record
//!   name is not equal to or a subdomain of the domain name"; a name with a space `422`, "Only
//!   valid hostname characters are allowed. (a-z, A-Z, 0-9, ., _ and -) Or a single record of
//!   '@'."; a TXT record without `name` `422`, "Name is not a valid TXT record name"; names are
//!   stated relative to the domain, in lower case;
//! - types: no `type`, and a type outside A, AAAA, CAA, CNAME, MX, NS, SOA, SRV, TXT (TLSA, DS,
//!   HTTPS, SSHFP and ALIAS were tried), `422`, "Record type is not included in the list"; a
//!   create of SOA `422`, "record type is invalid"; the SOA as listed: `name` `@`, `data`
//!   `1800`, `ttl` 1800;
//! - `data`: an A or AAAA `data` that is no address `422`, "IP address did not match IPv4 format
//!   (e.g. 127.0.0.1)." (IPv6 likewise); empty `data` `422`, "Data can't be blank" (for A also
//!   the address text); MX, CNAME and NS `data` without the final dot `422`, "Data needs to end
//!   with a dot (.)", on a create and on an update, and an update of such a record without `data`
//!   is refused the same way, so the API keeps that `data` without the dot, as the mock does;
//!   MX `.` `422`, "record hostname is missing"; an SRV target without the final dot is relative
//!   to the domain, and the root `.` is taken; host names are stated in lower case without the
//!   final dot, a target equal to the domain as `@` (switched off by
//!   [`Control::set_apex_target_as_at`]);
//! - fields: `priority` missing `422`, "Priority can't be empty"; SRV `port` missing "Port can't
//!   be empty"; `priority` or `weight` above 65535 "Priority must be an integer between 0 and
//!   65535" ("Weight ..."); `flags` above 255 "Flags must be an integer between 0 and 255"
//!   (1, 64 and 255 are taken); a CAA tag outside `issue`, `issuewild`, `iodef` "Tag must be
//!   issue, issuewild, or iodef"; a `ttl` that is a string `400`, `{"id":"bad_request",
//!   "message":"field could not be unmarshalled"}`, on a create and an update; a `ttl` of 29, 1
//!   or 0 `422`, "record ttl must be greater than 30", also in an update; a create without
//!   `ttl` gets 1800; 86401, 604800 and 2147483647 are stored as sent;
//! - CAA `issue` and `issuewild`: `data` must end with a dot, else `422`, "Data needs to be a
//!   FQDN with issue or issuewild" (a value with parameters, `ca.example.net; account=1`, is
//!   refused so); `ca.example.net..` "must be a fully qualified domain name"; `;` alone and an
//!   address with a final dot are taken; the `data` is kept and answered without the final dot
//!   ([`Control::set_caa_domain_without_dot`] with `false` keeps it as sent, which was not
//!   observed, so that a test can exercise a client's reading of both forms), and an update
//!   without `data` is refused; a CAA `iodef` update without `data` is taken;
//! - TXT `data` is the value itself, stated back as sent and served as its octets, quotes
//!   included, spaces at either end and in a row kept, a value of 300 octets as strings of 255
//!   and 45; `data` with a backslash or a line feed `422`, "Data does not support newlines";
//!   a carriage return, a tab and other control characters are stored as sent and served
//!   without them (`a<TAB>b` as `atb`, `\r` as `r`, `0x07` as `a`), which the mock does not
//!   imitate: it publishes the octets as stored;
//! - an update and a delete of a record identifier the domain does not have: `404`, "Resource
//!   not found" and "The resource you were accessing could not be found.";
//! - the SOA (2026-12-09, a throwaway domain): listed as `name` `@`, `data` and `ttl` the same
//!   number; an update of its `ttl` sets `data`, the zone file's `$TTL` and the SOA line's
//!   MINIMUM to it, a `ttl` below 300 is `422`, "TTL for SOA must be at least 300 seconds", an
//!   update of its `data` is answered `200` and ignored; a delete is `422`, "SOA records are not
//!   eligible for deletion"; the zone file (`GET /v2/domains/{name}`, `zone_file`) is `$TTL`,
//!   then `<domain>. IN SOA <mname> hostmaster.<domain>. <serial> 10800 3600 604800 <minimum>`
//!   on one line, then the NS records; its serial moves with every change through the API;
//! - the NS records at the apex (2026-12-09): created at `@` and deleted by identifier one at a
//!   time, the provider's own included;
//! - every answer carries `ratelimit-limit: 5000`, `ratelimit-remaining` (counting down per
//!   answer) and `ratelimit-reset` (a Unix time; the value is the mock's); the mock refuses
//!   nothing for its rate: [`rate_refusal`] builds the observed `429` (the body
//!   `{"id": "Too Many Requests", "message": "Too many requests" }`, the same headers with
//!   `ratelimit-remaining: 0`, and `retry-after`) for the fault queue.
//!
//! Answers this mock still invents, because nothing observed settles them. A test that depends
//! on one of them proves only how the client handles that answer, not that the provider gives
//! it:
//!
//! - the `name` of a record in an answer can be switched to the absolute form with a trailing
//!   dot ([`NameForm::Absolute`]); the default, [`NameForm::Relative`], is the observed one;
//! - with [`Control::set_loose_filter`] the `name` filter matches by substring, so that a
//!   listing returns "noisy" neighbors the client must skip;
//! - `name` is not required for MX (its schema does not list it) and defaults to `@`: a create
//!   without it would write at the zone apex, which no probe does;
//! - an update that changes the type is refused with `422` (observed; the text is the mock's),
//!   and so is a change of an SOA record's `name` or per-type fields (not tried);
//! - the domain's `zone_file` holds `$TTL`, the SOA line and the apex NS records only; a listing
//!   of domains answers it `null`; the SOA is not published (a DNS server for the zone answers
//!   its own: the provider's servers were observed serving serial 0, which the mock does not
//!   imitate);
//! - the texts of the refusals not quoted above, the `request_id` of an error body, and
//!   `per_page` or `page` that is not a number (`422`);
//! - the three NS records [`Control::insert_zone_defaults`] seeds at the apex next to the SOA
//!   (in the observed form): `ns1.digitalocean.test` to `ns3.digitalocean.test`, names under
//!   `.test`, never the provider's real hosts;
//! - leniency where the documentation is stricter than observed use: the OpenAPI lists `flags`
//!   and `tag` as required (nullable) for NS, SRV and TXT too, but lego creates TXT records
//!   without them; the mock does not require them for any type but CAA.
//!
//! A test holds a [`DigitalOceanMock`]. It dereferences to the [`MockServer`], so the request log
//! and the fault queue of the shared harness work as usual:
//!
//! ```text
//! let mock = DigitalOceanMock::start(Seed::standard()).await;
//! mock.faults().push(Fault::on("POST", "/v2/domains/*/records").status(500));
//! // ... drive the client against mock.base_url() ...
//! assert_eq!(mock.control().txt_values("_acme-challenge.example.org"), ["v1"]);
//! ```
//!
//! The mock is a [`ChangeSource`]: it reports every change of its published records through
//! [`DigitalOceanMock::changes`], the records of one name and type grouped into one rrset (the
//! TTL of the set the smallest of its records), and a `link::link` serves them
//! over DNS. Published are the records of the account's domains, each at its absolute name. The
//! form of a value: A and AAAA `data`; TXT `data`, the value itself, as one quoted
//! character-string (split every 255 bytes); CNAME and NS `data` with the trailing dot added (a
//! host name in `data` is absolute, `@` the domain itself); MX as `<priority> <host>.`; SRV as
//! `<priority> <weight> <port> <target>.`; CAA as `<flags> <tag> "<data>"`. Left out: SOA records
//! (a DNS server for the zone has its own) and records of a domain that is not on the account.
//! The answer switches ([`Control::set_name_form`], [`Control::set_apex_target_as_at`]) change
//! only the API's answers, not what is published. [`Control::reset`] returns the mock to its
//! seed.

#![allow(clippy::result_large_err)]

use std::collections::BTreeMap;
use std::net::{Ipv4Addr, SocketAddr};
use std::ops::Deref;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use axum::Router;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use serde_json::{Value, json};

use crate::changes::{ChangeSource, Changes, Origin, Published};
use crate::{Faults, MockServer, RequestLog};

/// Path of the API below the server's base URL.
pub const API_PATH: &str = "/v2";

/// The zone file's serial of a domain no change has touched: a Unix time, as observed on
/// 2026-12-09 (the value is the mock's).
const ZONE_FILE_SERIAL: u32 = 1_796_600_000;

/// Largest `per_page` the API accepts.
const MAX_PER_PAGE: usize = 200;

/// Default `per_page`.
const DEFAULT_PER_PAGE: usize = 20;

/// The state the mock starts from.
#[derive(Clone, Debug)]
pub struct Seed {
    /// The personal access token the API accepts.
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

/// The form in which an answer states a record's name.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum NameForm {
    /// Relative to the domain, `@` for the apex.
    Relative,
    /// Absolute, with a trailing dot.
    Absolute,
}

/// The fields of a record beyond `data`, `null` when absent.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Fields {
    /// MX and SRV priority.
    pub priority: Option<u64>,
    /// SRV port.
    pub port: Option<u64>,
    /// SRV weight.
    pub weight: Option<u64>,
    /// CAA flags.
    pub flags: Option<u64>,
    /// CAA tag.
    pub tag: Option<String>,
}

/// One record as the mock holds it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Record {
    /// The record's identifier.
    pub id: u64,
    /// The domain, without a trailing dot.
    pub domain: String,
    /// The owner name relative to the domain, `@` for the apex.
    pub name: String,
    /// The record type.
    pub rtype: String,
    /// The value.
    pub data: String,
    /// TTL in seconds.
    pub ttl: u32,
    /// The fields beyond `data`.
    pub fields: Fields,
}

#[derive(Debug)]
struct Inner {
    /// The seed the mock was started with, for [`Control::reset`].
    seed: Seed,
    changes: Changes,
    token: String,
    domains: Vec<String>,
    records: Vec<Record>,
    next_id: u64,
    /// Caps `per_page`, to force small pages.
    page_cap: Option<usize>,
    name_form: NameForm,
    loose_filter: bool,
    apex_target_as_at: bool,
    caa_domain_without_dot: bool,
    /// Answers given so far, for `ratelimit-remaining`.
    answered: u64,
    /// The changes of each domain through the API, which move its zone file's serial.
    serials: BTreeMap<String, u32>,
}

impl Inner {
    /// The state of a mock started with `seed`.
    fn new(seed: Seed, changes: Changes) -> Inner {
        Inner {
            seed: seed.clone(),
            changes,
            token: seed.token,
            domains: seed.domains,
            records: Vec::new(),
            next_id: 1000,
            page_cap: None,
            name_form: NameForm::Relative,
            loose_filter: false,
            apex_target_as_at: true,
            caa_domain_without_dot: true,
            answered: 0,
            serials: BTreeMap::new(),
        }
    }

    /// A change of `domain` through the API: its zone file's serial moves (observed on
    /// 2026-12-09, a change of the SOA record's `ttl`, of a `data` the API ignored, and a create
    /// below the apex).
    fn touched(&mut self, domain: &str) {
        let serial = self
            .serials
            .entry(domain.to_owned())
            .or_insert(ZONE_FILE_SERIAL);
        *serial = serial.wrapping_add(1);
    }

    /// The domain's zone file, as observed on 2026-12-09: `$TTL` and the SOA line from the SOA
    /// record's `ttl`, the zone file's serial, the NS records at the apex. Empty without an SOA
    /// record (as the answer to a domain's create held it). The MNAME is the mock's first name
    /// server of [`Control::insert_zone_defaults`], RNAME and the times those observed for a new
    /// domain; the other records of the zone file are left out (invented).
    fn zone_file(&self, domain: &str) -> String {
        let at_domain = |r: &&Record| r.domain == domain && r.name == "@";
        let Some(soa) = self
            .records
            .iter()
            .filter(at_domain)
            .find(|r| r.rtype == "SOA")
        else {
            return String::new();
        };
        let serial = self
            .serials
            .get(domain)
            .copied()
            .unwrap_or(ZONE_FILE_SERIAL);
        let mut text = format!(
            "$TTL {ttl}\n{domain}. IN SOA ns1.digitalocean.test. hostmaster.{domain}. {serial} \
             10800 3600 604800 {ttl}\n",
            ttl = soa.ttl
        );
        for ns in self
            .records
            .iter()
            .filter(at_domain)
            .filter(|r| r.rtype == "NS")
        {
            let host = ns.data.trim_end_matches('.');
            text.push_str(&format!("{domain}. {} IN NS {host}.\n", ns.ttl));
        }
        text
    }

    /// What a DNS server for the mock's domains would answer (module documentation).
    fn published(&self) -> Published {
        let mut out = Published::new();
        for domain in &self.domains {
            out.zone(domain);
        }
        for record in &self.records {
            if !self.domains.contains(&record.domain) {
                continue;
            }
            let host = |data: &str| {
                if data.trim() == "@" {
                    format!("{}.", record.domain.to_lowercase())
                } else {
                    format!("{}.", data.trim().trim_end_matches('.'))
                }
            };
            let f = &record.fields;
            let n = |v: Option<u64>| v.unwrap_or(0);
            let value = match record.rtype.as_str() {
                "TXT" => quoted(&record.data),
                "CNAME" | "NS" => host(&record.data),
                "MX" => format!("{} {}", n(f.priority), host(&record.data)),
                "SRV" => format!(
                    "{} {} {} {}",
                    n(f.priority),
                    n(f.weight),
                    n(f.port),
                    host(&record.data)
                ),
                "CAA" => format!(
                    "{} {} {}",
                    n(f.flags),
                    f.tag.as_deref().unwrap_or_default(),
                    // The final dot of an `issue` or `issuewild` domain is the API's form, not
                    // part of the value.
                    quoted(if caa_names_a_domain(record) {
                        record.data.strip_suffix('.').unwrap_or(&record.data)
                    } else {
                        &record.data
                    })
                ),
                // A DNS server for the zone answers its own SOA.
                "SOA" => continue,
                _ => record.data.clone(),
            };
            out.record(
                &record.domain,
                &absolute(&record.name, &record.domain),
                &record.rtype,
                Some(record.ttl),
                value,
            );
        }
        out
    }

    /// Reports every published rrset that differs from `before`. Called with the state locked,
    /// after a change.
    fn report(&self, before: &Published, origin: Origin) {
        self.changes.emit_diff(before, &self.published(), origin);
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

/// A running DigitalOcean mock. Dereferences to its [`MockServer`] for the request log and the
/// fault queue; [`DigitalOceanMock::control`] reads and changes the state.
#[derive(Debug)]
pub struct DigitalOceanMock {
    server: MockServer,
    control: Control,
}

/// Reads and changes the state of a [`DigitalOceanMock`]. Cheap to clone, so that a fault hook
/// ([`Fault::run`](crate::Fault::run)) can change the state between two requests of a client.
#[derive(Clone, Debug)]
pub struct Control {
    state: Shared,
    changes: Changes,
    log: RequestLog,
    faults: Faults,
}

impl Deref for DigitalOceanMock {
    type Target = MockServer;

    fn deref(&self) -> &MockServer {
        &self.server
    }
}

impl DigitalOceanMock {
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
            .route("/v2/account", get(account))
            .route("/v2/domains", get(domains_list))
            .route("/v2/domains/{domain}", get(domain_get))
            .route(
                "/v2/domains/{domain}/records",
                get(records_list).post(record_create),
            )
            .route(
                "/v2/domains/{domain}/records/{id}",
                axum::routing::delete(record_delete).patch(record_update),
            )
            .layer(axum::middleware::map_response_with_state(
                state.clone(),
                ratelimit_headers,
            ))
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

impl ChangeSource for DigitalOceanMock {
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

    /// Returns the mock to the seed it was started with: its token and domains, no records,
    /// identifiers counted from the start again, the default answer forms and filter, no page
    /// cap, an empty request log and no pending faults. Reports the removal of every rrset that
    /// was published.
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

    /// The values of the TXT records at `name` (absolute or relative to the first domain), in
    /// creation order.
    pub fn txt_values(&self, name: &str) -> Vec<String> {
        self.txt_records(name).into_iter().map(|r| r.data).collect()
    }

    /// The TXT records at `name`.
    pub fn txt_records(&self, name: &str) -> Vec<Record> {
        let inner = lock(&self.state);
        let wanted = given(name, inner.domains.first().map_or("", String::as_str));
        inner
            .records
            .iter()
            .filter(|r| r.rtype == "TXT" && absolute(&r.name, &r.domain) == wanted)
            .cloned()
            .collect()
    }

    /// The records of type `rtype` at `name` (absolute or relative to the first domain), in
    /// creation order.
    pub fn records_at(&self, name: &str, rtype: &str) -> Vec<Record> {
        let inner = lock(&self.state);
        let wanted = given(name, inner.domains.first().map_or("", String::as_str));
        inner
            .records
            .iter()
            .filter(|r| r.rtype == rtype && absolute(&r.name, &r.domain) == wanted)
            .cloned()
            .collect()
    }

    /// Adds a record directly, as another writer would. `name` is absolute or relative to the
    /// domain. Returns the record's identifier.
    pub fn insert_record(
        &self,
        domain: &str,
        name: &str,
        rtype: &str,
        data: &str,
        ttl: u32,
    ) -> u64 {
        self.insert_record_with(domain, name, rtype, data, ttl, Fields::default())
    }

    /// [`Control::insert_record`] with the fields beyond `data`.
    pub fn insert_record_with(
        &self,
        domain: &str,
        name: &str,
        rtype: &str,
        data: &str,
        ttl: u32,
        fields: Fields,
    ) -> u64 {
        self.change(|inner| {
            inner.next_id += 1;
            let id = inner.next_id;
            inner.records.push(Record {
                id,
                domain: domain.to_owned(),
                name: relative(&given(name, domain), domain),
                rtype: rtype.to_owned(),
                data: data.to_owned(),
                ttl,
                fields,
            });
            id
        })
    }

    /// Seeds what the provider creates with a domain: an SOA record and three NS records at the
    /// apex (the SOA's `data` is invented, see the module documentation).
    pub fn insert_zone_defaults(&self, domain: &str) {
        self.insert_record(domain, "@", "SOA", "1800", 1800);
        for ns in [
            "ns1.digitalocean.test",
            "ns2.digitalocean.test",
            "ns3.digitalocean.test",
        ] {
            self.insert_record(domain, "@", "NS", ns, 1800);
        }
    }

    /// Deletes the record `id` directly, as another writer would.
    pub fn delete_record(&self, id: u64) {
        self.change(|inner| inner.records.retain(|r| r.id != id));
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

    /// Caps `per_page` at `cap`, so that listings come in small pages.
    pub fn set_page_cap(&self, cap: usize) {
        lock(&self.state).page_cap = Some(cap.max(1));
    }

    /// The form in which answers state a record's name.
    pub fn set_name_form(&self, form: NameForm) {
        lock(&self.state).name_form = form;
    }

    /// Whether a CNAME, MX, NS or SRV `data` that names the domain itself is answered as `@`, as
    /// observed on 2026-12-08 (the default), or as stored (module documentation).
    pub fn set_apex_target_as_at(&self, at: bool) {
        lock(&self.state).apex_target_as_at = at;
    }

    /// Whether the `data` of a CAA record with the tag `issue` or `issuewild` is kept and
    /// answered without its final dot, the form a probe of 2026-12-06 observed (the default), or
    /// as sent, with the dot, which was not observed and lets a test exercise a client's reading
    /// of both forms (module documentation). Kept without the dot, the record refuses an update
    /// that carries no `data`, as observed on 2026-12-08.
    pub fn set_caa_domain_without_dot(&self, without: bool) {
        lock(&self.state).caa_domain_without_dot = without;
    }

    /// Makes the `name` filter of the record listing match by substring.
    pub fn set_loose_filter(&self, loose: bool) {
        lock(&self.state).loose_filter = loose;
    }
}

/// The absolute name, lowercase, with a trailing dot, of `name` in `domain`: `@` is the domain,
/// a name with a trailing dot is absolute, any other is relative.
fn absolute(name: &str, domain: &str) -> String {
    let name = name.trim().to_lowercase();
    let domain = domain.to_lowercase();
    if name == "@" || name.is_empty() {
        format!("{domain}.")
    } else if name.ends_with('.') {
        name
    } else {
        format!("{name}.{domain}.")
    }
}

/// The absolute name of a name a test gives: `@`, a name that is the domain or ends with it
/// (with or without a trailing dot) is taken as absolute, any other as relative.
fn given(name: &str, domain: &str) -> String {
    let lower = name.trim().to_lowercase();
    let bare = lower.strip_suffix('.').unwrap_or(&lower);
    let domain = domain.to_lowercase();
    if bare == "@" {
        format!("{domain}.")
    } else if bare == domain || bare.ends_with(&format!(".{domain}")) {
        format!("{bare}.")
    } else {
        format!("{bare}.{domain}.")
    }
}

/// `name`, absolute, relative to `domain` as the mock stores it: `@` for the domain itself.
fn relative(name: &str, domain: &str) -> String {
    let name = name.trim().to_lowercase();
    let name = name.strip_suffix('.').unwrap_or(&name);
    let domain = domain.to_lowercase();
    if name == domain {
        "@".to_owned()
    } else {
        name.strip_suffix(&format!(".{domain}"))
            .unwrap_or(name)
            .to_owned()
    }
}

/// An error answer in the documented shape.
fn error(status: StatusCode, id: &str, message: &str) -> Response {
    (
        status,
        axum::Json(json!({"id": id, "message": message, "request_id": "00000000-mock"})),
    )
        .into_response()
}

fn unprocessable(message: &str) -> Response {
    error(
        StatusCode::UNPROCESSABLE_ENTITY,
        "unprocessable_entity",
        message,
    )
}

fn not_found() -> Response {
    error(
        StatusCode::NOT_FOUND,
        "not_found",
        "The resource you requested could not be found.",
    )
}

/// The `404` of an update of a record identifier the domain does not have, as observed on
/// 2026-12-08 (module documentation).
fn update_not_found() -> Response {
    error(StatusCode::NOT_FOUND, "not_found", "Resource not found")
}

/// The `404` of a delete of a record identifier the domain does not have, as observed on
/// 2026-12-08 (module documentation).
fn delete_not_found() -> Response {
    error(
        StatusCode::NOT_FOUND,
        "not_found",
        "The resource you were accessing could not be found.",
    )
}

/// The `400` of a body whose field has the wrong JSON type (a `ttl` that is a string), as
/// observed on 2026-12-08 (module documentation).
fn not_unmarshalled() -> Response {
    error(
        StatusCode::BAD_REQUEST,
        "bad_request",
        "field could not be unmarshalled",
    )
}

/// `Ok` when the request carries the token of the seed.
fn authorize(state: &Shared, headers: &HeaderMap) -> Result<(), Response> {
    let want = format!("Bearer {}", lock(state).token);
    if headers.get("authorization").and_then(|v| v.to_str().ok()) == Some(want.as_str()) {
        Ok(())
    } else {
        // Observed on 2026-12-08: a well-formed token that is not the account's, at
        // `GET /v2/account` (module documentation).
        Err(error(
            StatusCode::UNAUTHORIZED,
            "Unauthorized",
            "Unable to authenticate you",
        ))
    }
}

fn query<'a>(pairs: &'a [(String, String)], key: &str) -> Option<&'a str> {
    pairs
        .iter()
        .find(|(k, _)| k == key)
        .map(|(_, v)| v.as_str())
}

/// One page of `items` by `per_page` and `page`, with `links` and `meta`.
fn paginate(
    state: &Shared,
    key: &str,
    items: Vec<Value>,
    pairs: &[(String, String)],
    link: &str,
) -> Response {
    // Observed on 2026-12-08: `per_page` 0 and 201 and `page` 0 are answered `200`, not
    // refused; the mock reads 0 as the default, a larger number as 200, page 0 as page 1.
    let per_page = match query(pairs, "per_page").map(str::parse::<usize>) {
        None | Some(Ok(0)) => DEFAULT_PER_PAGE,
        Some(Ok(n)) => n.min(MAX_PER_PAGE),
        Some(Err(_)) => return unprocessable("per_page must be a number"),
    };
    let page = match query(pairs, "page").map(str::parse::<usize>) {
        None | Some(Ok(0)) => 1,
        Some(Ok(n)) => n,
        Some(Err(_)) => return unprocessable("page must be a number"),
    };
    let per_page = lock(state)
        .page_cap
        .map_or(per_page, |cap| per_page.min(cap));
    let total = items.len();
    let shown: Vec<Value> = items
        .into_iter()
        .skip((page - 1).saturating_mul(per_page))
        .take(per_page)
        .collect();
    let mut pages = json!({});
    // Saturating: the page number comes from the request and may be any `usize`.
    if page.saturating_mul(per_page) < total {
        // A link to a foreign host: a client must take the next page number, never this URL.
        pages["next"] = json!(format!("https://evil.example.test{link}?page={}", page + 1));
    }
    let mut body = json!({"links": {"pages": pages}, "meta": {"total": total}});
    body[key] = Value::Array(shown);
    axum::Json(body).into_response()
}

/// The `ratelimit-*` headers every answer of the API carries (module documentation).
async fn ratelimit_headers(State(state): State<Shared>, mut response: Response) -> Response {
    let answered = {
        let mut inner = lock(&state);
        inner.answered = inner.answered.saturating_add(1);
        inner.answered
    };
    let remaining = RATE_LIMIT.saturating_sub(answered % RATE_LIMIT);
    let headers = response.headers_mut();
    for (name, value) in [
        ("ratelimit-limit", RATE_LIMIT.to_string()),
        ("ratelimit-remaining", remaining.to_string()),
        ("ratelimit-reset", RATE_RESET.to_string()),
    ] {
        if let Ok(value) = axum::http::HeaderValue::from_str(&value) {
            headers.insert(name, value);
        }
    }
    response
}

/// The `429` refusal of the live API, as observed on 2026-12-06 (module documentation), for
/// the fault queue: `Fault::on(method, path)` answered so.
pub fn rate_refusal(method: &str, path: &str, retry_after: u32) -> crate::Fault {
    crate::Fault::on(method, path)
        .respond(
            429,
            r#"{"id": "Too Many Requests", "message": "Too many requests" }"#,
        )
        .header("content-type", "application/json")
        .header("ratelimit-limit", &RATE_LIMIT.to_string())
        .header("ratelimit-remaining", "0")
        .header("ratelimit-reset", &RATE_RESET.to_string())
        .header("retry-after", &retry_after.to_string())
}

/// `ratelimit-limit` as observed.
const RATE_LIMIT: u64 = 5000;
/// `ratelimit-reset`: a Unix time, as observed; the value is the mock's.
const RATE_RESET: u64 = 1_796_600_000;

async fn account(State(state): State<Shared>, headers: HeaderMap) -> Response {
    if let Err(response) = authorize(&state, &headers) {
        return response;
    }
    axum::Json(json!({"account": {"uuid": "00000000-mock", "status": "active"}})).into_response()
}

fn domain_json(name: &str) -> Value {
    json!({"name": name, "ttl": 1800, "zone_file": null})
}

async fn domains_list(
    State(state): State<Shared>,
    headers: HeaderMap,
    Query(pairs): Query<Vec<(String, String)>>,
) -> Response {
    if let Err(response) = authorize(&state, &headers) {
        return response;
    }
    let items: Vec<Value> = lock(&state)
        .domains
        .iter()
        .map(|d| domain_json(d))
        .collect();
    paginate(&state, "domains", items, &pairs, "/v2/domains")
}

async fn domain_get(
    State(state): State<Shared>,
    headers: HeaderMap,
    Path(domain): Path<String>,
) -> Response {
    if let Err(response) = authorize(&state, &headers) {
        return response;
    }
    let inner = lock(&state);
    if !inner.domains.contains(&domain) {
        return not_found();
    }
    let mut answer = domain_json(&domain);
    answer["zone_file"] = json!(inner.zone_file(&domain));
    drop(inner);
    axum::Json(json!({"domain": answer})).into_response()
}

fn record_json(record: &Record, inner: &Inner) -> Value {
    let name = match inner.name_form {
        NameForm::Relative => record.name.clone(),
        NameForm::Absolute => absolute(&record.name, &record.domain),
    };
    let host = matches!(record.rtype.as_str(), "CNAME" | "MX" | "NS" | "SRV");
    let apex = record.data.strip_suffix('.').unwrap_or(&record.data);
    let data = if inner.apex_target_as_at && host && apex.eq_ignore_ascii_case(&record.domain) {
        "@".to_owned()
    } else {
        record.data.clone()
    };
    let f = &record.fields;
    json!({
        "id": record.id, "type": record.rtype, "name": name, "data": data,
        "priority": f.priority, "port": f.port, "ttl": record.ttl, "weight": f.weight,
        "flags": f.flags, "tag": f.tag
    })
}

/// The documented record types.
const TYPES: &[&str] = &["A", "AAAA", "CAA", "CNAME", "MX", "NS", "SOA", "SRV", "TXT"];

/// The documented CAA tags.
const CAA_TAGS: &[&str] = &["issue", "issuewild", "iodef"];

/// An optional integer field of a request body: `Ok(None)` when absent or `null`. A number
/// out of range is refused as observed on 2026-12-08 ("Priority must be an integer between 0
/// and 65535", "Weight ...", "Flags must be an integer between 0 and 255").
fn integer(body: &Value, key: &str, max: u64) -> Result<Option<u64>, Response> {
    match body.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(value) => match value.as_u64().filter(|&n| n <= max) {
            Some(n) => Ok(Some(n)),
            None if value.is_number() => {
                let mut field = key.to_owned();
                if let Some(first) = field.get_mut(0..1) {
                    first.make_ascii_uppercase();
                }
                Err(unprocessable(&format!(
                    "{field} must be an integer between 0 and {max}"
                )))
            }
            None => Err(not_unmarshalled()),
        },
    }
}

/// An optional TTL of a request body: an integer of at least 30 (the documented minimum, and
/// the refusal observed against the live API on 2026-12-06).
fn ttl_field(body: &Value) -> Result<Option<u32>, Response> {
    match body.get("ttl") {
        None | Some(Value::Null) => Ok(None),
        // Observed on 2026-12-08: a `ttl` that is a string, in a create and in an update.
        Some(value) if !value.is_number() => Err(not_unmarshalled()),
        Some(value) => match value
            .as_u64()
            .filter(|&t| t >= 30)
            .and_then(|t| u32::try_from(t).ok())
        {
            Some(ttl) => Ok(Some(ttl)),
            None => Err(unprocessable("record ttl must be greater than 30")),
        },
    }
}

/// The fields beyond `data` that a request body gives.
fn body_fields(body: &Value, base: Fields) -> Result<Fields, Response> {
    let mut fields = base;
    if body.get("priority").is_some() {
        fields.priority = integer(body, "priority", 65_535)?;
    }
    if body.get("port").is_some() {
        fields.port = integer(body, "port", 65_535)?;
    }
    if body.get("weight").is_some() {
        fields.weight = integer(body, "weight", 65_535)?;
    }
    if body.get("flags").is_some() {
        fields.flags = integer(body, "flags", 255)?;
    }
    if let Some(tag) = body.get("tag") {
        fields.tag = match tag {
            Value::Null => None,
            Value::String(tag) => Some(tag.clone()),
            _ => return Err(unprocessable("tag must be a string")),
        };
    }
    Ok(fields)
}

/// The record is a CAA record whose tag names a CA's domain.
fn caa_names_a_domain(record: &Record) -> bool {
    record.rtype == "CAA" && matches!(record.fields.tag.as_deref(), Some("issue" | "issuewild"))
}

/// The record as the mock keeps it once it passed [`validate`]: the `data` of a CNAME, MX, NS
/// or SRV record in lower case and, like that of a CAA record naming a domain unless switched
/// off, without the final dot; the root `.` of an SRV record as it is (module documentation,
/// the observations of 2026-12-06 to 2026-12-08).
fn kept(mut record: Record, inner: &Inner) -> Record {
    let host = matches!(record.rtype.as_str(), "CNAME" | "MX" | "NS" | "SRV");
    if host {
        record.data = record.data.to_lowercase();
    }
    let strip = host || (inner.caa_domain_without_dot && caa_names_a_domain(&record));
    if strip
        && record.data != "."
        && let Some(bare) = record.data.strip_suffix('.')
    {
        record.data = bare.to_owned();
    }
    record
}

/// The per-type rules of the documentation, and the refusals observed against the live API on
/// 2026-12-06 to 2026-12-08, for a record as a request leaves it (module documentation).
fn validate(record: &Record) -> Result<(), Response> {
    let f = &record.fields;
    if record.data.is_empty() {
        return Err(unprocessable(match record.rtype.as_str() {
            "A" => {
                "Data can't be empty, Data can't be blank and IP address did not match IPv4 \
                 format (e.g. 127.0.0.1)."
            }
            "CAA" if caa_names_a_domain(record) => {
                "Data can't be blank and Data needs to be a FQDN with issue or issuewild"
            }
            _ => "Data can't be blank",
        }));
    }
    let needs_dot = |data: &str| data != "@" && !data.ends_with('.');
    match record.rtype.as_str() {
        "A" if record.data.parse::<std::net::Ipv4Addr>().is_err() => Err(unprocessable(
            "IP address did not match IPv4 format (e.g. 127.0.0.1).",
        )),
        "AAAA" if record.data.parse::<std::net::Ipv6Addr>().is_err() => Err(unprocessable(
            "IP address did not match IPv6 format (e.g. 2001:db8::ff00:42:8329).",
        )),
        // A carriage return and other control characters are taken (observed on 2026-12-08).
        "TXT" if record.data.contains(['\\', '\n']) => {
            Err(unprocessable("Data does not support newlines"))
        }
        "MX" if f.priority.is_none() => Err(unprocessable("Priority can't be empty")),
        "MX" if record.data == "." => Err(unprocessable("record hostname is missing")),
        "MX" | "CNAME" | "NS" if needs_dot(&record.data) => {
            Err(unprocessable("Data needs to end with a dot (.)"))
        }
        "SRV" if f.priority.is_none() => Err(unprocessable("Priority can't be empty")),
        "SRV" if f.port.is_none() => Err(unprocessable("Port can't be empty")),
        "CAA" => {
            if f.flags.is_none() {
                return Err(unprocessable("flags is required"));
            }
            if !f.tag.as_deref().is_some_and(|t| CAA_TAGS.contains(&t)) {
                return Err(unprocessable("Tag must be issue, issuewild, or iodef"));
            }
            if caa_names_a_domain(record) && record.data != ";" {
                if !record.data.ends_with('.') {
                    return Err(unprocessable(
                        "Data needs to be a FQDN with issue or issuewild",
                    ));
                }
                if record.data.ends_with("..") {
                    return Err(unprocessable("must be a fully qualified domain name"));
                }
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

/// The `data` of a request as the mock reads it: an SRV target without the final dot is
/// relative to the domain, as observed on 2026-12-08 (`sip.example.net` was stated
/// `sip.example.net.<domain>`); the root `.` and `@` stay as they are.
fn srv_target(rtype: &str, data: &str, domain: &str) -> String {
    if rtype == "SRV" && !data.is_empty() && data != "." && data != "@" && !data.ends_with('.') {
        format!("{data}.{domain}.")
    } else {
        data.to_owned()
    }
}

/// A record name as a create states it: host-name characters, `*` and `@` only (observed on
/// 2026-12-08: a name with spaces is refused with this answer).
fn valid_name(name: &str) -> bool {
    name == "@"
        || name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-*".contains(&b))
}

async fn records_list(
    State(state): State<Shared>,
    headers: HeaderMap,
    Path(domain): Path<String>,
    Query(pairs): Query<Vec<(String, String)>>,
) -> Response {
    if let Err(response) = authorize(&state, &headers) {
        return response;
    }
    let (items, link) = {
        let inner = lock(&state);
        if !inner.domains.contains(&domain) {
            return not_found();
        }
        // Observed on 2026-12-08: the filter is the record's absolute name without the final
        // dot, in any letter case; with the final dot, a relative name or a part of a name it
        // matches nothing.
        let filter = query(&pairs, "name").map(str::to_lowercase);
        let filter = filter.as_deref();
        let items: Vec<Value> = inner
            .records
            .iter()
            .filter(|r| r.domain == domain)
            .filter(|r| query(&pairs, "type").is_none_or(|t| t == r.rtype))
            .filter(|r| {
                let full = absolute(&r.name, &r.domain);
                let full = full.strip_suffix('.').unwrap_or(&full);
                filter.is_none_or(|f| {
                    if inner.loose_filter {
                        full.contains(f)
                    } else {
                        full == f
                    }
                })
            })
            .map(|r| record_json(r, &inner))
            .collect();
        (items, format!("/v2/domains/{domain}/records"))
    };
    paginate(&state, "domain_records", items, &pairs, &link)
}

async fn record_create(
    State(state): State<Shared>,
    headers: HeaderMap,
    Path(domain): Path<String>,
    body: axum::body::Bytes,
) -> Response {
    if let Err(response) = authorize(&state, &headers) {
        return response;
    }
    let mut inner = lock(&state);
    if !inner.domains.contains(&domain) {
        return not_found();
    }
    let Ok(body) = serde_json::from_slice::<Value>(&body) else {
        return unprocessable("the body is not JSON");
    };
    // Observed on 2026-12-08: no type, a type outside the list (TLSA, DS, HTTPS, SSHFP, ALIAS
    // among them) and SOA are refused with these answers.
    let Some(rtype) = body["type"].as_str().filter(|t| TYPES.contains(t)) else {
        return unprocessable("Record type is not included in the list");
    };
    if rtype == "SOA" {
        return unprocessable("record type is invalid");
    }
    // `name` is required for every documented type but MX (OpenAPI `domain_record_types.yml`).
    let name = match body["name"].as_str().filter(|n| !n.is_empty()) {
        Some(name) => name,
        // Observed on 2026-12-08 for TXT; the text for the other types is the mock's.
        None if rtype == "TXT" => return unprocessable("Name is not a valid TXT record name"),
        None if rtype != "MX" => return unprocessable("name is required"),
        None => "@",
    };
    if !valid_name(name) {
        return unprocessable(
            "Only valid hostname characters are allowed. (a-z, A-Z, 0-9, ., _ and -) Or a single \
             record of '@'.",
        );
    }
    let Some(data) = body["data"].as_str() else {
        return unprocessable(if rtype == "A" {
            "Data can't be empty, Data can't be blank and IP address did not match IPv4 format \
             (e.g. 127.0.0.1)."
        } else {
            "Data can't be blank"
        });
    };
    let data = srv_target(rtype, data, &domain);
    let ttl = match ttl_field(&body) {
        Ok(ttl) => ttl.unwrap_or(1800),
        Err(response) => return response,
    };
    let fields = match body_fields(&body, Fields::default()) {
        Ok(fields) => fields,
        Err(response) => return response,
    };
    if name.ends_with('.') {
        let absolute_name = name.to_lowercase();
        let domain_dot = format!("{}.", domain.to_lowercase());
        if absolute_name != domain_dot && !absolute_name.ends_with(&format!(".{domain_dot}")) {
            return unprocessable("record name is not equal to or a subdomain of the domain name");
        }
    }
    let record = Record {
        id: inner.next_id + 1,
        domain: domain.clone(),
        name: relative(&absolute(name, &domain), &domain),
        rtype: rtype.to_owned(),
        data,
        ttl,
        fields,
    };
    if let Err(response) = validate(&record) {
        return response;
    }
    let record = kept(record, &inner);
    inner.next_id += 1;
    let created = record_json(&record, &inner);
    let before = inner.published();
    inner.records.push(record);
    inner.touched(&domain);
    inner.report(&before, Origin::Api);
    (
        StatusCode::CREATED,
        axum::Json(json!({"domain_record": created})),
    )
        .into_response()
}

async fn record_update(
    State(state): State<Shared>,
    headers: HeaderMap,
    Path((domain, id)): Path<(String, String)>,
    body: axum::body::Bytes,
) -> Response {
    if let Err(response) = authorize(&state, &headers) {
        return response;
    }
    let mut inner = lock(&state);
    let Some(index) = id.parse::<u64>().ok().and_then(|id| {
        inner
            .records
            .iter()
            .position(|r| r.domain == domain && r.id == id)
    }) else {
        return update_not_found();
    };
    let Ok(body) = serde_json::from_slice::<Value>(&body) else {
        return unprocessable("the body is not JSON");
    };
    let Some(current) = inner.records.get(index).cloned() else {
        return update_not_found();
    };
    // `type` is the one required field of the update's schema.
    let Some(rtype) = body["type"].as_str() else {
        return unprocessable("type is required");
    };
    if rtype != current.rtype {
        return unprocessable("the type of a record cannot change");
    }
    let ttl = match ttl_field(&body) {
        Ok(ttl) => ttl.unwrap_or(current.ttl),
        Err(response) => return response,
    };
    let given = |key: &str| body.get(key).is_some_and(|v| !v.is_null());
    if rtype == "SOA" {
        // Observed on 2026-12-09: a `ttl` below 300 is refused so; a `data` is answered `200`
        // and ignored (the serial moves); the `ttl` sets the record's `data` too (and MINIMUM
        // and `$TTL` of the zone file, which the mock makes from it). The other fields were
        // not tried: refused (invented).
        if ["name", "priority", "port", "weight", "flags", "tag"]
            .iter()
            .any(|k| given(k))
        {
            return unprocessable("only the ttl of an SOA record can change");
        }
        if ttl < 300 {
            return unprocessable("TTL for SOA must be at least 300 seconds");
        }
        let updated = Record {
            data: ttl.to_string(),
            ttl,
            ..current
        };
        let answer = record_json(&updated, &inner);
        let before = inner.published();
        if let Some(slot) = inner.records.get_mut(index) {
            *slot = updated;
        }
        inner.touched(&domain);
        inner.report(&before, Origin::Api);
        return axum::Json(json!({"domain_record": answer})).into_response();
    }
    let fields = match body_fields(&body, current.fields.clone()) {
        Ok(fields) => fields,
        Err(response) => return response,
    };
    let name = match body["name"].as_str().filter(|n| !n.is_empty()) {
        Some(name) => relative(&absolute(name, &domain), &domain),
        None => current.name.clone(),
    };
    // The stored `data` of a CNAME, MX, NS or CAA record naming a domain lacks the final dot
    // the API asks for, so an update without `data` is refused, as observed on 2026-12-06 (MX)
    // and 2026-12-08 (NS, CNAME, CAA `issue`); an SRV and a CAA `iodef` update without it is
    // taken.
    let data = body["data"].as_str().map_or_else(
        || current.data.clone(),
        |data| srv_target(rtype, data, &domain),
    );
    let updated = Record {
        name,
        data,
        ttl,
        fields,
        ..current
    };
    if let Err(response) = validate(&updated) {
        return response;
    }
    let updated = kept(updated, &inner);
    let answer = record_json(&updated, &inner);
    let before = inner.published();
    if let Some(slot) = inner.records.get_mut(index) {
        *slot = updated;
    }
    inner.touched(&domain);
    inner.report(&before, Origin::Api);
    axum::Json(json!({"domain_record": answer})).into_response()
}

async fn record_delete(
    State(state): State<Shared>,
    headers: HeaderMap,
    Path((domain, id)): Path<(String, String)>,
) -> Response {
    if let Err(response) = authorize(&state, &headers) {
        return response;
    }
    let Ok(id) = id.parse::<u64>() else {
        return delete_not_found();
    };
    let mut inner = lock(&state);
    let published = inner.published();
    let Some(held) = inner
        .records
        .iter()
        .find(|r| r.domain == domain && r.id == id)
    else {
        return delete_not_found();
    };
    // The API's record type table: SOA "Can only have ttl changed, cannot be deleted"; the
    // answer observed on 2026-12-09.
    if held.rtype == "SOA" {
        return unprocessable("SOA records are not eligible for deletion");
    }
    inner
        .records
        .retain(|r| !(r.domain == domain && r.id == id));
    inner.touched(&domain);
    inner.report(&published, Origin::Api);
    StatusCode::NO_CONTENT.into_response()
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use axum::extract::{Path, Query, State};
    use axum::http::{HeaderMap, HeaderValue, StatusCode};
    use serde_json::json;

    use super::{
        Fields, Inner, Record, Seed, paginate, record_create, record_delete, record_update,
        records_list,
    };
    use crate::changes::Changes;

    /// The headers of the seed's token.
    fn auth(seed: &Seed) -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert(
            "authorization",
            HeaderValue::from_str(&format!("Bearer {}", seed.token)).unwrap(),
        );
        headers
    }

    /// A create of `body` in `example.org`: the status and the answer's `domain_record`.
    async fn create(
        state: &Arc<Mutex<Inner>>,
        headers: &HeaderMap,
        body: serde_json::Value,
    ) -> (StatusCode, serde_json::Value) {
        let response = record_create(
            State(state.clone()),
            headers.clone(),
            Path("example.org".to_owned()),
            axum::body::Bytes::from(body.to_string()),
        )
        .await;
        let status = response.status();
        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let answer: serde_json::Value = serde_json::from_slice(&bytes).unwrap_or_default();
        (status, answer)
    }

    /// The creates of the probe of 2026-12-08, each with the observed status and, where taken,
    /// the stated `data`.
    #[tokio::test]
    async fn creates_are_answered_as_observed() {
        let seed = Seed::standard();
        let headers = auth(&seed);
        let state = Arc::new(Mutex::new(Inner::new(seed, Changes::new())));
        let caa = |data: &str, flags: u64, tag: &str| {
            json!({"type": "CAA", "name": "c.zw", "data": data, "flags": flags, "tag": tag,
                   "ttl": 30})
        };
        for (body, status, stated) in [
            (caa("ca.example.net; account=1", 0, "issue"), 422, None),
            (caa(";", 0, "issue"), 201, Some(";")),
            (caa("", 0, "issue"), 422, None),
            (caa("ca.example.net..", 0, "issue"), 422, None),
            (caa("192.0.2.1.", 0, "issue"), 201, Some("192.0.2.1")),
            (caa("ca.example.net", 0, "issue"), 422, None),
            (caa("ca.example.net.", 0, "issuemail"), 422, None),
            (
                caa("ca.example.net.", 255, "issue"),
                201,
                Some("ca.example.net"),
            ),
            (caa("ca.example.net.", 256, "issue"), 422, None),
            (
                json!({"type": "MX", "name": "m.zw", "data": "mail.example.net",
                       "priority": 10, "ttl": 30}),
                422,
                None,
            ),
            (
                json!({"type": "CNAME", "name": "n.zw", "data": "target.example.net",
                       "ttl": 30}),
                422,
                None,
            ),
            (
                json!({"type": "NS", "name": "s.zw", "data": "ns1.example.net", "ttl": 30}),
                422,
                None,
            ),
            (
                json!({"type": "SRV", "name": "_a._tcp.zw", "data": "SIP.example.net",
                       "priority": 1, "weight": 2, "port": 3, "ttl": 30}),
                201,
                Some("sip.example.net.example.org"),
            ),
            (
                json!({"type": "MX", "name": "m2.zw", "data": ".", "priority": 0, "ttl": 30}),
                422,
                None,
            ),
            (
                json!({"type": "SRV", "name": "_b._tcp.zw", "data": ".", "priority": 0,
                       "weight": 0, "port": 0, "ttl": 30}),
                201,
                Some("."),
            ),
            (
                json!({"type": "CNAME", "name": "apex.zw", "data": "EXAMPLE.ORG.", "ttl": 30}),
                201,
                Some("@"),
            ),
            (
                json!({"type": "TLSA", "name": "_443._tcp.zw", "data": "3 1 1 abab"}),
                422,
                None,
            ),
            (json!({"name": "f.zw", "data": "192.0.2.1"}), 422, None),
            (
                json!({"type": "SOA", "name": "f.zw", "data": "x"}),
                422,
                None,
            ),
            (
                json!({"type": "A", "name": "f.zw", "data": "192.0.2.1", "ttl": "abc"}),
                400,
                None,
            ),
            (
                json!({"type": "A", "name": " F.zw ", "data": "192.0.2.1"}),
                422,
                None,
            ),
            (json!({"type": "TXT", "data": "zw"}), 422, None),
            (
                json!({"type": "TXT", "name": "t.zw", "data": "a\rb"}),
                201,
                Some("a\rb"),
            ),
            (
                json!({"type": "TXT", "name": "t.zw", "data": "a\nb"}),
                422,
                None,
            ),
        ] {
            let (got, answer) = create(&state, &headers, body.clone()).await;
            assert_eq!(got.as_u16(), status, "{body}: {answer}");
            if let Some(stated) = stated {
                assert_eq!(answer["domain_record"]["data"], stated, "{body}");
            }
        }
    }

    /// Edits with the type and `ttl` only, as the probe of 2026-12-08 sent them: refused for NS,
    /// CNAME and a CAA `issue` record, whose `data` is kept without the final dot the API asks
    /// for; taken for a CAA `iodef` and an SRV record. An update of an identifier the domain does
    /// not have is `404`.
    #[tokio::test]
    async fn edits_without_data_are_answered_as_observed() {
        let seed = Seed::standard();
        let headers = auth(&seed);
        let state = Arc::new(Mutex::new(Inner::new(seed, Changes::new())));
        for (body, status) in [
            (
                json!({"type": "NS", "name": "s.zw", "data": "ns1.example.net.", "ttl": 30}),
                422,
            ),
            (
                json!({"type": "CNAME", "name": "n.zw", "data": "target.example.net.",
                       "ttl": 30}),
                422,
            ),
            (
                json!({"type": "CAA", "name": "c.zw", "data": "letsencrypt.org.", "flags": 0,
                       "tag": "issue", "ttl": 30}),
                422,
            ),
            (
                json!({"type": "CAA", "name": "i.zw", "data": "mailto:a@example.net",
                       "flags": 0, "tag": "iodef", "ttl": 30}),
                200,
            ),
            (
                json!({"type": "SRV", "name": "_a._tcp.zw", "data": "sip.example.net.",
                       "priority": 1, "weight": 2, "port": 3, "ttl": 30}),
                200,
            ),
        ] {
            let (created, answer) = create(&state, &headers, body.clone()).await;
            assert_eq!(created, StatusCode::CREATED, "{body}");
            let id = answer["domain_record"]["id"].to_string();
            let rtype = body["type"].as_str().unwrap();
            let response = record_update(
                State(state.clone()),
                headers.clone(),
                Path(("example.org".to_owned(), id)),
                axum::body::Bytes::from(json!({"type": rtype, "ttl": 60}).to_string()),
            )
            .await;
            assert_eq!(response.status().as_u16(), status, "{body}");
        }
        let response = record_update(
            State(state.clone()),
            headers.clone(),
            Path(("example.org".to_owned(), "1".to_owned())),
            axum::body::Bytes::from_static(br#"{"type":"A","ttl":60}"#),
        )
        .await;
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
    }

    /// The `name` filter of the probe of 2026-12-08: the absolute name without the final dot in
    /// any case; with the final dot, relative or partial, nothing; `meta.total` under the filter.
    #[tokio::test]
    async fn the_name_filter_is_as_observed() {
        let seed = Seed::standard();
        let headers = auth(&seed);
        let state = Arc::new(Mutex::new(Inner::new(seed, Changes::new())));
        for (name, rtype, data) in [
            ("pre.zw", "A", "192.0.2.1"),
            ("pre.zw", "A", "192.0.2.2"),
            ("pre.zw", "TXT", "zw"),
            ("prefix.zw", "A", "192.0.2.3"),
            ("a.pre.zw", "A", "192.0.2.4"),
        ] {
            let body = json!({"type": rtype, "name": name, "data": data, "ttl": 30});
            assert_eq!(create(&state, &headers, body).await.0, StatusCode::CREATED);
        }
        for (filter, total) in [
            ("pre.zw.example.org", 3),
            ("PRE.ZW.EXAMPLE.ORG", 3),
            ("pre.zw.example.org.", 0),
            ("pre.zw", 0),
            ("pre", 0),
        ] {
            let pairs = vec![("name".to_owned(), filter.to_owned())];
            let response = records_list(
                State(state.clone()),
                headers.clone(),
                Path("example.org".to_owned()),
                Query(pairs),
            )
            .await;
            let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
                .await
                .unwrap();
            let answer: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(answer["meta"]["total"], total, "{filter}");
        }
    }

    /// A page number far past the end, as large as the query can carry, is an empty page and
    /// not an overflow.
    #[test]
    fn a_page_number_past_the_end_is_an_empty_page() {
        let state = Arc::new(Mutex::new(Inner::new(Seed::standard(), Changes::new())));
        for page in [usize::MAX, usize::MAX / 2 + 1, 2] {
            let pairs = vec![
                ("page".to_owned(), page.to_string()),
                ("per_page".to_owned(), "200".to_owned()),
            ];
            let response = paginate(
                &state,
                "records",
                vec![serde_json::json!({"id": 1})],
                &pairs,
                "/v2/domains/example.org/records",
            );
            assert_eq!(response.status(), StatusCode::OK, "page {page}");
        }
    }

    /// An SOA record cannot be deleted; any other record of the domain can.
    #[tokio::test]
    async fn an_soa_record_is_not_deleted() {
        let seed = Seed::standard();
        let mut headers = HeaderMap::new();
        headers.insert(
            "authorization",
            HeaderValue::from_str(&format!("Bearer {}", seed.token)).unwrap(),
        );
        let mut inner = Inner::new(seed, Changes::new());
        for (id, rtype, data) in [(1, "SOA", "1800"), (2, "NS", "ns1.digitalocean.com")] {
            inner.records.push(Record {
                id,
                domain: "example.org".into(),
                name: "@".into(),
                rtype: rtype.into(),
                data: data.into(),
                ttl: 1800,
                fields: Fields::default(),
            });
        }
        let state = Arc::new(Mutex::new(inner));
        let delete = |id: u64| {
            record_delete(
                State(state.clone()),
                headers.clone(),
                Path(("example.org".to_owned(), id.to_string())),
            )
        };
        assert_eq!(delete(1).await.status(), StatusCode::UNPROCESSABLE_ENTITY);
        assert_eq!(state.lock().unwrap().records.len(), 2);
        assert_eq!(delete(2).await.status(), StatusCode::NO_CONTENT);
        assert_eq!(delete(2).await.status(), StatusCode::NOT_FOUND);
        assert_eq!(state.lock().unwrap().records.len(), 1);
    }
}
