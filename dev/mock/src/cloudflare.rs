//! Mock of the Cloudflare API v4 (DNS records and zones).
//!
//! Shapes follow the provider's documentation, the same sources the client cites: the API
//! reference <https://developers.cloudflare.com/api/> and the OpenAPI document
//! <https://github.com/cloudflare/api-schemas>:
//!
//! - every answer is the envelope `{success, errors[{code, message}], messages, result}`, and
//!   listings add `result_info {page, per_page, count, total_count, total_pages}`;
//! - `GET /zones` takes `name` (equal; compared exactly here, as the reference states no
//!   normalization), `status`, `per_page` (5 to 50, default 20) and `page`;
//!   a zone has `id` (at most 32 characters), `name` and `status`
//!   (`initializing`, `pending`, `active`, `moved`);
//! - `GET /zones/{zone}/dns_records` takes `type`, `name` (the exact name, an alias of
//!   `name.exact`, case-insensitive; compared here after lowercasing only, with no trimming of
//!   a trailing dot), `per_page` (1 to 5000000, default 100) and `page`;
//! - `POST /zones/{zone}/dns_records` takes `type`, `name`, `content`, `ttl` (`1` is automatic,
//!   otherwise 60 to 86400) and answers `200` with the record; names are in Punycode;
//! - `DELETE /zones/{zone}/dns_records/{record}` answers `200` with `result: {id}`;
//! - `PATCH /zones/{zone}/dns_records/{record}` changes the fields it names and answers `200`
//!   with the record;
//! - A and AAAA take an address in `content`, CNAME, NS and PTR a host name, MX a host name and
//!   `priority` (0 to 65535, required); CAA, SRV, TLSA, SSHFP, HTTPS and SVCB take `data`
//!   (`flags`/`tag`/`value`, `priority`/`weight`/`port`/`target`,
//!   `usage`/`selector`/`matching_type`/`certificate`, `algorithm`/`type`/`fingerprint`,
//!   `priority`/`target`/`value`; DS, observed: `key_tag`/`algorithm`/`digest_type`/`digest`),
//!   and their `content` is formatted from it;
//! - "A/AAAA records cannot exist on the same name as CNAME records. NS records cannot exist on
//!   the same name as any other record type";
//! - a record carries `proxied` (default false), `settings`, `comment` and `tags`, and A and AAAA
//!   `private_routing`; a proxied record's TTL is automatic;
//! - the identifiers are 32 characters at most.
//!
//! What was observed against the live API of Cloudflare on 2026-12-06, 2026-12-07 and 2026-12-08 (plain
//! requests; the client's `api.rs`, `config.rs` and `records.rs` have the observations in full),
//! and is mocked as observed:
//!
//! - TXT `content` that is a sequence of quoted strings is read by zone-file rules and stored in
//!   a normal form: each quoted string keeps its place (a string of more than 255 octets becomes
//!   strings of 255 and the rest), a `\DDD` escape of a printable ASCII character becomes the
//!   character (`"\065BC"` is stored as `"ABC"`), a character outside ASCII and a control octet
//!   become `\DDD` escapes, an escape above 255 is taken modulo 256 (`"\999"` is stored as
//!   `"\231"`), an escape of another character is the character (`"a\qb"` is stored as
//!   `"aqb"`), and `\"`, `\\` and the `\DDD` of other octets stay as they are. Two quoted strings
//!   with nothing between them are stored with one space between them (`"a""b"` as `"a" "b"`),
//!   and an empty string between two others is kept (`"a" "" "b"`, both observed on
//!   2026-12-09). Any other content
//!   (`plain`, `"open`, `"a" b`) is stored as sent without spaces at its ends and published as
//!   one character-string of its text, with its backslash escapes read (`a\065` is published as
//!   `"aA"`, `a\b` as `"ab"`) and a backslash at the end dropped. Empty content, bare or `""`,
//!   answers `400`, code 9007, "Content for TXT record is invalid."; unquoted content of more
//!   than 255 octets is published in strings of 255 octets and the rest (300 octets served as
//!   255 and 45, observed on 2026-12-09);
//! - DS takes `data` (`key_tag`, `algorithm`, `digest_type`, `digest`, observed on 2026-12-09):
//!   at a name with an NS record it is stored with the digest in upper case, in `data` and in the
//!   formatted `content` `<key_tag> <algorithm> <digest_type> <digest>`, and served; at a name
//!   without one it answers `400`, code 9210, "DS record must have a corresponding NS record at
//!   `<name>`" (the NS rule of the documentation below does not apply to DS);
//! - names and host names (CNAME, MX, NS, PTR `content`, the SRV `data.target`) sent in upper
//!   case or with a final dot are stored in lower case without it; an HTTPS or SVCB target is
//!   stored with a final dot, and a bare `no-default-alpn` in its `value` as
//!   `no-default-alpn=""`; `.` stays `.` (a null MX, an SRV or HTTPS target); an AAAA address
//!   is stored in lower case; a CAA value outside ASCII is stored as `\DDD` escapes and a
//!   backslash in it is dropped; a TLSA `certificate` and an SSHFP `fingerprint` keep their
//!   case; the formatted `content` of CAA (`flags tag "value"`), SRV (`weight port target`),
//!   TLSA (`usage selector matching_type certificate`), SSHFP (`algorithm type fingerprint`)
//!   and HTTPS and SVCB (`priority target value`) is as the mock writes it;
//! - a name that does not end with the zone's is taken as relative to it;
//! - a `ttl` of 0, a create without `ttl`, and any `ttl` on a proxied record are stored as 1
//!   (automatic); a `ttl` of 59 or 86401 answers `400`, code 9021, "TTL must be between 60 and
//!   86400 seconds, or 1 for Automatic.";
//! - refusals: an A without an address, code 9005; a type the API does not know, code 9002;
//!   `proxied` on a type other than A, AAAA and CNAME, code 9004; an MX without `priority`, code
//!   9100; a CNAME, MX, NS or PTR target that is not a host name, code 9007; a CAA without its
//!   `data` fields, code 9101; a second CNAME at a name, or a CNAME next to an A, code 81053;
//!   a record that exists (same zone, name, type and content), code 81058; a `per_page`
//!   outside 1 to 5000000, code 9205;
//! - a `PATCH` that names another type or another name is applied;
//! - a record path under a zone identifier of 32 hex digits the API does not know answers
//!   `403`, code `10000`, "Authentication error" (for the record listing and the create, under a
//!   random identifier and under the identifier of a zone deleted two seconds before; the
//!   update and the delete are mocked alike); an identifier that is not hex answers `404`, code
//!   7003. [`Control::set_unknown_zone_not_found`] makes every unknown identifier answer the
//!   `404`, for the client's handling of it;
//! - a delete and a `PATCH` of an unknown record answer `404`, code 81044, "Record does not
//!   exist."; on 2026-12-10 (`live_cloudflare_assumptions`), the losing delete of two
//!   concurrent deletes of one TXT record answered `400` with the same code and message
//!   ([`Control::set_missing_delete_bad_request`]);
//! - a wrong token answers `401`, code 1000, "Invalid API Token" (observed on
//!   `/user/tokens/verify`; the code on the record paths was not observed);
//! - the page count of an empty listing is `0`, and a page past the end of a listing that has
//!   items states `count` 0, `total_count` 0 and `total_pages` 1.
//!
//! Where the mock is simpler than the API, or invents (a test that depends on one of these
//! proves only how the client handles it, not that the provider does so):
//!
//! - the API lists the records of one name and type newest first; the mock lists them in the
//!   order they were created (the client does not depend on the order);
//! - a zone that is not `active` is listed with its status and its record paths answer as
//!   usual (no such zone was observed);
//! - the mock takes `tags`, which a Free-plan zone refuses (`400`, code 9300, "DNS record has 1
//!   tags, exceeding the quota of 0."), as a plan with a tag quota would;
//! - a host name must be letters, digits, `-`, `_` and `*` in dot-separated labels (stricter
//!   than "a valid hostname"); a TLSA `certificate` and an SSHFP `fingerprint` must be
//!   non-empty hex; other malformed `data` answers `400`, code 9000;
//! - a proxied record is published with its own content: the name servers answer it with the
//!   provider's own addresses and TTL 300 (observed on 2026-12-08), which the mock has not;
//! - a listed record carries `data` only for the types that take it;
//! - an empty quoted string first or last in content beside others (`"" "x"`, `"x" ""`) is
//!   stored as sent; the API's answer to it was not observed, and the client never sends it.
//!
//! Error texts are invented.
//!
//! A test holds a [`CloudflareMock`]. It dereferences to the [`MockServer`], so the request log
//! and the fault queue of the shared harness work as usual:
//!
//! ```text
//! let mock = CloudflareMock::start(Seed::standard()).await;
//! mock.faults().push(Fault::on("POST", "/client/v4/zones/*/dns_records").status(500));
//! // ... drive the client against mock.base_url() ...
//! assert_eq!(mock.control().txt_values("_acme-challenge.example.org"), ["v1"]);
//! ```
//!
//! The mock is a [`ChangeSource`]: it reports every change of its published records through
//! [`CloudflareMock::changes`], each record of a name and type grouped into one rrset, and a
//! `link::link` serves them over DNS. The published form of a record: its
//! `content` (TXT content that is not a sequence of quoted strings as one quoted string, see
//! above; in pieces of 255 octets when it is longer, as observed), a host name with the
//! trailing dot added (CNAME, NS, PTR), MX as `<priority> <host>.`, SRV as `<priority> <weight>
//! <port> <target>.`; the TTL of the set is the smallest TTL of its records, none when every
//! record's TTL is automatic (`1`). A proxied record is published with its own content (see
//! above), and the status of a zone does not change what is published. [`Control::reset`] returns the mock to its seed.

// Handlers return finished HTTP answers as their error values and hand them straight to axum;
// boxing them would only add noise.
#![allow(clippy::result_large_err)]

use std::collections::HashMap;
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
pub const API_PATH: &str = "/client/v4";

/// The state the mock starts from.
#[derive(Clone, Debug)]
pub struct Seed {
    /// The API token the mock accepts.
    pub token: String,
    /// Names of the zones, all `active`.
    pub zones: Vec<String>,
}

impl Seed {
    /// The token `cf-test-token` and the zone `example.org`.
    pub fn standard() -> Self {
        Self {
            token: "cf-test-token".into(),
            zones: vec!["example.org".into()],
        }
    }
}

/// A zone as the mock holds it.
#[derive(Clone, Debug)]
pub struct Zone {
    /// The zone's identifier.
    pub id: String,
    /// The zone name, lowercase, without the trailing dot.
    pub name: String,
    /// `active`, `pending`, `initializing` or `moved`.
    pub status: String,
}

/// A DNS record as the mock holds it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Record {
    /// The record's identifier.
    pub id: String,
    /// The zone's identifier.
    pub zone_id: String,
    /// The owner name, lowercase, without the trailing dot.
    pub name: String,
    /// The record type.
    pub rtype: String,
    /// The content as stored; quoted TXT content is in its normal form (module documentation).
    pub content: String,
    /// TTL in seconds; `1` is automatic.
    pub ttl: u32,
    /// The MX preference.
    pub priority: Option<u16>,
    /// The components of a CAA, SRV or TLSA record.
    pub data: Option<Value>,
    /// Proxied.
    pub proxied: bool,
    /// Private routing (A and AAAA).
    pub private_routing: bool,
    /// The settings object.
    pub settings: Value,
    /// The comment.
    pub comment: Option<String>,
    /// The tags.
    pub tags: Vec<String>,
}

impl Record {
    /// A record with every optional field at its default; the caller sets the rest.
    fn bare() -> Record {
        Record {
            id: String::new(),
            zone_id: String::new(),
            name: String::new(),
            rtype: String::new(),
            content: String::new(),
            ttl: 1,
            priority: None,
            data: None,
            proxied: false,
            private_routing: false,
            settings: json!({}),
            comment: None,
            tags: Vec::new(),
        }
    }

    /// The record's value in zone-file form (module documentation).
    fn published_value(&self) -> String {
        let host = |name: &str| format!("{}.", name.trim_end_matches('.'));
        match self.rtype.as_str() {
            "CNAME" | "NS" | "PTR" => host(&self.content),
            "MX" => format!("{} {}", self.priority.unwrap_or(0), host(&self.content)),
            "SRV" => {
                let field = |key: &str| self.data.as_ref().and_then(|d| d.get(key)).cloned();
                let number = |key: &str| field(key).and_then(|v| v.as_u64()).unwrap_or(0);
                let target = field("target")
                    .and_then(|v| v.as_str().map(str::to_owned))
                    .unwrap_or_default();
                format!(
                    "{} {} {} {}",
                    number("priority"),
                    number("weight"),
                    number("port"),
                    host(&target)
                )
            }
            "TXT" if quoted_normal(self.content.trim()).is_none() => {
                let text = unquoted_octets(&self.content);
                let strings: Vec<String> = text.chunks(255).map(quoted).collect();
                if strings.is_empty() {
                    "\"\"".to_owned()
                } else {
                    strings.join(" ")
                }
            }
            _ => self.content.clone(),
        }
    }

    /// The record as the API lists it.
    fn to_json(&self) -> Value {
        let mut out = json!({
            "id": self.id,
            "zone_id": self.zone_id,
            "type": self.rtype,
            "name": self.name,
            "content": self.content,
            "ttl": self.ttl,
            "proxied": self.proxied,
            "proxiable": matches!(self.rtype.as_str(), "A" | "AAAA" | "CNAME"),
            "settings": self.settings,
            "comment": self.comment,
            "tags": self.tags,
        });
        if let Some(priority) = self.priority {
            out["priority"] = json!(priority);
        }
        if let Some(data) = &self.data {
            out["data"] = data.clone();
        }
        if matches!(self.rtype.as_str(), "A" | "AAAA") {
            out["private_routing"] = json!(self.private_routing);
        }
        out
    }
}

#[derive(Debug)]
struct Inner {
    /// The seed the mock was started with, for [`Control::reset`].
    seed: Seed,
    changes: Changes,
    token: String,
    zones: Vec<Zone>,
    records: Vec<Record>,
    next_id: u64,
    /// When set, no page holds more items than this, whatever `per_page` says.
    page_cap: Option<usize>,
    /// When set, the record listing ignores its `name` and `type` filters.
    ignore_filters: bool,
    /// When set, a record path under an unknown zone identifier answers `404`.
    unknown_zone_not_found: bool,
    /// When set, deleting a missing record in a known zone answers `400`.
    missing_delete_bad_request: bool,
}

impl Inner {
    /// The state of a mock started with `seed`.
    fn new(seed: Seed, changes: Changes) -> Inner {
        let mut inner = Inner {
            seed: seed.clone(),
            changes,
            token: seed.token.clone(),
            zones: Vec::new(),
            records: Vec::new(),
            next_id: 0,
            page_cap: None,
            ignore_filters: false,
            unknown_zone_not_found: false,
            missing_delete_bad_request: false,
        };
        for name in &seed.zones {
            let id = inner.new_id();
            inner.zones.push(Zone {
                id,
                name: normalize(name),
                status: "active".into(),
            });
        }
        inner
    }

    /// What a DNS server for the mock's zones would answer (module documentation).
    fn published(&self) -> Published {
        let mut out = Published::new();
        for zone in &self.zones {
            out.zone(&zone.name);
        }
        for record in &self.records {
            let Some(zone) = self.zone(&record.zone_id) else {
                continue;
            };
            let ttl = (record.ttl != 1).then_some(record.ttl);
            out.record(
                &zone.name,
                &record.name,
                &record.rtype,
                ttl,
                record.published_value(),
            );
        }
        out
    }

    /// Reports every published rrset that differs from `before`. Called with the state locked,
    /// after a change.
    fn report(&self, before: &Published, origin: Origin) {
        self.changes.emit_diff(before, &self.published(), origin);
    }

    /// A new identifier in the 32-character form the provider uses.
    fn new_id(&mut self) -> String {
        self.next_id += 1;
        format!("{:032x}", self.next_id)
    }

    fn zone(&self, id: &str) -> Option<&Zone> {
        self.zones.iter().find(|z| z.id == id)
    }
}

type Shared = Arc<Mutex<Inner>>;

fn lock(state: &Shared) -> MutexGuard<'_, Inner> {
    // Every state of the mock is usable; a test that panicked elsewhere must not poison it.
    state.lock().unwrap_or_else(PoisonError::into_inner)
}

/// A running Cloudflare mock. Dereferences to its [`MockServer`] for the request log and the
/// fault queue; [`CloudflareMock::control`] reads and changes the state.
#[derive(Debug)]
pub struct CloudflareMock {
    server: MockServer,
    control: Control,
}

/// Reads and changes the state of a [`CloudflareMock`]. Cheap to clone, so that a fault hook
/// ([`Fault::run`](crate::Fault::run)) can change the state between two requests of a client.
#[derive(Clone, Debug)]
pub struct Control {
    state: Shared,
    changes: Changes,
    log: RequestLog,
    faults: Faults,
}

impl Deref for CloudflareMock {
    type Target = MockServer;

    fn deref(&self) -> &MockServer {
        &self.server
    }
}

impl CloudflareMock {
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
            .route("/client/v4/zones", get(zones_list))
            .route(
                "/client/v4/zones/{zone}/dns_records",
                get(records_list).post(record_create),
            )
            .route(
                "/client/v4/zones/{zone}/dns_records/{record}",
                axum::routing::delete(record_delete).patch(record_update),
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

impl ChangeSource for CloudflareMock {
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

    /// Returns the mock to the seed it was started with: its token, its zones under their
    /// first identifiers, no records, no page cap, the record filters honored, an empty request
    /// log and no pending faults. Reports the removal of every rrset that was published.
    pub fn reset(&self) {
        self.faults.clear();
        self.change(|inner| {
            let seed = inner.seed.clone();
            *inner = Inner::new(seed, inner.changes.clone());
        });
        self.log.clear();
    }

    /// Every zone.
    pub fn zones(&self) -> Vec<Zone> {
        lock(&self.state).zones.clone()
    }

    /// The identifier of zone `name`.
    ///
    /// # Panics
    ///
    /// If there is no such zone.
    pub fn zone_id(&self, name: &str) -> String {
        let name = normalize(name);
        lock(&self.state)
            .zones
            .iter()
            .find(|z| z.name == name)
            .map(|z| z.id.clone())
            .unwrap_or_else(|| panic!("no zone {name}"))
    }

    /// Adds an `active` zone and returns its identifier.
    pub fn insert_zone(&self, name: &str) -> String {
        let mut inner = lock(&self.state);
        let id = inner.new_id();
        inner.zones.push(Zone {
            id: id.clone(),
            name: normalize(name),
            status: "active".into(),
        });
        id
    }

    /// Sets the status of zone `name`.
    pub fn set_zone_status(&self, name: &str, status: &str) {
        let name = normalize(name);
        for zone in lock(&self.state)
            .zones
            .iter_mut()
            .filter(|z| z.name == name)
        {
            zone.status = status.to_owned();
        }
    }

    /// Deletes zone `name` with its records, as its owner would: its identifier is then one
    /// the mock does not know, and a lookup by name finds nothing.
    pub fn remove_zone(&self, name: &str) {
        let name = normalize(name);
        self.change(|inner| {
            let ids: Vec<String> = inner
                .zones
                .iter()
                .filter(|z| z.name == name)
                .map(|z| z.id.clone())
                .collect();
            inner.zones.retain(|z| z.name != name);
            inner.records.retain(|r| !ids.contains(&r.zone_id));
        });
    }

    /// Deletes zone `name` and creates it again under a new identifier, with the same records
    /// (under new record identifiers). Returns the new zone identifier.
    ///
    /// # Panics
    ///
    /// If there is no such zone.
    pub fn recreate_zone(&self, name: &str) -> String {
        let name = normalize(name);
        let mut inner = lock(&self.state);
        let new_id = inner.new_id();
        let old_id = inner
            .zones
            .iter()
            .find(|z| z.name == name)
            .map(|z| z.id.clone())
            .unwrap_or_else(|| panic!("no zone {name}"));
        for zone in inner.zones.iter_mut().filter(|z| z.id == old_id) {
            zone.id = new_id.clone();
        }
        for i in 0..inner.records.len() {
            if inner.records[i].zone_id == old_id {
                let record_id = inner.new_id();
                let record = &mut inner.records[i];
                record.zone_id = new_id.clone();
                record.id = record_id;
            }
        }
        new_id
    }

    /// Limits every page to `n` items, whatever `per_page` says (forces paging).
    pub fn set_page_cap(&self, n: usize) {
        lock(&self.state).page_cap = Some(n);
    }

    /// Makes the record listing ignore its `name` and `type` filters and return every record of
    /// the zone (a test switch for a filter looser than documented, not an invented answer).
    pub fn set_ignore_filters(&self, ignore: bool) {
        lock(&self.state).ignore_filters = ignore;
    }

    /// Makes a record path under a zone identifier the mock does not know answer `404`, code
    /// `7003`, instead of the observed `403`, code `10000` (module documentation): a test
    /// switch for the client's handling of a `404`, which the API was never seen to give.
    pub fn set_unknown_zone_not_found(&self, not_found: bool) {
        lock(&self.state).unknown_zone_not_found = not_found;
    }

    /// Makes a delete of a missing record in a known zone answer `400`, code `81044`, as in
    /// the concurrent delete observed on 2026-12-10. By default the mock returns `404`.
    pub fn set_missing_delete_bad_request(&self, bad_request: bool) {
        lock(&self.state).missing_delete_bad_request = bad_request;
    }

    /// Every record.
    pub fn records(&self) -> Vec<Record> {
        lock(&self.state).records.clone()
    }

    /// The records of `name` and `rtype`.
    pub fn records_of(&self, name: &str, rtype: &str) -> Vec<Record> {
        let name = normalize(name);
        lock(&self.state)
            .records
            .iter()
            .filter(|r| r.name == name && r.rtype == rtype)
            .cloned()
            .collect()
    }

    /// The TXT values at `name` without their outer quotes, in creation order.
    pub fn txt_values(&self, name: &str) -> Vec<String> {
        self.records_of(name, "TXT")
            .iter()
            .map(|r| r.content.trim_matches('"').to_owned())
            .collect()
    }

    /// Creates a record in zone `zone` directly, as another writer would. `content` is the
    /// API's text. Returns the record's identifier.
    ///
    /// # Panics
    ///
    /// If there is no such zone.
    pub fn insert_record(
        &self,
        zone: &str,
        name: &str,
        rtype: &str,
        content: &str,
        ttl: u32,
    ) -> String {
        let zone_id = self.zone_id(zone);
        self.change(|inner| {
            let id = inner.new_id();
            inner.records.push(Record {
                id: id.clone(),
                zone_id,
                name: normalize(name),
                rtype: rtype.to_owned(),
                content: content.to_owned(),
                ttl,
                ..Record::bare()
            });
            id
        })
    }

    /// Creates a record in zone `zone` directly from a JSON object in the API's form (`type`,
    /// `name`, and any of `content`, `priority`, `data`, `ttl`, `proxied`, `private_routing`,
    /// `settings`, `comment`, `tags`), as another writer would. Nothing is validated; a missing
    /// `content` is computed for CAA, SRV and TLSA. Returns the record's identifier.
    ///
    /// # Panics
    ///
    /// If there is no such zone, or `type` or `name` is missing.
    pub fn insert_json(&self, zone: &str, record: &Value) -> String {
        let zone_id = self.zone_id(zone);
        self.change(|inner| Self::push_json(inner, zone_id, record))
    }

    fn push_json(inner: &mut Inner, zone_id: String, record: &Value) -> String {
        let id = inner.new_id();
        let rtype = record["type"].as_str().expect("type").to_owned();
        let data = record.get("data").cloned();
        let content = record["content"]
            .as_str()
            .map(str::to_owned)
            .or_else(|| data.as_ref().and_then(|d| formatted(&rtype, d)))
            .unwrap_or_default();
        inner.records.push(Record {
            id: id.clone(),
            zone_id,
            name: normalize(record["name"].as_str().expect("name")),
            rtype,
            content,
            ttl: record["ttl"]
                .as_u64()
                .and_then(|t| u32::try_from(t).ok())
                .unwrap_or(1),
            priority: record["priority"]
                .as_u64()
                .and_then(|p| u16::try_from(p).ok()),
            data,
            proxied: record["proxied"].as_bool().unwrap_or(false),
            private_routing: record["private_routing"].as_bool().unwrap_or(false),
            settings: record.get("settings").cloned().unwrap_or_else(|| json!({})),
            comment: record["comment"].as_str().map(str::to_owned),
            tags: record["tags"]
                .as_array()
                .map(|tags| {
                    tags.iter()
                        .filter_map(|t| t.as_str().map(str::to_owned))
                        .collect()
                })
                .unwrap_or_default(),
        });
        id
    }

    /// Deletes the records of `name` and `rtype`, as another writer would.
    pub fn delete_records(&self, name: &str, rtype: &str) {
        let name = normalize(name);
        self.change(|inner| {
            inner
                .records
                .retain(|r| !(r.name == name && r.rtype == rtype));
        });
    }
}

fn normalize(name: &str) -> String {
    name.trim().trim_end_matches('.').to_lowercase()
}

/// An error answer in the documented envelope.
fn failure(status: StatusCode, code: i64, message: &str) -> Response {
    (
        status,
        axum::Json(json!({
            "success": false,
            "errors": [{"code": code, "message": message}],
            "messages": [],
            "result": null,
        })),
    )
        .into_response()
}

fn bad_request(message: &str) -> Response {
    failure(StatusCode::BAD_REQUEST, 9000, message)
}

/// The answer of a record path under a zone identifier the mock does not know (module
/// documentation).
fn unknown_zone(inner: &Inner, zone: &str) -> Response {
    // Observed against the live API on 2026-12-08: a zone path whose identifier is not hex is
    // answered `404`, code 7003, "Could not route to ..., perhaps your object identifier is
    // invalid?"; one of 32 hex digits that is no zone `403`, code 10000.
    let hex = zone.len() == 32 && zone.bytes().all(|b| b.is_ascii_hexdigit());
    if inner.unknown_zone_not_found || !hex {
        failure(StatusCode::NOT_FOUND, 7003, "No route for the URI")
    } else {
        failure(StatusCode::FORBIDDEN, 10000, "Authentication error")
    }
}

/// A success answer; `info` is the `result_info` of a listing.
fn success(result: Value, info: Option<Value>) -> Response {
    let mut body = json!({"success": true, "errors": [], "messages": [], "result": result});
    if let Some(info) = info {
        body["result_info"] = info;
    }
    axum::Json(body).into_response()
}

/// Checks the token.
fn authenticate(inner: &Inner, headers: &HeaderMap) -> Result<(), Response> {
    let want = format!("Bearer {}", inner.token);
    match headers
        .get("authorization")
        .and_then(|value| value.to_str().ok())
    {
        Some(got) if got == want => Ok(()),
        // Observed against the live API on 2026-12-08 for a wrong token on
        // `/user/tokens/verify`: `401`, code 1000, "Invalid API Token" (module documentation).
        _ => Err(failure(StatusCode::UNAUTHORIZED, 1000, "Invalid API Token")),
    }
}

/// Paging parameters: `per_page` within `min..=max` (default `default`), `page` from 1.
fn paging(
    query: &HashMap<String, String>,
    cap: Option<usize>,
    (min, max, default): (usize, usize, usize),
) -> Result<(usize, usize), Response> {
    let per_page = match query.get("per_page") {
        None => default,
        Some(text) => text
            .parse::<usize>()
            .ok()
            .filter(|n| (min..=max).contains(n))
            // Observed against the live API on 2026-12-08 for 0 and 5000001: code 9205.
            .ok_or_else(|| {
                failure(
                    StatusCode::BAD_REQUEST,
                    9205,
                    &format!("per_page must be a number between {min} and {max}."),
                )
            })?,
    };
    let page = match query.get("page") {
        None => 1,
        Some(text) => text
            .parse::<usize>()
            .ok()
            .filter(|&n| n >= 1)
            .ok_or_else(|| bad_request("page is out of range"))?,
    };
    Ok((cap.map_or(per_page, |cap| per_page.min(cap)), page))
}

/// One page of `items` and its `result_info`.
fn page_of(items: &[Value], per_page: usize, page: usize) -> (Vec<Value>, Value) {
    let total_pages = items.len().div_ceil(per_page);
    let slice: Vec<Value> = items
        .iter()
        .skip((page - 1).saturating_mul(per_page))
        .take(per_page)
        .cloned()
        .collect();
    if page > total_pages && total_pages > 0 {
        // A page past the end, as observed (module documentation).
        let info = json!({
            "page": page,
            "per_page": per_page,
            "count": 0,
            "total_count": 0,
            "total_pages": 1,
        });
        return (slice, info);
    }
    let info = json!({
        "page": page,
        "per_page": per_page,
        "count": slice.len(),
        "total_count": items.len(),
        "total_pages": total_pages,
    });
    (slice, info)
}

async fn zones_list(
    State(state): State<Shared>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
) -> Response {
    let inner = lock(&state);
    if let Err(response) = authenticate(&inner, &headers) {
        return response;
    }
    let (per_page, page) = match paging(&query, inner.page_cap, (5, 50, 20)) {
        Ok(paging) => paging,
        Err(response) => return response,
    };
    let all: Vec<Value> = inner
        .zones
        .iter()
        .filter(|z| query.get("name").is_none_or(|name| z.name == *name))
        .filter(|z| query.get("status").is_none_or(|status| z.status == *status))
        .map(|z| json!({"id": z.id, "name": z.name, "status": z.status}))
        .collect();
    let (items, info) = page_of(&all, per_page, page);
    success(json!(items), Some(info))
}

async fn records_list(
    State(state): State<Shared>,
    headers: HeaderMap,
    Path(zone): Path<String>,
    Query(query): Query<HashMap<String, String>>,
) -> Response {
    let inner = lock(&state);
    if let Err(response) = authenticate(&inner, &headers) {
        return response;
    }
    if inner.zone(&zone).is_none() {
        return unknown_zone(&inner, &zone);
    }
    let (per_page, page) = match paging(&query, inner.page_cap, (1, 5_000_000, 100)) {
        Ok(paging) => paging,
        Err(response) => return response,
    };
    let name_filter = query
        .get("name")
        .or_else(|| query.get("name.exact"))
        .map(|name| name.to_lowercase())
        .filter(|_| !inner.ignore_filters);
    let type_filter = query.get("type").filter(|_| !inner.ignore_filters);
    let all: Vec<Value> = inner
        .records
        .iter()
        .filter(|r| r.zone_id == zone)
        .filter(|r| type_filter.is_none_or(|t| *t == r.rtype))
        .filter(|r| name_filter.as_ref().is_none_or(|name| *name == r.name))
        .map(Record::to_json)
        .collect();
    let (items, info) = page_of(&all, per_page, page);
    success(json!(items), Some(info))
}

/// One character-string in zone-file form: `"` and `\\` escaped, octets outside printable
/// ASCII as `\DDD`.
fn quoted(bytes: &[u8]) -> String {
    let mut out = String::from("\"");
    for &b in bytes {
        match b {
            b'"' => out.push_str("\\\""),
            b'\\' => out.push_str("\\\\"),
            0x20..=0x7e => out.push(char::from(b)),
            _ => out.push_str(&format!("\\{b:03}")),
        }
    }
    out.push('"');
    out
}

/// TXT content as the mock stores it (module documentation): content that is a sequence of
/// quoted strings in its normal form, each string of at most 255 octets (a longer one split);
/// any other content as sent, without spaces at its ends. `None` for content the mock refuses:
/// empty content, bare or `""`.
fn stored_txt_content(content: &str) -> Option<String> {
    let trimmed = content.trim();
    if trimmed.is_empty() || trimmed == "\"\"" {
        return None;
    }
    // Observed on 2026-12-08: content that is not a sequence of quoted strings (`"open`, `"a" b`)
    // is stored as sent and served as one string of its text.
    Some(quoted_normal(trimmed).unwrap_or_else(|| trimmed.to_owned()))
}

/// The normal form of content that is a sequence of quoted strings, `None` for other content.
// Observed on 2026-12-07: one quoted string of 300 octets is stored as two, of 255 and 45 octets;
// on 2026-12-08: `"a\qb"` is stored as `"aqb"` and `"\999"` as `"\231"`.
fn quoted_normal(trimmed: &str) -> Option<String> {
    if !trimmed.starts_with('"') {
        return None;
    }
    let mut strings = Vec::new();
    let mut rest = trimmed;
    while !rest.is_empty() {
        let mut chars = rest.strip_prefix('"')?.chars();
        let mut octets: Vec<u8> = Vec::new();
        loop {
            match chars.next()? {
                '"' => break,
                '\\' => {
                    let c = chars.next()?;
                    if c.is_ascii_digit() {
                        let digits: String = [Some(c), chars.next(), chars.next()]
                            .into_iter()
                            .collect::<Option<String>>()?;
                        let value = digits.parse::<u16>().ok()?;
                        octets.push(u8::try_from(value % 256).ok()?);
                    } else {
                        octets.extend(c.to_string().bytes());
                    }
                }
                c => octets.extend(c.to_string().bytes()),
            }
        }
        if octets.is_empty() {
            strings.push(quoted(&octets));
        }
        for piece in octets.chunks(255) {
            strings.push(quoted(piece));
        }
        rest = chars.as_str().trim_start();
    }
    Some(strings.join(" "))
}

/// The octets of content that is not a sequence of quoted strings, as the name servers serve
/// it: its text with each backslash escape read as the octet it names (three digits: the value;
/// any other character: itself), and a backslash at the end dropped.
// Observed on 2026-12-08: unquoted `a\\b`, `a\"b`, `a\065`, `zw-end\` and `\bzw` were served as
// `a\b`, `a"b`, `aA`, `zw-end` and `bzw`.
fn unquoted_octets(content: &str) -> Vec<u8> {
    let mut out = Vec::new();
    let mut rest = content.as_bytes();
    while let Some((&b, tail)) = rest.split_first() {
        rest = tail;
        if b != b'\\' {
            out.push(b);
            continue;
        }
        match rest {
            [d1, d2, d3, tail @ ..] if [d1, d2, d3].iter().all(|d| d.is_ascii_digit()) => {
                let value =
                    u16::from(d1 - b'0') * 100 + u16::from(d2 - b'0') * 10 + u16::from(d3 - b'0');
                out.push(u8::try_from(value % 256).unwrap_or_default());
                rest = tail;
            }
            [c, tail @ ..] => {
                out.push(*c);
                rest = tail;
            }
            [] => break,
        }
    }
    out
}

/// The record types this mock accepts in a write.
const WRITABLE: &[&str] = &[
    "A", "AAAA", "CAA", "CNAME", "DS", "HTTPS", "MX", "NS", "PTR", "SRV", "SSHFP", "SVCB", "TLSA",
    "TXT",
];

/// A host name as this mock accepts it (see the module documentation).
fn valid_host(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 253
        && name.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && label
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"-_*".contains(&b))
        })
}

/// A number field of `data` within `0..=max`.
fn data_number(data: &Value, key: &str, max: u64) -> Option<u64> {
    data.get(key).and_then(Value::as_u64).filter(|n| *n <= max)
}

/// The formatted content of a record with `data`, or `None` when `data` is not valid for the
/// type.
fn formatted(rtype: &str, data: &Value) -> Option<String> {
    match rtype {
        "CAA" => {
            let flags = data_number(data, "flags", 255)?;
            let tag = data.get("tag").and_then(Value::as_str)?;
            let value = data.get("value").and_then(Value::as_str)?;
            (!tag.is_empty()).then(|| format!("{flags} {tag} \"{value}\""))
        }
        "SRV" => {
            data_number(data, "priority", 65_535)?;
            let weight = data_number(data, "weight", 65_535)?;
            let port = data_number(data, "port", 65_535)?;
            let target = data.get("target").and_then(Value::as_str)?;
            (valid_host(target) || target == ".").then(|| format!("{weight} {port} {target}"))
        }
        // Observed on 2026-12-08: `<algorithm> <type> <fingerprint>`, the fingerprint as sent.
        "SSHFP" => {
            let algorithm = data_number(data, "algorithm", 255)?;
            let fp_type = data_number(data, "type", 255)?;
            let fingerprint = data.get("fingerprint").and_then(Value::as_str)?;
            (!fingerprint.is_empty() && fingerprint.bytes().all(|b| b.is_ascii_hexdigit()))
                .then(|| format!("{algorithm} {fp_type} {fingerprint}"))
        }
        // Observed on 2026-12-08: `<priority> <target> <value>`, the value as sent.
        "HTTPS" | "SVCB" => {
            let priority = data_number(data, "priority", 65_535)?;
            let target = data.get("target").and_then(Value::as_str)?;
            let value = data.get("value").and_then(Value::as_str)?;
            let host = target.strip_suffix('.').unwrap_or(target);
            (target == "." || valid_host(host)).then(|| {
                if value.is_empty() {
                    format!("{priority} {target}")
                } else {
                    format!("{priority} {target} {value}")
                }
            })
        }
        // Observed on 2026-12-09: `<key_tag> <algorithm> <digest_type> <digest>`, the digest in
        // upper case whatever case it was sent in.
        "DS" => {
            let key_tag = data_number(data, "key_tag", 65_535)?;
            let algorithm = data_number(data, "algorithm", 255)?;
            let digest_type = data_number(data, "digest_type", 255)?;
            let digest = data.get("digest").and_then(Value::as_str)?;
            (!digest.is_empty()
                && digest.len() % 2 == 0
                && digest.bytes().all(|b| b.is_ascii_hexdigit()))
            .then(|| {
                format!(
                    "{key_tag} {algorithm} {digest_type} {}",
                    digest.to_ascii_uppercase()
                )
            })
        }
        "TLSA" => {
            let usage = data_number(data, "usage", 255)?;
            let selector = data_number(data, "selector", 255)?;
            let matching = data_number(data, "matching_type", 255)?;
            let certificate = data.get("certificate").and_then(Value::as_str)?;
            (!certificate.is_empty()
                && certificate.len() % 2 == 0
                && certificate.bytes().all(|b| b.is_ascii_hexdigit()))
            .then(|| format!("{usage} {selector} {matching} {certificate}"))
        }
        _ => None,
    }
}

/// An HTTPS or SVCB `value` with each bare `no-default-alpn` (a parameter outside double quotes
/// and without `=`) written as `no-default-alpn=""`, as the API was seen to store it.
fn with_empty_no_default_alpn(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    let mut token = String::new();
    let mut quoted = false;
    let mut escaped = false;
    let flush = |token: &mut String, out: &mut String| {
        out.push_str(token);
        if token == "no-default-alpn" {
            out.push_str("=\"\"");
        }
        token.clear();
    };
    for c in value.chars() {
        if escaped {
            escaped = false;
        } else if c == '\\' {
            escaped = true;
        } else if c == '"' {
            quoted = !quoted;
        } else if c == ' ' && !quoted {
            flush(&mut token, &mut out);
            out.push(c);
            continue;
        }
        token.push(c);
    }
    flush(&mut token, &mut out);
    out
}

/// Checks the per-type fields of `record` (type, content, priority, data, TTL, proxied) and
/// fills in the formatted content of the types with `data`.
fn validate_fields(record: &mut Record) -> Result<(), Response> {
    let rtype = record.rtype.as_str();
    if !WRITABLE.contains(&rtype) {
        return Err(failure(
            StatusCode::BAD_REQUEST,
            9002,
            &format!("DNS record type \"{rtype}\" is invalid."),
        ));
    }
    // Observed on 2026-12-07: a `ttl` of 0 is stored as 1 (automatic); 59 and 86401 are
    // refused with code 9021 and this message.
    if record.ttl == 0 {
        record.ttl = 1;
    }
    if record.ttl != 1 && !(60..=86_400).contains(&record.ttl) {
        return Err(failure(
            StatusCode::BAD_REQUEST,
            9021,
            "TTL must be between 60 and 86400 seconds, or 1 for Automatic.",
        ));
    }
    // Observed against the live API on 2026-12-08: `proxied` on an MX is refused (code 9004),
    // and a proxied A created with `ttl` 120 is stored with 1 (automatic).
    if record.proxied {
        if !matches!(rtype, "A" | "AAAA" | "CNAME") {
            return Err(failure(
                StatusCode::BAD_REQUEST,
                9004,
                "This record type cannot be proxied.",
            ));
        }
        record.ttl = 1;
    }
    if rtype == "TXT" {
        let Some(stored) = stored_txt_content(&record.content) else {
            // Observed on 2026-12-07 for empty content, bare and as `""`.
            return Err(failure(
                StatusCode::BAD_REQUEST,
                9007,
                "Content for TXT record is invalid.",
            ));
        };
        record.content = stored;
    }
    // Observed on 2026-12-07 (plain requests, module documentation): host names are stored in
    // lower case without a final dot, whether sent with one or in upper case, and an AAAA
    // address in its lower-case form.
    if matches!(rtype, "CNAME" | "NS" | "PTR" | "MX") && record.content != "." {
        record.content = normalize(&record.content);
    }
    if rtype == "AAAA"
        && let Ok(address) = record.content.parse::<std::net::Ipv6Addr>()
    {
        record.content = address.to_string();
    }
    if matches!(rtype, "SRV" | "HTTPS" | "SVCB")
        && let Some(target) = record
            .data
            .as_mut()
            .and_then(|d| d.get_mut("target"))
            .filter(|t| t.is_string())
    {
        let sent = target.as_str().unwrap_or_default();
        // Observed on 2026-12-08: an HTTPS or SVCB target is stored with a final dot, an SRV
        // target without one; `.` stays `.`.
        let host = match (sent, rtype) {
            (".", _) => ".".to_owned(),
            (_, "SRV") => normalize(sent),
            _ => format!("{}.", normalize(sent)),
        };
        *target = Value::String(host);
    }
    // Observed on 2026-12-08: an HTTPS `value` `mandatory="alpn" alpn="h2" no-default-alpn` was
    // stored as `mandatory="alpn" alpn="h2" no-default-alpn=""`; the rest of the value as sent.
    if matches!(rtype, "HTTPS" | "SVCB")
        && let Some(value) = record
            .data
            .as_mut()
            .and_then(|d| d.get_mut("value"))
            .filter(|v| v.is_string())
    {
        let stored = with_empty_no_default_alpn(value.as_str().unwrap_or_default());
        *value = Value::String(stored);
    }
    // Observed on 2026-12-08: a CAA value outside ASCII is stored as `\DDD` escapes, and a
    // backslash in it is dropped.
    if rtype == "CAA"
        && let Some(value) = record
            .data
            .as_mut()
            .and_then(|d| d.get_mut("value"))
            .filter(|v| v.is_string())
    {
        let sent = value.as_str().unwrap_or_default();
        let mut stored = String::new();
        for b in sent.bytes().filter(|b| *b != b'\\') {
            if b.is_ascii() {
                stored.push(char::from(b));
            } else {
                stored.push_str(&format!("\\{b:03}"));
            }
        }
        *value = Value::String(stored);
    }
    let content = record.content.as_str();
    // Observed against the live API on 2026-12-08: the codes and messages of these refusals.
    match rtype {
        "A" if content.parse::<std::net::Ipv4Addr>().is_err() => {
            return Err(failure(
                StatusCode::BAD_REQUEST,
                9005,
                "Content for A record must be a valid IPv4 address.",
            ));
        }
        "AAAA" if content.parse::<std::net::Ipv6Addr>().is_err() => {
            return Err(bad_request("the content is not valid for the record type"));
        }
        "MX" if record.priority.is_none() => {
            return Err(failure(
                StatusCode::BAD_REQUEST,
                9100,
                "priority is a required field.",
            ));
        }
        "CNAME" | "NS" | "PTR" | "MX"
            if !(valid_host(content) || (rtype == "MX" && content == ".")) =>
        {
            return Err(failure(
                StatusCode::BAD_REQUEST,
                9007,
                &format!("Content for {rtype} record is invalid."),
            ));
        }
        _ => {}
    }
    // Observed on 2026-12-09: a DS digest sent in lower case is stored, read back and listed in
    // upper case, in `data` as in `content`.
    if rtype == "DS"
        && let Some(digest) = record
            .data
            .as_mut()
            .and_then(|d| d.get_mut("digest"))
            .filter(|v| v.is_string())
    {
        let upper = digest.as_str().unwrap_or_default().to_ascii_uppercase();
        *digest = Value::String(upper);
    }
    if matches!(
        rtype,
        "CAA" | "SRV" | "TLSA" | "SSHFP" | "HTTPS" | "SVCB" | "DS"
    ) {
        let Some(content) = record.data.as_ref().and_then(|d| formatted(rtype, d)) else {
            if rtype == "CAA" {
                return Err(failure(
                    StatusCode::BAD_REQUEST,
                    9101,
                    "flags is a required data field.",
                ));
            }
            return Err(bad_request("the data is not valid for the record type"));
        };
        record.content = content;
    } else if record.data.is_some() {
        return Err(bad_request("this record type takes no data"));
    }
    Ok(())
}

/// Checks the rules between records of one name, for `record` replacing the record with the
/// same identifier, if any.
fn validate_neighbors(inner: &Inner, record: &Record) -> Result<(), Response> {
    let others: Vec<&Record> = inner
        .records
        .iter()
        .filter(|r| r.zone_id == record.zone_id && r.name == record.name && r.id != record.id)
        .collect();
    let rtype = record.rtype.as_str();
    let clash = others.iter().any(|r| {
        let other = r.rtype.as_str();
        // A DS record next to the NS records of its name is taken (observed on 2026-12-09), the
        // documented "NS records cannot exist on the same name as any other record type"
        // notwithstanding.
        (rtype == "CNAME" && matches!(other, "A" | "AAAA" | "CNAME"))
            || (other == "CNAME" && matches!(rtype, "A" | "AAAA"))
            || (rtype == "NS" && !matches!(other, "NS" | "DS"))
            || (other == "NS" && !matches!(rtype, "NS" | "DS"))
    });
    if clash {
        // Observed against the live API on 2026-12-08 for a second CNAME at a name and a CNAME
        // next to an A: `400`, code 81053.
        return Err(failure(
            StatusCode::BAD_REQUEST,
            81053,
            "An A, AAAA, or CNAME record with that host already exists.",
        ));
    }
    // Observed on 2026-12-09: a DS record at a name without an NS record is refused with `400`,
    // code 9210, and this message.
    if rtype == "DS" && !others.iter().any(|r| r.rtype == "NS") {
        return Err(failure(
            StatusCode::BAD_REQUEST,
            9210,
            &format!(
                "DS record must have a corresponding NS record at {}",
                record.name
            ),
        ));
    }
    if others.iter().any(|r| {
        r.rtype == record.rtype
            && r.content == record.content
            && r.priority == record.priority
            && r.data == record.data
    }) {
        return Err(failure(
            StatusCode::BAD_REQUEST,
            81058,
            "An identical record already exists.",
        ));
    }
    Ok(())
}

/// The fields of a write body that the client may send, applied to `record`.
fn apply_body(record: &mut Record, body: &Value) -> Result<(), Response> {
    let object = body
        .as_object()
        .ok_or_else(|| bad_request("the body is not an object"))?;
    for (key, value) in object {
        match key.as_str() {
            "type" | "name" => {}
            "content" => {
                // Observed on 2026-12-08: a CAA create with `content` and no `data` is refused
                // for its missing `data` fields; the `content` of these types is not read.
                if matches!(
                    record.rtype.as_str(),
                    "CAA" | "SRV" | "TLSA" | "SSHFP" | "HTTPS" | "SVCB" | "DS"
                ) {
                    continue;
                }
                record.content = value
                    .as_str()
                    .ok_or_else(|| bad_request("content must be a string"))?
                    .to_owned();
            }
            "ttl" => {
                record.ttl = value
                    .as_u64()
                    .and_then(|t| u32::try_from(t).ok())
                    .ok_or_else(|| bad_request("invalid ttl"))?;
            }
            "priority" => {
                record.priority = Some(
                    value
                        .as_u64()
                        .and_then(|p| u16::try_from(p).ok())
                        .ok_or_else(|| bad_request("invalid priority"))?,
                );
            }
            "data" => record.data = Some(value.clone()),
            "proxied" => {
                record.proxied = value
                    .as_bool()
                    .ok_or_else(|| bad_request("proxied must be a boolean"))?;
            }
            "private_routing" => {
                if !matches!(record.rtype.as_str(), "A" | "AAAA") {
                    return Err(bad_request("private_routing is for A and AAAA records"));
                }
                record.private_routing = value
                    .as_bool()
                    .ok_or_else(|| bad_request("private_routing must be a boolean"))?;
            }
            "settings" => {
                if !value.is_object() {
                    return Err(bad_request("settings must be an object"));
                }
                record.settings = value.clone();
            }
            "comment" => record.comment = value.as_str().map(str::to_owned),
            "tags" => {
                record.tags = value
                    .as_array()
                    .ok_or_else(|| bad_request("tags must be an array"))?
                    .iter()
                    .filter_map(|t| t.as_str().map(str::to_owned))
                    .collect();
            }
            _ => return Err(bad_request("unknown field")),
        }
    }
    Ok(())
}

async fn record_create(
    State(state): State<Shared>,
    headers: HeaderMap,
    Path(zone): Path<String>,
    body: axum::body::Bytes,
) -> Response {
    let mut inner = lock(&state);
    if let Err(response) = authenticate(&inner, &headers) {
        return response;
    }
    let Some(zone_name) = inner.zone(&zone).map(|z| z.name.clone()) else {
        return unknown_zone(&inner, &zone);
    };
    let Ok(body) = serde_json::from_slice::<Value>(&body) else {
        return bad_request("the body is not JSON");
    };
    // A create without `ttl` is automatic (observed on 2026-12-07, module documentation).
    let (Some(rtype), Some(name)) = (body["type"].as_str(), body["name"].as_str()) else {
        return bad_request("type and name are required");
    };
    let with_data = matches!(
        rtype,
        "CAA" | "SRV" | "TLSA" | "SSHFP" | "HTTPS" | "SVCB" | "DS"
    );
    if !with_data && body["content"].as_str().is_none() {
        if rtype == "A" {
            return failure(
                StatusCode::BAD_REQUEST,
                9005,
                "Content for A record must be a valid IPv4 address.",
            );
        }
        return bad_request("content is required");
    }
    // Observed against the live API on 2026-12-08: a name that does not end with the zone's is
    // taken as relative to it (`zwprobe-outside.invalid` became `zwprobe-outside.invalid.<zone>`).
    let mut name = normalize(name);
    if name != zone_name && !name.ends_with(&format!(".{zone_name}")) {
        name = format!("{name}.{zone_name}");
    }
    if !name.is_ascii() {
        return bad_request("names are in Punycode");
    }
    let mut record = Record {
        zone_id: zone.clone(),
        name,
        rtype: rtype.to_owned(),
        ..Record::bare()
    };
    if let Err(response) = apply_body(&mut record, &body)
        .and_then(|()| validate_fields(&mut record))
        .and_then(|()| validate_neighbors(&inner, &record))
    {
        return response;
    }
    record.id = inner.new_id();
    let answer = record.to_json();
    let before = inner.published();
    inner.records.push(record);
    inner.report(&before, Origin::Api);
    success(answer, None)
}

async fn record_update(
    State(state): State<Shared>,
    headers: HeaderMap,
    Path((zone, id)): Path<(String, String)>,
    body: axum::body::Bytes,
) -> Response {
    let mut inner = lock(&state);
    if let Err(response) = authenticate(&inner, &headers) {
        return response;
    }
    if inner.zone(&zone).is_none() {
        return unknown_zone(&inner, &zone);
    }
    let Some(index) = inner
        .records
        .iter()
        .position(|r| r.zone_id == zone && r.id == id)
    else {
        return failure(StatusCode::NOT_FOUND, 81044, "Record does not exist.");
    };
    let Ok(body) = serde_json::from_slice::<Value>(&body) else {
        return bad_request("the body is not JSON");
    };
    let mut record = inner.records[index].clone();
    // Observed against the live API on 2026-12-08: a `PATCH` naming another type (A to AAAA,
    // with a new `content`) or another name was applied.
    if let Some(rtype) = body.get("type").and_then(Value::as_str) {
        record.rtype = rtype.to_owned();
    }
    if let Some(name) = body.get("name").and_then(Value::as_str) {
        let zone_name = inner
            .zone(&zone)
            .map(|z| z.name.clone())
            .unwrap_or_default();
        let mut name = normalize(name);
        if name != zone_name && !name.ends_with(&format!(".{zone_name}")) {
            name = format!("{name}.{zone_name}");
        }
        record.name = name;
    }
    if let Err(response) = apply_body(&mut record, &body)
        .and_then(|()| validate_fields(&mut record))
        .and_then(|()| validate_neighbors(&inner, &record))
    {
        return response;
    }
    let answer = record.to_json();
    let before = inner.published();
    inner.records[index] = record;
    inner.report(&before, Origin::Api);
    success(answer, None)
}

async fn record_delete(
    State(state): State<Shared>,
    headers: HeaderMap,
    Path((zone, record)): Path<(String, String)>,
) -> Response {
    let mut inner = lock(&state);
    if let Err(response) = authenticate(&inner, &headers) {
        return response;
    }
    if inner.zone(&zone).is_none() {
        return unknown_zone(&inner, &zone);
    }
    let published = inner.published();
    let before = inner.records.len();
    inner
        .records
        .retain(|r| !(r.zone_id == zone && r.id == record));
    if inner.records.len() == before {
        let status = if inner.missing_delete_bad_request {
            StatusCode::BAD_REQUEST
        } else {
            StatusCode::NOT_FOUND
        };
        return failure(status, 81044, "Record does not exist.");
    }
    inner.report(&published, Origin::Api);
    success(json!({"id": record}), None)
}

#[cfg(test)]
mod tests {
    use super::{Record, page_of, stored_txt_content, validate_fields};
    use axum::http::StatusCode;
    use serde_json::json;

    /// Host names and AAAA addresses as the probe of 2026-12-07 saw them stored: lower case,
    /// without the final dot.
    #[test]
    fn host_names_are_stored_as_observed() {
        for (rtype, sent, stored) in [
            ("CNAME", "TARGET.EXAMPLE.NET.", "target.example.net"),
            ("NS", "NS1.EXAMPLE.NET", "ns1.example.net"),
            ("PTR", "PTR1.Example.Net.", "ptr1.example.net"),
            ("AAAA", "2001:DB8::AB", "2001:db8::ab"),
        ] {
            let mut record = Record {
                rtype: rtype.into(),
                content: sent.into(),
                ttl: 60,
                ..Record::bare()
            };
            assert!(validate_fields(&mut record).is_ok(), "{rtype} {sent}");
            assert_eq!(record.content, stored, "{rtype} {sent}");
        }
        let mut srv = Record {
            rtype: "SRV".into(),
            ttl: 60,
            data: Some(
                json!({"priority": 10, "weight": 5, "port": 5060, "target": "SIP1.EXAMPLE.NET."}),
            ),
            ..Record::bare()
        };
        assert!(validate_fields(&mut srv).is_ok());
        assert_eq!(srv.content, "5 5060 sip1.example.net");
    }

    /// HTTPS as the probe of 2026-12-08 saw it stored: the target with a final dot and a bare
    /// `no-default-alpn` as `no-default-alpn=""`; the text inside double quotes and a
    /// `no-default-alpn` with a value are left as sent.
    #[test]
    fn https_no_default_alpn_is_stored_as_observed() {
        for (sent, stored) in [
            (
                "mandatory=\"alpn\" alpn=\"h2\" no-default-alpn",
                "mandatory=\"alpn\" alpn=\"h2\" no-default-alpn=\"\"",
            ),
            (
                "no-default-alpn alpn=\"h2\"",
                "no-default-alpn=\"\" alpn=\"h2\"",
            ),
            (
                "alpn=\"h2\" no-default-alpn=\"\"",
                "alpn=\"h2\" no-default-alpn=\"\"",
            ),
            (
                "alpn=\"a no-default-alpn b\"",
                "alpn=\"a no-default-alpn b\"",
            ),
            (
                "alpn=\"h2,h3\" port=\"8443\"",
                "alpn=\"h2,h3\" port=\"8443\"",
            ),
        ] {
            let mut record = Record {
                rtype: "HTTPS".into(),
                ttl: 60,
                data: Some(json!({"priority": 1, "target": "svc.example.net", "value": sent})),
                ..Record::bare()
            };
            assert!(validate_fields(&mut record).is_ok(), "{sent}");
            assert_eq!(
                record.data.as_ref().and_then(|d| d["value"].as_str()),
                Some(stored),
                "{sent}"
            );
            assert_eq!(
                record.content,
                format!("1 svc.example.net. {stored}"),
                "{sent}"
            );
        }
    }

    /// The TTL ladder of 2026-12-07: 0 is stored as 1 (automatic), 59 and 86401 are refused,
    /// 60 and 86400 are kept.
    #[test]
    fn the_ttl_ladder_is_as_observed() {
        let record = |ttl: u32| Record {
            rtype: "A".into(),
            content: "192.0.2.1".into(),
            ttl,
            ..Record::bare()
        };
        for (sent, stored) in [(0, 1), (1, 1), (60, 60), (86_400, 86_400)] {
            let mut r = record(sent);
            assert!(validate_fields(&mut r).is_ok(), "{sent}");
            assert_eq!(r.ttl, stored, "{sent}");
        }
        for sent in [59, 86_401] {
            let refused = validate_fields(&mut record(sent)).err().map(|r| r.status());
            assert_eq!(refused, Some(StatusCode::BAD_REQUEST), "{sent}");
        }
    }

    /// Each form of TXT content that was tried against the API (module documentation), as
    /// sent and as stored.
    #[test]
    fn txt_content_is_stored_as_observed() {
        for (sent, stored) in [
            ("plain", "plain"),
            ("two words", "two words"),
            ("semi;colon", "semi;colon"),
            (r#""quoted plain""#, r#""quoted plain""#),
            (r#""two words""#, r#""two words""#),
            (r#""semi;colon""#, r#""semi;colon""#),
            (r#""a\"b""#, r#""a\"b""#),
            (r#""a\\b""#, r#""a\\b""#),
            (r#"a"b"#, r#"a"b"#),
            (r"a\b", r"a\b"),
            (r#""caf\195\169""#, r#""caf\195\169""#),
            ("\"caf\u{e9}\"", r#""caf\195\169""#),
            ("caf\u{e9}", "caf\u{e9}"),
            (r#""part one" "part two""#, r#""part one" "part two""#),
            (r#""\065BC""#, r#""ABC""#),
            // Observed on 2026-12-07: spaces at the ends of unquoted content are dropped, kept
            // inside quotes; two spaces in a row are kept either way.
            (" lead", "lead"),
            ("trail ", "trail"),
            (r#"" lead""#, r#"" lead""#),
            (r#""trail ""#, r#""trail ""#),
            ("two  spaces", "two  spaces"),
            (r#""two  spaces""#, r#""two  spaces""#),
        ] {
            assert_eq!(stored_txt_content(sent).as_deref(), Some(stored), "{sent}");
        }
        // Observed on 2026-12-07: empty content, bare and quoted, is refused.
        for sent in ["", "\"\""] {
            assert_eq!(stored_txt_content(sent), None, "{sent}");
        }
        // Observed on 2026-12-08: content that is not a sequence of quoted strings is stored as
        // sent; an unknown escape is the character, an escape above 255 is taken modulo 256.
        for (sent, stored) in [
            (r#""open"#, r#""open"#),
            (r#""a" b"#, r#""a" b"#),
            (r#""a\qb""#, r#""aqb""#),
            (r#""\999""#, r#""\231""#),
        ] {
            assert_eq!(stored_txt_content(sent).as_deref(), Some(stored), "{sent}");
        }
        // Observed on 2026-12-07: a quoted string of 300 octets is stored as 255 and 45.
        assert_eq!(
            stored_txt_content(&format!("\"{}\"", "z".repeat(300))),
            Some(format!("\"{}\" \"{}\"", "z".repeat(255), "z".repeat(45)))
        );
    }

    /// The kept forms of 2026-12-09: an empty string between two others is kept, two strings
    /// with nothing between them get one space, UTF-8 in strings of 254 and 46 octets keeps its
    /// cuts as `\DDD` escapes; unquoted content of 300 octets is stored as sent and published as
    /// 255 and 45.
    #[test]
    fn kept_txt_forms_are_stored_as_observed() {
        for (sent, stored) in [
            (r#""a" "" "b""#, r#""a" "" "b""#),
            (r#""a""b""#, r#""a" "b""#),
        ] {
            assert_eq!(stored_txt_content(sent).as_deref(), Some(stored), "{sent}");
        }
        let utf8 = format!("\"{}\" \"{}\"", "\u{e9}".repeat(127), "\u{e9}".repeat(23));
        let escaped = |n: usize| format!("\"{}\"", r"\195\169".repeat(n));
        assert_eq!(
            stored_txt_content(&utf8),
            Some(format!("{} {}", escaped(127), escaped(23)))
        );
        let plain = "x".repeat(300);
        assert_eq!(stored_txt_content(&plain).as_deref(), Some(plain.as_str()));
        let record = Record {
            rtype: "TXT".into(),
            content: plain,
            ..Record::bare()
        };
        assert_eq!(
            record.published_value(),
            format!("\"{}\" \"{}\"", "x".repeat(255), "x".repeat(45))
        );
    }

    /// DS as the probe of 2026-12-09 saw it: the digest stored in upper case, in `data` and in
    /// the formatted `content`.
    #[test]
    fn ds_is_stored_as_observed() {
        let mut record = Record {
            rtype: "DS".into(),
            ttl: 60,
            data: Some(
                json!({"key_tag": 12345, "algorithm": 13, "digest_type": 2, "digest": "0123abcdef"}),
            ),
            ..Record::bare()
        };
        assert!(validate_fields(&mut record).is_ok());
        assert_eq!(record.content, "12345 13 2 0123ABCDEF");
        assert_eq!(record.data.as_ref().unwrap()["digest"], "0123ABCDEF");
    }

    /// What is published for each form: quoted content as it is stored, unquoted content as
    /// one string of its text without its backslashes.
    #[test]
    fn txt_content_is_published_as_observed() {
        for (stored, published) in [
            ("plain", r#""plain""#),
            ("two words", r#""two words""#),
            (r#"a"b"#, r#""a\"b""#),
            (r"a\b", r#""ab""#),
            ("caf\u{e9}", r#""caf\195\169""#),
            (r#""a\\b""#, r#""a\\b""#),
            (r#""part one" "part two""#, r#""part one" "part two""#),
            // Observed on 2026-12-08.
            (r"a\065", r#""aA""#),
            (r"zw-end\", r#""zw-end""#),
            (r"\bzw", r#""bzw""#),
            ("zw\ttab", r#""zw\009tab""#),
            (r#""open"#, r#""\"open""#),
            (r#""a" b"#, r#""\"a\" b""#),
        ] {
            let record = Record {
                rtype: "TXT".into(),
                content: stored.into(),
                ..Record::bare()
            };
            assert_eq!(record.published_value(), published, "{stored}");
        }
    }

    /// The `result_info` of the pages of 110 items by 100, of a page past the end, and of an
    /// empty listing, as observed.
    #[test]
    fn result_info_is_as_observed() {
        let items: Vec<serde_json::Value> = (0..110).map(|i| json!(i)).collect();
        let (page, info) = page_of(&items, 100, 1);
        assert_eq!(page.len(), 100);
        assert_eq!(
            info,
            json!({"page": 1, "per_page": 100, "count": 100, "total_count": 110, "total_pages": 2})
        );
        let (page, info) = page_of(&items, 100, 2);
        assert_eq!(page.len(), 10);
        assert_eq!(
            info,
            json!({"page": 2, "per_page": 100, "count": 10, "total_count": 110, "total_pages": 2})
        );
        let (page, info) = page_of(&items, 100, 3);
        assert!(page.is_empty());
        assert_eq!(
            info,
            json!({"page": 3, "per_page": 100, "count": 0, "total_count": 0, "total_pages": 1})
        );
        let (page, info) = page_of(&[], 20, 1);
        assert!(page.is_empty());
        assert_eq!(
            info,
            json!({"page": 1, "per_page": 20, "count": 0, "total_count": 0, "total_pages": 0})
        );
    }
}
