//! Mock of the Yandex 360 API (`DomainDNSService` and the domain listing).
//!
//! The paths and the field names follow the provider's documentation, the same sources the
//! client cites:
//!
//! - Create: <https://yandex.ru/dev/api360/doc/ru/ref/DomainDNSService/DomainDNSService_Create>:
//!   `POST /directory/v1/org/{orgId}/domains/{domain}/dns` with `type` (one of `A`, `AAAA`,
//!   `CNAME`, `MX`, `TXT`, `SRV`, `NS`, `CAA`), `name` and `ttl` required, and the fields of the
//!   types: `address` (A, AAAA), `target` (CNAME, SRV), `exchange` and `preference` (MX), `text`
//!   (TXT), `port`, `priority`, `weight` (SRV), `flag`, `tag` and `value` (CAA); `200` with the
//!   record and its `recordId`; `400`, `401`, `403`, `404`, `500` with the body
//!   `{code, message, details}`.
//! - List: <https://yandex.ru/dev/api360/doc/ru/ref/DomainDNSService/DomainDNSService_List>:
//!   `GET` on the same path with `page` and `perPage`; the answer holds `records`, `page`,
//!   `pages`, `perPage`, `total`; a record has `recordId`, `type`, `name`, `ttl` and the type's
//!   fields.
//! - Edit: <https://yandex.ru/dev/api360/doc/ru/ref/DomainDNSService/DomainDNSService_Edit.md>:
//!   `POST …/dns/{recordId}` with `type`, `name` and `ttl` required and the fields above except
//!   the CAA fields, which the request does not have (the live API takes them, below); `200`
//!   with the record.
//! - Delete: <https://yandex.ru/dev/api360/doc/ru/ref/DomainDNSService/DomainDNSService_Delete>:
//!   `DELETE …/dns/{recordId}`, `200` with `{}`.
//! - Domains: <https://yandex.ru/dev/api360/doc/ru/ref/DomainService/DomainService_List>:
//!   `GET /directory/v1/org/{orgId}/domains` with `page` and `perPage` (maximum 10); the answer
//!   holds `domains` (each with `name` and `delegated`), `page`, `pages`, `perPage`, `total`.
//! - Access: <https://yandex.ru/dev/api360/doc/ru/access.md>: `Authorization: OAuth <token>`.
//!
//! # Observed
//!
//! What the mock answers by default is what the live API of Yandex 360 was observed to answer
//! on 2026-12-06 (requests to a delegated domain whose bodies and answers were kept, and
//! questions to the domain's name servers afterwards), wherever something was observed:
//!
//! - Names. A record's `name` is relative to the domain and is stored and listed in lower case,
//!   exactly as sent otherwise: a name that repeats the domain (`www.example.org` inside
//!   `example.org`) stays as sent and is the owner `www.example.org.example.org`. A name with a
//!   trailing dot is refused. The listing states a record at the domain itself as `@`.
//! - TXT. The `text` is the value itself. Spaces at its start and end are removed. It is
//!   listed in an escaped form without quotes around it: `\"` for a quote, `\\` for a
//!   backslash, `\DDD` for every octet outside printable ASCII; and a text that ends with a
//!   quote is listed without that last quote character (`"quoted"` as `\"quoted\`). The
//!   published value is the stored one, octet for octet. A text of 300 characters is refused.
//! - Names in values. A CNAME or NS `target` and an MX `exchange` sent without a trailing dot
//!   are stored with one appended; with the dot they are stored as sent; either way in lower
//!   case. `@` there is stored as `.`, the root, not as the domain. An AAAA `address` is stored
//!   in its compressed form in lower case (`2001:DB8::A` as `2001:db8::a`). (Observed on
//!   2026-12-07 as well: a target equal to the domain, and one inside it, are stored as sent.)
//! - Types. NS takes its name server in `target`; without it the answer is "target missing".
//!   CAA takes `flag`, `tag` and `value`, the value without quotes around it, and is published
//!   as `<flag> <tag> "<value>"`. A type outside the enum is "invalid type".
//! - CAA (2026-12-07). The tags `issue`, `issuewild` and `iodef` are accepted, any other (also
//!   `ISSUE`) is "tag invalid"; a value with a space is "value invalid"; `;` and `=` are taken.
//!   A value with double quotes is taken with the quotes as part of it: listed in the escaped
//!   form of a TXT text (a last quote dropped) and published with them. An edit takes `flag`,
//!   `tag` and `value` like a create; an edit without `flag` is "flag invalid".
//! - TTL. Required: a create without `ttl` is "invalid ttl". 0 to 2147483647 are accepted, also
//!   as a string of digits (`"300"`); -1 is "invalid ttl"; a fraction is refused with
//!   ``Ошибка проверки поля "ttl": Значение должно быть целым числом.``; a number above
//!   2147483647 is answered `500` with code 13 and "http error 500", and nothing is created.
//! - The domain in a path. With a trailing dot, `400` "domain is not valid"; in upper case,
//!   `404` like a domain the organization does not hold.
//! - Duplicates. A create of a record with the type, name and value of an existing one is
//!   refused with the generic message; another value at the same name is accepted.
//! - Paging. Without `perPage` the record listing gives 10 a page; any `perPage` from 1 is
//!   accepted there (1000 was), and at most 10 in the domain listing. `page=0` and `perPage=0`
//!   are refused. A page past the end is `200` with no items and the listing's `pages` and
//!   `total`.
//! - Errors. `{"code": <number>, "details": [{"requestId": "..."}], "message": "..."}`: `400`
//!   with code 3 and the message "Некорректный запрос." or a specific one ("target missing",
//!   "invalid type", "invalid ttl", ``Ошибка проверки поля "perPage": Ошибка проверки поля "":
//!   invalid_value``); `404` with code 5 and "Ресурс не найден." for a record identifier that
//!   does not exist and for a domain the organization does not hold; `403` with code 7 and
//!   "Доступ запрещён. Возможно, у приложения недостаточно прав для данного действия." for
//!   another organization; `401` with code 16 and "Не авторизован." for a token that is not
//!   accepted.
//! - Edit and delete. An edit of an A record with a new `ttl` is `200` with the record; a
//!   delete is `200` with `{}`.
//!
//! - Probes of 2026-12-07 (evening). A TXT `text` that is empty or only spaces is "text
//!   missing"; a tab at its ends is removed as a space is; a tab, a newline and U+0001 inside
//!   are stored and listed as `\009`, `\010`, `\001`; a text of more than 255 octets is
//!   refused with the generic message (255 octets taken); a text ending with two quotes loses
//!   only its last one in the listing. A CAA `value` with a backslash or a quote inside is
//!   stored and listed escaped; a `flag` of 256 is "flag invalid", 2 to 255 are taken. An SRV and
//!   an NS `target` without the trailing dot get one appended; `.` is taken as a CNAME `target`,
//!   an MX `exchange` and an SRV `target`. A second A record with the value of an existing one
//!   and another TTL is refused as a duplicate. An MX `preference` and an SRV `port` of 65536,
//!   an A `address` `::1` and an AAAA `address` `192.0.2.1` are refused with the generic
//!   message. A `ttl` that is a string other than digits is refused with the message of a
//!   fraction. The listing ignores `name` and `type` in the query; the domain listing without
//!   `perPage` gives 10 a page. An edit of an unknown or a deleted record is `404` with code 5. A
//!   `recordId` in a path that is not a number is ``Ошибка проверки поля "record_id": Значение
//!   должно быть целым числом.`` (seen for a delete). A TXT create with the name `@` (2026-12-08)
//!   writes at the domain itself, listed as `@`.
//!
//! # Invented
//!
//! Answers this mock invents because neither the documentation nor an observation settles
//! them, each chosen so that a client cannot rely on a lenient reading. A test that depends on
//! one of them proves only how the client handles that answer, not that the provider gives it:
//!
//! - the DNS endpoints refuse a domain that is not delegated with `400` and the generic
//!   message (the organization of the live runs held no such domain: mock-only);
//! - an edit with the name `@` writes at the domain itself, as a create does (observed for a
//!   TXT create on 2026-12-08); an empty name is refused;
//! - the generalization of the TXT observations to the white space not tried: newlines and
//!   other white space at the ends are kept (only spaces and tabs are removed);
//! - a CAA `value` outside ASCII is stored as given (the live API stores its A-label; the client
//!   never sends one);
//! - CNAME and SRV without a `target` are "target missing", as NS is; a field of another type
//!   than the record's is refused with the generic message;
//! - an edit that would make a record equal to another one is refused like a duplicate create;
//! - an edit replaces the record's type, name, TTL and fields with those of the body, under the
//!   same checks as a create, and keeps its identifier; an unknown identifier is `404`;
//! - `pages` is at least 1, also for an empty listing (a domain without records was not seen);
//! - the answer to a `recordId` that is not a number in the path of an edit is that of a delete;
//! - the `requestId` of an error is a counter.
//!
//! A test holds a [`Yandex360Mock`]. It dereferences to the [`MockServer`], so the request log
//! and the fault queue of the shared harness work as usual:
//!
//! ```text
//! let mock = Yandex360Mock::start(Seed::standard()).await;
//! mock.faults().push(Fault::on("POST", "/directory/v1/org/*/domains/*/dns").status(500));
//! // ... drive the client against mock.base_url() ...
//! assert_eq!(mock.control().txt_values("_acme-challenge.example.org"), ["v1"]);
//! ```
//!
//! The control handle adds and removes records as another writer would, without any of the
//! checks above: a test can put a record into the mock that the API would refuse (a duplicate,
//! a host name without its dot, a field of the wrong type) to see how the client reads it.
//!
//! The mock is a [`ChangeSource`]: it reports every change of its published records through
//! [`Yandex360Mock::changes`], the records of one name and type grouped into one rrset, and a
//! `link::link` serves them over DNS. Only delegated domains are published: the
//! provider's name servers answer for a domain delegated to them, and a domain that is not is
//! left out with its records. The published form of a record: the owner name made absolute (`@`
//! is the domain; a stored name is relative, also one that repeats the domain); A and AAAA the
//! `address`; CNAME and NS the `target`, MX `<preference> <exchange>`, SRV
//! `<priority> <weight> <port> <target>`, each host name published with a trailing dot whether
//! or not it is stored with one; TXT the `text` as one value, in 255-octet character-strings;
//! CAA `<flag> <tag> "<value>"`, the value escaped as a TXT text is, quotes included. Left out: a record that lacks a field of its type (possible only
//! through the control handle). [`Control::reset`] returns the mock to its seed.

#![allow(clippy::result_large_err)]

use std::net::{Ipv4Addr, SocketAddr};
use std::ops::Deref;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use axum::Router;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use serde_json::{Map, Value, json};

use crate::changes::{ChangeSource, Changes, Origin, Published};
use crate::{Faults, MockServer, RequestLog};

/// The organization the standard seed accepts.
pub const ORG_ID: &str = "7654321";

/// Largest `perPage` of the domain listing.
const MAX_DOMAINS_PER_PAGE: usize = 10;

/// Default `perPage` of the record listing, as observed (the documentation says 50).
const DEFAULT_RECORDS_PER_PAGE: usize = 10;

/// Largest TTL accepted.
const MAX_TTL: u64 = 2_147_483_647;

/// Longest `text` of a TXT record, in octets.
const MAX_TEXT: usize = 255;

/// The message of a refusal that says nothing more ("invalid request").
const GENERIC: &str = "Некорректный запрос.";

/// The state the mock starts from.
#[derive(Clone, Debug)]
pub struct Seed {
    /// The organization the token belongs to.
    pub org_id: String,
    /// The OAuth token the API accepts.
    pub token: String,
    /// The domains of the organization, without a trailing dot, with whether each is delegated
    /// to Yandex name servers.
    pub domains: Vec<(String, bool)>,
}

impl Seed {
    /// Organization `7654321`, token `test-only-token` and the delegated domain `example.org`.
    pub fn standard() -> Self {
        Self {
            org_id: ORG_ID.into(),
            token: "test-only-token".into(),
            domains: vec![("example.org".into(), true)],
        }
    }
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
    /// The `text` field as it is stored and published: the value itself, not the escaped form
    /// the listing states. Empty when the record has none.
    pub text: String,
    /// Every other field of the type (`address`, `target`, `exchange`, `preference`, `port`,
    /// `priority`, `weight`, `flag`, `tag`, `value`), as sent.
    pub fields: Map<String, Value>,
    /// TTL in seconds.
    pub ttl: u32,
}

impl Record {
    /// A string field other than `text`.
    pub fn field(&self, key: &str) -> Option<&str> {
        self.fields.get(key).and_then(Value::as_str)
    }

    /// A number field.
    pub fn number(&self, key: &str) -> Option<u64> {
        self.fields.get(key).and_then(Value::as_u64)
    }
}

/// The fields of each type, as the create page names them; NS as observed.
const TYPE_FIELDS: &[(&str, &[&str])] = &[
    ("A", &["address"]),
    ("AAAA", &["address"]),
    ("CNAME", &["target"]),
    ("NS", &["target"]),
    ("MX", &["exchange", "preference"]),
    ("TXT", &["text"]),
    ("SRV", &["target", "priority", "weight", "port"]),
    ("CAA", &["flag", "tag", "value"]),
];

/// Every type field of the create page.
const ALL_FIELDS: &[&str] = &[
    "address",
    "target",
    "exchange",
    "preference",
    "text",
    "port",
    "priority",
    "weight",
    "flag",
    "tag",
    "value",
];

/// The CAA tags the API takes.
const CAA_TAGS: &[&str] = &["issue", "issuewild", "iodef"];

/// The refusal of a TTL that is not an integer, in the observed wording.
const TTL_NOT_INTEGER: &str = "Ошибка проверки поля \"ttl\": Значение должно быть целым числом.";

/// The refusal of a record identifier that is not a number, in the observed wording.
const ID_NOT_INTEGER: &str =
    "Ошибка проверки поля \"record_id\": Значение должно быть целым числом.";

#[derive(Debug)]
struct Inner {
    /// The seed the mock was started with, for [`Control::reset`].
    seed: Seed,
    changes: Changes,
    org_id: String,
    token: String,
    domains: Vec<(String, bool)>,
    records: Vec<Record>,
    next_id: u64,
    /// Caps `perPage`, to force small pages.
    page_cap: Option<usize>,
    /// Counts the error answers, for their `requestId`.
    errors: std::sync::atomic::AtomicU64,
}

impl Inner {
    /// The state of a mock started with `seed`.
    fn new(seed: Seed, changes: Changes) -> Inner {
        Inner {
            org_id: seed.org_id.clone(),
            token: seed.token.clone(),
            domains: seed.domains.clone(),
            seed,
            changes,
            records: Vec::new(),
            next_id: 1000,
            page_cap: None,
            errors: std::sync::atomic::AtomicU64::new(0),
        }
    }

    /// What a DNS server for the mock's delegated domains would answer (module documentation).
    fn published(&self) -> Published {
        let mut out = Published::new();
        let delegated = |domain: &str| self.domains.iter().any(|(d, on)| d == domain && *on);
        for (domain, _) in self.domains.iter().filter(|(_, on)| *on) {
            out.zone(domain);
        }
        for record in &self.records {
            if !delegated(&record.domain) {
                continue;
            }
            let Some(value) = published_value(record) else {
                continue;
            };
            let owner = if record.name == "@" {
                record.domain.clone()
            } else {
                format!("{}.{}", record.name, record.domain)
            };
            out.record(
                &record.domain,
                &owner,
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

/// The value of `record` in zone-file text form (module documentation); `None` for a record the
/// mock does not publish.
fn published_value(record: &Record) -> Option<String> {
    let host = |key: &str| {
        let name = record.field(key)?;
        Some(if name.ends_with('.') {
            name.to_owned()
        } else {
            format!("{name}.")
        })
    };
    let number = |key: &str| record.number(key);
    Some(match record.rtype.as_str() {
        "A" | "AAAA" => record.field("address")?.to_owned(),
        "CNAME" | "NS" => host("target")?,
        "MX" => format!("{} {}", number("preference")?, host("exchange")?),
        "SRV" => format!(
            "{} {} {} {}",
            number("priority")?,
            number("weight")?,
            number("port")?,
            host("target")?
        ),
        "CAA" => format!(
            "{} {} {}",
            number("flag")?,
            record.field("tag")?,
            character_strings(record.field("value")?)
        ),
        "TXT" => character_strings(&record.text),
        _ => return None,
    })
}

/// `text` as quoted character-strings of at most 255 octets each (RFC 1035 section 5.1): `"`
/// and `\` escaped with a backslash, any octet outside printable ASCII as `\DDD`.
fn character_strings(text: &str) -> String {
    let bytes = text.as_bytes();
    if bytes.is_empty() {
        return "\"\"".to_owned();
    }
    let mut out = Vec::new();
    for chunk in bytes.chunks(255) {
        let mut string = String::from("\"");
        for &byte in chunk {
            match byte {
                b'"' | b'\\' => {
                    string.push('\\');
                    string.push(char::from(byte));
                }
                0x20..=0x7e => string.push(char::from(byte)),
                _ => string.push_str(&format!("\\{byte:03}")),
            }
        }
        string.push('"');
        out.push(string);
    }
    out.join(" ")
}

/// `text` as the listing states it: the escapes of [`character_strings`] without the quotes
/// around it and in one piece, and without the last character when that is a quote (module
/// documentation).
fn listed_text(text: &str) -> String {
    let mut listed = String::new();
    for &byte in text.as_bytes() {
        match byte {
            b'"' | b'\\' => {
                listed.push('\\');
                listed.push(char::from(byte));
            }
            0x20..=0x7e => listed.push(char::from(byte)),
            _ => listed.push_str(&format!("\\{byte:03}")),
        }
    }
    if listed.ends_with('"') {
        listed.pop();
    }
    listed
}

type Shared = Arc<Mutex<Inner>>;

fn lock(state: &Shared) -> MutexGuard<'_, Inner> {
    // Every state of the mock is usable; a test that panicked elsewhere must not poison it.
    state.lock().unwrap_or_else(PoisonError::into_inner)
}

/// A running Yandex 360 mock. Dereferences to its [`MockServer`] for the request log and the
/// fault queue; [`Yandex360Mock::control`] reads and changes the state.
#[derive(Debug)]
pub struct Yandex360Mock {
    server: MockServer,
    control: Control,
}

/// Reads and changes the state of a [`Yandex360Mock`]. Cheap to clone, so that a fault hook
/// ([`Fault::run`](crate::Fault::run)) can change the state between two requests of a client.
#[derive(Clone, Debug)]
pub struct Control {
    state: Shared,
    changes: Changes,
    log: RequestLog,
    faults: Faults,
}

impl Deref for Yandex360Mock {
    type Target = MockServer;

    fn deref(&self) -> &MockServer {
        &self.server
    }
}

impl Yandex360Mock {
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
            .route("/directory/v1/org/{org}/domains", get(domains_list))
            .route(
                "/directory/v1/org/{org}/domains/{domain}/dns",
                get(records_list).post(record_create),
            )
            .route(
                "/directory/v1/org/{org}/domains/{domain}/dns/{id}",
                post(record_edit).delete(record_delete),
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
        self.server.url("")
    }

    /// The state control.
    pub fn control(&self) -> &Control {
        &self.control
    }
}

impl ChangeSource for Yandex360Mock {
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

    /// Returns the mock to the seed it was started with: its organization, token and domains, no
    /// records, record identifiers from 1001 again, no page cap, an empty request log and no
    /// pending faults. Reports the removal of every rrset that was
    /// published.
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
        self.txt_records(name).into_iter().map(|r| r.text).collect()
    }

    /// The TXT records at `name`.
    pub fn txt_records(&self, name: &str) -> Vec<Record> {
        let inner = lock(&self.state);
        let domain = inner.domains.first().map_or("", |d| d.0.as_str());
        let wanted = relative(name, domain);
        inner
            .records
            .iter()
            .filter(|r| r.rtype == "TXT" && r.domain == domain && r.name == wanted)
            .cloned()
            .collect()
    }

    /// The records of `rtype` at `name` (absolute or relative to the first domain), in creation
    /// order.
    pub fn records_at(&self, name: &str, rtype: &str) -> Vec<Record> {
        let inner = lock(&self.state);
        let domain = inner.domains.first().map_or("", |d| d.0.as_str());
        let wanted = relative(name, domain);
        inner
            .records
            .iter()
            .filter(|r| r.rtype == rtype && r.domain == domain && r.name == wanted)
            .cloned()
            .collect()
    }

    /// Adds a record with a `text` field and no other, as another writer would, without any
    /// check. `name` is absolute or relative to the domain; `text` is the value itself, which
    /// the listing states in its escaped form. Returns the record's identifier.
    pub fn insert_record(
        &self,
        domain: &str,
        name: &str,
        rtype: &str,
        text: &str,
        ttl: u32,
    ) -> u64 {
        self.insert(domain, name, rtype, text.to_owned(), Map::new(), ttl)
    }

    /// Adds a record with the given fields (a JSON object; `text` among them or not), as another
    /// writer would, without any check. Returns the record's identifier.
    pub fn insert_fields(
        &self,
        domain: &str,
        name: &str,
        rtype: &str,
        fields: Value,
        ttl: u32,
    ) -> u64 {
        let mut fields = match fields {
            Value::Object(map) => map,
            _ => Map::new(),
        };
        let text = match fields.remove("text") {
            Some(Value::String(text)) => text,
            _ => String::new(),
        };
        self.insert(domain, name, rtype, text, fields, ttl)
    }

    /// Adds a record with the given fields at `name` taken as relative to `domain` exactly as
    /// given (`@` for the apex), as another writer would, without any check: a name that repeats
    /// the domain stays below it. Returns the record's identifier.
    pub fn insert_relative(
        &self,
        domain: &str,
        name: &str,
        rtype: &str,
        fields: Value,
        ttl: u32,
    ) -> u64 {
        let mut fields = match fields {
            Value::Object(map) => map,
            _ => Map::new(),
        };
        let text = match fields.remove("text") {
            Some(Value::String(text)) => text,
            _ => String::new(),
        };
        self.insert_stored(domain, name.to_lowercase(), rtype, text, fields, ttl)
    }

    fn insert(
        &self,
        domain: &str,
        name: &str,
        rtype: &str,
        text: String,
        fields: Map<String, Value>,
        ttl: u32,
    ) -> u64 {
        self.insert_stored(domain, relative(name, domain), rtype, text, fields, ttl)
    }

    /// Adds a record under the stored (relative) name `name`.
    fn insert_stored(
        &self,
        domain: &str,
        name: String,
        rtype: &str,
        text: String,
        fields: Map<String, Value>,
        ttl: u32,
    ) -> u64 {
        self.change(|inner| {
            inner.next_id += 1;
            let id = inner.next_id;
            inner.records.push(Record {
                id,
                domain: domain.to_owned(),
                name,
                rtype: rtype.to_owned(),
                text,
                fields,
                ttl,
            });
            id
        })
    }

    /// Deletes the record `id` directly, as another writer would.
    pub fn delete_record(&self, id: u64) {
        self.change(|inner| inner.records.retain(|r| r.id != id));
    }

    /// Adds a domain, delegated or not.
    pub fn insert_domain(&self, domain: &str, delegated: bool) {
        self.change(|inner| inner.domains.push((domain.to_owned(), delegated)));
    }

    /// Deletes `domain` with its records and creates it again with the same records under new
    /// identifiers.
    pub fn recreate_domain(&self, domain: &str) {
        self.change(|inner| {
            let mut next = inner.next_id;
            for record in inner.records.iter_mut().filter(|r| r.domain == domain) {
                next += 1;
                record.id = next;
            }
            inner.next_id = next;
        });
    }

    /// Caps `perPage` at `cap`, so that listings come in small pages whatever `perPage` a
    /// request names. A page states the capped `perPage`.
    pub fn set_page_cap(&self, cap: usize) {
        lock(&self.state).page_cap = Some(cap.max(1));
    }
}

/// `name` relative to `domain` as the mock stores it: `@` for the domain itself. A name that is
/// the domain or ends with it is absolute (with or without a trailing dot); any other is
/// relative already.
fn relative(name: &str, domain: &str) -> String {
    let name = name.trim().to_lowercase();
    let name = name.strip_suffix('.').unwrap_or(&name);
    let domain = domain.to_lowercase();
    if name == domain || name.is_empty() || name == "@" {
        "@".to_owned()
    } else {
        name.strip_suffix(&format!(".{domain}"))
            .unwrap_or(name)
            .to_owned()
    }
}

/// An error answer in the observed shape: the API's own code for the status, a request
/// identifier in `details`, and the message.
fn error(inner: &Inner, status: StatusCode, message: &str) -> Response {
    let code = match status {
        StatusCode::BAD_REQUEST => 3,
        StatusCode::NOT_FOUND => 5,
        StatusCode::FORBIDDEN => 7,
        StatusCode::UNAUTHORIZED => 16,
        StatusCode::INTERNAL_SERVER_ERROR => 13,
        other => u64::from(other.as_u16()),
    };
    let number = inner
        .errors
        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let request_id = format!("rest-mock-{number:08}");
    (
        status,
        axum::Json(json!({
            "code": code, "details": [{"requestId": request_id}], "message": message
        })),
    )
        .into_response()
}

fn bad_request(inner: &Inner, message: &str) -> Response {
    error(inner, StatusCode::BAD_REQUEST, message)
}

fn not_found(inner: &Inner) -> Response {
    error(inner, StatusCode::NOT_FOUND, "Ресурс не найден.")
}

/// The refusal of a query parameter, in the observed wording.
fn bad_parameter(inner: &Inner, parameter: &str) -> Response {
    bad_request(
        inner,
        &format!("Ошибка проверки поля \"{parameter}\": Ошибка проверки поля \"\": invalid_value"),
    )
}

/// `Ok` when the request carries the token of the seed and names the seed's organization.
fn authorize(inner: &Inner, headers: &HeaderMap, org: &str) -> Result<(), Response> {
    let want = format!("OAuth {}", inner.token);
    if headers.get("authorization").and_then(|v| v.to_str().ok()) != Some(want.as_str()) {
        return Err(error(inner, StatusCode::UNAUTHORIZED, "Не авторизован."));
    }
    if org != inner.org_id {
        return Err(error(
            inner,
            StatusCode::FORBIDDEN,
            "Доступ запрещён. Возможно, у приложения недостаточно прав для данного действия.",
        ));
    }
    Ok(())
}

fn query<'a>(pairs: &'a [(String, String)], key: &str) -> Option<&'a str> {
    pairs
        .iter()
        .find(|(k, _)| k == key)
        .map(|(_, v)| v.as_str())
}

/// One page of `items` by `perPage` and `page`, with `pages` and `total`.
fn paginate(
    inner: &Inner,
    key: &str,
    items: Vec<Value>,
    pairs: &[(String, String)],
    default_per_page: usize,
    max_per_page: Option<usize>,
) -> Response {
    let per_page = match query(pairs, "perPage").map(str::parse::<usize>) {
        None => default_per_page,
        Some(Ok(n)) if n >= 1 && max_per_page.is_none_or(|max| n <= max) => n,
        Some(_) => return bad_parameter(inner, "perPage"),
    };
    let page = match query(pairs, "page").map(str::parse::<usize>) {
        None => 1,
        Some(Ok(n)) if n >= 1 => n,
        Some(_) => return bad_parameter(inner, "page"),
    };
    let per_page = inner.page_cap.map_or(per_page, |cap| per_page.min(cap));
    let total = items.len();
    let pages = total.div_ceil(per_page).max(1);
    let shown: Vec<Value> = items
        .into_iter()
        .skip((page - 1).saturating_mul(per_page))
        .take(per_page)
        .collect();
    let mut body = json!({"page": page, "pages": pages, "perPage": per_page, "total": total});
    body[key] = Value::Array(shown);
    axum::Json(body).into_response()
}

async fn domains_list(
    State(state): State<Shared>,
    headers: HeaderMap,
    Path(org): Path<String>,
    Query(pairs): Query<Vec<(String, String)>>,
) -> Response {
    let inner = lock(&state);
    if let Err(response) = authorize(&inner, &headers, &org) {
        return response;
    }
    let items: Vec<Value> = inner
        .domains
        .iter()
        .map(|(name, delegated)| {
            json!({
                "name": name, "country": "ru", "mx": false, "delegated": delegated,
                "master": true, "verified": true
            })
        })
        .collect();
    paginate(
        &inner,
        "domains",
        items,
        &pairs,
        MAX_DOMAINS_PER_PAGE,
        Some(MAX_DOMAINS_PER_PAGE),
    )
}

/// Authorizes and finds the domain; `Err` is the answer to give.
fn domain_of(inner: &Inner, headers: &HeaderMap, org: &str, domain: &str) -> Result<(), Response> {
    authorize(inner, headers, org)?;
    if domain.ends_with('.') {
        return Err(bad_request(inner, "domain is not valid"));
    }
    match inner.domains.iter().find(|(name, _)| name == domain) {
        None => Err(not_found(inner)),
        Some((_, false)) => Err(bad_request(inner, GENERIC)),
        Some(_) => Ok(()),
    }
}

fn record_json(record: &Record) -> Value {
    let mut body = json!({
        "recordId": record.id, "type": record.rtype, "name": record.name, "ttl": record.ttl
    });
    if let Some(object) = body.as_object_mut() {
        if !record.text.is_empty() {
            object.insert("text".to_owned(), Value::String(listed_text(&record.text)));
        }
        for (key, value) in &record.fields {
            let value = match value.as_str() {
                Some(text) if record.rtype == "CAA" && key == "value" => {
                    Value::String(listed_text(text))
                }
                _ => value.clone(),
            };
            object.insert(key.clone(), value);
        }
    }
    body
}

/// What a create or an edit body describes, after the checks.
struct Written {
    name: String,
    rtype: String,
    text: String,
    fields: Map<String, Value>,
    ttl: u32,
}

impl Written {
    /// The same record as `record`: type, name and value, whatever the TTL.
    fn duplicates(&self, record: &Record) -> bool {
        record.rtype == self.rtype
            && record.name == self.name
            && record.text == self.text
            && record.fields == self.fields
    }
}

fn is_u16(value: &Value) -> bool {
    value.as_u64().is_some_and(|n| n <= u64::from(u16::MAX))
}

fn non_empty(value: &Value) -> bool {
    value.as_str().is_some_and(|s| !s.is_empty())
}

/// The checks of one type field (see the inventions at the top of the file).
fn field_ok(rtype: &str, key: &str, value: &Value) -> bool {
    match (rtype, key) {
        ("A", "address") => value
            .as_str()
            .is_some_and(|s| s.parse::<std::net::Ipv4Addr>().is_ok()),
        ("AAAA", "address") => value
            .as_str()
            .is_some_and(|s| s.parse::<std::net::Ipv6Addr>().is_ok()),
        (_, "preference" | "priority" | "weight" | "port") => is_u16(value),
        ("CAA", "flag") => value.as_u64().is_some_and(|n| n <= 255),
        ("CAA", "tag") => value.as_str().is_some_and(|s| CAA_TAGS.contains(&s)),
        ("CAA", "value") => value
            .as_str()
            .is_some_and(|s| !s.is_empty() && !s.contains(' ')),
        // Checked after the spaces at its ends are removed.
        ("TXT", "text") => value.is_string(),
        _ => non_empty(value),
    }
}

/// The fields that hold a host name, which is stored with a trailing dot.
const HOST_FIELDS: &[&str] = &["target", "exchange"];

/// Checks a create or an edit body, which have the same fields; `Err` is the answer to give.
fn check_body(inner: &Inner, body: &[u8]) -> Result<Written, Response> {
    let generic = || bad_request(inner, GENERIC);
    let Ok(body) = serde_json::from_slice::<Value>(body) else {
        return Err(generic());
    };
    let Some(object) = body.as_object() else {
        return Err(generic());
    };
    let rtype = object.get("type").and_then(Value::as_str).unwrap_or("");
    let Some(&(_, own)) = TYPE_FIELDS.iter().find(|(t, _)| *t == rtype) else {
        return Err(bad_request(inner, "invalid type"));
    };
    let Some(name) = object.get("name").and_then(Value::as_str) else {
        return Err(generic());
    };
    if name.is_empty() || name.ends_with('.') {
        return Err(generic());
    }
    let ttl = match object.get("ttl") {
        Some(Value::Number(n)) if n.is_u64() => n.as_u64(),
        Some(Value::Number(n)) if n.is_i64() => None,
        Some(Value::Number(_)) => return Err(bad_request(inner, TTL_NOT_INTEGER)),
        Some(Value::String(text)) => match text.parse::<u64>() {
            Ok(ttl) => Some(ttl),
            Err(_) => return Err(bad_request(inner, TTL_NOT_INTEGER)),
        },
        _ => None,
    };
    let Some(ttl) = ttl else {
        return Err(bad_request(inner, "invalid ttl"));
    };
    if ttl > MAX_TTL {
        return Err(error(
            inner,
            StatusCode::INTERNAL_SERVER_ERROR,
            "http error 500",
        ));
    }
    let mut fields = Map::new();
    for &key in ALL_FIELDS {
        let Some(value) = object.get(key) else {
            continue;
        };
        if !own.contains(&key) {
            return Err(generic());
        }
        if !field_ok(rtype, key, value) {
            return Err(match rtype {
                "CAA" => bad_request(inner, &format!("{key} invalid")),
                _ => generic(),
            });
        }
        let value = match value.as_str() {
            // `@` is the root; a host name without its trailing dot is stored with one; in
            // lower case.
            Some("@") if HOST_FIELDS.contains(&key) => Value::String(".".to_owned()),
            Some(host) if HOST_FIELDS.contains(&key) => {
                let host = host.to_lowercase();
                Value::String(if host.ends_with('.') {
                    host
                } else {
                    format!("{host}.")
                })
            }
            Some(address) if rtype == "AAAA" => address
                .parse::<std::net::Ipv6Addr>()
                .map_or_else(|_| value.clone(), |a| Value::String(a.to_string())),
            _ => value.clone(),
        };
        fields.insert(key.to_owned(), value);
    }
    if own.contains(&"target") && !fields.contains_key("target") {
        return Err(bad_request(inner, "target missing"));
    }
    // The CAA fields in the order the API was seen to name the first one missing.
    if rtype == "CAA"
        && let Some(missing) = own.iter().find(|key| !fields.contains_key(**key))
    {
        return Err(bad_request(inner, &format!("{missing} invalid")));
    }
    if own.iter().any(|key| !fields.contains_key(*key)) {
        return Err(generic());
    }
    let text = match fields.remove("text") {
        // The spaces at the ends are removed; what is left is the value.
        Some(Value::String(text)) => {
            let text = text.trim_matches([' ', '\t']).to_owned();
            if text.is_empty() {
                return Err(bad_request(inner, "text missing"));
            }
            if text.len() > MAX_TEXT {
                return Err(generic());
            }
            text
        }
        _ => String::new(),
    };
    Ok(Written {
        // Relative to the domain, or `@`: stored as given, in lower case.
        name: name.to_lowercase(),
        rtype: rtype.to_owned(),
        text,
        fields,
        // `ttl` was checked to fit.
        ttl: u32::try_from(ttl).unwrap_or(u32::MAX),
    })
}

async fn records_list(
    State(state): State<Shared>,
    headers: HeaderMap,
    Path((org, domain)): Path<(String, String)>,
    Query(pairs): Query<Vec<(String, String)>>,
) -> Response {
    let inner = lock(&state);
    if let Err(response) = domain_of(&inner, &headers, &org, &domain) {
        return response;
    }
    let items: Vec<Value> = inner
        .records
        .iter()
        .filter(|r| r.domain == domain)
        .map(record_json)
        .collect();
    paginate(
        &inner,
        "records",
        items,
        &pairs,
        DEFAULT_RECORDS_PER_PAGE,
        None,
    )
}

async fn record_create(
    State(state): State<Shared>,
    headers: HeaderMap,
    Path((org, domain)): Path<(String, String)>,
    body: axum::body::Bytes,
) -> Response {
    let mut inner = lock(&state);
    if let Err(response) = domain_of(&inner, &headers, &org, &domain) {
        return response;
    }
    let written = match check_body(&inner, &body) {
        Ok(written) => written,
        Err(response) => return response,
    };
    // A record that exists already is refused like any invalid one.
    if inner
        .records
        .iter()
        .any(|r| r.domain == domain && written.duplicates(r))
    {
        return bad_request(&inner, GENERIC);
    }
    inner.next_id += 1;
    let record = Record {
        id: inner.next_id,
        domain: domain.clone(),
        name: written.name,
        rtype: written.rtype,
        text: written.text,
        fields: written.fields,
        ttl: written.ttl,
    };
    let created = record_json(&record);
    let before = inner.published();
    inner.records.push(record);
    inner.report(&before, Origin::Api);
    axum::Json(created).into_response()
}

async fn record_edit(
    State(state): State<Shared>,
    headers: HeaderMap,
    Path((org, domain, id)): Path<(String, String, String)>,
    body: axum::body::Bytes,
) -> Response {
    let mut inner = lock(&state);
    if let Err(response) = domain_of(&inner, &headers, &org, &domain) {
        return response;
    }
    let Ok(id) = id.parse::<u64>() else {
        return bad_request(&inner, ID_NOT_INTEGER);
    };
    let written = match check_body(&inner, &body) {
        Ok(written) => written,
        Err(response) => return response,
    };
    if inner
        .records
        .iter()
        .any(|r| r.domain == domain && r.id != id && written.duplicates(r))
    {
        return bad_request(&inner, GENERIC);
    }
    let before = inner.published();
    let Some(record) = inner
        .records
        .iter_mut()
        .find(|r| r.domain == domain && r.id == id)
    else {
        return not_found(&inner);
    };
    record.name = written.name;
    record.rtype = written.rtype;
    record.text = written.text;
    record.fields = written.fields;
    record.ttl = written.ttl;
    let answer = record_json(record);
    inner.report(&before, Origin::Api);
    axum::Json(answer).into_response()
}

async fn record_delete(
    State(state): State<Shared>,
    headers: HeaderMap,
    Path((org, domain, id)): Path<(String, String, String)>,
) -> Response {
    let mut inner = lock(&state);
    if let Err(response) = domain_of(&inner, &headers, &org, &domain) {
        return response;
    }
    let Ok(id) = id.parse::<u64>() else {
        return bad_request(&inner, ID_NOT_INTEGER);
    };
    let published = inner.published();
    let before = inner.records.len();
    inner
        .records
        .retain(|r| !(r.domain == domain && r.id == id));
    if inner.records.len() == before {
        return not_found(&inner);
    }
    inner.report(&published, Origin::Api);
    axum::Json(json!({})).into_response()
}
