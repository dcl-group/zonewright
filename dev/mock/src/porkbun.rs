//! Mock of the Porkbun API v3 (credentials check, domain listing and DNS records).
//!
//! Shapes follow the provider's documentation, the same sources the client cites: the OpenAPI
//! description, <https://porkbun.com/api/json/v3/spec>, version 3.79, and the page generated from
//! it, <https://porkbun.com/llms/dns>, both read 2026-11-16:
//!
//! - authentication: `apikey` and `secretapikey` in the JSON body, or the headers `X-API-Key`
//!   and `X-Secret-API-Key`; "Header auth takes effect only when no body credentials are
//!   present". No key at all is `API_KEY_REQUIRED`, a wrong pair `INVALID_API_KEYS_001`. The
//!   headers are declared as parameters of the `GET` operations only, and the request schemas of
//!   the DNS writes (`CreateDnsRequest`, `EditDnsRequest`) list the body keys as required; so by
//!   default ([`WriteAuth::Body`]) the writes (`/dns/create`, `/dns/edit`, `/dns/delete`) take
//!   the keys from the body only and answer a write without them `API_KEY_REQUIRED`, whatever
//!   headers it carries. [`WriteAuth::BodyOrHeaders`] takes the general reading for the writes as
//!   well;
//! - every refusal is HTTP 400 with `{"status":"ERROR","code":…,"message":…}` ("Every refusal
//!   now returns HTTP 400 with a proper code", changelog v3.20); `INVALID_DOMAIN` names the
//!   account in `account`, `API_ACCESS_DISABLED` only in its message (observed on 2026-12-07,
//!   see "Observed" below);
//! - `GET|POST /ping`: without keys the caller's IP only; with valid keys also
//!   `credentialsValid: true`, `account` and `scopes`;
//! - `GET|POST /domain/listAll`: `start` (zero-based offset), pages of up to 1000 domains with
//!   `count`, the exact filter `domain` ("Returns 0 or 1 result") and the filter `apiAccess`
//!   (`yes`/`no`); the other members of `ListAllRequest` are refused as invalid input, since
//!   the mock does not apply them; each domain with `apiAccess` and `notLocal` as integers 1 or 0;
//! - `GET|POST /dns/retrieve/{domain}`: every record but the provider's default NS records
//!   (and SOA, which the mock does not hold): `id`, `ttl` and `prio` as strings (`prio` `null`
//!   where it does not apply), `name` fully qualified, `notes`;
//! - `POST /dns/create/{domain}`: `type` (one of the documented types) and `content` required,
//!   `name` relative to the domain ("Do not include the domain name itself", blank for the apex,
//!   `*` for a wildcard), `ttl` ("Defaults to the account minimum if omitted or 0"; the account
//!   minimum here is 600), `prio` ("Defaults to 0 if omitted", for MX and SRV), `notes`,
//!   `dryRun`; answers `{"status":"SUCCESS","id":<number>}`, with `warnings` for a domain whose
//!   name servers are not the provider's (`notLocal`); refuses an exact duplicate (see
//!   "Observed" below), a CNAME next to other data with
//!   `RECORD_CONFLICT` and `conflictingRecords`, a record past 2,500 in a zone with
//!   `ZONE_RECORD_LIMIT`;
//! - `POST /dns/edit/{domain}/{id}`: only the fields sent change ("any field left out keeps its
//!   current value", `"name": ""` moves the record to the apex, `notes` `""` clears them); an
//!   edit to the current values succeeds; a record that is not there is `INVALID_RECORD_ID`;
//! - `POST /dns/delete/{domain}/{id}`: `INVALID_RECORD_ID` when the record is not there;
//! - a `POST` without a JSON object as its body is `INVALID_OR_EMPTY_JSON`.
//!
//! Answers this mock invents because the documentation is silent, each chosen so that a client
//! cannot rely on a lenient reading. A test that depends on one of them proves only how the
//! client handles that answer, not that the provider gives it:
//!
//! - a member of a request body that the schema of an edit or of `/domain/listAll` does not
//!   list is refused with `INVALID_INPUT` (only a create was tried: it ignores them);
//! - an edit with a `ttl` above 86400 is refused as a create with one is (only the create was
//!   observed, see "Observed");
//! - an AAAA `content` that is not an address is refused as such an A `content` is;
//! - a duplicate of a type other than TXT and MX is refused like the MX one; a duplicate is the
//!   same name, type and `content`, compared exactly; `prio` plays no role;
//! - a `name` with a trailing dot is refused;
//! - with [`Paging::IgnoreStart`] the listing answers the first page for every `start`;
//! - the `X-RateLimit-*` headers of a `/ping` answer are the figures one answer carried; rate
//!   limits come only from faults.
//!
//! Not modeled: the operations by name and type (`retrieveByNameType`, `editByNameType`,
//! `deleteByNameType`), DNSSEC, history, import, `Idempotency-Key`, key scopes and IP or domain
//! allowlists (their 403 answers come from faults), SPF and other content checks, Cloudflare
//! connections. Error texts are invented.
//!
//! A test holds a [`PorkbunMock`]. It dereferences to the [`MockServer`], so the request log and
//! the fault queue of the shared harness work as usual:
//!
//! ```text
//! let mock = PorkbunMock::start(Seed::standard()).await;
//! mock.faults().push(Fault::on("POST", "/api/json/v3/dns/create/*").status(500));
//! // ... drive the client against mock.base_url() ...
//! assert_eq!(mock.control().txt_values("_acme-challenge.example.org"), ["v1"]);
//! ```
//!
//! The mock is a [`ChangeSource`]: it reports every change of its published records through
//! [`PorkbunMock::changes`](ChangeSource::changes), the records of one name and type grouped
//! into one rrset (the TTL of the set the smallest of its records), and a
//! `link::link` serves them over DNS. Published are the records of the account's
//! domains, the default NS records of [`Control::insert_zone_defaults`] included, each at its
//! absolute name. The form of a value: A and AAAA `content`; TXT `content` by the rules
//! described under "TXT content" below; CNAME, ALIAS and NS `content` with the trailing dot
//! added; MX as `<prio> <host>.`; SRV as `<prio> <weight> <port> <target>.` from a
//! `content` of `weight port target`; every other type `content` as it is. [`Control::reset`]
//! returns the mock to its seed.
//!
//! # Observed
//!
//! Observed against the live API of Porkbun on 2026-12-07 (the live tests and a probe of plain
//! requests), where it differs from the documentation or the documentation is silent:
//!
//! - a create of a TXT record with the same name and `content` as one that exists is answered
//!   400 with the code `CREATE_ERROR_WE_WERE_UNABLE_TO_CREATE_THE_DNS_RECORD` and the message
//!   "Create error: We were unable to create the DNS record."; one of an MX record with the
//!   exchange of an existing one and another priority with `DUPLICATE_RECORD` and the existing
//!   record's `existingId`; an edit of only the `prio` of that MX record is taken;
//! - the same general create error answers: an A `content` that is not an address; an MX or NS
//!   `content` that reads as an IPv4 address, with or without a final dot; a CNAME `content`
//!   with a backslash escape (`a\.b.example.net`); a DS record at a name that is no delegation
//!   (one at a delegation is taken, 2026-12-08; again both on 2026-12-09, the DS `content`
//!   `<key tag> <algorithm> <digest type> <hex>` stored and listed as sent, the digest in lower
//!   case); TXT `""` and `"abc\"`. An ALIAS next to an A
//!   record is answered `RECORD_CONFLICT` (2026-12-08). An empty `content` is answered
//!   `CREATE_ERROR_YOUR_DNS_RECORD_MUST_HAVE_AN_ANSWER`;
//! - a member of a create's body that the schema does not list is ignored; `ttl` and `prio` are
//!   taken as JSON numbers as well as strings of digits;
//! - a `name` that includes the domain is taken as relative: the domain is in the record's name
//!   twice; names are stated in lower case;
//! - `/domain/listAll`: `start` is an offset, `count` the number of domains on the page, and a
//!   `start` at or past the end gives `count` 0 and no domains;
//! - a known key with a wrong secret is answered `INVALID_API_KEYS_002`, "Invalid API key.
//!   (002)", on `/ping` and on `/dns/retrieve`;
//! - a `/ping` answer carried `x-ratelimit-limit: 20`, `x-ratelimit-remaining: 19`,
//!   `x-ratelimit-reset: 2`, `x-ratelimit-window: 2` and `x-ratelimit-mode: observe`;
//! - an ALIAS record is served as a CNAME at its name; a CAA value with `\"` is served without
//!   it; null MX `.` and SRV `0 0 .` are taken and served as the root; SSHFP, HTTPS and SVCB
//!   records are stored as sent and served;
//! - `content` of AAAA, CNAME, MX and TLSA is stored in lower case (an address is not
//!   shortened); a trailing dot on a host name is kept;
//! - `API_ACCESS_DISABLED` carries no `account` member; `INVALID_DOMAIN` does;
//! - `ttl` (2026-12-06, creates of single records): without one, or 0, a record gets 600
//!   ([`MIN_TTL`]); 599, 300 and 60 are stored as sent; 1 is raised to 60 (that account's
//!   minimum, [`ACCOUNT_MIN_TTL`], below the documented "typically 600"); 86400 is stored, and
//!   86401 and more is refused with 400 and
//!   `CREATE_ERROR_WE_WERE_UNABLE_TO_CREATE_THE_DNS_RECORD`. A value from 2 to 59 was not tried;
//!   the mock raises it like 1.
//!
//! The rate limit the live API showed (a 503 with the HTML page of its proxy after about 8
//! requests in 2 seconds, over in less than 15 minutes) is not modeled; tests reproduce it with
//! a fault. Accounts the live runs did not have are modeled by the control: more than 1000
//! domains ([`Control::insert_domain`]), a domain not delegated to the provider
//! ([`Control::set_not_local`]), a domain without API access ([`Control::set_api_access`]), an
//! account minimum TTL other than 60 ([`Control::set_account_min_ttl`]); a revoked key is a key
//! the mock does not hold.
//!
//! # TXT content
//!
//! Observed against the live API of Porkbun on 2026-12-07 (plain requests: each content
//! created, the `content` `/dns/retrieve` stated, and what the zone's name server served):
//!
//! - content that starts with a double quote is stored as sent and served by the rules of a
//!   zone file: each quoted string one character-string, `\"`, `\\` and `\DDD` escapes, spaces
//!   inside kept (`"quoted words"`, `"part one" "part two"`, `"a\"b"`, `"a\\b"`,
//!   `"caf\195\169"`, `"café"`, `"  lead and trail  "`, `"two  spaces"`);
//! - other content is stored without the spaces at its ends (` lead and trail `) and served as
//!   one character-string of its text, split every 255 octets (300 `x`), a `"` as it is
//!   (`a"b`), a backslash an escape: `\DDD` an octet (`caf\195\169`), before any other
//!   character that character (`a\b` served `ab`, `a\\b` served `a\b`).
//!
//! Observed on 2026-12-07 as well (a probe of plain requests): `\001` and `\009` quoted, and a
//! raw tab, are served as those octets, `\200` and `\255` alone as those octets; `\999` is the
//! octet 231 (modulo 256), quoted and unquoted; a backslash before another character (`\q`, `\1`
//! before a letter) is that character, and one at the end of unquoted content is dropped;
//! content that starts with a quote that never closes (`"abc`) is served as its text, and
//! `abc"` as its text; `"a" b "c"` is served as three strings, the bare word one of them; a
//! quoted string of 256 octets is served as 255 and 1. Observed on 2026-12-09 (a probe of plain
//! requests): `"a" "" "b"` is stored as sent and served as `a`, ``, `b`; `"a""b"` is stored
//! verbatim and served as `a`, `b`; three quoted strings of 255 octets are served as three. An
//! empty quoted string first or last beside others was not tried: the mock serves it as an empty
//! string (invented; the client never sends one). Still chosen by the mock: a backslash
//! before a character other than those tried is handled the same way; only TXT content is
//! trimmed. The control's [`Control::txt_values`] gives each record's value as served, not its
//! `content`.

#![allow(clippy::result_large_err)]

use std::net::{Ipv4Addr, SocketAddr};
use std::ops::Deref;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use axum::Router;
use axum::body::Bytes;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use serde_json::{Map, Value, json};

use crate::changes::{ChangeSource, Changes, Origin, Published};
use crate::{Faults, MockServer, RequestLog};

/// Path of the API below the server's base URL.
pub const API_PATH: &str = "/api/json/v3";

/// Most domains on one page of `/domain/listAll`.
pub const PAGE_SIZE: usize = 1000;

/// Most records one zone holds (`ZONE_RECORD_LIMIT`).
pub const ZONE_RECORD_LIMIT: usize = 2500;

/// The TTL a record created without `ttl`, or with 0, gets (observed on 2026-12-06).
pub const MIN_TTL: u32 = 600;

/// The account's minimum TTL: a lower `ttl` is raised to it (observed on 2026-12-06: 1 was
/// stored as 60).
pub const ACCOUNT_MIN_TTL: u32 = 60;

/// The largest TTL the API stores (observed on 2026-12-06).
pub const MAX_TTL: u32 = 86_400;

/// The documented record types (`CreateDnsRequest.type`).
const TYPES: &[&str] = &[
    "A", "AAAA", "MX", "CNAME", "ALIAS", "TXT", "NS", "SRV", "TLSA", "CAA", "SSHFP", "HTTPS",
    "SVCB", "DS",
];

/// The state the mock starts from.
#[derive(Clone, Debug)]
pub struct Seed {
    /// The API key the API accepts.
    pub api_key: String,
    /// The secret API key the API accepts.
    pub secret_api_key: String,
    /// The account's user name, named in some error answers.
    pub account: String,
    /// The domains of the account, without a trailing dot, all opted in to API access.
    pub domains: Vec<String>,
}

impl Seed {
    /// Keys `pk1_test-only-key` and `sk1_test-only-secret`, account `zw-test-account` and the
    /// domain `example.org`.
    pub fn standard() -> Self {
        Self {
            api_key: "pk1_test-only-key".into(),
            secret_api_key: "sk1_test-only-secret".into(),
            account: "zw-test-account".into(),
            domains: vec!["example.org".into()],
        }
    }
}

/// How `/domain/listAll` pages.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Paging {
    /// As documented: `start` is the offset of the page.
    Documented,
    /// `start` is ignored: every page is the first one.
    IgnoreStart,
}

/// Where the DNS writes take the keys from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum WriteAuth {
    /// From the JSON body only, as the writes' request schemas require (the default).
    Body,
    /// From the body, or from the headers when the body has none, as the description's
    /// "Authentication" section reads in general.
    BodyOrHeaders,
}

/// A domain of the account.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Domain {
    /// The domain, without a trailing dot.
    pub name: String,
    /// Opted in to API access.
    pub api_access: bool,
    /// Served by name servers the provider does not operate.
    pub not_local: bool,
}

/// One record as the mock holds it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Record {
    /// The record's identifier.
    pub id: u64,
    /// The domain, without a trailing dot.
    pub domain: String,
    /// The owner name relative to the domain, empty for the apex.
    pub name: String,
    /// The record type.
    pub rtype: String,
    /// The value as sent.
    pub content: String,
    /// TTL in seconds.
    pub ttl: u32,
    /// The priority; `None` where it does not apply.
    pub prio: Option<u32>,
    /// The notes.
    pub notes: Option<String>,
}

#[derive(Debug)]
struct Inner {
    /// The seed the mock was started with, for [`Control::reset`].
    seed: Seed,
    changes: Changes,
    domains: Vec<Domain>,
    records: Vec<Record>,
    /// The provider's default NS records: published, but not in `/dns/retrieve`.
    default_ns: Vec<Record>,
    next_id: u64,
    paging: Paging,
    write_auth: WriteAuth,
    /// The account's minimum TTL ([`ACCOUNT_MIN_TTL`] unless a test sets another).
    account_min_ttl: u32,
}

impl Inner {
    /// The state of a mock started with `seed`.
    fn new(seed: Seed, changes: Changes) -> Inner {
        Inner {
            domains: seed
                .domains
                .iter()
                .map(|name| Domain {
                    name: name.to_lowercase(),
                    api_access: true,
                    not_local: false,
                })
                .collect(),
            seed,
            changes,
            records: Vec::new(),
            default_ns: Vec::new(),
            next_id: 100_000,
            paging: Paging::Documented,
            write_auth: WriteAuth::Body,
            account_min_ttl: ACCOUNT_MIN_TTL,
        }
    }

    fn domain(&self, name: &str) -> Option<&Domain> {
        self.domains.iter().find(|d| d.name == name)
    }

    /// What a DNS server for the mock's domains would answer (module documentation).
    fn published(&self) -> Published {
        let mut out = Published::new();
        for domain in &self.domains {
            out.zone(&domain.name);
        }
        for record in self.records.iter().chain(&self.default_ns) {
            if self.domain(&record.domain).is_none() {
                continue;
            }
            let prio = record.prio.unwrap_or(0);
            let value = match record.rtype.as_str() {
                "TXT" => served_txt(&record.content),
                "CNAME" | "NS" => host(&record.content),
                // Observed on 2026-12-07: served as a CNAME at its name.
                "ALIAS" => host(&record.content),
                // Observed on 2026-12-07: `\"` inside the value was served as nothing.
                "CAA" => record.content.replace("\\\"", ""),
                "MX" => format!("{prio} {}", host(&record.content)),
                "SRV" => match record.content.split_whitespace().collect::<Vec<_>>()[..] {
                    [weight, port, target] => format!("{prio} {weight} {port} {}", host(target)),
                    _ => record.content.clone(),
                },
                _ => record.content.clone(),
            };
            let rtype = if record.rtype == "ALIAS" {
                "CNAME"
            } else {
                record.rtype.as_str()
            };
            out.record(
                &record.domain,
                &absolute(&record.name, &record.domain),
                rtype,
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

/// A host name with its trailing dot.
fn host(content: &str) -> String {
    format!("{}.", content.trim().trim_end_matches('.').to_lowercase())
}

/// `bytes` as one quoted character-string, `"` and `\` escaped, other octets outside
/// printable ASCII as `\DDD`.
fn quoted(bytes: &[u8]) -> String {
    let mut out = String::from("\"");
    for &byte in bytes {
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
}

/// The character-strings the name servers serve for TXT `content` (module documentation, "TXT
/// content").
fn txt_strings(content: &str) -> Vec<Vec<u8>> {
    let strings = if content.trim_start().starts_with('"') {
        quoted_strings(content)
    } else {
        None
    };
    let strings = strings.unwrap_or_else(|| {
        let (data, _) = unescape(content.trim_matches(' ').as_bytes(), None);
        vec![data]
    });
    let mut out = Vec::new();
    for string in strings {
        if string.len() <= 255 {
            out.push(string);
        } else {
            out.extend(string.chunks(255).map(<[u8]>::to_vec));
        }
    }
    out
}

/// Quoted strings and bare words separated by whitespace, each one character-string (module
/// documentation, "TXT content"); `None` when a quoted string has no closing quote.
fn quoted_strings(content: &str) -> Option<Vec<Vec<u8>>> {
    let mut rest = content.as_bytes();
    let mut out = Vec::new();
    loop {
        let Some(start) = rest.iter().position(|b| !b.is_ascii_whitespace()) else {
            return Some(out);
        };
        let token = rest.get(start..)?;
        if let Some(quoted) = token.strip_prefix(b"\"") {
            let (string, used) = unescape(quoted, Some(b'"'));
            rest = quoted.get(used..)?.strip_prefix(b"\"")?;
            out.push(string);
        } else {
            let end = token
                .iter()
                .position(u8::is_ascii_whitespace)
                .unwrap_or(token.len());
            let (word, after) = token.split_at(end);
            out.push(unescape(word, None).0);
            rest = after;
        }
    }
}

/// Decodes `\DDD` and `\X` in `bytes` up to an unescaped `end` (or the end of `bytes`); returns
/// the data and the number of octets read. `\DDD` is the octet DDD modulo 256; a backslash before
/// any other octet is that octet; a backslash at the end is dropped (observed, "TXT content").
fn unescape(bytes: &[u8], end: Option<u8>) -> (Vec<u8>, usize) {
    let mut out = Vec::with_capacity(bytes.len());
    let mut pos = 0usize;
    while let Some(&b) = bytes.get(pos) {
        if Some(b) == end {
            break;
        }
        if b != b'\\' {
            out.push(b);
            pos += 1;
            continue;
        }
        match bytes.get(pos + 1) {
            None => pos += 1,
            Some(d) if d.is_ascii_digit() => {
                let digits = bytes
                    .get(pos + 1..pos + 4)
                    .filter(|digits| digits.iter().all(u8::is_ascii_digit));
                let value = digits.map(|digits| {
                    digits
                        .iter()
                        .fold(0u16, |acc, d| acc * 10 + u16::from(d - b'0'))
                });
                match value.and_then(|v| u8::try_from(v % 256).ok()) {
                    Some(octet) => {
                        out.push(octet);
                        pos += 4;
                    }
                    None => pos += 1,
                }
            }
            Some(&other) => {
                out.push(other);
                pos += 2;
            }
        }
    }
    (out, pos)
}

/// TXT `content` as zone-file text of what the name servers serve.
fn served_txt(content: &str) -> String {
    txt_strings(content)
        .iter()
        .map(|string| quoted(string))
        .collect::<Vec<_>>()
        .join(" ")
}

/// `content` as the API stores it: TXT content that does not start with a double quote loses
/// the spaces at its ends (module documentation, "TXT content"); AAAA, CNAME, MX and TLSA
/// content is in lower case ("Observed").
fn stored_content(rtype: &str, content: &str) -> String {
    match rtype {
        "TXT" if !content.trim_start().starts_with('"') => content.trim_matches(' ').to_owned(),
        "AAAA" | "CNAME" | "MX" | "TLSA" => content.to_lowercase(),
        _ => content.to_owned(),
    }
}

/// The absolute name, with a trailing dot, of `name` (relative, empty for the apex) in
/// `domain`.
fn absolute(name: &str, domain: &str) -> String {
    if name.is_empty() {
        format!("{domain}.")
    } else {
        format!("{name}.{domain}.")
    }
}

/// The fully qualified name without a trailing dot, as `/dns/retrieve` states it.
fn fqdn(name: &str, domain: &str) -> String {
    if name.is_empty() {
        domain.to_owned()
    } else {
        format!("{name}.{domain}")
    }
}

/// The relative name of a name a test gives: empty for `@` and for the domain itself, the part
/// left of the domain for a name that ends with it (with or without a trailing dot), any other
/// name as it is.
fn given(name: &str, domain: &str) -> String {
    let lower = name.trim().to_lowercase();
    let bare = lower.strip_suffix('.').unwrap_or(&lower);
    if bare == "@" || bare == domain || bare.is_empty() {
        String::new()
    } else if let Some(prefix) = bare.strip_suffix(&format!(".{domain}")) {
        prefix.to_owned()
    } else {
        bare.to_owned()
    }
}

type Shared = Arc<Mutex<Inner>>;

fn lock(state: &Shared) -> MutexGuard<'_, Inner> {
    // Every state of the mock is usable; a test that panicked elsewhere must not poison it.
    state.lock().unwrap_or_else(PoisonError::into_inner)
}

/// A running Porkbun mock. Dereferences to its [`MockServer`] for the request log and the fault
/// queue; [`PorkbunMock::control`] reads and changes the state.
#[derive(Debug)]
pub struct PorkbunMock {
    server: MockServer,
    control: Control,
}

/// Reads and changes the state of a [`PorkbunMock`]. Cheap to clone, so that a fault hook
/// ([`Fault::run`](crate::Fault::run)) can change the state between two requests of a client.
#[derive(Clone, Debug)]
pub struct Control {
    state: Shared,
    changes: Changes,
    log: RequestLog,
    faults: Faults,
}

impl Deref for PorkbunMock {
    type Target = MockServer;

    fn deref(&self) -> &MockServer {
        &self.server
    }
}

impl PorkbunMock {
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
            .route("/api/json/v3/ping", get(ping).post(ping))
            .route("/api/json/v3/domain/listAll", get(list_all).post(list_all))
            .route(
                "/api/json/v3/dns/retrieve/{domain}",
                get(retrieve).post(retrieve),
            )
            .route("/api/json/v3/dns/create/{domain}", post(create))
            .route("/api/json/v3/dns/edit/{domain}/{id}", post(edit))
            .route("/api/json/v3/dns/delete/{domain}/{id}", post(delete))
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

impl ChangeSource for PorkbunMock {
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

    /// Returns the mock to the seed it was started with: its keys and domains, all opted in to
    /// API access, no records, identifiers counted from the start again, documented paging,
    /// [`WriteAuth::Body`], an
    /// empty request log and no pending faults. Reports the removal of every rrset that was
    /// published.
    pub fn reset(&self) {
        self.faults.clear();
        self.change(|inner| {
            let seed = inner.seed.clone();
            *inner = Inner::new(seed, inner.changes.clone());
        });
        self.log.clear();
    }

    /// Every record the API lists, in creation order.
    pub fn records(&self) -> Vec<Record> {
        lock(&self.state).records.clone()
    }

    /// The values of the TXT records at `name` (absolute or relative to the first domain), in
    /// creation order: each record's character-strings as the name servers serve them (module
    /// documentation, "TXT content"), joined, as text (octets that are not UTF-8 replaced). The
    /// `content` as stored is in [`Control::records_at`].
    pub fn txt_values(&self, name: &str) -> Vec<String> {
        self.records_at(name, "TXT")
            .into_iter()
            .map(|r| String::from_utf8_lossy(&txt_strings(&r.content).concat()).into_owned())
            .collect()
    }

    /// The records of type `rtype` at `name` (absolute or relative to the first domain), in
    /// creation order.
    pub fn records_at(&self, name: &str, rtype: &str) -> Vec<Record> {
        let inner = lock(&self.state);
        let domain = inner
            .domains
            .first()
            .map_or_else(String::new, |d| d.name.clone());
        let wanted = given(name, &domain);
        inner
            .records
            .iter()
            .filter(|r| r.domain == domain && r.rtype == rtype && r.name == wanted)
            .cloned()
            .collect()
    }

    /// Adds a record directly, as another writer would. `name` is absolute, relative to the
    /// domain or `@`. Returns the record's identifier.
    pub fn insert_record(
        &self,
        domain: &str,
        name: &str,
        rtype: &str,
        content: &str,
        ttl: u32,
    ) -> u64 {
        let prio = matches!(rtype, "MX" | "SRV").then_some(0);
        self.insert_record_with(domain, name, rtype, content, ttl, prio, None)
    }

    /// [`Control::insert_record`] with the priority and the notes.
    #[allow(clippy::too_many_arguments)]
    pub fn insert_record_with(
        &self,
        domain: &str,
        name: &str,
        rtype: &str,
        content: &str,
        ttl: u32,
        prio: Option<u32>,
        notes: Option<&str>,
    ) -> u64 {
        let domain = domain.to_lowercase();
        self.change(|inner| {
            inner.next_id += 1;
            let id = inner.next_id;
            inner.records.push(Record {
                id,
                name: given(name, &domain),
                domain,
                rtype: rtype.to_owned(),
                content: content.to_owned(),
                ttl,
                prio,
                notes: notes.map(str::to_owned),
            });
            id
        })
    }

    /// Seeds the provider's default NS records at the apex of `domain`: published, but not in
    /// the API's listing and not editable through it. The host names are those of the spec's
    /// example of a `warnings` text, moved under `.test` (`maceio.ns.porkbun.test` and three more).
    pub fn insert_zone_defaults(&self, domain: &str) {
        let domain = domain.to_lowercase();
        self.change(|inner| {
            for ns in [
                "maceio.ns.porkbun.test",
                "curitiba.ns.porkbun.test",
                "salvador.ns.porkbun.test",
                "fortaleza.ns.porkbun.test",
            ] {
                inner.next_id += 1;
                let id = inner.next_id;
                inner.default_ns.push(Record {
                    id,
                    domain: domain.clone(),
                    name: String::new(),
                    rtype: "NS".to_owned(),
                    content: ns.to_owned(),
                    ttl: 86_400,
                    prio: None,
                    notes: None,
                });
            }
        });
    }

    /// Deletes the record `id` directly, as another writer would.
    pub fn delete_record(&self, id: u64) {
        self.change(|inner| inner.records.retain(|r| r.id != id));
    }

    /// Adds a domain, opted in to API access.
    pub fn insert_domain(&self, domain: &str) {
        self.change(|inner| {
            inner.domains.push(Domain {
                name: domain.to_lowercase(),
                api_access: true,
                not_local: false,
            });
        });
    }

    /// Opts `domain` in to or out of API access.
    pub fn set_api_access(&self, domain: &str, on: bool) {
        let mut inner = lock(&self.state);
        for d in inner.domains.iter_mut().filter(|d| d.name == domain) {
            d.api_access = on;
        }
    }

    /// Marks `domain` as served by name servers the provider does not operate, or not.
    pub fn set_not_local(&self, domain: &str, not_local: bool) {
        let mut inner = lock(&self.state);
        for d in inner.domains.iter_mut().filter(|d| d.name == domain) {
            d.not_local = not_local;
        }
    }

    /// Gives every record of `domain` a new identifier, as a domain deleted and created again
    /// with the same records would have.
    pub fn recreate_domain(&self, domain: &str) {
        let mut inner = lock(&self.state);
        let mut next = inner.next_id;
        for record in inner.records.iter_mut().filter(|r| r.domain == domain) {
            next += 1;
            record.id = next;
        }
        inner.next_id = next;
    }

    /// How `/domain/listAll` pages.
    pub fn set_paging(&self, paging: Paging) {
        lock(&self.state).paging = paging;
    }

    /// Where the DNS writes take the keys from.
    pub fn set_write_auth(&self, write_auth: WriteAuth) {
        lock(&self.state).write_auth = write_auth;
    }

    /// Sets the account's minimum TTL: a lower `ttl` is raised to it. The live account of the
    /// observations had 60 ([`ACCOUNT_MIN_TTL`]); the documentation calls 600 typical, and no
    /// account with that minimum was available, so a test of one runs against the mock.
    pub fn set_account_min_ttl(&self, min: u32) {
        lock(&self.state).account_min_ttl = min;
    }
}

// ---- Answers -----------------------------------------------------------------------------------

/// A refusal in the documented shape: HTTP 400 with `status`, `code` and `message`, and the
/// members of `extra`.
fn refusal(code: &str, message: &str, extra: Value) -> Response {
    let mut body = json!({"status": "ERROR", "code": code, "message": message});
    if let (Some(body), Value::Object(extra)) = (body.as_object_mut(), extra) {
        body.extend(extra);
    }
    (StatusCode::BAD_REQUEST, axum::Json(body)).into_response()
}

fn invalid_input(message: &str) -> Response {
    refusal("INVALID_INPUT", message, Value::Null)
}

fn success(mut body: Value) -> Response {
    if let Some(object) = body.as_object_mut() {
        object.insert("status".into(), json!("SUCCESS"));
    }
    axum::Json(body).into_response()
}

/// The JSON object of a request body. A `GET` has none; a `POST` must have one.
fn body_object(method: &Method, body: &Bytes) -> Result<Map<String, Value>, Response> {
    if *method == Method::GET && body.is_empty() {
        return Ok(Map::new());
    }
    match serde_json::from_slice::<Value>(body) {
        Ok(Value::Object(object)) => Ok(object),
        _ => Err(refusal(
            "INVALID_OR_EMPTY_JSON",
            "The request body is missing or not valid JSON.",
            Value::Null,
        )),
    }
}

/// Refuses a member of `body` that `allowed` does not list.
fn known_members(body: &Map<String, Value>, allowed: &[&str]) -> Result<(), Response> {
    match body.keys().find(|k| !allowed.contains(&k.as_str())) {
        Some(_) => Err(invalid_input(
            "The request body has a member this call does not take.",
        )),
        None => Ok(()),
    }
}

/// Which keys the request carries: those of the body, else those of the headers. `Ok(false)`
/// when it carries none.
fn keys(state: &Shared, headers: &HeaderMap, body: &Map<String, Value>) -> Result<bool, Response> {
    let in_body = body.contains_key("apikey") || body.contains_key("secretapikey");
    let (key, secret) = if in_body {
        (
            body.get("apikey")
                .and_then(Value::as_str)
                .map(str::to_owned),
            body.get("secretapikey")
                .and_then(Value::as_str)
                .map(str::to_owned),
        )
    } else {
        let header = |name: &str| {
            headers
                .get(name)
                .and_then(|v| v.to_str().ok())
                .map(str::to_owned)
        };
        (header("x-api-key"), header("x-secret-api-key"))
    };
    if key.is_none() && secret.is_none() {
        return Ok(false);
    }
    let inner = lock(state);
    let key_known = key.as_deref() == Some(inner.seed.api_key.as_str());
    if key_known && secret.as_deref() == Some(inner.seed.secret_api_key.as_str()) {
        Ok(true)
    } else if key_known {
        // Observed on 2026-12-07: a known key with a wrong secret.
        Err(refusal(
            "INVALID_API_KEYS_002",
            "Invalid API key. (002)",
            Value::Null,
        ))
    } else {
        Err(refusal(
            "INVALID_API_KEYS_001",
            "Invalid API key. (001)",
            Value::Null,
        ))
    }
}

/// `Ok` when the request carries the keys of the seed.
fn authorize(
    state: &Shared,
    headers: &HeaderMap,
    body: &Map<String, Value>,
) -> Result<(), Response> {
    if keys(state, headers, body)? {
        Ok(())
    } else {
        Err(refusal(
            "API_KEY_REQUIRED",
            "No API key was provided.",
            Value::Null,
        ))
    }
}

/// `Ok` when a DNS write carries the keys of the seed where [`WriteAuth`] takes them from.
fn authorize_write(
    state: &Shared,
    headers: &HeaderMap,
    body: &Map<String, Value>,
) -> Result<(), Response> {
    let body_only = lock(state).write_auth == WriteAuth::Body;
    if body_only && !body.contains_key("apikey") && !body.contains_key("secretapikey") {
        return Err(refusal(
            "API_KEY_REQUIRED",
            "No API key was provided.",
            Value::Null,
        ));
    }
    authorize(state, headers, body)
}

/// The domain of a `/dns/*` path, when it is in the account and opted in to API access.
fn dns_domain(inner: &Inner, domain: &str) -> Result<Domain, Response> {
    let account = json!({"account": inner.seed.account});
    match inner.domain(&domain.to_lowercase()) {
        None => Err(refusal(
            "INVALID_DOMAIN",
            "Domain is invalid or not in the account.",
            account,
        )),
        Some(d) if !d.api_access => Err(refusal(
            "API_ACCESS_DISABLED",
            "Domain is not opted in to API access.",
            Value::Null,
        )),
        Some(d) => Ok(d.clone()),
    }
}

/// A non-negative integer member: a JSON number or a string of digits. `Ok(None)` when absent or
/// `null`.
fn integer(body: &Map<String, Value>, key: &str) -> Result<Option<u64>, Response> {
    match body.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Number(n)) => n
            .as_u64()
            .map(Some)
            .ok_or_else(|| invalid_input("A number is out of range.")),
        Some(Value::String(s)) if !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()) => s
            .parse()
            .map(Some)
            .map_err(|_| invalid_input("A number is out of range.")),
        Some(_) => Err(invalid_input("A number has the wrong type.")),
    }
}

/// An optional string member.
fn string<'a>(body: &'a Map<String, Value>, key: &str) -> Result<Option<&'a str>, Response> {
    match body.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => Ok(Some(s)),
        Some(_) => Err(invalid_input("A text member has the wrong type.")),
    }
}

/// A TTL member (module documentation, "Observed"): `None` when absent or 0; below the
/// account's minimum raised to it; above 86400 refused.
fn ttl_member(body: &Map<String, Value>, min: u32) -> Result<Option<u32>, Response> {
    match integer(body, "ttl")? {
        None | Some(0) => Ok(None),
        Some(ttl) if ttl > u64::from(MAX_TTL) => Err(refusal(
            "CREATE_ERROR_WE_WERE_UNABLE_TO_CREATE_THE_DNS_RECORD",
            "Create error: We were unable to create the DNS record.",
            Value::Null,
        )),
        Some(ttl) => Ok(Some(u32::try_from(ttl).unwrap_or(MAX_TTL).max(min))),
    }
}

/// The checks of the documentation and of the module documentation on a record as it would be
/// stored.
fn validate(record: &Record) -> Result<(), Response> {
    if !TYPES.contains(&record.rtype.as_str()) {
        return Err(refusal(
            "INVALID_TYPE",
            "The DNS record type is not supported.",
            Value::Null,
        ));
    }
    if record.content.is_empty() {
        return Err(refusal(
            "CREATE_ERROR_YOUR_DNS_RECORD_MUST_HAVE_AN_ANSWER",
            "Create error: Your DNS record must have an answer.",
            Value::Null,
        ));
    }
    let content = record.content.as_str();
    let like_address = || {
        content
            .strip_suffix('.')
            .unwrap_or(content)
            .parse::<std::net::Ipv4Addr>()
            .is_ok()
    };
    let refused = match record.rtype.as_str() {
        "A" => content.parse::<std::net::Ipv4Addr>().is_err(),
        // Not tried; treated like A.
        "AAAA" => content.parse::<std::net::Ipv6Addr>().is_err(),
        "MX" | "NS" => like_address(),
        "CNAME" => content.contains('\\'),
        // Observed on 2026-12-07: `""`, and `"abc\"` (a quote that never closes because its last
        // quote is escaped), were refused; `"abc` (never closed) was taken.
        "TXT" => {
            let trimmed = content.trim();
            trimmed == "\"\""
                || (trimmed.starts_with('"')
                    && trimmed.ends_with("\\\"")
                    && quoted_strings(trimmed).is_none())
        }
        _ => false,
    };
    if refused {
        return Err(refusal(
            "CREATE_ERROR_WE_WERE_UNABLE_TO_CREATE_THE_DNS_RECORD",
            "Create error: We were unable to create the DNS record.",
            Value::Null,
        ));
    }
    Ok(())
}

/// The relative name of a request's `name`, in lower case: blank for the apex. A name that
/// includes the domain is taken as relative, so the domain appears twice in the record's name
/// (observed on 2026-12-07: `u5.<label>.<domain>` was stated as `u5.<label>.<domain>.<domain>`;
/// "Do not include the domain name itself"); a name with a trailing dot is refused (not tried).
fn request_name(name: &str, _domain: &str) -> Result<String, Response> {
    let name = name.trim().to_lowercase();
    if name.ends_with('.') {
        return Err(invalid_input(
            "The name must be relative to the domain, without a trailing dot.",
        ));
    }
    Ok(name)
}

fn record_json(record: &Record) -> Value {
    json!({
        "id": record.id.to_string(),
        "name": fqdn(&record.name, &record.domain),
        "type": record.rtype,
        "content": record.content,
        "ttl": record.ttl.to_string(),
        "prio": record.prio.map(|p| p.to_string()),
        "notes": record.notes,
    })
}

/// The `warnings` of a write to `domain`, if it has any.
fn with_warnings(mut body: Value, domain: &Domain) -> Value {
    if domain.not_local
        && let Some(object) = body.as_object_mut()
    {
        object.insert(
            "warnings".into(),
            json!([format!(
                "{} is delegated to nameservers we do not operate, so this change was saved \
                 to your Porkbun DNS zone but does NOT affect what resolves.",
                domain.name
            )]),
        );
    }
    body
}

// ---- Handlers ----------------------------------------------------------------------------------

async fn ping(
    State(state): State<Shared>,
    method: Method,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let body = match body_object(&method, &body) {
        Ok(body) => body,
        Err(response) => return response,
    };
    if let Err(response) = known_members(&body, &["apikey", "secretapikey"]) {
        return response;
    }
    match keys(&state, &headers, &body) {
        Err(response) => response,
        Ok(false) => success(json!({"yourIp": "127.0.0.1"})),
        Ok(true) => {
            let account = lock(&state).seed.account.clone();
            let mut response = success(json!({
                "yourIp": "127.0.0.1",
                "credentialsValid": true,
                "account": account,
                "scopes": ["full"],
            }));
            // Observed on 2026-12-07 on a `/ping` answer; the rate refusals do not follow these
            // figures (module documentation, "Observed").
            for (name, value) in [
                ("x-ratelimit-limit", "20"),
                ("x-ratelimit-remaining", "19"),
                ("x-ratelimit-reset", "2"),
                ("x-ratelimit-window", "2"),
                ("x-ratelimit-mode", "observe"),
            ] {
                response
                    .headers_mut()
                    .insert(name, HeaderValue::from_static(value));
            }
            response
        }
    }
}

/// The members of `ListAllRequest`.
const LIST_ALL_MEMBERS: &[&str] = &[
    "apikey",
    "secretapikey",
    "start",
    "includeLabels",
    "domain",
    "nameContains",
    "expiringWithinDays",
    "addedAfter",
    "addedBefore",
    "createdAfter",
    "createdBefore",
    "expiresAfter",
    "expiresBefore",
    "tlds",
    "autoRenew",
    "apiAccess",
    "sortName",
    "sortDirection",
];

/// The members of `ListAllRequest` the mock reads: the rest are refused, so that a client that
/// came to rely on one does not get an unfiltered listing.
const LIST_ALL_APPLIED: &[&str] = &["apikey", "secretapikey", "start", "domain", "apiAccess"];

async fn list_all(
    State(state): State<Shared>,
    method: Method,
    headers: HeaderMap,
    Query(query): Query<Vec<(String, String)>>,
    body: Bytes,
) -> Response {
    let mut body = match body_object(&method, &body) {
        Ok(body) => body,
        Err(response) => return response,
    };
    if let Err(response) = known_members(&body, LIST_ALL_MEMBERS) {
        return response;
    }
    if let Err(response) = authorize(&state, &headers, &body) {
        return response;
    }
    // A `GET` gives the parameters in the query.
    for (key, value) in query {
        if !LIST_ALL_MEMBERS.contains(&key.as_str()) {
            return invalid_input("The query has a parameter this call does not take.");
        }
        body.insert(key, Value::String(value));
    }
    if let Some(member) = LIST_ALL_MEMBERS
        .iter()
        .find(|m| !LIST_ALL_APPLIED.contains(m) && body.contains_key(**m))
    {
        return invalid_input(&format!("this mock does not implement {member}"));
    }
    let start = match integer(&body, "start") {
        Ok(start) => usize::try_from(start.unwrap_or(0)).unwrap_or(usize::MAX),
        Err(response) => return response,
    };
    let exact = match string(&body, "domain") {
        Ok(exact) => exact.map(|d| d.trim_end_matches('.').to_lowercase()),
        Err(response) => return response,
    };
    let access = match string(&body, "apiAccess") {
        Ok(None) => None,
        Ok(Some("yes")) => Some(true),
        Ok(Some("no")) => Some(false),
        Ok(Some(_)) | Err(_) => return invalid_input("apiAccess must be yes or no."),
    };
    let inner = lock(&state);
    let start = if inner.paging == Paging::IgnoreStart {
        0
    } else {
        start
    };
    let domains: Vec<Value> = inner
        .domains
        .iter()
        .filter(|d| exact.as_ref().is_none_or(|e| *e == d.name))
        .filter(|d| access.is_none_or(|a| a == d.api_access))
        .skip(start)
        .take(PAGE_SIZE)
        .map(|d| {
            let tld = d.name.rsplit('.').next().unwrap_or_default();
            json!({
                "domain": d.name, "status": "ACTIVE", "tld": tld,
                "createDate": "2021-01-15 10:00:00", "expireDate": "2027-01-15 10:00:00",
                "addedDate": "2021-01-15 10:00:00", "securityLock": 1, "whoisPrivacy": 1,
                "autoRenew": 0, "apiAccess": u8::from(d.api_access),
                "notLocal": u8::from(d.not_local),
            })
        })
        .collect();
    success(json!({"count": domains.len(), "domains": domains}))
}

async fn retrieve(
    State(state): State<Shared>,
    method: Method,
    headers: HeaderMap,
    Path(domain): Path<String>,
    body: Bytes,
) -> Response {
    let body = match body_object(&method, &body) {
        Ok(body) => body,
        Err(response) => return response,
    };
    if let Err(response) = known_members(&body, &["apikey", "secretapikey"]) {
        return response;
    }
    if let Err(response) = authorize(&state, &headers, &body) {
        return response;
    }
    let inner = lock(&state);
    let domain = match dns_domain(&inner, &domain) {
        Ok(domain) => domain,
        Err(response) => return response,
    };
    let records: Vec<Value> = inner
        .records
        .iter()
        .filter(|r| r.domain == domain.name)
        .map(record_json)
        .collect();
    success(json!({"cloudflare": "disabled", "records": records}))
}

/// The members of `CreateDnsRequest`.
const CREATE_MEMBERS: &[&str] = &[
    "apikey",
    "secretapikey",
    "name",
    "type",
    "content",
    "ttl",
    "prio",
    "notes",
    "dryRun",
];

async fn create(
    State(state): State<Shared>,
    headers: HeaderMap,
    Path(domain): Path<String>,
    body: Bytes,
) -> Response {
    let body = match body_object(&Method::POST, &body) {
        Ok(body) => body,
        Err(response) => return response,
    };
    // Members the schema does not list are ignored (observed on 2026-12-07).
    if let Err(response) = authorize_write(&state, &headers, &body) {
        return response;
    }
    let mut inner = lock(&state);
    let domain = match dns_domain(&inner, &domain) {
        Ok(domain) => domain,
        Err(response) => return response,
    };
    let min_ttl = inner.account_min_ttl;
    let fields = (|| {
        let rtype = string(&body, "type")?
            .ok_or_else(|| refusal("MISSING_PARAMETER", "type is required.", Value::Null))?;
        let content = string(&body, "content")?
            .ok_or_else(|| refusal("MISSING_PARAMETER", "content is required.", Value::Null))?;
        let name = request_name(string(&body, "name")?.unwrap_or_default(), &domain.name)?;
        let ttl = ttl_member(&body, min_ttl)?.unwrap_or(MIN_TTL);
        let prio = integer(&body, "prio")?
            .map(|p| u32::try_from(p).map_err(|_| invalid_input("prio is out of range.")))
            .transpose()?;
        let notes = string(&body, "notes")?.map(str::to_owned);
        let dry_run = body.get("dryRun").and_then(Value::as_bool) == Some(true);
        Ok::<_, Response>((
            rtype.to_owned(),
            content.to_owned(),
            name,
            ttl,
            prio,
            notes,
            dry_run,
        ))
    })();
    let (rtype, content, name, ttl, prio, notes, dry_run) = match fields {
        Ok(fields) => fields,
        Err(response) => return response,
    };
    let record = Record {
        id: inner.next_id + 1,
        domain: domain.name.clone(),
        name,
        prio: prio.or_else(|| matches!(rtype.as_str(), "MX" | "SRV").then_some(0)),
        content: stored_content(&rtype, &content),
        rtype,
        ttl,
        notes,
    };
    if let Err(response) = validate(&record) {
        return response;
    }
    let at_name: Vec<&Record> = inner
        .records
        .iter()
        .filter(|r| r.domain == record.domain && r.name == record.name)
        .collect();
    if let Some(existing) = at_name
        .iter()
        .find(|r| r.rtype == record.rtype && r.content == record.content)
    {
        // Observed on 2026-12-07: a TXT duplicate is refused with the general create error, an
        // MX duplicate (another priority) with `DUPLICATE_RECORD` and `existingId`.
        return if record.rtype == "TXT" {
            refusal(
                "CREATE_ERROR_WE_WERE_UNABLE_TO_CREATE_THE_DNS_RECORD",
                "Create error: We were unable to create the DNS record.",
                Value::Null,
            )
        } else {
            refusal(
                "DUPLICATE_RECORD",
                "A DNS record with this name, type, and content already exists.",
                json!({"existingId": existing.id.to_string()}),
            )
        };
    }
    // Observed: a DS record at a name without an NS set is refused (2026-12-07), at a delegation
    // stored and served (2026-12-08).
    if record.rtype == "DS" && !at_name.iter().any(|r| r.rtype == "NS") {
        return refusal(
            "CREATE_ERROR_WE_WERE_UNABLE_TO_CREATE_THE_DNS_RECORD",
            "Create error: We were unable to create the DNS record.",
            Value::Null,
        );
    }
    // A CNAME, and an ALIAS (observed on 2026-12-08 next to an A record), is exclusive of every
    // other type at its name (`RECORD_CONFLICT`).
    let exclusive = |rtype: &str| matches!(rtype, "CNAME" | "ALIAS");
    let blocking: Vec<Value> = at_name
        .iter()
        .filter(|r| exclusive(&record.rtype) || exclusive(&r.rtype))
        .map(|r| {
            json!({"id": r.id.to_string(), "name": fqdn(&r.name, &r.domain), "type": r.rtype,
                   "content": r.content})
        })
        .collect();
    if !blocking.is_empty() {
        return refusal(
            "RECORD_CONFLICT",
            "A CNAME record cannot share its name with other records.",
            json!({"conflictingRecords": blocking}),
        );
    }
    let count = inner
        .records
        .iter()
        .filter(|r| r.domain == record.domain)
        .count();
    if count >= ZONE_RECORD_LIMIT {
        return refusal(
            "ZONE_RECORD_LIMIT",
            "The zone is at the maximum number of DNS records.",
            json!({"count": count, "limit": ZONE_RECORD_LIMIT}),
        );
    }
    if dry_run {
        return success(json!({"wouldSucceed": true}));
    }
    inner.next_id += 1;
    let id = record.id;
    let before = inner.published();
    inner.records.push(record);
    inner.report(&before, Origin::Api);
    success(with_warnings(json!({"id": id}), &domain))
}

async fn edit(
    State(state): State<Shared>,
    headers: HeaderMap,
    Path((domain, id)): Path<(String, String)>,
    body: Bytes,
) -> Response {
    let body = match body_object(&Method::POST, &body) {
        Ok(body) => body,
        Err(response) => return response,
    };
    if let Err(response) = known_members(&body, CREATE_MEMBERS) {
        return response;
    }
    if let Err(response) = authorize_write(&state, &headers, &body) {
        return response;
    }
    let mut inner = lock(&state);
    let domain = match dns_domain(&inner, &domain) {
        Ok(domain) => domain,
        Err(response) => return response,
    };
    let min_ttl = inner.account_min_ttl;
    let Some(index) = id.parse::<u64>().ok().and_then(|id| {
        inner
            .records
            .iter()
            .position(|r| r.domain == domain.name && r.id == id)
    }) else {
        return refusal(
            "INVALID_RECORD_ID",
            "The DNS record ID was not found.",
            Value::Null,
        );
    };
    let Some(current) = inner.records.get(index).cloned() else {
        return refusal(
            "INVALID_RECORD_ID",
            "The DNS record ID was not found.",
            Value::Null,
        );
    };
    let updated = (|| {
        let mut record = current.clone();
        if let Some(name) = string(&body, "name")? {
            record.name = request_name(name, &domain.name)?;
        }
        if let Some(rtype) = string(&body, "type")? {
            rtype.clone_into(&mut record.rtype);
        }
        if let Some(content) = string(&body, "content")? {
            record.content = stored_content(&record.rtype, content);
        }
        if body.contains_key("ttl") {
            record.ttl = ttl_member(&body, min_ttl)?.unwrap_or(MIN_TTL);
        }
        if let Some(prio) = integer(&body, "prio")? {
            record.prio =
                Some(u32::try_from(prio).map_err(|_| invalid_input("prio is out of range."))?);
        }
        match string(&body, "notes")? {
            Some("") => record.notes = None,
            Some(notes) => record.notes = Some(notes.to_owned()),
            None => {}
        }
        validate(&record)?;
        Ok::<_, Response>(record)
    })();
    let updated = match updated {
        Ok(updated) => updated,
        Err(response) => return response,
    };
    if body.get("dryRun").and_then(Value::as_bool) == Some(true) {
        return success(json!({"wouldSucceed": true}));
    }
    let before = inner.published();
    if let Some(slot) = inner.records.get_mut(index) {
        *slot = updated;
    }
    inner.report(&before, Origin::Api);
    success(with_warnings(json!({}), &domain))
}

async fn delete(
    State(state): State<Shared>,
    headers: HeaderMap,
    Path((domain, id)): Path<(String, String)>,
    body: Bytes,
) -> Response {
    let body = match body_object(&Method::POST, &body) {
        Ok(body) => body,
        Err(response) => return response,
    };
    if let Err(response) = known_members(&body, &["apikey", "secretapikey", "dryRun"]) {
        return response;
    }
    if let Err(response) = authorize_write(&state, &headers, &body) {
        return response;
    }
    let mut inner = lock(&state);
    let domain = match dns_domain(&inner, &domain) {
        Ok(domain) => domain,
        Err(response) => return response,
    };
    let Some(index) = id.parse::<u64>().ok().and_then(|id| {
        inner
            .records
            .iter()
            .position(|r| r.domain == domain.name && r.id == id)
    }) else {
        return refusal(
            "INVALID_RECORD_ID",
            "The DNS record ID was not found.",
            Value::Null,
        );
    };
    if body.get("dryRun").and_then(Value::as_bool) == Some(true) {
        return success(json!({"wouldSucceed": true}));
    }
    let before = inner.published();
    inner.records.remove(index);
    inner.report(&before, Origin::Api);
    success(with_warnings(json!({}), &domain))
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use axum::body::Bytes;
    use axum::extract::{Path, Query, State};
    use axum::http::{HeaderMap, HeaderValue, Method, StatusCode};

    use super::{
        Inner, Record, Seed, WriteAuth, create, given, list_all, lock, quoted, served_txt,
        stored_content,
    };
    use crate::changes::Changes;

    /// The TTL of a create as the live API was observed to treat it (module documentation,
    /// "Observed"): absent and 0 give 600, 1 is raised to 60, 60 and 599 are stored, 86400 is
    /// stored and 86401 refused.
    #[tokio::test]
    async fn porkbun_ttl_of_a_create_is_as_observed() {
        let seed = Seed::standard();
        let state = Arc::new(Mutex::new(Inner::new(seed.clone(), Changes::new())));
        for (index, (ttl, stored)) in [
            (serde_json::Value::Null, Some(600)),
            (serde_json::json!(0), Some(600)),
            (serde_json::json!(1), Some(60)),
            (serde_json::json!("60"), Some(60)),
            (serde_json::json!(599), Some(599)),
            (serde_json::json!(86_400), Some(86_400)),
            (serde_json::json!(86_401), None),
        ]
        .into_iter()
        .enumerate()
        {
            let mut body = serde_json::json!({
                "apikey": seed.api_key, "secretapikey": seed.secret_api_key,
                "name": format!("t{index}"), "type": "TXT", "content": "a"
            });
            if !ttl.is_null() {
                body["ttl"] = ttl.clone();
            }
            let response = create(
                State(state.clone()),
                HeaderMap::new(),
                Path("example.org".to_owned()),
                Bytes::from(body.to_string()),
            )
            .await;
            let status = response.status();
            let text = axum::body::to_bytes(response.into_body(), 1 << 20)
                .await
                .unwrap();
            let text = String::from_utf8(text.to_vec()).unwrap();
            let record = lock(&state)
                .records
                .iter()
                .find(|r| r.name == format!("t{index}"))
                .map(|r| r.ttl);
            match stored {
                Some(stored) => {
                    assert_eq!(status, StatusCode::OK, "{ttl}: {text}");
                    assert_eq!(record, Some(stored), "{ttl}");
                }
                None => {
                    assert_eq!(status, StatusCode::BAD_REQUEST, "{ttl}");
                    assert!(
                        text.contains("CREATE_ERROR_WE_WERE_UNABLE_TO_CREATE_THE_DNS_RECORD"),
                        "{text}"
                    );
                    assert_eq!(record, None);
                }
            }
        }
    }

    /// A write that carries the keys only as headers is refused by default and taken under
    /// `WriteAuth::BodyOrHeaders`; one with the keys in the body is taken either way.
    #[tokio::test]
    async fn porkbun_writes_take_the_keys_from_the_body() {
        let seed = Seed::standard();
        let state = Arc::new(Mutex::new(Inner::new(seed.clone(), Changes::new())));
        let mut headers = HeaderMap::new();
        headers.insert("x-api-key", HeaderValue::from_str(&seed.api_key).unwrap());
        headers.insert(
            "x-secret-api-key",
            HeaderValue::from_str(&seed.secret_api_key).unwrap(),
        );
        let bare = Bytes::from(r#"{"type":"TXT","content":"a"}"#);
        let answer = |response: axum::response::Response| async move {
            let status = response.status();
            let body = axum::body::to_bytes(response.into_body(), 1 << 20)
                .await
                .unwrap();
            (status, String::from_utf8(body.to_vec()).unwrap())
        };
        let refused = create(
            State(state.clone()),
            headers.clone(),
            Path("example.org".to_owned()),
            bare.clone(),
        )
        .await;
        let (status, body) = answer(refused).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert!(body.contains("API_KEY_REQUIRED"), "{body}");
        let keyed = Bytes::from(
            serde_json::json!({
                "apikey": seed.api_key, "secretapikey": seed.secret_api_key,
                "type": "TXT", "content": "b"
            })
            .to_string(),
        );
        let taken = create(
            State(state.clone()),
            HeaderMap::new(),
            Path("example.org".to_owned()),
            keyed,
        )
        .await;
        assert_eq!(answer(taken).await.0, StatusCode::OK);
        lock(&state).write_auth = WriteAuth::BodyOrHeaders;
        let taken = create(State(state), headers, Path("example.org".to_owned()), bare).await;
        assert_eq!(answer(taken).await.0, StatusCode::OK);
    }

    /// The members of `ListAllRequest` the mock does not apply are refused; the three it applies
    /// are taken.
    #[tokio::test]
    async fn porkbun_list_all_refuses_the_filters_it_does_not_apply() {
        let seed = Seed::standard();
        let state = Arc::new(Mutex::new(Inner::new(seed.clone(), Changes::new())));
        let mut headers = HeaderMap::new();
        headers.insert("x-api-key", HeaderValue::from_str(&seed.api_key).unwrap());
        headers.insert(
            "x-secret-api-key",
            HeaderValue::from_str(&seed.secret_api_key).unwrap(),
        );
        let ask = |pairs: &[(&str, &str)]| {
            let query = pairs
                .iter()
                .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
                .collect();
            list_all(
                State(state.clone()),
                Method::GET,
                headers.clone(),
                Query(query),
                Bytes::new(),
            )
        };
        for ok in [
            ("start", "0"),
            ("domain", "example.org"),
            ("apiAccess", "yes"),
        ] {
            assert_eq!(ask(&[ok]).await.status(), StatusCode::OK, "{ok:?}");
        }
        for refused in [
            "includeLabels",
            "nameContains",
            "expiringWithinDays",
            "addedAfter",
            "addedBefore",
            "createdAfter",
            "createdBefore",
            "expiresAfter",
            "expiresBefore",
            "tlds",
            "autoRenew",
            "sortName",
            "sortDirection",
        ] {
            assert_eq!(
                ask(&[(refused, "x")]).await.status(),
                StatusCode::BAD_REQUEST,
                "{refused}"
            );
        }
    }

    fn record(name: &str, rtype: &str, content: &str, prio: Option<u32>) -> Record {
        Record {
            id: 1,
            domain: "example.org".into(),
            name: name.into(),
            rtype: rtype.into(),
            content: content.into(),
            ttl: 600,
            prio,
            notes: None,
        }
    }

    #[test]
    fn porkbun_published_values_are_zone_file_text() {
        let mut inner = Inner::new(Seed::standard(), Changes::new());
        inner.records = vec![
            record("", "MX", "mail.example.org", Some(10)),
            record("_sip._tcp", "SRV", "5 5060 sip.example.org", Some(1)),
            record("www", "CNAME", "Target.example.net.", None),
            record("www", "TXT", "say \"hi\"", None),
            record("", "CAA", "0 issue \"ca.example.net\"", None),
        ];
        let published = format!("{:?}", inner.published());
        for text in [
            "10 mail.example.org.",
            "1 5 5060 sip.example.org.",
            "target.example.net.",
            "say \\\\\\\"hi",
            "0 issue \\\"ca.example.net\\\"",
        ] {
            assert!(published.contains(text), "{text} in {published}");
        }
        assert_eq!(quoted(b"a"), "\"a\"");
    }

    /// TXT `content` in each form observed at the provider, served as observed (module
    /// documentation, "TXT content").
    #[test]
    fn porkbun_txt_content_is_served_as_observed() {
        let x300 = "x".repeat(300);
        let long = format!("\"{}\" \"{}\"", "x".repeat(255), "x".repeat(45));
        for (content, served) in [
            ("plain", "\"plain\""),
            ("two words", "\"two words\""),
            ("semi;colon k=v", "\"semi;colon k=v\""),
            ("a\"b", "\"a\\\"b\""),
            ("a\\b", "\"ab\""),
            ("a\\\\b", "\"a\\\\b\""),
            ("caf\\195\\169", "\"caf\\195\\169\""),
            ("café", "\"caf\\195\\169\""),
            (x300.as_str(), long.as_str()),
            ("lead and trail", "\"lead and trail\""),
            ("\"quoted words\"", "\"quoted words\""),
            ("\"part one\" \"part two\"", "\"part one\" \"part two\""),
            ("\"a\\\"b\"", "\"a\\\"b\""),
            ("\"a\\\\b\"", "\"a\\\\b\""),
            ("\"caf\\195\\169\"", "\"caf\\195\\169\""),
            ("\"café\"", "\"caf\\195\\169\""),
            ("\"  lead and trail  \"", "\"  lead and trail  \""),
            ("\"two  spaces\"", "\"two  spaces\""),
            // 2026-12-07.
            ("\"a\\001b\"", "\"a\\001b\""),
            ("a\tb", "\"a\\009b\""),
            ("\"\\200\"", "\"\\200\""),
            ("a\\qb", "\"aqb\""),
            ("a\\", "\"a\""),
            ("a\\1b", "\"a1b\""),
            ("a\\999b", "\"a\\231b\""),
            ("\"abc", "\"\\\"abc\""),
            ("abc\"", "\"abc\\\"\""),
            ("\"a\" b \"c\"", "\"a\" \"b\" \"c\""),
            ("\"a\\999b\"", "\"a\\231b\""),
            // 2026-12-09.
            ("\"a\" \"\" \"b\"", "\"a\" \"\" \"b\""),
            ("\"a\"\"b\"", "\"a\" \"b\""),
        ] {
            assert_eq!(served_txt(content), served, "{content}");
        }
        assert_eq!(stored_content("TXT", " lead and trail "), "lead and trail");
        assert_eq!(
            stored_content("TXT", "\"  lead and trail  \""),
            "\"  lead and trail  \""
        );
        assert_eq!(stored_content("CAA", " 0 issue \"x\" "), " 0 issue \"x\" ");
        assert_eq!(stored_content("AAAA", "2001:DB8:0::1"), "2001:db8:0::1");
        assert_eq!(
            stored_content("CNAME", "Target.Example.NET."),
            "target.example.net."
        );
        assert_eq!(stored_content("TLSA", "3 1 1 0A1B"), "3 1 1 0a1b");
    }

    #[test]
    fn porkbun_names_given_by_tests_are_relative() {
        assert_eq!(given("example.org", "example.org"), "");
        assert_eq!(given("@", "example.org"), "");
        assert_eq!(given("www.example.org.", "example.org"), "www");
        assert_eq!(given("WWW", "example.org"), "www");
    }
}
