//! Mock of the reg.ru API 2 (DNS zone functions).
//!
//! Its answers come from two sources: what the live API was observed to do on 2026-12-06 (the
//! crate's live tests and a probe of plain calls, each logged with its whole answer), and the
//! provider's documentation, the same source the client cites, "Рег.API 2"
//! (<https://www.reg.ru/reseller/api2doc>, in this module "the documentation"). What neither
//! says is invented and listed as such below.
//!
//! # From the documentation
//!
//! - every call is an HTTP `POST` of `application/x-www-form-urlencoded` parameters to
//!   `{base}/{function}` or `{base}/{category}/{function}` (sections 2.2.2 and 3.1); a method other
//!   than `POST` is the error `ONLY_POST_ALLOWED` and a query string is
//!   `QUERY_PARAMS_DISALLOWED` (section 2.3.3);
//! - structured parameters go in the form field `input_data` with `input_format=json`, and the
//!   authentication fields `username` and `password` are form fields of their own, "not inside
//!   `input_data`" (sections 2.2.3.2 and 2.2.4.2);
//! - every answer is a JSON object with `result` (`success` or `error`); an error has
//!   `error_code` and `error_text` (section 2.3.2). Functions that take a list of domains answer
//!   with `answer.domains`, one entry per domain with its own `result`, so there are two levels
//!   of errors (section 2.3.2);
//! - `nop` answers `{"login", "user_id"}` after authenticating and needs no domain (section 4.1);
//! - `zone/nop` answers `domains` with `result` `success` for a domain whose zone can be managed
//!   and an error code otherwise (section 9.1); `DOMAIN_IS_NOT_USE_REGRU_NSS` for a domain whose
//!   zone is not served by the provider's name servers (section 2.3.3);
//! - `zone/add_alias` and `zone/add_aaaa` take `subdomain` and `ipaddr` (sections 9.2 and 9.3);
//!   `zone/add_txt` takes `subdomain` and `text` and has the errors `TEXT_NOT_FOUND`,
//!   `TEXT_TOOLONG` and `TEXT_CONTAINS_INVALID_CHARACTERS` (section 9.9); none has a TTL
//!   parameter;
//! - `zone/remove_record` requires `subdomain` and `record_type`; `priority` is optional with the
//!   default 0, and `content` is optional: "when absent, every record that matches the other
//!   parameters is marked for deletion" (section 9.18). The mock implements that, so that a client
//!   which ever leaves `content` out is caught.
//!
//! # Observed against the live API on 2026-12-06
//!
//! - every answer seen, errors included, had the HTTP status `200`; a successful answer is
//!   `{"answer": …, "charset": "utf-8", "messagestore": null, "result": "success"}`, the entry of
//!   a domain `{"dname": …, "result": "success", "service_id": "<digits>"}`, and `nop` answers a
//!   numeric `user_id`;
//! - an error about the parameters of a zone function comes in the domain's entry, with
//!   `result: "success"` at the top level, as `{"dname", "error_code", "error_params",
//!   "error_text", "result": "error", "service_id"}`. The codes and texts the mock answers as
//!   observed: `IP_INVALID` "Invalid IP address" for an `ipaddr` that is not an address;
//!   `TEXT_CONTAINS_INVALID_CHARACTERS` "Text contains invalid characters";
//!   `RR_NOT_FOUND` with the text `<service id>|<subdomain>|<type>||<content>` for a removal
//!   that matches nothing; `DOMAIN_NOT_FOUND` `Domain <name> not found or not owned by You` for a
//!   name the account does not hold; `INVALID_DOMAIN_NAME_FORMAT`
//!   `<name> is invalid or unsupported zone` for a name with a space, a name with an empty label
//!   and a name under the top-level domain `invalid`, which the registrar does not serve (the two
//!   domain errors without a `service_id`);
//! - the TXT alphabet: `zone/add_txt` accepted texts with `-`, `_`, a space, `=`, `:`, `.`, `~`,
//!   `;`, `"` and `\`, and a text of 300 characters, and refused a text of Cyrillic letters. The
//!   mock accepts ASCII (0x7F and other control characters were stored on 2026-12-07) and refuses
//!   everything else;
//! - more of the TXT alphabet (2026-12-07): spaces at either end of a text were dropped (` lead`
//!   was stored and served as `lead`), two spaces in a row and a `"` at one end only were stored
//!   and served as written, a tab was dropped (`tab<TAB>here` became `tabhere`) and the control
//!   character 0x01 was stored and served as written. An empty `text` was refused with `NO_PARAM`
//!   (empty `error_text`, `error_params` `{"data": null}`); texts of 1024 characters were
//!   accepted and of 2048 and 4096 refused with `TEXT_TOOLONG` ("Text too long", the text in
//!   `error_params.data`). The mock does the same, with its limit at 1024;
//! - the root as a target (2026-12-07): `zone/add_mx` with `mail_server` `.` was refused with
//!   `MAILHOST_INVALID` ("Error in mail_server IP address or domain name") and `zone/add_srv`
//!   with `target` `.` with `TARGET_INVALID` (empty text), each with `error_params`
//!   `{"data": "."}`; `zone/add_srv` with a `service` that does not begin with a service and a
//!   protocol label (`srv-plain.<label>`) with `SERVICE_INVALID` ("Service not found or have
//!   incorrect data"). None stored a record. The mock refuses the same;
//! - what becomes of a quote and a backslash: `quo"te` was stored, listed and served as written;
//!   `"quoted"`, a text between double quotes, was stored, listed and served as `quoted`; and
//!   `back\slash` was stored and listed as written and served by the name servers as `backslash`.
//!   The mock strips one pair of surrounding quotes when it stores a text, and publishes a text
//!   without its backslashes;
//! - HTTPS: `zone/add_https` with `subdomain`, `priority`, `target` and `value` is listed with
//!   the `content` `<target> "<value>"` and the priority as `prio`; `zone/add_svcb` is refused
//!   with `INVALID_ZONE_RECORD_TYPE` (`error_params` `{"rectype": "SVCB"}`, in an entry without
//!   `dname`). The HTTPS record was removed only by the `content` `<target> <value>`, the value
//!   without the quotes of the listing, with `priority`; the listed content, with or without
//!   `priority`, was `RR_NOT_FOUND`. The same form removed two more records on 2026-12-08 (`priority`
//!   2 and 1). The mock matches an HTTPS removal that way;
//! - a text the API does not store: `zone/add_txt` of a text the name already holds, or of one
//!   that equals a held text when the case of letters is ignored, is answered `success` and
//!   stores nothing;
//! - `zone/add_cname` (`subdomain`, `canonical_name`), `zone/add_mx` (`subdomain`,
//!   `mail_server`, `priority`), `zone/add_ns` (`subdomain`, `dns_server`, `record_number`),
//!   `zone/add_srv` (`service`, the whole owner name below the zone, `priority`, `weight`,
//!   `target`, `port`) and `zone/add_caa` (`subdomain`, `flags`, `tag`, `value`), and how each is
//!   listed: a CNAME with its target as `content`; an MX with the exchange as `content` and the
//!   preference as `prio`; an NS with the server as `content` and the record number as `prio`;
//!   an SRV with the `content` `<weight> <port> <target>`, the priority as `prio` and the fields
//!   `port` and `weight`; a CAA with the `content` `<flags> <tag> "<value>"`. A `canonical_name`
//!   sent without the trailing dot is stored with it;
//! - the listing: `rrs` entries are `{"content", "prio": <number>, "rectype", "state": "A",
//!   "subname"}`, next to `service_id`, `servtype` `domain` and `soa`
//!   `{"minimum_ttl": "3h", "ttl": "1d"}`; the zone's own NS records are listed at `@` with the
//!   `prio` 0 and 1 ([`Seed::name_servers`]); the text of a TXT record is answered as it was
//!   written, unquoted and unescaped;
//! - a `subdomain` sent in upper case is stored in lower case; a wildcard name is accepted;
//! - removal: a record is removed when `subdomain`, `record_type` and, if given, `content` match
//!   it, the content exactly (a text that is the beginning of a longer one does not match the
//!   longer one). A TXT, an A, a CNAME and a CAA record were removed without `priority`; an MX,
//!   an NS and an SRV record were found only with `priority` equal to their listed `prio` (10, 1
//!   and 10), with or without `content`. The mock implements this as the documentation words it:
//!   `priority` defaults to 0 and has to equal the record's `prio`, for every type. That agrees
//!   with every observed answer; a record of those three types with the `prio` 0 was not
//!   observed;
//! - the name servers served every record with a TTL of 86400, which is the TTL the mock
//!   publishes.
//!
//! # The zone's SOA times
//!
//! The zone's `soa` object of `zone/get_resource_records` holds `ttl` and `minimum_ttl`, seeded
//! with `1d` and `3h`, as listed on 2026-12-06. `zone/update_soa` (the documentation, as the Perl
//! SDK Regru-API 0.044 mirrors it: `ttl` "for the entire zone", `minimum_ttl` "for the NXDOMAIN
//! answers", next to `domains`) stores each of the two it is given as sent. Observed on
//! 2026-12-08 (probe `soa`): `ttl` `1h` was accepted, and both name servers then served every
//! record of the zone with 3600, and `1d` set it back. The mock publishes every record with the
//! zone's `ttl` where it reads as `<n>h` or `<n>d`, and with 86400 otherwise.
//!
//! Observed on 2026-12-09 (a probe of plain calls on the provider's test zone) and modeled:
//! `zone/update_soa` with `ttl` and `minimum_ttl` is answered with the entry of the domain,
//! `result` `success` and its `service_id`, inside a top-level `success`; the listing states an
//! applied change at once; without `ttl` the call is refused in the domain's entry, `NO_PARAM`
//! with `error_params` `{"ttl": null}` (empty `error_text`, top-level `result` `success`), and
//! nothing changes; `minimum_ttl` `1h`, `2h` and `3h` (with `ttl` `1d`, resent as read) were
//! applied, while `4h` was answered `success` and not applied, neither in the listing nor at the
//! name servers within 10 minutes (`DROPPED_MINIMUM_TTL`). The name servers served an applied
//! MINIMUM 20 to 280 seconds later and the provider moved the served serial; the mock does not
//! model that delay. Invented: that `ttl` is taken alone, that every value of `minimum_ttl` other
//! than `4h` is applied, and that any text is taken as a time unchecked. The SOA record itself is
//! not published: the mock does not model its other fields nor its serial.
//!
//! # Invented
//!
//! Answers this mock invents because neither source says, each chosen so that a client cannot
//! rely on a lenient reading. A test that depends on one of them proves only how the client
//! handles that answer, not that the provider gives it:
//!
//! - the exact limit behind `TEXT_TOOLONG`, 1024 characters (1024 were accepted and 1100
//!   refused; the documentation names the code and no limit);
//! - which names without the trailing dot inside a value are absolute: the mock takes those whose
//!   last label is `com`, `net`, `org` or `ru` (observed: `target.example.net` and
//!   `mx.example.net` absolute, `host` and `host.<label>` relative to the zone);
//! - the published form of a backslash before a character other than `\` and a letter (`\\`
//!   and `\q` were observed);
//! - the order of `rrs` is the zone's NS records, then the order of creation (the live listing
//!   was sorted by name); a `domains` list of several entries is answered in its order (the one
//!   observed answer put an entry with an error first);
//! - the zone's own NS records cannot be removed (`RR_NOT_FOUND`): a removal at the apex was not
//!   tried, as it would touch the provider's records;
//! - `username` or `password` inside `input_data` is answered `ACCESS_DENIED_FROM_IP`, as it was
//!   for a user that does not exist; what the API answers for the account's own credentials
//!   there was not tried;
//! - [`Control::set_quoted`] makes the listing answer every TXT content between quotes, which
//!   was not observed (a content with a quote at one end only, `"open quote`, was listed as
//!   written on 2026-12-07; the API strips quotes around a whole text);
//!   [`Control::set_loose_removal`] makes a removal take records whose content only begins with
//!   the given one or differs from it in letter case, which the API was observed not to do;
//! - the `Content-Type` of an answer is `application/json` when `output_content_type` is not
//!   `plain` (with `plain` it was `text/plain; charset=utf-8`);
//! - the rate limit is not modeled: a test injects `IP_EXCEEDED_ALLOWED_CONNECTION_RATE` as a
//!   fault.
//!
//! Observed on 2026-12-07 and modeled (probes `addr`, `misc`, `publish`, `remove`, `caa`,
//! `https`, `ttl2`): the same address added again is stored once; an IPv6 address to
//! `add_alias` and an IPv4 address to `add_aaaa` are `IP_INVALID`; an AAAA record is listed with
//! `prio` null; a missing parameter of an add is `NO_PARAM` in the domain's entry; an unknown
//! function is `INVALID_ACTION` there; no `domains` is `PARAMETER_MISSING` for the whole call and
//! an entry without `dname` `NO_DOMAIN` in that entry; a `dname` with a trailing dot is
//! `INVALID_DOMAIN_NAME_FORMAT`; an unknown `record_type` of a removal is
//! `INVALID_ZONE_RECORD_TYPE` in an entry without `dname`; a removal compares its `subdomain` as
//! sent and its content with the case of letters and without spaces around it, and an empty
//! content is no content; the case-insensitive comparison of TXT texts covers one name; a
//! backslash in a TXT text escapes the character after it when it is served; CAA tags other than
//! `issue`, `issuewild` and `iodef` are `TAG_INVALID`, flags other than 0 and 128
//! `FLAGS_INVALID`, a value with a backslash `CAA_INVALID`, and a value with a `"` is stored and
//! not served; an HTTPS `target` other than `.` is `HTTPS_TARGET_INVALID`, and an HTTPS record is
//! served as `<prio> <target> <value>`.
//!
//! Error texts other than those quoted above are invented.
//!
//! A test holds a [`RegruMock`]. It dereferences to the [`MockServer`], so the request log and the
//! fault queue of the shared harness work as usual:
//!
//! ```text
//! let mock = RegruMock::start(Seed::standard()).await;
//! mock.faults().push(Fault::on("POST", "/api/regru2/zone/add_txt").status(502));
//! // ... drive the client against mock.base_url() ...
//! assert_eq!(mock.control().txt("example.org", "_acme-challenge"), ["v1"]);
//! ```
//!
//! The mock is a [`ChangeSource`]: it reports every change of its published records through
//! [`RegruMock::changes`], the records of one name and type grouped into one rrset, and a
//! `link::link` serves them over DNS. Published are the records of the domains
//! whose zones the provider serves ([`Seed::zones`]), each at `<subname>.<domain>` (the domain
//! itself for `@`), with the TTL 86400. The form of a value: TXT content, which the mock holds
//! unquoted, as one quoted character-string (split every 255 bytes); CNAME and NS content with
//! the trailing dot added; MX content as `<prio> <host>.`; SRV content as `<prio> <content>`; an
//! HTTPS record as `<prio> <target> <value>`; any other type as held. Left out: the zone's own NS records, and records of a domain on other
//! name servers ([`Seed::foreign_ns_zones`]) or not on the account. [`Control::reset`] returns
//! the mock to its seed.

use std::collections::BTreeMap;
use std::net::{Ipv4Addr, SocketAddr};
use std::ops::Deref;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use axum::Router;
use axum::body::Bytes;
use axum::extract::State;
use axum::http::{Method, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use serde_json::{Map, Value, json};

use crate::changes::{ChangeSource, Changes, Origin, Published};
use crate::{Faults, MockServer, RequestLog};

/// Path of the API below the server's base URL.
pub const API_PATH: &str = "/api/regru2";

/// Longest `text` of `add_txt` the mock accepts. Observed: 1024 characters were accepted and 2048
/// refused; the limit between them is invented, see the module documentation.
const TEXT_MAX: usize = 1024;

/// The TTL the provider's name servers were observed to serve every record with.
const SERVED_TTL: u32 = 86_400;

/// The zone's `soa` times as listed on 2026-12-06, which every zone starts with.
const SOA_TTL: &str = "1d";
const SOA_MINIMUM_TTL: &str = "3h";

/// The values of `minimum_ttl` that `zone/update_soa` answers with `success` and does not apply.
/// Observed on 2026-12-09: `4h` (neither the listing nor the name servers showed it within 10
/// minutes), while `1h`, `2h` and `3h` were applied. Which other values the API drops is not
/// known; the mock applies every other value (invented, module documentation).
const DROPPED_MINIMUM_TTL: &[&str] = &["4h"];

/// The `service_id` of every domain of the mock.
const SERVICE_ID: &str = "12345";

/// The state the mock starts from.
#[derive(Clone, Debug)]
pub struct Seed {
    /// The user name the API accepts.
    pub username: String,
    /// The password the API accepts.
    pub password: String,
    /// Domains whose zones can be managed (served by the provider's name servers), without a
    /// trailing dot.
    pub zones: Vec<String>,
    /// Domains of the account whose zone is not served by the provider's name servers.
    pub foreign_ns_zones: Vec<String>,
    /// The provider's name servers: every zone lists them as NS records at `@`, numbered from 0
    /// in `prio`. They are not among [`Control::records`] and cannot be removed.
    pub name_servers: Vec<String>,
}

impl Seed {
    /// User `zw-test-user`, password `test-only-password`, the domain `example.org`, the
    /// domain `elsewhere.example` on other name servers, and the name servers `ns1.reg.ru.` and
    /// `ns2.reg.ru.`.
    pub fn standard() -> Self {
        Self {
            username: "zw-test-user".into(),
            password: "test-only-password".into(),
            zones: vec!["example.org".into()],
            foreign_ns_zones: vec!["elsewhere.example".into()],
            name_servers: vec!["ns1.reg.ru.".into(), "ns2.reg.ru.".into()],
        }
    }
}

/// One record as the mock holds it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Record {
    /// The domain, without a trailing dot.
    pub zone: String,
    /// The owner name relative to the domain, `@` for the apex.
    pub sub: String,
    /// The record type.
    pub rtype: String,
    /// The content.
    pub content: String,
    /// What the listing answers as `prio`: the preference of an MX record, the priority of an SRV
    /// record, the record number of an NS record, 0 for the other types.
    pub prio: u32,
}

/// One call the mock received.
#[derive(Clone, Debug)]
pub struct Call {
    /// The function, such as `zone/add_txt` or `nop`.
    pub function: String,
    /// The form fields other than `username`, `password` and `input_data`, and the parsed
    /// `input_data` under the key `input_data`.
    pub fields: Value,
    /// True when the call carried the accepted credentials.
    pub authenticated: bool,
}

#[derive(Debug)]
struct Inner {
    seed: Seed,
    changes: Changes,
    records: Vec<Record>,
    calls: Vec<Call>,
    quoted: bool,
    loose_removal: bool,
    /// The `soa` object of each zone that has been changed: `ttl` and `minimum_ttl`.
    soa: BTreeMap<String, (String, String)>,
}

impl Inner {
    /// The state of a mock started with `seed`.
    fn new(seed: Seed, changes: Changes) -> Inner {
        Inner {
            seed,
            changes,
            records: Vec::new(),
            calls: Vec::new(),
            quoted: false,
            loose_removal: false,
            soa: BTreeMap::new(),
        }
    }

    /// The `soa` times of `zone`: `ttl` and `minimum_ttl`.
    fn soa_of(&self, zone: &str) -> (String, String) {
        self.soa
            .get(zone)
            .cloned()
            .unwrap_or_else(|| (SOA_TTL.to_owned(), SOA_MINIMUM_TTL.to_owned()))
    }

    /// The TTL the records of `zone` are published with: the zone's `ttl` where it reads as
    /// hours or days, [`SERVED_TTL`] otherwise (module documentation).
    fn served_ttl(&self, zone: &str) -> u32 {
        let (ttl, _) = self.soa_of(zone);
        let hours = ttl.strip_suffix('h').map(|n| (n, 3600));
        let days = ttl.strip_suffix('d').map(|n| (n, 86_400));
        hours
            .or(days)
            .filter(|(n, _)| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
            .and_then(|(n, unit)| n.parse::<u32>().ok()?.checked_mul(unit))
            .unwrap_or(SERVED_TTL)
    }

    /// What a DNS server for the mock's zones would answer (module documentation).
    fn published(&self) -> Published {
        let mut out = Published::new();
        for zone in &self.seed.zones {
            out.zone(zone);
        }
        for record in &self.records {
            if !self.seed.zones.contains(&record.zone) {
                continue;
            }
            let name = if record.sub == "@" {
                record.zone.clone()
            } else {
                format!("{}.{}", record.sub, record.zone)
            };
            let host = |value: &str| format!("{}.", value.trim_end_matches('.'));
            // A CAA record with a `"` in its value is not served (observed on 2026-12-07).
            if record.rtype == "CAA"
                && record
                    .content
                    .split_once(" \"")
                    .is_some_and(|(_, value)| value.trim_end_matches('"').contains('"'))
            {
                continue;
            }
            let value = match record.rtype.as_str() {
                // A backslash escapes the character after it, as in a zone file: `\\` is served
                // as `\` and `\q` as `q` (observed on 2026-12-06 and 2026-12-07).
                "TXT" => quoted(&unescape(&record.content)),
                "HTTPS" => match record.content.split_once(' ') {
                    Some((target, value)) => {
                        format!("{} {target} {}", record.prio, value.trim_matches('"'))
                    }
                    None => format!("{} {}", record.prio, record.content),
                },
                "CNAME" | "NS" => host(&record.content),
                "MX" => format!("{} {}", record.prio, host(&record.content)),
                "SRV" => format!("{} {}", record.prio, record.content),
                _ => record.content.clone(),
            };
            let ttl = self.served_ttl(&record.zone);
            out.record(&record.zone, &name, &record.rtype, Some(ttl), value);
        }
        out
    }

    /// Reports every published rrset that differs from `before`. Called with the state locked,
    /// after a change.
    fn report(&self, before: &Published, origin: Origin) {
        self.changes.emit_diff(before, &self.published(), origin);
    }
}

/// `text` with each backslash taken as the escape of the character after it; a backslash at the
/// end is dropped.
fn unescape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            if let Some(next) = chars.next() {
                out.push(next);
            }
        } else {
            out.push(c);
        }
    }
    out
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

/// A running reg.ru mock. Dereferences to its [`MockServer`] for the request log and the fault
/// queue; [`RegruMock::control`] reads and changes the state.
#[derive(Debug)]
pub struct RegruMock {
    server: MockServer,
    control: Control,
}

/// Reads and changes the state of a [`RegruMock`]. Cheap to clone, so that a fault hook
/// ([`Fault::run`](crate::Fault::run)) can change the state between two requests of a client.
#[derive(Clone, Debug)]
pub struct Control {
    state: Shared,
    changes: Changes,
    log: RequestLog,
    faults: Faults,
}

impl Deref for RegruMock {
    type Target = MockServer;

    fn deref(&self) -> &MockServer {
        &self.server
    }
}

impl RegruMock {
    /// Starts the mock with `seed` on `127.0.0.1` with an ephemeral port.
    pub async fn start(seed: Seed) -> Self {
        Self::start_on(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)), seed).await
    }

    /// Starts the mock with `seed` on `addr` ([`MockServer::start_on`]). On an address other than
    /// loopback, for an isolated test network only.
    pub async fn start_on(addr: SocketAddr, seed: Seed) -> Self {
        let changes = Changes::new();
        let state = Arc::new(Mutex::new(Inner::new(seed, changes.clone())));
        let router = Router::new().fallback(handle).with_state(state.clone());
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

impl ChangeSource for RegruMock {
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

    /// Returns the mock to the seed it was started with: no records, no calls, TXT contents
    /// answered as written, an empty request log and no pending faults. Reports the removal of
    /// every rrset that was published.
    pub fn reset(&self) {
        self.faults.clear();
        self.change(|inner| {
            let seed = inner.seed.clone();
            *inner = Inner::new(seed, inner.changes.clone());
        });
        self.log.clear();
    }

    /// Every record, in the order of creation.
    pub fn records(&self) -> Vec<Record> {
        lock(&self.state).records.clone()
    }

    /// The contents of the TXT records at `sub` in `zone`.
    pub fn txt(&self, zone: &str, sub: &str) -> Vec<String> {
        lock(&self.state)
            .records
            .iter()
            .filter(|r| r.zone == zone && r.sub == sub && r.rtype == "TXT")
            .map(|r| r.content.clone())
            .collect()
    }

    /// The contents of the records of type `rtype` at `sub` in `zone`, in the order of creation.
    pub fn contents(&self, zone: &str, sub: &str, rtype: &str) -> Vec<String> {
        lock(&self.state)
            .records
            .iter()
            .filter(|r| r.zone == zone && r.sub == sub && r.rtype == rtype)
            .map(|r| r.content.clone())
            .collect()
    }

    /// Adds a record directly, as another writer would, with the `prio` 0. Nothing is checked or
    /// changed: the name, the type and the content are stored as given, so a test can hold states
    /// the API itself would not produce (two copies of a text, a name in upper case).
    pub fn add_record(&self, zone: &str, sub: &str, rtype: &str, content: &str) {
        self.add_record_with_prio(zone, sub, rtype, content, 0);
    }

    /// [`Control::add_record`] with the `prio` the listing answers for the record.
    pub fn add_record_with_prio(
        &self,
        zone: &str,
        sub: &str,
        rtype: &str,
        content: &str,
        prio: u32,
    ) {
        self.change(|inner| {
            inner.records.push(Record {
                zone: zone.into(),
                sub: sub.into(),
                rtype: rtype.into(),
                content: content.into(),
                prio,
            });
        });
    }

    /// Removes every record of type `rtype` at `sub` in `zone` directly, as another writer
    /// would.
    pub fn remove_records(&self, zone: &str, sub: &str, rtype: &str) {
        self.change(|inner| {
            inner
                .records
                .retain(|r| !(r.zone == zone && r.sub == sub && r.rtype == rtype));
        });
    }

    /// The `soa` times of `zone`, `ttl` and `minimum_ttl`, as the listing states them.
    pub fn soa(&self, zone: &str) -> (String, String) {
        lock(&self.state).soa_of(zone)
    }

    /// Sets the `soa` times of `zone` directly, as another writer would; nothing is checked.
    pub fn set_soa(&self, zone: &str, ttl: &str, minimum_ttl: &str) {
        self.change(|inner| {
            inner
                .soa
                .insert(zone.to_owned(), (ttl.to_owned(), minimum_ttl.to_owned()));
        });
    }

    /// Answers TXT contents quoted (`"text"`) instead of as written.
    pub fn set_quoted(&self, quoted: bool) {
        lock(&self.state).quoted = quoted;
    }

    /// Makes a removal match loosely: a record whose content equals the given one when the case
    /// of letters is ignored, or begins with it, is removed as well. The live API was observed
    /// to do neither (2026-12-06 and 2026-12-07); the switch exists so that a test can show what
    /// a client does if a removal takes more than it named.
    pub fn set_loose_removal(&self, loose: bool) {
        lock(&self.state).loose_removal = loose;
    }

    /// Every call received, in order, with its function and parsed parameters.
    pub fn calls(&self) -> Vec<Call> {
        lock(&self.state).calls.clone()
    }
}

/// An error answer of the whole call.
fn error(code: &str, text: &str) -> Value {
    json!({
        "charset": "utf-8", "error_code": code, "error_params": {}, "error_text": text,
        "messagestore": null, "result": "error",
    })
}

/// A successful answer of the whole call.
fn success(answer: Value) -> Value {
    json!({"answer": answer, "charset": "utf-8", "messagestore": null, "result": "success"})
}

/// An error in the entry of a domain: the code, the text and `error_params`.
type Refusal = (&'static str, String, Value);

fn refusal(code: &'static str, text: &str) -> Refusal {
    (code, text.to_owned(), json!({}))
}

/// Decodes `application/x-www-form-urlencoded` into pairs, as a test reads a logged request body.
pub fn parse_form(body: &[u8]) -> Vec<(String, String)> {
    fn decode(part: &[u8]) -> String {
        let mut out = Vec::with_capacity(part.len());
        let mut i = 0;
        while let Some(&b) = part.get(i) {
            match b {
                b'+' => out.push(b' '),
                b'%' => {
                    let hex = part
                        .get(i + 1..i + 3)
                        .and_then(|h| std::str::from_utf8(h).ok());
                    match hex.and_then(|h| u8::from_str_radix(h, 16).ok()) {
                        Some(byte) => {
                            out.push(byte);
                            i += 2;
                        }
                        None => out.push(b),
                    }
                }
                b => out.push(b),
            }
            i += 1;
        }
        String::from_utf8_lossy(&out).into_owned()
    }
    body.split(|&b| b == b'&')
        .filter(|pair| !pair.is_empty())
        .map(|pair| {
            let mut halves = pair.splitn(2, |&b| b == b'=');
            let key = halves.next().unwrap_or_default();
            let value = halves.next().unwrap_or_default();
            (decode(key), decode(value))
        })
        .collect()
}

fn respond(body: &Value, plain: bool) -> Response {
    let content_type = if plain {
        "text/plain"
    } else {
        "application/json"
    };
    (
        StatusCode::OK,
        [("content-type", content_type)],
        body.to_string(),
    )
        .into_response()
}

async fn handle(State(state): State<Shared>, method: Method, uri: Uri, body: Bytes) -> Response {
    let Some(function) = uri.path().strip_prefix(&format!("{API_PATH}/")) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    if method != Method::POST {
        return respond(
            &error("ONLY_POST_ALLOWED", "Only HTTP method POST allowed"),
            false,
        );
    }
    if uri.query().is_some() {
        return respond(
            &error(
                "QUERY_PARAMS_DISALLOWED",
                "Query string parameters are disallowed. Pass parameters in form data.",
            ),
            false,
        );
    }
    let form = parse_form(&body);
    let get = |key: &str| form.iter().find(|(k, _)| k == key).map(|(_, v)| v.as_str());
    let plain = {
        let input: Option<Value> = (get("input_format") == Some("json"))
            .then(|| get("input_data").and_then(|d| serde_json::from_str(d).ok()))
            .flatten();
        input
            .as_ref()
            .and_then(|i| i.get("output_content_type"))
            .and_then(Value::as_str)
            == Some("plain")
    };

    let mut s = lock(&state);
    let authenticated = get("username") == Some(s.seed.username.as_str())
        && get("password") == Some(s.seed.password.as_str());
    let input: Option<Value> = (get("input_format") == Some("json"))
        .then(|| get("input_data").and_then(|d| serde_json::from_str(d).ok()))
        .flatten();
    let mut fields = Map::new();
    for (key, value) in &form {
        if !matches!(key.as_str(), "username" | "password" | "input_data") {
            fields.insert(key.clone(), Value::String(value.clone()));
        }
    }
    fields.insert("input_data".into(), input.clone().unwrap_or(Value::Null));
    s.calls.push(Call {
        function: function.to_owned(),
        fields: Value::Object(fields),
        authenticated,
    });

    if get("username").is_none() {
        return respond(&error("NO_USERNAME", "No username given"), plain);
    }
    // Observed on 2026-12-08 (probe `login`): a wrong password for the account's user name was
    // `USER_AUTHENTICATION_FAILED` ("Login or password is incorrect."), and a user name that does
    // not exist `ACCESS_DENIED_FROM_IP` ("Access to API from this IP denied"), each for the
    // whole call.
    if !authenticated {
        let known = get("username") == Some(s.seed.username.as_str());
        let body = if known {
            error(
                "USER_AUTHENTICATION_FAILED",
                "Login or password is incorrect.",
            )
        } else {
            error("ACCESS_DENIED_FROM_IP", "Access to API from this IP denied")
        };
        return respond(&body, plain);
    }
    if function == "nop" {
        return respond(
            &success(json!({"login": s.seed.username, "user_id": 1})),
            plain,
        );
    }
    let input = input.unwrap_or(Value::Null);
    // Observed on 2026-12-07 (probe `misc`): `username` and `password` inside `input_data`, next
    // to the right ones as form fields, were answered `ACCESS_DENIED_FROM_IP` for the whole call
    // (the user named inside did not exist); the mock answers so for any.
    if input.get("username").is_some() || input.get("password").is_some() {
        let mut body = error("ACCESS_DENIED_FROM_IP", "Access to API from this IP denied");
        body["error_params"] = json!({"command_name": function});
        return respond(&body, plain);
    }
    // A function that fails changes nothing, so the difference it reports is empty.
    let before = s.published();
    let body = zone_function(&mut s, function, &input);
    s.report(&before, Origin::Api);
    respond(&body, plain)
}

/// A parameter that is a number, sent as a JSON number or as a string of digits.
fn number(input: &Value, key: &str) -> Option<u32> {
    match input.get(key)? {
        Value::Number(n) => n.as_u64().and_then(|n| u32::try_from(n).ok()),
        Value::String(text) => text.parse().ok(),
        _ => None,
    }
}

/// A host name in a value as the mock stores it: absolute with the trailing dot. Observed on
/// 2026-12-06 and 2026-12-07 (probes `forms` and `targets`): a name with the dot is kept, `@` is
/// the zone, `host` and `host.<label>` became `host.<zone>.` and `host.<label>.<zone>.`, and
/// `target.example.net` and `mx.example.net` became absolute. The mock takes a name without the
/// dot as absolute when its last label is `com`, `net`, `org` or `ru`, and relative to the zone
/// otherwise (invented: the API's rule is not known).
fn target(name: &str, zone: &str) -> String {
    if name == "@" {
        return format!("{zone}.");
    }
    if name.ends_with('.') {
        return name.to_owned();
    }
    let absolute = name
        .rsplit('.')
        .next()
        .is_some_and(|tld| matches!(tld, "com" | "net" | "org" | "ru"));
    if absolute {
        format!("{name}.")
    } else {
        format!("{name}.{zone}.")
    }
}

/// A name the API answers `INVALID_DOMAIN_NAME_FORMAT` for: one with white space, one with an
/// empty label, and one under the top-level domain `invalid`.
fn unsupported_name(dname: &str) -> bool {
    dname.is_empty()
        || dname.ends_with('.')
        || dname.chars().any(char::is_whitespace)
        || dname.starts_with('.')
        || dname.contains("..")
        || dname
            .trim_end_matches('.')
            .rsplit('.')
            .next()
            .is_some_and(|tld| tld.eq_ignore_ascii_case("invalid"))
}

/// The functions that add a record, with the parameters each requires.
fn required(function: &str) -> Option<&'static [&'static str]> {
    Some(match function {
        "zone/nop" | "zone/get_resource_records" => &[],
        "zone/add_alias" | "zone/add_aaaa" => &["subdomain", "ipaddr"],
        "zone/add_txt" => &["subdomain", "text"],
        "zone/add_cname" => &["subdomain", "canonical_name"],
        "zone/add_mx" => &["subdomain", "mail_server"],
        "zone/add_ns" => &["subdomain", "dns_server", "record_number"],
        "zone/add_srv" => &["service", "priority", "weight", "target", "port"],
        "zone/add_caa" => &["subdomain", "flags", "tag", "value"],
        "zone/add_https" => &["subdomain", "priority", "target", "value"],
        "zone/add_svcb" => &[],
        "zone/remove_record" => &["subdomain", "record_type"],
        "zone/update_soa" => &[],
        _ => return None,
    })
}

/// One `zone/...` function over the list of domains in `input`.
fn zone_function(s: &mut Inner, function: &str, input: &Value) -> Value {
    // An unknown function is answered in each domain's entry (`INVALID_ACTION`), and a missing
    // parameter with `NO_PARAM` there (observed on 2026-12-07, probe `misc`, for
    // `zone/zwprobe_nothing` and for `zone/add_alias` without `ipaddr`).
    let known_function = required(function);
    let required = known_function.unwrap_or(&[]);
    let present = |key: &str| match input.get(key) {
        Some(Value::String(text)) => !text.is_empty(),
        Some(Value::Number(_)) => true,
        _ => false,
    };
    let missing = required.iter().any(|key| !present(key));
    if function == "zone/remove_record" {
        let known = [
            "A", "AAAA", "CNAME", "MX", "NS", "SRV", "CAA", "TXT", "HTTPS",
        ];
        let record_type = input.get("record_type").and_then(Value::as_str);
        if record_type.is_some_and(|t| !known.contains(&t)) {
            return error("INVALID_ZONE_RECORD_TYPE", "Zone record type is invalid");
        }
    }

    if function == "zone/add_svcb" {
        return success(json!({"domains": [{
            "error_code": "INVALID_ZONE_RECORD_TYPE", "error_params": {"rectype": "SVCB"},
            "error_text": "Zone record type is invalid", "result": "error",
        }]}));
    }

    // Observed on 2026-12-07 (probe `misc`): no `domains`, or an empty list, is
    // `PARAMETER_MISSING` for the whole call; an entry without `dname` is `NO_DOMAIN` in that
    // entry.
    let entries = input.get("domains").and_then(Value::as_array);
    let Some(entries) = entries.filter(|e| !e.is_empty()) else {
        let mut body = error("PARAMETER_MISSING", "domain_name or service_id required");
        body["error_params"] = json!({"param": "domain_name or service_id"});
        return body;
    };
    let mut domains = Vec::new();
    for entry in entries {
        let Some(dname) = entry.get("dname").and_then(Value::as_str) else {
            domains.push(json!({
                "error_code": "NO_DOMAIN", "error_text": "domain_name not given or empty",
                "result": "error",
            }));
            continue;
        };
        let unknown = |code: &str, text: String| {
            json!({
                "dname": dname, "error_code": code,
                "error_params": {"domain_name": dname}, "error_text": text, "result": "error",
            })
        };
        if unsupported_name(dname) {
            domains.push(unknown(
                "INVALID_DOMAIN_NAME_FORMAT",
                format!("{dname} is invalid or unsupported zone"),
            ));
            continue;
        }
        if s.seed.foreign_ns_zones.iter().any(|z| z == dname) {
            domains.push(unknown(
                "DOMAIN_IS_NOT_USE_REGRU_NSS",
                "This domain not use REG.RU name services".to_owned(),
            ));
            continue;
        }
        if !s.seed.zones.iter().any(|z| z == dname) {
            domains.push(unknown(
                "DOMAIN_NOT_FOUND",
                format!("Domain {dname} not found or not owned by You"),
            ));
            continue;
        }
        let applied = match known_function {
            None => Err((
                "INVALID_ACTION",
                format!(
                    "Action is invalid or not found: {}",
                    function.trim_start_matches("zone/")
                ),
                json!({"action": function.trim_start_matches("zone/")}),
            )),
            Some(_) if missing => Err(("NO_PARAM", String::new(), json!({"data": null}))),
            Some(_) => apply(s, function, dname, input),
        };
        domains.push(match applied {
            Ok(mut done) => {
                done["dname"] = json!(dname);
                done["result"] = json!("success");
                done["service_id"] = json!(SERVICE_ID);
                done
            }
            Err((code, text, params)) => json!({
                "dname": dname, "error_code": code, "error_params": params,
                "error_text": text, "result": "error", "service_id": SERVICE_ID,
            }),
        });
    }
    success(json!({ "domains": domains }))
}

/// One function on one domain of the account: what it adds to the domain's entry, or the error
/// of the entry.
fn apply(s: &mut Inner, function: &str, dname: &str, input: &Value) -> Result<Value, Refusal> {
    let text_of = |key: &str| input.get(key).and_then(Value::as_str).unwrap_or_default();
    // A name is stored in lower case.
    let sub = text_of("subdomain").to_ascii_lowercase();
    let add = |s: &mut Inner, sub: String, rtype: &str, content: String, prio: u32| {
        s.records.push(Record {
            zone: dname.to_owned(),
            sub,
            rtype: rtype.to_owned(),
            content,
            prio,
        });
    };
    match function {
        "zone/add_alias" | "zone/add_aaaa" => {
            let ipaddr = text_of("ipaddr");
            let (rtype, valid) = if function == "zone/add_alias" {
                ("A", ipaddr.parse::<Ipv4Addr>().is_ok())
            } else {
                ("AAAA", ipaddr.parse::<std::net::Ipv6Addr>().is_ok())
            };
            if !valid {
                return Err((
                    "IP_INVALID",
                    "Invalid IP address".to_owned(),
                    json!({"data": format!("{ipaddr}.{dname}.")}),
                ));
            }
            // The same address added again is stored once (observed on 2026-12-07, probe `addr`).
            let held = s.records.iter().any(|r| {
                r.zone == dname && r.sub == sub && r.rtype == rtype && r.content == ipaddr
            });
            if !held {
                add(s, sub, rtype, ipaddr.to_owned(), 0);
            }
        }
        "zone/add_txt" => {
            let text = text_of("text");
            if text.is_empty() {
                return Err(("NO_PARAM", String::new(), json!({"data": null})));
            }
            // One pair of quotes around a text is stripped, spaces at either end are dropped,
            // and so is a tab (observed; the order of the first two is invented).
            let text = text
                .strip_prefix('"')
                .and_then(|rest| rest.strip_suffix('"'))
                .unwrap_or(text)
                .trim_matches(' ')
                .replace(['\t', '\n'], "");
            let text = text.as_str();
            if text.chars().count() > TEXT_MAX {
                return Err((
                    "TEXT_TOOLONG",
                    "Text too long".to_owned(),
                    json!({"data": text}),
                ));
            }
            if !text.is_ascii() {
                return Err(refusal(
                    "TEXT_CONTAINS_INVALID_CHARACTERS",
                    "Text contains invalid characters",
                ));
            }
            // A text the name holds, in any case of its letters, is answered `success` and not
            // stored.
            let held = s.records.iter().any(|r| {
                r.zone == dname
                    && r.sub == sub
                    && r.rtype == "TXT"
                    && r.content.eq_ignore_ascii_case(text)
            });
            if !held {
                add(s, sub, "TXT", text.to_owned(), 0);
            }
        }
        "zone/add_cname" => add(s, sub, "CNAME", target(text_of("canonical_name"), dname), 0),
        "zone/add_mx" => {
            if text_of("mail_server") == "." {
                return Err((
                    "MAILHOST_INVALID",
                    "Error in mail_server IP address or domain name".to_owned(),
                    json!({"data": "."}),
                ));
            }
            let prio = number(input, "priority").unwrap_or(0);
            add(s, sub, "MX", target(text_of("mail_server"), dname), prio);
        }
        "zone/add_ns" => {
            let prio = number(input, "record_number").unwrap_or(0);
            add(s, sub, "NS", target(text_of("dns_server"), dname), prio);
        }
        "zone/add_srv" => {
            let service = text_of("service").to_ascii_lowercase();
            let mut labels = service.split('.');
            let mut underscored = || {
                labels
                    .next()
                    .is_some_and(|l| l.len() > 1 && l.starts_with('_'))
            };
            if !(underscored() && underscored()) {
                return Err(refusal(
                    "SERVICE_INVALID",
                    "Service not found or have incorrect data",
                ));
            }
            if text_of("target") == "." {
                return Err(("TARGET_INVALID", String::new(), json!({"data": "."})));
            }
            let content = format!(
                "{} {} {}",
                number(input, "weight").unwrap_or(0),
                number(input, "port").unwrap_or(0),
                target(text_of("target"), dname)
            );
            let prio = number(input, "priority").unwrap_or(0);
            add(
                s,
                text_of("service").to_ascii_lowercase(),
                "SRV",
                content,
                prio,
            );
        }
        "zone/add_caa" => {
            // Observed on 2026-12-07 (probe `caa`): the tags `issuemail` and `contactemail` were
            // `TAG_INVALID`, the flags 1, 64 and 255 `FLAGS_INVALID`, a value with a backslash
            // `CAA_INVALID`; the texts were not printed. A value with a `"` was stored and
            // listed with the quote as sent, and not served by the name servers.
            let tag = text_of("tag");
            if !matches!(tag, "issue" | "issuewild" | "iodef") {
                return Err(("TAG_INVALID", String::new(), json!({"data": tag})));
            }
            let flags = number(input, "flags").unwrap_or(0);
            if !matches!(flags, 0 | 128) {
                return Err(("FLAGS_INVALID", String::new(), json!({"data": flags})));
            }
            if text_of("value").contains('\\') {
                return Err((
                    "CAA_INVALID",
                    String::new(),
                    json!({"data": text_of("value")}),
                ));
            }
            let content = format!(
                "{} {} \"{}\"",
                number(input, "flags").unwrap_or(0),
                text_of("tag"),
                text_of("value")
            );
            add(s, sub, "CAA", content, 0);
        }
        "zone/add_https" => {
            // Observed on 2026-12-07 (probe `https`): a target other than `.` was
            // `HTTPS_TARGET_INVALID`.
            if text_of("target") != "." {
                return Err((
                    "HTTPS_TARGET_INVALID",
                    String::new(),
                    json!({"data": text_of("target")}),
                ));
            }
            let content = format!("{} \"{}\"", text_of("target"), text_of("value"));
            let prio = number(input, "priority").unwrap_or(0);
            add(s, sub, "HTTPS", content, prio);
        }
        "zone/remove_record" => {
            // The subdomain of a removal is compared as sent: one in upper case found nothing
            // (observed on 2026-12-07, probe `publish`).
            let sub = text_of("subdomain").to_owned();
            let rtype = text_of("record_type");
            // An empty content is no content; any other is compared without the spaces around
            // it and with the case of its letters (observed on 2026-12-07, probe `remove`: `""`
            // removed every TXT record of the name, `" "` and an upper-case content found
            // nothing, a content with a trailing space removed the record).
            let content = input
                .get("content")
                .and_then(Value::as_str)
                .filter(|c| !c.is_empty())
                .map(|c| c.trim_matches(' '));
            let priority = number(input, "priority").unwrap_or(0);
            let loose = s.loose_removal;
            // An HTTPS record is found by `<target> <value>`, without the quotes the listing
            // puts around the value; every other record by its listed content.
            let named = |r: &Record| match (r.rtype.as_str(), r.content.split_once(' ')) {
                ("HTTPS", Some((target, value))) => {
                    format!("{target} {}", value.trim_matches('"'))
                }
                _ => r.content.clone(),
            };
            let matches = |r: &Record| {
                r.zone == dname
                    && r.sub == sub
                    && r.rtype == rtype
                    && r.prio == priority
                    && content.is_none_or(|c| {
                        let held = named(r);
                        (!c.is_empty() && held == c)
                            || (loose
                                && held
                                    .to_ascii_lowercase()
                                    .starts_with(&c.to_ascii_lowercase()))
                    })
            };
            if !s.records.iter().any(matches) {
                return Err((
                    "RR_NOT_FOUND",
                    format!(
                        "{SERVICE_ID}|{sub}|{rtype}||{}",
                        content.unwrap_or_default()
                    ),
                    Value::Null,
                ));
            }
            s.records.retain(|r| !matches(r));
        }
        "zone/get_resource_records" => {
            let quoted = s.quoted;
            let own = s.seed.name_servers.iter().zip(0u32..).map(|(server, n)| {
                json!({
                    "content": server, "prio": n, "rectype": "NS", "state": "A", "subname": "@",
                })
            });
            let held = s.records.iter().filter(|r| r.zone == dname).map(|r| {
                let content = if quoted && r.rtype == "TXT" {
                    format!("\"{}\"", r.content)
                } else {
                    r.content.clone()
                };
                // An AAAA record is listed with `prio` null (observed on 2026-12-07).
                let prio = if r.rtype == "AAAA" {
                    Value::Null
                } else {
                    json!(r.prio)
                };
                let mut rr = json!({
                    "content": content, "prio": prio, "rectype": r.rtype,
                    "state": "A", "subname": r.sub,
                });
                if r.rtype == "SRV" {
                    let mut fields = r.content.split(' ').map(str::parse::<u32>);
                    if let (Some(Ok(weight)), Some(Ok(port))) = (fields.next(), fields.next()) {
                        rr["port"] = json!(port);
                        rr["weight"] = json!(weight);
                    }
                }
                rr
            });
            let rrs: Vec<Value> = own.chain(held).collect();
            let (ttl, minimum_ttl) = s.soa_of(dname);
            return Ok(json!({
                "rrs": rrs, "servtype": "domain",
                "soa": {"minimum_ttl": minimum_ttl, "ttl": ttl},
            }));
        }
        "zone/update_soa" => {
            // Observed on 2026-12-09 (module documentation, "The zone's SOA times"): without
            // `ttl` the call is refused in the domain's entry, `NO_PARAM` with `error_params`
            // `{"ttl": null}`; `minimum_ttl` `4h` is answered `success` and not applied.
            let Some(given_ttl) = input
                .get("ttl")
                .and_then(Value::as_str)
                .filter(|t| !t.is_empty())
            else {
                return Err(("NO_PARAM", String::new(), json!({"ttl": null})));
            };
            let (_, mut minimum_ttl) = s.soa_of(dname);
            let ttl = given_ttl.to_owned();
            if let Some(given) = input.get("minimum_ttl").and_then(Value::as_str)
                && !DROPPED_MINIMUM_TTL.contains(&given)
            {
                minimum_ttl = given.to_owned();
            }
            s.soa.insert(dname.to_owned(), (ttl, minimum_ttl));
        }
        _ => {}
    }
    Ok(json!({}))
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    use super::{Changes, Inner, Seed, apply};

    fn call(s: &mut Inner, function: &str, input: Value) -> Result<Value, (&'static str, Value)> {
        apply(s, function, "example.org", &input).map_err(|(code, _, params)| (code, params))
    }

    /// The answers of the whole call and of a domain's entry the probe `misc` of 2026-12-07 saw.
    #[test]
    fn small_answers_are_as_observed() {
        let mut s = Inner::new(Seed::standard(), Changes::new());
        let code = |body: &Value| body["error_code"].as_str().map(str::to_owned);
        let entry = |body: &Value, i: usize| {
            body["answer"]["domains"][i]["error_code"]
                .as_str()
                .map(str::to_owned)
        };
        let body = super::zone_function(&mut s, "zone/nop", &json!({}));
        assert_eq!(code(&body).as_deref(), Some("PARAMETER_MISSING"));
        let body = super::zone_function(&mut s, "zone/nop", &json!({"domains": [{}]}));
        assert_eq!(entry(&body, 0).as_deref(), Some("NO_DOMAIN"));
        let body = super::zone_function(
            &mut s,
            "zone/nop",
            &json!({"domains": [{"dname": "example.org."}]}),
        );
        assert_eq!(
            entry(&body, 0).as_deref(),
            Some("INVALID_DOMAIN_NAME_FORMAT")
        );
        let one = json!({"domains": [{"dname": "example.org"}]});
        let body = super::zone_function(&mut s, "zone/zwprobe_nothing", &one);
        assert_eq!(entry(&body, 0).as_deref(), Some("INVALID_ACTION"));
        let mut no_ip = one.clone();
        no_ip["subdomain"] = json!("m");
        let body = super::zone_function(&mut s, "zone/add_alias", &no_ip);
        assert_eq!(entry(&body, 0).as_deref(), Some("NO_PARAM"));
    }

    /// `zone/update_soa` as observed on 2026-12-09: `ttl` is required (`NO_PARAM` with
    /// `error_params.ttl` null), `minimum_ttl` `1h`, `2h` and `3h` are applied, `4h` is answered
    /// `success` and not applied.
    #[test]
    fn update_soa_answers_as_observed() {
        let mut s = Inner::new(Seed::standard(), Changes::new());
        let refused = call(&mut s, "zone/update_soa", json!({"minimum_ttl": "1h"})).unwrap_err();
        assert_eq!(refused, ("NO_PARAM", json!({"ttl": null})));
        assert_eq!(s.soa_of("example.org"), ("1d".into(), "3h".into()));
        for value in ["1h", "2h", "3h"] {
            call(
                &mut s,
                "zone/update_soa",
                json!({"ttl": "1d", "minimum_ttl": value}),
            )
            .unwrap();
            assert_eq!(s.soa_of("example.org"), ("1d".into(), value.into()));
        }
        call(
            &mut s,
            "zone/update_soa",
            json!({"ttl": "1d", "minimum_ttl": "4h"}),
        )
        .unwrap();
        assert_eq!(s.soa_of("example.org"), ("1d".into(), "3h".into()));
        // The whole call: a top-level success around the domain's error.
        let body = super::zone_function(
            &mut s,
            "zone/update_soa",
            &json!({"domains": [{"dname": "example.org"}], "minimum_ttl": "1h"}),
        );
        assert_eq!(body["result"], "success");
        assert_eq!(body["answer"]["domains"][0]["result"], "error");
        assert_eq!(body["answer"]["domains"][0]["error_code"], "NO_PARAM");
    }

    /// What the live API was observed to do on 2026-12-07 (probes of plain calls).
    #[test]
    fn add_functions_answer_as_observed() {
        let mut s = Inner::new(Seed::standard(), Changes::new());
        for (sub, text, stored) in [
            ("t1", " lead space", "lead space"),
            ("t2", "trail space ", "trail space"),
            ("t3", "two  spaces", "two  spaces"),
            ("t4", "\"open quote", "\"open quote"),
            ("t5", "close quote\"", "close quote\""),
            ("t6", "\"part one\" \"part two\"", "part one\" \"part two"),
            ("t7", "tab\there", "tabhere"),
            ("t8", "ctrl\u{1}char", "ctrl\u{1}char"),
        ] {
            call(
                &mut s,
                "zone/add_txt",
                json!({"subdomain": sub, "text": text}),
            )
            .unwrap();
            let held: Vec<&str> = s
                .records
                .iter()
                .filter(|r| r.sub == sub)
                .map(|r| r.content.as_str())
                .collect();
            assert_eq!(held, [stored], "{text:?}");
        }
        let refused = |s: &mut Inner, function: &str, input: Value| {
            call(s, function, input).map(drop).unwrap_err().0
        };
        assert_eq!(
            refused(
                &mut s,
                "zone/add_txt",
                json!({"subdomain": "e", "text": ""})
            ),
            "NO_PARAM"
        );
        let long = |n: usize| "x".repeat(n);
        call(
            &mut s,
            "zone/add_txt",
            json!({"subdomain": "l", "text": long(1024)}),
        )
        .unwrap();
        assert_eq!(
            refused(
                &mut s,
                "zone/add_txt",
                json!({"subdomain": "l", "text": long(2048)})
            ),
            "TEXT_TOOLONG"
        );
        assert_eq!(
            refused(
                &mut s,
                "zone/add_mx",
                json!({"subdomain": "m", "mail_server": ".", "priority": 0})
            ),
            "MAILHOST_INVALID"
        );
        let srv = |service: &str, target: &str| json!({"service": service, "priority": 0, "weight": 0, "port": 0, "target": target});
        assert_eq!(
            refused(&mut s, "zone/add_srv", srv("_r._tcp.x", ".")),
            "TARGET_INVALID"
        );
        assert_eq!(
            refused(
                &mut s,
                "zone/add_srv",
                srv("srv-plain.x", "sip.example.net.")
            ),
            "SERVICE_INVALID"
        );
        call(&mut s, "zone/add_srv", srv("_s._tcp.x", "example.org.")).unwrap();
        // Probes `srv`, `caa`, `https`, `addr`, `txt2` and `remove` of 2026-12-07.
        assert_eq!(
            refused(&mut s, "zone/add_srv", srv("_a.b.x", "sip.example.net.")),
            "SERVICE_INVALID"
        );
        call(
            &mut s,
            "zone/add_srv",
            srv("_a._b._c.x", "sip.example.net."),
        )
        .unwrap();
        let caa = |tag: &str, flags: u32, value: &str| json!({"subdomain": "c", "flags": flags, "tag": tag, "value": value});
        assert_eq!(
            refused(
                &mut s,
                "zone/add_caa",
                caa("issuemail", 0, "ca.example.net")
            ),
            "TAG_INVALID"
        );
        assert_eq!(
            refused(&mut s, "zone/add_caa", caa("issue", 64, "ca.example.net")),
            "FLAGS_INVALID"
        );
        assert_eq!(
            refused(&mut s, "zone/add_caa", caa("issue", 0, "ca\\x")),
            "CAA_INVALID"
        );
        assert_eq!(
            refused(
                &mut s,
                "zone/add_https",
                json!({"subdomain": "h", "priority": 1, "target": "host.example.org.", "value": "alpn=h2"})
            ),
            "HTTPS_TARGET_INVALID"
        );
        for _ in 0..2 {
            call(
                &mut s,
                "zone/add_alias",
                json!({"subdomain": "d", "ipaddr": "192.0.2.7"}),
            )
            .unwrap();
        }
        assert_eq!(s.records.iter().filter(|r| r.sub == "d").count(), 1);
        assert_eq!(
            refused(
                &mut s,
                "zone/add_alias",
                json!({"subdomain": "d", "ipaddr": "2001:db8::1"})
            ),
            "IP_INVALID"
        );
        call(
            &mut s,
            "zone/add_txt",
            json!({"subdomain": "lf", "text": "lf\nhere"}),
        )
        .unwrap();
        assert!(
            s.records
                .iter()
                .any(|r| r.sub == "lf" && r.content == "lfhere")
        );
        let remove = |s: &mut Inner, content: &str| {
            call(
                s,
                "zone/remove_record",
                json!({"subdomain": "lf", "record_type": "TXT", "content": content}),
            )
        };
        assert_eq!(
            remove(&mut s, "LFHERE").map(drop).unwrap_err().0,
            "RR_NOT_FOUND"
        );
        assert_eq!(remove(&mut s, " ").map(drop).unwrap_err().0, "RR_NOT_FOUND");
        remove(&mut s, "lfhere ").unwrap();
        assert!(!s.records.iter().any(|r| r.sub == "lf"));
        assert!(
            !s.records
                .iter()
                .any(|r| r.sub == "e" || r.sub == "m" || r.sub == "c")
        );
        assert!(
            !s.records
                .iter()
                .any(|r| r.sub.ends_with(".x") && r.sub != "_s._tcp.x" && r.sub != "_a._b._c.x")
        );
    }
}
