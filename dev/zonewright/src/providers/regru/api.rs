//! The reg.ru API 2 as this client uses it: one function per API function, the wire types and the
//! classification of answers. Nothing here knows the value layer or the record layer; `client.rs`,
//! `txt.rs` and `records.rs` build on these calls.
//!
//! Sources (hard rule 3):
//!
//! - The reg.ru API 2 documentation, <https://www.reg.ru/reseller/api2doc> ("the documentation",
//!   section numbers below are its own; it is written in Russian):
//!   - 1.2: a limit of 1200 requests per hour for a client and for an IP address, at once; the
//!     error codes `IP_EXCEEDED_ALLOWED_CONNECTION_RATE` and
//!     `ACCOUNT_EXCEEDED_ALLOWED_CONNECTION_RATE`;
//!   - 2.2.2 and 2.2.3.2: parameters are sent as an `application/x-www-form-urlencoded` `POST`
//!     body; structured parameters as JSON in the field `input_data` with `input_format=json`;
//!   - 2.2.4.1 and 2.2.4.2: authentication by the form fields `username` and `password`, which
//!     "must not be passed inside `input_data`"; `output_content_type` sets the content type of
//!     the answer; the default output format is JSON;
//!   - 2.3.2: every answer has `result` (`success` or `error`); an error has `error_code` and
//!     `error_text`; functions that work on a list of domains have two levels of errors, one for
//!     the whole call and one in each entry of `answer.domains`;
//!   - 2.3.3: the common error codes (the table the classification below is built from) and the
//!     codes `ONLY_POST_ALLOWED` and `QUERY_PARAMS_DISALLOWED` ("pass parameters in form data");
//!   - 2.4.3: when the account has at least one SSL certificate loaded in its API settings, every
//!     request must present it, whatever the way of authentication;
//!   - 4.1: the function `nop` ("nothing, plus the login and ID of the authenticated user") at
//!     `{base}/nop`, with the answer `{"login", "user_id"}` and `PASSWORD_AUTH_FAILED` for wrong
//!     credentials;
//!   - 9.2 `zone/add_alias`: `subdomain` (`@` for the domain itself, `*` for every subdomain not
//!     named in other records) and `ipaddr`, the IPv4 address; 9.3 `zone/add_aaaa`: the same
//!     fields with an IPv6 address; neither has a TTL parameter;
//!   - 9.1 `zone/nop`: whether the zone of a domain can be managed; the answer is `domains`
//!     with `result` per domain; "managing the zone is possible only if the domain uses the name
//!     servers ns1.reg.ru and ns2.reg.ru";
//!   - 9.9 `zone/add_txt`: `subdomain`, `text` ("only alphanumeric characters of the ASCII
//!     set"), the errors `TEXT_NOT_FOUND`, `TEXT_TOOLONG`, `TEXT_CONTAINS_INVALID_CHARACTERS`;
//!     there is no TTL parameter;
//!   - 9.11 `zone/get_resource_records`: `domains[].rrs[]` with `subname` (`@` for the domain
//!     itself, `*` for all other subdomains, or the name of the subdomain), `rectype`, `content`
//!     ("IP address for A, IPv6 address for AAAA, and others"), `prio` and `state` ("A: active;
//!     obsolete, present only for compatibility"); the zone's `soa` is an object of its own, not
//!     a record;
//!   - 9.18 `zone/remove_record`: `subdomain` and `record_type` required, `priority` optional
//!     ("default 0; not applicable to the removal of an A record and similar records"), `content`
//!     optional, "when it is absent, all records that satisfy the other parameters are marked for
//!     deletion";
//!   - 9.19 `zone/clear` deletes every record of a zone and is never called.
//! - lego `providers/dns/regru/internal/client.go` and `types.go` at commit
//!   `eb1e2d6c7ad1b298e399741eb48beb415b7e1fe5` (2026-12-06, the last that changed
//!   `providers/dns/regru/` when it was read); every lego line number in this client, here and in
//!   `config.rs`, `records.rs` and `txt.rs`, is of that commit: the request bodies of
//!   `add_txt` and `remove_record` (`domains: [{dname}]`, `subdomain`, `text` or `content`,
//!   `record_type: "TXT"`, `output_content_type: "plain"`; client.go lines 41 to 74 and types.go
//!   lines 57 to 72), the form fields `username`, `password`, `input_data` and
//!   `input_format=json` (client.go lines 84 to 88), and the check of both levels of errors
//!   (types.go lines 22 to 36).
//! - Observed against the live API of reg.ru on 2026-12-06 (the live tests of `tests/regru.rs`
//!   and a probe of plain calls, each call logged with its whole answer). The observations are
//!   recorded next to the code they decide; in short:
//!   - an error of a zone function about its parameters comes in the domain's entry of
//!     `answer.domains`, with `result: "success"` at the top level: `IP_INVALID`,
//!     `TEXT_CONTAINS_INVALID_CHARACTERS`, `RR_NOT_FOUND`, `DOMAIN_NOT_FOUND` and
//!     `INVALID_DOMAIN_NAME_FORMAT` were all seen there, each with HTTP status 200;
//!   - the add functions of CNAME, MX, NS, SRV and CAA, their parameters and the listing form
//!     of each type (`records.rs` has the table);
//!   - `zone/remove_record` matches the content exactly and, for MX, NS and SRV, needs the
//!     listed `prio` as `priority` ([`Api::remove_record`]);
//!   - the rate limit ([`classify`]).
//!
//! Endpoints used, all below the `base_url`, all `POST`:
//!
//! | Call                  | Path                         | Idempotent |
//! | --------------------- | ---------------------------- | ---------- |
//! | credentials           | `/nop`                       | yes        |
//! | zone check            | `/zone/nop`                  | yes        |
//! | read records          | `/zone/get_resource_records` | yes        |
//! | add an A record       | `/zone/add_alias`            | no         |
//! | add an AAAA record    | `/zone/add_aaaa`             | no         |
//! | add a TXT record      | `/zone/add_txt`              | no         |
//! | add a CNAME record    | `/zone/add_cname`            | no         |
//! | add an MX record      | `/zone/add_mx`               | no         |
//! | add an NS record      | `/zone/add_ns`               | no         |
//! | add an SRV record     | `/zone/add_srv`              | no         |
//! | add a CAA record      | `/zone/add_caa`              | no         |
//! | remove by content     | `/zone/remove_record`        | no         |
//! | change the SOA times  | `/zone/update_soa`           | no         |
//!
//! HTTP status. The documentation shows every answer, errors included, as a JSON object and
//! states no status for any of them; lego treats any non-2xx status as an error and reads both
//! levels of the JSON envelope on a 2xx. The client does the same: the shared status mapping of
//! the transport applies (401, 403, 429, 5xx), another 4xx is `Error::Rejected`, and the
//! envelope is read on every 2xx answer. Observed against the live API of reg.ru on 2026-12-06
//! (live tests and probe): every error seen, the rate refusal and a refused address among them,
//! came with status 200 and the code in the body.
//!
//! The listing is the whole zone in one answer, bounded by the transport's 4 MiB cap alone
//! (design section 5.4): a zone whose records do not fit fails with `Error::Protocol`, it is
//! never read in part.

use std::fmt;

use reqwest::Method;
use secrecy::{ExposeSecret as _, SecretString};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::error::{Error, ErrorKind};
use crate::http::{Endpoint, Http, Request, Response};
use crate::name::DomainName;
use crate::redact::Detail;

/// The record type names as the API spells them.
// Source: the documentation, 9.11 (`rectype`: "A, AAAA, CNAME, MX, NS and others") and 9.18
// (`record_type` "A" in the request example); lego types.go (`record_type: "TXT"`).
pub(super) const TXT: &str = "TXT";
pub(super) const A: &str = "A";
pub(super) const AAAA: &str = "AAAA";
// Observed against the live API of reg.ru on 2026-12-06 (probe: one record of each type added,
// then `zone/get_resource_records`): the listing spells these types `CNAME`, `MX`, `NS`, `SRV`
// and `CAA` in `rectype`, and `zone/remove_record` takes the same names in `record_type`.
pub(super) const CNAME: &str = "CNAME";
pub(super) const MX: &str = "MX";
pub(super) const NS: &str = "NS";
pub(super) const SRV: &str = "SRV";
pub(super) const CAA: &str = "CAA";
// Observed on the same day (a second probe): `HTTPS` in `rectype`. The client only reads it.
pub(super) const HTTPS: &str = "HTTPS";

/// `output_content_type` of every call: the form lego sends, which makes the answer plain
/// `text/plain` JSON.
// Source: the documentation, 2.2.4.2 (`output_content_type`: "for text/plain it is enough to say
// plain"); lego types.go lines 57 to 72.
const OUTPUT_CONTENT_TYPE: &str = "plain";

/// The API functions the client calls.
#[derive(Clone, Copy, Debug)]
enum Function {
    /// `nop`.
    Nop,
    /// `zone/nop`.
    ZoneNop,
    /// `zone/get_resource_records`.
    GetResourceRecords,
    /// `zone/add_alias`.
    AddAlias,
    /// `zone/add_aaaa`.
    AddAaaa,
    /// `zone/add_txt`.
    AddTxt,
    /// `zone/add_cname`.
    AddCname,
    /// `zone/add_mx`.
    AddMx,
    /// `zone/add_ns`.
    AddNs,
    /// `zone/add_srv`.
    AddSrv,
    /// `zone/add_caa`.
    AddCaa,
    /// `zone/remove_record`.
    RemoveRecord,
    /// `zone/update_soa`.
    UpdateSoa,
}

impl Function {
    /// The path below the base URL.
    fn path(self) -> &'static str {
        match self {
            Function::Nop => "/nop",
            Function::ZoneNop => "/zone/nop",
            Function::GetResourceRecords => "/zone/get_resource_records",
            Function::AddAlias => "/zone/add_alias",
            Function::AddAaaa => "/zone/add_aaaa",
            Function::AddTxt => "/zone/add_txt",
            Function::AddCname => "/zone/add_cname",
            Function::AddMx => "/zone/add_mx",
            Function::AddNs => "/zone/add_ns",
            Function::AddSrv => "/zone/add_srv",
            Function::AddCaa => "/zone/add_caa",
            Function::RemoveRecord => "/zone/remove_record",
            Function::UpdateSoa => "/zone/update_soa",
        }
    }

    /// True for the functions that change nothing. They are safe to repeat; the writes are
    /// sent once (design section 5.3).
    fn reads(self) -> bool {
        matches!(
            self,
            Function::Nop | Function::ZoneNop | Function::GetResourceRecords
        )
    }
}

/// One entry of `domains` in a request.
#[derive(Serialize)]
struct DomainRef<'a> {
    dname: &'a str,
}

/// The `input_data` of a zone call: the one domain and the parameters of the function.
// Source: the documentation, 9.1, 9.2, 9.3, 9.9, 9.11 and 9.18 (request examples); lego types.go
// lines 57 to 72. The parameters of the add functions of CNAME, MX, NS, SRV and CAA
// (`canonical_name`, `mail_server`, `dns_server`, `record_number`, `service`, `target`, `port`,
// `weight`, `flags`, `tag`, `value`, and `priority` as a JSON number): observed against the live
// API of reg.ru on 2026-12-06 (probe); each `Api::add_*` function says what was sent and stored.
#[derive(Serialize)]
struct Input<'a> {
    domains: [DomainRef<'a>; 1],
    #[serde(skip_serializing_if = "Option::is_none")]
    subdomain: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    ipaddr: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    text: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    canonical_name: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    mail_server: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    dns_server: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    record_number: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    service: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    priority: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    weight: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    target: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    port: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    flags: Option<u8>,
    #[serde(skip_serializing_if = "Option::is_none")]
    tag: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    value: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    content: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    record_type: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    ttl: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    minimum_ttl: Option<&'a str>,
    output_content_type: &'static str,
}

impl<'a> Input<'a> {
    fn new(zone: &'a DomainName) -> Input<'a> {
        Input {
            domains: [DomainRef {
                dname: zone.without_dot(),
            }],
            subdomain: None,
            ipaddr: None,
            text: None,
            canonical_name: None,
            mail_server: None,
            dns_server: None,
            record_number: None,
            service: None,
            priority: None,
            weight: None,
            target: None,
            port: None,
            flags: None,
            tag: None,
            value: None,
            content: None,
            record_type: None,
            ttl: None,
            minimum_ttl: None,
            output_content_type: OUTPUT_CONTENT_TYPE,
        }
    }
}

/// The envelope of every answer.
// Source: the documentation, 2.3.2.
#[derive(Deserialize)]
struct Envelope {
    result: String,
    #[serde(default)]
    error_code: Option<String>,
    #[serde(default)]
    error_text: Option<String>,
    #[serde(default)]
    answer: Option<AnswerBody>,
}

#[derive(Deserialize)]
struct AnswerBody {
    #[serde(default)]
    domains: Option<Vec<DomainEntry>>,
}

/// One domain's part of an answer.
// Source: the documentation, 2.3.2 (per-domain `result`, `error_code`, `error_text`) and 9.11
// (`rrs`).
#[derive(Deserialize)]
struct DomainEntry {
    #[serde(default)]
    dname: Option<String>,
    #[serde(default)]
    result: Option<String>,
    #[serde(default)]
    error_code: Option<String>,
    #[serde(default)]
    error_text: Option<String>,
    #[serde(default)]
    rrs: Option<Vec<Rr>>,
    #[serde(default)]
    soa: Option<SoaTimes>,
}

/// The zone's `soa` object of `zone/get_resource_records`: the two times `zone/update_soa`
/// changes, each as the API spells it (`1d`, `3h`); `None` for a member that is absent or not a
/// string.
// Source: the documentation, 9.11 (the zone's `soa` is an object of its own, not a record).
// Observed against the live API of reg.ru on 2026-12-06 (probe): `"soa": {"minimum_ttl": "3h",
// "ttl": "1d"}` next to `rrs` in the domain's entry. The Go SDK `daloman/regru-api-go`
// (`zonecontrol.go`) reads the object as a map of strings.
#[derive(Clone, Debug, Default, Deserialize, PartialEq, Eq)]
pub(super) struct SoaTimes {
    /// `ttl`: the TTL of the whole zone.
    #[serde(default, deserialize_with = "text")]
    pub(super) ttl: Option<String>,
    /// `minimum_ttl`: the TTL of negative answers.
    #[serde(default, deserialize_with = "text")]
    pub(super) minimum_ttl: Option<String>,
}

/// A string member; anything else is `None`, so that an unexpected spelling of one time does
/// not make the whole listing unreadable.
fn text<'de, D>(deserializer: D) -> Result<Option<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Ok(match Option::<Value>::deserialize(deserializer)? {
        Some(Value::String(text)) => Some(text),
        _ => None,
    })
}

/// One resource record of a zone as `zone/get_resource_records` returns it; other fields are
/// ignored.
// Source: the documentation, 9.11 (`subname`, `rectype`, `content`, `prio`).
// Observed against the live API of reg.ru on 2026-12-06 (probe and live tests): every record is
// listed as `{"content": …, "prio": <number>, "rectype": …, "state": "A", "subname": …}`, an SRV
// record with `port` and `weight` (numbers) besides. `prio` is 0 for A, AAAA, TXT, CNAME and CAA
// records, the preference of an MX record, the priority of an SRV record and the record number
// of an NS record (the zone's own NS records at `@` are listed too, with 0 and 1). `state` was
// `A` for every record. A `subname` sent in upper case was listed in lower case.
#[derive(Debug, Deserialize)]
pub(super) struct Rr {
    /// The owner name relative to the domain: `@` for the domain itself.
    #[serde(default)]
    pub(super) subname: Option<String>,
    /// The record type.
    #[serde(default)]
    pub(super) rectype: Option<String>,
    /// The content.
    #[serde(default)]
    pub(super) content: Option<String>,
    /// The priority; `None` when the field is absent or not a number that fits.
    #[serde(default, deserialize_with = "number")]
    pub(super) prio: Option<u32>,
}

/// Reads `prio`: a JSON number, as observed, `null`, as observed for AAAA records on 2026-12-07
/// (probes `addr` and `ttl2`), or a string of digits. The string form was not observed; it is read so that another spelling of the same number does not make a whole
/// listing unreadable. Anything else is `None`, and a record whose removal needs the number is
/// then refused before any write (`records.rs`).
fn number<'de, D>(deserializer: D) -> Result<Option<u32>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Spelled {
        Number(u64),
        Text(String),
        Other(serde::de::IgnoredAny),
    }
    Ok(match Option::<Spelled>::deserialize(deserializer)? {
        Some(Spelled::Number(n)) => u32::try_from(n).ok(),
        Some(Spelled::Text(text)) => text.trim().parse().ok(),
        Some(Spelled::Other(_)) | None => None,
    })
}

/// Whether a removal's `content` might be taken by the API as no content at all: it is empty
/// once white space and double quotes are left out.
///
/// Without a content `zone/remove_record` removes every record of the type at the name
/// (documentation 9.18; observed on 2026-12-06 for TXT, A, CNAME and CAA records). Whether the
/// API trims white space before it looks at the field is not documented. For double quotes:
/// observed against the live API of reg.ru on 2026-12-06 (probe), `zone/add_txt` stores a text
/// sent between double quotes without them. Observed on 2026-12-07 (probe `remove`): a removal
/// with the `content` `""` removed both TXT records of the name, as one without a content does,
/// and one with `" "` removed nothing (`RR_NOT_FOUND`). The listing was never seen to state a
/// blank content; the check is local, asks nothing of the API and costs nothing.
pub(super) fn blank_content(content: &str) -> bool {
    content.chars().all(|c| c.is_whitespace() || c == '"')
}

/// What `zone/remove_record` answered.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Removal {
    /// `success`: the API found records to remove.
    Removed,
    /// `RR_NOT_FOUND`: nothing matched the request.
    NotFound,
}

/// The error code of a removal that matched nothing.
// Observed against the live API of reg.ru on 2026-12-06 (probe): `zone/remove_record` for a name
// and content nothing holds answered, in the domain's entry, `"error_code":"RR_NOT_FOUND"` with
// the `error_text` `<service id>|<subdomain>|<type>||<content>`; the same for an MX, NS or SRV
// record named without its priority.
const RR_NOT_FOUND: &str = "RR_NOT_FOUND";

/// What an error code of the documentation's table means for the client.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Class {
    Auth,
    Forbidden,
    RateLimited,
    Transient,
    InvalidInput,
    NotFound,
    Rejected,
}

/// The class of an error code.
///
/// Source: the documentation, 2.3.3 ("Общие коды ошибок"), the tables of authorization errors,
/// identification errors, availability errors and other errors, and 9.9 for the `TEXT_*` codes.
/// Codes the table does not list are `Rejected`.
///
/// Observed against the live API of reg.ru on 2026-12-08 (probe `login`, one `nop` each): a
/// wrong password for the account's user name is `USER_AUTHENTICATION_FAILED` ("Login or password
/// is incorrect."), `Auth`; a user name that does not exist is `ACCESS_DENIED_FROM_IP`,
/// `Forbidden` (the API answers it like an address outside the account's list).
///
/// Observed against the live API of reg.ru on 2026-12-06 (live tests and probe), each with HTTP
/// status 200:
///
/// - `ACCESS_DENIED_FROM_IP` ("Access to API from this IP denied") for every call from an address
///   outside the account's list of allowed addresses, `nop` included: `Forbidden`;
/// - `TEXT_CONTAINS_INVALID_CHARACTERS` ("Text contains invalid characters") for a `text` with
///   non-ASCII letters: `InvalidInput`;
/// - `IP_INVALID` ("Invalid IP address") for an `ipaddr` that is not an address: `InvalidInput`.
///   The client sends only canonical addresses, so the code is not expected;
/// - `RR_NOT_FOUND` for a removal that matches nothing. Only `zone/remove_record` answers it and
///   [`Api::remove_record`] reads it before this function is asked; from any other call it would
///   be `Rejected`;
/// - `DOMAIN_NOT_FOUND` (`Domain <name> not found or not owned by You`) for a valid name under
///   `.ru` that the account does not hold, and (2026-12-07, probe `zone`) under `.com`, from
///   `zone/nop` and `zone/get_resource_records` alike;
/// - `INVALID_DOMAIN_NAME_FORMAT` (`<name> is invalid or unsupported zone`) for a name with a
///   space, for a name with an empty label, and for a well-formed name under a top-level domain
///   the registrar does not serve (`.invalid`), from `zone/get_resource_records` and, for the
///   last, from `zone/nop` as well.
///
/// The rate limit. The documentation states 1200 requests an hour for a client and for an IP
/// address (1.2). Observed on the same day: after 12 requests within about 25 seconds (four test
/// processes one after another, each spacing its own requests 1 s apart) every call, `nop`
/// included, was answered `IP_EXCEEDED_ALLOWED_CONNECTION_RATE` ("IP exceeded allowed connection
/// rate", at the top level of the answer, status 200, no `Retry-After` or other header that
/// states a wait), and kept being answered so for at least 14 minutes while one request a minute
/// was sent; after about an hour without requests a call succeeded. Afterwards 26 requests 3 s
/// apart, and later about 45 requests 3.2 s apart, met no refusal. So the service enforces a
/// limit over a short window that the documentation does not state, and requests sent during a
/// refusal appear to prolong it. The client therefore never repeats a call answered with either
/// code: the answer arrives with status 200, which the transport does not retry, and it ends
/// the operation with `Error::RateLimited` without a wait (the API states none).
/// `ACCOUNT_EXCEEDED_ALLOWED_CONNECTION_RATE` was not observed. On 2026-12-07 (probe `rate`, a
/// rested account) 300 calls of `nop` one after another without pauses, in 72 s, were all
/// accepted: the short-window limit seen the day before is not one on the rate of `nop` alone,
/// or was not reached, and what triggers it is not known. A second run on the same day (probes
/// `rate2` and `rate`) met no refusal either: 12 zone reads 2.5 s apart in 35 s, then 300 `nop`
/// calls in 35 s. The client keeps its pacing: the refusal of 2026-12-06 is the only one seen,
/// and it lasted over a quarter of an hour. On 2026-12-08 (probe `rate3`) 40 `zone/add_txt`
/// calls one after another without pauses, in 26 s, met no refusal either.
fn classify(code: &str) -> Class {
    match code {
        "NO_USERNAME"
        | "NO_AUTH"
        | "PASSWORD_AUTH_FAILED"
        | "USER_AUTHENTICATION_FAILED"
        | "MORE_THAN_ONE_ACCOUNT_WITH_THE_SAME_EMAIL" => Class::Auth,
        // The account or the IP address is blocked, or the domain is protected against API
        // operations: the credentials are right and the operation is refused.
        "ACCESS_DENIED" | "ACCESS_DENIED_FROM_IP" | "ACCOUNT_BLOCKED" | "DOMAIN_PROTECTION" => {
            Class::Forbidden
        }
        // Source: the documentation, 1.2.
        "IP_EXCEEDED_ALLOWED_CONNECTION_RATE" | "ACCOUNT_EXCEEDED_ALLOWED_CONNECTION_RATE" => {
            Class::RateLimited
        }
        // "Reg.API is temporarily unavailable"; an internal error leaves the outcome of a
        // write unknown.
        "SERVICE_UNAVAILABLE" | "INTERNAL_ERROR" => Class::Transient,
        "TEXT_NOT_FOUND" | "TEXT_TOOLONG" | "TEXT_CONTAINS_INVALID_CHARACTERS" | "IP_INVALID" => {
            Class::InvalidInput
        }
        // DOMAIN_NOT_FOUND and the SERVICE_* codes name a zone the account does not have.
        // INVALID_DOMAIN_NAME_FORMAT is classed with them: decided by the maintainer on
        // 2026-12-06 (design section 13.4, item 24). The documentation lists the code without
        // saying when it is returned; observed on that day (see above), it comes for a malformed
        // name and for a zone under a top-level domain the registrar does not serve. The crate
        // validates names before any request, so a malformed name does not reach the API, and a
        // zone under an unsupported top-level domain is a zone the account does not have.
        "DOMAIN_NOT_FOUND"
        | "SERVICE_NOT_FOUND"
        | "SERVICE_ID_NOT_FOUND"
        | "INVALID_DOMAIN_NAME_FORMAT" => Class::NotFound,
        _ => Class::Rejected,
    }
}

/// Whether `code` says that the call was refused and changed nothing: every code but those of an
/// outcome the API itself does not know (`Class::Transient`: `SERVICE_UNAVAILABLE`,
/// `INTERNAL_ERROR`).
// Observed against the live API of reg.ru on 2026-12-06 and 2026-12-07 (live tests and probes):
// every add answered with an error code in the domain's entry (`IP_INVALID`,
// `TEXT_CONTAINS_INVALID_CHARACTERS`, `TEXT_TOOLONG`, `NO_PARAM`, `MAILHOST_INVALID`,
// `TARGET_INVALID`, `SERVICE_INVALID`, `INVALID_ZONE_RECORD_TYPE`) left no record in the listing
// that followed, and a removal answered `RR_NOT_FOUND` removed nothing.
fn certain_refusal(code: &str) -> bool {
    !matches!(classify(code), Class::Transient)
}

/// The client's handle on the API: the transport, the endpoint and the credentials that go into
/// every request body.
pub(super) struct Api {
    http: Http,
    base: Endpoint,
    username: String,
    password: SecretString,
}

impl fmt::Debug for Api {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Api")
            .field("base", &self.base)
            .finish_non_exhaustive()
    }
}

impl Api {
    /// The API at `base`. `http` already knows every secret; the credentials are kept to be put
    /// into each request's form body.
    pub(super) fn new(http: Http, base: Endpoint, username: String, password: SecretString) -> Api {
        Api {
            http,
            base,
            username,
            password,
        }
    }

    /// `nop`: authenticates and does nothing else, so a success proves that the credentials, and
    /// the client certificate if the account requires one, are accepted now.
    pub(super) async fn nop(&self) -> Result<(), Error> {
        self.send(Function::Nop, None).await.map(drop)
    }

    /// `zone/nop`: whether the zone of `zone` can be managed. `Error::ZoneNotFound` when the
    /// domain is not found or not the user's; `Error::Rejected` with the provider's reason when
    /// its zone cannot be managed (for example, other name servers).
    pub(super) async fn zone_nop(&self, zone: &DomainName) -> Result<(), Error> {
        self.zone_call(Function::ZoneNop, zone, &Input::new(zone))
            .await
            .map(drop)
    }

    /// Every resource record of the zone, of every type, in one answer.
    pub(super) async fn records(&self, zone: &DomainName) -> Result<Vec<Rr>, Error> {
        let entry = self
            .zone_call(Function::GetResourceRecords, zone, &Input::new(zone))
            .await?;
        // A success without the list is an answer the client cannot read, never an empty zone.
        let rrs = entry
            .rrs
            .ok_or_else(|| protocol("the provider's answer lacks the records of the zone"))?;
        if rrs
            .iter()
            .any(|rr| rr.subname.is_none() || rr.rectype.is_none())
        {
            return Err(protocol(
                "a record in the provider's answer lacks its name or its type",
            ));
        }
        Ok(rrs)
    }

    /// The zone's `soa` object (see [`SoaTimes`]), from the same call that lists its records.
    /// A success without the object is `Error::Protocol`.
    pub(super) async fn soa(&self, zone: &DomainName) -> Result<SoaTimes, Error> {
        let entry = self
            .zone_call(Function::GetResourceRecords, zone, &Input::new(zone))
            .await?;
        entry
            .soa
            .ok_or_else(|| protocol("the provider's answer lacks the SOA times of the zone"))
    }

    /// `zone/update_soa` with both times, each as the API spells it. Sent once.
    // Source: the reg.ru API 2 documentation, `zone/update_soa`
    // (<https://www.reg.com/support/help/api2#zone_update_soa>), as the Perl SDK Regru-API 0.044
    // mirrors it (`lib/Regru/API/Zone.pm`, `=head2 update_soa`): "Changes a cache settings for
    // the SOA (start of authority) resource record", the parameters `ttl => '2h', # for the
    // entire zone` and `minimum_ttl => '1h', # for the NXDOMAIN answers` next to `domains`.
    // Observed against the live API of reg.ru on 2026-12-08 (probe `soa`): `ttl` `1h` was
    // accepted, and both name servers then served every record of the zone, and the SOA, with
    // 3600; `1d` set it back. Observed on 2026-12-09 (a probe of plain calls): `minimum_ttl`
    // without `ttl` is refused in the domain's entry, `NO_PARAM` with `error_params`
    // `{"ttl": null}`, inside a top-level `result` `success`; with both, `success`. So both are
    // always sent. The answer is read as every zone function's (2.3.2), the domain's entry
    // included; a `success` does not prove the change (`soa.rs`, "The write").
    pub(super) async fn update_soa(
        &self,
        zone: &DomainName,
        ttl: &str,
        minimum_ttl: &str,
    ) -> Result<(), Error> {
        let mut input = Input::new(zone);
        input.ttl = Some(ttl);
        input.minimum_ttl = Some(minimum_ttl);
        self.zone_call(Function::UpdateSoa, zone, &input)
            .await
            .map(drop)
    }

    /// Adds a TXT record with `text` at `sub` ("@" for the zone itself). Sent once.
    ///
    /// A `success` does not prove that the record exists: the API answers `success` and stores
    /// nothing for a text the name already holds and for one that differs from a held text only
    /// in the case of letters (observed, see `txt.rs`). The callers read the zone after the add.
    pub(super) async fn add_txt(
        &self,
        zone: &DomainName,
        sub: &str,
        text: &str,
    ) -> Result<(), Error> {
        let mut input = Input::new(zone);
        input.subdomain = Some(sub);
        input.text = Some(text);
        self.zone_call(Function::AddTxt, zone, &input)
            .await
            .map(drop)
    }

    /// Adds an A record (`zone/add_alias`) or an AAAA record (`zone/add_aaaa`) with the address
    /// `ipaddr` at `sub` ("@" for the zone itself). Sent once: neither the documentation nor an
    /// observation says what a repeated add of an address does.
    pub(super) async fn add_address(
        &self,
        zone: &DomainName,
        sub: &str,
        record_type: &str,
        ipaddr: &str,
    ) -> Result<(), Error> {
        let function = match record_type {
            A => Function::AddAlias,
            AAAA => Function::AddAaaa,
            _ => {
                return Err(Error::InvalidInput {
                    detail: Detail::constant("the record type has no address function"),
                    code: None,
                    maybe_applied: false,
                });
            }
        };
        let mut input = Input::new(zone);
        input.subdomain = Some(sub);
        input.ipaddr = Some(ipaddr);
        self.zone_call(function, zone, &input).await.map(drop)
    }

    /// Adds a CNAME record with the target `canonical_name` at `sub`. Sent once.
    // Observed against the live API of reg.ru on 2026-12-06 (probe): `zone/add_cname` with
    // `subdomain` and `canonical_name` `target.example.net.` was accepted and listed with the
    // `content` `target.example.net.`; the same target sent without the trailing dot was stored
    // with it, so a name is absolute either way. The client sends the trailing dot.
    pub(super) async fn add_cname(
        &self,
        zone: &DomainName,
        sub: &str,
        canonical_name: &str,
    ) -> Result<(), Error> {
        let mut input = Input::new(zone);
        input.subdomain = Some(sub);
        input.canonical_name = Some(canonical_name);
        self.zone_call(Function::AddCname, zone, &input)
            .await
            .map(drop)
    }

    /// Adds an MX record with the exchange `mail_server` and the preference `priority` at `sub`.
    /// Sent once.
    // Observed against the live API of reg.ru on 2026-12-06 (probe): `zone/add_mx` with
    // `subdomain`, `mail_server` `mx.example.net.` and `priority` 10 (a JSON number) was accepted
    // and listed with the `content` `mx.example.net.` and `prio` 10; both name servers served
    // `10 mx.example.net.`.
    pub(super) async fn add_mx(
        &self,
        zone: &DomainName,
        sub: &str,
        mail_server: &str,
        priority: u16,
    ) -> Result<(), Error> {
        let mut input = Input::new(zone);
        input.subdomain = Some(sub);
        input.mail_server = Some(mail_server);
        input.priority = Some(u32::from(priority));
        self.zone_call(Function::AddMx, zone, &input)
            .await
            .map(drop)
    }

    /// Adds an NS record with the name server `dns_server` at `sub`, as the record number
    /// `record_number`. Sent once.
    // Observed against the live API of reg.ru on 2026-12-06 (probe): `zone/add_ns` with
    // `subdomain`, `dns_server` `ns.example.net.` and `record_number` 1 was accepted and listed
    // with the `content` `ns.example.net.` and `prio` 1: the record number is what the listing
    // calls `prio`. Observed on 2026-12-07 (probe `ns`): the numbers 0, 2, 2 again and 5 were
    // accepted at one name and listed as sent, two records with one number included, and each
    // was removed with its content and its number as `priority`.
    pub(super) async fn add_ns(
        &self,
        zone: &DomainName,
        sub: &str,
        dns_server: &str,
        record_number: u32,
    ) -> Result<(), Error> {
        let mut input = Input::new(zone);
        input.subdomain = Some(sub);
        input.dns_server = Some(dns_server);
        input.record_number = Some(record_number);
        self.zone_call(Function::AddNs, zone, &input)
            .await
            .map(drop)
    }

    /// Adds an SRV record at `service`, the whole owner name relative to the zone. Sent once.
    // Observed against the live API of reg.ru on 2026-12-06 (probe): `zone/add_srv` with
    // `service` `_sip._tcp.<label>` (every label of the owner name below the zone; the function
    // has no `subdomain`), `priority` 10, `weight` 20, `target` `sip.example.net.` and `port`
    // 5060 was accepted and listed at the `subname` `_sip._tcp.<label>` with the `content`
    // `20 5060 sip.example.net.` and `prio` 10; both name servers served
    // `10 20 5060 sip.example.net.`. Not observed: an owner name that does not start with a
    // service and a protocol label.
    pub(super) async fn add_srv(
        &self,
        zone: &DomainName,
        service: &str,
        priority: u16,
        weight: u16,
        port: u16,
        target: &str,
    ) -> Result<(), Error> {
        let mut input = Input::new(zone);
        input.service = Some(service);
        input.priority = Some(u32::from(priority));
        input.weight = Some(weight);
        input.target = Some(target);
        input.port = Some(port);
        self.zone_call(Function::AddSrv, zone, &input)
            .await
            .map(drop)
    }

    /// Adds a CAA record with `flags`, `tag` and `value` at `sub`. Sent once.
    // Observed against the live API of reg.ru on 2026-12-06 (probe): `zone/add_caa` with
    // `subdomain`, `flags` 0 (a JSON number), `tag` `issue` and `value` `letsencrypt.org` was
    // accepted and listed with the `content` `0 issue "letsencrypt.org"`, which both name servers
    // served. Observed through the client on 2026-12-07 (`live_regru_assumptions`): the tags
    // `issuewild` and `iodef`, the flags 128, and a value with a space and a `;`, each stored and
    // served as sent. Not observed: other tags, other flags, and a value with a quote or a
    // backslash (the client does not send those two).
    pub(super) async fn add_caa(
        &self,
        zone: &DomainName,
        sub: &str,
        flags: u8,
        tag: &str,
        value: &str,
    ) -> Result<(), Error> {
        let mut input = Input::new(zone);
        input.subdomain = Some(sub);
        input.flags = Some(flags);
        input.tag = Some(tag);
        input.value = Some(value);
        self.zone_call(Function::AddCaa, zone, &input)
            .await
            .map(drop)
    }

    /// Removes the records of type `record_type` at `sub` whose content is `content` and, when
    /// `priority` is given, whose listed `prio` is that number. Sent once. `Removal::NotFound`
    /// when the API found nothing to remove; the callers read the zone after either answer.
    ///
    /// A `content` that is blank ([`blank_content`]: nothing but white space and double quotes) is
    /// refused before the request is sent: with no content the function removes every record of
    /// the type at the name (documentation 9.18), which is never what this client means. The
    /// layers above only ever pass the content of a record as the listing returned it; the check
    /// guards the request itself.
    // Source: the documentation, 9.18 (`priority`: "default 0; not applicable to the removal of
    // an A record and similar records").
    // Observed against the live API of reg.ru on 2026-12-06 (probe and its cleanup run):
    // - with `record_type` `TXT` and the `content` `zwprobeab`, the record with that content was
    //   removed and the record `zwprobeabcd` at the same name stayed: a content that is the
    //   beginning of another's does not match it. Whether the comparison ignores the case of
    //   letters could not be observed, because the API never stored two texts that differ only
    //   in case at one name (`txt.rs`);
    // - A, AAAA and TXT records were removed by `subdomain`, `record_type` and `content`, without
    //   `priority` (live tests). With `subdomain` and `record_type` alone, TXT, A, CNAME and CAA
    //   records were removed (the client never sends that form). A CNAME and a CAA record were
    //   removed by their listed `content` as well (`live_regru_assumptions`, through the client,
    //   which reads the zone afterwards);
    // - for an MX, an NS and an SRV record the removal was answered `RR_NOT_FOUND` with
    //   `subdomain` and `record_type` alone and with the listed `content` added, and removed the
    //   record once `priority` carried the listed `prio` as well (10, 1 and 10). That agrees with
    //   the documented default of 0: every record removed without `priority` was listed with
    //   `prio` 0.
    pub(super) async fn remove_record(
        &self,
        zone: &DomainName,
        sub: &str,
        record_type: &str,
        content: &str,
        priority: Option<u32>,
    ) -> Result<Removal, Error> {
        if blank_content(content) {
            return Err(Error::InvalidInput {
                detail: Detail::constant("a record is removed only by a non-empty content"),
                code: None,
                maybe_applied: false,
            });
        }
        let mut input = Input::new(zone);
        input.subdomain = Some(sub);
        input.content = Some(content);
        input.record_type = Some(record_type);
        input.priority = priority;
        let (entry, status) = self.zone_entry(Function::RemoveRecord, &input).await?;
        // Only an entry that is about the zone asked for and names this code is "nothing to
        // remove"; everything else goes the way of every call.
        let about_zone = matches!(
            entry.dname.as_deref().map(DomainName::parse),
            Some(Ok(stated)) if stated == *zone
        );
        if about_zone
            && entry.result.as_deref().is_some_and(|r| r != "success")
            && entry.error_code.as_deref() == Some(RR_NOT_FOUND)
        {
            return Ok(Removal::NotFound);
        }
        self.accept(zone, entry, status).map(|_| Removal::Removed)
    }

    /// A call that works on one domain: returns that domain's entry of the answer when its
    /// `result` is `success`, else the error of the code it names.
    async fn zone_call(
        &self,
        function: Function,
        zone: &DomainName,
        input: &Input<'_>,
    ) -> Result<DomainEntry, Error> {
        let (entry, status) = self.zone_entry(function, input).await?;
        self.accept(zone, entry, status)
    }

    /// The one entry of `answer.domains` of a call that works on one domain, whatever its
    /// `result`, and the HTTP status.
    async fn zone_entry(
        &self,
        function: Function,
        input: &Input<'_>,
    ) -> Result<(DomainEntry, u16), Error> {
        // The request runs as a call of its own, so that what the transport reports of it is
        // known here: the transport takes an answer with status 200 as a write that may have
        // been applied, and every answer of this API has that status. The report is passed on to
        // the operation's call unless the answer is a certain refusal (`refused`).
        let (sent, applied) = crate::applied::track(|| self.send(function, Some(input))).await;
        let refused = match &sent {
            Ok((envelope, _)) => envelope
                .answer
                .as_ref()
                .and_then(|answer| answer.domains.as_deref())
                .is_some_and(|domains| match domains {
                    [entry] => {
                        entry.result.as_deref().is_some_and(|r| r != "success")
                            && entry.error_code.as_deref().is_some_and(certain_refusal)
                    }
                    _ => false,
                }),
            Err(e) => e.kind() != ErrorKind::Transient && e.kind() != ErrorKind::Protocol,
        };
        if applied && !refused {
            crate::applied::note();
        }
        let (envelope, status) = sent?;
        let domains = envelope
            .answer
            .and_then(|answer| answer.domains)
            .ok_or_else(|| protocol("the provider's answer lists no domains"))?;
        // Exactly the one domain asked for: an answer for another domain, or for none, is not
        // an answer to this call (a missing entry must never read as success).
        let Ok([entry]) = <[DomainEntry; 1]>::try_from(domains) else {
            return Err(protocol(
                "the provider's answer does not hold exactly the domain asked for",
            ));
        };
        Ok((entry, status))
    }

    /// The entry of a domain when its `result` is `success` and it is about `zone`, else the
    /// error.
    fn accept(
        &self,
        zone: &DomainName,
        entry: DomainEntry,
        status: u16,
    ) -> Result<DomainEntry, Error> {
        match entry.result.as_deref() {
            Some("success") => {}
            Some(_) => {
                return Err(self.failure(
                    zone,
                    status,
                    entry.error_code.as_deref(),
                    entry.error_text.as_deref(),
                ));
            }
            None => {
                return Err(protocol(
                    "the provider's answer for the domain has no result",
                ));
            }
        }
        match entry.dname.as_deref().map(DomainName::parse) {
            Some(Ok(stated)) if stated == *zone => Ok(entry),
            _ => Err(protocol(
                "the provider answered about a domain other than the one asked for",
            )),
        }
    }

    /// One POST. Returns the envelope of a `success` and the HTTP status; a failure at the HTTP
    /// level or in the envelope is the error.
    async fn send(
        &self,
        function: Function,
        input: Option<&Input<'_>>,
    ) -> Result<(Envelope, u16), Error> {
        let url = self.base.url().path(function.path()).build()?;
        let data = match input {
            Some(input) => Some(
                serde_json::to_string(input).map_err(|_| Error::InvalidInput {
                    detail: Detail::constant("the request cannot be encoded"),
                    code: None,
                    maybe_applied: false,
                })?,
            ),
            None => None,
        };
        // The credentials are form fields of their own, never inside `input_data` (2.2.4.2).
        let mut pairs = vec![
            ("username", self.username.as_str()),
            ("password", self.password.expose_secret()),
        ];
        if let Some(data) = &data {
            pairs.push(("input_format", "json"));
            pairs.push(("input_data", data.as_str()));
        }
        let mut request = Request::new(Method::POST, url).form(&pairs);
        if function.reads() {
            request = request.idempotent().reads();
        }
        let response = self.http.send(&request).await?;
        if !response.is_success() {
            return Err(self.refusal(&response));
        }
        let status = response.status();
        let Ok(envelope) = serde_json::from_slice::<Envelope>(response.body()) else {
            return Err(self.unreadable(&response));
        };
        match envelope.result.as_str() {
            "success" => Ok((envelope, status)),
            // Documentation 2.3.2 shows the error answer with `result: "error"` and, for some
            // simple commands, with the reason in `result`; the code decides.
            _ if envelope.error_code.is_some() => Err(self.failure_in(
                status,
                envelope.error_code.as_deref(),
                envelope.error_text.as_deref(),
                None,
            )),
            _ => Err(self.unreadable(&response)),
        }
    }

    /// The error of an error code of a domain's entry.
    fn failure(
        &self,
        zone: &DomainName,
        status: u16,
        code: Option<&str>,
        text: Option<&str>,
    ) -> Error {
        self.failure_in(status, code, text, Some(zone))
    }

    /// The error of an error code. `zone` names the domain the call was about, for `NotFound`.
    fn failure_in(
        &self,
        status: u16,
        code: Option<&str>,
        text: Option<&str>,
        zone: Option<&DomainName>,
    ) -> Error {
        // `error_code` is the documented machine-readable code (the documentation, 2.3.2 and
        // its list of codes); the placeholder below is the client's and is never carried.
        let provider_code = || code.and_then(|code| self.http.scrubber().code(code));
        let code = code.unwrap_or("UNKNOWN");
        let detail = || {
            self.http
                .detail(&format!("{code}: {}", text.unwrap_or_default()))
        };
        match classify(code) {
            Class::Auth => Error::Auth {
                detail: detail(),
                maybe_applied: false,
            },
            Class::Forbidden => Error::Forbidden {
                detail: detail(),
                maybe_applied: false,
            },
            // The code says which of the two limits was reached: the IP address's or the
            // account's (`IP_EXCEEDED_ALLOWED_CONNECTION_RATE`,
            // `ACCOUNT_EXCEEDED_ALLOWED_CONNECTION_RATE`).
            Class::RateLimited => Error::RateLimited {
                retry_after: None,
                code: provider_code(),
                maybe_applied: false,
            },
            // Whether a change is among what failed is known where the operation returns: the
            // transport reported the request if it was one.
            Class::Transient => Error::Transient {
                detail: detail(),
                maybe_applied: false,
            },
            Class::InvalidInput => Error::InvalidInput {
                detail: detail(),
                code: provider_code(),
                maybe_applied: false,
            },
            Class::NotFound => match zone {
                Some(zone) => Error::zone_not_found(zone.clone()),
                None => Error::Rejected {
                    reason: None,
                    status: Some(status),
                    detail: detail(),
                    code: provider_code(),
                    maybe_applied: false,
                },
            },
            Class::Rejected => Error::Rejected {
                reason: None,
                status: Some(status),
                detail: detail(),
                code: provider_code(),
                maybe_applied: false,
            },
        }
    }

    /// An answer that is not the documented envelope, as a protocol error with the scrubbed
    /// start of the body.
    fn unreadable(&self, response: &Response) -> Error {
        Error::Protocol {
            detail: self.http.detail(&format!(
                "status {}: {}",
                response.status(),
                self.http.body_detail(response)
            )),
            maybe_applied: false,
        }
    }

    /// An HTTP status the client does not expect. 401, 403, 429 and 5xx were mapped by the
    /// transport already; another 4xx is the provider refusing the request.
    fn refusal(&self, response: &Response) -> Error {
        match response.status() {
            400..=499 => self.http.reject(response),
            _ => self.unreadable(response),
        }
    }
}

fn protocol(text: &'static str) -> Error {
    Error::Protocol {
        detail: Detail::constant(text),
        maybe_applied: false,
    }
}

/// The provider's error message: `error_code` and `error_text` of the documented error answer.
// Source: the documentation, 2.3.2.
pub(super) fn error_message(body: &str) -> Option<String> {
    #[derive(Deserialize)]
    struct ErrorBody {
        #[serde(default)]
        error_code: Option<String>,
        #[serde(default)]
        error_text: Option<String>,
    }
    let body: ErrorBody = serde_json::from_str(body).ok()?;
    match (
        body.error_code.filter(|c| !c.is_empty()),
        body.error_text.filter(|t| !t.is_empty()),
    ) {
        (Some(code), Some(text)) => Some(format!("{code}: {text}")),
        (Some(code), None) => Some(code),
        (None, Some(text)) => Some(text),
        (None, None) => None,
    }
}

#[cfg(test)]
mod tests {
    use secrecy::SecretString;

    use super::{Api, Class, classify, error_message};
    use crate::error::ErrorKind;
    use crate::http::testing;
    use crate::http::{Endpoint, Http};
    use crate::id::ProviderId;
    use crate::name::DomainName;

    /// With no `content` the API removes every record of the type at the name (documentation
    /// 9.18), so an empty content is refused before a request is made. Nothing listens at the
    /// address: a request would be `Transient`, not `InvalidInput`.
    #[tokio::test]
    async fn an_empty_content_is_never_sent() {
        let ctx = testing::context(testing::options());
        let base = Endpoint::parse("base_url", "http://127.0.0.1:9/api/regru2", &ctx).unwrap();
        let http = Http::builder(&ctx, ProviderId::Regru)
            .endpoint(&base)
            .build()
            .unwrap();
        let api = Api::new(
            http,
            base,
            "u".to_owned(),
            SecretString::from("p".to_owned()),
        );
        let zone = DomainName::parse("example.org").unwrap();
        for content in [
            "",
            " ",
            "\t",
            "\n",
            " \r\n ",
            "\"\"",
            "\"",
            "\" \"",
            " \"\" \"\" ",
        ] {
            for rtype in [
                super::TXT,
                super::A,
                super::AAAA,
                super::CNAME,
                super::MX,
                super::NS,
                super::SRV,
                super::CAA,
            ] {
                let e = api
                    .remove_record(&zone, "x", rtype, content, None)
                    .await
                    .unwrap_err();
                assert_eq!(e.kind(), ErrorKind::InvalidInput, "{content:?}: {e:?}");
            }
        }
    }

    /// `prio` as the API was observed to send it, a number, and the spellings the reader
    /// tolerates.
    #[test]
    fn prio_is_read_as_a_number() {
        for (json, expected) in [
            (r#"{"prio":10}"#, Some(10)),
            (r#"{"prio":0}"#, Some(0)),
            (r#"{"prio":"7"}"#, Some(7)),
            (r#"{"prio":null}"#, None),
            (r#"{}"#, None),
            (r#"{"prio":"x"}"#, None),
            (r#"{"prio":-1}"#, None),
            (r#"{"prio":1.5}"#, None),
            (r#"{"prio":[1]}"#, None),
            (r#"{"prio":99999999999}"#, None),
        ] {
            let rr: super::Rr = serde_json::from_str(json).unwrap();
            assert_eq!(rr.prio, expected, "{json}");
        }
    }

    #[test]
    fn error_messages_join_code_and_text() {
        for (body, expected) in [
            (
                r#"{"result":"error","error_code":"PASSWORD_AUTH_FAILED","error_text":"Username\/password Incorrect"}"#,
                Some("PASSWORD_AUTH_FAILED: Username/password Incorrect"),
            ),
            (r#"{"error_code":"X"}"#, Some("X")),
            (r#"{"error_text":"only this"}"#, Some("only this")),
            (r#"{"result":"success"}"#, None),
            ("<html>oops</html>", None),
        ] {
            assert_eq!(error_message(body).as_deref(), expected, "{body}");
        }
    }

    #[test]
    fn codes_of_the_documentation_are_classified() {
        for (code, class) in [
            ("PASSWORD_AUTH_FAILED", Class::Auth),
            ("NO_USERNAME", Class::Auth),
            ("ACCESS_DENIED_FROM_IP", Class::Forbidden),
            ("ACCOUNT_BLOCKED", Class::Forbidden),
            ("IP_EXCEEDED_ALLOWED_CONNECTION_RATE", Class::RateLimited),
            (
                "ACCOUNT_EXCEEDED_ALLOWED_CONNECTION_RATE",
                Class::RateLimited,
            ),
            ("SERVICE_UNAVAILABLE", Class::Transient),
            ("TEXT_TOOLONG", Class::InvalidInput),
            ("TEXT_CONTAINS_INVALID_CHARACTERS", Class::InvalidInput),
            ("IP_INVALID", Class::InvalidInput),
            ("DOMAIN_NOT_FOUND", Class::NotFound),
            ("INVALID_DOMAIN_NAME_FORMAT", Class::NotFound),
            // Read by `remove_record` itself; from another call it is a refusal.
            ("RR_NOT_FOUND", Class::Rejected),
            ("DOMAIN_IS_NOT_USE_REGRU_NSS", Class::Rejected),
            ("SOMETHING_NEW", Class::Rejected),
        ] {
            assert_eq!(classify(code), class, "{code}");
        }
    }
}
