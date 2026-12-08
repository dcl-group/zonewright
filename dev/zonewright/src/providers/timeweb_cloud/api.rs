//! The Timeweb Cloud API as this client uses it: one function per endpoint, the wire types,
//! paging and the classification of answers. Nothing here knows the value layer; `client.rs`
//! and `txt.rs` build on these calls.
//!
//! Sources (hard rule 3):
//!
//! - The public API description, <https://timeweb.cloud/api-docs> (the OpenAPI document it is
//!   rendered from, `https://timeweb.cloud/api-docs-data/bundle.json`, version `1.0.0`, read on
//!   2026-11-14; the server is `https://api.timeweb.cloud`, authentication is `http` scheme
//!   `bearer`):
//!   - `GET /api/v1/domains` (`getDomains`, not marked deprecated): `limit` (integer, default
//!     100) and `offset` (integer, default 0); the answer holds `meta.total` and `domains`, each
//!     with `fqdn` (both required by the schema).
//!   - `GET /api/v1/domains/{fqdn}/dns-records` (`getDomainDNSRecords`, not marked deprecated;
//!     the API has no `v2` listing): "all user DNS records of a domain or subdomain", where
//!     `fqdn` is "the full name of a domain or subdomain"; `limit` and `offset` as above; the
//!     answer holds `meta.total` and `dns_records`, each with `type` (`TXT`, `SRV`, `CNAME`,
//!     `AAAA`, `MX`, `A`), `id` (a number, nullable), `ttl` and `data` with `subdomain`
//!     (nullable string, example `sub.somedomain.ru`), `value` and `priority`. Documented
//!     answers: `200`, `400`, `401`, `404`, `429`, `500`.
//!   - `POST /api/v2/domains/{fqdn}/dns-records` (`createDomainDNSRecordV2`): `fqdn` is the
//!     domain's name for a record at the domain itself and the full name of the subdomain for a
//!     record at a subdomain; the description adds that the subdomain must be created
//!     beforehand with `POST /api/v1/domains/{fqdn}/subdomains/{subdomain}`. The TXT body is
//!     `type` and `value` (required) and `ttl` (a number, "the record's lifetime in seconds");
//!     there is no name field. `201` with `dns_record` (`id` a number, nullable; `type`; `fqdn`,
//!     the main domain; `data.value`; `data.subdomain`, the name relative to the main domain,
//!     absent at the domain itself; `ttl`). Documented answers: `201`, `400`, `401`, `404`,
//!     `409`, `429`, `500`.
//!   - `DELETE /api/v2/domains/{fqdn}/dns-records/{record_id}` (`deleteDomainDNSRecordV2`):
//!     `fqdn` as for the create, `record_id` an integer; `204`; `400`, `401`, `404`, `429`,
//!     `500`.
//!   - `PATCH /api/v2/domains/{fqdn}/dns-records/{record_id}` (`updateDomainDNSRecordV2`):
//!     "updates the DNS record" with the given attributes; `fqdn` and `record_id` as for the
//!     delete; the body is the create's per-type object (`create-dns-v2`, `type` and `value`
//!     required, `priority` required for MX); `200` with `dns_record`; documented answers `200`,
//!     `400`, `401`, `404`, `409`, `429`, `500`.
//!   - `GET /api/v1/domains/{fqdn}` (`getDomain`, not marked deprecated): the answer holds
//!     `domain` with `fqdn` and `subdomains` (both required), each subdomain with `fqdn`, "the
//!     full name of the subdomain" (required); documented answers `200`, `400`, `401`, `403`,
//!     `404`, `429`, `500`.
//!   - The listing's record (`dns-record`) has `data.priority` ("the record's priority", a
//!     number) beside `data.subdomain` and `data.value`; the record schema's `type` enumerates
//!     `TXT`, `SRV`, `CNAME`, `AAAA`, `MX` and `A`.
//!   - The error body of every non-success answer: `status_code`, `error_code`, `message` (a
//!     string or an array of strings) and `response_id`.
//! - lego `providers/dns/timewebcloud` at commit `012a2c1e01` ("update API client to new API
//!   version", 2026-05-22), unchanged in these respects at `7c184b4d1a` (2026-11-04):
//!   `internal/client.go` `POST {base}/v2/domains/{fqdn}/dns-records` (line 44) and `DELETE
//!   {base}/v2/domains/{fqdn}/dns-records/{id}` (line 64), the name without its trailing dot;
//!   `timewebcloud.go` passes the challenge's full name (`info.EffectiveFQDN`) to both (lines 118
//!   and 147) and sends the body `type` and `value` with the value unquoted (lines 113 to 116),
//!   without creating a subdomain first; `internal/types.go` the `dns_record` key of the answer
//!   (line 23) and the error fields (lines 26 to 31). The change followed lego issue 3119
//!   (2026-05-22), where the deprecated `v1` create answered `400` `bad_subdomain_name` for
//!   `_acme-challenge.<domain>`.
//!
//! - The same document read again on 2026-12-06 for the SRV fields: the SRV create object
//!   (`create-dns-v2`, "SRV запись") requires `type`, `service` ("the service's name (must begin
//!   with an underscore)", example `_sip`), `protocol` ("the protocol (must begin with an
//!   underscore)", example `_TCP`), `priority`, `port` and `host` ("the canonical name of the host
//!   that provides the service", example `somedomain.ru`), with `ttl` optional and no weight; the
//!   `v2` record's `data` (`dns-record-v2`) has `host`, `port`, `service` and `protocol` "for SRV
//!   records" beside `priority`, `subdomain` and `value`.
//!
//! The deprecated `v1` create and delete (`createDomainDNSRecord`, `deleteDomainDNSRecord`) are
//! not used (design section 13.4, item 12).
//!
//! # What the live API was observed to do
//!
//! Observed against the live API of Timeweb Cloud on 2026-12-06 (plain requests of a probe
//! against one zone with some twenty subdomains, each answer read in full; the names below stand
//! for the generated ones). Where the description and these answers disagree, the client follows
//! the answers:
//!
//! - Listings. `GET /v1/domains/{zone}/dns-records` held every TXT record of the zone, whatever
//!   its name, each as `{"data": {"subdomain": …, "value": …}, "id": …, "ttl": …, "type": "TXT",
//!   "fqdn": "<zone>"}`, where `data.subdomain` is the name relative to the zone (`label`, also
//!   for a name of several labels) and `null` at the zone itself; it held no A, MX or CNAME
//!   record of a name below the zone. It also held the SRV record of a name below the zone,
//!   without `data.subdomain` and with `"fqdn": "<zone>"`, which does not say whose record it
//!   is (seen after `live_timeweb_cloud_assumptions` of that day; `names.rs`, "SRV records in
//!   the zone's listing"). `GET /v1/domains/{name}/dns-records` for a name below the
//!   zone held the A, MX, CNAME and SRV records of exactly that name, each without
//!   `data.subdomain` and with `"fqdn": "<name>"`, the name that was asked: not the TXT records
//!   at that name (several were there) and not the records of a name below it (`a.label` has its
//!   own listing; the listing of `label` did not show its A record). The listing of a name was
//!   `200` for a subdomain without such records (`meta.total` 0), `200` for a name that is not
//!   among the domain's subdomains but holds a record (`_u-label` with an A record; also
//!   `_t-label`, which held a TXT record only: `meta.total` 0 and an empty list), and `404`
//!   `not_found` "Domain not found" for a name with nothing. A record other than TXT at the zone
//!   itself is in the zone's listing: observed on 2026-12-08 (probe of plain requests) for an
//!   MX record created through the zone's path, listed by `v1` and `v2` without
//!   `data.subdomain` and with `"fqdn": "<zone>"`, and for an SRV record of the owner
//!   `_svc._tcp.<zone>` created through the zone's path, listed so with its `data.service` and
//!   also in the listing of its owner name with the same identifier (`names.rs`, "SRV records
//!   in the zone's listing"), served by all four name servers, and deleted through the zone's
//!   path (`204`).
//! - Subdomains. A create at a name that is not a subdomain and whose leftmost label does not
//!   begin with an underscore was `404` `domain_not_found`, for TXT as for A and CNAME; each name
//!   needs its own subdomain (`a.label` was refused while `label` was a subdomain, and accepted
//!   after `a.label` was added). A create at a name whose leftmost label begins with an
//!   underscore was `201` without a subdomain (`_u-label` A; `_acme-challenge.label` TXT, seen
//!   in `live_timeweb_cloud_add_and_remove` the same day), and such a name did not appear among
//!   the domain's `subdomains`. `POST /v1/domains/{zone}/subdomains/{relative name}` was `201`,
//!   and `409` `entity_already_exists` for a subdomain that exists; `DELETE` of the same path
//!   was `204`.
//! - A new subdomain gets a TXT record from the provider: after the subdomain `label` was
//!   added, the zone's listing showed `v=spf1 include:_spf.timeweb.ru ~all` at `label` with an
//!   identifier of its own, lower than that of the record created next, and the name servers
//!   served it beside the TXT records created there (see `subdomains.rs`).
//! - SRV. A create at the path of `label.<zone>` with `{"type": "SRV", "service": "_sip",
//!   "protocol": "_tcp", "priority": 10, "port": 5060, "host": "sip.example.net"}` was `201`;
//!   the same with `"weight": 20` was `400` `bad_request` with the message `["property weight
//!   should not exist"]`. The listing of `label.<zone>` then held `{"data": {"host":
//!   "sip.example.net", "port": 5060, "priority": 10, "protocol": "_TCP", "service": "_sip"},
//!   "id": …, "ttl": 600, "type": "SRV", "fqdn": "label.<zone>"}` (the protocol in upper case,
//!   no `value`), and the listing of `_sip._tcp.label.<zone>` held the same identifier with
//!   `"fqdn": "_sip._tcp.label.<zone>"`. The name servers served `_sip._tcp.label.<zone>. 600
//!   IN SRV 10 0 5060 sip.example.net.`: the weight is 0. The record was deleted through the
//!   path of `label.<zone>`. An update of an SRV record was observed later that day (`records.rs`, "SRV").
//! - Rate limit (observed on 2026-12-07, a probe of plain reads of the zone's listing, eight at a
//!   time): 175 reads were accepted within 4 s, then `429` with the body
//!   `{"status_code":429,"message":"Too many requests","error_code":"too_many_requests"}` and no
//!   `Retry-After` or `RateLimit-*` header. The transport maps it to `Error::RateLimited` without
//!   a stated wait, after repeating a read with its own back-off. A probe of 2026-12-08 (plain
//!   reads, eight at a time) had 311 reads accepted in 9 s and then `503` with an HTML page
//!   ("503 Error", "Service Unavailable", "Try accessing the website api.timeweb.cloud in a few
//!   minutes") and no `Retry-After`; the transport repeats a read on it and reports `Transient`.
//!   A read was accepted again when the probe asked after 900 s of silence (2026-12-08), so
//!   a refusal lasts less than 15 minutes; how much less was not measured. The client spaces its
//!   requests by `min_request_interval_ms` (`config.rs`, `client.rs` "Pacing").
//! - TTL. A record created without `ttl` had `"ttl": 600` in the create's answer and in the
//!   listings. A `PATCH` whose body had no `ttl` set the TTL of a record to 600, from 3600 and
//!   again from 120: an update does not keep a TTL it does not state.
//! - Paging. `limit=101` and `limit=500` were accepted; `limit=1000` was `400` with `["limit
//!   must not be greater than 500"]`; with `limit=2`, `offset=0` and `offset=2` returned the first two and the third
//!   of three records, and `meta.total` was 3 on every page.
//! - Errors. A `DELETE` and a `PATCH` of a record identifier that does not exist were `404`
//!   `dns_record_not_found`. `message` was a string in some answers (`"Domain not found"`) and
//!   an array of strings in others (`["property weight should not exist"]`).
//! - The answer to a `v2` create or update: `dns_record` with `fqdn` the zone and
//!   `data.subdomain` the relative name, absent at the zone itself.
//! - Values. An MX record created with `"value": "mx.example.net"` and a CNAME record created
//!   with `"value": "target.example.net"` were listed with exactly these values, without a
//!   trailing dot, and the name servers served the CNAME target as `target.example.net.`.
//! - TXT values. Accepted (`201`): text with a space, text with `;`, an SPF text, a value of
//!   300 characters. Refused with `400` `validation_error`: a value with `"` (at its ends or
//!   inside), a value with `\`, a value outside ASCII. Spaces at the ends of a value are
//!   trimmed. The name servers served `two words` as one string and the 300 characters as two
//!   strings of 255 and 45 (`txt.rs`).
//! - Not everything the API accepts is published: an A record at a name that begins with an
//!   underscore and is no subdomain was listed and never served (`records.rs`).
//! - Wildcards. `*.w.label` is a name like any other: it needs its own subdomain, is listed by
//!   its own name and is stated among the domain's subdomains (`records.rs`).
//!
//! Endpoints used, all below the `base_url`:
//!
//! | Call          | Request                                                | Success      |
//! | ------------- | ------------------------------------------------------ | ------------ |
//! | probe         | `GET /v1/domains?limit=1&offset=0`                     | 200          |
//! | list domains  | `GET /v1/domains?limit&offset`                         | 200, page    |
//! | zone exists   | `GET /v1/domains/{zone}/dns-records?limit=1&offset=0`  | 200          |
//! | subdomains    | `GET /v1/domains/{zone}`                               | 200          |
//! | list records  | `GET /v1/domains/{fqdn}/dns-records?limit&offset`      | 200, page    |
//! | add subdomain | `POST /v1/domains/{zone}/subdomains/{relative name}`   | 201, or 409  |
//! | create record | `POST /v2/domains/{name}/dns-records`                  | 201          |
//! | update record | `PATCH /v2/domains/{name}/dns-records/{id}`            | 200          |
//! | delete record | `DELETE /v2/domains/{name}/dns-records/{id}`           | 204          |
//!
//! `{name}` is the record's owner name: the zone itself, or the full name below it; for an SRV
//! record it is the name its service belongs to, the owner name without its two leftmost labels
//! (`records.rs`). `{fqdn}` is the zone, a subdomain the domain's answer states, or the name a
//! read is about: every read lists the zone and all its subdomains, and a read of one name also
//! that name (see [`Api::zone_listings`]).

use std::collections::HashSet;
use std::fmt;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use reqwest::{Method, Url};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::error::Error;
use crate::http::pager::{self, Page};
use crate::http::url::UrlBuilder;
use crate::http::{Endpoint, Http, Request, Response};
use crate::name::DomainName;
use crate::redact::Detail;

/// Page size of every listing.
// Source: `limit` of both listings is an integer with the default 100.
// Observed against the live API of Timeweb Cloud on 2026-12-06 (plain `GET`s of one listing):
// `limit=100` and `limit=101` were accepted and `limit=1000` was refused with `400` "limit must
// not be greater than 500"; `limit=500` was accepted on the zone's listing in a second probe.
// The documented default stays the page size: no zone seen needed a second page, so a larger
// page would save nothing that was measured.
const PAGE_SIZE: u64 = 100;

/// The record type name as the API spells it.
pub(super) const TXT: &str = "TXT";

/// A record as `GET .../dns-records` returns it; other fields are ignored.
// Source: the listing's schema (`type`, `id`, `ttl`, `data.subdomain`, `data.value`); `id` is
// nullable there, so a record may be listed without one. The SRV fields of `data` are those the
// live API was observed to list (module documentation).
#[derive(Debug, Deserialize)]
pub(super) struct Record {
    /// The record type.
    #[serde(rename = "type")]
    pub(super) rtype: String,
    /// The record's identifier; the schema types it as a number.
    #[serde(default)]
    id: Option<Value>,
    /// TTL in seconds.
    #[serde(default)]
    ttl: Option<Value>,
    /// The record's data.
    #[serde(default)]
    data: Option<RecordData>,
    /// The record's full owner name, where the listing states it beside the record.
    // Observed against the live API of Timeweb Cloud on 2026-12-06 (plain `GET`s of the listings
    // of a zone and of names below it): a record in the listing of a name below the zone came as
    // `{"data": {"value": …}, "id": …, "ttl": 600, "type": "A", "fqdn": "<the name asked>"}`,
    // with no `data.subdomain` at all; a TXT record in the zone's listing came with `"fqdn":
    // "<zone>"` beside a `data.subdomain` relative to the zone. The listing's schema
    // (`dns-record`) has no `fqdn`.
    #[serde(default)]
    fqdn: Option<String>,
}

/// The `data` object of a record.
#[derive(Debug, Deserialize)]
struct RecordData {
    /// The owner name as the API states it, in one of two forms (see `names.rs`).
    #[serde(default)]
    subdomain: Option<String>,
    /// The value.
    #[serde(default)]
    value: Option<String>,
    /// The priority (an MX preference, an SRV priority); the schema types it as a number.
    #[serde(default)]
    priority: Option<Value>,
    /// The target of an SRV record, which has no `value`.
    #[serde(default)]
    host: Option<String>,
    /// The port of an SRV record.
    #[serde(default)]
    port: Option<Value>,
    /// The service of an SRV record, such as `_sip`.
    #[serde(default)]
    service: Option<String>,
    /// The protocol of an SRV record, such as `_TCP`.
    #[serde(default)]
    protocol: Option<String>,
}

impl Record {
    /// The priority, when the answer states one as a non-negative whole number.
    pub(super) fn priority(&self) -> Option<u64> {
        self.data
            .as_ref()
            .and_then(|data| data.priority.as_ref())
            .and_then(whole)
    }

    /// The priority as the answer states it, for text that keeps an unusual spelling.
    pub(super) fn priority_text(&self) -> Option<String> {
        self.data
            .as_ref()
            .and_then(|data| data.priority.as_ref())
            .filter(|value| !value.is_null())
            .map(Value::to_string)
    }

    /// The record's identifier, when the answer states one.
    pub(super) fn id(&self) -> Option<u64> {
        self.id.as_ref().and_then(whole)
    }

    /// The TTL in seconds, when the answer states one.
    pub(super) fn ttl(&self) -> Option<u32> {
        self.ttl
            .as_ref()
            .and_then(whole)
            .and_then(|secs| u32::try_from(secs).ok())
    }

    /// The value, when the answer states one.
    pub(super) fn value(&self) -> Option<&str> {
        self.data.as_ref().and_then(|data| data.value.as_deref())
    }

    /// The stated owner name, when the answer states one.
    pub(super) fn subdomain(&self) -> Option<&str> {
        self.data
            .as_ref()
            .and_then(|data| data.subdomain.as_deref())
    }

    /// The full owner name the record itself states, when it states one.
    pub(super) fn fqdn(&self) -> Option<&str> {
        self.fqdn.as_deref()
    }

    /// The target of an SRV record, when the answer states one.
    pub(super) fn host(&self) -> Option<&str> {
        self.data.as_ref().and_then(|data| data.host.as_deref())
    }

    /// The port of an SRV record, when the answer states one as a non-negative whole number.
    pub(super) fn port(&self) -> Option<u64> {
        self.data
            .as_ref()
            .and_then(|data| data.port.as_ref())
            .and_then(whole)
    }

    /// The port as the answer states it, for a comparison that keeps an unusual spelling.
    pub(super) fn port_text(&self) -> Option<String> {
        self.data
            .as_ref()
            .and_then(|data| data.port.as_ref())
            .filter(|value| !value.is_null())
            .map(Value::to_string)
    }

    /// The service and the protocol of an SRV record, when the answer states both and neither
    /// is empty.
    pub(super) fn service(&self) -> Option<(&str, &str)> {
        let data = self.data.as_ref()?;
        let service = data.service.as_deref().map(str::trim)?;
        let protocol = data.protocol.as_deref().map(str::trim)?;
        (!service.is_empty() && !protocol.is_empty()).then_some((service, protocol))
    }
}

/// A domain as `GET /v1/domains` returns it; other fields are ignored.
// Source: `fqdn`, required by the schema.
#[derive(Debug, Deserialize)]
pub(super) struct Domain {
    /// The domain name.
    pub(super) fqdn: String,
}

/// One listing a read gathered: the name it is the listing of and its records.
#[derive(Debug)]
pub(super) struct Listed {
    /// The zone, the subdomain or the name a read is about; `None` for a stated subdomain whose
    /// name the client cannot hold, listed by its name as stated.
    pub(super) of: Option<DomainName>,
    /// Its records, all pages.
    pub(super) records: Vec<Record>,
}

/// The body of `POST /v2/domains/{fqdn}/dns-records` and of `PATCH
/// /v2/domains/{fqdn}/dns-records/{record_id}`.
// Source: the per-type request objects of `create-dns-v2`, the body of both calls: `type` and
// `value` required for A, AAAA, TXT and CNAME, `type`, `value` and `priority` for MX, `type`,
// `service`, `protocol`, `priority`, `port` and `host` for SRV, `ttl` optional for every type
// (A also has an optional `app_id`, which this client never sends). lego types.go lines 5 to 8
// sends `type` and `value`. The owner name is the path, not a body field.
// Observed against the live API of Timeweb Cloud on 2026-12-06 (plain `POST`s): each of these
// bodies was accepted for its type, and an SRV body with `weight` was refused (module
// documentation). So a field that does not belong to the type is never sent.
#[derive(Default, Serialize)]
pub(super) struct NewRecord<'a> {
    /// The record type.
    #[serde(rename = "type")]
    pub(super) rtype: &'a str,
    /// The value; left out for SRV.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) value: Option<&'a str>,
    /// The SRV service, such as `_sip`; left out for every other type.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) service: Option<&'a str>,
    /// The SRV protocol, such as `_tcp`; left out for every other type.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) protocol: Option<&'a str>,
    /// The MX preference or the SRV priority; left out for every other type.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) priority: Option<u64>,
    /// The SRV port; left out for every other type.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) port: Option<u64>,
    /// The SRV target; left out for every other type.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) host: Option<&'a str>,
    /// TTL in seconds; left out when the provider is to choose it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) ttl: Option<u32>,
}

/// The answer to a create.
#[derive(Debug)]
pub(super) enum Created {
    /// The provider accepted the record.
    Done,
    /// `404`: the domain, or the name as a subdomain of it, is unknown to the provider; nothing
    /// was written. Carries the provider's refusal, for when the domain exists.
    NotFound(Error),
}

/// The answer to the call that adds a subdomain.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Subdomain {
    /// `201`: this call added it.
    Added,
    /// `409`: the domain has it already; this call changed nothing.
    Existed,
}

/// The answer to an update.
#[derive(Debug)]
pub(super) enum Updated {
    /// The provider changed the record.
    Done,
    /// `404`: the record, or the domain with it, does not exist (any more); nothing was
    /// written.
    NotFound,
}

/// The answer to a delete.
#[derive(Debug)]
pub(super) enum Deleted {
    /// The provider deleted the record.
    Done,
    /// `404`: the record, or the domain with it, does not exist (any more).
    NotFound,
}

/// The client's handle on the API: the transport and the endpoint.
pub(super) struct Api {
    http: Http,
    base: Endpoint,
}

impl fmt::Debug for Api {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Api")
            .field("base", &self.base)
            .finish_non_exhaustive()
    }
}

impl Api {
    /// The API at `base`, with the token already part of `http`.
    pub(super) fn new(http: Http, base: Endpoint) -> Api {
        Api { http, base }
    }

    /// `GET /v1/domains?limit=1&offset=0`: a real authenticated request that names no zone, so
    /// a success proves that the token is accepted now. The answer must have the listing's
    /// shape.
    pub(super) async fn probe(&self) -> Result<(), Error> {
        let url = self.domains_url(1, 0).build()?;
        let response = self.http.send(&Request::get(url)).await?;
        if !response.is_success() {
            return Err(self.refusal(&response));
        }
        read_page::<Domain>(&response, "domains").map(|_| ())
    }

    /// Whether the domain exists in the account: `GET /v1/domains/{zone}/dns-records` with
    /// `limit=1&offset=0`, where `404` is "no".
    // The status is documented, its meaning is not.
    // Observed against the live API of Timeweb Cloud on 2026-12-06 (a plain `GET`): the listing
    // of a name below an existing domain that holds nothing was `404` `not_found` "Domain not
    // found". Observed on 2026-12-07 (probe of plain requests, a `.invalid` name): the listing of
    // a domain the account does not have was `404` `not_found` "Domain not found" as well, the
    // domain's own `GET /v1/domains/{fqdn}` `404` `not_found` "Not found", and a create in it
    // `404` `domain_not_found`. So `404` here means that the account has no such domain.
    pub(super) async fn zone_exists(&self, zone: &DomainName) -> Result<bool, Error> {
        let url = paging(self.records_path(zone.without_dot()), 1, 0).build()?;
        let response = self.http.send(&Request::get(url)).await?;
        if response.status() == 404 {
            return Ok(false);
        }
        if !response.is_success() {
            return Err(self.refusal(&response));
        }
        read_page::<Record>(&response, "dns_records").map(|_| true)
    }

    /// Every domain of the account, all pages.
    pub(super) async fn domains(&self) -> Result<Vec<Domain>, Error> {
        let listed = self
            .list(
                |offset| self.domains_url(PAGE_SIZE, offset).build(),
                "domains",
            )
            .await?;
        listed.ok_or_else(|| protocol("the provider answered \"not found\" to its domain listing"))
    }

    /// Every listing a read of the zone needs, in this order: the zone's own listing, then the
    /// listing of every subdomain the domain's answer states (`GET /v1/domains/{zone}`), each
    /// once, all pages, then the listing of `about`, the name a read is about, when it is
    /// neither the zone nor one of those subdomains. A read of one name and a listing of the
    /// zone place every record the same way (`names.rs`).
    ///
    /// A `404` for the domain's answer or for the zone's listing is `Error::ZoneNotFound`. A
    /// subdomain whose name the client cannot hold (or that lies outside the zone) is listed by
    /// its name as stated. A `404` for the listing of `about` means that the name holds no
    /// record of a type other than TXT.
    // Source: the listing's `fqdn` is the full name of a domain or subdomain, and it lists all
    // the records of that domain or subdomain; `getDomain` states every subdomain with its full
    // name; a record below the domain is created at a subdomain (the `v2` create's `fqdn`).
    // Observed against the live API of Timeweb Cloud on 2026-12-06 (plain `GET`s, module
    // documentation): the zone's listing holds the TXT records of every name of the zone and,
    // of the other records of the names below it, only SRV records, which it states without
    // their names (`names.rs`); the listing of a name holds the records of the other
    // types at exactly that name. So the TXT records come from the zone's listing and the other
    // records from the listing of each name. A name that holds a record without being a
    // subdomain (its leftmost label begins with an underscore) is in no list the API offers:
    // its listing answered `200` when asked by name, and `404` `not_found` for a name with
    // nothing, hence the listing of `about`. Such a name cannot be found by a listing of the
    // zone (`records.rs`, "The listing of a zone").
    // Assumption (not documented): that `404` for the listing of a subdomain the domain's answer
    // stated means that the subdomain was deleted after that answer, with its records. Being
    // wrong can make an add create a second copy of our own value, or a removal report
    // `NotPresent` while our record stays; it never deletes or overwrites anything.
    pub(super) async fn zone_listings(
        &self,
        zone: &DomainName,
        about: Option<&DomainName>,
    ) -> Result<Vec<Listed>, Error> {
        let subdomains = self.subdomains(zone).await?;
        let mut listings = vec![self.zone_listing(zone).await?];
        let mut listed: HashSet<String> = HashSet::new();
        listed.insert(zone.without_dot().to_ascii_lowercase());
        for stated in &subdomains {
            let text = stated.trim();
            let text = text.strip_suffix('.').unwrap_or(text);
            let of = DomainName::parse(text)
                .ok()
                .filter(|name| name.is_within(zone));
            let path = of.as_ref().map_or(text, DomainName::without_dot);
            if !listed.insert(path.to_ascii_lowercase()) {
                continue;
            }
            if let Some(records) = self.records_of(path).await? {
                listings.push(Listed { of, records });
            }
        }
        if let Some(about) = about.filter(|name| name.is_within(zone))
            && listed.insert(about.without_dot().to_ascii_lowercase())
            && let Some(records) = self.records_of(about.without_dot()).await?
        {
            listings.push(Listed {
                of: Some(about.clone()),
                records,
            });
        }
        Ok(listings)
    }

    /// The zone's own listing, all pages: every TXT record of the zone (see
    /// [`Api::zone_listings`]). A `404` is `Error::ZoneNotFound`.
    pub(super) async fn zone_listing(&self, zone: &DomainName) -> Result<Listed, Error> {
        let records = self
            .records_of(zone.without_dot())
            .await?
            .ok_or_else(|| Error::zone_not_found(zone.clone()))?;
        Ok(Listed {
            of: Some(zone.clone()),
            records,
        })
    }

    /// The listing of `name`, all pages; `None` when it is answered `404`.
    pub(super) async fn listing_of(&self, name: &DomainName) -> Result<Option<Listed>, Error> {
        Ok(self
            .records_of(name.without_dot())
            .await?
            .map(|records| Listed {
                of: Some(name.clone()),
                records,
            }))
    }

    /// Every record the API lists for the domain or subdomain spelled `fqdn` (without a
    /// trailing dot), all pages; `None` when the first page is answered `404`.
    async fn records_of(&self, fqdn: &str) -> Result<Option<Vec<Record>>, Error> {
        self.list(
            |offset| paging(self.records_path(fqdn), PAGE_SIZE, offset).build(),
            "dns_records",
        )
        .await
    }

    /// The full names of the zone's subdomains as `GET /v1/domains/{zone}` states them. A `404`
    /// is `Error::ZoneNotFound` (the same reading as for the zone's listing, see
    /// [`Api::zone_exists`]); an answer without the required `domain.subdomains` list, or a
    /// subdomain without its `fqdn`, is `Error::Protocol`.
    // Source: `getDomain`; the `domain` schema requires `subdomains`, the `subdomain` schema
    // requires `fqdn`, "the full name of the subdomain".
    pub(super) async fn subdomains(&self, zone: &DomainName) -> Result<Vec<String>, Error> {
        #[derive(Deserialize)]
        struct Answer {
            domain: DomainInfo,
        }
        #[derive(Deserialize)]
        struct DomainInfo {
            subdomains: Vec<Subdomain>,
        }
        #[derive(Deserialize)]
        struct Subdomain {
            fqdn: String,
        }
        let url = self
            .base
            .url()
            .path("/v1/domains")
            .segment(zone.without_dot())
            .build()?;
        let response = self.http.send(&Request::get(url)).await?;
        if response.status() == 404 {
            return Err(Error::zone_not_found(zone.clone()));
        }
        if !response.is_success() {
            return Err(self.refusal(&response));
        }
        let answer: Answer = response.json(
            "the provider's answer about the domain lacks its list of subdomains or their names",
        )?;
        Ok(answer
            .domain
            .subdomains
            .into_iter()
            .map(|subdomain| subdomain.fqdn)
            .collect())
    }

    /// Adds the subdomain `relative` (the name without the zone) to the domain `zone`: `POST
    /// /v1/domains/{zone}/subdomains/{relative}`, without a body, sent once. `409` says that
    /// the domain has the subdomain already ([`Subdomain::Existed`]); any other answer but a
    /// success is the provider's refusal.
    // Source: `addSubdomain` of the API description: `fqdn` "the full name of the domain",
    // `subdomain` "the name of the subdomain without the domain's name: `sub` for
    // `sub.somedomain.ru`", no request body, `201` with `subdomain`; documented answers `201`,
    // `400`, `401`, `404`, `429`, `500`. The create's description requires it: "the subdomain
    // must be created beforehand".
    // Observed against the live API of Timeweb Cloud on 2026-12-06 (plain `POST`s): the call
    // was `201` for `label` and for the two labels `a.label`, and `409` `entity_already_exists`
    // "Entity already exists" when repeated for `label`. The description does not list `409`
    // for this call.
    pub(super) async fn add_subdomain(
        &self,
        zone: &DomainName,
        relative: &str,
    ) -> Result<Subdomain, Error> {
        let url = self
            .base
            .url()
            .path("/v1/domains")
            .segment(zone.without_dot())
            .path("/subdomains")
            .segment(relative)
            .build()?;
        let response = self.http.send(&Request::new(Method::POST, url)).await?;
        if response.status() == 409 {
            return Ok(Subdomain::Existed);
        }
        if !response.is_success() {
            return Err(self.refusal(&response));
        }
        Ok(Subdomain::Added)
    }

    /// Creates a record through the path of `at`. Sent once: a create is not idempotent, and a
    /// repeat after an unknown outcome could add a second copy (design section 5.3). A `404` is
    /// [`Created::NotFound`]; another refusal is an error.
    // Observed against the live API of Timeweb Cloud on 2026-12-06 (plain `POST`s): the answer
    // to a create was `201` with `dns_record` (`id`, `type`, `data`, `fqdn` the zone, `ttl`),
    // and `404` `domain_not_found` "Domain not found" at a name that needs a subdomain and is
    // not one (module documentation).
    pub(super) async fn create_record(
        &self,
        at: &DomainName,
        record: &NewRecord<'_>,
    ) -> Result<Created, Error> {
        #[derive(Deserialize)]
        struct Answer {
            // Only the presence of the record is checked: the schema requires it.
            #[serde(rename = "dns_record")]
            _record: Written,
        }
        #[derive(Deserialize)]
        struct Written {
            // Only the presence of the type is checked: the schema requires it.
            #[serde(rename = "type")]
            _rtype: String,
        }
        let url = self.v2_records_path(at).build()?;
        let response = self
            .http
            .send(&Request::new(Method::POST, url).json(record)?)
            .await?;
        if response.status() == 404 {
            return Ok(Created::NotFound(self.http.reject(&response)));
        }
        if !response.is_success() {
            return Err(self.refusal(&response));
        }
        let _: Answer =
            response.json("the provider's answer to a create is not in the expected form")?;
        Ok(Created::Done)
    }

    /// Changes the record `id` through the path of `name` to `record`. Sent once (design section
    /// 5.3). A `404` is [`Updated::NotFound`]; another refusal is an error.
    // Observed against the live API of Timeweb Cloud on 2026-12-06 (plain `PATCH`es of an A
    // record through the path of its name): `200` with `dns_record`; a body without `ttl` set
    // the record's TTL to 600 (module documentation), so the caller always states the TTL the
    // record is to have; an identifier that does not exist was `404` `dns_record_not_found`.
    pub(super) async fn update_record(
        &self,
        name: &DomainName,
        id: u64,
        record: &NewRecord<'_>,
    ) -> Result<Updated, Error> {
        #[derive(Deserialize)]
        struct Answer {
            // Only the presence of the record is checked: the schema requires it.
            #[serde(rename = "dns_record")]
            _record: Written,
        }
        #[derive(Deserialize)]
        struct Written {
            // Only the presence of the type is checked: the schema requires it.
            #[serde(rename = "type")]
            _rtype: String,
        }
        let url = self.v2_records_path(name).id(&id.to_string()).build()?;
        let response = self
            .http
            .send(&Request::new(Method::PATCH, url).json(record)?)
            .await?;
        if response.status() == 404 {
            return Ok(Updated::NotFound);
        }
        if !response.is_success() {
            return Err(self.refusal(&response));
        }
        let _: Answer =
            response.json("the provider's answer to an update is not in the expected form")?;
        Ok(Updated::Done)
    }

    /// Deletes the record `id` through the path of `name`. Idempotent: repeating it leaves the
    /// same state, so the transport may retry it.
    // Observed against the live API of Timeweb Cloud on 2026-12-06 (plain `DELETE`s): `204`
    // for a record through the path of its name (an SRV record through the path of the name
    // its service belongs to), and `404` `dns_record_not_found` "DNS record not found" for an
    // identifier that does not exist.
    pub(super) async fn delete_record(&self, name: &DomainName, id: u64) -> Result<Deleted, Error> {
        let url = self.v2_records_path(name).id(&id.to_string()).build()?;
        let response = self
            .http
            .send(&Request::new(Method::DELETE, url).idempotent())
            .await?;
        if response.status() == 404 {
            return Ok(Deleted::NotFound);
        }
        if !response.is_success() {
            return Err(self.refusal(&response));
        }
        Ok(Deleted::Done)
    }

    /// `/v1/domains` with `limit` and `offset`.
    fn domains_url(&self, limit: u64, offset: u64) -> UrlBuilder {
        paging(self.base.url().path("/v1/domains"), limit, offset)
    }

    /// `/v1/domains/{fqdn}/dns-records`, `fqdn` a name without its trailing dot.
    fn records_path(&self, fqdn: &str) -> UrlBuilder {
        self.base
            .url()
            .path("/v1/domains")
            .segment(fqdn)
            .path("/dns-records")
    }

    /// `/v2/domains/{name}/dns-records`, the name without its trailing dot (lego client.go lines
    /// 44 and 64).
    fn v2_records_path(&self, name: &DomainName) -> UrlBuilder {
        self.base
            .url()
            .path("/v2/domains")
            .segment(name.without_dot())
            .path("/dns-records")
    }

    /// Reads every page of a listing; `url` builds the URL of an offset, `key` is the field that
    /// holds the items. `None` when the first page is answered `404`.
    ///
    /// Complete or an error. The listing is complete when the items received reach the largest
    /// `meta.total` any page stated; fewer, an absent `meta.total`, an absent list field, an
    /// empty page before the total is reached, or a `404` after the first page is
    /// `Error::Protocol`.
    // Source: both listings' answers require `meta` (with `total`) and the list field.
    // Observed against the live API of Timeweb Cloud on 2026-12-06 (plain `GET`s of a listing of
    // three records with `limit=2`): `offset=0` returned the first two and `offset=2` the
    // third, and `meta.total` was 3 on both pages. So `meta.total` counts all the items of the
    // listing and `offset` skips that many of them. The listing of the account's domains was
    // not paged that day; it is read the same way, and being wrong there makes it fail, never
    // come back shorter.
    async fn list<T, U>(&self, url: U, key: &'static str) -> Result<Option<Vec<T>>, Error>
    where
        T: DeserializeOwned,
        U: Fn(u64) -> Result<Url, Error>,
    {
        // The largest total any page stated: a later page that states less cannot end the
        // listing early.
        let stated = AtomicU64::new(0);
        let missing = AtomicBool::new(false);
        let items = pager::collect(0u64, |offset| {
            let url = url(offset);
            let (stated, missing) = (&stated, &missing);
            async move {
                let response = self.http.send(&Request::get(url?)).await?;
                if response.status() == 404 {
                    if offset == 0 {
                        missing.store(true, Ordering::Relaxed);
                        return Ok(Page {
                            items: Vec::new(),
                            next: None,
                        });
                    }
                    return Err(protocol(
                        "the provider's listing was answered \"not found\" before its end",
                    ));
                }
                if !response.is_success() {
                    return Err(self.refusal(&response));
                }
                let (items, total) = read_page::<T>(&response, key)?;
                let count = u64::try_from(items.len()).unwrap_or(u64::MAX);
                let so_far = offset.saturating_add(count);
                let total = stated.fetch_max(total, Ordering::Relaxed).max(total);
                let next = if so_far >= total {
                    None
                } else if count == 0 {
                    return Err(protocol(
                        "the provider's listing has an empty page before its end",
                    ));
                } else {
                    Some(so_far)
                };
                Ok(Page { items, next })
            }
        })
        .await?;
        Ok(if missing.load(Ordering::Relaxed) {
            None
        } else {
            Some(items)
        })
    }

    /// An answer the client does not expect. 401, 403, 429 and 5xx were mapped by the transport
    /// already. A 4xx is the provider refusing the request, with the documented error body;
    /// anything else is an answer the client cannot interpret.
    // Source: the statuses named for every operation are 400, 401, 404, 429 and 500, and 409
    // for the create. What a 409 to a create means is not described, so it is a refusal like
    // the other 4xx: nothing is repeated.
    fn refusal(&self, response: &Response) -> Error {
        match response.status() {
            400..=499 => self.http.reject(response),
            status => Error::Protocol {
                detail: self.http.detail(&format!(
                    "status {status}: {}",
                    self.http.body_detail(response)
                )),
                maybe_applied: false,
            },
        }
    }
}

/// The items of one listing page and the stated total.
fn read_page<T: DeserializeOwned>(
    response: &Response,
    key: &'static str,
) -> Result<(Vec<T>, u64), Error> {
    let body: Value = response.json("the provider's listing is not in the expected form")?;
    let items: Vec<T> = body
        .get(key)
        .and_then(|list| serde_json::from_value(list.clone()).ok())
        .ok_or_else(|| protocol("the provider's listing lacks its list of items"))?;
    let total = body
        .get("meta")
        .and_then(|meta| meta.get("total"))
        .and_then(whole)
        .ok_or_else(|| protocol("the provider's listing states no total"))?;
    Ok((items, total))
}

fn protocol(text: &'static str) -> Error {
    Error::Protocol {
        detail: Detail::constant(text),
        maybe_applied: false,
    }
}

/// Appends `limit` and `offset`.
fn paging(url: UrlBuilder, limit: u64, offset: u64) -> UrlBuilder {
    url.query("limit", &limit.to_string())
        .query("offset", &offset.to_string())
}

/// A JSON number that is a non-negative whole number, however it is spelled (`42` or `42.0`):
/// the schema types identifiers, TTLs and totals as `number`.
fn whole(value: &Value) -> Option<u64> {
    value.as_u64().or_else(|| {
        value
            .as_f64()
            .filter(|f| f.fract() == 0.0 && (0.0..9.0e15).contains(f))
            .and_then(|f| format!("{f:.0}").parse().ok())
    })
}

/// The provider's error message: `error_code` and `message` of the documented error body.
// Source: the error schema; `message` is a string or an array of strings.
// Observed against the live API of Timeweb Cloud on 2026-12-06 (plain requests): both forms,
// `"message": "Domain not found"` with `"error_code": "domain_not_found"` and `"message":
// ["limit must not be greater than 500"]` with `"error_code": "bad_request"`.
pub(super) fn error_message(body: &str) -> Option<String> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Message {
        One(String),
        Many(Vec<String>),
    }
    #[derive(Deserialize)]
    struct ErrorBody {
        #[serde(default)]
        error_code: Option<String>,
        #[serde(default)]
        message: Option<Message>,
    }
    let body: ErrorBody = serde_json::from_str(body).ok()?;
    let message = match body.message? {
        Message::One(text) => text,
        Message::Many(texts) => texts.join("; "),
    };
    if message.is_empty() {
        return None;
    }
    Some(match body.error_code.filter(|code| !code.is_empty()) {
        Some(code) => format!("{code}: {message}"),
        None => message,
    })
}

/// The provider's error code: the `error_code` of the documented error body, such as
/// `bad_request`.
// Source: the error schema (`status_code`, `error_code`, `message`, `response_id`).
pub(super) fn error_code(body: &str) -> Option<String> {
    #[derive(Deserialize)]
    struct ErrorBody {
        #[serde(default)]
        error_code: Option<String>,
    }
    serde_json::from_str::<ErrorBody>(body).ok()?.error_code
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::{error_code, error_message, whole};

    #[test]
    fn error_codes_are_the_error_code() {
        assert_eq!(
            error_code(r#"{"status_code":400,"error_code":"bad_request","message":"m"}"#)
                .as_deref(),
            Some("bad_request")
        );
        assert_eq!(error_code(r#"{"message":"m"}"#), None);
        assert_eq!(error_code("<html>oops</html>"), None);
    }

    #[test]
    fn error_messages_join_code_and_message() {
        for (body, expected) in [
            (
                r#"{"status_code":400,"error_code":"bad_request","message":["a","b"],"response_id":"x"}"#,
                Some("bad_request: a; b"),
            ),
            (
                r#"{"error_code":"unauthorized","message":"No"}"#,
                Some("unauthorized: No"),
            ),
            // The two forms observed against the live API on 2026-12-06.
            (
                r#"{"status_code":404,"error_code":"domain_not_found","message":"Domain not found","response_id":"x"}"#,
                Some("domain_not_found: Domain not found"),
            ),
            (
                r#"{"status_code":400,"message":["property weight should not exist"],"error_code":"bad_request","response_id":"x"}"#,
                Some("bad_request: property weight should not exist"),
            ),
            (r#"{"message":"only this"}"#, Some("only this")),
            (r#"{"error_code":"x"}"#, None),
            ("<html>oops</html>", None),
        ] {
            assert_eq!(error_message(body).as_deref(), expected, "{body}");
        }
    }

    #[test]
    fn whole_numbers_in_any_spelling() {
        assert_eq!(whole(&json!(42)), Some(42));
        assert_eq!(whole(&json!(42.0)), Some(42));
        assert_eq!(whole(&json!(42.5)), None);
        assert_eq!(whole(&json!(-1)), None);
        assert_eq!(whole(&json!("42")), None);
    }
}
